//! Shared connection lifetime, trust roots, and bounded HTTP header I/O.
use base64::{Engine as _, engine::general_purpose::STANDARD};
use rustls::{ClientConfig, RootCertStore};
use std::sync::{Arc, OnceLock};
use tokio::io::{AsyncBufRead, AsyncBufReadExt};
use tokio_rustls::TlsConnector;

/// Aborting on drop also covers cancellation before response headers arrive.
pub(crate) struct ConnDriver(pub(crate) tokio::task::JoinHandle<()>);

impl Drop for ConnDriver {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Build a `tokio-rustls` [`TlsConnector`] backed by `ring` + either custom `roots` or `webpki-roots`.
pub fn tls_connector_with_roots(roots: Option<Arc<RootCertStore>>) -> Result<TlsConnector, String> {
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let root_store = match roots {
        Some(custom) => custom,
        None => default_root_cert_store(),
    };
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| format!("configure TLS versions: {err}"))?
        .with_root_certificates(root_store)
        .with_no_client_auth();
    // Diagnostic probes must always measure a full TLS handshake.
    config.resumption = rustls::client::Resumption::disabled();
    Ok(TlsConnector::from(Arc::new(config)))
}

/// Default `RootCertStore` backed by `webpki-roots`, optionally augmented with PEM certs
/// from compile-time `SBC_E2E_CA_CERT_PATH` strictly when built with `--features e2e-test-hooks`.
fn default_root_cert_store() -> Arc<RootCertStore> {
    static ROOTS: OnceLock<Arc<RootCertStore>> = OnceLock::new();
    let mozilla = || RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    #[cfg(feature = "e2e-test-hooks")]
    if let Some(path) = option_env!("SBC_E2E_CA_CERT_PATH").filter(|path| !path.is_empty()) {
        // The fixture PEM can change between requests, even after a failed read.
        let mut store = mozilla();
        if let Ok(pem) = std::fs::read_to_string(path) {
            add_pem_certs_to_store(&mut store, &pem);
        }
        return Arc::new(store);
    }
    ROOTS.get_or_init(|| Arc::new(mozilla())).clone()
}

/// Parse PEM-encoded X.509 certificates into `store` using standard Base64 decoding.
pub fn add_pem_certs_to_store(store: &mut RootCertStore, pem: &str) {
    let mut in_block = false;
    let mut b64 = String::new();
    for line in pem.lines() {
        let trimmed = line.trim();
        if trimmed == "-----BEGIN CERTIFICATE-----" {
            in_block = true;
            b64.clear();
        } else if trimmed == "-----END CERTIFICATE-----" && in_block {
            in_block = false;
            if let Ok(der) = STANDARD.decode(&b64) {
                let _ = store.add(rustls::pki_types::CertificateDer::from(der));
            }
            b64.clear();
        } else if in_block {
            b64.push_str(trimmed);
        }
    }
}

const MAX_LINE: usize = 8 * 1024;
const MAX_HEADERS: usize = 64 * 1024;

#[derive(Debug)]
pub(crate) enum HeaderError {
    Io,
    UnexpectedEof,
    LimitExceeded,
}

pub(crate) async fn read_header_line_bounded(
    reader: &mut (impl AsyncBufRead + Unpin),
    total_bytes: &mut usize,
) -> Result<String, HeaderError> {
    let mut buf = Vec::new();
    loop {
        let available = reader.fill_buf().await.map_err(|_| HeaderError::Io)?;
        if available.is_empty() {
            return Err(HeaderError::UnexpectedEof);
        }
        let nl_pos = available.iter().position(|&b| b == b'\n');
        let take = nl_pos.map(|p| p + 1).unwrap_or(available.len());
        if buf.len().saturating_add(take) > MAX_LINE
            || total_bytes.saturating_add(take) > MAX_HEADERS
        {
            return Err(HeaderError::LimitExceeded);
        }
        buf.extend_from_slice(&available[..take]);
        *total_bytes += take;
        reader.consume(take);
        if nl_pos.is_some() {
            return Ok(String::from_utf8_lossy(&buf).to_string());
        }
    }
}
