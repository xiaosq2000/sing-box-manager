//! Shared HTTP client policy, TLS configuration, and trust roots.
#[cfg(feature = "e2e-test-hooks")]
use base64::{Engine as _, engine::general_purpose::STANDARD};
use rustls::{ClientConfig, RootCertStore};
use std::error::Error;
use std::sync::{Arc, OnceLock};

fn tls_client_config(roots: Option<Arc<RootCertStore>>) -> Result<ClientConfig, String> {
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| format!("configure TLS versions: {err}"))?
        .with_root_certificates(roots.unwrap_or_else(default_root_cert_store))
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config.resumption = rustls::client::Resumption::disabled();
    Ok(config)
}

pub(crate) fn client_builder(
    roots: Option<Arc<RootCertStore>>,
) -> Result<reqwest::ClientBuilder, String> {
    Ok(reqwest::Client::builder()
        .use_preconfigured_tls(tls_client_config(roots)?)
        .http1_only()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .pool_max_idle_per_host(0))
}

pub(crate) fn find_tls_error(mut err: &(dyn Error + 'static)) -> Option<String> {
    loop {
        if let Some(tls) = err.downcast_ref::<rustls::Error>() {
            return Some(tls.to_string());
        }
        if let Some(dns) = err.downcast_ref::<rustls::pki_types::InvalidDnsNameError>() {
            return Some(dns.to_string());
        }
        // io::Error::source() skips its immediate boxed payload.
        err = if let Some(io) = err.downcast_ref::<std::io::Error>() {
            io.get_ref()?
        } else {
            err.source()?
        };
    }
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
#[cfg(feature = "e2e-test-hooks")]
fn add_pem_certs_to_store(store: &mut RootCertStore, pem: &str) {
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
