//! Client core runtime for `sbc 2.0` (M0 cross-build verification payload).

use std::sync::Arc;

use rustls::{ClientConfig, RootCertStore};
use tokio_rustls::TlsConnector;

/// Summary returned by the M0 runtime self-check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct M0ProbeSummary {
    /// Number of embedded Mozilla root certificates loaded into `rustls`.
    pub root_cert_count: usize,
    /// Whether an in-process Ed25519 sign/verify round-trip passed.
    pub ed25519_ok: bool,
    /// Whether the platform FFI smoke probe succeeded (`windows-sys` on Windows).
    pub platform_ffi_ok: bool,
}

/// Construct a `tokio-rustls` connector backed by the `ring` crypto provider and
/// `webpki-roots`.
pub fn build_tls_connector() -> Result<(TlsConnector, usize), String> {
    // rustls 0.23 deprecates ring only for lacking PQ key exchange; we evaluate
    // ring in M0 specifically to avoid aws-lc-rs's heavier CMake/NASM build chain.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let root_count = roots.len();

    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| format!("configure TLS versions: {err}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();

    Ok((TlsConnector::from(Arc::new(config)), root_count))
}

/// Exercise every M0 cross-build dependency so LTO cannot strip C/ASM or OS imports.
pub fn m0_self_check() -> Result<M0ProbeSummary, String> {
    let (_connector, root_cert_count) = build_tls_connector()?;
    if root_cert_count == 0 {
        return Err("webpki-roots returned zero certificates".to_string());
    }

    let seed = [0x11u8; 32];
    let pubkey = sbm_crypto::public_key_from_seed(&seed);
    let digest = sbm_crypto::sha256_hex(b"m0-cross-build-gate");
    let sig = sbm_crypto::sign_ed25519(&seed, digest.as_bytes());
    let ed25519_ok = sbm_crypto::verify_ed25519(&pubkey, digest.as_bytes(), &sig);
    if !ed25519_ok {
        return Err("Ed25519 self-check failed".to_string());
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .map_err(|err| format!("build tokio runtime: {err}"))?;
    let async_ok =
        rt.block_on(async { sbm_config::ENVELOPE_VERSION == sbm_model::ENVELOPE_VERSION });
    if !async_ok {
        return Err("protocol version mismatch".to_string());
    }

    let platform_ffi_ok = platform_ffi_probe();
    if !platform_ffi_ok {
        return Err("platform FFI probe failed".to_string());
    }

    Ok(M0ProbeSummary {
        root_cert_count,
        ed25519_ok,
        platform_ffi_ok,
    })
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn platform_ffi_probe() -> bool {
    // SAFETY: GetCurrentProcess returns a pseudo-handle and has no preconditions.
    let handle = unsafe { windows_sys::Win32::System::Threading::GetCurrentProcess() };
    !handle.is_null()
}

#[cfg(not(windows))]
fn platform_ffi_probe() -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn m0_self_check_succeeds() {
        let summary = m0_self_check().expect("m0 self check");
        assert!(summary.root_cert_count > 50);
        assert!(summary.ed25519_ok);
        assert!(summary.platform_ffi_ok);
    }
}
