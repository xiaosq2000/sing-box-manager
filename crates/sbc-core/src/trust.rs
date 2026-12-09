//! Cryptographic trust boundary (`ClientManifestV2` Ed25519 verification + SHA-256 checks),
//! credential-safe [`SubscriptionLink`] parsing, and shared-host detection.

use std::fmt;
use std::net::IpAddr;
use std::path::{Component, Path};

use sbm_crypto::{verify_manifest_b64, verify_sha256_hex};
use sbm_model::{
    ClientManifestV2, MANIFEST_VERSION, ManifestArtifact, is_valid_subscription_token,
    mask_subscription_url, redact_subscription_tokens,
};

use crate::storage::AuthMode;

/// Embedded Base64-encoded Ed25519 public keys trusted to sign `ClientManifestV2`.
///
/// New signing keys ship here before a release first signs with them.
pub const TRUSTED_PUBLIC_KEYS: &[&str] = &["eaDFZO3F8e1HG1pfCT03lKZts2R1fe9817b6qsyjCmw="];

/// Return the compile-time pinned public keys (plus an optional compile-time
/// `SBC_E2E_TRUSTED_PUBLIC_KEY` strictly when built with `--features e2e-test-hooks`).
pub fn trusted_public_keys() -> Vec<&'static str> {
    #[cfg(feature = "e2e-test-hooks")]
    {
        let mut keys = TRUSTED_PUBLIC_KEYS.to_vec();
        if let Some(extra) = option_env!("SBC_E2E_TRUSTED_PUBLIC_KEY")
            && !extra.is_empty()
        {
            keys.push(extra);
        }
        keys
    }
    #[cfg(not(feature = "e2e-test-hooks"))]
    {
        TRUSTED_PUBLIC_KEYS.to_vec()
    }
}

/// Verify `signature_b64` over raw `manifest_bytes` against `trusted_keys` and parse
/// [`ClientManifestV2`]. Rejects untrusted signatures, wrong schema versions, and
/// unsafe artifact paths.
pub fn verify_client_manifest_v2(
    manifest_bytes: &[u8],
    signature_b64: &str,
    trusted_keys: &[&str],
) -> Result<ClientManifestV2, String> {
    if !verify_manifest_b64(trusted_keys, manifest_bytes, signature_b64) {
        return Err("the download manifest is not signed by a trusted key".to_string());
    }
    let manifest: ClientManifestV2 = serde_json::from_slice(manifest_bytes)
        .map_err(|err| format!("parse signed download manifest: {err}"))?;
    if manifest.version != MANIFEST_VERSION {
        return Err(format!(
            "download manifest version {} is not supported; upgrade sbc",
            manifest.version
        ));
    }
    for art in &manifest.artifacts {
        if !is_safe_manifest_path(&art.path) {
            return Err(format!(
                "signed manifest contains unsafe artifact path: {:?}",
                art.path
            ));
        }
        if art.sha256.len() != 64 || !art.sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!(
                "signed manifest artifact {} has malformed sha256",
                art.path
            ));
        }
    }
    Ok(manifest)
}

/// Verify downloaded bytes strictly against a verified [`ManifestArtifact`].
pub fn verify_artifact_bytes(artifact: &ManifestArtifact, data: &[u8]) -> Result<(), String> {
    if (data.len() as u64) != artifact.size || !verify_sha256_hex(data, &artifact.sha256) {
        return Err(format!(
            "{} does not match the signed manifest",
            artifact.path
        ));
    }
    Ok(())
}

/// Validate a relative forward-slash path inside a signed manifest or archive.
pub fn is_safe_manifest_path(path: &str) -> bool {
    if path.is_empty() || path.contains('\\') || path.contains('\0') {
        return false;
    }
    let p = Path::new(path);
    !p.is_absolute() && p.components().all(|c| matches!(c, Component::Normal(_)))
}

/// Parsed subscriber link (`https://<host>/sub/<22-char-token>`).
///
/// The token is a bearer credential; `Debug` and `Display` always mask it.
#[derive(Clone, PartialEq, Eq)]
pub struct SubscriptionLink {
    origin: String,
    token: String,
}

impl SubscriptionLink {
    /// Parse `https://<host>[:port]/sub/<token>` (or `http://` strictly on loopback
    /// for local test fixtures), stripping BOM, surrounding whitespace, and trailing `/`.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let cleaned = raw.trim().trim_start_matches('\u{feff}').trim();
        let uri: http::Uri = cleaned
            .parse()
            .map_err(|_| "that is not a subscription link".to_string())?;

        let scheme = uri
            .scheme_str()
            .ok_or_else(|| "that is not a subscription link".to_string())?;
        let authority = uri
            .authority()
            .ok_or_else(|| "that is not a subscription link".to_string())?;
        if authority.as_str().contains('@') || uri.query().is_some() || cleaned.contains('#') {
            return Err("that is not a subscription link".to_string());
        }

        let host = authority.host();
        let allowed_scheme = match scheme {
            "https" => true,
            "http" => is_loopback_authority_host(host),
            _ => false,
        };
        if !allowed_scheme {
            return Err("that is not a subscription link".to_string());
        }

        let path = uri.path().trim_end_matches('/');
        let Some(token) = path.strip_prefix("/sub/") else {
            return Err("that is not a subscription link".to_string());
        };
        if !is_valid_subscription_token(token) {
            return Err("that is not a subscription link".to_string());
        }

        Ok(Self {
            origin: format!("{scheme}://{authority}"),
            token: token.to_string(),
        })
    }

    /// Full base subscription URL (`<origin>/sub/<token>`). Treat as a secret!
    pub fn base_url(&self) -> String {
        format!("{}/sub/{}", self.origin, self.token)
    }

    /// Masked subscription URL safe for terminal/UI output.
    pub fn masked(&self) -> String {
        mask_subscription_url(&self.base_url())
    }

    /// Endpoint for `EnvelopeV2` (`GET /sub/<token>?format=sbc-v2`).
    pub fn envelope_v2_url(&self) -> String {
        format!("{}?format=sbc-v2", self.base_url())
    }

    /// Endpoint for `UsageV2` (`GET /sub/<token>/usage`).
    pub fn usage_v2_url(&self) -> String {
        format!("{}/usage", self.base_url())
    }

    /// Endpoint for manifest-verified downloads (`GET /sub/<token>/files/<path>`).
    pub fn file_url(&self, rel_path: &str) -> Result<String, String> {
        if !is_safe_manifest_path(rel_path) {
            return Err(format!("unsafe file path: {rel_path:?}"));
        }
        Ok(format!("{}/files/{rel_path}", self.base_url()))
    }

    /// Scrub the bearer token from any error or log string.
    pub fn redact(&self, text: &str) -> String {
        redact_subscription_tokens(&text.replace(&self.token, "[token]"))
    }
}

impl fmt::Debug for SubscriptionLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.masked())
    }
}

impl fmt::Display for SubscriptionLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.masked())
    }
}

fn is_loopback_authority_host(host: &str) -> bool {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    if bare.eq_ignore_ascii_case("localhost") {
        return true;
    }
    bare.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Decide whether local proxy password authentication should be enabled.
pub fn should_enable_local_auth(mode: AuthMode, shared_host: bool) -> bool {
    match mode {
        AuthMode::On => true,
        AuthMode::Off => false,
        AuthMode::Auto => shared_host,
    }
}

const NOBODY_UID: u32 = 65534;

/// Detect whether this Unix host has other human login accounts (matching `internal/install/shared.go`).
pub fn is_shared_host() -> bool {
    #[cfg(unix)]
    {
        let least = if cfg!(target_os = "macos") { 501 } else { 1000 };
        let uid = current_uid();
        if let Ok(passwd) = std::fs::read_to_string("/etc/passwd")
            && has_other_login_account(&passwd, uid, least)
        {
            return true;
        }
        if let Ok(home) = std::env::var("HOME")
            && let Some(parent) = Path::new(&home).parent()
            && has_other_home_dir(parent, uid, least)
        {
            return true;
        }
        false
    }
    #[cfg(not(unix))]
    {
        false
    }
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn current_uid() -> u32 {
    // SAFETY: libc::getuid has no preconditions and always succeeds.
    unsafe { libc::getuid() }
}

/// Pure `/etc/passwd` parser checking for another interactive human login account.
pub fn has_other_login_account(passwd_text: &str, my_uid: u32, min_human_uid: u32) -> bool {
    for line in passwd_text.lines() {
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() < 7 {
            continue;
        }
        let Ok(uid) = fields[2].parse::<u32>() else {
            continue;
        };
        if uid == my_uid || uid < min_human_uid || uid == NOBODY_UID {
            continue;
        }
        let shell = fields[6].trim();
        if shell.ends_with("nologin") || shell.ends_with("/false") {
            continue;
        }
        return true;
    }
    false
}

#[cfg(unix)]
fn has_other_home_dir(parent: &Path, my_uid: u32, min_human_uid: u32) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Ok(entries) = std::fs::read_dir(parent) else {
        return false;
    };
    for entry in entries.flatten() {
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if !meta.is_dir() {
            continue;
        }
        let owner = meta.uid();
        if owner != my_uid && owner >= min_human_uid && owner != NOBODY_UID {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use sbm_crypto::{encode_key_b64, public_key_from_seed, sha256_hex, sign_manifest_b64};
    use sbm_model::ArtifactKind;

    use super::*;

    #[test]
    fn verifies_signed_client_manifest_v2_and_rejects_tampering() {
        let seed = [0x33u8; 32];
        let seed_b64 = encode_key_b64(&seed);
        let pub_b64 = encode_key_b64(&public_key_from_seed(&seed));

        let payload_bytes = b"binary-content";
        let manifest = ClientManifestV2 {
            version: MANIFEST_VERSION,
            build_id: "b1".to_string(),
            sbc_version: "2.0.0".to_string(),
            sing_box_version: "1.14.3".to_string(),
            minimum_sing_box_version: "1.14.0".to_string(),
            artifacts: vec![ManifestArtifact {
                kind: ArtifactKind::Sbc,
                platform: Some("linux-amd64".to_string()),
                tag: None,
                path: "sbc/linux-amd64/sbc".to_string(),
                size: payload_bytes.len() as u64,
                sha256: sha256_hex(payload_bytes),
            }],
        };
        let raw = serde_json::to_vec(&manifest).unwrap();
        let sig = sign_manifest_b64(&seed_b64, &raw).unwrap();

        let verified = verify_client_manifest_v2(&raw, &sig, &[pub_b64.as_str()]).unwrap();
        assert_eq!(verified, manifest);
        assert!(verify_artifact_bytes(&verified.artifacts[0], payload_bytes).is_ok());
        assert!(verify_artifact_bytes(&verified.artifacts[0], b"tampered").is_err());

        // Wrong key must fail.
        assert!(verify_client_manifest_v2(&raw, &sig, TRUSTED_PUBLIC_KEYS).is_err());
    }

    #[test]
    fn parses_and_redacts_subscription_links() {
        let link = SubscriptionLink::parse(
            "\u{feff} https://vpn.example.com/sub/Gs7Ne0JyRFlItsrdAAky8w/ ",
        )
        .unwrap();
        assert_eq!(
            link.envelope_v2_url(),
            "https://vpn.example.com/sub/Gs7Ne0JyRFlItsrdAAky8w?format=sbc-v2"
        );
        assert_eq!(
            link.usage_v2_url(),
            "https://vpn.example.com/sub/Gs7Ne0JyRFlItsrdAAky8w/usage"
        );
        assert!(!format!("{link:?}").contains("Gs7Ne0JyRFlItsrdAAky8w"));
        assert!(!format!("{link}").contains("Gs7Ne0JyRFlItsrdAAky8w"));
        assert_eq!(
            link.redact("failed fetching Gs7Ne0JyRFlItsrdAAky8w"),
            "failed fetching [token]"
        );

        // Plain HTTP allowed only on loopback.
        assert!(
            SubscriptionLink::parse("http://127.0.0.1:8080/sub/Gs7Ne0JyRFlItsrdAAky8w").is_ok()
        );
        assert!(
            SubscriptionLink::parse("http://vpn.example.com/sub/Gs7Ne0JyRFlItsrdAAky8w").is_err()
        );
        assert!(SubscriptionLink::parse("https://vpn.example.com/sub/short").is_err());
        assert!(link.file_url("../etc/passwd").is_err());
    }

    #[test]
    fn detects_shared_host_accounts_accurately() {
        let passwd = "\
root:x:0:0:root:/root:/bin/bash
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
alice:x:1000:1000::/users/alice:/bin/zsh
svc:x:1001:1001::/var/lib/svc:/usr/sbin/nologin
";
        assert!(!has_other_login_account(passwd, 1000, 1000));
        let shared = format!("{passwd}bob:x:1002:1002::/users/bob:/bin/bash\n");
        assert!(has_other_login_account(&shared, 1000, 1000));
    }

    #[test]
    fn default_build_trusts_only_embedded_keys() {
        #[cfg(not(feature = "e2e-test-hooks"))]
        assert_eq!(trusted_public_keys(), TRUSTED_PUBLIC_KEYS);
    }
}
