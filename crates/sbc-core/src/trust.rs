//! Cryptographic trust boundary (`ClientManifest` Ed25519 verification + SHA-256 checks),
//! credential-safe [`SubscriptionLink`] parsing, and shared-host detection.

use std::fmt;

#[cfg(unix)]
use std::path::Path;

use sbm_crypto::{verify_manifest_b64, verify_sha256_hex};
use sbm_model::{
    ClientManifest, MANIFEST_VERSION, ManifestArtifact, is_valid_subscription_token,
    mask_subscription_url, redact_subscription_tokens,
};

use crate::model::ArtifactCatalog;
use crate::storage::AuthMode;

/// Embedded Base64-encoded Ed25519 public keys trusted to sign `ClientManifest`.
///
/// New signing keys ship here before a release first signs with them.
pub const TRUSTED_PUBLIC_KEYS: &[&str] = sbm_crypto::TRUSTED_MANIFEST_PUBLIC_KEYS;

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
/// [`ClientManifest`]. Rejects untrusted signatures, wrong schema versions, and
/// unsafe artifact paths.
pub fn verify_client_manifest(
    manifest_bytes: &[u8],
    signature_b64: &str,
    trusted_keys: &[&str],
) -> Result<ArtifactCatalog, String> {
    if !verify_manifest_b64(trusted_keys, manifest_bytes, signature_b64) {
        return Err("the download manifest is not signed by a trusted key".to_string());
    }
    let manifest: ClientManifest = serde_json::from_slice(manifest_bytes)
        .map_err(|err| format!("parse signed download manifest: {err}"))?;
    if manifest.version != MANIFEST_VERSION {
        return Err(format!(
            "download manifest version {} is not supported; upgrade sbc",
            manifest.version
        ));
    }
    let mut paths = std::collections::BTreeSet::new();
    for art in &manifest.artifacts {
        if !paths.insert(art.path.to_ascii_lowercase()) {
            return Err(format!("duplicate signed artifact path: {}", art.path));
        }
        if !is_safe_manifest_path(&art.path) {
            return Err(format!(
                "signed manifest contains unsafe artifact path: {:?}",
                art.path
            ));
        }
        if art.size == 0 {
            return Err(format!("signed manifest artifact {} is empty", art.path));
        }
        if art.sha256.len() != 64 || !art.sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!(
                "signed manifest artifact {} has malformed sha256",
                art.path
            ));
        }
    }
    ArtifactCatalog::from_verified(manifest)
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
    path.split('/').all(|part| {
        !part.is_empty()
            && !part.starts_with('.')
            && !part.ends_with('.')
            && part
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"._+-".contains(&c))
    })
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

    /// Non-bearer identity used to bind cached responses to one credential.
    pub fn link_id(&self) -> String {
        sbm_crypto::sha256_hex(self.base_url().as_bytes())
    }

    /// Masked subscription URL safe for terminal/UI output.
    pub fn masked(&self) -> String {
        mask_subscription_url(&self.base_url())
    }

    /// Endpoint for `Envelope` (`GET /sub/<token>?format=sbc`).
    pub fn envelope_url(&self) -> String {
        format!("{}?format=sbc", self.base_url())
    }

    /// Endpoint for `Usage` (`GET /sub/<token>/usage`).
    pub fn usage_url(&self) -> String {
        format!("{}/usage", self.base_url())
    }

    pub fn quota_url(&self) -> String {
        format!("{}/quota", self.base_url())
    }

    /// Endpoint for manifest-verified downloads (`GET /sub/<token>/files/<path>`).
    pub fn file_url(&self, rel_path: &str) -> Result<String, String> {
        if !is_safe_manifest_path(rel_path) {
            return Err(format!("unsafe file path: {rel_path:?}"));
        }
        Ok(format!("{}/files/{rel_path}", self.base_url()))
    }

    /// A portal must not reflect the bearer credential into state (even via an ETag
    /// or an escaped JSON string). Check the representation that would be persisted.
    pub(crate) fn check_cacheable(&self, payload: &impl serde::Serialize) -> Result<(), String> {
        let text =
            serde_json::to_string(payload).map_err(|e| format!("serialize portal data: {e}"))?;
        if text.contains(&self.token)
            || text.split("/sub/").skip(1).any(|s| {
                s.get(..sbm_model::SUBSCRIPTION_TOKEN_LEN)
                    .is_some_and(is_valid_subscription_token)
            })
        {
            return Err("refusing to cache a subscription credential".into());
        }
        Ok(())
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
    sbm_model::is_loopback_host(host)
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
    fn verifies_signed_client_manifest_and_rejects_tampering() {
        let seed = [0x33u8; 32];
        let seed_b64 = encode_key_b64(&seed);
        let pub_b64 = encode_key_b64(&public_key_from_seed(&seed));

        let payload_bytes = b"binary-content";
        let manifest = ClientManifest {
            version: MANIFEST_VERSION,
            build_id: "b1".to_string(),
            sbc_version: "1.0.0".to_string(),
            sing_box_version: "1.14.3".to_string(),
            minimum_sing_box_version: "1.14.0".to_string(),
            artifacts: vec![ManifestArtifact {
                kind: ArtifactKind::Sbc,
                platform: Some("linux-amd64".to_string()),
                tag: None,
                path: "sbc/linux-amd64/sbc.tar.gz".to_string(),
                size: payload_bytes.len() as u64,
                sha256: sha256_hex(payload_bytes),
            }],
        };
        let raw = serde_json::to_vec(&manifest).unwrap();
        let sig = sign_manifest_b64(&seed_b64, &raw).unwrap();

        let verified = verify_client_manifest(&raw, &sig, &[pub_b64.as_str()]).unwrap();
        let artifact = verified.sbc_archive("linux-amd64").unwrap();
        assert_eq!(artifact, &manifest.artifacts[0]);
        assert!(verified.sbc_archive("linux-arm64").is_none());
        assert!(verify_artifact_bytes(artifact, payload_bytes).is_ok());
        assert!(verify_artifact_bytes(artifact, b"tampered").is_err());
        let mut other = manifest;
        other.version = 1;
        let old = serde_json::to_vec(&other).unwrap();
        let signature = sign_manifest_b64(&seed_b64, &old).unwrap();
        assert!(
            verify_client_manifest(&old, &signature, &[&pub_b64])
                .unwrap_err()
                .contains("download manifest version 1 is not supported")
        );
        other.version = MANIFEST_VERSION;
        other.build_id = "b2".into();
        let different = serde_json::to_vec(&other).unwrap();
        assert!(verify_client_manifest(&different, &sig, &[&pub_b64]).is_err());

        let mut duplicate = other.artifacts[0].clone();
        duplicate.path = "sbc/other/sbc".into();
        other.artifacts.push(duplicate);
        let bytes = serde_json::to_vec(&other).unwrap();
        let duplicate_sig = sign_manifest_b64(&seed_b64, &bytes).unwrap();
        assert!(
            verify_client_manifest(&bytes, &duplicate_sig, &[&pub_b64])
                .unwrap_err()
                .contains("duplicate")
        );

        // Wrong key must fail.
        assert!(verify_client_manifest(&raw, &sig, TRUSTED_PUBLIC_KEYS).is_err());
    }

    #[test]
    fn only_unambiguous_signed_rule_roles_are_usable() {
        let seed = [0x42; 32];
        let public = encode_key_b64(&public_key_from_seed(&seed));
        let manifest = ClientManifest {
            version: MANIFEST_VERSION,
            build_id: "fixture".into(),
            sbc_version: "0.7.0".into(),
            sing_box_version: "1.14.3".into(),
            minimum_sing_box_version: "1.14.0".into(),
            artifacts: sbm_config::REQUIRED_CLIENT_RULE_TAGS
                .into_iter()
                .enumerate()
                .map(|(i, tag)| ManifestArtifact {
                    kind: ArtifactKind::RuleSet,
                    platform: None,
                    tag: Some(tag.into()),
                    path: format!("rules/role{i}.srs"),
                    size: 1,
                    sha256: sha256_hex(&[i as u8]),
                })
                .collect(),
        };
        let resolve = |m: &ClientManifest| {
            let bytes = serde_json::to_vec(m).unwrap();
            let sig = sign_manifest_b64(&encode_key_b64(&seed), &bytes).unwrap();
            verify_client_manifest(&bytes, &sig, &[&public])?.resolve_required_rules()
        };
        let roles = resolve(&manifest).unwrap();
        assert_eq!(roles.len(), 7);
        assert_eq!(roles[sbm_config::GFWLIST_TAG].path, "rules/role3.srs");
        for i in 0..7 {
            let mut bad = manifest.clone();
            bad.artifacts.remove(i);
            assert!(resolve(&bad).is_err());
        }
        let mut bad = manifest.clone();
        let mut extra = bad.artifacts[0].clone();
        extra.path = "rules/other.srs".into();
        bad.artifacts.push(extra);
        assert!(resolve(&bad).is_err());
        bad.artifacts[7].tag = Some("adguard-dns-filter".into());
        assert!(resolve(&bad).is_err());
        bad.artifacts[7].tag = Some("other".into());
        for path in [
            "rules/ROLE0.srs",
            "rules/../x.srs",
            "rules//x.srs",
            "rules/a%2Fb.srs",
            "rules/x.srs?foo",
            "C:/x.srs",
        ] {
            bad.artifacts[7].path = path.into();
            assert!(resolve(&bad).is_err(), "{path}");
        }
        let mut bad = manifest;
        bad.artifacts[0].sha256 = "g".repeat(64);
        assert!(resolve(&bad).is_err());
        bad.artifacts[0].sha256 = sha256_hex(b"x");
        bad.artifacts[0].tag = None;
        assert!(resolve(&bad).is_err());
    }

    #[test]
    fn parses_and_redacts_subscription_links() {
        let link = SubscriptionLink::parse(
            "\u{feff} https://vpn.example.com/sub/Gs7Ne0JyRFlItsrdAAky8w/ ",
        )
        .unwrap();
        assert_eq!(
            link.envelope_url(),
            "https://vpn.example.com/sub/Gs7Ne0JyRFlItsrdAAky8w?format=sbc"
        );
        assert_eq!(
            link.usage_url(),
            "https://vpn.example.com/sub/Gs7Ne0JyRFlItsrdAAky8w/usage"
        );
        assert_eq!(
            link.quota_url(),
            "https://vpn.example.com/sub/Gs7Ne0JyRFlItsrdAAky8w/quota"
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
        assert!(link.check_cacheable(&link.base_url()).is_err());
        assert!(link.check_cacheable(&"Gs7Ne0JyRFlItsrdAAky8w").is_err());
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
