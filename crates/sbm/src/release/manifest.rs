use super::{LATEST_RELEASE_SYMLINK, RELEASE_DIR_PREFIX, RELEASE_MANIFEST_VERSION, is_sha256_hex};
#[cfg(not(unix))]
use super::{REGULAR_ARCHIVE_MODE, write_file_with_mode};
use sbm_crypto::sha256_hex;
use sbm_model::{
    ClientManifest, MANIFEST_VERSION as CLIENT_MANIFEST_VERSION, ManifestArtifact,
    minimum_sing_box_version,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::Path;

/// One member inside the top-level release `manifest.json`.
///
/// Field declaration order is strictly ASCII-alphabetical to match Python
/// `json.dumps(..., sort_keys=True, separators=(",", ":"))` byte-for-byte.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestMember {
    pub arcname: String,
    pub mode: u32,
    pub sha256: String,
    pub size: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub src: String,
}

/// Canonical payload hashed to derive `release_id` (fields in exact ASCII alphabetical order).
#[derive(Debug, Clone, Serialize)]
struct ReleaseManifestPayload<'a> {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    client_members: &'a Vec<ManifestMember>,
    manifest_version: u32,
    payload_digests: &'a Vec<String>,
    server_members: &'a Vec<ManifestMember>,
    upstream_version: &'a str,
}

/// Top-level release manifest (`releases/rel-<id[:12]>/manifest.json`).
///
/// Optional descriptive build metadata (`sbm_version`, `client_build_id`) sits outside
/// `ReleaseManifestPayload` so content-addressed `release_id` remains strictly deterministic.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseManifest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_build_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub client_members: Vec<ManifestMember>,
    pub manifest_version: u32,
    #[serde(default)]
    pub payload_digests: Vec<String>,
    pub release_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sbm_version: Option<String>,
    #[serde(default)]
    pub server_members: Vec<ManifestMember>,
    pub upstream_version: String,
}

impl ReleaseManifest {
    /// Construct a deterministic release manifest and compute its canonical SHA-256 `release_id`.
    pub fn build(
        upstream_version: String,
        mut server_members: Vec<ManifestMember>,
        mut client_members: Vec<ManifestMember>,
        mut payload_digests: Vec<String>,
    ) -> Result<Self, String> {
        server_members.sort_by(|a, b| a.arcname.cmp(&b.arcname));
        client_members.sort_by(|a, b| a.arcname.cmp(&b.arcname));
        payload_digests.sort();
        payload_digests.dedup();
        validate_member_list("server_members", &server_members)?;
        validate_member_list("client_members", &client_members)?;
        for d in &payload_digests {
            if !is_sha256_hex(d) {
                return Err(format!("invalid payload digest: {d:?}"));
            }
        }
        let payload = ReleaseManifestPayload {
            client_members: &client_members,
            manifest_version: RELEASE_MANIFEST_VERSION,
            payload_digests: &payload_digests,
            server_members: &server_members,
            upstream_version: &upstream_version,
        };
        let canonical = serde_json::to_vec(&payload)
            .map_err(|err| format!("serialize canonical release manifest: {err}"))?;
        let release_id = sha256_hex(&canonical);
        Ok(Self {
            client_build_id: None,
            client_members,
            manifest_version: RELEASE_MANIFEST_VERSION,
            payload_digests,
            release_id,
            sbm_version: None,
            server_members,
            upstream_version,
        })
    }

    /// Attach optional descriptive build metadata (`sbm_version`, `client_build_id`).
    pub fn with_metadata(
        mut self,
        sbm_version: Option<String>,
        client_build_id: Option<String>,
    ) -> Self {
        self.sbm_version = sbm_version;
        self.client_build_id = client_build_id;
        self
    }

    /// Format pretty sorted JSON with trailing newline.
    pub fn to_pretty_json(&self) -> Result<String, String> {
        let mut map = serde_json::Map::new();
        if let Some(ref cid) = self.client_build_id {
            map.insert("client_build_id".to_string(), Value::String(cid.clone()));
        }
        if !self.client_members.is_empty() {
            map.insert(
                "client_members".to_string(),
                serde_json::to_value(&self.client_members).map_err(|e| e.to_string())?,
            );
        }
        map.insert(
            "manifest_version".to_string(),
            Value::Number(self.manifest_version.into()),
        );
        map.insert(
            "payload_digests".to_string(),
            serde_json::to_value(&self.payload_digests).map_err(|e| e.to_string())?,
        );
        map.insert(
            "release_id".to_string(),
            Value::String(self.release_id.clone()),
        );
        if let Some(ref ver) = self.sbm_version {
            map.insert("sbm_version".to_string(), Value::String(ver.clone()));
        }
        map.insert(
            "server_members".to_string(),
            serde_json::to_value(&self.server_members).map_err(|e| e.to_string())?,
        );
        map.insert(
            "upstream_version".to_string(),
            Value::String(self.upstream_version.clone()),
        );
        let pretty = serde_json::to_string_pretty(&Value::Object(map))
            .map_err(|err| format!("format manifest.json: {err}"))?;
        Ok(format!("{pretty}\n"))
    }

    /// Parse and cryptographically verify a `manifest.json` file (fail-closed).
    pub fn load_and_verify(path: &Path) -> Result<Self, String> {
        let raw = fs::read_to_string(path)
            .map_err(|err| format!("read manifest {}: {err}", path.display()))?;
        Self::parse_and_verify(&raw)
    }

    /// Parse and verify raw `manifest.json` text against its embedded `release_id`.
    pub fn parse_and_verify(raw: &str) -> Result<Self, String> {
        let value: Value =
            serde_json::from_str(raw).map_err(|err| format!("parse manifest.json: {err}"))?;
        let obj = value
            .as_object()
            .ok_or_else(|| "manifest.json must be a JSON object".to_string())?;
        let version_u64 = obj
            .get("manifest_version")
            .and_then(Value::as_u64)
            .ok_or_else(|| "manifest_version must be an integer".to_string())?;
        if version_u64 != u64::from(RELEASE_MANIFEST_VERSION) {
            return Err(format!("unsupported manifest_version: {version_u64}"));
        }
        let version = RELEASE_MANIFEST_VERSION;
        let recorded_id = obj
            .get("release_id")
            .and_then(Value::as_str)
            .ok_or_else(|| "manifest missing string release_id".to_string())?;
        if !is_sha256_hex(recorded_id) {
            return Err(format!("invalid release_id: {recorded_id:?}"));
        }
        let upstream_version = obj
            .get("upstream_version")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "manifest missing upstream_version".to_string())?
            .to_string();

        let mut payload_digests: Vec<String> = match obj.get("payload_digests") {
            Some(v) => serde_json::from_value(v.clone())
                .map_err(|err| format!("invalid payload_digests: {err}"))?,
            None => Vec::new(),
        };
        for d in &payload_digests {
            if !is_sha256_hex(d) {
                return Err(format!("invalid payload digest in manifest: {d:?}"));
            }
        }
        let mut server_members: Vec<ManifestMember> = match obj.get("server_members") {
            Some(v) => serde_json::from_value(v.clone())
                .map_err(|err| format!("invalid server_members: {err}"))?,
            None => Vec::new(),
        };
        let mut client_members: Vec<ManifestMember> = match obj.get("client_members") {
            Some(v) => serde_json::from_value(v.clone())
                .map_err(|err| format!("invalid client_members: {err}"))?,
            None => Vec::new(),
        };
        validate_member_list("server_members", &server_members)?;
        validate_member_list("client_members", &client_members)?;

        server_members.sort_by(|a, b| a.arcname.cmp(&b.arcname));
        client_members.sort_by(|a, b| a.arcname.cmp(&b.arcname));
        payload_digests.sort();
        payload_digests.dedup();
        let payload = ReleaseManifestPayload {
            client_members: &client_members,
            manifest_version: RELEASE_MANIFEST_VERSION,
            payload_digests: &payload_digests,
            server_members: &server_members,
            upstream_version: &upstream_version,
        };
        let canonical_val =
            serde_json::to_value(&payload).map_err(|err| format!("canonical payload: {err}"))?;
        let computed_id = sha256_hex(&canonical_json_bytes(&canonical_val)?);
        if computed_id != recorded_id {
            return Err(format!(
                "manifest release_id mismatch: recorded {recorded_id}, computed {computed_id}"
            ));
        }

        let sbm_version = obj
            .get("sbm_version")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let client_build_id = obj
            .get("client_build_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        Ok(Self {
            client_build_id,
            client_members,
            manifest_version: version,
            payload_digests,
            release_id: recorded_id.to_string(),
            sbm_version,
            server_members,
            upstream_version,
        })
    }
}

fn validate_member_list(label: &str, members: &[ManifestMember]) -> Result<(), String> {
    let mut seen = BTreeSet::new();
    for m in members {
        if m.arcname.trim().is_empty() {
            return Err(format!("{label} contains empty arcname"));
        }
        if label == "server_members"
            && (m.arcname == "config.json" || m.src.ends_with("/config.json"))
        {
            return Err(
                "server_members must never package plaintext server/config.json".to_string(),
            );
        }
        if !seen.insert(m.arcname.as_str()) {
            return Err(format!(
                "{label} contains duplicate arcname {:?}",
                m.arcname
            ));
        }
        if !is_sha256_hex(&m.sha256) {
            return Err(format!("{label} entry {:?} has invalid sha256", m.arcname));
        }
    }
    Ok(())
}

/// Canonical recursively sorted compact UTF-8 JSON bytes.
fn canonical_json_bytes(value: &Value) -> Result<Vec<u8>, String> {
    fn sort_value(v: &Value) -> Value {
        match v {
            Value::Object(map) => {
                let sorted: BTreeMap<&String, Value> =
                    map.iter().map(|(k, val)| (k, sort_value(val))).collect();
                let mut out = serde_json::Map::new();
                for (k, val) in sorted {
                    out.insert(k.clone(), val);
                }
                Value::Object(out)
            }
            Value::Array(arr) => Value::Array(arr.iter().map(sort_value).collect()),
            other => other.clone(),
        }
    }
    serde_json::to_vec(&sort_value(value)).map_err(|err| format!("canonical JSON: {err}"))
}

/// Validate a safe single-component release directory name (`rel-<hex>`).
pub fn validate_release_dir_name(name: &str) -> Result<(), String> {
    if !name.starts_with(RELEASE_DIR_PREFIX)
        || name.len() <= RELEASE_DIR_PREFIX.len()
        || name.contains('/')
        || name.contains('\\')
        || name.contains("..")
        || !name[RELEASE_DIR_PREFIX.len()..]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(format!("invalid release_dir_name: {name:?}"));
    }
    Ok(())
}

/// Acquire an exclusive advisory file lock on `<releases_root>/.release.lock` to serialize
/// release publication and garbage collection.
pub fn acquire_release_lock(releases_root: &Path) -> Result<File, String> {
    fs::create_dir_all(releases_root)
        .map_err(|err| format!("create releases dir {}: {err}", releases_root.display()))?;
    let lock_path = releases_root.join(".release.lock");
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&lock_path)
        .map_err(|err| format!("open release lock {}: {err}", lock_path.display()))?;
    file.lock()
        .map_err(|err| format!("acquire release lock {}: {err}", lock_path.display()))?;
    Ok(file)
}

/// Atomically update `<releases_root>/latest -> <release_dir_name>`.
pub fn update_latest_release_symlink(
    releases_root: &Path,
    release_dir_name: &str,
) -> Result<(), String> {
    validate_release_dir_name(release_dir_name)?;
    let link_path = releases_root.join(LATEST_RELEASE_SYMLINK);
    #[cfg(unix)]
    {
        let tmp_link = releases_root.join(format!(
            ".{LATEST_RELEASE_SYMLINK}.tmp.{}",
            std::process::id()
        ));
        let _ = fs::remove_file(&tmp_link);
        std::os::unix::fs::symlink(release_dir_name, &tmp_link)
            .map_err(|err| format!("create temp latest symlink {}: {err}", tmp_link.display()))?;
        fs::rename(&tmp_link, &link_path).map_err(|err| {
            let _ = fs::remove_file(&tmp_link);
            format!("update latest symlink {}: {err}", link_path.display())
        })
    }
    #[cfg(not(unix))]
    {
        write_file_with_mode(
            &link_path,
            format!("{release_dir_name}\n").as_bytes(),
            REGULAR_ARCHIVE_MODE,
        )
    }
}

/// Resolve the `rel-<id[:12]>` directory name referenced by `<releases_root>/latest` (if present).
pub fn resolve_latest_release_dir_name(releases_root: &Path) -> Result<Option<String>, String> {
    let link_path = releases_root.join(LATEST_RELEASE_SYMLINK);
    match fs::symlink_metadata(&link_path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            let target = fs::read_link(&link_path)
                .map_err(|err| format!("read {}: {err}", link_path.display()))?;
            let name = target
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(|| format!("invalid latest symlink target: {}", target.display()))?
                .to_string();
            validate_release_dir_name(&name)?;
            Ok(Some(name))
        }
        Ok(meta) if meta.is_file() => {
            let text = fs::read_to_string(&link_path)
                .map_err(|err| format!("read {}: {err}", link_path.display()))?;
            let name = text.trim().to_string();
            validate_release_dir_name(&name)?;
            Ok(Some(name))
        }
        Ok(_) => Err(format!(
            "{} is neither a symlink nor a regular pointer file",
            link_path.display()
        )),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(format!("inspect {}: {err}", link_path.display())),
    }
}

/// Assemble deterministic `ClientManifest` JSON bytes matching `sbm-model::ClientManifest`.
pub fn build_client_manifest_json(
    artifacts: &[ManifestArtifact],
    sbc_version: &str,
    sing_box_version: &str,
) -> Result<Vec<u8>, String> {
    let mut ordered: Vec<ManifestArtifact> = artifacts.to_vec();
    ordered.sort_by(|a, b| a.path.cmp(&b.path));
    let min_sb = minimum_sing_box_version(sing_box_version)?;

    let mut build_id_obj = serde_json::Map::new();
    build_id_obj.insert(
        "artifacts".to_string(),
        serde_json::to_value(&ordered).map_err(|e| e.to_string())?,
    );
    build_id_obj.insert("sbc".to_string(), Value::String(sbc_version.to_string()));
    build_id_obj.insert(
        "sing_box".to_string(),
        Value::String(sing_box_version.to_string()),
    );
    let build_id_canonical = canonical_json_bytes(&Value::Object(build_id_obj))?;
    let build_id = sha256_hex(&build_id_canonical)[..16].to_string();

    let manifest = ClientManifest {
        version: CLIENT_MANIFEST_VERSION,
        build_id,
        sbc_version: sbc_version.to_string(),
        sing_box_version: sing_box_version.to_string(),
        minimum_sing_box_version: min_sb,
        artifacts: ordered,
    };
    let sorted = sort_json_value(&serde_json::to_value(&manifest).map_err(|e| e.to_string())?);
    let mut text = serde_json::to_string_pretty(&sorted)
        .map_err(|e| format!("serialize ClientManifest: {e}"))?;
    text.push('\n');
    Ok(text.into_bytes())
}

fn sort_json_value(v: &Value) -> Value {
    match v {
        Value::Object(map) => {
            let sorted: BTreeMap<&String, Value> = map
                .iter()
                .map(|(k, val)| (k, sort_json_value(val)))
                .collect();
            let mut out = serde_json::Map::new();
            for (k, val) in sorted {
                out.insert(k.clone(), val);
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(sort_json_value).collect()),
        other => other.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::release::{EXECUTABLE_ARCHIVE_MODE, REGULAR_ARCHIVE_MODE};
    use sbm_crypto::sign_manifest_b64;
    use sbm_model::ArtifactKind;
    #[test]
    fn release_manifest_id_is_deterministic_and_omits_empty_client_members() {
        let m1 = ReleaseManifest::build(
            "1.14.3".to_string(),
            vec![ManifestMember {
                arcname: "sbm".to_string(),
                mode: EXECUTABLE_ARCHIVE_MODE,
                sha256: "a".repeat(64),
                size: 42,
                src: "server/sbm".to_string(),
            }],
            Vec::new(),
            vec!["b".repeat(64)],
        )
        .unwrap();
        let pretty = m1.to_pretty_json().unwrap();
        assert!(!pretty.contains("client_members"));
        let verified = ReleaseManifest::parse_and_verify(&pretty).unwrap();
        assert_eq!(verified, m1);

        // Packaging server/config.json is explicitly rejected!
        assert!(
            ReleaseManifest::build(
                "1.14.3".to_string(),
                vec![ManifestMember {
                    arcname: "config.json".to_string(),
                    mode: REGULAR_ARCHIVE_MODE,
                    sha256: "a".repeat(64),
                    size: 42,
                    src: "server/config.json".to_string(),
                }],
                Vec::new(),
                vec!["b".repeat(64)],
            )
            .is_err()
        );

        // Tampering with release_id or any field fails closed.
        let tampered = pretty.replace("1.14.3", "1.14.4");
        assert!(ReleaseManifest::parse_and_verify(&tampered).is_err());
    }

    #[test]
    fn signed_client_and_release_manifest_wire_bytes_are_stable() {
        const CLIENT: &[u8] = br#"{
  "artifacts": [
    {
      "kind": "rule-set",
      "path": "rules/test.srs",
      "sha256": "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
      "size": 7,
      "tag": "test"
    },
    {
      "kind": "sbc",
      "path": "sbc/linux-amd64/sbc.tar.gz",
      "platform": "linux-amd64",
      "sha256": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
      "size": 1234
    }
  ],
  "build_id": "c31eef26df254be3",
  "minimum_sing_box_version": "1.14.0",
  "sbc_version": "1.0.0+0123456789ab",
  "sing_box_version": "1.14.3",
  "version": 2
}
"#;
        const RELEASE: &[u8] = br#"{
  "client_build_id": "c31eef26df254be3",
  "client_members": [
    {
      "arcname": "manifest.json",
      "mode": 420,
      "sha256": "b141e0f60e044e23832cf54d0be1b19c6044a18f9afb7e4c5ad2b02a46ec3981",
      "size": 591,
      "src": "client/manifest.json"
    }
  ],
  "manifest_version": 1,
  "payload_digests": [
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
  ],
  "release_id": "87e9f7763bdef7c5579341e380644a888d5d9e5a3d5f78a45929e594270c58bb",
  "sbm_version": "1.0.0+0123456789ab",
  "server_members": [
    {
      "arcname": "sbm",
      "mode": 493,
      "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "size": 42,
      "src": "server/sbm"
    }
  ],
  "upstream_version": "1.14.3"
}
"#;
        let artifacts = [
            ManifestArtifact {
                kind: ArtifactKind::Sbc,
                platform: Some("linux-amd64".into()),
                tag: None,
                path: "sbc/linux-amd64/sbc.tar.gz".into(),
                size: 1234,
                sha256: "c".repeat(64),
            },
            ManifestArtifact {
                kind: ArtifactKind::RuleSet,
                platform: None,
                tag: Some("test".into()),
                path: "rules/test.srs".into(),
                size: 7,
                sha256: "d".repeat(64),
            },
        ];
        let raw = build_client_manifest_json(&artifacts, "1.0.0+0123456789ab", "1.14.3").unwrap();
        assert_eq!(raw, CLIENT);
        let seed = [0x11; 32];
        let public = sbm_crypto::encode_key_b64(&sbm_crypto::public_key_from_seed(&seed));
        let signature = sign_manifest_b64(&sbm_crypto::encode_key_b64(&seed), &raw).unwrap();
        assert!(sbm_crypto::verify_manifest_b64(
            &[public.as_str()],
            CLIENT,
            &signature
        ));

        let client: ClientManifest = serde_json::from_slice(&raw).unwrap();
        let release = ReleaseManifest::build(
            client.sing_box_version,
            vec![ManifestMember {
                arcname: "sbm".into(),
                mode: EXECUTABLE_ARCHIVE_MODE,
                sha256: "a".repeat(64),
                size: 42,
                src: "server/sbm".into(),
            }],
            vec![ManifestMember {
                arcname: "manifest.json".into(),
                mode: REGULAR_ARCHIVE_MODE,
                sha256: sha256_hex(&raw),
                size: raw.len() as u64,
                src: "client/manifest.json".into(),
            }],
            vec!["b".repeat(64), "a".repeat(64), "b".repeat(64)],
        )
        .unwrap()
        .with_metadata(Some(client.sbc_version), Some(client.build_id));
        assert_eq!(release.to_pretty_json().unwrap().as_bytes(), RELEASE);
        assert_eq!(
            ReleaseManifest::parse_and_verify(std::str::from_utf8(RELEASE).unwrap()).unwrap(),
            release
        );
    }

    #[test]
    fn client_manifest_build_id_and_signature_verify_cleanly() {
        let seed = [0x11u8; 32];
        let seed_b64 = sbm_crypto::encode_key_b64(&seed);
        let pub_b64 = sbm_crypto::encode_key_b64(&sbm_crypto::public_key_from_seed(&seed));
        let art = ManifestArtifact {
            kind: ArtifactKind::Sbc,
            platform: Some("linux-amd64".to_string()),
            tag: None,
            path: "sbc/linux-amd64/sbc.tar.gz".to_string(),
            size: 1234,
            sha256: "c".repeat(64),
        };
        let raw = build_client_manifest_json(&[art], "1.0.0+0123456789ab", "1.14.3").unwrap();
        let sig = sign_manifest_b64(&seed_b64, &raw).unwrap();
        assert!(sbm_crypto::verify_manifest_b64(
            &[pub_b64.as_str()],
            &raw,
            &sig
        ));
        let parsed: ClientManifest = serde_json::from_slice(&raw).unwrap();
        assert_eq!(parsed.version, CLIENT_MANIFEST_VERSION);
        assert_eq!(parsed.minimum_sing_box_version, "1.14.0");
        assert_eq!(parsed.build_id.len(), 16);
    }

    #[test]
    fn release_manifest_is_deterministic_and_verifies_roundtrip() {
        let m1 = ReleaseManifest::build(
            "1.14.3".to_string(),
            vec![ManifestMember {
                arcname: "sbm".to_string(),
                mode: EXECUTABLE_ARCHIVE_MODE,
                sha256: "a".repeat(64),
                size: 42,
                src: "server/sbm".to_string(),
            }],
            Vec::new(),
            vec!["b".repeat(64)],
        )
        .unwrap()
        .with_metadata(
            Some("0.3.0".to_string()),
            Some("0123456789abcdef".to_string()),
        );
        assert_eq!(m1.manifest_version, RELEASE_MANIFEST_VERSION);
        let raw = m1.to_pretty_json().unwrap();
        let m2 = ReleaseManifest::parse_and_verify(&raw).unwrap();
        assert_eq!(m1, m2);
        assert!(
            ReleaseManifest::parse_and_verify(
                &raw.replace("\"manifest_version\": 1", "\"manifest_version\": 2")
            )
            .is_err()
        );
    }
}
