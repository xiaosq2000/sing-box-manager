//! Deterministic Rust release builder (`sbm release`) producing content-addressed
//! `releases/rel-<id[:12]>/` bundles and Ed25519-signed `ClientManifest` client downloads
//! without embedding plaintext server secrets into `releases/`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::Utc;
use flate2::read::GzDecoder;
use sbm_config::{ServerRoster, default_rule_sets, synthesize_server};
use sbm_crypto::{TRUSTED_MANIFEST_PUBLIC_KEYS, sha256_hex, sign_manifest_b64};
use sbm_model::{
    ArtifactKind, ClientManifest, MANIFEST_VERSION as CLIENT_MANIFEST_VERSION, ManifestArtifact,
    minimum_sing_box_version,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::config::ServerSettings;
use crate::http_client::ReleaseHttpClient;
use crate::operator::LoadedSigningKey;
use crate::store::NodeSecretSet;
use crate::sync::build_server_input_from_roster;

pub const RELEASE_MANIFEST_VERSION: u32 = 1;
pub const RELEASE_DIR_PREFIX: &str = "rel-";
pub const RELEASE_ID_SHORT_LEN: usize = 12;
pub const MANIFEST_FILENAME: &str = "manifest.json";
pub const CLIENT_DIR_NAME: &str = "client";
pub const SERVER_DIR_NAME: &str = "server";
pub const STORE_DIR_NAME: &str = "store";
pub const PAYLOAD_DIR_NAME: &str = "payload";
pub const UPSTREAM_DIR_NAME: &str = "upstream";
pub const UPSTREAM_VERSION_MARKER: &str = ".upstream-version";
pub const CLIENT_MANIFEST_NAME: &str = "manifest.json";
pub const CLIENT_SIGNATURE_NAME: &str = "manifest.json.sig";
pub const LATEST_RELEASE_SYMLINK: &str = "latest";

pub const DEFAULT_RELEASE_REPO: &str = "xiaosq2000/sing-box-manager";
pub const SERVER_SBM_FILENAME: &str = "sbm";
pub const SHA256SUMS_FILENAME: &str = "SHA256SUMS";

pub const REGULAR_ARCHIVE_MODE: u32 = 0o644;
pub const EXECUTABLE_ARCHIVE_MODE: u32 = 0o755;
pub const RENDERED_CONFIG_MODE: u32 = 0o600;

const MAX_GITHUB_API_BYTES: usize = 8 * 1024 * 1024;
const MAX_SHA256SUMS_BYTES: usize = 1024 * 1024;
const MAX_RULE_SET_BYTES: usize = 32 * 1024 * 1024;
const MAX_ARCHIVE_BYTES: u64 = 256 * 1024 * 1024;
const MAX_EXTRACTED_BYTES: u64 = 512 * 1024 * 1024;

/// Target platform specification for upstream `sing-box` archives and Rust `sbc` builds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlatformSpec {
    pub name: &'static str,
    pub target_triple: &'static str,
    pub is_zip: bool,
}

impl PlatformSpec {
    fn can_build_locally(&self) -> bool {
        match std::env::consts::OS {
            "linux" => self.target_triple.ends_with("-linux-musl"),
            "macos" => self.target_triple.ends_with("-apple-darwin"),
            "windows" => self.target_triple.ends_with("-windows-msvc"),
            _ => false,
        }
    }

    pub fn archive_filename(&self, version: &str) -> String {
        let ext = if self.is_zip { "zip" } else { "tar.gz" };
        format!("sing-box-{version}-{}.{ext}", self.name)
    }

    pub fn extracted_dir_name(&self, version: &str) -> String {
        format!("sing-box-{version}-{}", self.name)
    }

    pub fn sbc_release_asset_name(&self) -> String {
        if self.name.starts_with("windows-") {
            format!("sbc-{}.exe", self.name)
        } else {
            format!("sbc-{}", self.name)
        }
    }
}

/// Canonical 5 supported platforms (order matches Python `PLATFORMS`).
pub const PLATFORMS: &[PlatformSpec] = &[
    PlatformSpec {
        name: "linux-amd64",
        target_triple: "x86_64-unknown-linux-musl",
        is_zip: false,
    },
    PlatformSpec {
        name: "linux-arm64",
        target_triple: "aarch64-unknown-linux-musl",
        is_zip: false,
    },
    PlatformSpec {
        name: "darwin-arm64",
        target_triple: "aarch64-apple-darwin",
        is_zip: false,
    },
    PlatformSpec {
        name: "darwin-amd64",
        target_triple: "x86_64-apple-darwin",
        is_zip: false,
    },
    PlatformSpec {
        name: "windows-amd64",
        target_triple: "x86_64-pc-windows-msvc",
        is_zip: true,
    },
];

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

/// Check that `text` is a lowercase 64-character hexadecimal SHA-256 digest.
pub fn is_sha256_hex(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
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

/// Summary returned by [`build_release`].
#[derive(Debug, Clone, Serialize)]
pub struct ReleaseResult {
    pub release_id: String,
    pub release_dir_name: String,
    pub release_dir: PathBuf,
    pub server_package_dir: PathBuf,
    pub reused_existing_release: bool,
    pub has_client_downloads: bool,
    pub sbm_version: String,
    pub upstream_version: String,
    pub elapsed_secs: f64,
}

/// Injectable `sbc` cross-compiler callback `(project_root, platform, version, dest_path)`.
pub type SbcBuilderFn =
    Arc<dyn Fn(&Path, &PlatformSpec, &str, &Path) -> Result<(), String> + Send + Sync>;

/// Injectable static Linux `sbm` builder callback `(project_root, version, dest_path)`.
pub type SbmReleaseBuilderFn = Arc<dyn Fn(&Path, &str, &Path) -> Result<(), String> + Send + Sync>;

/// Options controlling [`build_release`] (supporting full offline integration tests).
#[derive(Clone)]
pub struct ReleaseBuilderOptions {
    pub project_root: PathBuf,
    pub dotenv: BTreeMap<String, String>,
    pub http: ReleaseHttpClient,
    pub github_api_base: String,
    pub raw_github_base: String,
    pub platforms: Vec<PlatformSpec>,
    pub sbc_builder: SbcBuilderFn,
    pub sbm_builder: SbmReleaseBuilderFn,
    /// Optional GitHub Release tag (e.g. `v1.0.0` or `latest`) to fetch prebuilt binaries from.
    pub from_release: Option<String>,
    pub prebuilt_dir: Option<PathBuf>,
    pub prebuilt_version: Option<String>,
    /// GitHub `owner/repo` hosting `sbm`/`sbc` releases when `from_release` is set.
    pub release_repo: String,
    /// Offline workstation Ed25519 manifest signing key (`~/.config/sbm/signing.key` or `--signing-key`).
    pub signing_key: Option<LoadedSigningKey>,
    /// Public keys trusted by `sbc` (`TRUSTED_MANIFEST_PUBLIC_KEYS`); release fails fast if `signing_key` mismatches.
    pub trusted_public_keys: Vec<String>,
}

// Share the production callback so replacing it with an injected builder also
// replaces the host restriction, without a second flag that can get out of sync.
static DEFAULT_SBC_BUILDER: std::sync::LazyLock<SbcBuilderFn> =
    std::sync::LazyLock::new(|| Arc::new(default_build_sbc));
const NATIVE_BUILD_HINT: &str = "building signed multi-platform client releases requires --from-release <tag> or --prebuilt-dir <dir> --prebuilt-version <ver>";

impl ReleaseBuilderOptions {
    pub fn production(project_root: PathBuf, dotenv: BTreeMap<String, String>) -> Self {
        Self {
            project_root,
            dotenv,
            http: ReleaseHttpClient::default(),
            github_api_base: "https://api.github.com".to_string(),
            raw_github_base: "https://raw.githubusercontent.com".to_string(),
            platforms: PLATFORMS.to_vec(),
            sbc_builder: Arc::clone(&DEFAULT_SBC_BUILDER),
            sbm_builder: Arc::new(default_build_sbm),
            from_release: None,
            prebuilt_dir: None,
            prebuilt_version: None,
            release_repo: DEFAULT_RELEASE_REPO.to_string(),
            signing_key: None,
            trusted_public_keys: TRUSTED_MANIFEST_PUBLIC_KEYS
                .iter()
                .map(|k| (*k).to_string())
                .collect(),
        }
    }
}

#[derive(Debug, Deserialize)]
struct GithubReleaseResponse {
    #[serde(default)]
    tag_name: String,
    #[serde(default)]
    assets: Vec<GithubReleaseAsset>,
}

#[derive(Debug, Clone, Deserialize)]
struct GithubReleaseAsset {
    name: String,
    browser_download_url: String,
    #[serde(default)]
    digest: Option<String>,
}

#[derive(Debug, Clone)]
struct GithubReleaseInfo {
    tag_name: String,
    version: String,
    assets: BTreeMap<String, GithubReleaseAsset>,
}

/// Resolve GitHub API token (`GITHUB_TOKEN`, falling back to `GH_TOKEN`) from a lookup function.
pub fn resolve_github_token_from_env<F>(mut lookup: F) -> Option<String>
where
    F: FnMut(&str) -> Option<String>,
{
    ["GITHUB_TOKEN", "GH_TOKEN"]
        .into_iter()
        .find_map(|key| lookup(key).filter(|s| !s.trim().is_empty()))
        .map(|s| s.trim().to_string())
}

/// Resolve GitHub API token from process environment (`GITHUB_TOKEN` -> `GH_TOKEN`)
/// before falling back to local `.env` (`GITHUB_TOKEN` -> `GH_TOKEN`).
fn resolve_github_token_with_dotenv(dotenv: &BTreeMap<String, String>) -> Option<String> {
    resolve_github_token_with_env_and_dotenv(|k| std::env::var(k).ok(), dotenv)
}

fn resolve_github_token_with_env_and_dotenv<F>(
    getenv: F,
    dotenv: &BTreeMap<String, String>,
) -> Option<String>
where
    F: FnMut(&str) -> Option<String>,
{
    resolve_github_token_from_env(getenv)
        .or_else(|| resolve_github_token_from_env(|k| dotenv.get(k).cloned()))
}

/// Format a consistent, actionable error message for non-2xx GitHub API responses.
fn format_github_api_status_error(context: &str, status: u16, has_token: bool) -> String {
    match status {
        401 => format!(
            "{context}: GitHub API authentication failed (HTTP 401); check GITHUB_TOKEN/GH_TOKEN or run `export GITHUB_TOKEN=\"$(gh auth token)\"`"
        ),
        403 => {
            if has_token {
                format!(
                    "{context}: GitHub API rate limit or permission error (HTTP 403); verify token permissions or refresh with `export GITHUB_TOKEN=\"$(gh auth token)\"`"
                )
            } else {
                format!(
                    "{context}: GitHub API rate limit or permission error (HTTP 403); run `export GITHUB_TOKEN=\"$(gh auth token)\"` and retry"
                )
            }
        }
        404 => format!("{context}: GitHub resource not found (HTTP 404)"),
        other => format!("{context} failed with HTTP {other}"),
    }
}

pub const VERSION_CHECK_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VersionCheckStatus {
    UpToDate,
    UpdateAvailable,
    AheadOfLatest,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionCheckReport {
    pub schema_version: u32,
    pub status: VersionCheckStatus,
    pub current_version: String,
    pub latest_version: String,
    pub repo: String,
}

/// Compare the running `sbm` version against the latest GitHub Release (strictly read-only).
pub fn check_latest_sbm_version(
    current_version: &str,
    release_repo: &str,
) -> Result<VersionCheckReport, String> {
    let http = ReleaseHttpClient {
        timeout: Duration::from_secs(15),
        overall_timeout: Some(Duration::from_secs(30)),
        max_retries: 2,
        ..ReleaseHttpClient::default()
    };
    let token = resolve_github_token_from_env(|k| std::env::var(k).ok());
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|err| format!("build version-check async runtime: {err}"))?;
    rt.block_on(check_latest_sbm_version_with(
        &http,
        "https://api.github.com",
        release_repo,
        token.as_deref(),
        current_version,
    ))
}

async fn check_latest_sbm_version_with(
    http: &ReleaseHttpClient,
    github_api_base: &str,
    release_repo: &str,
    github_token: Option<&str>,
    current_version: &str,
) -> Result<VersionCheckReport, String> {
    let cur_clean = current_version
        .trim()
        .strip_prefix('v')
        .unwrap_or(current_version.trim());
    let current = sbm_model::Version::parse(cur_clean)
        .map_err(|_| format!("invalid current sbm version {current_version:?}"))?;
    let release =
        fetch_github_release(http, github_api_base, release_repo, github_token, "latest").await?;
    let latest = sbm_model::Version::parse(&release.version)
        .map_err(|_| format!("invalid release version {:?}", release.version))?;
    let status = match latest.cmp_precedence(&current) {
        std::cmp::Ordering::Greater => VersionCheckStatus::UpdateAvailable,
        std::cmp::Ordering::Equal => VersionCheckStatus::UpToDate,
        std::cmp::Ordering::Less => VersionCheckStatus::AheadOfLatest,
    };
    Ok(VersionCheckReport {
        schema_version: VERSION_CHECK_SCHEMA_VERSION,
        status,
        current_version: current.to_string(),
        latest_version: latest.to_string(),
        repo: release_repo.trim().to_string(),
    })
}

#[derive(Debug, Deserialize)]
struct GithubCommitResponse {
    sha: String,
}

/// Execute the full deterministic release build pipeline (`sbm release`).
pub fn build_release(
    settings: &ServerSettings,
    opts: &ReleaseBuilderOptions,
) -> Result<ReleaseResult, String> {
    if let Some(ref key) = opts.signing_key
        && !opts.trusted_public_keys.is_empty()
        && !opts
            .trusted_public_keys
            .iter()
            .any(|trusted| trusted == &key.public_key_b64)
    {
        return Err(format!(
            "signing key ({}) derives public key {}, which is not in TRUSTED_MANIFEST_PUBLIC_KEYS ({}); update crates/sbm-crypto/src/lib.rs before building signed releases",
            key.source,
            key.public_key_b64,
            opts.trusted_public_keys.join(", ")
        ));
    }

    if Arc::ptr_eq(&opts.sbc_builder, &DEFAULT_SBC_BUILDER)
        && !cfg!(all(target_os = "linux", target_arch = "x86_64"))
    {
        return Err(
            "a Linux x86_64 host is required to run Linux amd64 sing-box verification".into(),
        );
    }
    let prebuilt = opts.from_release.is_some() || opts.prebuilt_dir.is_some();
    if !prebuilt
        && opts.signing_key.is_some()
        && Arc::ptr_eq(&opts.sbc_builder, &DEFAULT_SBC_BUILDER)
        && opts.platforms.iter().any(|p| !p.can_build_locally())
    {
        return Err(NATIVE_BUILD_HINT.into());
    }
    if opts.prebuilt_dir.is_some() != opts.prebuilt_version.is_some()
        || (opts.prebuilt_dir.is_some() && opts.from_release.is_some())
    {
        return Err(
            "use --prebuilt-dir and --prebuilt-version together, without --from-release".into(),
        );
    }

    let started = Instant::now();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|err| format!("build release async runtime: {err}"))?;

    let releases_root = resolve_under_root(&opts.project_root, &settings.releases_root);
    let upstream_cache_root = resolve_under_root(&opts.project_root, &settings.upstream_cache_root);
    let store_root = releases_root.join(STORE_DIR_NAME);
    let staging_dir = releases_root.join(format!(
        ".staging-{}-{}",
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap_or(0)
    ));

    let _release_lock = acquire_release_lock(&releases_root)?;
    fs::create_dir_all(&store_root)
        .map_err(|err| format!("create store dir {}: {err}", store_root.display()))?;

    fs::create_dir_all(&staging_dir)
        .map_err(|err| format!("create staging dir {}: {err}", staging_dir.display()))?;

    // Always clean `.staging` on both success and failure.
    struct StagingGuard(PathBuf);
    impl Drop for StagingGuard {
        fn drop(&mut self) {
            if self.0.exists() {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
    }
    let _staging_guard = StagingGuard(staging_dir.clone());

    let github_token = resolve_github_token_with_dotenv(&opts.dotenv);
    if github_token.is_none() {
        eprintln!(
            "warning: neither GITHUB_TOKEN nor GH_TOKEN is set; using unauthenticated GitHub API requests (subject to tight rate limits)."
        );
    }

    // Keep all transient binaries and input archives out of the published tree.
    let inputs = staging_dir.join(".inputs");
    #[cfg(unix)]
    let created =
        std::os::unix::fs::DirBuilderExt::mode(&mut fs::DirBuilder::new(), 0o700).create(&inputs);
    #[cfg(not(unix))]
    let created = fs::create_dir(&inputs);
    created.map_err(|err| format!("create release inputs: {err}"))?;
    let prebuilt = if prebuilt {
        Some(resolve_sbm_release_assets(
            &rt,
            opts,
            github_token.as_deref(),
            &inputs,
            &upstream_cache_root,
        )?)
    } else {
        None
    };

    let git_meta = read_git_metadata(&opts.project_root);
    let mut cached_assets: Option<BTreeMap<String, GithubReleaseAsset>> = None;

    // 1. Download / verify upstream sing-box archives for all target platforms.
    let mut download_paths: BTreeMap<String, (PathBuf, String)> = BTreeMap::new();
    for platform in &opts.platforms {
        let (archive_path, digest) = ensure_upstream_archive(
            &rt,
            &opts.http,
            &opts.github_api_base,
            github_token.as_deref(),
            &upstream_cache_root,
            &settings.sing_box_version,
            platform,
            &mut cached_assets,
        )?;
        download_paths.insert(platform.name.to_string(), (archive_path, digest));
    }

    // 2. Safely extract upstream archives into `releases/store/upstream/<plat>/<sha256>/`
    //    with 1 self-healing redownload retry on archive corruption.
    let mut extracted_dirs: BTreeMap<String, PathBuf> = BTreeMap::new();
    for platform in &opts.platforms {
        let (archive_path, digest) = download_paths
            .get(platform.name)
            .ok_or_else(|| format!("missing downloaded archive for {}", platform.name))?
            .clone();
        let payload_dir = extract_with_self_heal(
            &rt,
            &opts.http,
            &opts.github_api_base,
            github_token.as_deref(),
            &upstream_cache_root,
            &store_root,
            &settings.sing_box_version,
            platform,
            &archive_path,
            &digest,
            &mut cached_assets,
            &mut download_paths,
        )?;
        extracted_dirs.insert(platform.name.to_string(), payload_dir);
    }

    let linux_amd64_dir = extracted_dirs
        .get("linux-amd64")
        .ok_or_else(|| "linux-amd64 upstream sing-box is required for server builds".to_string())?;
    let linux_sing_box = linux_amd64_dir.join("sing-box");
    if !linux_sing_box.is_file() {
        return Err(format!(
            "extracted linux-amd64 sing-box missing at {}",
            linux_sing_box.display()
        ));
    }

    let has_signing_key = opts
        .signing_key
        .as_ref()
        .is_some_and(|k| !k.seed_b64.expose_secret().trim().is_empty());

    // 3. Prepare initial binary rule-set snapshots (when signing_key is available).
    let rule_snapshot_paths = if has_signing_key {
        let rules_dir = staging_dir.join("rules");
        rt.block_on(prepare_rule_sets(
            &opts.http,
            &opts.github_api_base,
            &opts.raw_github_base,
            github_token.as_deref(),
            &linux_sing_box,
            &rules_dir,
        ))?
    } else {
        Vec::new()
    };

    let mut payload_digests: BTreeSet<String> = BTreeSet::new();

    let (release_ver, sbm_binary_path, prebuilt_sbc) = if let Some(assets) = prebuilt {
        (assets.version, assets.sbm_binary, Some(assets.sbc_archives))
    } else {
        let local_ver =
            compute_sbc_version(&opts.project_root, &git_meta.commit_sha, git_meta.dirty)?;
        let staged_sbm = inputs.join("sbm");
        (opts.sbm_builder)(&opts.project_root, &local_ver, &staged_sbm)?;
        set_unix_mode(&staged_sbm, EXECUTABLE_ARCHIVE_MODE)?;
        (local_ver, staged_sbm, None)
    };

    // 4. Build and validate server package (`server/`, bundling verified `server/sbm` + `sing-box`).
    let server_members = build_server_package(
        settings,
        &staging_dir,
        &store_root,
        linux_amd64_dir,
        &linux_sing_box,
        &sbm_binary_path,
        &mut payload_digests,
    )?;

    // 5. Build and Ed25519-sign client downloads (`client/`) when offline signing key is present.
    let (client_members, client_build_id) = if let Some(ref key) = opts.signing_key {
        let (members, build_id) = build_client_downloads(
            settings,
            opts,
            &staging_dir,
            &store_root,
            &download_paths,
            &rule_snapshot_paths,
            key.seed_b64.expose_secret().trim(),
            &release_ver,
            prebuilt_sbc.as_ref(),
            &mut payload_digests,
        )?;
        (members, Some(build_id))
    } else {
        eprintln!(
            "warning: no offline signing key found (`sbm key init`), so the release carries no sbc downloads."
        );
        (Vec::new(), None)
    };

    fs::remove_dir_all(inputs).map_err(|err| format!("clean release inputs: {err}"))?;

    // 6. Compute deterministic release manifest, atomically publish `rel-<id[:12]>`,
    //    and flip `<releases_root>/latest -> rel-<id[:12]>`.
    let manifest = ReleaseManifest::build(
        settings.sing_box_version.clone(),
        server_members,
        client_members,
        payload_digests.into_iter().collect(),
    )?
    .with_metadata(Some(release_ver.clone()), client_build_id);
    let release_dir_name = format!(
        "{RELEASE_DIR_PREFIX}{}",
        &manifest.release_id[..RELEASE_ID_SHORT_LEN]
    );
    let release_dir = releases_root.join(&release_dir_name);
    let reused_existing_release = if release_dir.join(MANIFEST_FILENAME).is_file() {
        // Verify existing manifest integrity before reusing!
        ReleaseManifest::load_and_verify(&release_dir.join(MANIFEST_FILENAME))?;
        true
    } else {
        if release_dir.exists() {
            fs::remove_dir_all(&release_dir).map_err(|err| {
                format!("remove partial release {}: {err}", release_dir.display())
            })?;
        }
        let manifest_json = manifest.to_pretty_json()?;
        write_file_with_mode(
            &staging_dir.join(MANIFEST_FILENAME),
            manifest_json.as_bytes(),
            REGULAR_ARCHIVE_MODE,
        )?;
        fs::rename(&staging_dir, &release_dir).map_err(|err| {
            format!(
                "publish release {} -> {}: {err}",
                staging_dir.display(),
                release_dir.display()
            )
        })?;
        false
    };

    update_latest_release_symlink(&releases_root, &release_dir_name)?;

    Ok(ReleaseResult {
        release_id: manifest.release_id,
        release_dir_name,
        server_package_dir: release_dir.join(SERVER_DIR_NAME),
        release_dir,
        reused_existing_release,
        has_client_downloads: has_signing_key,
        sbm_version: release_ver,
        upstream_version: settings.sing_box_version.clone(),
        elapsed_secs: started.elapsed().as_secs_f64(),
    })
}

/// Read workspace `[workspace.package].version` from `Cargo.toml` and append `+<sha>[.dirty]`.
pub fn compute_sbc_version(
    project_root: &Path,
    commit_sha: &str,
    dirty: bool,
) -> Result<String, String> {
    let cargo_path = project_root.join("Cargo.toml");
    let raw = fs::read_to_string(&cargo_path)
        .map_err(|err| format!("read {}: {err}", cargo_path.display()))?;
    let mut in_workspace_pkg = false;
    let mut base_version = None;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            in_workspace_pkg = trimmed == "[workspace.package]";
            continue;
        }
        if in_workspace_pkg && let Some(rest) = trimmed.strip_prefix("version") {
            let rest = rest.trim_start();
            if let Some(after_eq) = rest.strip_prefix('=') {
                let val = after_eq.trim().trim_matches('"').trim_matches('\'');
                if !val.is_empty() {
                    base_version = Some(val.to_string());
                    break;
                }
            }
        }
    }
    let base = base_version.unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_string());
    let short: String = commit_sha.chars().take(12).collect();
    let meta = if dirty {
        format!("{short}.dirty")
    } else {
        short
    };
    Ok(format!("{base}+{meta}"))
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

struct GitMetadata {
    commit_sha: String,
    dirty: bool,
}

fn read_git_metadata(root: &Path) -> GitMetadata {
    let commit_sha = Command::new("git")
        .current_dir(root)
        .args(["rev-parse", "--short=8", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "00000000".to_string());
    let dirty = Command::new("git")
        .current_dir(root)
        .args(["status", "--short"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .is_some_and(|o| !String::from_utf8_lossy(&o.stdout).trim().is_empty());
    GitMetadata { commit_sha, dirty }
}

#[allow(clippy::too_many_arguments)]
fn ensure_upstream_archive(
    rt: &tokio::runtime::Runtime,
    http: &ReleaseHttpClient,
    github_api_base: &str,
    github_token: Option<&str>,
    cache_root: &Path,
    version: &str,
    platform: &PlatformSpec,
    cached_assets: &mut Option<BTreeMap<String, GithubReleaseAsset>>,
) -> Result<(PathBuf, String), String> {
    let tag = if version.starts_with('v') {
        version.to_string()
    } else {
        format!("v{version}")
    };
    let archive_name = platform.archive_filename(version);
    let archive_path = cache_root
        .join("SagerNet")
        .join("sing-box")
        .join(&tag)
        .join(&archive_name);

    // Fast path: verified cached archive + matching `.sha256` sidecar avoids GitHub API completely.
    if archive_path.is_file()
        && let Some(cached_digest) = load_cached_digest(&archive_path)
    {
        let actual = sha256_file(&archive_path)?;
        if actual == cached_digest {
            return Ok((archive_path, actual));
        }
        let _ = fs::remove_file(digest_sidecar_path(&archive_path));
    }

    let assets =
        fetch_github_release_assets(rt, http, github_api_base, github_token, &tag, cached_assets)?;
    let asset = assets
        .get(&archive_name)
        .ok_or_else(|| format!("upstream release {tag} is missing asset {archive_name}"))?;
    let expected = extract_asset_sha256(asset)?;

    if archive_path.is_file() {
        let actual = sha256_file(&archive_path)?;
        if actual == expected {
            write_cached_digest(&archive_path, &expected)?;
            return Ok((archive_path, expected));
        }
        let _ = fs::remove_file(&archive_path);
        let _ = fs::remove_file(digest_sidecar_path(&archive_path));
    }

    if let Some(parent) = archive_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|err| format!("create cache dir {}: {err}", parent.display()))?;
    }
    let tmp_path =
        archive_path.with_file_name(format!(".{archive_name}.{}.tmp", std::process::id()));
    let dl_res = rt.block_on(http.download_to_file(
        &asset.browser_download_url,
        github_token,
        &tmp_path,
        MAX_ARCHIVE_BYTES,
    ));
    match dl_res {
        Ok((status, _, actual_digest)) if (200..300).contains(&status) => {
            if actual_digest != expected {
                let _ = fs::remove_file(&tmp_path);
                return Err(format!(
                    "upstream asset {archive_name} failed sha256 verification (expected {expected}, got {actual_digest})"
                ));
            }
            fs::rename(&tmp_path, &archive_path).map_err(|err| {
                let _ = fs::remove_file(&tmp_path);
                format!("commit cached archive {}: {err}", archive_path.display())
            })?;
            write_cached_digest(&archive_path, &expected)?;
            Ok((archive_path, expected))
        }
        Ok((status, _, _)) => {
            let _ = fs::remove_file(&tmp_path);
            Err(format!(
                "downloading {archive_name} failed with HTTP {status}"
            ))
        }
        Err(err) => {
            let _ = fs::remove_file(&tmp_path);
            Err(format!("downloading {archive_name}: {err}"))
        }
    }
}

fn fetch_github_release_assets<'a>(
    rt: &tokio::runtime::Runtime,
    http: &ReleaseHttpClient,
    github_api_base: &str,
    github_token: Option<&str>,
    tag: &str,
    cache: &'a mut Option<BTreeMap<String, GithubReleaseAsset>>,
) -> Result<&'a BTreeMap<String, GithubReleaseAsset>, String> {
    if cache.is_none() {
        let url = format!(
            "{}/repos/SagerNet/sing-box/releases/tags/{tag}",
            github_api_base.trim_end_matches('/')
        );
        let resp = rt.block_on(http.get_bytes(
            &url,
            github_token,
            Some("application/vnd.github+json"),
            MAX_GITHUB_API_BYTES,
        ))?;
        if !(200..=299).contains(&resp.status) {
            return Err(format_github_api_status_error(
                &format!("GitHub release metadata lookup for {tag}"),
                resp.status,
                github_token.is_some(),
            ));
        }
        let parsed: GithubReleaseResponse = serde_json::from_slice(&resp.body)
            .map_err(|err| format!("parse GitHub release JSON for {tag}: {err}"))?;
        let mut map = BTreeMap::new();
        for asset in parsed.assets {
            map.insert(asset.name.clone(), asset);
        }
        *cache = Some(map);
    }
    Ok(cache.as_ref().expect("populated above"))
}

fn extract_asset_sha256(asset: &GithubReleaseAsset) -> Result<String, String> {
    let raw = asset.digest.as_deref().ok_or_else(|| {
        format!(
            "GitHub asset {} did not publish a sha256 digest",
            asset.name
        )
    })?;
    let hex = raw
        .strip_prefix("sha256:")
        .map(|s| s.trim().to_ascii_lowercase())
        .ok_or_else(|| {
            format!(
                "GitHub asset {} published unsupported digest format",
                asset.name
            )
        })?;
    if !is_sha256_hex(&hex) {
        return Err(format!(
            "GitHub asset {} published invalid sha256 digest",
            asset.name
        ));
    }
    Ok(hex)
}

fn extract_into_cache_atomically(
    archive_path: &Path,
    is_zip: bool,
    dest_root: &Path,
    version: &str,
    platform: &PlatformSpec,
) -> Result<PathBuf, String> {
    let parent = dest_root
        .parent()
        .ok_or_else(|| format!("invalid extraction dest {}", dest_root.display()))?;
    fs::create_dir_all(parent).map_err(|err| format!("create {}: {err}", parent.display()))?;
    let leaf = dest_root
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("extract");
    let tmp_root = parent.join(format!(
        ".{leaf}.extract-{}-{}.tmp",
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap_or(0)
    ));
    let extract_res = (|| -> Result<(), String> {
        safe_extract_archive(archive_path, is_zip, &tmp_root)?;
        let expected = tmp_root.join(platform.extracted_dir_name(version));
        if !expected.is_dir() {
            return Err(format!(
                "extracted archive {} did not contain expected directory {}",
                archive_path.display(),
                expected.display()
            ));
        }
        write_file_with_mode(
            &tmp_root.join(UPSTREAM_VERSION_MARKER),
            format!("{version}\n").as_bytes(),
            REGULAR_ARCHIVE_MODE,
        )?;
        if dest_root.exists() {
            let _ = fs::remove_dir_all(dest_root);
        }
        fs::rename(&tmp_root, dest_root).map_err(|err| {
            format!(
                "commit extracted upstream {} -> {}: {err}",
                tmp_root.display(),
                dest_root.display()
            )
        })?;
        Ok(())
    })();
    if let Err(err) = extract_res {
        let _ = fs::remove_dir_all(&tmp_root);
        return Err(err);
    }
    Ok(dest_root.join(platform.extracted_dir_name(version)))
}

#[allow(clippy::too_many_arguments)]
fn extract_with_self_heal(
    rt: &tokio::runtime::Runtime,
    http: &ReleaseHttpClient,
    github_api_base: &str,
    github_token: Option<&str>,
    cache_root: &Path,
    store_root: &Path,
    version: &str,
    platform: &PlatformSpec,
    archive_path: &Path,
    digest: &str,
    cached_assets: &mut Option<BTreeMap<String, GithubReleaseAsset>>,
    download_paths: &mut BTreeMap<String, (PathBuf, String)>,
) -> Result<PathBuf, String> {
    let dest_root = store_root
        .join(UPSTREAM_DIR_NAME)
        .join(platform.name)
        .join(digest);
    let payload_dir = dest_root.join(platform.extracted_dir_name(version));
    let marker_path = dest_root.join(UPSTREAM_VERSION_MARKER);
    if payload_dir.is_dir() && marker_path.is_file() {
        return Ok(payload_dir);
    }

    match extract_into_cache_atomically(
        archive_path,
        platform.is_zip,
        &dest_root,
        version,
        platform,
    ) {
        Ok(dir) => Ok(dir),
        Err(_) => {
            // Self-heal once: purge corrupt archive/sidecar + partial extraction, redownload, retry.
            let _ = fs::remove_dir_all(&dest_root);
            let _ = fs::remove_file(archive_path);
            let _ = fs::remove_file(digest_sidecar_path(archive_path));
            let (fresh_archive, fresh_digest) = ensure_upstream_archive(
                rt,
                http,
                github_api_base,
                github_token,
                cache_root,
                version,
                platform,
                cached_assets,
            )?;
            download_paths.insert(
                platform.name.to_string(),
                (fresh_archive.clone(), fresh_digest.clone()),
            );
            let fresh_root = store_root
                .join(UPSTREAM_DIR_NAME)
                .join(platform.name)
                .join(&fresh_digest);
            extract_into_cache_atomically(
                &fresh_archive,
                platform.is_zip,
                &fresh_root,
                version,
                platform,
            )
        }
    }
}

/// Extract a `.tar.gz` or `.zip` safely into `dest_root`, rejecting path traversal,
/// symlinks, hardlinks, device nodes, and decompression bombs.
pub fn safe_extract_archive(
    archive_path: &Path,
    is_zip: bool,
    dest_root: &Path,
) -> Result<(), String> {
    if dest_root.exists() {
        fs::remove_dir_all(dest_root)
            .map_err(|err| format!("clean extraction dir {}: {err}", dest_root.display()))?;
    }
    fs::create_dir_all(dest_root)
        .map_err(|err| format!("create extraction dir {}: {err}", dest_root.display()))?;

    let mut total_bytes: u64 = 0;

    if is_zip {
        let file = File::open(archive_path)
            .map_err(|err| format!("open zip {}: {err}", archive_path.display()))?;
        let mut archive = zip::ZipArchive::new(file)
            .map_err(|err| format!("parse zip {}: {err}", archive_path.display()))?;
        for idx in 0..archive.len() {
            let mut entry = archive
                .by_index(idx)
                .map_err(|err| format!("read zip entry #{idx}: {err}"))?;
            let rel = validate_archive_rel_path(entry.name())?;
            if entry.is_symlink() {
                return Err(format!("unsafe symlink in zip archive: {:?}", entry.name()));
            }
            if let Some(unix_mode) = entry.unix_mode() {
                let file_type = unix_mode & 0o170000;
                if file_type != 0 && file_type != 0o040000 && file_type != 0o100000 {
                    return Err(format!(
                        "unsafe file type in zip archive: {:?}",
                        entry.name()
                    ));
                }
            }
            let out_path = dest_root.join(&rel);
            if entry.is_dir() {
                fs::create_dir_all(&out_path)
                    .map_err(|err| format!("create dir {}: {err}", out_path.display()))?;
                continue;
            }
            if let Some(parent) = out_path.parent() {
                fs::create_dir_all(parent)
                    .map_err(|err| format!("create dir {}: {err}", parent.display()))?;
            }
            let mut out = File::create(&out_path)
                .map_err(|err| format!("create file {}: {err}", out_path.display()))?;
            total_bytes = copy_bounded(&mut entry, &mut out, total_bytes, MAX_EXTRACTED_BYTES)?;
            let mode = entry
                .unix_mode()
                .map(|m| {
                    if m & 0o111 != 0 {
                        EXECUTABLE_ARCHIVE_MODE
                    } else {
                        REGULAR_ARCHIVE_MODE
                    }
                })
                .unwrap_or(REGULAR_ARCHIVE_MODE);
            set_unix_mode(&out_path, mode)?;
        }
    } else {
        let file = File::open(archive_path)
            .map_err(|err| format!("open tar.gz {}: {err}", archive_path.display()))?;
        let gz = GzDecoder::new(file);
        let mut archive = tar::Archive::new(gz);
        let entries = archive
            .entries()
            .map_err(|err| format!("read tar entries {}: {err}", archive_path.display()))?;
        for entry_res in entries {
            let mut entry = entry_res.map_err(|err| format!("read tar entry: {err}"))?;
            let kind = entry.header().entry_type();
            let raw_path = entry
                .path()
                .map_err(|err| format!("invalid tar path: {err}"))?
                .to_string_lossy()
                .to_string();
            let rel = validate_archive_rel_path(&raw_path)?;
            if kind.is_symlink()
                || kind.is_hard_link()
                || kind.is_block_special()
                || kind.is_character_special()
                || kind.is_fifo()
            {
                return Err(format!(
                    "unsafe special/link entry in tar archive: {raw_path:?}"
                ));
            }
            let out_path = dest_root.join(&rel);
            if kind.is_dir() {
                fs::create_dir_all(&out_path)
                    .map_err(|err| format!("create dir {}: {err}", out_path.display()))?;
                continue;
            }
            if !kind.is_file() {
                continue;
            }
            if let Some(parent) = out_path.parent() {
                fs::create_dir_all(parent)
                    .map_err(|err| format!("create dir {}: {err}", parent.display()))?;
            }
            let mut out = File::create(&out_path)
                .map_err(|err| format!("create file {}: {err}", out_path.display()))?;
            total_bytes = copy_bounded(&mut entry, &mut out, total_bytes, MAX_EXTRACTED_BYTES)?;
            let raw_mode = entry.header().mode().unwrap_or(REGULAR_ARCHIVE_MODE);
            let mode = if raw_mode & 0o111 != 0 {
                EXECUTABLE_ARCHIVE_MODE
            } else {
                REGULAR_ARCHIVE_MODE
            };
            set_unix_mode(&out_path, mode)?;
        }
    }
    Ok(())
}

fn validate_archive_rel_path(raw: &str) -> Result<PathBuf, String> {
    if raw.is_empty() || raw.contains('\0') || raw.contains('\\') {
        return Err(format!("unsafe archive member path: {raw:?}"));
    }
    let p = Path::new(raw);
    if p.is_absolute() {
        return Err(format!("absolute archive member path: {raw:?}"));
    }
    let mut clean = PathBuf::new();
    for comp in p.components() {
        match comp {
            Component::Normal(part) => clean.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(format!("path traversal in archive member: {raw:?}"));
            }
        }
    }
    if clean.as_os_str().is_empty() {
        return Err(format!("empty normalized archive member path: {raw:?}"));
    }
    Ok(clean)
}

fn copy_bounded<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    mut total: u64,
    limit: u64,
) -> Result<u64, String> {
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|err| format!("read archive stream: {err}"))?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > limit {
            return Err(format!("extracted archive exceeded {limit} byte limit"));
        }
        writer
            .write_all(&buf[..n])
            .map_err(|err| format!("write extracted file: {err}"))?;
    }
    Ok(total)
}

/// Download and validate all 7 bundled binary `.srs` rule sets into `rules_dir`.
async fn prepare_rule_sets(
    http: &ReleaseHttpClient,
    github_api_base: &str,
    raw_github_base: &str,
    github_token: Option<&str>,
    sing_box: &Path,
    rules_dir: &Path,
) -> Result<Vec<PathBuf>, String> {
    fs::create_dir_all(rules_dir)
        .map_err(|err| format!("create rules dir {}: {err}", rules_dir.display()))?;

    let specs = default_rule_sets();
    let mut parsed_sources = Vec::with_capacity(specs.len());
    for spec in &specs {
        let (repo, revision, rel_path) = parse_raw_github_source(&spec.url)?;
        let leaf = Path::new(&spec.path)
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| format!("invalid rule-set path: {:?}", spec.path))?
            .to_string();
        parsed_sources.push((leaf, repo, revision, rel_path));
    }

    // Resolve each unique (repo, revision) to an immutable 40-hex commit SHA once via GitHub API.
    let mut commit_shas: BTreeMap<(String, String), String> = BTreeMap::new();
    for (_, repo, revision, _) in &parsed_sources {
        let key = (repo.clone(), revision.clone());
        if commit_shas.contains_key(&key) {
            continue;
        }
        let encoded_rev = percent_encode_path_segment(revision);
        let url = format!(
            "{}/repos/{repo}/commits/{encoded_rev}",
            github_api_base.trim_end_matches('/')
        );
        let resp = http
            .get_bytes(
                &url,
                github_token,
                Some("application/vnd.github+json"),
                MAX_GITHUB_API_BYTES,
            )
            .await?;
        if !(200..300).contains(&resp.status) {
            return Err(format_github_api_status_error(
                &format!("resolve rule-set commit {repo}@{revision}"),
                resp.status,
                github_token.is_some(),
            ));
        }
        let parsed: GithubCommitResponse = serde_json::from_slice(&resp.body)
            .map_err(|err| format!("parse commit response for {repo}@{revision}: {err}"))?;
        let sha = parsed.sha.trim().to_ascii_lowercase();
        if sha.len() != 40 || !sha.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(format!(
                "GitHub returned invalid commit SHA for {repo}@{revision}: {sha:?}"
            ));
        }
        commit_shas.insert(key, sha);
    }

    // Download each `.srs` from raw.githubusercontent.com WITHOUT Authorization header and verify via `sing-box check`.
    let mut out_paths = Vec::with_capacity(parsed_sources.len());
    for (leaf, repo, revision, rel_path) in parsed_sources {
        let commit = commit_shas
            .get(&(repo.clone(), revision.clone()))
            .expect("resolved above");
        let url = format!(
            "{}/{repo}/{commit}/{rel_path}",
            raw_github_base.trim_end_matches('/')
        );
        // Never send Authorization header to raw.githubusercontent.com.
        let resp = http.get_bytes(&url, None, None, MAX_RULE_SET_BYTES).await?;
        if !(200..300).contains(&resp.status) {
            return Err(format!(
                "download rule-set {leaf} from {repo}@{commit} failed with HTTP {}",
                resp.status
            ));
        }
        let dest = rules_dir.join(&leaf);
        write_file_with_mode(&dest, &resp.body, REGULAR_ARCHIVE_MODE)?;
        validate_srs_file(sing_box, &dest)?;
        out_paths.push(dest);
    }

    Ok(out_paths)
}

/// Validate a raw GitHub rule-set URL strictly matching `https://raw.githubusercontent.com/<owner>/<repo>/<rev>/<path>`.
pub fn parse_raw_github_source(url: &str) -> Result<(String, String, String), String> {
    let rest = url
        .strip_prefix("https://raw.githubusercontent.com/")
        .ok_or_else(|| {
            format!("unsupported rule-set URL (must use raw.githubusercontent.com): {url}")
        })?;
    if rest.contains('?') || rest.contains('#') {
        return Err(format!(
            "rule-set URL must not include query or fragment: {url}"
        ));
    }
    let parts: Vec<&str> = rest.splitn(4, '/').collect();
    if parts.len() != 4 {
        return Err(format!("malformed raw.githubusercontent.com path: {url}"));
    }
    let (owner, repo, rev, file_path) = (parts[0], parts[1], parts[2], parts[3]);
    let valid_token = |s: &str| {
        !s.is_empty()
            && s != "."
            && s != ".."
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    };
    if !valid_token(owner) || !valid_token(repo) || !valid_token(rev) {
        return Err(format!(
            "invalid owner/repo/revision in rule-set URL: {url}"
        ));
    }
    if file_path.is_empty()
        || file_path
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(format!("invalid file path in rule-set URL: {url}"));
    }
    Ok((
        format!("{owner}/{repo}"),
        rev.to_string(),
        file_path.to_string(),
    ))
}

fn percent_encode_path_segment(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "%{b:02X}");
        }
    }
    out
}

fn validate_srs_file(sing_box: &Path, srs_path: &Path) -> Result<(), String> {
    let abs = fs::canonicalize(srs_path).unwrap_or_else(|_| srs_path.to_path_buf());
    let check_path = srs_path.with_extension("srs.check.json");
    let check_cfg = serde_json::json!({
        "route": {
            "rule_set": [{
                "type": "local",
                "tag": "check",
                "format": "binary",
                "path": abs.to_string_lossy(),
            }]
        }
    });
    let bytes = serde_json::to_vec(&check_cfg).map_err(|e| e.to_string())?;
    write_file_with_mode(&check_path, &bytes, REGULAR_ARCHIVE_MODE)?;
    let status = Command::new(sing_box)
        .args(["check", "-c"])
        .arg(&check_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|err| format!("run sing-box rule-set check: {err}"));
    let _ = fs::remove_file(&check_path);
    match status {
        Ok(s) if s.success() => Ok(()),
        Ok(s) => Err(format!(
            "downloaded rule-set {} failed sing-box check (exit {s})",
            srs_path.display()
        )),
        Err(err) => Err(err),
    }
}

#[allow(clippy::too_many_arguments)]
fn build_server_package(
    settings: &ServerSettings,
    staging_dir: &Path,
    store_root: &Path,
    linux_amd64_dir: &Path,
    linux_sing_box: &Path,
    sbm_binary: &Path,
    payload_digests: &mut BTreeSet<String>,
) -> Result<Vec<ManifestMember>, String> {
    let server_dir = staging_dir.join(SERVER_DIR_NAME);
    fs::create_dir_all(&server_dir)
        .map_err(|err| format!("create server staging dir {}: {err}", server_dir.display()))?;

    // Bundle the verified static Linux `sbm` binary via content-addressed payload storage.
    let sbm_digest = link_payload_into(store_root, &server_dir, sbm_binary, SERVER_SBM_FILENAME)?;
    payload_digests.insert(sbm_digest);

    // Symlink every regular file from the linux-amd64 upstream directory (`sing-box`, `libcronet.so`, etc.)
    // through content-addressed `releases/store/payload/<sha256>/<filename>`.
    let mut entries: Vec<PathBuf> = fs::read_dir(linux_amd64_dir)
        .map_err(|err| format!("read {}: {err}", linux_amd64_dir.display()))?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.is_file())
        .collect();
    entries.sort();
    for src in entries {
        let name = src
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| format!("non-UTF-8 upstream file: {}", src.display()))?;
        let digest = link_payload_into(store_root, &server_dir, &src, name)?;
        payload_digests.insert(digest);
    }

    // Validate synthesized server topology against `sing-box check` in an ephemeral temp dir
    // using synthetic placeholder secrets; never write `server/config.json` into `releases/`.
    let input = build_server_input_from_roster(
        settings,
        &NodeSecretSet::synthetic_for_validation(),
        ServerRoster::default(),
    )?;
    let server_cfg =
        synthesize_server(&input).map_err(|err| format!("synthesize server config: {err}"))?;
    let cfg_value = server_cfg.to_value().map_err(|e| e.to_string())?;
    validate_server_config(linux_sing_box, &cfg_value)?;

    // Collect normalized server_members across `server/`.
    let mut members = Vec::new();
    collect_directory_members(&server_dir, &server_dir, staging_dir, &mut members)?;
    Ok(members)
}

/// Validate a rendered server config with `<sing-box> check -D <tmp> -c <tmp/config.json>`,
/// substituting an ephemeral self-signed TLS keypair via `sing-box generate tls-keypair` when
/// configured TLS paths do not exist on the build host. Never prints checker stdout/stderr.
pub fn validate_server_config(sing_box: &Path, config: &Value) -> Result<(), String> {
    let tmp_dir = std::env::temp_dir().join(format!(
        "sbm-check-{}-{}",
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap_or(0)
    ));
    fs::create_dir_all(&tmp_dir)
        .map_err(|err| format!("create check temp dir {}: {err}", tmp_dir.display()))?;
    set_unix_mode(&tmp_dir, 0o700)?;

    struct DirGuard(PathBuf);
    impl Drop for DirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let _guard = DirGuard(tmp_dir.clone());

    let mut candidate = config.clone();
    let needs_ephemeral_tls = candidate
        .get("inbounds")
        .and_then(Value::as_array)
        .is_some_and(|inbounds| {
            inbounds.iter().any(|inb| {
                let Some(tls) = inb.get("tls").and_then(Value::as_object) else {
                    return false;
                };
                if !tls.get("enabled").and_then(Value::as_bool).unwrap_or(false) {
                    return false;
                }
                let cert_missing = tls
                    .get("certificate_path")
                    .and_then(Value::as_str)
                    .is_some_and(|p| !Path::new(p).is_file());
                let key_missing = tls
                    .get("key_path")
                    .and_then(Value::as_str)
                    .is_some_and(|p| !Path::new(p).is_file());
                cert_missing || key_missing
            })
        });

    if needs_ephemeral_tls {
        let (cert_path, key_path) = generate_ephemeral_tls(sing_box, &tmp_dir)?;
        if let Some(inbounds) = candidate.get_mut("inbounds").and_then(Value::as_array_mut) {
            for inb in inbounds {
                if let Some(tls) = inb.get_mut("tls").and_then(Value::as_object_mut)
                    && tls.get("enabled").and_then(Value::as_bool).unwrap_or(false)
                {
                    tls.insert(
                        "certificate_path".to_string(),
                        Value::String(cert_path.to_string_lossy().to_string()),
                    );
                    tls.insert(
                        "key_path".to_string(),
                        Value::String(key_path.to_string_lossy().to_string()),
                    );
                }
            }
        }
    }

    let cfg_path = tmp_dir.join("config.json");
    let raw = serde_json::to_vec(&candidate).map_err(|e| e.to_string())?;
    write_file_with_mode(&cfg_path, &raw, RENDERED_CONFIG_MODE)?;

    // Discard stdout/stderr completely so server credentials can never leak on check failure.
    let status = Command::new(sing_box)
        .args(["check", "-D"])
        .arg(&tmp_dir)
        .arg("-c")
        .arg(&cfg_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|err| format!("run sing-box check: {err}"))?;
    if !status.success() {
        return Err("server/config.json failed sing-box check".to_string());
    }
    Ok(())
}

fn generate_ephemeral_tls(sing_box: &Path, dir: &Path) -> Result<(PathBuf, PathBuf), String> {
    let out = Command::new(sing_box)
        .args(["generate", "tls-keypair", "config-check.invalid"])
        .stdin(Stdio::null())
        .output()
        .map_err(|err| format!("run sing-box generate tls-keypair: {err}"))?;
    if !out.status.success() {
        return Err("sing-box generate tls-keypair failed".to_string());
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let key_end_marker = concat!("-----END ", "PRIVATE KEY-----");
    let key_end = text
        .find(key_end_marker)
        .ok_or_else(|| "tls-keypair output missing PRIVATE KEY block".to_string())?
        + key_end_marker.len();
    let cert_start = text
        .find("-----BEGIN CERTIFICATE-----")
        .ok_or_else(|| "tls-keypair output missing CERTIFICATE block".to_string())?;
    let key_pem = format!("{}\n", text[..key_end].trim());
    let cert_pem = format!("{}\n", text[cert_start..].trim());
    let key_path = dir.join("ephemeral.key");
    let cert_path = dir.join("ephemeral.crt");
    write_file_with_mode(&key_path, key_pem.as_bytes(), RENDERED_CONFIG_MODE)?;
    write_file_with_mode(&cert_path, cert_pem.as_bytes(), RENDERED_CONFIG_MODE)?;
    Ok((cert_path, key_path))
}

#[allow(clippy::too_many_arguments)]
fn build_client_downloads(
    settings: &ServerSettings,
    opts: &ReleaseBuilderOptions,
    staging_dir: &Path,
    store_root: &Path,
    download_paths: &BTreeMap<String, (PathBuf, String)>,
    rule_snapshot_paths: &[PathBuf],
    signing_key_b64: &str,
    sbc_ver: &str,
    prebuilt_sbc: Option<&BTreeMap<String, PathBuf>>,
    payload_digests: &mut BTreeSet<String>,
) -> Result<(Vec<ManifestMember>, String), String> {
    let client_dir = staging_dir.join(CLIENT_DIR_NAME);
    fs::create_dir_all(&client_dir)
        .map_err(|err| format!("create client dir {}: {err}", client_dir.display()))?;

    let rule_tags_by_leaf: BTreeMap<String, String> = default_rule_sets()
        .into_iter()
        .filter_map(|rs| {
            let leaf = Path::new(&rs.path).file_name()?.to_str()?.to_string();
            Some((leaf, rs.tag))
        })
        .collect();

    let mut members: Vec<ManifestMember> = Vec::new();
    let mut artifacts: Vec<ManifestArtifact> = Vec::new();

    let mut record_member = |path: &Path,
                             arcname: String,
                             mode: u32,
                             digest: Option<String>|
     -> Result<ManifestMember, String> {
        let size = fs::metadata(path)
            .map_err(|err| format!("stat {}: {err}", path.display()))?
            .len();
        let sha256 = match digest {
            Some(d) => d,
            None => sha256_file(path)?,
        };
        let src = path
            .strip_prefix(staging_dir)
            .map_err(|_| format!("{} is outside staging dir", path.display()))?
            .to_string_lossy()
            .replace('\\', "/");
        let member = ManifestMember {
            arcname,
            mode,
            sha256,
            size,
            src,
        };
        members.push(member.clone());
        Ok(member)
    };

    for platform in &opts.platforms {
        let os = sbm_model::ClientOs::from_platform_tag(platform.name)
            .ok_or("unknown client platform")?;
        let path = os.host_archive_portal_path(platform.name);
        let sbc_out = client_dir.join(&path);
        if let Some(prebuilt_map) = prebuilt_sbc {
            let src = prebuilt_map
                .get(platform.name)
                .ok_or_else(|| format!("missing prebuilt sbc archive for {}", platform.name))?;
            if let Some(parent) = sbc_out.parent() {
                fs::create_dir_all(parent)
                    .map_err(|err| format!("create {}: {err}", parent.display()))?;
            }
            fs::copy(src, &sbc_out).map_err(|err| {
                format!(
                    "copy prebuilt sbc {} -> {}: {err}",
                    src.display(),
                    sbc_out.display()
                )
            })?;
        } else {
            (opts.sbc_builder)(&opts.project_root, platform, sbc_ver, &sbc_out)?;
        }
        set_unix_mode(&sbc_out, REGULAR_ARCHIVE_MODE)?;
        let sbc_member = record_member(&sbc_out, path, REGULAR_ARCHIVE_MODE, None)?;
        artifacts.push(ManifestArtifact {
            kind: ArtifactKind::Sbc,
            platform: Some(platform.name.to_string()),
            tag: None,
            path: sbc_member.arcname,
            size: sbc_member.size,
            sha256: sbc_member.sha256,
        });

        let (archive_path, _) = download_paths
            .get(platform.name)
            .ok_or_else(|| format!("missing sing-box archive for {}", platform.name))?;
        let archive_name = archive_path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| format!("invalid archive filename: {}", archive_path.display()))?;
        let sb_dir = client_dir.join("sing-box");
        let digest = link_payload_into(store_root, &sb_dir, archive_path, archive_name)?;
        payload_digests.insert(digest.clone());
        let sb_member = record_member(
            &sb_dir.join(archive_name),
            format!("sing-box/{archive_name}"),
            REGULAR_ARCHIVE_MODE,
            Some(digest),
        )?;
        artifacts.push(ManifestArtifact {
            kind: ArtifactKind::SingBox,
            platform: Some(platform.name.to_string()),
            tag: None,
            path: sb_member.arcname,
            size: sb_member.size,
            sha256: sb_member.sha256,
        });
    }

    for snapshot in rule_snapshot_paths {
        if snapshot.extension().and_then(|e| e.to_str()) != Some("srs") {
            continue;
        }
        let leaf = snapshot
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| format!("invalid rule snapshot name: {}", snapshot.display()))?;
        let rule_member = record_member(
            snapshot,
            format!("rules/{leaf}"),
            REGULAR_ARCHIVE_MODE,
            None,
        )?;
        artifacts.push(ManifestArtifact {
            kind: ArtifactKind::RuleSet,
            platform: None,
            tag: rule_tags_by_leaf.get(leaf).cloned(),
            path: rule_member.arcname,
            size: rule_member.size,
            sha256: rule_member.sha256,
        });
    }

    let manifest_bytes =
        build_client_manifest_json(&artifacts, sbc_ver, &settings.sing_box_version)?;
    let parsed_manifest: ClientManifest = serde_json::from_slice(&manifest_bytes)
        .map_err(|e| format!("parse generated ClientManifest: {e}"))?;
    let sig_b64 = sign_manifest_b64(signing_key_b64, &manifest_bytes)?;
    let manifest_path = client_dir.join(CLIENT_MANIFEST_NAME);
    let sig_path = client_dir.join(CLIENT_SIGNATURE_NAME);
    write_file_with_mode(&manifest_path, &manifest_bytes, REGULAR_ARCHIVE_MODE)?;
    write_file_with_mode(
        &sig_path,
        format!("{sig_b64}\n").as_bytes(),
        REGULAR_ARCHIVE_MODE,
    )?;
    record_member(
        &manifest_path,
        CLIENT_MANIFEST_NAME.to_string(),
        REGULAR_ARCHIVE_MODE,
        None,
    )?;
    record_member(
        &sig_path,
        CLIENT_SIGNATURE_NAME.to_string(),
        REGULAR_ARCHIVE_MODE,
        None,
    )?;
    Ok((members, parsed_manifest.build_id))
}

struct PrebuiltSbmRelease {
    version: String,
    sbm_binary: PathBuf,
    sbc_archives: BTreeMap<String, PathBuf>,
}

/// Parse standard `SHA256SUMS` lines (`<64-hex>  <filename>`) strictly (fail-closed).
pub fn parse_sha256sums(text: &str) -> Result<BTreeMap<String, String>, String> {
    let mut out = BTreeMap::new();
    for (idx, line) in text.lines().enumerate() {
        let Some((digest_raw, rest)) = line.split_once(' ') else {
            return Err(format!(
                "SHA256SUMS line {} is malformed (missing filename)",
                idx + 1
            ));
        };
        let digest = digest_raw.to_ascii_lowercase();
        if !is_sha256_hex(&digest) {
            return Err(format!(
                "SHA256SUMS line {} has invalid sha256 digest {digest_raw:?}",
                idx + 1
            ));
        }
        let filename = rest
            .strip_prefix(' ')
            .or_else(|| rest.strip_prefix('*'))
            .ok_or_else(|| format!("SHA256SUMS line {} is malformed", idx + 1))?;
        if filename.is_empty()
            || !filename
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._".contains(&b))
            || filename == "."
            || filename == ".."
        {
            return Err(format!(
                "SHA256SUMS line {} has unsafe filename {filename:?}",
                idx + 1
            ));
        }
        if out.insert(filename.to_string(), digest).is_some() {
            return Err(format!(
                "SHA256SUMS contains duplicate entry for {filename:?}"
            ));
        }
    }
    if out.is_empty() {
        return Err("SHA256SUMS is empty".to_string());
    }
    Ok(out)
}

fn validate_release_repo(repo: &str) -> Result<(&str, &str), String> {
    let Some((owner, name)) = repo.trim().split_once('/') else {
        return Err(format!("invalid repository {repo:?}: expected OWNER/REPO"));
    };
    let valid_part = |s: &str| {
        !s.is_empty()
            && s != "."
            && s != ".."
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    };
    if !valid_part(owner) || !valid_part(name) || name.contains('/') {
        return Err(format!("invalid repository {repo:?}: expected OWNER/REPO"));
    }
    Ok((owner, name))
}

/// Validate a release SemVer without build metadata and return its numeric core.
pub fn validate_release_semver_strict(ver: &str) -> Result<[u64; 3], String> {
    let version =
        sbm_model::Version::parse(ver).map_err(|_| format!("invalid release version {ver:?}"))?;
    if !version.build.is_empty() {
        return Err(format!(
            "invalid release version {ver:?}: build metadata not allowed"
        ));
    }
    Ok([version.major, version.minor, version.patch])
}

#[test]
fn strict_release_version_policy() {
    assert_eq!(validate_release_semver_strict("1.2.3-rc.1"), Ok([1, 2, 3]));
    for bad in ["v1.2.3", "1.2.3+sha", "1.2.3-rc.01"] {
        assert!(validate_release_semver_strict(bad).is_err());
    }
}

#[test]
fn shell_gh_token_overrides_dotenv_github_token() {
    let mut dotenv = BTreeMap::new();
    dotenv.insert("GITHUB_TOKEN".to_string(), "stale-dotenv-token".to_string());
    dotenv.insert("GH_TOKEN".to_string(), "dotenv-gh-token".to_string());

    // Process env GH_TOKEN beats stale .env GITHUB_TOKEN.
    assert_eq!(
        resolve_github_token_with_env_and_dotenv(
            |k| (k == "GH_TOKEN").then(|| "shell-gh-token".to_string()),
            &dotenv,
        )
        .as_deref(),
        Some("shell-gh-token")
    );
    // Process env GITHUB_TOKEN beats process env GH_TOKEN.
    assert_eq!(
        resolve_github_token_with_env_and_dotenv(
            |k| match k {
                "GITHUB_TOKEN" => Some("shell-github-token".to_string()),
                "GH_TOKEN" => Some("shell-gh-token".to_string()),
                _ => None,
            },
            &dotenv,
        )
        .as_deref(),
        Some("shell-github-token")
    );
    // When process env is empty, .env GITHUB_TOKEN beats .env GH_TOKEN.
    assert_eq!(
        resolve_github_token_with_env_and_dotenv(|_| None, &dotenv).as_deref(),
        Some("stale-dotenv-token")
    );
}

#[tokio::test]
async fn version_check_uses_semver_precedence_and_surfaces_403_hint() {
    use axum::Router;
    use axum::http::StatusCode;
    use axum::routing::get;
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let app = Router::new()
        .route(
            "/repos/owner/repo/releases/latest",
            get(|| async { r#"{"tag_name":"v0.12.0","assets":[]}"# }),
        )
        .route(
            "/repos/owner/limited/releases/latest",
            get(|| async { (StatusCode::FORBIDDEN, "rate limited") }),
        );
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let http = ReleaseHttpClient {
        retry_base_delay: Duration::from_millis(1),
        ..ReleaseHttpClient::default()
    };
    let base = format!("http://127.0.0.1:{port}");
    for (cur, expected) in [
        ("0.11.1", VersionCheckStatus::UpdateAvailable),
        ("0.12.0-rc.1", VersionCheckStatus::UpdateAvailable),
        ("0.12.0", VersionCheckStatus::UpToDate),
        ("0.12.0+abc12345", VersionCheckStatus::UpToDate),
        ("0.13.0", VersionCheckStatus::AheadOfLatest),
    ] {
        let rep = check_latest_sbm_version_with(&http, &base, "owner/repo", None, cur)
            .await
            .unwrap();
        assert_eq!(rep.schema_version, VERSION_CHECK_SCHEMA_VERSION);
        assert_eq!(rep.status, expected, "for {cur}");
        assert_eq!(rep.latest_version, "0.12.0");
    }

    let err403 = check_latest_sbm_version_with(&http, &base, "owner/limited", None, "0.11.1")
        .await
        .unwrap_err();
    assert!(err403.contains("HTTP 403"));
    assert!(err403.contains("gh auth token"));
    srv.abort();
}

struct GithubPrebuilt {
    version: String,
    assets: BTreeMap<String, GithubReleaseAsset>,
    cache: PathBuf,
}

/// Query a GitHub Release (`latest` or strict SemVer tag) and verify its tag/assets.
async fn fetch_github_release(
    http: &ReleaseHttpClient,
    github_api_base: &str,
    release_repo: &str,
    github_token: Option<&str>,
    tag_spec: &str,
) -> Result<GithubReleaseInfo, String> {
    let (owner, repo_name) = validate_release_repo(release_repo)?;
    let trimmed = tag_spec.trim();
    let (api_url, requested_tag) = if trimmed.eq_ignore_ascii_case("latest") {
        (
            format!(
                "{}/repos/{owner}/{repo_name}/releases/latest",
                github_api_base.trim_end_matches('/')
            ),
            None,
        )
    } else {
        let normalized_tag = if let Some(bare) = trimmed.strip_prefix('v') {
            validate_release_semver_strict(bare)?;
            trimmed.to_string()
        } else {
            validate_release_semver_strict(trimmed)?;
            format!("v{trimmed}")
        };
        (
            format!(
                "{}/repos/{owner}/{repo_name}/releases/tags/{normalized_tag}",
                github_api_base.trim_end_matches('/')
            ),
            Some(normalized_tag),
        )
    };

    let resp = http
        .get_bytes(
            &api_url,
            github_token,
            Some("application/vnd.github+json"),
            MAX_GITHUB_API_BYTES,
        )
        .await?;
    if resp.status != 200 {
        let target_desc = requested_tag.as_deref().unwrap_or("latest");
        return Err(format_github_api_status_error(
            &format!("GitHub release lookup for {owner}/{repo_name} ({target_desc})"),
            resp.status,
            github_token.is_some(),
        ));
    }
    let parsed: GithubReleaseResponse = serde_json::from_slice(&resp.body)
        .map_err(|err| format!("parse GitHub release response for {release_repo}: {err}"))?;
    let tag_name = parsed.tag_name.trim().to_string();
    let Some(clean_ver) = tag_name.strip_prefix('v') else {
        return Err(format!(
            "GitHub release tag {tag_name:?} does not start with 'v'"
        ));
    };
    validate_release_semver_strict(clean_ver)?;
    if let Some(ref req) = requested_tag
        && tag_name != *req
    {
        return Err(format!(
            "GitHub release returned tag {tag_name:?} instead of requested {req:?}"
        ));
    }

    let mut assets = BTreeMap::new();
    for asset in parsed.assets {
        if let Some(duplicate) = assets.insert(asset.name.clone(), asset) {
            return Err(format!("duplicate GitHub release asset {}", duplicate.name));
        }
    }
    let version = clean_ver.to_owned();
    Ok(GithubReleaseInfo {
        tag_name,
        version,
        assets,
    })
}

/// Download, cross-verify against GitHub's asset digest (if published), and parse `SHA256SUMS`.
async fn fetch_github_sha256sums(
    http: &ReleaseHttpClient,
    assets: &BTreeMap<String, GithubReleaseAsset>,
    github_token: Option<&str>,
) -> Result<BTreeMap<String, String>, String> {
    let asset = assets
        .get(SHA256SUMS_FILENAME)
        .ok_or("missing GitHub SHA256SUMS")?;
    let resp = http
        .get_bytes(
            &asset.browser_download_url,
            github_token,
            None,
            MAX_SHA256SUMS_BYTES,
        )
        .await?;
    if !(200..300).contains(&resp.status) {
        return Err(format!(
            "downloading SHA256SUMS failed with HTTP {}",
            resp.status
        ));
    }
    check_github_digest(asset, &sha256_hex(&resp.body))?;
    parse_sha256sums(std::str::from_utf8(&resp.body).map_err(|_| "invalid UTF-8 in SHA256SUMS")?)
}

fn github_prebuilt(
    rt: &tokio::runtime::Runtime,
    opts: &ReleaseBuilderOptions,
    github_token: Option<&str>,
    cache_root: &Path,
    tag_spec: &str,
) -> Result<GithubPrebuilt, String> {
    let (owner, repo_name) = validate_release_repo(&opts.release_repo)?;
    let info = rt.block_on(fetch_github_release(
        &opts.http,
        &opts.github_api_base,
        &opts.release_repo,
        github_token,
        tag_spec,
    ))?;
    let cache = cache_root
        .join("sbm-releases")
        .join(owner)
        .join(repo_name)
        .join(&info.tag_name);
    Ok(GithubPrebuilt {
        version: info.version,
        assets: info.assets,
        cache,
    })
}

fn open_prebuilt(path: &Path, limit: u64) -> Result<File, String> {
    let meta =
        fs::symlink_metadata(path).map_err(|err| format!("inspect {}: {err}", path.display()))?;
    if !meta.is_file() || meta.len() == 0 || meta.len() > limit {
        return Err(format!(
            "{} must be a nonempty regular file of at most {limit} bytes",
            path.display()
        ));
    }
    File::open(path).map_err(|err| format!("open {}: {err}", path.display()))
}

// The cache is disposable. Publish a separate inode, never a link to verified inputs.
fn cache_prebuilt(staged: &Path, cached: &Path) -> io::Result<()> {
    let dir = cached.parent().ok_or(io::ErrorKind::InvalidInput)?;
    fs::create_dir_all(dir)?;
    let tmp = dir.join(format!(".prebuilt-{}.tmp", std::process::id()));
    let mut source = File::open(staged)?;
    let mut output = File::create_new(&tmp)?;
    let result = io::copy(&mut source, &mut output);
    drop(output);
    result
        .and_then(|_| fs::rename(&tmp, cached))
        .inspect_err(|_| {
            let _ = fs::remove_file(&tmp);
        })
}

fn check_github_digest(asset: &GithubReleaseAsset, expected: &str) -> Result<(), String> {
    if let Some(digest) = &asset.digest
        && !digest
            .strip_prefix("sha256:")
            .unwrap_or(digest)
            .eq_ignore_ascii_case(expected)
    {
        return Err(format!(
            "asset {} GitHub digest disagrees with expected sha256 {expected}",
            asset.name
        ));
    }
    Ok(())
}

fn resolve_sbm_release_assets(
    rt: &tokio::runtime::Runtime,
    opts: &ReleaseBuilderOptions,
    token: Option<&str>,
    inputs: &Path,
    cache_root: &Path,
) -> Result<PrebuiltSbmRelease, String> {
    let github = opts
        .from_release
        .as_deref()
        .map(|tag| github_prebuilt(rt, opts, token, cache_root, tag))
        .transpose()?;
    let (version, sums) = if let Some(release) = &github {
        let parsed = rt.block_on(fetch_github_sha256sums(&opts.http, &release.assets, token))?;
        (release.version.clone(), parsed)
    } else {
        let dir = opts
            .prebuilt_dir
            .as_ref()
            .ok_or("missing prebuilt directory")?;
        let mut file = open_prebuilt(&dir.join(SHA256SUMS_FILENAME), MAX_SHA256SUMS_BYTES as u64)?;
        let mut raw = Vec::new();
        copy_bounded(&mut file, &mut raw, 0, MAX_SHA256SUMS_BYTES as u64)?;
        let parsed = parse_sha256sums(
            std::str::from_utf8(&raw).map_err(|_| "invalid UTF-8 in SHA256SUMS")?,
        )?;
        (
            opts.prebuilt_version
                .clone()
                .ok_or("missing prebuilt version")?,
            parsed,
        )
    };
    let core = validate_release_semver_strict(&version)?;
    // The lowest possible prerelease of this core is 0.6.0-0.
    if opts.signing_key.is_some() && core < [0, 6, 0] {
        return Err(format!(
            "signed archive releases require >= 0.6.0-0, got {version}; roll back using an existing deployed generation"
        ));
    }

    // Decide the entire family before fetching anything. Never retry failed
    // archives as bare executables.
    let mut clients = BTreeMap::new();
    let mut archives = None;
    for platform in if opts.signing_key.is_some() {
        PLATFORMS
    } else {
        &opts.platforms
    } {
        let bare = platform.sbc_release_asset_name();
        let os = sbm_model::ClientOs::from_platform_tag(platform.name)
            .ok_or("unknown client platform")?;
        let archive = format!("sbc-{}{}", platform.name, os.host_archive_ext());
        let (name, packed) = match (sums.contains_key(&bare), sums.contains_key(&archive)) {
            (true, false) => (bare, false),
            (false, true) => (archive, true),
            (true, true) => {
                return Err(format!(
                    "mixed bare and archive assets for {}",
                    platform.name
                ));
            }
            _ => return Err(format!("SHA256SUMS missing {bare} or {archive}")),
        };
        if archives.replace(packed).is_some_and(|prev| prev != packed) {
            return Err("mixed bare and archive assets in SHA256SUMS".into());
        }
        clients.insert(platform.name, (name, platform.is_zip));
    }
    let archives = archives.ok_or("no requested client platforms")?;
    if opts.signing_key.is_some() && !archives {
        return Err("bare sbc assets are not supported for signed releases; supply the complete native archive family".into());
    }
    // Check every local reference, including assets outside the requested
    // subset. Recheck staged bytes below to detect changes during copying.
    if let Some(dir) = &opts.prebuilt_dir {
        for (name, expected) in &sums {
            let mut source = open_prebuilt(&dir.join(name), MAX_ARCHIVE_BYTES)?;
            let mut digest = Sha256::new();
            copy_bounded(&mut source, &mut digest, 0, MAX_ARCHIVE_BYTES)?;
            if format!("{:x}", digest.finalize()) != *expected {
                return Err(format!("release asset {name} failed sha256 verification"));
            }
        }
    }

    let fetch = |name: &str, mode| -> Result<PathBuf, String> {
        let expected = sums
            .get(name)
            .ok_or_else(|| format!("SHA256SUMS missing checksum for {name}"))?;
        let dest = inputs.join(name);
        let stage = |path: &Path| -> Result<(), String> {
            let mut source = open_prebuilt(path, MAX_ARCHIVE_BYTES)?;
            let mut staged = File::create(&dest).map_err(|err| format!("stage {name}: {err}"))?;
            copy_bounded(&mut source, &mut staged, 0, MAX_ARCHIVE_BYTES)?;
            Ok(())
        };
        let verify = || -> Result<(), String> {
            open_prebuilt(&dest, MAX_ARCHIVE_BYTES)?;
            if sha256_file(&dest)? != *expected {
                return Err(format!("release asset {name} failed sha256 verification"));
            }
            set_unix_mode(&dest, mode)
        };
        if let Some(release) = &github {
            let asset = release
                .assets
                .get(name)
                .ok_or_else(|| format!("missing GitHub release asset {name}"))?;
            check_github_digest(asset, expected)?;
            let cached = release.cache.join(name);
            if stage(&cached).and_then(|_| verify()).is_err() {
                // Stream directly into private staging, replacing any invalid cache copy.
                let (status, _, _) = rt.block_on(opts.http.download_to_file(
                    &asset.browser_download_url,
                    token,
                    &dest,
                    MAX_ARCHIVE_BYTES,
                ))?;
                if !(200..300).contains(&status) {
                    return Err(format!("downloading {name} failed with HTTP {status}"));
                }
                verify()?;
                let _ = cache_prebuilt(&dest, &cached);
            }
        } else {
            let dir = opts
                .prebuilt_dir
                .as_ref()
                .ok_or("missing prebuilt directory")?;
            stage(&dir.join(name))?;
            verify()?;
        }
        Ok(dest)
    };

    let sbm_binary = fetch("sbm-linux-amd64", EXECUTABLE_ARCHIVE_MODE)?;
    let mut sbc_archives = BTreeMap::new();
    for (platform, (name, is_zip)) in clients {
        let asset = fetch(&name, REGULAR_ARCHIVE_MODE)?;
        if archives {
            validate_host_archive(&asset, is_zip).map_err(|err| format!("{name}: {err}"))?;
        }
        sbc_archives.insert(platform.to_string(), asset);
    }
    Ok(PrebuiltSbmRelease {
        version,
        sbm_binary,
        sbc_archives,
    })
}

const MAX_CLI_BYTES: u64 = 128 * 1024 * 1024;

fn validate_host_archive(path: &Path, is_zip: bool) -> Result<(), String> {
    let file = open_prebuilt(path, 200 * 1024 * 1024)?;
    let mut output = io::sink();
    if is_zip {
        validate_windows_archive(file)?;
    } else {
        let mut archive =
            tar::Archive::new(flate2::bufread::GzDecoder::new(io::BufReader::new(file)));
        let mut seen = false;
        for entry in archive.entries().map_err(|err| err.to_string())?.raw(true) {
            let mut entry = entry.map_err(|err| err.to_string())?;
            if seen
                || entry.path_bytes().as_ref() != b"sbc"
                || !entry.header().entry_type().is_file()
            {
                return Err("expected exactly one regular sbc entry".into());
            }
            seen = true;
            let size = entry.size();
            if size == 0
                || size > MAX_CLI_BYTES
                || copy_bounded(&mut entry, &mut output, 0, MAX_CLI_BYTES)? != size
            {
                return Err("invalid sbc size".into());
            }
        }
        if !seen {
            return Err("missing sbc".into());
        }
        // tar stops at the first zero block. Verify the gzip trailer and
        // reject hidden members after that block, allowing only zero padding.
        let mut tail = archive.into_inner().take(MAX_CLI_BYTES + 1);
        let mut buf = [0; 8192];
        loop {
            let n = tail.read(&mut buf).map_err(|err| err.to_string())?;
            if n == 0 {
                break;
            }
            if tail.limit() == 0 || buf[..n].iter().any(|&b| b != 0) {
                return Err("invalid trailing tar data".into());
            }
        }
        if tail
            .into_inner()
            .into_inner()
            .read(&mut buf)
            .map_err(|e| e.to_string())?
            != 0
        {
            return Err("trailing gzip data".into());
        }
    }
    Ok(())
}

fn validate_windows_archive(mut file: File) -> Result<(), String> {
    sbm_model::check_windows_headers(&mut file).map_err(|err| format!("ZIP headers: {err}"))?;
    let mut zip = zip::ZipArchive::new(file).map_err(|err| err.to_string())?;

    if zip.len() != 2 {
        return Err("expected exactly sbc.exe and sbc-host.exe".into());
    }
    for &name in sbm_model::ClientOs::Windows.host_members() {
        let mut entry = zip
            .by_name(name)
            .map_err(|err| format!("invalid {name}: {err}"))?;
        let kind = entry.unix_mode().unwrap_or_default() & 0o170000;
        if entry.name_raw() != name.as_bytes()
            || !entry.is_file()
            || !matches!(kind, 0 | 0o100000)
            || !(1..=MAX_CLI_BYTES).contains(&entry.size())
        {
            return Err(format!("invalid regular file {name}"));
        }
        let size = entry.size();
        if copy_bounded(&mut entry, &mut io::sink(), 0, MAX_CLI_BYTES)? != size {
            return Err("invalid ZIP entry size".into());
        }
    }
    Ok(())
}

/// Default production static Linux `sbm` builder invoking `cargo xtask build-sbm`.
pub fn default_build_sbm(project_root: &Path, version: &str, output: &Path) -> Result<(), String> {
    if let Some(parent) = output.parent() {
        fs::create_dir_all(parent).map_err(|err| format!("create {}: {err}", parent.display()))?;
    }
    let tmp_dir = std::env::temp_dir().join(format!(
        "sbm-xtask-sbm-{}-{}",
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap_or(0)
    ));
    fs::create_dir_all(&tmp_dir)
        .map_err(|err| format!("create xtask temp dir {}: {err}", tmp_dir.display()))?;
    struct Guard(PathBuf);
    impl Drop for Guard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let _guard = Guard(tmp_dir.clone());

    let use_pixi = command_exists("pixi") && !command_exists("cargo-zigbuild");
    let mut cmd = if use_pixi {
        let mut c = Command::new("pixi");
        c.args(["run", "-e", "rust-cross", "cargo"]);
        c
    } else {
        Command::new("cargo")
    };
    cmd.current_dir(project_root)
        .args(["xtask", "build-sbm", "--version", version, "--out-dir"])
        .arg(&tmp_dir);

    let out = cmd
        .output()
        .map_err(|err| format!("spawn xtask build-sbm: {err}"))?;
    if !out.status.success() {
        let detail = String::from_utf8_lossy(&out.stderr);
        let fallback = String::from_utf8_lossy(&out.stdout);
        return Err(format!(
            "Rust sbm build failed: {}",
            if detail.trim().is_empty() {
                fallback.trim()
            } else {
                detail.trim()
            }
        ));
    }

    let built = tmp_dir
        .join("sbm")
        .join("x86_64-unknown-linux-musl")
        .join("sbm");
    fs::copy(&built, output).map_err(|err| {
        format!(
            "copy built sbm {} -> {}: {err}",
            built.display(),
            output.display()
        )
    })?;
    set_unix_mode(output, EXECUTABLE_ARCHIVE_MODE)?;
    Ok(())
}

/// Default production `sbc` cross-compiler invoking `cargo xtask build-sbc` (via `pixi run -e rust-cross`
/// when `pixi` is available and `cargo-zigbuild` is not already on `PATH`).
pub fn default_build_sbc(
    project_root: &Path,
    platform: &PlatformSpec,
    version: &str,
    output: &Path,
) -> Result<(), String> {
    if !platform.can_build_locally() {
        return Err(format!(
            "cannot build {} on {}: {NATIVE_BUILD_HINT}",
            platform.target_triple,
            std::env::consts::OS
        ));
    }
    if let Some(parent) = output.parent() {
        fs::create_dir_all(parent).map_err(|err| format!("create {}: {err}", parent.display()))?;
    }
    let tmp_dir = std::env::temp_dir().join(format!(
        "sbm-xtask-{}-{}-{}",
        platform.name,
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap_or(0)
    ));
    fs::create_dir_all(&tmp_dir)
        .map_err(|err| format!("create xtask temp dir {}: {err}", tmp_dir.display()))?;
    struct Guard(PathBuf);
    impl Drop for Guard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let _guard = Guard(tmp_dir.clone());

    let use_pixi = command_exists("pixi") && !command_exists("cargo-zigbuild");
    let mut cmd = if use_pixi {
        let mut c = Command::new("pixi");
        c.args(["run", "-e", "rust-cross", "cargo"]);
        c
    } else {
        Command::new("cargo")
    };
    cmd.current_dir(project_root)
        .args([
            "xtask",
            "build-sbc",
            "--target",
            platform.target_triple,
            "--version",
            version,
            "--dist",
        ])
        .arg(&tmp_dir)
        .env_remove("SBC_E2E_TRUSTED_PUBLIC_KEY")
        .env_remove("SBC_E2E_CA_CERT_PATH");

    let out = cmd
        .output()
        .map_err(|err| format!("spawn xtask build-sbc for {}: {err}", platform.name))?;
    if !out.status.success() {
        let detail = String::from_utf8_lossy(&out.stderr);
        let fallback = String::from_utf8_lossy(&out.stdout);
        return Err(format!(
            "Rust sbc build for {} ({}) failed: {}",
            platform.name,
            platform.target_triple,
            if detail.trim().is_empty() {
                fallback.trim()
            } else {
                detail.trim()
            }
        ));
    }

    let os =
        sbm_model::ClientOs::from_platform_tag(platform.name).ok_or("unknown client platform")?;
    let built = tmp_dir.join(format!("sbc-{}{}", platform.name, os.host_archive_ext()));
    validate_host_archive(&built, platform.is_zip)?;
    fs::copy(&built, output).map_err(|err| {
        format!(
            "copy built sbc {} -> {}: {err}",
            built.display(),
            output.display()
        )
    })?;
    set_unix_mode(output, REGULAR_ARCHIVE_MODE)?;
    Ok(())
}

/// Store `source` under `releases/store/payload/<sha256>/<filename>` and place a relative
/// symlink inside `dest_dir/<filename>`, returning the SHA-256 hex digest.
pub fn link_payload_into(
    store_root: &Path,
    dest_dir: &Path,
    source: &Path,
    filename: &str,
) -> Result<String, String> {
    let digest = sha256_file(source)?;
    let stored_dir = store_root.join(PAYLOAD_DIR_NAME).join(&digest);
    fs::create_dir_all(&stored_dir)
        .map_err(|err| format!("create payload store dir {}: {err}", stored_dir.display()))?;
    let stored = stored_dir.join(filename);
    let already_valid =
        stored.is_file() && sha256_file(&stored).is_ok_and(|existing| existing == digest);
    if !already_valid {
        let tmp = stored_dir.join(format!(".{filename}.{}.tmp", std::process::id()));
        fs::copy(source, &tmp).map_err(|err| {
            format!(
                "copy payload {} -> {}: {err}",
                source.display(),
                tmp.display()
            )
        })?;
        let mode = normalized_file_mode(source)?;
        set_unix_mode(&tmp, mode)?;
        fs::rename(&tmp, &stored)
            .map_err(|err| format!("commit payload {}: {err}", stored.display()))?;
    }
    fs::create_dir_all(dest_dir).map_err(|err| format!("create {}: {err}", dest_dir.display()))?;
    let link_path = dest_dir.join(filename);
    if fs::symlink_metadata(&link_path).is_ok() {
        let _ = fs::remove_file(&link_path);
    }
    let rel_target = relative_path(dest_dir, &stored)?;
    create_symlink(&rel_target, &link_path)?;
    Ok(digest)
}

fn relative_path(from_dir: &Path, to_file: &Path) -> Result<PathBuf, String> {
    let from = normalize_lexical(from_dir);
    let to = normalize_lexical(to_file);
    let from_parts: Vec<Component<'_>> = from.components().collect();
    let to_parts: Vec<Component<'_>> = to.components().collect();
    let common = from_parts
        .iter()
        .zip(to_parts.iter())
        .take_while(|(a, b)| a == b)
        .count();
    let mut rel = PathBuf::new();
    for _ in common..from_parts.len() {
        rel.push("..");
    }
    for part in &to_parts[common..] {
        rel.push(part.as_os_str());
    }
    Ok(rel)
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

#[cfg(unix)]
fn create_symlink(target: &Path, link: &Path) -> Result<(), String> {
    std::os::unix::fs::symlink(target, link).map_err(|err| {
        format!(
            "create symlink {} -> {}: {err}",
            link.display(),
            target.display()
        )
    })
}

#[cfg(not(unix))]
fn create_symlink(target: &Path, link: &Path) -> Result<(), String> {
    let resolved = link.parent().unwrap_or_else(|| Path::new(".")).join(target);
    fs::copy(&resolved, link).map_err(|err| {
        format!(
            "copy payload fallback {} -> {}: {err}",
            resolved.display(),
            link.display()
        )
    })?;
    Ok(())
}

fn collect_directory_members(
    base_dir: &Path,
    dir: &Path,
    staging_dir: &Path,
    out: &mut Vec<ManifestMember>,
) -> Result<(), String> {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .map_err(|err| format!("read {}: {err}", dir.display()))?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .collect();
    entries.sort();
    for path in entries {
        let meta = fs::metadata(&path).map_err(|err| format!("stat {}: {err}", path.display()))?;
        if meta.is_dir() {
            collect_directory_members(base_dir, &path, staging_dir, out)?;
        } else if meta.is_file() {
            let arcname = path
                .strip_prefix(base_dir)
                .map_err(|_| format!("{} outside {}", path.display(), base_dir.display()))?
                .to_string_lossy()
                .replace('\\', "/");
            let src = path
                .strip_prefix(staging_dir)
                .map_err(|_| format!("{} outside {}", path.display(), staging_dir.display()))?
                .to_string_lossy()
                .replace('\\', "/");
            let mode = normalized_file_mode(&path)?;
            let sha256 = sha256_file(&path)?;
            out.push(ManifestMember {
                arcname,
                mode,
                sha256,
                size: meta.len(),
                src,
            });
        }
    }
    Ok(())
}

fn normalized_file_mode(path: &Path) -> Result<u32, String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(path)
            .map_err(|err| format!("stat {}: {err}", path.display()))?
            .permissions()
            .mode();
        Ok(if mode & 0o111 != 0 {
            EXECUTABLE_ARCHIVE_MODE
        } else {
            REGULAR_ARCHIVE_MODE
        })
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(REGULAR_ARCHIVE_MODE)
    }
}

pub fn write_file_with_mode(path: &Path, data: &[u8], mode: u32) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|err| format!("create {}: {err}", parent.display()))?;
    }
    let mut opts = OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode);
    }
    let mut file = opts
        .open(path)
        .map_err(|err| format!("open {}: {err}", path.display()))?;
    file.write_all(data)
        .map_err(|err| format!("write {}: {err}", path.display()))?;
    file.flush()
        .map_err(|err| format!("flush {}: {err}", path.display()))?;
    set_unix_mode(path, mode)
}

#[cfg(unix)]
pub fn set_unix_mode(path: &Path, mode: u32) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .map_err(|err| format!("chmod {:o} {}: {err}", mode, path.display()))
}

#[cfg(not(unix))]
pub fn set_unix_mode(_path: &Path, _mode: u32) -> Result<(), String> {
    Ok(())
}

/// Compute lowercase hex SHA-256 of a file using streaming 64 KiB reads.
pub fn sha256_file(path: &Path) -> Result<String, String> {
    let mut file =
        File::open(path).map_err(|err| format!("open {} for sha256: {err}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|err| format!("read {} for sha256: {err}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    Ok(out)
}

pub fn digest_sidecar_path(archive_path: &Path) -> PathBuf {
    let mut os = archive_path.as_os_str().to_os_string();
    os.push(".sha256");
    PathBuf::from(os)
}

pub fn load_cached_digest(archive_path: &Path) -> Option<String> {
    let sidecar = digest_sidecar_path(archive_path);
    let raw = fs::read_to_string(&sidecar).ok()?;
    let trimmed = raw.trim().to_ascii_lowercase();
    if is_sha256_hex(&trimmed) {
        Some(trimmed)
    } else {
        let _ = fs::remove_file(&sidecar);
        None
    }
}

pub fn write_cached_digest(archive_path: &Path, digest: &str) -> Result<(), String> {
    let sidecar = digest_sidecar_path(archive_path);
    write_file_with_mode(
        &sidecar,
        format!("{}\n", digest.trim().to_ascii_lowercase()).as_bytes(),
        REGULAR_ARCHIVE_MODE,
    )
}

pub fn resolve_under_root(project_root: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        project_root.join(path)
    }
}

pub fn command_exists(name: &str) -> bool {
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return true;
        }
        #[cfg(windows)]
        {
            let exe = dir.join(format!("{name}.exe"));
            if exe.is_file() {
                return true;
            }
        }
    }
    false
}

/// Wait helper for bounded retries/polling.
pub fn sleep_briefly(dur: Duration) {
    std::thread::sleep(dur);
}

#[allow(dead_code)]
fn _io_err_unused(_: io::Error) {}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn raw_github_source_validator_rejects_traversal_and_non_raw_hosts() {
        assert_eq!(
            parse_raw_github_source(
                "https://raw.githubusercontent.com/Dreista/sing-box-rule-set-cn/rule-set/gfwlist.txt.srs"
            )
            .unwrap(),
            (
                "Dreista/sing-box-rule-set-cn".to_string(),
                "rule-set".to_string(),
                "gfwlist.txt.srs".to_string()
            )
        );
        assert!(parse_raw_github_source("https://example.com/a/b/c/d.srs").is_err());
        assert!(
            parse_raw_github_source(
                "https://raw.githubusercontent.com/Dreista/repo/main/../etc/passwd"
            )
            .is_err()
        );
        assert!(
            parse_raw_github_source(
                "https://raw.githubusercontent.com/Dreista/repo/main/a.srs?token=1"
            )
            .is_err()
        );
    }

    #[test]
    fn safe_extract_rejects_tar_traversal_and_symlinks() {
        let dir = std::env::temp_dir().join(format!("sbm-tar-sec-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let bad_tar = dir.join("bad.tar.gz");
        {
            let f = File::create(&bad_tar).unwrap();
            let gz = flate2::write::GzEncoder::new(f, flate2::Compression::fast());
            let mut builder = tar::Builder::new(gz);
            let mut hdr = tar::Header::new_gnu();
            hdr.set_entry_type(tar::EntryType::Symlink);
            hdr.set_size(0);
            hdr.set_cksum();
            builder
                .append_link(&mut hdr, "sing-box/evil", "/etc/passwd")
                .unwrap();
            builder.finish().unwrap();
        }
        let err = safe_extract_archive(&bad_tar, false, &dir.join("out")).unwrap_err();
        assert!(err.contains("unsafe"));
        let _ = fs::remove_dir_all(&dir);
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
