//! Deterministic Rust release builder (`sbm release`) producing content-addressed
//! `releases/rel-<id[:12]>/` bundles and Ed25519-signed `ClientManifest` client downloads
//! without embedding plaintext server secrets into `releases/`.

use crate::config::ServerSettings;
use crate::http_client::ReleaseHttpClient;
use crate::operator::LoadedSigningKey;
use chrono::Utc;
use sbm_crypto::TRUSTED_MANIFEST_PUBLIC_KEYS;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

mod archive;
mod github;
mod manifest;
mod package;
mod rules;

pub use archive::safe_extract_archive;
pub use github::{
    VERSION_CHECK_SCHEMA_VERSION, VersionCheckReport, VersionCheckStatus, check_latest_sbm_version,
    parse_sha256sums, resolve_github_token_from_env, validate_release_semver_strict,
};
use github::{
    ensure_upstream_archive, extract_with_self_heal, resolve_github_token_with_dotenv,
    resolve_sbm_release_assets,
};
pub use manifest::{
    ManifestMember, ReleaseManifest, acquire_release_lock, build_client_manifest_json,
    resolve_latest_release_dir_name, update_latest_release_symlink, validate_release_dir_name,
};
use package::{build_client_downloads, build_server_package};
pub use package::{
    compute_sbc_version, default_build_sbc, default_build_sbm, link_payload_into,
    validate_server_config,
};
pub use rules::parse_raw_github_source;
use rules::prepare_rule_sets;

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
    let mut cached_assets = github::UpstreamAssets::default();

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

/// Check that `text` is a lowercase 64-character hexadecimal SHA-256 digest.
pub fn is_sha256_hex(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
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
