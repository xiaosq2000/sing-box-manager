use super::archive::{extract_into_cache_atomically, validate_host_archive};
use super::{
    EXECUTABLE_ARCHIVE_MODE, PLATFORMS, PlatformSpec, REGULAR_ARCHIVE_MODE, ReleaseBuilderOptions,
    SHA256SUMS_FILENAME, UPSTREAM_DIR_NAME, UPSTREAM_VERSION_MARKER, copy_bounded,
    digest_sidecar_path, is_sha256_hex, load_cached_digest, open_prebuilt, set_unix_mode,
    sha256_file, write_cached_digest,
};
use crate::http_client::ReleaseHttpClient;
use sbm_crypto::sha256_hex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

const MAX_GITHUB_API_BYTES: usize = 8 * 1024 * 1024;
const MAX_SHA256SUMS_BYTES: usize = 1024 * 1024;
const MAX_ARCHIVE_BYTES: u64 = 256 * 1024 * 1024;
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
pub(super) fn resolve_github_token_with_dotenv(
    dotenv: &BTreeMap<String, String>,
) -> Option<String> {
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

pub(super) async fn resolve_commit(
    http: &ReleaseHttpClient,
    github_api_base: &str,
    github_token: Option<&str>,
    repo: &str,
    revision: &str,
) -> Result<String, String> {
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
    Ok(sha)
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

#[derive(Default)]
pub(super) struct UpstreamAssets(Option<BTreeMap<String, GithubReleaseAsset>>);

#[allow(clippy::too_many_arguments)]
pub(super) fn ensure_upstream_archive(
    rt: &tokio::runtime::Runtime,
    http: &ReleaseHttpClient,
    github_api_base: &str,
    github_token: Option<&str>,
    cache_root: &Path,
    version: &str,
    platform: &PlatformSpec,
    cached_assets: &mut UpstreamAssets,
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

    let assets = fetch_github_release_assets(
        rt,
        http,
        github_api_base,
        github_token,
        &tag,
        &mut cached_assets.0,
    )?;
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

#[allow(clippy::too_many_arguments)]
pub(super) fn extract_with_self_heal(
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
    cached_assets: &mut UpstreamAssets,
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

pub(super) struct PrebuiltSbmRelease {
    pub(super) version: String,
    pub(super) sbm_binary: PathBuf,
    pub(super) sbc_archives: BTreeMap<String, PathBuf>,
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

pub(super) fn resolve_sbm_release_assets(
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

#[cfg(test)]
mod tests {
    use super::*;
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
}
