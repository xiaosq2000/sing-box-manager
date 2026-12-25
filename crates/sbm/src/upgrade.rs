//! Safe in-place self-upgrade for local `linux-amd64` operator workstations (`sbm upgrade`).
//!
//! Security & operational invariants:
//! - Strictly refuses VPS / managed host environments (even under `--check`):
//!   `SBM_FORWARDED=1`, `SBM_LOCAL=1`, system-level systemd services (`INVOCATION_ID` under
//!   `/system.slice/` or `sbm*.service`, explicitly permitting desktop `/user.slice/` sessions),
//!   `euid == 0`, `/var/lib/sbm-reconcile`, `identity.json`, `/var/lib/sing-box-manager/sbm.db`,
//!   `/etc/systemd/system/sbm*.service`, or executables under `/usr/local/bin/` or
//!   `/opt/sing-box-manager/`.
//! - Refuses overwriting symlinked executables or non-regular files.
//! - Anti-downgrade: target SemVer precedence must be strictly greater than the running version
//!   (ignoring build metadata per SemVer 2.0.0 §10).
//! - Fail-closed supply-chain check: verifies `SHA256SUMS` (and GitHub asset `digest` if
//!   published), streams to a private same-directory temporary file, validates SHA-256,
//!   smoke-tests `<tmp> version` with a bounded timeout and clean environment, then
//!   atomically swaps into place.

use std::cmp::Ordering;
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use sbm_model::Version;
use serde::{Deserialize, Serialize};
use tokio::process::Command;

use crate::http_client::ReleaseHttpClient;
use crate::identity;
use crate::operator::OPERATOR_LOCAL_GUARD_ENV;
use crate::provision::DEFAULT_REMOTE_ROOT;
use crate::release::{
    check_github_digest, fetch_github_release, fetch_github_sha256sums,
    resolve_github_token_from_env, validate_release_repo, validate_release_semver_strict,
};

pub const UPGRADE_SCHEMA_VERSION: u32 = 1;
pub const SBM_LINUX_AMD64_ASSET: &str = "sbm-linux-amd64";
const MAX_SBM_BINARY_BYTES: u64 = 128 * 1024 * 1024;
const DEFAULT_SELF_CHECK_TIMEOUT: Duration = Duration::from_secs(5);
const VPS_UPGRADE_HINT: &str =
    "upgrade managed VPS nodes from your workstation via `sbm deploy --from-release <tag>`";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpgradeStatus {
    UpToDate,
    UpdateAvailable,
    Upgraded,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpgradeReport {
    pub schema_version: u32,
    pub status: UpgradeStatus,
    pub current_version: String,
    pub target_version: String,
    pub repo: String,
    pub exe_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

/// Environment snapshot inspected by `sbm upgrade` guardrails before any network call.
#[derive(Debug, Clone)]
pub struct UpgradeGuardContext {
    pub os: String,
    pub arch: String,
    pub exe_path: PathBuf,
    pub invoked_path: Option<PathBuf>,
    pub is_root: bool,
    pub forwarded_env: bool,
    pub local_guard_env: bool,
    pub systemd_invocation: bool,
    /// Contents of `/proc/self/cgroup` when available (used to distinguish system services
    /// under `/system.slice/` from desktop terminal sessions under `/user.slice/`).
    pub proc_cgroup: Option<String>,
    pub managed_markers: Vec<PathBuf>,
    pub managed_prefixes: Vec<PathBuf>,
}

impl UpgradeGuardContext {
    pub fn detect() -> Result<Self, String> {
        let exe_path =
            env::current_exe().map_err(|err| format!("resolve current sbm executable: {err}"))?;
        let invoked_path = detect_invoked_path(&exe_path);
        #[cfg(unix)]
        let is_root = rustix::process::geteuid().is_root();
        #[cfg(not(unix))]
        let is_root = false;

        Ok(Self {
            os: env::consts::OS.to_string(),
            arch: env::consts::ARCH.to_string(),
            exe_path,
            invoked_path,
            is_root,
            forwarded_env: env_is_truthy("SBM_FORWARDED"),
            local_guard_env: env_is_truthy(OPERATOR_LOCAL_GUARD_ENV),
            systemd_invocation: env::var_os("INVOCATION_ID").is_some_and(|v| !v.is_empty()),
            proc_cgroup: fs::read_to_string("/proc/self/cgroup").ok(),
            managed_markers: vec![
                PathBuf::from("/var/lib/sbm-reconcile"),
                PathBuf::from(identity::FILE),
                PathBuf::from("/etc/systemd/system/sbm.service"),
                PathBuf::from("/etc/systemd/system/sbm-sync.service"),
                PathBuf::from("/etc/systemd/system/sbm-tls.service"),
                PathBuf::from("/var/lib/sing-box-manager/sbm.db"),
            ],
            managed_prefixes: vec![
                PathBuf::from("/usr/local/bin"),
                PathBuf::from(DEFAULT_REMOTE_ROOT),
            ],
        })
    }
}

pub struct UpgradeOptions {
    pub current_version: String,
    pub check_only: bool,
    pub target_version: Option<String>,
    pub release_repo: String,
    pub github_api_base: String,
    pub github_token: Option<String>,
    pub http: ReleaseHttpClient,
    pub self_check_timeout: Duration,
    pub guard: UpgradeGuardContext,
}

impl UpgradeOptions {
    pub fn production(
        current_version: String,
        check_only: bool,
        target_version: Option<String>,
        release_repo: String,
    ) -> Result<Self, String> {
        Ok(Self {
            current_version,
            check_only,
            target_version,
            release_repo,
            github_api_base: "https://api.github.com".to_string(),
            github_token: resolve_github_token_from_env(|k| env::var(k).ok()),
            http: ReleaseHttpClient::default(),
            self_check_timeout: DEFAULT_SELF_CHECK_TIMEOUT,
            guard: UpgradeGuardContext::detect()?,
        })
    }
}

fn env_is_truthy(key: &str) -> bool {
    env::var(key).ok().is_some_and(|v| {
        matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    })
}

fn detect_invoked_path(current_exe: &Path) -> Option<PathBuf> {
    let raw = env::args_os().next()?;
    if raw.is_empty() {
        return None;
    }
    let candidate = PathBuf::from(&raw);
    if candidate.components().count() > 1 || candidate.is_absolute() {
        let abs = if candidate.is_absolute() {
            candidate
        } else {
            env::current_dir().ok()?.join(candidate)
        };
        return Some(abs);
    }
    // Bare command name (e.g. `sbm`): locate matching entry on PATH so symlinked
    // launchers are detected even though Linux `/proc/self/exe` resolves symlinks.
    let canonical_exe = fs::canonicalize(current_exe).ok()?;
    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        let entry = dir.join(&candidate);
        if fs::symlink_metadata(&entry).is_ok()
            && fs::canonicalize(&entry).ok().as_deref() == Some(canonical_exe.as_path())
        {
            return Some(entry);
        }
    }
    None
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    let mut has_root = false;
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => {
                out.push(comp.as_os_str());
                has_root = true;
            }
            Component::CurDir => {}
            Component::ParentDir => match out.components().next_back() {
                Some(Component::Normal(_)) => {
                    out.pop();
                }
                Some(Component::RootDir) => {}
                _ if !has_root => out.push(comp.as_os_str()),
                _ => {}
            },
            Component::Normal(s) => out.push(s),
        }
    }
    out
}

/// Detect whether `INVOCATION_ID` comes from a systemd system service (or an `sbm*.service` unit)
/// rather than an ordinary desktop terminal running under `/user.slice/`.
fn is_systemd_system_service(invocation_id_set: bool, proc_cgroup: Option<&str>) -> bool {
    if !invocation_id_set {
        return false;
    }
    let Some(raw) = proc_cgroup else {
        // Fail closed if `/proc/self/cgroup` cannot be inspected while `INVOCATION_ID` is set.
        return true;
    };
    raw.lines().any(|line| {
        let path = line.splitn(3, ':').nth(2).unwrap_or("");
        path.starts_with("/system.slice/")
            || path.ends_with("/sbm.service")
            || path.ends_with("/sbm-sync.service")
            || path.ends_with("/sbm-tls.service")
    })
}

fn is_under_any_prefix(path: &Path, prefixes: &[PathBuf]) -> Option<PathBuf> {
    let normalized = normalize_lexical(path);
    for prefix in prefixes {
        let norm_prefix = normalize_lexical(prefix);
        if normalized.starts_with(&norm_prefix) {
            return Some(norm_prefix);
        }
    }
    if let Ok(canonical) = fs::canonicalize(path) {
        for prefix in prefixes {
            let norm_prefix = normalize_lexical(prefix);
            if canonical.starts_with(&norm_prefix) {
                return Some(norm_prefix);
            }
            if let Ok(canon_prefix) = fs::canonicalize(prefix)
                && canonical.starts_with(&canon_prefix)
            {
                return Some(norm_prefix);
            }
        }
    }
    None
}

fn marker_present(path: &Path) -> bool {
    match fs::symlink_metadata(path) {
        Ok(_) => true,
        Err(err) => err.kind() == io::ErrorKind::PermissionDenied,
    }
}

/// Enforce platform, VPS managed-host redlines, and write-mode executable checks
/// strictly before any network activity.
pub fn check_upgrade_guardrails(ctx: &UpgradeGuardContext, check_only: bool) -> Result<(), String> {
    if ctx.os != "linux" || ctx.arch != "x86_64" {
        return Err(format!(
            "sbm upgrade is only supported on linux-amd64 workstations (current platform: {}-{})",
            ctx.os, ctx.arch
        ));
    }
    if ctx.forwarded_env {
        return Err(format!(
            "refusing to run `sbm upgrade` inside an SSH-forwarded session (SBM_FORWARDED=1); {VPS_UPGRADE_HINT}"
        ));
    }
    if ctx.local_guard_env {
        return Err(format!(
            "refusing to run `sbm upgrade` when {OPERATOR_LOCAL_GUARD_ENV}=1 is set; {VPS_UPGRADE_HINT}"
        ));
    }
    if is_systemd_system_service(ctx.systemd_invocation, ctx.proc_cgroup.as_deref()) {
        return Err(format!(
            "refusing to run `sbm upgrade` inside a systemd system service (INVOCATION_ID is set); {VPS_UPGRADE_HINT}"
        ));
    }
    if ctx.is_root {
        return Err(format!(
            "refusing to run `sbm upgrade` as root (euid=0); {VPS_UPGRADE_HINT}"
        ));
    }
    for marker in &ctx.managed_markers {
        if marker_present(marker) {
            return Err(format!(
                "refusing to run `sbm upgrade` on a managed VPS host (detected {}); {VPS_UPGRADE_HINT}",
                marker.display()
            ));
        }
    }
    if let Some(prefix) = is_under_any_prefix(&ctx.exe_path, &ctx.managed_prefixes) {
        return Err(format!(
            "refusing to run `sbm upgrade` for managed path {} (under {}); {VPS_UPGRADE_HINT}",
            ctx.exe_path.display(),
            prefix.display()
        ));
    }
    if let Some(ref invoked) = ctx.invoked_path
        && let Some(prefix) = is_under_any_prefix(invoked, &ctx.managed_prefixes)
    {
        return Err(format!(
            "refusing to run `sbm upgrade` for managed path {} (under {}); {VPS_UPGRADE_HINT}",
            invoked.display(),
            prefix.display()
        ));
    }

    if !check_only {
        if let Some(ref invoked) = ctx.invoked_path
            && let Ok(meta) = fs::symlink_metadata(invoked)
            && meta.file_type().is_symlink()
        {
            return Err(format!(
                "refusing to overwrite symlinked executable {}; replace it with a regular binary or upgrade its target manually",
                invoked.display()
            ));
        }
        let exe_meta = fs::symlink_metadata(&ctx.exe_path).map_err(|err| {
            format!(
                "inspect current sbm executable {}: {err}",
                ctx.exe_path.display()
            )
        })?;
        if exe_meta.file_type().is_symlink() {
            return Err(format!(
                "refusing to overwrite symlinked executable {}; replace it with a regular binary or upgrade its target manually",
                ctx.exe_path.display()
            ));
        }
        if !exe_meta.is_file() {
            return Err(format!(
                "refusing to overwrite non-regular executable path {}",
                ctx.exe_path.display()
            ));
        }
        let parent = ctx.exe_path.parent().ok_or_else(|| {
            format!(
                "cannot resolve parent directory for executable {}",
                ctx.exe_path.display()
            )
        })?;
        #[cfg(unix)]
        {
            if let Err(err) = rustix::fs::access(
                parent,
                rustix::fs::Access::WRITE_OK | rustix::fs::Access::EXEC_OK,
            ) && matches!(
                err,
                rustix::io::Errno::ACCESS | rustix::io::Errno::ROFS | rustix::io::Errno::PERM
            ) {
                return Err(format!(
                    "executable directory {} is not writable ({err})",
                    parent.display()
                ));
            }
        }
    }

    Ok(())
}

/// Run `sbm upgrade` (blocking wrapper around a single-threaded Tokio runtime).
pub fn run_upgrade(opts: &UpgradeOptions) -> Result<UpgradeReport, String> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|err| format!("build upgrade async runtime: {err}"))?;
    rt.block_on(run_upgrade_async(opts))
}

struct TempFileGuard {
    path: PathBuf,
    armed: bool,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn create_private_temp_path(parent: &Path) -> Result<TempFileGuard, String> {
    for _ in 0..8 {
        let mut rand_bytes = [0u8; 8];
        getrandom::getrandom(&mut rand_bytes)
            .map_err(|err| format!("generate random suffix for upgrade temp file: {err}"))?;
        let mut hex = String::with_capacity(16);
        for b in rand_bytes {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{b:02x}");
        }
        let candidate = parent.join(format!(".sbm-upgrade-{}-{hex}.tmp", std::process::id()));
        let mut open = OpenOptions::new();
        open.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            open.mode(0o600);
        }
        match open.open(&candidate) {
            Ok(_file) => return Ok(TempFileGuard::new(candidate)),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(format!(
                    "create temporary file in {}: {err}",
                    parent.display()
                ));
            }
        }
    }
    Err(format!(
        "failed to allocate unique temporary file in {}",
        parent.display()
    ))
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt as _;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .map_err(|err| format!("set permissions {mode:o} on {}: {err}", path.display()))
}

#[cfg(unix)]
fn compute_final_mode(exe_path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt as _;
    let orig = fs::symlink_metadata(exe_path)
        .map(|m| m.permissions().mode() & 0o777)
        .unwrap_or(0o755);
    orig | 0o700
}

fn sync_file(path: &Path) -> Result<(), String> {
    let file =
        File::open(path).map_err(|err| format!("open {} for sync: {err}", path.display()))?;
    file.sync_all()
        .map_err(|err| format!("sync {}: {err}", path.display()))
}

fn ensure_staged_regular_file(path: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|err| format!("inspect staged binary {}: {err}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "staged upgrade file {} is no longer a regular file",
            path.display()
        ));
    }
    Ok(())
}

async fn verify_staged_binary(
    staged_path: &Path,
    expected_version: &str,
    timeout: Duration,
) -> Result<(), String> {
    let expected = format!("sbm {expected_version}");
    for attempt in 0..3 {
        let mut cmd = Command::new(staged_path);
        cmd.arg("version")
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let child = match cmd.spawn() {
            Ok(c) => c,
            Err(err) if err.kind() == io::ErrorKind::ExecutableFileBusy && attempt < 2 => {
                tokio::time::sleep(Duration::from_millis(20)).await;
                continue;
            }
            Err(err) => {
                return Err(format!(
                    "self-check failed to execute {}: {err}",
                    staged_path.display()
                ));
            }
        };
        let output = tokio::time::timeout(timeout, child.wait_with_output())
            .await
            .map_err(|_| {
                format!(
                    "self-check `{}` timed out after {}ms",
                    staged_path.display(),
                    timeout.as_millis()
                )
            })?
            .map_err(|err| format!("self-check wait failed: {err}"))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!(
                "self-check `sbm version` exited with {} ({})",
                output.status,
                stderr.trim()
            ));
        }
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if stdout != expected {
            return Err(format!(
                "self-check version mismatch: expected {expected:?}, got {stdout:?}"
            ));
        }
        return Ok(());
    }
    unreachable!("self-check loop always returns")
}

/// Async entry point for `sbm upgrade` (used by CLI and integration tests).
pub async fn run_upgrade_async(opts: &UpgradeOptions) -> Result<UpgradeReport, String> {
    check_upgrade_guardrails(&opts.guard, opts.check_only)?;
    validate_release_repo(&opts.release_repo)?;

    let current_clean = opts
        .current_version
        .trim()
        .strip_prefix('v')
        .unwrap_or(opts.current_version.trim());
    let current_ver = Version::parse(current_clean)
        .map_err(|_| format!("invalid current sbm version {:?}", opts.current_version))?;

    let tag_spec = opts.target_version.as_deref().unwrap_or("latest").trim();
    if !tag_spec.eq_ignore_ascii_case("latest") {
        let bare = tag_spec.strip_prefix('v').unwrap_or(tag_spec);
        validate_release_semver_strict(bare)?;
    }

    let token = opts.github_token.as_deref();
    let release = fetch_github_release(
        &opts.http,
        &opts.github_api_base,
        &opts.release_repo,
        token,
        tag_spec,
    )
    .await?;
    let target_ver = Version::parse(&release.version)
        .map_err(|_| format!("invalid release version {:?}", release.version))?;

    let exe_path_str = opts.guard.exe_path.display().to_string();
    match target_ver.cmp_precedence(&current_ver) {
        Ordering::Less => {
            return Err(format!(
                "refusing downgrade from sbm {current_ver} to {target_ver} (current binary is newer than target release {})",
                release.tag_name
            ));
        }
        Ordering::Equal => {
            return Ok(UpgradeReport {
                schema_version: UPGRADE_SCHEMA_VERSION,
                status: UpgradeStatus::UpToDate,
                current_version: current_ver.to_string(),
                target_version: target_ver.to_string(),
                repo: opts.release_repo.clone(),
                exe_path: exe_path_str,
                sha256: None,
            });
        }
        Ordering::Greater => {}
    }

    if opts.check_only {
        return Ok(UpgradeReport {
            schema_version: UPGRADE_SCHEMA_VERSION,
            status: UpgradeStatus::UpdateAvailable,
            current_version: current_ver.to_string(),
            target_version: target_ver.to_string(),
            repo: opts.release_repo.clone(),
            exe_path: exe_path_str,
            sha256: None,
        });
    }

    let sums = fetch_github_sha256sums(&opts.http, &release.assets, token).await?;
    let expected_sha = sums
        .get(SBM_LINUX_AMD64_ASSET)
        .ok_or_else(|| format!("SHA256SUMS missing entry for {SBM_LINUX_AMD64_ASSET}"))?;
    let bin_asset = release
        .assets
        .get(SBM_LINUX_AMD64_ASSET)
        .ok_or_else(|| format!("GitHub release missing asset {SBM_LINUX_AMD64_ASSET}"))?;
    check_github_digest(bin_asset, expected_sha)?;

    let parent = opts.guard.exe_path.parent().ok_or_else(|| {
        format!(
            "cannot resolve parent directory for {}",
            opts.guard.exe_path.display()
        )
    })?;
    let mut temp_guard = create_private_temp_path(parent)?;
    let (status, written, actual_sha) = opts
        .http
        .download_to_file(
            &bin_asset.browser_download_url,
            token,
            &temp_guard.path,
            MAX_SBM_BINARY_BYTES,
        )
        .await?;
    if !(200..300).contains(&status) {
        return Err(format!(
            "downloading {SBM_LINUX_AMD64_ASSET} failed with HTTP {status}"
        ));
    }
    if written == 0 {
        return Err(format!(
            "downloaded {SBM_LINUX_AMD64_ASSET} is unexpectedly empty"
        ));
    }
    if actual_sha != *expected_sha {
        return Err(format!(
            "SHA-256 mismatch for {SBM_LINUX_AMD64_ASSET}: expected {expected_sha}, got {actual_sha}"
        ));
    }
    check_github_digest(bin_asset, &actual_sha)?;
    ensure_staged_regular_file(&temp_guard.path)?;
    sync_file(&temp_guard.path)?;

    #[cfg(unix)]
    set_mode(&temp_guard.path, 0o700)?;
    verify_staged_binary(
        &temp_guard.path,
        &target_ver.to_string(),
        opts.self_check_timeout,
    )
    .await?;

    ensure_staged_regular_file(&temp_guard.path)?;
    #[cfg(unix)]
    {
        let final_mode = compute_final_mode(&opts.guard.exe_path);
        set_mode(&temp_guard.path, final_mode)?;
    }

    fs::rename(&temp_guard.path, &opts.guard.exe_path).map_err(|err| {
        format!(
            "atomically replace {} with {}: {err}",
            opts.guard.exe_path.display(),
            temp_guard.path.display()
        )
    })?;
    temp_guard.disarm();
    if let Ok(dir_fd) = File::open(parent) {
        let _ = dir_fd.sync_all();
    }

    Ok(UpgradeReport {
        schema_version: UPGRADE_SCHEMA_VERSION,
        status: UpgradeStatus::Upgraded,
        current_version: current_ver.to_string(),
        target_version: target_ver.to_string(),
        repo: opts.release_repo.clone(),
        exe_path: exe_path_str,
        sha256: Some(actual_sha),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use sbm_crypto::sha256_hex;
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    struct TestDir(PathBuf);

    impl TestDir {
        fn new(label: &str) -> Self {
            static COUNTER: AtomicUsize = AtomicUsize::new(0);
            let seq = COUNTER.fetch_add(1, AtomicOrdering::SeqCst);
            let path = std::env::temp_dir()
                .join(format!("sbm-upgrade-{label}-{}-{seq}", std::process::id()));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            #[cfg(unix)]
            let _ = set_mode(&self.0, 0o700);
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn workstation_guard(exe_path: PathBuf) -> UpgradeGuardContext {
        UpgradeGuardContext {
            os: "linux".to_string(),
            arch: "x86_64".to_string(),
            exe_path,
            invoked_path: None,
            is_root: false,
            forwarded_env: false,
            local_guard_env: false,
            systemd_invocation: false,
            proc_cgroup: Some(
                "0::/user.slice/user-1000.slice/user@1000.service/app.slice/kitty-1.scope\n"
                    .to_string(),
            ),
            managed_markers: Vec::new(),
            managed_prefixes: vec![
                PathBuf::from("/usr/local/bin"),
                PathBuf::from(DEFAULT_REMOTE_ROOT),
            ],
        }
    }

    fn fast_http() -> ReleaseHttpClient {
        ReleaseHttpClient {
            allow_bearer_on_loopback: true,
            retry_base_delay: Duration::from_millis(1),
            max_retry_after: Duration::from_millis(20),
            ..ReleaseHttpClient::default()
        }
    }

    async fn spawn_mock_server<F>(
        build_routes: F,
    ) -> (u16, Arc<AtomicUsize>, tokio::task::JoinHandle<()>)
    where
        F: FnOnce(u16) -> BTreeMap<String, Vec<(u16, String, Vec<u8>)>>,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let routes = build_routes(port);
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = Arc::clone(&hits);
        let state = Arc::new(tokio::sync::Mutex::new(routes));

        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                hits_srv.fetch_add(1, AtomicOrdering::SeqCst);
                let mut buf = [0u8; 4096];
                let Ok(n) = sock.read(&mut buf).await else {
                    continue;
                };
                if n == 0 {
                    continue;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/")
                    .to_string();

                let mut guard = state.lock().await;
                let (status, extra_hdrs, body) = guard
                    .get_mut(&path)
                    .and_then(|q| {
                        if q.len() > 1 {
                            Some(q.remove(0))
                        } else {
                            q.first().cloned()
                        }
                    })
                    .unwrap_or((404, String::new(), b"not found".to_vec()));
                drop(guard);

                let resp_head = format!(
                    "HTTP/1.1 {status} Mock\r\n{extra_hdrs}Content-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(resp_head.as_bytes()).await;
                let _ = sock.write_all(&body).await;
            }
        });
        (port, hits, handle)
    }

    fn fake_sbm_script(version: &str) -> Vec<u8> {
        format!(
            "#!/bin/sh\nif [ \"$1\" = \"version\" ]; then\n  printf 'sbm {version}\\n'\n  exit 0\nfi\nexit 1\n"
        )
        .into_bytes()
    }

    #[test]
    fn normalize_lexical_handles_root_and_relative_parent_components() {
        assert_eq!(
            normalize_lexical(Path::new("/../usr/local/bin/sbm")),
            PathBuf::from("/usr/local/bin/sbm")
        );
        assert_eq!(
            normalize_lexical(Path::new("/usr/local/bin/../bin/sbm")),
            PathBuf::from("/usr/local/bin/sbm")
        );
        assert_eq!(
            normalize_lexical(Path::new("../../a/b/../c")),
            PathBuf::from("../../a/c")
        );
        assert_eq!(normalize_lexical(Path::new("a/../b")), PathBuf::from("b"));
    }

    #[test]
    fn guardrails_distinguish_desktop_user_slice_from_vps_system_services() {
        let dir = TestDir::new("guardrails");
        let bin = dir.path().join("sbm");
        fs::write(&bin, b"old").unwrap();

        // Standard Linux desktop terminal with INVOCATION_ID under /user.slice/ MUST be allowed.
        let mut desktop = workstation_guard(bin.clone());
        desktop.systemd_invocation = true;
        desktop.proc_cgroup = Some(
            "0::/user.slice/user-1000.slice/user@1000.service/app.slice/kitty-7583-4.scope\n"
                .to_string(),
        );
        assert!(check_upgrade_guardrails(&desktop, true).is_ok());
        assert!(check_upgrade_guardrails(&desktop, false).is_ok());

        // Systemd system service (cgroup v2, cgroup v1, or unreadable cgroup) MUST be refused.
        for cgroup in [
            Some("0::/system.slice/sbm.service\n".to_string()),
            Some("1:name=systemd:/system.slice/sbm-sync.service\n".to_string()),
            Some("0::/user.slice/user-1000.slice/user@1000.service/sbm-tls.service\n".to_string()),
            None,
        ] {
            let mut sys = desktop.clone();
            sys.proc_cgroup = cgroup;
            assert!(
                check_upgrade_guardrails(&sys, true)
                    .unwrap_err()
                    .contains("INVOCATION_ID")
            );
        }

        // Unsupported platform.
        let mut mac = desktop.clone();
        mac.os = "macos".to_string();
        mac.arch = "aarch64".to_string();
        assert!(
            check_upgrade_guardrails(&mac, true)
                .unwrap_err()
                .contains("linux-amd64")
        );

        // Root, SBM_FORWARDED, SBM_LOCAL — rejected even under --check!
        let mut root = desktop.clone();
        root.is_root = true;
        assert!(
            check_upgrade_guardrails(&root, true)
                .unwrap_err()
                .contains("root")
        );

        let mut fwd = desktop.clone();
        fwd.forwarded_env = true;
        assert!(
            check_upgrade_guardrails(&fwd, true)
                .unwrap_err()
                .contains("SBM_FORWARDED")
        );

        let mut local = desktop.clone();
        local.local_guard_env = true;
        assert!(
            check_upgrade_guardrails(&local, true)
                .unwrap_err()
                .contains("SBM_LOCAL")
        );

        // Managed host markers (Portal, Edge, and legacy Portal).
        for name in ["identity.json", "sbm-tls.service", "sbm.db"] {
            let marker = dir.path().join(name);
            fs::write(&marker, b"{}").unwrap();
            let mut vps = desktop.clone();
            vps.managed_markers = vec![marker];
            assert!(
                check_upgrade_guardrails(&vps, true)
                    .unwrap_err()
                    .contains("managed VPS")
            );
        }

        // Managed executable path (including `/../` and `..` tricks).
        for managed in [
            "/usr/local/bin/sbm",
            "/../usr/local/bin/sbm",
            "/usr/local/bin/../bin/sbm",
            "/opt/sing-box-manager/releases/current/sbm",
        ] {
            let mut g = desktop.clone();
            g.exe_path = PathBuf::from(managed);
            assert!(
                check_upgrade_guardrails(&g, true)
                    .unwrap_err()
                    .contains("managed path"),
                "failed for {managed}"
            );
        }

        // Invoked path under managed prefix even if exe_path looks local.
        let mut inv_managed = desktop.clone();
        inv_managed.invoked_path = Some(PathBuf::from("/usr/local/bin/sbm"));
        assert!(
            check_upgrade_guardrails(&inv_managed, true)
                .unwrap_err()
                .contains("managed path")
        );

        // Symlinked executable rejected in write mode (both direct exe_path and invoked_path).
        #[cfg(unix)]
        {
            let link = dir.path().join("sbm-link");
            std::os::unix::fs::symlink(&bin, &link).unwrap();
            let mut direct_sym = desktop.clone();
            direct_sym.exe_path = link.clone();
            assert!(
                check_upgrade_guardrails(&direct_sym, false)
                    .unwrap_err()
                    .contains("symlink")
            );

            let mut inv_sym = desktop.clone();
            inv_sym.invoked_path = Some(link);
            assert!(
                check_upgrade_guardrails(&inv_sym, false)
                    .unwrap_err()
                    .contains("symlink")
            );

            // Non-writable parent directory refused in write mode before any network activity.
            if !rustix::process::geteuid().is_root() {
                let ro_dir = TestDir::new("readonly");
                let ro_bin = ro_dir.path().join("sbm");
                fs::write(&ro_bin, b"old").unwrap();
                set_mode(ro_dir.path(), 0o500).unwrap();
                let ro_guard = workstation_guard(ro_bin);
                assert!(check_upgrade_guardrails(&ro_guard, true).is_ok());
                assert!(
                    check_upgrade_guardrails(&ro_guard, false)
                        .unwrap_err()
                        .contains("not writable")
                );
            }
        }
    }

    #[test]
    fn github_token_resolution_prefers_github_token_then_gh_token() {
        let mut map = BTreeMap::new();
        map.insert("GH_TOKEN", "gh-fallback");
        assert_eq!(
            resolve_github_token_from_env(|k| map.get(k).map(|v| (*v).to_string())).as_deref(),
            Some("gh-fallback")
        );
        // Empty GITHUB_TOKEN falls back to GH_TOKEN.
        map.insert("GITHUB_TOKEN", "   ");
        assert_eq!(
            resolve_github_token_from_env(|k| map.get(k).map(|v| (*v).to_string())).as_deref(),
            Some("gh-fallback")
        );
        // Non-empty GITHUB_TOKEN wins.
        map.insert("GITHUB_TOKEN", " primary-tok ");
        assert_eq!(
            resolve_github_token_from_env(|k| map.get(k).map(|v| (*v).to_string())).as_deref(),
            Some("primary-tok")
        );
    }

    #[tokio::test]
    async fn upgrade_semver_precedence_check_and_atomic_replace() {
        let dir = TestDir::new("replace");
        let exe = dir.path().join("sbm");
        let old_bytes = fake_sbm_script("0.11.1");
        fs::write(&exe, &old_bytes).unwrap();
        #[cfg(unix)]
        set_mode(&exe, 0o750).unwrap();

        let new_bytes = fake_sbm_script("0.12.0");
        let new_sha = sha256_hex(&new_bytes);
        let sums_body = format!("{new_sha}  {SBM_LINUX_AMD64_ASSET}\n").into_bytes();
        let sums_sha = sha256_hex(&sums_body);
        let rc_json = serde_json::json!({
            "tag_name": "v0.12.0-rc.1",
            "assets": []
        })
        .to_string()
        .into_bytes();

        let sums_for_srv = sums_body.clone();
        let new_for_srv = new_bytes.clone();
        let new_sha_for_srv = new_sha.clone();
        let (port, _hits, srv) = spawn_mock_server(move |port| {
            let release_json = serde_json::json!({
                "tag_name": "v0.12.0",
                "assets": [
                    {
                        "name": "SHA256SUMS",
                        "browser_download_url": format!("http://127.0.0.1:{port}/dl/SHA256SUMS"),
                        "digest": format!("sha256:{sums_sha}")
                    },
                    {
                        "name": SBM_LINUX_AMD64_ASSET,
                        "browser_download_url": format!("http://127.0.0.1:{port}/dl/sbm-linux-amd64"),
                        "digest": format!("sha256:{new_sha_for_srv}")
                    }
                ]
            })
            .to_string()
            .into_bytes();
            let mut routes = BTreeMap::new();
            routes.insert(
                "/repos/owner/repo/releases/latest".to_string(),
                vec![(200, String::new(), release_json)],
            );
            routes.insert(
                "/repos/owner/repo/releases/tags/v0.12.0-rc.1".to_string(),
                vec![(200, String::new(), rc_json)],
            );
            routes.insert(
                "/dl/SHA256SUMS".to_string(),
                vec![
                    (503, "Retry-After: 0\r\n".to_string(), b"busy".to_vec()),
                    (200, String::new(), sums_for_srv),
                ],
            );
            routes.insert(
                "/dl/sbm-linux-amd64".to_string(),
                vec![(200, String::new(), new_for_srv)],
            );
            routes
        })
        .await;

        let make_opts = |cur: &str, check_only: bool, target: Option<&str>| UpgradeOptions {
            current_version: cur.to_string(),
            check_only,
            target_version: target.map(str::to_string),
            release_repo: "owner/repo".to_string(),
            github_api_base: format!("http://127.0.0.1:{port}"),
            github_token: None,
            http: fast_http(),
            self_check_timeout: DEFAULT_SELF_CHECK_TIMEOUT,
            guard: workstation_guard(exe.clone()),
        };

        // 1. Same version and local build with build metadata -> UpToDate (SemVer 2.0.0 §10).
        for cur in ["0.12.0", "0.12.0+abc12345", "0.12.0+abc12345.dirty"] {
            let same = run_upgrade_async(&make_opts(cur, false, None))
                .await
                .unwrap();
            assert_eq!(same.status, UpgradeStatus::UpToDate, "for {cur}");
            assert!(same.sha256.is_none());
        }

        // 2. Prerelease ordering: 0.12.0-rc.1 -> 0.12.0 allowed; 0.12.0 -> 0.12.0-rc.1 refused.
        let rc_to_stable = run_upgrade_async(&make_opts("0.12.0-rc.1", true, None))
            .await
            .unwrap();
        assert_eq!(rc_to_stable.status, UpgradeStatus::UpdateAvailable);
        let stable_to_rc = run_upgrade_async(&make_opts("0.12.0", true, Some("v0.12.0-rc.1")))
            .await
            .unwrap_err();
        assert!(stable_to_rc.contains("refusing downgrade"));

        // 3. Downgrade refused even under --check.
        let down = run_upgrade_async(&make_opts("0.13.0", true, None))
            .await
            .unwrap_err();
        assert!(down.contains("refusing downgrade"));

        // 4. --check detects UpdateAvailable without overwriting exe.
        let checked = run_upgrade_async(&make_opts("0.11.1", true, None))
            .await
            .unwrap();
        assert_eq!(checked.status, UpgradeStatus::UpdateAvailable);
        assert_eq!(checked.target_version, "0.12.0");
        assert!(checked.sha256.is_none());
        assert_eq!(fs::read(&exe).unwrap(), old_bytes);

        // 5. Real upgrade recovers from 503 on SHA256SUMS, verifies, self-checks, swaps atomically, preserves mode 0o750.
        let upgraded = run_upgrade_async(&make_opts("0.11.1", false, None))
            .await
            .unwrap();
        assert_eq!(upgraded.status, UpgradeStatus::Upgraded);
        assert_eq!(upgraded.sha256.as_deref(), Some(new_sha.as_str()));
        assert_eq!(fs::read(&exe).unwrap(), new_bytes);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(
                fs::metadata(&exe).unwrap().permissions().mode() & 0o777,
                0o750
            );
        }
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);

        srv.abort();
    }

    #[tokio::test]
    async fn upgrade_rejects_tamper_digest_mismatch_self_check_failures_and_auth_errors() {
        let dir = TestDir::new("failures");
        let exe = dir.path().join("sbm");
        let orig = fake_sbm_script("0.11.1");
        fs::write(&exe, &orig).unwrap();

        // Case A: GitHub API 401 and 403 (with & without token) -> actionable hints, zero retries.
        let (p_err, hits_err, srv_err) = spawn_mock_server(|_| {
            let mut r = BTreeMap::new();
            r.insert(
                "/repos/owner/repo/releases/tags/v0.12.0".to_string(),
                vec![(403, String::new(), b"rate limit".to_vec())],
            );
            r.insert(
                "/repos/owner/repo/releases/tags/v0.12.1".to_string(),
                vec![(401, String::new(), b"bad creds".to_vec())],
            );
            r
        })
        .await;

        let make_auth_opts = |tag: &str, tok: Option<&str>| UpgradeOptions {
            current_version: "0.11.1".to_string(),
            check_only: true,
            target_version: Some(tag.to_string()),
            release_repo: "owner/repo".to_string(),
            github_api_base: format!("http://127.0.0.1:{p_err}"),
            github_token: tok.map(str::to_string),
            http: fast_http(),
            self_check_timeout: DEFAULT_SELF_CHECK_TIMEOUT,
            guard: workstation_guard(exe.clone()),
        };

        let err403_no_tok = run_upgrade_async(&make_auth_opts("v0.12.0", None))
            .await
            .unwrap_err();
        assert!(err403_no_tok.contains("HTTP 403"));
        assert!(err403_no_tok.contains("gh auth token"));

        let err403_with_tok = run_upgrade_async(&make_auth_opts("v0.12.0", Some("tok")))
            .await
            .unwrap_err();
        assert!(err403_with_tok.contains("HTTP 403"));
        assert!(err403_with_tok.contains("permission"));
        assert!(err403_with_tok.contains("gh auth token"));

        let err401 = run_upgrade_async(&make_auth_opts("v0.12.1", Some("bad")))
            .await
            .unwrap_err();
        assert!(err401.contains("HTTP 401"));
        assert!(err401.contains("gh auth token"));
        assert_eq!(hits_err.load(AtomicOrdering::SeqCst), 3);
        srv_err.abort();

        // Case B: Supply-chain and self-check failure matrix.
        let wrong_sha = sha256_hex(b"expected-different-content");
        let bad_ver_bin = fake_sbm_script("0.99.9");
        let bad_ver_sha = sha256_hex(&bad_ver_bin);
        let nonzero_bin = b"#!/bin/sh\necho boom >&2\nexit 7\n".to_vec();
        let nonzero_sha = sha256_hex(&nonzero_bin);
        let slow_bin = b"#!/bin/sh\nexec sleep 10\n".to_vec();
        let slow_sha = sha256_hex(&slow_bin);
        let valid_bin = fake_sbm_script("0.12.5");
        let valid_sha = sha256_hex(&valid_bin);

        let (pt, _hits_t, srv_t) = spawn_mock_server(move |pt| {
            let mut r = BTreeMap::new();
            let make_rel = |tag: &str,
                            sums_path: &str,
                            sums_digest: Option<&str>,
                            bin_path: &str,
                            bin_digest: Option<&str>| {
                let mut sums_obj = serde_json::json!({
                    "name": "SHA256SUMS",
                    "browser_download_url": format!("http://127.0.0.1:{pt}{sums_path}")
                });
                if let Some(d) = sums_digest {
                    sums_obj["digest"] = serde_json::json!(format!("sha256:{d}"));
                }
                let mut bin_obj = serde_json::json!({
                    "name": SBM_LINUX_AMD64_ASSET,
                    "browser_download_url": format!("http://127.0.0.1:{pt}{bin_path}")
                });
                if let Some(d) = bin_digest {
                    bin_obj["digest"] = serde_json::json!(format!("sha256:{d}"));
                }
                serde_json::json!({ "tag_name": tag, "assets": [sums_obj, bin_obj] })
                    .to_string()
                    .into_bytes()
            };

            // v0.12.0: binary tampered relative to SHA256SUMS.
            r.insert(
                "/repos/owner/repo/releases/tags/v0.12.0".to_string(),
                vec![(
                    200,
                    String::new(),
                    make_rel("v0.12.0", "/sums-tamper", None, "/bin-tamper", None),
                )],
            );
            r.insert(
                "/sums-tamper".to_string(),
                vec![(
                    200,
                    String::new(),
                    format!("{wrong_sha}  {SBM_LINUX_AMD64_ASSET}\n").into_bytes(),
                )],
            );
            r.insert(
                "/bin-tamper".to_string(),
                vec![(200, String::new(), b"tampered-binary-bytes".to_vec())],
            );

            // v0.12.1: self-check outputs mismatched version.
            r.insert(
                "/repos/owner/repo/releases/tags/v0.12.1".to_string(),
                vec![(
                    200,
                    String::new(),
                    make_rel("v0.12.1", "/sums-badver", None, "/bin-badver", None),
                )],
            );
            r.insert(
                "/sums-badver".to_string(),
                vec![(
                    200,
                    String::new(),
                    format!("{bad_ver_sha}  {SBM_LINUX_AMD64_ASSET}\n").into_bytes(),
                )],
            );
            r.insert(
                "/bin-badver".to_string(),
                vec![(200, String::new(), bad_ver_bin)],
            );

            // v0.12.2: self-check exits non-zero.
            r.insert(
                "/repos/owner/repo/releases/tags/v0.12.2".to_string(),
                vec![(
                    200,
                    String::new(),
                    make_rel("v0.12.2", "/sums-nonzero", None, "/bin-nonzero", None),
                )],
            );
            r.insert(
                "/sums-nonzero".to_string(),
                vec![(
                    200,
                    String::new(),
                    format!("{nonzero_sha}  {SBM_LINUX_AMD64_ASSET}\n").into_bytes(),
                )],
            );
            r.insert(
                "/bin-nonzero".to_string(),
                vec![(200, String::new(), nonzero_bin)],
            );

            // v0.12.3: self-check times out.
            r.insert(
                "/repos/owner/repo/releases/tags/v0.12.3".to_string(),
                vec![(
                    200,
                    String::new(),
                    make_rel("v0.12.3", "/sums-slow", None, "/bin-slow", None),
                )],
            );
            r.insert(
                "/sums-slow".to_string(),
                vec![(
                    200,
                    String::new(),
                    format!("{slow_sha}  {SBM_LINUX_AMD64_ASSET}\n").into_bytes(),
                )],
            );
            r.insert(
                "/bin-slow".to_string(),
                vec![(200, String::new(), slow_bin)],
            );

            // v0.12.4: GitHub SHA256SUMS asset digest disagrees with downloaded SHA256SUMS.
            r.insert(
                "/repos/owner/repo/releases/tags/v0.12.4".to_string(),
                vec![(
                    200,
                    String::new(),
                    make_rel(
                        "v0.12.4",
                        "/sums-valid",
                        Some(&wrong_sha),
                        "/bin-valid",
                        None,
                    ),
                )],
            );
            // v0.12.5: GitHub binary asset digest disagrees with SHA256SUMS entry.
            r.insert(
                "/repos/owner/repo/releases/tags/v0.12.5".to_string(),
                vec![(
                    200,
                    String::new(),
                    make_rel(
                        "v0.12.5",
                        "/sums-valid",
                        None,
                        "/bin-valid",
                        Some(&wrong_sha),
                    ),
                )],
            );
            r.insert(
                "/sums-valid".to_string(),
                vec![(
                    200,
                    String::new(),
                    format!("{valid_sha}  {SBM_LINUX_AMD64_ASSET}\n").into_bytes(),
                )],
            );
            r.insert(
                "/bin-valid".to_string(),
                vec![(200, String::new(), valid_bin)],
            );
            r
        })
        .await;

        for (tag, expected_err) in [
            ("v0.12.0", "SHA-256 mismatch"),
            ("v0.12.1", "self-check version mismatch"),
            ("v0.12.2", "exited with"),
            ("v0.12.3", "timed out"),
            ("v0.12.4", "GitHub digest disagrees"),
            ("v0.12.5", "GitHub digest disagrees"),
        ] {
            let err = run_upgrade_async(&UpgradeOptions {
                current_version: "0.11.1".to_string(),
                check_only: false,
                target_version: Some(tag.to_string()),
                release_repo: "owner/repo".to_string(),
                github_api_base: format!("http://127.0.0.1:{pt}"),
                github_token: None,
                http: fast_http(),
                self_check_timeout: Duration::from_millis(150),
                guard: workstation_guard(exe.clone()),
            })
            .await
            .unwrap_err();
            assert!(
                err.contains(expected_err),
                "tag {tag}: expected {expected_err:?}, got {err:?}"
            );
            assert_eq!(fs::read(&exe).unwrap(), orig, "exe mutated on {tag}");
            assert_eq!(
                fs::read_dir(dir.path()).unwrap().count(),
                1,
                "temp file leaked on {tag}"
            );
        }

        srv_t.abort();
    }
}
