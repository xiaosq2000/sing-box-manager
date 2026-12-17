//! Pluggable [`TunBackend`] trait and hardened Linux [`SystemdTunBackend`].
//!
//! Security & reliability invariants:
//! - Preflight refuses non-Linux, root invocation, WSL2, SSH sessions, containers, shared hosts,
//!   and missing administrative tools (`sudo`, `ip`, `useradd`, `systemctl`).
//! - Root unit `/etc/systemd/system/sbc-tun.service` preserves full systemd sandboxing.
//! - Root helper provisions `sbc-tun:sbc-tun`, sets explicit directory/file ownership, stages
//!   candidate files via TOCTOU-free nonblocking `openat(O_NOFOLLOW | O_NONBLOCK)` + `fstat`
//!   regular-file verification under an exclusive lock on `/etc/sbc/tun-control/lock`, and runs
//!   `sing-box check` unprivileged as `sbc-tun` with clean env and supplementary groups.
//! - Typestate transaction (`Staged -> Swapped -> Started -> Verified`) runs explicit fallible
//!   rollback that confirms unit stop before restoring backups and retains backups on uncertainty.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use sbm_model::{ClientOs, RouteStrategy, Secret};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::clash::{ClashClient, PROXY_SELECTOR};
use crate::paths::{FileLock, now_utc_rfc3339, remove_if_present, write_file_atomic};
use crate::scopes::CommandRunner;

pub const TUN_INTERFACE: &str = "sbc-tun0";
pub const TUN_SERVICE_NAME: &str = "sbc-tun.service";
pub const TUN_SERVICE_USER: &str = "sbc-tun";
pub const TUN_SERVICE_GROUP: &str = "sbc-tun";
pub const TUN_ACTIVE_MARKER: &str = "/run/sbc-tun/active";

/// Paths used by the root-owned Linux TUN service (overridable for isolated tests).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinuxTunPaths {
    pub binary_dir: PathBuf,
    pub binary: PathBuf,
    pub config_dir: PathBuf,
    pub config: PathBuf,
    pub cache: PathBuf,
    pub rules_dir: PathBuf,
    pub state_dir: PathBuf,
    pub owner: PathBuf,
    pub unit: PathBuf,
    pub active: PathBuf,
    pub lock: PathBuf,
}

impl Default for LinuxTunPaths {
    fn default() -> Self {
        let state = PathBuf::from("/var/lib/sbc-tun");
        let config = PathBuf::from("/etc/sbc/tun");
        let control = PathBuf::from("/etc/sbc/tun-control");
        let binary = PathBuf::from("/usr/local/lib/sbc-tun");
        Self {
            binary: binary.join("sing-box"),
            binary_dir: binary,
            config: config.join("config.json"),
            rules_dir: config.join("rules"),
            config_dir: config,
            cache: state.join("cache.db"),
            state_dir: state,
            owner: control.join("owner"),
            unit: PathBuf::from("/etc/systemd/system").join(TUN_SERVICE_NAME),
            active: PathBuf::from(TUN_ACTIVE_MARKER),
            lock: control.join("lock"),
        }
    }
}

impl LinuxTunPaths {
    /// Construct an isolated root-like path tree inside `root` for unit tests.
    pub fn in_dir(root: &Path) -> Self {
        let state = root.join("var/lib/sbc-tun");
        let config = root.join("etc/sbc/tun");
        let control = root.join("etc/sbc/tun-control");
        let binary = root.join("usr/local/lib/sbc-tun");
        Self {
            binary: binary.join("sing-box"),
            binary_dir: binary,
            config: config.join("config.json"),
            rules_dir: config.join("rules"),
            config_dir: config,
            cache: state.join("cache.db"),
            state_dir: state,
            owner: control.join("owner"),
            unit: root.join("etc/systemd/system").join(TUN_SERVICE_NAME),
            active: root.join("run/sbc-tun/active"),
            lock: control.join("lock"),
        }
    }
}

/// Request passed to [`TunBackend::apply`].
#[derive(Debug, Clone)]
pub struct TunApplyRequest {
    pub staged_config: PathBuf,
    pub bin_dir: PathBuf,
    pub rules_dir: PathBuf,
    pub api_port: u16,
    pub source_hash: String,
    pub ipv6_policy: String,
}

/// Successful TUN activation metadata returned by [`TunBackend::apply`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunApplyResult {
    pub interface: String,
    pub api_port: u16,
    pub source_hash: String,
    pub ipv6_policy: String,
    pub since: String,
}

/// Pluggable OS TUN backend abstraction (`SystemdTunBackend` on Linux).
pub trait TunBackend: Send + Sync {
    fn preflight(&self) -> Result<(), String>;
    fn is_active(&self) -> bool;
    fn tun_paths(&self) -> LinuxTunPaths {
        LinuxTunPaths::default()
    }
    fn apply(&self, req: &TunApplyRequest) -> Result<TunApplyResult, String>;
    fn teardown(&self) -> Result<(), String>;
}

/// Non-Linux placeholder backend refusing TUN cleanly.
#[derive(Debug, Clone, Copy, Default)]
pub struct UnsupportedTunBackend;

impl TunBackend for UnsupportedTunBackend {
    fn preflight(&self) -> Result<(), String> {
        Err("TUN mode is currently available only on native Linux".to_string())
    }

    fn is_active(&self) -> bool {
        false
    }

    fn apply(&self, _req: &TunApplyRequest) -> Result<TunApplyResult, String> {
        self.preflight()?;
        unreachable!()
    }

    fn teardown(&self) -> Result<(), String> {
        Ok(())
    }
}

pub type EnvLookupFn = Box<dyn Fn(&str) -> Option<String> + Send + Sync>;
pub type PathExistsFn = Box<dyn Fn(&Path) -> bool + Send + Sync>;
pub type FileReadFn = Box<dyn Fn(&Path) -> Option<String> + Send + Sync>;
pub type ToolLookupFn = Box<dyn Fn(&str) -> Option<PathBuf> + Send + Sync>;
pub type SharedHostFn = Box<dyn Fn() -> bool + Send + Sync>;

/// Environment snapshot inspected during Linux TUN preflight checks.
pub struct LinuxHostProbe {
    pub os: ClientOs,
    pub euid: u32,
    pub getenv: EnvLookupFn,
    pub exists: PathExistsFn,
    pub read_file: FileReadFn,
    pub look_path: ToolLookupFn,
    pub shared_host: SharedHostFn,
}

/// Validate that the host is a single-user native Linux console with systemd and `/dev/net/tun`.
pub fn check_linux_tun_host(probe: &LinuxHostProbe) -> Result<(), String> {
    if probe.os != ClientOs::Linux {
        return Err("Linux TUN is available only on native Linux".to_string());
    }
    if probe.euid == 0 {
        return Err("run `sbc mode tun` as your regular user; sbc invokes sudo itself".to_string());
    }
    if (probe.look_path)("sudo").is_none() {
        return Err("sudo is required to configure the Linux TUN service".to_string());
    }
    for var in ["SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY"] {
        if (probe.getenv)(var).is_some_and(|v| !v.is_empty()) {
            return Err(
                "Linux TUN cannot be configured from a remote SSH session; run at the local console"
                    .to_string(),
            );
        }
    }
    let kernel = format!(
        "{} {}",
        (probe.read_file)(Path::new("/proc/sys/kernel/osrelease")).unwrap_or_default(),
        (probe.read_file)(Path::new("/proc/version")).unwrap_or_default()
    )
    .to_ascii_lowercase();
    if kernel.contains("microsoft") || kernel.contains("wsl") {
        return Err(
            "Linux TUN is refused under WSL2; use the Windows client or native Linux".to_string(),
        );
    }
    if (probe.read_file)(Path::new("/run/systemd/container")).is_some_and(|v| !v.trim().is_empty())
        || (probe.exists)(Path::new("/.dockerenv"))
    {
        return Err("Linux TUN is refused inside a container".to_string());
    }
    let cgroup = (probe.read_file)(Path::new("/proc/1/cgroup"))
        .unwrap_or_default()
        .to_ascii_lowercase();
    for marker in [
        "docker",
        "containerd",
        "kubepods",
        "libpod",
        "podman",
        "lxc",
    ] {
        if cgroup.contains(marker) {
            return Err("Linux TUN is refused inside a container".to_string());
        }
    }
    if !(probe.exists)(Path::new("/run/systemd/system")) {
        return Err("Linux TUN requires a running systemd system manager".to_string());
    }
    if !(probe.exists)(Path::new("/dev/net/tun")) {
        return Err("Linux TUN requires /dev/net/tun".to_string());
    }
    for tool in ["ip", "useradd", "systemctl"] {
        if (probe.look_path)(tool).is_none() {
            return Err(format!("Linux TUN requires `{tool}`, which was not found"));
        }
    }
    if (probe.shared_host)() {
        return Err(
            "Linux TUN requires a single-user machine; this host has other login accounts"
                .to_string(),
        );
    }
    Ok(())
}

/// Render the hardened `/etc/systemd/system/sbc-tun.service` unit file.
pub fn render_tun_unit(paths: &LinuxTunPaths) -> String {
    let bin_dir = paths.binary_dir.to_string_lossy();
    let bin = paths.binary.to_string_lossy();
    let cfg = paths.config.to_string_lossy();
    let state = paths.state_dir.to_string_lossy();
    let active = paths.active.to_string_lossy();
    let active_parent = paths
        .active
        .parent()
        .unwrap_or_else(|| Path::new("/run/sbc-tun"))
        .to_string_lossy();

    format!(
        "[Unit]\n\
         Description=sbc Linux TUN (sing-box)\n\
         After=network-pre.target\n\
         Wants=network-pre.target\n\
         Before=network.target\n\
         ConditionPathExists=/dev/net/tun\n\
         \n\
         [Service]\n\
         Type=simple\n\
         User={TUN_SERVICE_USER}\n\
         Group={TUN_SERVICE_GROUP}\n\
         WorkingDirectory={state}\n\
         RuntimeDirectory=sbc-tun\n\
         RuntimeDirectoryMode=0755\n\
         StateDirectory=sbc-tun\n\
         StateDirectoryMode=0700\n\
         Environment=\"LD_LIBRARY_PATH={bin_dir}\"\n\
         ExecStartPre=+/bin/touch \"{active}\"\n\
         ExecStart=\"{bin}\" run -c \"{cfg}\"\n\
         ExecStopPost=+/bin/rm -f \"{active}\"\n\
         Restart=on-failure\n\
         RestartSec=5s\n\
         AmbientCapabilities=CAP_NET_ADMIN\n\
         CapabilityBoundingSet=CAP_NET_ADMIN\n\
         NoNewPrivileges=yes\n\
         ProtectSystem=strict\n\
         ProtectHome=yes\n\
         PrivateTmp=yes\n\
         PrivateDevices=no\n\
         DevicePolicy=closed\n\
         DeviceAllow=/dev/net/tun rw\n\
         ReadWritePaths=\"{state}\" {active_parent}\n\
         RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK\n\
         LockPersonality=yes\n\
         SystemCallArchitectures=native\n\
         \n\
         [Install]\n\
         WantedBy=multi-user.target\n"
    )
}

/// Root-owned owner manifest recording which user owns the single Linux TUN installation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunOwner {
    pub uid: u32,
    pub user: String,
}

/// Abstraction over `sbc-tun` user/group provisioning and file ownership (`chown`),
/// allowing full unit testing without root privileges.
pub trait ServiceIdentityOps: Send + Sync {
    /// Ensure `sbc-tun` system account & group exist, returning `(uid, gid)`.
    fn ensure_service_account(
        &self,
        state_dir: &Path,
        runner: &dyn CommandRunner,
    ) -> Result<(u32, u32), String>;
    /// Set file/directory ownership `(uid, gid)`.
    fn chown(&self, path: &Path, uid: u32, gid: u32) -> Result<(), String>;
}

/// Real Linux `useradd` + `/etc/passwd`/`/etc/group` + `libc::chown` implementation.
#[derive(Debug, Clone, Copy, Default)]
pub struct RealServiceIdentityOps;

impl ServiceIdentityOps for RealServiceIdentityOps {
    fn ensure_service_account(
        &self,
        state_dir: &Path,
        runner: &dyn CommandRunner,
    ) -> Result<(u32, u32), String> {
        if let Some(pair) = lookup_unix_account_ids(TUN_SERVICE_USER, TUN_SERVICE_GROUP) {
            return Ok(pair);
        }
        let state_str = state_dir.to_string_lossy().to_string();
        runner
            .run(
                "useradd",
                &[
                    "--system",
                    "--no-create-home",
                    "--home-dir",
                    &state_str,
                    "--shell",
                    "/usr/sbin/nologin",
                    "--user-group",
                    TUN_SERVICE_USER,
                ],
                None,
            )
            .map_err(|_| "could not create the sbc-tun service account".to_string())?;
        lookup_unix_account_ids(TUN_SERVICE_USER, TUN_SERVICE_GROUP)
            .ok_or_else(|| "sbc-tun service account is missing after useradd".to_string())
    }

    #[cfg(unix)]
    #[allow(unsafe_code)]
    fn chown(&self, path: &Path, uid: u32, gid: u32) -> Result<(), String> {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        let c_path = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| format!("invalid NUL in path {}", path.display()))?;
        // SAFETY: `c_path` is a valid NUL-terminated path string.
        let rc = unsafe { libc::lchown(c_path.as_ptr(), uid, gid) };
        if rc != 0 {
            return Err(format!(
                "chown {} to {uid}:{gid}: {}",
                path.display(),
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    }

    #[cfg(not(unix))]
    fn chown(&self, _path: &Path, _uid: u32, _gid: u32) -> Result<(), String> {
        Ok(())
    }
}

fn lookup_unix_account_ids(user_name: &str, group_name: &str) -> Option<(u32, u32)> {
    let passwd = fs::read_to_string("/etc/passwd").ok()?;
    let uid = passwd.lines().find_map(|line| {
        let mut parts = line.split(':');
        let name = parts.next()?;
        let _pw = parts.next()?;
        let id = parts.next()?.parse::<u32>().ok()?;
        (name == user_name && id > 0).then_some(id)
    })?;
    let group = fs::read_to_string("/etc/group").ok()?;
    let gid = group.lines().find_map(|line| {
        let mut parts = line.split(':');
        let name = parts.next()?;
        let _pw = parts.next()?;
        let id = parts.next()?.parse::<u32>().ok()?;
        (name == group_name && id > 0).then_some(id)
    })?;
    Some((uid, gid))
}

/// Callback verifying candidate `sing-box check` under the unprivileged `sbc-tun` service identity.
pub type SingBoxCheckFn =
    Arc<dyn Fn(u32, u32, &Path, &Path, &Path, &Path) -> Result<(), String> + Send + Sync>;

/// Production `sing-box check` executing strictly under `(sbc_tun_uid, sbc_tun_gid)` with
/// cleared supplementary groups, clean environment (`LD_LIBRARY_PATH` only), discarded output,
/// and a 30s timeout.
pub fn run_unprivileged_sing_box_check(
    uid: u32,
    gid: u32,
    binary_dir: &Path,
    binary: &Path,
    state_dir: &Path,
    check_config: &Path,
) -> Result<(), String> {
    if uid == 0 || gid == 0 {
        return Err("refusing to run sing-box check as root".to_string());
    }
    let mut cmd = std::process::Command::new(binary);
    cmd.args([
        "check",
        "-D",
        &state_dir.to_string_lossy(),
        "-c",
        &check_config.to_string_lossy(),
    ])
    .env_clear()
    .env("LD_LIBRARY_PATH", binary_dir)
    .stdin(std::process::Stdio::null())
    .stdout(std::process::Stdio::null())
    .stderr(std::process::Stdio::null());

    #[cfg(target_os = "linux")]
    #[allow(unsafe_code)]
    unsafe {
        use std::os::unix::process::CommandExt;
        // SAFETY: async-signal-safe privilege drop to the dedicated unprivileged sbc-tun
        // account before executing the user-staged sing-box binary.
        cmd.pre_exec(move || {
            let group_list = [gid];
            if libc::setgroups(1, group_list.as_ptr()) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::setgid(gid) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::setuid(uid) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }

    let mut child = cmd
        .spawn()
        .map_err(|err| format!("spawn unprivileged sing-box check: {err}"))?;
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => return Ok(()),
            Ok(Some(status)) => return Err(format!("sing-box check failed ({status})")),
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("sing-box check timed out after 30s".to_string());
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(50)),
            Err(err) => {
                let _ = child.kill();
                return Err(format!("wait for sing-box check: {err}"));
            }
        }
    }
}

/// Callback verifying that the newly started `sbc-tun.service` and `sbc-tun0` interface are healthy.
pub type TunVerifyFn =
    Arc<dyn Fn(&LinuxTunPaths, &dyn CommandRunner) -> Result<(), String> + Send + Sync>;

/// Production Linux TUN readiness verifier: confirms `sbc-tun.service` is active, `sbc-tun0`
/// exists, Clash API is ready, and for non-`direct` routes the `proxy` selector responds.
pub fn default_linux_tun_verifier(
    paths: &LinuxTunPaths,
    runner: &dyn CommandRunner,
) -> Result<(), String> {
    let active_deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if runner
            .run(
                "systemctl",
                &["is-active", "--quiet", TUN_SERVICE_NAME],
                None,
            )
            .is_ok()
        {
            break;
        }
        if Instant::now() >= active_deadline {
            return Err("the TUN service did not become active".to_string());
        }
        std::thread::sleep(Duration::from_millis(250));
    }

    let iface_deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if runner
            .run("ip", &["-o", "link", "show", TUN_INTERFACE], None)
            .is_ok()
        {
            break;
        }
        if Instant::now() >= iface_deadline {
            return Err(format!("the {TUN_INTERFACE} interface is missing"));
        }
        std::thread::sleep(Duration::from_millis(200));
    }

    let (api_port, api_secret) = read_clash_api_from_config(&paths.config)?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|err| format!("build verifier runtime: {err}"))?;
    rt.block_on(async move {
        let client = ClashClient::new(api_port, Secret::new(api_secret));
        client
            .wait_ready(Duration::from_secs(15))
            .await
            .map_err(|err| format!("the TUN Clash API did not become ready: {err}"))?;
        let (mode, _) = client
            .modes()
            .await
            .map_err(|err| format!("read active TUN route mode: {err}"))?;
        if mode != RouteStrategy::Direct {
            client
                .delay(PROXY_SELECTOR, Duration::from_secs(10))
                .await
                .map_err(|err| {
                    format!(
                        "selected proxy is unavailable in TUN mode {}: {err}",
                        mode.as_str()
                    )
                })?;
        }
        Ok(())
    })
}

/// Extract `(port, secret)` from `experimental.clash_api` in a TUN `config.json`.
pub fn read_clash_api_from_config(config_path: &Path) -> Result<(u16, String), String> {
    let raw = fs::read(config_path)
        .map_err(|err| format!("read TUN config {}: {err}", config_path.display()))?;
    let root: Value = serde_json::from_slice(&raw)
        .map_err(|err| format!("parse TUN config {}: {err}", config_path.display()))?;
    let controller = root["experimental"]["clash_api"]["external_controller"]
        .as_str()
        .ok_or_else(|| {
            "TUN config has no experimental.clash_api.external_controller".to_string()
        })?;
    let secret = root["experimental"]["clash_api"]["secret"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "TUN config has no experimental.clash_api.secret".to_string())?;
    let (_, port_text) = controller
        .rsplit_once(':')
        .ok_or_else(|| "invalid TUN clash_api external_controller".to_string())?;
    let port: u16 = port_text
        .parse()
        .ok()
        .filter(|&p| p > 0)
        .ok_or_else(|| "invalid TUN clash_api port".to_string())?;
    Ok((port, secret.to_string()))
}

/// Parameters for one root-side `apply_root_tun` transaction (`sbc _tun-apply`).
pub struct RootApplyOptions {
    pub paths: LinuxTunPaths,
    pub staged_config: PathBuf,
    pub staged_bin_dir: PathBuf,
    pub staged_rules_dir: PathBuf,
    pub owner: TunOwner,
    pub euid: u32,
    pub runner: Arc<dyn CommandRunner>,
    pub identity: Arc<dyn ServiceIdentityOps>,
    pub checker: SingBoxCheckFn,
    pub verify: TunVerifyFn,
}

// ---------------------------------------------------------------------------
// Typestate transaction: Staged -> Swapped -> Started -> Verified
// ---------------------------------------------------------------------------

struct RollbackContext {
    paths: LinuxTunPaths,
    verify: TunVerifyFn,
    runner: Arc<dyn CommandRunner>,
    identity: Arc<dyn ServiceIdentityOps>,
    service_uid: u32,
    service_gid: u32,
    backup_bin: PathBuf,
    backup_cfg: PathBuf,
    backup_unit: PathBuf,
    have_backup_bin: bool,
    have_backup_cfg: bool,
    have_backup_unit: bool,
    replaced_bin: bool,
    replaced_cfg: bool,
    wrote_unit: bool,
    was_active: bool,
    was_enabled: bool,
    owner_created: bool,
    disarmed: bool,
}

impl RollbackContext {
    /// Explicit fallible rollback: confirms unit stop BEFORE touching live files, restores
    /// each completed backup independently (handling partial-swap `NotFound`), retains backups
    /// on uncertainty, and returns the exact combined error.
    fn rollback(mut self, cause: String) -> String {
        self.disarmed = true;
        let mut recovery_errors: Vec<String> = Vec::new();

        if self.wrote_unit || self.was_active {
            let disable_res =
                self.runner
                    .run("systemctl", &["disable", "--now", TUN_SERVICE_NAME], None);
            let stop_confirmed = disable_res.is_ok()
                && query_systemd_unit_state(self.runner.as_ref())
                    .is_ok_and(|(_, active, file)| is_unit_stopped_and_disabled(&active, &file));
            if !stop_confirmed {
                // Keep .backup paths and active marker intact so operator/retry knows state is uncertain.
                return format!(
                    "{cause}; TUN stop is unconfirmed (capture may remain active; recovery backups retained)"
                );
            }
            if let Err(err) = remove_if_present(&self.paths.active) {
                recovery_errors.push(err);
            }
        }

        if self.have_backup_bin {
            if let Err(err) = remove_dir_all_if_present(&self.paths.binary_dir).and_then(|()| {
                fs::rename(&self.backup_bin, &self.paths.binary_dir)
                    .map_err(|e| format!("restore binary dir: {e}"))
            }) {
                recovery_errors.push(err);
            }
        } else if self.replaced_bin
            && let Err(err) = remove_dir_all_if_present(&self.paths.binary_dir)
        {
            recovery_errors.push(err);
        }

        if self.have_backup_cfg {
            if let Err(err) = remove_dir_all_if_present(&self.paths.config_dir).and_then(|()| {
                fs::rename(&self.backup_cfg, &self.paths.config_dir)
                    .map_err(|e| format!("restore config dir: {e}"))
            }) {
                recovery_errors.push(err);
            }
        } else if self.replaced_cfg
            && let Err(err) = remove_dir_all_if_present(&self.paths.config_dir)
        {
            recovery_errors.push(err);
        }

        if self.wrote_unit {
            if self.have_backup_unit {
                if let Err(err) = fs::read(&self.backup_unit)
                    .map_err(|e| format!("read unit backup: {e}"))
                    .and_then(|bytes| write_file_atomic(&self.paths.unit, &bytes, 0o644))
                    .and_then(|()| self.identity.chown(&self.paths.unit, 0, 0))
                {
                    recovery_errors.push(err);
                }
            } else if let Err(err) = remove_if_present(&self.paths.unit) {
                recovery_errors.push(err);
            }
            if let Err(err) = self.runner.run("systemctl", &["daemon-reload"], None) {
                recovery_errors.push(format!("daemon-reload during rollback: {err}"));
            }
        }

        if recovery_errors.is_empty() {
            let restart_res = if self.was_active && self.was_enabled {
                touch_active_marker(&self.paths.active, self.identity.as_ref()).and_then(|()| {
                    self.runner
                        .run("systemctl", &["enable", "--now", TUN_SERVICE_NAME], None)
                        .map(|_| ())
                })
            } else if self.was_active {
                touch_active_marker(&self.paths.active, self.identity.as_ref()).and_then(|()| {
                    self.runner
                        .run("systemctl", &["start", TUN_SERVICE_NAME], None)
                        .map(|_| ())
                })
            } else if self.was_enabled {
                self.runner
                    .run("systemctl", &["enable", TUN_SERVICE_NAME], None)
                    .map(|_| ())
            } else {
                Ok(())
            };
            if let Err(err) = restart_res {
                recovery_errors.push(format!("restore prior TUN unit state: {err}"));
            } else if self.was_active
                && let Err(err) = (self.verify)(&self.paths, self.runner.as_ref())
            {
                // systemd returns before sing-box finishes bringing up the
                // data path. Verify the restored config, not the candidate.
                recovery_errors.push(format!("restored TUN service failed verification: {err}"));
            }
        }

        if recovery_errors.is_empty() {
            if self.owner_created {
                let _ = remove_if_present(&self.paths.owner);
            }
            let _ = remove_dir_all_if_present(&self.backup_bin);
            let _ = remove_dir_all_if_present(&self.backup_cfg);
            let _ = remove_if_present(&self.backup_unit);
            let _ = (self.service_uid, self.service_gid);
            cause
        } else {
            format!(
                "{cause}; rollback incomplete (recovery backups retained): {}",
                recovery_errors.join("; ")
            )
        }
    }

    fn commit(mut self) {
        self.disarmed = true;
        let _ = remove_dir_all_if_present(&self.backup_bin);
        let _ = remove_dir_all_if_present(&self.backup_cfg);
        let _ = remove_if_present(&self.backup_unit);
    }
}

impl Drop for RollbackContext {
    fn drop(&mut self) {
        if self.disarmed {
            return;
        }
        // Panic safety net only; normal error paths call explicit `rollback(cause)`.
        if self.wrote_unit || self.was_active {
            let _ = self
                .runner
                .run("systemctl", &["disable", "--now", TUN_SERVICE_NAME], None);
        }
    }
}

struct TxStaged {
    ctx: RollbackContext,
    next_bin: PathBuf,
    next_cfg: PathBuf,
}

struct TxSwapped {
    ctx: RollbackContext,
}

struct TxStarted {
    ctx: RollbackContext,
}

struct TxVerified {
    ctx: RollbackContext,
}

impl TxStaged {
    fn swap(mut self) -> Result<TxSwapped, String> {
        if self.ctx.was_active
            && self
                .ctx
                .runner
                .run("systemctl", &["stop", TUN_SERVICE_NAME], None)
                .is_err()
        {
            return Err(self
                .ctx
                .rollback("existing TUN service did not stop cleanly".to_string()));
        }

        if self.ctx.paths.binary_dir.exists() {
            if let Err(err) = fs::rename(&self.ctx.paths.binary_dir, &self.ctx.backup_bin) {
                return Err(self.ctx.rollback(format!("backup binary dir: {err}")));
            }
            self.ctx.have_backup_bin = true;
        }
        if self.ctx.paths.config_dir.exists() {
            if let Err(err) = fs::rename(&self.ctx.paths.config_dir, &self.ctx.backup_cfg) {
                return Err(self.ctx.rollback(format!("backup config dir: {err}")));
            }
            self.ctx.have_backup_cfg = true;
        }
        if self.ctx.paths.unit.is_file() {
            let backup_res = fs::read(&self.ctx.paths.unit)
                .map_err(|err| format!("backup unit file: {err}"))
                .and_then(|bytes| write_file_atomic(&self.ctx.backup_unit, &bytes, 0o644))
                .and_then(|()| self.ctx.identity.chown(&self.ctx.backup_unit, 0, 0));
            if let Err(err) = backup_res {
                return Err(self.ctx.rollback(err));
            }
            self.ctx.have_backup_unit = true;
        }

        if let Err(err) = fs::rename(&self.next_bin, &self.ctx.paths.binary_dir) {
            return Err(self.ctx.rollback(format!("swap binary dir: {err}")));
        }
        self.ctx.replaced_bin = true;

        if let Err(err) = fs::rename(&self.next_cfg, &self.ctx.paths.config_dir) {
            return Err(self.ctx.rollback(format!("swap config dir: {err}")));
        }
        self.ctx.replaced_cfg = true;

        let unit_text = render_tun_unit(&self.ctx.paths);
        if let Err(err) = write_file_atomic(&self.ctx.paths.unit, unit_text.as_bytes(), 0o644)
            .and_then(|()| self.ctx.identity.chown(&self.ctx.paths.unit, 0, 0))
        {
            return Err(self.ctx.rollback(err));
        }
        self.ctx.wrote_unit = true;

        if self
            .ctx
            .runner
            .run("systemctl", &["daemon-reload"], None)
            .is_err()
        {
            return Err(self
                .ctx
                .rollback("systemd failed to reload TUN unit".to_string()));
        }

        Ok(TxSwapped { ctx: self.ctx })
    }
}

impl TxSwapped {
    fn start(self) -> Result<TxStarted, String> {
        if let Err(err) = touch_active_marker(&self.ctx.paths.active, self.ctx.identity.as_ref()) {
            return Err(self.ctx.rollback(err));
        }
        if self
            .ctx
            .runner
            .run("systemctl", &["enable", "--now", TUN_SERVICE_NAME], None)
            .is_err()
        {
            return Err(self.ctx.rollback("TUN service failed to start".to_string()));
        }
        Ok(TxStarted { ctx: self.ctx })
    }
}

impl TxStarted {
    fn verify(self) -> Result<TxVerified, String> {
        if let Err(err) = (self.ctx.verify)(&self.ctx.paths, self.ctx.runner.as_ref()) {
            return Err(self
                .ctx
                .rollback(format!("TUN service failed verification: {err}")));
        }
        Ok(TxVerified { ctx: self.ctx })
    }
}

impl TxVerified {
    fn commit(self) {
        self.ctx.commit();
    }
}

/// Execute one root-side transactional Linux TUN apply (`Staged -> Swapped -> Started -> Verified`).
pub fn apply_root_tun(opts: RootApplyOptions) -> Result<(), String> {
    if opts.euid != 0 {
        return Err("Linux TUN apply must run as root".to_string());
    }
    if opts.owner.uid == 0 {
        return Err("Linux TUN owner must be a non-root user".to_string());
    }

    if let Some(control_dir) = opts.paths.lock.parent() {
        ensure_dir_mode_owner(control_dir, 0o755, 0, 0, opts.identity.as_ref())?;
    }
    let _lock = FileLock::acquire(&opts.paths.lock)?;

    // Reject unresolved backup dirs from an interrupted prior rollback.
    let backup_bin = sibling_with_suffix(&opts.paths.binary_dir, ".backup");
    let backup_cfg = sibling_with_suffix(&opts.paths.config_dir, ".backup");
    let backup_unit = sibling_with_suffix(&opts.paths.unit, ".backup");
    for existing in [&backup_bin, &backup_cfg, &backup_unit] {
        if fs::symlink_metadata(existing).is_ok() {
            return Err(
                "unresolved TUN .backup paths exist; restore or remove them before retrying"
                    .to_string(),
            );
        }
    }

    // Ensure dedicated `sbc-tun` user/group and parent directories with exact traversal permissions.
    let (svc_uid, svc_gid) = opts
        .identity
        .ensure_service_account(&opts.paths.state_dir, opts.runner.as_ref())?;
    if let Some(etc_sbc) = opts.paths.config_dir.parent() {
        ensure_dir_mode_owner(etc_sbc, 0o755, 0, 0, opts.identity.as_ref())?;
    }
    ensure_dir_mode_owner(
        &opts.paths.state_dir,
        0o700,
        svc_uid,
        svc_gid,
        opts.identity.as_ref(),
    )?;

    // Verify or record single-user TUN ownership.
    let owner_created = ensure_tun_owner(&opts.paths.owner, &opts.owner, opts.identity.as_ref())?;

    // Stage candidate artifacts using TOCTOU-free nonblocking openat(O_NOFOLLOW) + fstat.
    let next_bin = sibling_with_suffix(&opts.paths.binary_dir, ".next");
    let next_cfg = sibling_with_suffix(&opts.paths.config_dir, ".next");
    let _ = remove_dir_all_if_present(&next_bin);
    let _ = remove_dir_all_if_present(&next_cfg);

    let stage_res = (|| -> Result<(), String> {
        ensure_dir_mode_owner(&next_bin, 0o755, 0, 0, opts.identity.as_ref())?;
        stage_dir_no_symlinks(
            &opts.staged_bin_dir,
            &next_bin,
            true,
            0,
            0,
            opts.identity.as_ref(),
        )?;
        // A sudo prompt can leave time for the user-side object to change.
        // Verify the copied executable and libraries before running even the check.
        if let Some(id) = opts.staged_bin_dir.file_name().and_then(|n| n.to_str())
            && id != "bin"
        {
            crate::store::verify_tun_core_copy(&next_bin, id)?;
        }
        let staged_sb = next_bin.join("sing-box");
        if !staged_sb.is_file() {
            return Err("staged TUN sing-box binary is missing".to_string());
        }

        ensure_dir_mode_owner(&next_cfg, 0o750, 0, svc_gid, opts.identity.as_ref())?;
        let next_rules = next_cfg.join("rules");
        ensure_dir_mode_owner(&next_rules, 0o750, 0, svc_gid, opts.identity.as_ref())?;
        stage_dir_no_symlinks(
            &opts.staged_rules_dir,
            &next_rules,
            false,
            0,
            svc_gid,
            opts.identity.as_ref(),
        )?;

        let next_cfg_file = next_cfg.join("config.json");
        copy_regular_no_symlinks(
            &opts.staged_config,
            &next_cfg_file,
            0o640,
            0,
            svc_gid,
            opts.identity.as_ref(),
        )?;

        // Verify all referenced rule sets are local snapshots present in `next_rules`,
        // and build a temporary check.json pointing at `next_rules` for unprivileged validation.
        let check_bytes =
            validate_local_rules_and_prepare_check(&next_cfg_file, &next_rules, &opts.paths.cache)?;
        let check_file = next_cfg.join("check.json");
        write_file_atomic(&check_file, &check_bytes, 0o640)?;
        opts.identity.chown(&check_file, 0, svc_gid)?;

        let check_res = (opts.checker)(
            svc_uid,
            svc_gid,
            &next_bin,
            &staged_sb,
            &opts.paths.state_dir,
            &check_file,
        );
        let _ = remove_if_present(&check_file);
        check_res.map_err(|_| {
            "the TUN candidate failed unprivileged sing-box check; live files were not changed"
                .to_string()
        })?;
        Ok(())
    })();

    if let Err(err) = stage_res {
        let _ = remove_dir_all_if_present(&next_bin);
        let _ = remove_dir_all_if_present(&next_cfg);
        if owner_created {
            let _ = remove_if_present(&opts.paths.owner);
        }
        return Err(err);
    }

    let was_active = opts
        .runner
        .run(
            "systemctl",
            &["is-active", "--quiet", TUN_SERVICE_NAME],
            None,
        )
        .is_ok();
    let was_enabled = opts
        .runner
        .run(
            "systemctl",
            &["is-enabled", "--quiet", TUN_SERVICE_NAME],
            None,
        )
        .is_ok();

    let staged = TxStaged {
        ctx: RollbackContext {
            paths: opts.paths,
            verify: opts.verify,
            runner: Arc::clone(&opts.runner),
            identity: Arc::clone(&opts.identity),
            service_uid: svc_uid,
            service_gid: svc_gid,
            backup_bin,
            backup_cfg,
            backup_unit,
            have_backup_bin: false,
            have_backup_cfg: false,
            have_backup_unit: false,
            replaced_bin: false,
            replaced_cfg: false,
            wrote_unit: false,
            was_active,
            was_enabled,
            owner_created,
            disarmed: false,
        },
        next_bin,
        next_cfg,
    };

    let swapped = staged.swap()?;
    let started = swapped.start()?;
    let verified = started.verify()?;
    verified.commit();
    Ok(())
}

/// Validate that every `route.rule_set` entry in the staged TUN config is `type: "local"`
/// backed by a present `.srs` file in `next_rules`, returning a rewritten JSON buffer whose
/// rule paths point to `next_rules` for pre-swap `sing-box check`.
fn validate_local_rules_and_prepare_check(
    config_path: &Path,
    next_rules: &Path,
    cache_path: &Path,
) -> Result<Vec<u8>, String> {
    let raw = fs::read(config_path).map_err(|err| format!("read staged TUN config: {err}"))?;
    let mut root: Value =
        serde_json::from_slice(&raw).map_err(|err| format!("parse staged TUN config: {err}"))?;

    if let Some(sets) = root
        .get_mut("route")
        .and_then(|r| r.get_mut("rule_set"))
        .and_then(Value::as_array_mut)
    {
        for item in sets {
            let Some(obj) = item.as_object_mut() else {
                continue;
            };
            let kind = obj.get("type").and_then(Value::as_str).unwrap_or("");
            if kind != "local" {
                return Err(format!(
                    "TUN config rule set {:?} must be `local`, found {kind:?}",
                    obj.get("tag")
                ));
            }
            let path_str = obj
                .get("path")
                .and_then(Value::as_str)
                .ok_or_else(|| "TUN local rule set is missing `path`".to_string())?;
            let leaf = Path::new(path_str)
                .file_name()
                .and_then(|n| n.to_str())
                .filter(|n| !n.is_empty() && *n != "." && *n != "..")
                .ok_or_else(|| format!("invalid TUN rule path: {path_str:?}"))?;
            let staged_rule = next_rules.join(leaf);
            if !staged_rule.is_file() {
                return Err(format!(
                    "missing staged TUN rule snapshot `{leaf}` in {}",
                    next_rules.display()
                ));
            }
            obj.insert(
                "path".to_string(),
                Value::String(staged_rule.to_string_lossy().to_string()),
            );
        }
    }

    if let Some(cache) = root
        .get_mut("experimental")
        .and_then(|e| e.get_mut("cache_file"))
        .and_then(Value::as_object_mut)
    {
        cache.insert(
            "path".to_string(),
            Value::String(cache_path.to_string_lossy().to_string()),
        );
    }

    serde_json::to_vec_pretty(&root).map_err(|err| format!("serialize check.json: {err}"))
}

/// Root-side TUN stop (`sbc _tun-off`): disables & stops unit, confirms inactive+disabled,
/// and removes `/run/sbc-tun/active` and owner manifest.
pub fn stop_root_tun(
    paths: &LinuxTunPaths,
    euid: u32,
    runner: &dyn CommandRunner,
) -> Result<(), String> {
    if euid != 0 {
        return Err("Linux TUN stop must run as root".to_string());
    }
    let _lock = FileLock::acquire(&paths.lock)?;

    let unconfirmed =
        || "TUN stop is unconfirmed; capture may still be active — run `sbc off` again".to_string();
    let (load_state, active_state, unit_file_state) =
        query_systemd_unit_state(runner).map_err(|_| unconfirmed())?;
    let unit_present =
        load_state != "not-found" || !is_unit_stopped_and_disabled(&active_state, &unit_file_state);
    if unit_present {
        runner
            .run("systemctl", &["disable", "--now", TUN_SERVICE_NAME], None)
            .map_err(|_| unconfirmed())?;
    }
    let (_, active_after, file_after) =
        query_systemd_unit_state(runner).map_err(|_| unconfirmed())?;
    if !is_unit_stopped_and_disabled(&active_after, &file_after) {
        return Err(unconfirmed());
    }

    let _ = remove_if_present(&paths.active)?;
    let _ = remove_if_present(&paths.owner)?;
    Ok(())
}

fn query_systemd_unit_state(
    runner: &dyn CommandRunner,
) -> Result<(String, String, String), String> {
    let out = runner.run(
        "systemctl",
        &[
            "show",
            "--property=LoadState,ActiveState,UnitFileState",
            "--value",
            TUN_SERVICE_NAME,
        ],
        None,
    )?;
    let lines: Vec<String> = out.lines().map(|l| l.trim().to_string()).collect();
    let get = |idx: usize| lines.get(idx).cloned().unwrap_or_default();
    Ok((get(0), get(1), get(2)))
}

fn is_unit_stopped_and_disabled(active_state: &str, unit_file_state: &str) -> bool {
    let stopped = matches!(active_state, "" | "inactive" | "failed");
    let disabled = matches!(unit_file_state, "" | "disabled" | "masked" | "static");
    stopped && disabled
}

fn ensure_dir_mode_owner(
    path: &Path,
    mode: u32,
    uid: u32,
    gid: u32,
    identity: &dyn ServiceIdentityOps,
) -> Result<(), String> {
    fs::create_dir_all(path).map_err(|err| format!("create {}: {err}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
            .map_err(|err| format!("chmod {}: {err}", path.display()))?;
    }
    #[cfg(not(unix))]
    let _ = mode;
    identity.chown(path, uid, gid)
}

fn ensure_tun_owner(
    owner_path: &Path,
    owner: &TunOwner,
    identity: &dyn ServiceIdentityOps,
) -> Result<bool, String> {
    if owner_path.is_file() {
        let raw = fs::read(owner_path).map_err(|err| format!("read TUN owner manifest: {err}"))?;
        let existing: TunOwner = serde_json::from_slice(&raw)
            .map_err(|err| format!("parse TUN owner manifest: {err}"))?;
        if existing.uid != owner.uid {
            return Err(format!(
                "Linux TUN is owned by {}; disable TUN as that user first",
                existing.user
            ));
        }
        return Ok(false);
    }
    let data = serde_json::to_vec(owner).map_err(|err| err.to_string())?;
    write_file_atomic(owner_path, &data, 0o640)?;
    identity.chown(owner_path, 0, 0)?;
    Ok(true)
}

fn sibling_with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

fn remove_dir_all_if_present(path: &Path) -> Result<(), String> {
    match fs::remove_dir_all(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!("remove dir {}: {err}", path.display())),
    }
}

fn touch_active_marker(path: &Path, identity: &dyn ServiceIdentityOps) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        ensure_dir_mode_owner(parent, 0o755, 0, 0, identity)?;
    }
    write_file_atomic(path, b"", 0o644)?;
    identity.chown(path, 0, 0)
}

/// TOCTOU-free, FIFO-safe directory staging using `rustix::fs::openat` (`O_NOFOLLOW | O_NONBLOCK`)
/// + `fstat` regular-file verification on Linux.
fn stage_dir_no_symlinks(
    src_dir: &Path,
    dst_dir: &Path,
    preserve_exec: bool,
    uid: u32,
    gid: u32,
    identity: &dyn ServiceIdentityOps,
) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        use rustix::fs::{FileType, Mode, OFlags, RawDir, fstat, open, openat};
        use std::ffi::OsStr;
        use std::io::Read;
        use std::os::unix::ffi::OsStrExt;

        let dir_fd = open(
            src_dir,
            OFlags::RDONLY
                | OFlags::DIRECTORY
                | OFlags::NOFOLLOW
                | OFlags::NONBLOCK
                | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|err| format!("open staged dir {}: {err}", src_dir.display()))?;

        // Enumerate entries directly from the anchored directory FD (zero second pathname lookup).
        let mut names: Vec<std::ffi::OsString> = Vec::new();
        let mut raw_buf = [std::mem::MaybeUninit::<u8>::uninit(); 8192];
        let mut raw_dir = RawDir::new(&dir_fd, &mut raw_buf);
        while let Some(entry_res) = raw_dir.next() {
            let entry =
                entry_res.map_err(|err| format!("read staged dir {}: {err}", src_dir.display()))?;
            let bytes = entry.file_name().to_bytes();
            if bytes == b"." || bytes == b".." {
                continue;
            }
            names.push(OsStr::from_bytes(bytes).to_os_string());
        }
        names.sort();

        for name in names {
            let child_fd = match openat(
                &dir_fd,
                &name,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                Mode::empty(),
            ) {
                Ok(fd) => fd,
                Err(rustix::io::Errno::LOOP) => {
                    return Err("refusing symlink inside staged TUN directory".to_string());
                }
                Err(rustix::io::Errno::ISDIR) => continue,
                Err(err) => return Err(format!("open staged entry {name:?}: {err}")),
            };
            let st =
                fstat(&child_fd).map_err(|err| format!("fstat staged entry {name:?}: {err}"))?;
            let ftype = FileType::from_raw_mode(st.st_mode);
            if ftype == FileType::Directory {
                continue;
            }
            if ftype != FileType::RegularFile {
                return Err(format!(
                    "staged TUN entry {name:?} must be a regular file (refusing special/FIFO)"
                ));
            }
            let mut file = fs::File::from(child_fd);
            let mut data = Vec::new();
            file.read_to_end(&mut data)
                .map_err(|err| format!("read staged entry {name:?}: {err}"))?;
            let mode = if preserve_exec {
                if st.st_mode & 0o111 != 0 {
                    0o755
                } else {
                    0o644
                }
            } else {
                0o640
            };
            let target = dst_dir.join(&name);
            write_file_atomic(&target, &data, mode)?;
            identity.chown(&target, uid, gid)?;
        }
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    {
        let meta = fs::symlink_metadata(src_dir)
            .map_err(|err| format!("stat staged dir {}: {err}", src_dir.display()))?;
        if !meta.is_dir() || meta.file_type().is_symlink() {
            return Err(format!(
                "staged directory {} must be a real directory",
                src_dir.display()
            ));
        }
        let entries = fs::read_dir(src_dir)
            .map_err(|err| format!("read staged dir {}: {err}", src_dir.display()))?;
        for entry_res in entries {
            let entry = entry_res.map_err(|err| format!("read entry: {err}"))?;
            let ft = entry
                .file_type()
                .map_err(|err| format!("stat staged entry: {err}"))?;
            if ft.is_symlink() {
                return Err("refusing symlink inside staged TUN directory".to_string());
            }
            if !ft.is_file() {
                continue;
            }
            let data = fs::read(entry.path())
                .map_err(|err| format!("read {}: {err}", entry.path().display()))?;
            let mode = if preserve_exec { 0o755 } else { 0o640 };
            let target = dst_dir.join(entry.file_name());
            write_file_atomic(&target, &data, mode)?;
            identity.chown(&target, uid, gid)?;
        }
        Ok(())
    }
}

fn copy_regular_no_symlinks(
    src: &Path,
    dst: &Path,
    mode: u32,
    uid: u32,
    gid: u32,
    identity: &dyn ServiceIdentityOps,
) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        use rustix::fs::{FileType, Mode, OFlags, fstat, open, openat};
        use std::io::Read;

        let parent = src
            .parent()
            .ok_or_else(|| format!("staged file has no parent: {}", src.display()))?;
        let leaf = src
            .file_name()
            .ok_or_else(|| format!("staged file has no filename: {}", src.display()))?;
        let dir_fd = open(
            parent,
            OFlags::RDONLY
                | OFlags::DIRECTORY
                | OFlags::NOFOLLOW
                | OFlags::NONBLOCK
                | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|err| format!("open staged parent {}: {err}", parent.display()))?;
        let fd = openat(
            &dir_fd,
            leaf,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|err| {
            if err == rustix::io::Errno::LOOP {
                format!("staged file {} must not be a symlink", src.display())
            } else {
                format!("open staged file {}: {err}", src.display())
            }
        })?;
        let st = fstat(&fd).map_err(|err| format!("fstat {}: {err}", src.display()))?;
        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
            return Err(format!(
                "staged file {} must be a regular file",
                src.display()
            ));
        }
        let mut file = fs::File::from(fd);
        let mut data = Vec::new();
        file.read_to_end(&mut data)
            .map_err(|err| format!("read {}: {err}", src.display()))?;
        write_file_atomic(dst, &data, mode)?;
        identity.chown(dst, uid, gid)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let meta = fs::symlink_metadata(src)
            .map_err(|err| format!("stat staged file {}: {err}", src.display()))?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "staged file {} must be a regular non-symlink file",
                src.display()
            ));
        }
        let data = fs::read(src).map_err(|err| format!("read {}: {err}", src.display()))?;
        write_file_atomic(dst, &data, mode)?;
        identity.chown(dst, uid, gid)
    }
}

/// User-side Linux [`TunBackend`] delegating privileged apply/teardown to `sudo -- <self> _tun-apply|_tun-off`.
pub struct SystemdTunBackend<R: CommandRunner> {
    pub sbc_bin: PathBuf,
    pub paths: LinuxTunPaths,
    pub runner: R,
}

impl<R: CommandRunner> TunBackend for SystemdTunBackend<R> {
    fn preflight(&self) -> Result<(), String> {
        let probe = LinuxHostProbe {
            os: crate::paths::Layout::current_os(),
            euid: current_euid(),
            getenv: Box::new(|k| std::env::var(k).ok()),
            exists: Box::new(|p| p.exists()),
            read_file: Box::new(|p| fs::read_to_string(p).ok()),
            look_path: Box::new(find_in_path_or_sbin),
            shared_host: Box::new(crate::trust::is_shared_host),
        };
        check_linux_tun_host(&probe)
    }

    fn is_active(&self) -> bool {
        if fs::symlink_metadata(&self.paths.active).is_ok() {
            return true;
        }
        self.runner
            .run(
                "systemctl",
                &["is-active", "--quiet", TUN_SERVICE_NAME],
                None,
            )
            .is_ok()
    }

    fn tun_paths(&self) -> LinuxTunPaths {
        self.paths.clone()
    }

    fn apply(&self, req: &TunApplyRequest) -> Result<TunApplyResult, String> {
        let bin = self.sbc_bin.to_string_lossy().to_string();
        let cfg = req.staged_config.to_string_lossy().to_string();
        let bin_dir = req.bin_dir.to_string_lossy().to_string();
        let rules_dir = req.rules_dir.to_string_lossy().to_string();
        self.runner.run(
            "sudo",
            &[
                "--",
                &bin,
                "_tun-apply",
                "--config",
                &cfg,
                "--bin-dir",
                &bin_dir,
                "--rules-dir",
                &rules_dir,
            ],
            None,
        )?;
        Ok(TunApplyResult {
            interface: TUN_INTERFACE.to_string(),
            api_port: req.api_port,
            source_hash: req.source_hash.clone(),
            ipv6_policy: req.ipv6_policy.clone(),
            since: now_utc_rfc3339(),
        })
    }

    fn teardown(&self) -> Result<(), String> {
        let bin = self.sbc_bin.to_string_lossy().to_string();
        self.runner.run("sudo", &["--", &bin, "_tun-off"], None)?;
        Ok(())
    }
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn current_euid() -> u32 {
    // SAFETY: libc::geteuid has no preconditions and always succeeds.
    unsafe { libc::geteuid() }
}

#[cfg(not(unix))]
fn current_euid() -> u32 {
    1000
}

fn find_in_path_or_sbin(tool: &str) -> Option<PathBuf> {
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join(tool);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    for dir in ["/usr/sbin", "/sbin", "/usr/bin", "/bin"] {
        let candidate = Path::new(dir).join(tool);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    fn ok_probe() -> LinuxHostProbe {
        LinuxHostProbe {
            os: ClientOs::Linux,
            euid: 1000,
            getenv: Box::new(|_| None),
            exists: Box::new(|p| {
                p == Path::new("/run/systemd/system") || p == Path::new("/dev/net/tun")
            }),
            read_file: Box::new(|p| {
                if p == Path::new("/proc/sys/kernel/osrelease") {
                    Some("6.12.0-generic".to_string())
                } else {
                    Some(String::new())
                }
            }),
            look_path: Box::new(|t| Some(PathBuf::from(format!("/usr/sbin/{t}")))),
            shared_host: Box::new(|| false),
        }
    }

    #[test]
    fn preflight_refuses_wsl_ssh_container_and_shared_hosts() {
        assert!(check_linux_tun_host(&ok_probe()).is_ok());

        let mut ssh = ok_probe();
        ssh.getenv = Box::new(|k| (k == "SSH_CONNECTION").then(|| "1 2 3 4".to_string()));
        assert!(check_linux_tun_host(&ssh).unwrap_err().contains("SSH"));

        let mut wsl = ok_probe();
        wsl.read_file = Box::new(|_| Some("6.6.36-microsoft-standard-WSL2".to_string()));
        assert!(check_linux_tun_host(&wsl).unwrap_err().contains("WSL2"));

        let mut shared = ok_probe();
        shared.shared_host = Box::new(|| true);
        assert!(
            check_linux_tun_host(&shared)
                .unwrap_err()
                .contains("single-user")
        );

        let mut root = ok_probe();
        root.euid = 0;
        assert!(check_linux_tun_host(&root).unwrap_err().contains("sudo"));
    }

    #[test]
    fn unit_template_preserves_systemd_hardening() {
        let unit = render_tun_unit(&LinuxTunPaths::default());
        for needle in [
            "User=sbc-tun",
            "AmbientCapabilities=CAP_NET_ADMIN",
            "CapabilityBoundingSet=CAP_NET_ADMIN",
            "NoNewPrivileges=yes",
            "ProtectSystem=strict",
            "ProtectHome=yes",
            "DevicePolicy=closed",
            "DeviceAllow=/dev/net/tun rw",
            "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK",
            "LockPersonality=yes",
            "SystemCallArchitectures=native",
            "/run/sbc-tun/active",
        ] {
            assert!(
                unit.contains(needle),
                "missing hardening directive: {needle}"
            );
        }
    }

    #[derive(Default)]
    struct MockIdentity {
        chowns: Mutex<Vec<(PathBuf, u32, u32)>>,
    }

    impl ServiceIdentityOps for MockIdentity {
        fn ensure_service_account(
            &self,
            _state_dir: &Path,
            _runner: &dyn CommandRunner,
        ) -> Result<(u32, u32), String> {
            Ok((998, 998))
        }

        fn chown(&self, path: &Path, uid: u32, gid: u32) -> Result<(), String> {
            self.chowns
                .lock()
                .unwrap()
                .push((path.to_path_buf(), uid, gid));
            Ok(())
        }
    }

    #[derive(Default)]
    struct MockRootRunner {
        active: Mutex<bool>,
        enabled: Mutex<bool>,
        fail_start: bool,
        fail_disable: bool,
    }

    impl CommandRunner for MockRootRunner {
        fn run(
            &self,
            program: &str,
            args: &[&str],
            _stdin: Option<&[u8]>,
        ) -> Result<String, String> {
            if program == "systemctl" {
                match args.first().copied().unwrap_or("") {
                    "is-active" => {
                        return if *self.active.lock().unwrap() {
                            Ok(String::new())
                        } else {
                            Err("inactive".to_string())
                        };
                    }
                    "is-enabled" => {
                        return if *self.enabled.lock().unwrap() {
                            Ok(String::new())
                        } else {
                            Err("disabled".to_string())
                        };
                    }
                    "enable" => {
                        if self.fail_start {
                            return Err("start failed".to_string());
                        }
                        *self.enabled.lock().unwrap() = true;
                        if args.contains(&"--now") {
                            *self.active.lock().unwrap() = true;
                        }
                    }
                    "start" => *self.active.lock().unwrap() = true,
                    "stop" => *self.active.lock().unwrap() = false,
                    "disable" => {
                        if self.fail_disable {
                            return Err("disable failed".to_string());
                        }
                        *self.enabled.lock().unwrap() = false;
                        if args.contains(&"--now") {
                            *self.active.lock().unwrap() = false;
                        }
                    }
                    "show" => {
                        let a = if *self.active.lock().unwrap() {
                            "active"
                        } else {
                            "inactive"
                        };
                        let e = if *self.enabled.lock().unwrap() {
                            "enabled"
                        } else {
                            "disabled"
                        };
                        return Ok(format!("loaded\n{a}\n{e}\n"));
                    }
                    _ => {}
                }
            }
            Ok(String::new())
        }
    }

    fn ok_checker() -> SingBoxCheckFn {
        Arc::new(|uid, gid, bin_dir, binary, _, check_cfg| {
            assert_eq!(binary, bin_dir.join("sing-box"));
            assert!(
                bin_dir
                    .file_name()
                    .unwrap()
                    .to_string_lossy()
                    .ends_with(".next")
            );
            assert_eq!(uid, 998);
            assert_eq!(gid, 998);
            assert!(check_cfg.is_file());
            Ok(())
        })
    }

    fn local_rule_config_json(rule_leaf: &str, version: u32) -> String {
        serde_json::json!({
            "version": version,
            "route": {
                "rule_set": [
                    { "type": "local", "tag": "GeoSite-CN", "format": "binary", "path": format!("/etc/sbc/tun/rules/{rule_leaf}") }
                ]
            },
            "experimental": {
                "cache_file": { "enabled": true, "path": "/var/lib/sbc-tun/cache.db" },
                "clash_api": { "external_controller": "127.0.0.1:19091", "secret": "tun-secret" }
            }
        })
        .to_string()
    }

    #[test]
    fn typestate_transaction_provisions_ownership_commits_and_rolls_back_on_verify_failure() {
        let root = std::env::temp_dir().join(format!("sbc-tun-tx-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let paths = LinuxTunPaths::in_dir(&root);

        let stage1 = root.join("stage1");
        let layout = crate::paths::Layout {
            exe_suffix: String::new(),
            ..crate::paths::Layout::in_dir(&root)
        };
        let core1 = crate::store::tests::publish_fixture(&layout, b"sb-v1");
        fs::create_dir_all(stage1.join("rules")).unwrap();
        fs::write(stage1.join("rules/cn.srs"), b"rules-v1").unwrap();
        fs::write(
            stage1.join("config.json"),
            local_rule_config_json("cn.srs", 1),
        )
        .unwrap();

        let runner = Arc::new(MockRootRunner::default());
        let identity = Arc::new(MockIdentity::default());
        apply_root_tun(RootApplyOptions {
            paths: paths.clone(),
            staged_config: stage1.join("config.json"),
            staged_bin_dir: layout.core_snapshot_dir(&core1.content_id).unwrap(),
            staged_rules_dir: stage1.join("rules"),
            owner: TunOwner {
                uid: 1000,
                user: "alice".to_string(),
            },
            euid: 0,
            runner: runner.clone(),
            identity: identity.clone(),
            checker: ok_checker(),
            verify: Arc::new(|_, _| Ok(())),
        })
        .unwrap();

        assert_eq!(fs::read(&paths.binary).unwrap(), b"sb-v1");
        assert!(paths.active.is_file());
        assert!(*runner.active.lock().unwrap());
        // Verify sbc-tun group ownership was applied to staged config.
        assert!(
            identity
                .chowns
                .lock()
                .unwrap()
                .iter()
                .any(|(p, uid, gid)| p.ends_with("config.json") && *uid == 0 && *gid == 998)
        );

        // Second apply fails verification -> explicit rollback must restore v1 cleanly.
        let stage2 = root.join("stage2");
        fs::create_dir_all(stage2.join("rules")).unwrap();
        let core2 = crate::store::tests::publish_fixture(&layout, b"sb-v2");
        let dir2 = layout.core_snapshot_dir(&core2.content_id).unwrap();
        assert_eq!(fs::read(&paths.binary).unwrap(), b"sb-v1");
        assert_eq!(
            fs::read(paths.rules_dir.join("cn.srs")).unwrap(),
            b"rules-v1"
        );
        fs::write(stage2.join("rules/cn.srs"), b"rules-v2").unwrap();
        fs::write(
            stage2.join("config.json"),
            local_rule_config_json("cn.srs", 2),
        )
        .unwrap();

        let reapply = |verify: TunVerifyFn| {
            apply_root_tun(RootApplyOptions {
                paths: paths.clone(),
                staged_config: stage2.join("config.json"),
                staged_bin_dir: dir2.clone(),
                staged_rules_dir: stage2.join("rules"),
                owner: TunOwner {
                    uid: 1000,
                    user: "alice".to_string(),
                },
                euid: 0,
                runner: runner.clone(),
                identity: identity.clone(),
                checker: ok_checker(),
                verify,
            })
        };
        let checked = Arc::new(Mutex::new(Vec::new()));
        let calls = checked.clone();
        let err = reapply(Arc::new(move |paths, _| {
            let binary = fs::read(&paths.binary).unwrap();
            calls.lock().unwrap().push(binary.clone());
            if binary == b"sb-v2" {
                return Err("sbc-tun0 missing".into());
            }
            assert_eq!(
                fs::read(paths.rules_dir.join("cn.srs")).unwrap(),
                b"rules-v1"
            );
            Ok(())
        }))
        .unwrap_err();
        assert_eq!(err, "TUN service failed verification: sbc-tun0 missing");
        assert_eq!(*checked.lock().unwrap(), [b"sb-v2", b"sb-v1"]);
        assert_eq!(fs::read(&paths.binary).unwrap(), b"sb-v1");
        assert!(*runner.active.lock().unwrap());

        // A changed user file during a sudo prompt must not reach the checker.
        fs::write(dir2.join("sing-box"), b"changed").unwrap();
        let err = reapply(Arc::new(|_, _| Ok(()))).unwrap_err();
        assert!(err.contains("changed while staging"));
        assert_eq!(fs::read(&paths.binary).unwrap(), b"sb-v1");
        assert_eq!(
            fs::read(paths.rules_dir.join("cn.srs")).unwrap(),
            b"rules-v1"
        );
        crate::store::tests::publish_fixture(&layout, b"sb-v2");
        reapply(Arc::new(|_, _| Ok(()))).unwrap();
        assert_eq!(fs::read(&paths.binary).unwrap(), b"sb-v2");
        assert_eq!(
            fs::read(paths.rules_dir.join("cn.srs")).unwrap(),
            b"rules-v2"
        );
        crate::store::verify_core_snapshot(&layout, &core1).unwrap();

        // A successful systemctl start is not a successful recovery.
        let err = reapply(Arc::new(|_, _| Err("controller unavailable".into()))).unwrap_err();
        assert!(err.contains("rollback incomplete"), "{err}");
        assert!(
            err.contains("restored TUN service failed verification"),
            "{err}"
        );
        assert!(paths.active.exists());

        // Stop cleans active marker and owner.
        stop_root_tun(&paths, 0, runner.as_ref()).unwrap();
        assert!(!paths.active.exists());
        assert!(!paths.owner.exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn rollback_retains_backups_and_active_marker_when_stop_is_unconfirmed() {
        let root = std::env::temp_dir().join(format!("sbc-tun-unconf-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let paths = LinuxTunPaths::in_dir(&root);

        let stage = root.join("stage");
        fs::create_dir_all(stage.join("bin")).unwrap();
        fs::create_dir_all(stage.join("rules")).unwrap();
        fs::write(stage.join("bin/sing-box"), b"sb-new").unwrap();
        fs::write(stage.join("rules/cn.srs"), b"r").unwrap();
        fs::write(
            stage.join("config.json"),
            local_rule_config_json("cn.srs", 1),
        )
        .unwrap();

        let runner = Arc::new(MockRootRunner {
            fail_disable: true,
            ..MockRootRunner::default()
        });
        let err = apply_root_tun(RootApplyOptions {
            paths: paths.clone(),
            staged_config: stage.join("config.json"),
            staged_bin_dir: stage.join("bin"),
            staged_rules_dir: stage.join("rules"),
            owner: TunOwner {
                uid: 1000,
                user: "alice".to_string(),
            },
            euid: 0,
            runner,
            identity: Arc::new(MockIdentity::default()),
            checker: ok_checker(),
            verify: Arc::new(|_, _| Err("verify failed".to_string())),
        })
        .unwrap_err();
        assert!(err.contains("unconfirmed"));
        // Must NOT remove active marker while capture may still be running!
        assert!(paths.active.is_file());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn rejects_remote_rule_sets_or_missing_local_snapshots() {
        let root = std::env::temp_dir().join(format!("sbc-tun-rules-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let paths = LinuxTunPaths::in_dir(&root);

        let stage = root.join("stage");
        fs::create_dir_all(stage.join("bin")).unwrap();
        fs::create_dir_all(stage.join("rules")).unwrap();
        fs::write(stage.join("bin/sing-box"), b"sb").unwrap();
        fs::write(
            stage.join("config.json"),
            r#"{"route":{"rule_set":[{"type":"remote","tag":"GeoSite-CN","url":"https://example.com/a.srs"}]}}"#,
        )
        .unwrap();

        let err = apply_root_tun(RootApplyOptions {
            paths: paths.clone(),
            staged_config: stage.join("config.json"),
            staged_bin_dir: stage.join("bin"),
            staged_rules_dir: stage.join("rules"),
            owner: TunOwner {
                uid: 1000,
                user: "alice".to_string(),
            },
            euid: 0,
            runner: Arc::new(MockRootRunner::default()),
            identity: Arc::new(MockIdentity::default()),
            checker: ok_checker(),
            verify: Arc::new(|_, _| Ok(())),
        })
        .unwrap_err();
        assert!(err.contains("local"));

        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn staging_rejects_symlinks() {
        let root = std::env::temp_dir().join(format!("sbc-tun-sym-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let src = root.join("src");
        let dst = root.join("dst");
        fs::create_dir_all(&src).unwrap();
        fs::create_dir_all(&dst).unwrap();
        std::os::unix::fs::symlink("/etc/passwd", src.join("sing-box")).unwrap();
        let err =
            stage_dir_no_symlinks(&src, &dst, true, 0, 0, &MockIdentity::default()).unwrap_err();
        assert!(err.contains("symlink"));
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn staging_rejects_fifo_without_blocking() {
        let root = std::env::temp_dir().join(format!("sbc-tun-fifo-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let src = root.join("src");
        let dst = root.join("dst");
        fs::create_dir_all(&src).unwrap();
        fs::create_dir_all(&dst).unwrap();
        let fifo = src.join("sing-box");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("mkfifo");
        assert!(status.success());
        let err =
            stage_dir_no_symlinks(&src, &dst, true, 0, 0, &MockIdentity::default()).unwrap_err();
        assert!(err.contains("regular file"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn start_failure_rolls_back_fresh_install_and_removes_owner() {
        let root = std::env::temp_dir().join(format!("sbc-tun-fresh-rb-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let paths = LinuxTunPaths::in_dir(&root);

        let stage = root.join("stage");
        fs::create_dir_all(stage.join("bin")).unwrap();
        fs::create_dir_all(stage.join("rules")).unwrap();
        fs::write(stage.join("bin/sing-box"), b"sb-fresh").unwrap();
        fs::write(stage.join("rules/cn.srs"), b"rules").unwrap();
        fs::write(
            stage.join("config.json"),
            local_rule_config_json("cn.srs", 1),
        )
        .unwrap();

        let runner = Arc::new(MockRootRunner {
            fail_start: true,
            ..MockRootRunner::default()
        });
        let err = apply_root_tun(RootApplyOptions {
            paths: paths.clone(),
            staged_config: stage.join("config.json"),
            staged_bin_dir: stage.join("bin"),
            staged_rules_dir: stage.join("rules"),
            owner: TunOwner {
                uid: 1000,
                user: "alice".to_string(),
            },
            euid: 0,
            runner,
            identity: Arc::new(MockIdentity::default()),
            checker: ok_checker(),
            verify: Arc::new(|_, _| Ok(())),
        })
        .unwrap_err();
        assert!(err.contains("failed to start"));
        assert!(!paths.binary_dir.exists());
        assert!(!paths.config_dir.exists());
        assert!(!paths.unit.exists());
        assert!(!paths.owner.exists());
        assert!(!paths.active.exists());

        let _ = fs::remove_dir_all(&root);
    }
}
