//! Pluggable [`TunBackend`] trait and hardened Linux [`SystemdTunBackend`].
//!
//! Security & reliability invariants:
//! - Preflight refuses non-Linux, root invocation, WSL2, SSH sessions, containers, shared hosts,
//!   and missing administrative tools (`sudo`, `ip`, `useradd`, `systemctl`).
//! - Root unit `/etc/systemd/system/sbc-tun.service` preserves full systemd sandboxing.
//! - Root helper stages files via `cap-std::fs::Dir` (`openat2(RESOLVE_NO_SYMLINKS)` on Linux)
//!   under an exclusive `flock` on `/etc/sbc/tun-control/lock`.
//! - Typestate transaction (`Staged -> Swapped -> Started -> Verified`) restores the previous
//!   snapshot automatically via `Drop` if `sing-box check`, unit start, or verification fails.

use std::fs;
#[cfg(target_os = "linux")]
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use sbm_model::ClientOs;
use serde::{Deserialize, Serialize};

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

/// Pluggable OS TUN backend abstraction (`SystemdTunBackend` in Phase 2; macOS `utun`
/// and Windows `wintun` can implement this trait later without state-machine changes).
pub trait TunBackend: Send + Sync {
    fn preflight(&self) -> Result<(), String>;
    fn is_active(&self) -> bool;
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

/// Callback verifying that the newly started `sbc-tun.service` and `sbc-tun0` interface are healthy.
pub type TunVerifyFn =
    Arc<dyn Fn(&LinuxTunPaths, &dyn CommandRunner) -> Result<(), String> + Send + Sync>;

/// Parameters for one root-side `apply_root_tun` transaction (`sbc _tun-apply`).
pub struct RootApplyOptions {
    pub paths: LinuxTunPaths,
    pub staged_config: PathBuf,
    pub staged_bin_dir: PathBuf,
    pub staged_rules_dir: PathBuf,
    pub owner: TunOwner,
    pub euid: u32,
    pub runner: Arc<dyn CommandRunner>,
    pub verify: TunVerifyFn,
}

// ---------------------------------------------------------------------------
// Typestate transaction: Staged -> Swapped -> Started -> Verified (Drop rollback)
// ---------------------------------------------------------------------------

struct RollbackContext {
    paths: LinuxTunPaths,
    runner: Arc<dyn CommandRunner>,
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
    committed: bool,
}

impl Drop for RollbackContext {
    fn drop(&mut self) {
        if self.committed {
            let _ = fs::remove_dir_all(&self.backup_bin);
            let _ = fs::remove_dir_all(&self.backup_cfg);
            let _ = fs::remove_file(&self.backup_unit);
            return;
        }

        // Automatic rollback of partial swap/start/verify failure.
        if self.wrote_unit || self.was_active {
            let _ = self
                .runner
                .run("systemctl", &["disable", "--now", TUN_SERVICE_NAME], None);
            let _ = remove_if_present(&self.paths.active);
        }

        let mut recovery_ok = true;
        if self.have_backup_bin {
            if fs::remove_dir_all(&self.paths.binary_dir).is_err()
                || fs::rename(&self.backup_bin, &self.paths.binary_dir).is_err()
            {
                recovery_ok = false;
            }
        } else if self.replaced_bin && fs::remove_dir_all(&self.paths.binary_dir).is_err() {
            recovery_ok = false;
        }

        if self.have_backup_cfg {
            if fs::remove_dir_all(&self.paths.config_dir).is_err()
                || fs::rename(&self.backup_cfg, &self.paths.config_dir).is_err()
            {
                recovery_ok = false;
            }
        } else if self.replaced_cfg && fs::remove_dir_all(&self.paths.config_dir).is_err() {
            recovery_ok = false;
        }

        if self.wrote_unit {
            if self.have_backup_unit {
                if fs::copy(&self.backup_unit, &self.paths.unit).is_err() {
                    recovery_ok = false;
                }
            } else if remove_if_present(&self.paths.unit).is_err() {
                recovery_ok = false;
            }
            if self
                .runner
                .run("systemctl", &["daemon-reload"], None)
                .is_err()
            {
                recovery_ok = false;
            }
        }

        if recovery_ok {
            if self.was_active && self.was_enabled {
                let _ = touch_active_marker(&self.paths.active);
                let _ = self
                    .runner
                    .run("systemctl", &["enable", "--now", TUN_SERVICE_NAME], None);
            } else if self.was_active {
                let _ = touch_active_marker(&self.paths.active);
                let _ = self
                    .runner
                    .run("systemctl", &["start", TUN_SERVICE_NAME], None);
            } else if self.was_enabled {
                let _ = self
                    .runner
                    .run("systemctl", &["enable", TUN_SERVICE_NAME], None);
            }
            if self.owner_created {
                let _ = remove_if_present(&self.paths.owner);
            }
            let _ = fs::remove_dir_all(&self.backup_bin);
            let _ = fs::remove_dir_all(&self.backup_cfg);
            let _ = fs::remove_file(&self.backup_unit);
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
        if self.ctx.was_active {
            self.ctx
                .runner
                .run("systemctl", &["stop", TUN_SERVICE_NAME], None)
                .map_err(|_| "existing TUN service did not stop cleanly".to_string())?;
        }

        if self.ctx.paths.binary_dir.exists() {
            fs::rename(&self.ctx.paths.binary_dir, &self.ctx.backup_bin)
                .map_err(|err| format!("backup binary dir: {err}"))?;
            self.ctx.have_backup_bin = true;
        }
        if self.ctx.paths.config_dir.exists() {
            fs::rename(&self.ctx.paths.config_dir, &self.ctx.backup_cfg)
                .map_err(|err| format!("backup config dir: {err}"))?;
            self.ctx.have_backup_cfg = true;
        }
        if self.ctx.paths.unit.is_file() {
            let unit_bytes =
                fs::read(&self.ctx.paths.unit).map_err(|err| format!("backup unit file: {err}"))?;
            write_file_atomic(&self.ctx.backup_unit, &unit_bytes, 0o644)?;
            self.ctx.have_backup_unit = true;
        }

        fs::rename(&self.next_bin, &self.ctx.paths.binary_dir)
            .map_err(|err| format!("swap binary dir: {err}"))?;
        self.ctx.replaced_bin = true;

        fs::rename(&self.next_cfg, &self.ctx.paths.config_dir)
            .map_err(|err| format!("swap config dir: {err}"))?;
        self.ctx.replaced_cfg = true;

        let unit_text = render_tun_unit(&self.ctx.paths);
        write_file_atomic(&self.ctx.paths.unit, unit_text.as_bytes(), 0o644)?;
        self.ctx.wrote_unit = true;

        self.ctx
            .runner
            .run("systemctl", &["daemon-reload"], None)
            .map_err(|_| "systemd failed to reload TUN unit".to_string())?;

        Ok(TxSwapped { ctx: self.ctx })
    }
}

impl TxSwapped {
    fn start(self) -> Result<TxStarted, String> {
        touch_active_marker(&self.ctx.paths.active)?;
        self.ctx
            .runner
            .run("systemctl", &["enable", "--now", TUN_SERVICE_NAME], None)
            .map_err(|_| "TUN service failed to start".to_string())?;
        Ok(TxStarted { ctx: self.ctx })
    }
}

impl TxStarted {
    fn verify(self, verify: &TunVerifyFn) -> Result<TxVerified, String> {
        verify(&self.ctx.paths, self.ctx.runner.as_ref())
            .map_err(|err| format!("TUN service failed verification: {err}"))?;
        Ok(TxVerified { ctx: self.ctx })
    }
}

impl TxVerified {
    fn commit(mut self) {
        self.ctx.committed = true;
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

    // Verify or record single-user TUN ownership.
    let owner_created = ensure_tun_owner(&opts.paths.owner, &opts.owner)?;

    // Stage candidate artifacts using symlink-safe directory opens (`cap-std` / `openat2`).
    let next_bin = sibling_with_suffix(&opts.paths.binary_dir, ".next");
    let next_cfg = sibling_with_suffix(&opts.paths.config_dir, ".next");
    let _ = fs::remove_dir_all(&next_bin);
    let _ = fs::remove_dir_all(&next_cfg);

    let stage_res = (|| -> Result<(), String> {
        fs::create_dir_all(&opts.paths.state_dir)
            .map_err(|err| format!("create state dir: {err}"))?;
        stage_dir_no_symlinks(&opts.staged_bin_dir, &next_bin, true)?;
        let staged_sb = next_bin.join("sing-box");
        if !staged_sb.is_file() {
            return Err("staged TUN sing-box binary is missing".to_string());
        }
        let next_rules = next_cfg.join("rules");
        stage_dir_no_symlinks(&opts.staged_rules_dir, &next_rules, false)?;
        let next_cfg_file = next_cfg.join("config.json");
        copy_regular_no_symlinks(&opts.staged_config, &next_cfg_file, 0o640)?;

        // Validate candidate config via `sing-box check` BEFORE touching live files.
        let sb_str = staged_sb.to_string_lossy().to_string();
        let state_str = opts.paths.state_dir.to_string_lossy().to_string();
        let cfg_str = next_cfg_file.to_string_lossy().to_string();
        opts.runner
            .run(&sb_str, &["check", "-D", &state_str, "-c", &cfg_str], None)
            .map_err(|_| {
                "the TUN candidate failed sing-box check; live files were not changed".to_string()
            })?;
        Ok(())
    })();

    if let Err(err) = stage_res {
        let _ = fs::remove_dir_all(&next_bin);
        let _ = fs::remove_dir_all(&next_cfg);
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
            runner: Arc::clone(&opts.runner),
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
            committed: false,
        },
        next_bin,
        next_cfg,
    };

    let swapped = staged.swap()?;
    let started = swapped.start()?;
    let verified = started.verify(&opts.verify)?;
    verified.commit();
    Ok(())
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

fn ensure_tun_owner(owner_path: &Path, owner: &TunOwner) -> Result<bool, String> {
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
    Ok(true)
}

fn sibling_with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

fn touch_active_marker(path: &Path) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|err| format!("create {}: {err}", parent.display()))?;
    }
    write_file_atomic(path, b"", 0o644)
}

/// Copy a flat directory of regular files into `dst_dir`, refusing symlinks via
/// `cap-std::fs::Dir` (`openat2(RESOLVE_NO_SYMLINKS)` on Linux).
fn stage_dir_no_symlinks(
    src_dir: &Path,
    dst_dir: &Path,
    preserve_exec: bool,
) -> Result<(), String> {
    let meta = fs::symlink_metadata(src_dir)
        .map_err(|err| format!("stat staged dir {}: {err}", src_dir.display()))?;
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return Err(format!(
            "staged directory {} must be a real directory",
            src_dir.display()
        ));
    }
    fs::create_dir_all(dst_dir)
        .map_err(|err| format!("create staging dir {}: {err}", dst_dir.display()))?;

    #[cfg(target_os = "linux")]
    {
        let dir = cap_std::fs::Dir::open_ambient_dir(src_dir, cap_std::ambient_authority())
            .map_err(|err| format!("open staged dir {}: {err}", src_dir.display()))?;
        let entries = dir
            .entries()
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
            let name = entry.file_name();
            let mut file = dir
                .open(&name)
                .map_err(|err| format!("open staged file {:?}: {err}", name))?;
            let mut data = Vec::new();
            file.read_to_end(&mut data)
                .map_err(|err| format!("read staged file {:?}: {err}", name))?;
            let mode = if preserve_exec {
                use cap_std::fs::PermissionsExt;
                let src_mode = entry
                    .metadata()
                    .map(|m| m.permissions().mode())
                    .unwrap_or(0o644);
                if src_mode & 0o111 != 0 { 0o755 } else { 0o644 }
            } else {
                0o640
            };
            write_file_atomic(&dst_dir.join(&name), &data, mode)?;
        }
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    {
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
            write_file_atomic(&dst_dir.join(entry.file_name()), &data, mode)?;
        }
        Ok(())
    }
}

fn copy_regular_no_symlinks(src: &Path, dst: &Path, mode: u32) -> Result<(), String> {
    let meta = fs::symlink_metadata(src)
        .map_err(|err| format!("stat staged file {}: {err}", src.display()))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "staged file {} must be a regular non-symlink file",
            src.display()
        ));
    }
    #[cfg(target_os = "linux")]
    {
        let parent = src
            .parent()
            .ok_or_else(|| format!("staged file has no parent: {}", src.display()))?;
        let leaf = src
            .file_name()
            .ok_or_else(|| format!("staged file has no filename: {}", src.display()))?;
        let dir = cap_std::fs::Dir::open_ambient_dir(parent, cap_std::ambient_authority())
            .map_err(|err| format!("open parent dir {}: {err}", parent.display()))?;
        let mut file = dir
            .open(leaf)
            .map_err(|err| format!("open staged file {}: {err}", src.display()))?;
        let mut data = Vec::new();
        file.read_to_end(&mut data)
            .map_err(|err| format!("read staged file {}: {err}", src.display()))?;
        write_file_atomic(dst, &data, mode)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let data = fs::read(src).map_err(|err| format!("read {}: {err}", src.display()))?;
        write_file_atomic(dst, &data, mode)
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
    struct MockRootRunner {
        active: Mutex<bool>,
        enabled: Mutex<bool>,
        fail_start: bool,
    }

    impl CommandRunner for MockRootRunner {
        fn run(
            &self,
            program: &str,
            args: &[&str],
            _stdin: Option<&[u8]>,
        ) -> Result<String, String> {
            if program.ends_with("sing-box") && args.first() == Some(&"check") {
                return Ok(String::new());
            }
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

    #[test]
    fn typestate_transaction_commits_and_rolls_back_automatically_on_verify_failure() {
        let root = std::env::temp_dir().join(format!("sbc-tun-tx-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let paths = LinuxTunPaths::in_dir(&root);

        let stage1 = root.join("stage1");
        fs::create_dir_all(stage1.join("bin")).unwrap();
        fs::create_dir_all(stage1.join("rules")).unwrap();
        fs::write(stage1.join("bin/sing-box"), b"sb-v1").unwrap();
        fs::write(stage1.join("rules/cn.srs"), b"rules-v1").unwrap();
        fs::write(stage1.join("config.json"), b"{\"v\":1}").unwrap();

        let runner = Arc::new(MockRootRunner::default());
        apply_root_tun(RootApplyOptions {
            paths: paths.clone(),
            staged_config: stage1.join("config.json"),
            staged_bin_dir: stage1.join("bin"),
            staged_rules_dir: stage1.join("rules"),
            owner: TunOwner {
                uid: 1000,
                user: "alice".to_string(),
            },
            euid: 0,
            runner: runner.clone(),
            verify: Arc::new(|_, _| Ok(())),
        })
        .unwrap();

        assert_eq!(fs::read(&paths.binary).unwrap(), b"sb-v1");
        assert_eq!(fs::read(&paths.config).unwrap(), b"{\"v\":1}");
        assert!(paths.active.is_file());
        assert!(*runner.active.lock().unwrap());

        // Second apply fails verification -> Drop must automatically restore v1!
        let stage2 = root.join("stage2");
        fs::create_dir_all(stage2.join("bin")).unwrap();
        fs::create_dir_all(stage2.join("rules")).unwrap();
        fs::write(stage2.join("bin/sing-box"), b"sb-v2-bad").unwrap();
        fs::write(stage2.join("rules/cn.srs"), b"rules-v2").unwrap();
        fs::write(stage2.join("config.json"), b"{\"v\":2}").unwrap();

        let err = apply_root_tun(RootApplyOptions {
            paths: paths.clone(),
            staged_config: stage2.join("config.json"),
            staged_bin_dir: stage2.join("bin"),
            staged_rules_dir: stage2.join("rules"),
            owner: TunOwner {
                uid: 1000,
                user: "alice".to_string(),
            },
            euid: 0,
            runner: runner.clone(),
            verify: Arc::new(|_, _| Err("sbc-tun0 missing".to_string())),
        })
        .unwrap_err();
        assert!(err.contains("sbc-tun0 missing"));

        // Previous v1 snapshot + active state must be completely restored.
        assert_eq!(fs::read(&paths.binary).unwrap(), b"sb-v1");
        assert_eq!(fs::read(&paths.config).unwrap(), b"{\"v\":1}");
        assert!(*runner.active.lock().unwrap());

        // Stop cleans active marker and owner.
        stop_root_tun(&paths, 0, runner.as_ref()).unwrap();
        assert!(!paths.active.exists());
        assert!(!paths.owner.exists());
        assert!(!*runner.active.lock().unwrap());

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
        std::os::unix::fs::symlink("/etc/passwd", src.join("sing-box")).unwrap();
        let err = stage_dir_no_symlinks(&src, &dst, true).unwrap_err();
        assert!(err.contains("symlink"));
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
        fs::write(stage.join("config.json"), b"{}").unwrap();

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
