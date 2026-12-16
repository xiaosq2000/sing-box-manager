//! Platform adapter wiring (`ServiceManager`, `ShellEnvAdapter`, `DesktopProxy`, `TunBackend`,
//! `CaptureController`, `ClashClient`, `DiagnosticRequester`, and terminal secret prompts).

use std::env;
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use crossterm::terminal;
use sbc_core::clash::ClashClient;
use sbc_core::diagnostic::{BeforeDialHook, DiagnosticRequester, ProxyEndpoint};
use sbc_core::paths::{Layout, current_uid};
#[cfg(windows)]
use sbc_core::scopes::WindowsDesktopProxy;
use sbc_core::scopes::{
    CommandRunner, DesktopProxy, DockerDaemon, GnomeDesktopProxy, MacOsDesktopProxy,
    RealCommandRunner, ScopeState, is_gnome_session,
};
use sbc_core::service::{
    LaunchdUserService, ServiceManager, SystemdUserService, WindowsTaskService,
};
#[cfg(windows)]
use sbc_core::state_machine::WindowsShellEnv;
use sbc_core::state_machine::{
    CaptureController, PosixShellEnv, ReadinessCheckFn, ShellEnvAdapter,
};
use sbc_core::storage::{
    CaptureMode, ClientConfig, ClientState, ClientStorage, CredentialsStore, resolve_local_auth,
};
use sbc_core::trust::is_shared_host;
use sbc_core::tun::{
    LinuxTunPaths, SystemdTunBackend, TunApplyRequest, TunApplyResult, TunBackend,
    UnsupportedTunBackend,
};
#[cfg(windows)]
use sbc_core::win32::{WindowsEnvironment, native::NativeWindowsRegistry};
use sbm_config::LocalProxyAuth;
use sbm_model::{ClientOs, Secret};

use crate::build_version;

/// Concrete platform user service manager.
pub enum PlatformService {
    Linux(SystemdUserService<RealCommandRunner>),
    Darwin(LaunchdUserService<RealCommandRunner>),
    Windows(WindowsTaskService<RealCommandRunner>),
}

impl PlatformService {
    pub fn detect(layout: &Layout) -> Result<Self, String> {
        match Layout::current_os() {
            ClientOs::Linux => {
                let home = user_home_dir()?;
                let cfg_root = env::var("XDG_CONFIG_HOME")
                    .ok()
                    .filter(|v| !v.trim().is_empty())
                    .map(PathBuf::from)
                    .unwrap_or_else(|| home.join(".config"));
                Ok(Self::Linux(SystemdUserService {
                    unit_dir: cfg_root.join("systemd").join("user"),
                    sbc_bin: layout.sbc_binary(),
                    runner: RealCommandRunner,
                }))
            }
            ClientOs::Darwin => {
                let home = user_home_dir()?;
                Ok(Self::Darwin(LaunchdUserService {
                    agents_dir: home.join("Library").join("LaunchAgents"),
                    sbc_bin: layout.sbc_binary(),
                    log_path: layout.log_file(),
                    uid: current_uid(),
                    runner: RealCommandRunner,
                }))
            }
            ClientOs::Windows => {
                let user_id = detect_windows_user_id(&RealCommandRunner)?;
                Ok(Self::Windows(WindowsTaskService {
                    tasks_dir: layout.tasks_dir(),
                    sbc_bin: layout.sbc_binary(),
                    user_id,
                    runner: RealCommandRunner,
                }))
            }
        }
    }
}

impl ServiceManager for PlatformService {
    fn install(&self) -> Result<(), String> {
        match self {
            Self::Linux(s) => s.install(),
            Self::Darwin(s) => s.install(),
            Self::Windows(s) => s.install(),
        }
    }

    fn start(&self) -> Result<(), String> {
        match self {
            Self::Linux(s) => s.start(),
            Self::Darwin(s) => s.start(),
            Self::Windows(s) => s.start(),
        }
    }

    fn stop(&self) -> Result<(), String> {
        match self {
            Self::Linux(s) => s.stop(),
            Self::Darwin(s) => s.stop(),
            Self::Windows(s) => s.stop(),
        }
    }

    fn restart(&self) -> Result<(), String> {
        match self {
            Self::Linux(s) => s.restart(),
            Self::Darwin(s) => s.restart(),
            Self::Windows(s) => s.restart(),
        }
    }

    fn is_active(&self) -> bool {
        match self {
            Self::Linux(s) => s.is_active(),
            Self::Darwin(s) => s.is_active(),
            Self::Windows(s) => s.is_active(),
        }
    }

    fn remove(&self) -> Result<(), String> {
        match self {
            Self::Linux(s) => s.remove(),
            Self::Darwin(s) => s.remove(),
            Self::Windows(s) => s.remove(),
        }
    }
}

/// Concrete platform shell environment adapter.
pub enum PlatformShellEnv {
    Posix(PosixShellEnv),
    #[cfg(windows)]
    Windows(WindowsShellEnv<NativeWindowsRegistry>),
}

impl PlatformShellEnv {
    pub fn detect(layout: &Layout) -> Self {
        #[cfg(windows)]
        {
            let _ = layout;
            Self::Windows(WindowsShellEnv {
                env: WindowsEnvironment::new(NativeWindowsRegistry),
            })
        }
        #[cfg(not(windows))]
        {
            Self::Posix(PosixShellEnv {
                layout: layout.clone(),
            })
        }
    }
}

impl ShellEnvAdapter for PlatformShellEnv {
    fn enable(&self, port: u16, auth: Option<&LocalProxyAuth>) -> Result<(), String> {
        match self {
            Self::Posix(p) => p.enable(port, auth),
            #[cfg(windows)]
            Self::Windows(w) => w.enable(port, auth),
        }
    }

    fn disable(&self, port: u16, auth: Option<&LocalProxyAuth>) -> Result<(), String> {
        match self {
            Self::Posix(p) => p.disable(port, auth),
            #[cfg(windows)]
            Self::Windows(w) => w.disable(port, auth),
        }
    }
}

/// Concrete platform desktop system-proxy adapter.
pub enum PlatformDesktop {
    Gnome(GnomeDesktopProxy<RealCommandRunner>),
    MacOs(MacOsDesktopProxy<RealCommandRunner>),
    #[cfg(windows)]
    Windows(WindowsDesktopProxy<NativeWindowsRegistry>),
}

impl PlatformDesktop {
    pub fn detect() -> Option<Self> {
        match Layout::current_os() {
            ClientOs::Linux => {
                if is_gnome_session(|k| env::var(k).ok()) {
                    Some(Self::Gnome(GnomeDesktopProxy {
                        runner: RealCommandRunner,
                    }))
                } else {
                    None
                }
            }
            ClientOs::Darwin => MacOsDesktopProxy::detect(RealCommandRunner)
                .ok()
                .map(Self::MacOs),
            ClientOs::Windows => {
                #[cfg(windows)]
                {
                    Some(Self::Windows(WindowsDesktopProxy::new(
                        NativeWindowsRegistry,
                    )))
                }
                #[cfg(not(windows))]
                {
                    None
                }
            }
        }
    }
}

impl DesktopProxy for PlatformDesktop {
    fn name(&self) -> &str {
        match self {
            Self::Gnome(g) => g.name(),
            Self::MacOs(m) => m.name(),
            #[cfg(windows)]
            Self::Windows(w) => w.name(),
        }
    }

    fn state(&self, port: u16) -> Result<ScopeState, String> {
        match self {
            Self::Gnome(g) => g.state(port),
            Self::MacOs(m) => m.state(port),
            #[cfg(windows)]
            Self::Windows(w) => w.state(port),
        }
    }

    fn enable(&self, port: u16) -> Result<(), String> {
        match self {
            Self::Gnome(g) => g.enable(port),
            Self::MacOs(m) => m.enable(port),
            #[cfg(windows)]
            Self::Windows(w) => w.enable(port),
        }
    }

    fn disable(&self) -> Result<(), String> {
        match self {
            Self::Gnome(g) => g.disable(),
            Self::MacOs(m) => m.disable(),
            #[cfg(windows)]
            Self::Windows(w) => w.disable(),
        }
    }
}

/// Concrete platform TUN backend (`SystemdTunBackend` on Linux, `UnsupportedTunBackend` elsewhere).
pub enum PlatformTun {
    Linux(Box<SystemdTunBackend<RealCommandRunner>>),
    Unsupported(UnsupportedTunBackend),
}

impl PlatformTun {
    pub fn detect(layout: &Layout) -> Self {
        if Layout::current_os() == ClientOs::Linux {
            let sbc_bin = if layout.sbc_binary().is_file() {
                layout.sbc_binary()
            } else {
                env::current_exe().unwrap_or_else(|_| layout.sbc_binary())
            };
            Self::Linux(Box::new(SystemdTunBackend {
                sbc_bin,
                paths: LinuxTunPaths::default(),
                runner: RealCommandRunner,
            }))
        } else {
            Self::Unsupported(UnsupportedTunBackend)
        }
    }
}

impl TunBackend for PlatformTun {
    fn preflight(&self) -> Result<(), String> {
        match self {
            Self::Linux(t) => t.preflight(),
            Self::Unsupported(t) => t.preflight(),
        }
    }

    fn is_active(&self) -> bool {
        match self {
            Self::Linux(t) => t.is_active(),
            Self::Unsupported(t) => t.is_active(),
        }
    }

    fn tun_paths(&self) -> LinuxTunPaths {
        match self {
            Self::Linux(t) => t.tun_paths(),
            Self::Unsupported(t) => t.tun_paths(),
        }
    }

    fn apply(&self, req: &TunApplyRequest) -> Result<TunApplyResult, String> {
        match self {
            Self::Linux(t) => t.apply(req),
            Self::Unsupported(t) => t.apply(req),
        }
    }

    fn teardown(&self) -> Result<(), String> {
        match self {
            Self::Linux(t) => t.teardown(),
            Self::Unsupported(t) => t.teardown(),
        }
    }
}

/// Concrete [`CaptureController`] type for the current host.
pub type HostCaptureController =
    CaptureController<PlatformService, PlatformShellEnv, PlatformDesktop, PlatformTun>;

/// Build a production [`HostCaptureController`] backed by OS adapters and Clash API readiness check.
pub fn build_controller(storage: &ClientStorage) -> Result<HostCaptureController, String> {
    let layout = storage.layout();
    let service = PlatformService::detect(layout)?;
    let shell_env = PlatformShellEnv::detect(layout);
    let desktop = PlatformDesktop::detect();
    let tun = PlatformTun::detect(layout);

    let readiness_check: ReadinessCheckFn = Arc::new(|port, secret| {
        if port == 0 {
            return Ok(());
        }
        let secret_owned = secret.to_string();
        // Run inside an isolated current-thread runtime on a helper thread so callers
        // inside a Tokio runtime never panic with nested `block_on`.
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|err| format!("build readiness runtime: {err}"))?;
            rt.block_on(async move {
                let client = ClashClient::new(port, Secret::new(secret_owned));
                client
                    .wait_ready(Duration::from_secs(20))
                    .await
                    .map_err(|err| format!("sing-box did not become ready: {err}"))
            })
        })
        .join()
        .map_err(|_| "readiness probe thread panicked".to_string())?
    });

    Ok(CaptureController {
        os: Layout::current_os(),
        shared_host: is_shared_host(),
        local_sbc_version: build_version().to_string(),
        storage: storage.clone(),
        service,
        shell_env,
        desktop,
        tun,
        readiness_check: Some(readiness_check),
    })
}

/// Construct a loopback [`ClashClient`] for the active capture mode (`Proxy` or `Tun`).
///
/// Returns `None` in `CaptureMode::Off` so the Clash bearer secret is never transmitted
/// to an unrelated local process occupying the saved ephemeral port after `sing-box` stops.
pub fn clash_client_for_state(
    config: &ClientConfig,
    creds: &CredentialsStore,
    state: &ClientState,
) -> Option<ClashClient> {
    match config.capture_mode {
        CaptureMode::Off => None,
        CaptureMode::Tun => {
            let port = state
                .active_tun
                .as_ref()
                .map(|t| t.api_port)
                .filter(|&p| p > 0)
                .unwrap_or(creds.clash_api_port);
            if port == 0 {
                return None;
            }
            Some(ClashClient::new(port, creds.tun_api_secret.clone()))
        }
        CaptureMode::Proxy => {
            if creds.clash_api_port == 0 {
                return None;
            }
            Some(ClashClient::new(
                creds.clash_api_port,
                creds.clash_api_secret.clone(),
            ))
        }
    }
}

fn linux_tun_interface_present() -> bool {
    #[cfg(target_os = "linux")]
    {
        Path::new("/sys/class/net")
            .join(sbc_core::tun::TUN_INTERFACE)
            .exists()
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// Build a [`DiagnosticRequester`] matching the currently active capture mode.
///
/// Refuses when `CaptureMode::Off` or when Linux TUN is not verified ready (requiring
/// persisted `active_tun`, active TUN marker/unit, `sbc-tun0` interface, and authenticated
/// Clash API readiness) so diagnostics never silently bypass capture.
pub async fn build_diagnostic_requester(
    layout: &Layout,
    config: &ClientConfig,
    creds: &CredentialsStore,
    state: &ClientState,
) -> Result<DiagnosticRequester, String> {
    let mut req = DiagnosticRequester::default();
    match config.capture_mode {
        CaptureMode::Off => {
            return Err("capture mode is off; run `sbc on` or `sbc mode tun` first".to_string());
        }
        CaptureMode::Proxy => {
            let auth = resolve_local_auth(config, creds, is_shared_host())?;
            req.proxy = Some(ProxyEndpoint {
                host: "127.0.0.1".to_string(),
                port: config.listen_port,
                auth,
            });
        }
        CaptureMode::Tun => {
            let tun = PlatformTun::detect(layout);
            if state.active_tun.is_none() || !tun.is_active() || !linux_tun_interface_present() {
                return Err("Linux TUN is not active; run `sbc mode tun` first".to_string());
            }
            let clash = clash_client_for_state(config, creds, state).ok_or_else(|| {
                "Linux TUN Clash API credentials are missing; run `sbc mode tun`".to_string()
            })?;
            clash.ready(Duration::from_secs(2)).await.map_err(|_| {
                "Linux TUN Clash API is not ready yet; wait for TUN startup or re-apply".to_string()
            })?;

            let layout_owned = layout.clone();
            let hook: BeforeDialHook = Arc::new(move || {
                if PlatformTun::detect(&layout_owned).is_active() && linux_tun_interface_present() {
                    Ok(())
                } else {
                    Err("TUN capture became inactive during diagnostic probe".to_string())
                }
            });
            req.before_dial = Some(hook);
        }
    }
    Ok(req)
}

/// Detect the optional Linux Docker daemon adapter.
pub fn detect_docker() -> Result<DockerDaemon<RealCommandRunner>, String> {
    DockerDaemon::detect(Layout::current_os(), RealCommandRunner)
}

/// Resolve the current user's home directory across Unix and Windows.
pub fn user_home_dir() -> Result<PathBuf, String> {
    env::var("HOME")
        .or_else(|_| env::var("USERPROFILE"))
        .map(PathBuf::from)
        .map_err(|_| "cannot find the home directory".to_string())
}

/// Resolve the Windows user SID or domain\account for Task Scheduler XML.
fn detect_windows_user_id(runner: &dyn CommandRunner) -> Result<String, String> {
    if let Ok(out) = runner.run(
        "powershell.exe",
        &[
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            "[Security.Principal.WindowsIdentity]::GetCurrent().User.Value",
        ],
        None,
    ) && let Some(sid) = parse_windows_sid(&out)
    {
        return Ok(sid);
    }
    let user =
        env::var("USERNAME").map_err(|_| "cannot determine Windows user name".to_string())?;
    if let Ok(domain) = env::var("USERDOMAIN")
        && !domain.is_empty()
    {
        return Ok(format!("{domain}\\{user}"));
    }
    Ok(user)
}

fn parse_windows_sid(output: &str) -> Option<String> {
    let line = output.lines().find(|l| !l.trim().is_empty())?.trim();
    (line.starts_with("S-1-") && line.len() > 8).then(|| line.to_string())
}

/// Read a subscription link from piped stdin, or prompt without terminal echo on interactive TTY.
pub fn read_subscription_link_from_stdin(prompt: &str) -> Result<String, String> {
    let stdin = io::stdin();
    if !stdin.is_terminal() {
        let mut line = String::new();
        stdin
            .lock()
            .read_line(&mut line)
            .map_err(|err| format!("read subscription link from stdin: {err}"))?;
        let trimmed = line.trim().to_string();
        if trimmed.is_empty() {
            return Err("no subscription link provided on stdin".to_string());
        }
        return Ok(trimmed);
    }

    let mut stderr = io::stderr();
    write!(stderr, "{prompt}").map_err(|err| format!("write prompt: {err}"))?;
    let _ = stderr.flush();

    terminal::enable_raw_mode().map_err(|err| format!("enable terminal raw mode: {err}"))?;
    let read_res = (|| -> Result<String, String> {
        let mut buf = String::new();
        loop {
            let ev = event::read().map_err(|err| format!("read terminal input: {err}"))?;
            if let Event::Key(key) = ev {
                if !matches!(key.kind, KeyEventKind::Press | KeyEventKind::Repeat) {
                    continue;
                }
                match key.code {
                    KeyCode::Enter => break,
                    KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                        return Err("cancelled".to_string());
                    }
                    KeyCode::Char('d') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                        break;
                    }
                    KeyCode::Backspace => {
                        buf.pop();
                    }
                    KeyCode::Char(ch) => {
                        buf.push(ch);
                    }
                    _ => {}
                }
            }
        }
        Ok(buf)
    })();
    let _ = terminal::disable_raw_mode();
    let _ = writeln!(stderr);

    let trimmed = read_res?.trim().to_string();
    if trimmed.is_empty() {
        return Err("no subscription link entered".to_string());
    }
    Ok(trimmed)
}

/// Prompt the user for a y/N confirmation when `--yes` was not supplied.
pub fn confirm_interactive(question: &str) -> Result<bool, String> {
    if !io::stdin().is_terminal() {
        return Err("non-interactive session requires `--yes` to confirm".to_string());
    }
    let mut stderr = io::stderr();
    write!(stderr, "{question} [y/N] ").map_err(|err| format!("write prompt: {err}"))?;
    let _ = stderr.flush();
    let mut line = String::new();
    io::stdin()
        .read_line(&mut line)
        .map_err(|err| format!("read confirmation: {err}"))?;
    Ok(matches!(
        line.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

/// Ask the OS for a free port. This selects a number, not a reservation for sing-box.
pub fn pick_loopback_port(exclude: &[u16]) -> Result<u16, String> {
    for _ in 0..8 {
        let addr = std::net::TcpListener::bind(("127.0.0.1", 0))
            .and_then(|listener| listener.local_addr())
            .map_err(|err| format!("allocate loopback port: {err}"))?;
        if addr.port() >= 1024 && !exclude.contains(&addr.port()) {
            return Ok(addr.port());
        }
    }
    Err("could not allocate a distinct loopback port".into())
}

/// Ensure the currently running binary is copied into `dest` atomically with executable permissions.
pub fn install_self_binary(dest: &Path) -> Result<(), String> {
    let current = env::current_exe().map_err(|err| format!("locate current sbc binary: {err}"))?;
    if let (Ok(src_canon), Ok(dst_canon)) =
        (std::fs::canonicalize(&current), std::fs::canonicalize(dest))
        && src_canon == dst_canon
    {
        return Ok(());
    }
    let bytes = std::fs::read(&current)
        .map_err(|err| format!("read current sbc binary {}: {err}", current.display()))?;
    sbc_core::paths::ensure_private_dir(
        dest.parent()
            .ok_or_else(|| "sbc binary path has no parent".to_string())?,
    )?;
    sbc_core::paths::write_file_atomic(dest, &bytes, 0o755)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_windows_sid_output() {
        assert_eq!(
            parse_windows_sid("S-1-5-21-1234567890-1001\r\n"),
            Some("S-1-5-21-1234567890-1001".to_string())
        );
        assert_eq!(parse_windows_sid("garbage"), None);
    }

    #[test]
    fn allocates_distinct_loopback_ports() {
        let api = pick_loopback_port(&[]).unwrap();
        let previous = pick_loopback_port(&[api]).unwrap();
        let port = pick_loopback_port(&[previous, api]).unwrap();
        assert!(port >= 1024);
        assert_ne!(port, previous);
        assert_ne!(port, api);
    }
}
