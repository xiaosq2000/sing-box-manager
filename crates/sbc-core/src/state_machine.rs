//! Unified single-axis `CaptureMode` state machine (`Off <-> Proxy <-> Tun`) with
//! atomic handoff, saved `ProxyScopes`, ownership-safe scope toggles, and truthful rollback.

use std::fs;
use std::path::Path;
use std::sync::Arc;

use sbm_config::LocalProxyAuth;
use sbm_crypto::sha256_hex;
use sbm_model::ClientOs;

use crate::paths::{FileLock, ensure_private_dir, remove_if_present, write_file_atomic};
use crate::ports::{conflict_message, install_port, pick_loopback_port, proxy_port_busy};
use crate::scopes::{DesktopProxy, ScopeState};
use crate::service::ServiceManager;
use crate::shell::{remove_env_file, write_env_file};
use crate::storage::{
    ActiveTunState, CaptureMode, ClientConfig, ClientState, ClientStorage, CredentialsStore,
    SynthesisParams, resolve_local_auth,
};
use crate::tun::{TunApplyRequest, TunBackend};
use crate::win32::{WindowsEnvironment, WindowsRegistry, windows_env_proxy_values};

/// Outcome returned when toggling a `Proxy` scope (`desktop` or `shell`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopeToggleOutcome {
    /// Applied immediately to the active `Proxy` capture session.
    AppliedNow,
    /// Saved for return to `Proxy`; TUN currently captures system traffic directly.
    DeferredWhileTunActive,
    /// Saved for the next `sbc on` transition.
    SavedWhileOff,
}

/// Platform-aware shell environment adapter (`env.sh` on Unix, `HKCU\Environment` on Windows).
pub trait ShellEnvAdapter: Send + Sync {
    fn check_enable(
        &self,
        _port: u16,
        _auth: Option<&LocalProxyAuth>,
        _previous: Option<(u16, Option<&LocalProxyAuth>)>,
    ) -> Result<(), String> {
        Ok(())
    }

    fn enable(&self, port: u16, auth: Option<&LocalProxyAuth>) -> Result<(), String>;
    fn disable(&self, port: u16, auth: Option<&LocalProxyAuth>) -> Result<(), String>;
}

/// Unix shell environment adapter managing `<config>/env.sh`.
#[derive(Debug, Clone)]
pub struct PosixShellEnv {
    pub layout: crate::paths::Layout,
}

impl ShellEnvAdapter for PosixShellEnv {
    fn enable(&self, port: u16, auth: Option<&LocalProxyAuth>) -> Result<(), String> {
        write_env_file(&self.layout, port, auth)
    }

    fn disable(&self, _port: u16, _auth: Option<&LocalProxyAuth>) -> Result<(), String> {
        remove_env_file(&self.layout)
    }
}

/// Windows shell environment adapter managing `HKCU\Environment` proxy variables.
pub struct WindowsShellEnv<R: WindowsRegistry> {
    pub env: WindowsEnvironment<R>,
}

impl<R: WindowsRegistry> ShellEnvAdapter for WindowsShellEnv<R> {
    fn check_enable(
        &self,
        port: u16,
        auth: Option<&LocalProxyAuth>,
        previous: Option<(u16, Option<&LocalProxyAuth>)>,
    ) -> Result<(), String> {
        let prior = previous.map(|(p, a)| windows_env_proxy_values(p, a));
        self.env
            .check_enable(&windows_env_proxy_values(port, auth), prior.as_ref())
    }

    fn enable(&self, port: u16, auth: Option<&LocalProxyAuth>) -> Result<(), String> {
        let wanted = windows_env_proxy_values(port, auth);
        self.env.enable(&wanted, None)
    }

    fn disable(&self, port: u16, auth: Option<&LocalProxyAuth>) -> Result<(), String> {
        self.env.move_or_clear(port, 0, auth)
    }
}

/// Optional bounded readiness gate invoked after starting `Proxy` mode (e.g. `ClashClient::wait_ready`).
pub type ReadinessCheckFn = Arc<dyn Fn(u16, &str) -> Result<(), String> + Send + Sync>;

/// Transactional state-machine controller coordinating `ClientStorage`, `ServiceManager`,
/// `ShellEnvAdapter`, optional `DesktopProxy`, and `TunBackend`.
pub struct CaptureController<S, E, D, T>
where
    S: ServiceManager,
    E: ShellEnvAdapter,
    D: DesktopProxy,
    T: TunBackend,
{
    pub os: ClientOs,
    pub shared_host: bool,
    pub local_sbc_version: String,
    pub storage: ClientStorage,
    pub service: S,
    pub shell_env: E,
    pub desktop: Option<D>,
    pub tun: T,
    pub readiness_check: Option<ReadinessCheckFn>,
}

impl<S, E, D, T> CaptureController<S, E, D, T>
where
    S: ServiceManager,
    E: ShellEnvAdapter,
    D: DesktopProxy,
    T: TunBackend,
{
    fn proxy_params(&self) -> SynthesisParams {
        SynthesisParams::desktop_mixed(self.os, self.shared_host, &self.local_sbc_version)
    }

    /// Before the supervisor lock existed, a managed handoff requires observing
    /// a live child and endpoint, followed by their disappearance after stop.
    fn check_managed_handoff(&self, cfg: &ClientConfig) -> Result<(), String> {
        let layout = self.storage.layout();
        if cfg.capture_mode == CaptureMode::Proxy
            && !layout
                .supervisor_lock()
                .try_exists()
                .map_err(|e| e.to_string())?
            && !(layout.child_may_be_running() && proxy_port_busy(cfg.listen_port)?)
        {
            return Err("cannot verify legacy supervisor; stop foreground `sbc run` and run `sbc off` first".into());
        }
        Ok(())
    }

    /// An inactive managed job says nothing about a legacy foreground process
    /// in child backoff. Require an explicit shutdown before its first handoff.
    fn unmanaged_handoff(&self, cfg: &ClientConfig, unavailable: bool) -> Result<FileLock, String> {
        if cfg.capture_mode == CaptureMode::Proxy {
            if !self
                .storage
                .layout()
                .supervisor_lock()
                .try_exists()
                .map_err(|e| e.to_string())?
            {
                return Err("cannot verify legacy supervisor; stop foreground `sbc run` and turn the old proxy off before changing its port".into());
            }
            if unavailable && !self.service.foreground_only() {
                return Err("cannot verify the managed proxy; reconnect to its service manager before changing its port".into());
            }
        }
        self.idle_supervisor(cfg)
    }

    /// Hold until the next supervisor starts, including while the child is in backoff.
    fn idle_supervisor(&self, cfg: &ClientConfig) -> Result<FileLock, String> {
        let layout = self.storage.layout();
        let guard = FileLock::try_acquire(&layout.supervisor_lock())?
            .ok_or_else(|| "sbc is still running; stop foreground `sbc run` or reconnect to its service manager first".to_string())?;
        if cfg.capture_mode == CaptureMode::Proxy
            && layout.child_may_be_running()
            && proxy_port_busy(cfg.listen_port)?
        {
            return Err(format!(
                "cannot confirm who owns proxy port {}; stop foreground `sbc run` or reconnect to its service manager first",
                cfg.listen_port
            ));
        }
        Ok(guard)
    }

    /// Finish a verified installation under the same lock as the binary/config commit.
    /// An unavailable service manager is a foreground install, not a failed startup.
    pub fn install_proxy(
        &self,
        lock: &FileLock,
        config: &mut ClientConfig,
        creds: &CredentialsStore,
        state: &ClientState,
        commit_artifacts: impl FnOnce() -> Result<(), String>,
    ) -> Result<Option<String>, String> {
        debug_assert_eq!(lock.path(), self.storage.layout().lock_file());
        let mut old = self.storage.load_config()?;
        let old_creds = self.storage.load_credentials()?;
        let saved = (old_creds.is_some() && self.storage.layout().config_file().is_file())
            .then_some(old.listen_port);
        let auth = resolve_local_auth(config, creds, self.shared_host)?;
        self.check_desktop(config, auth.is_some())?;
        let old_auth = old_creds
            .as_ref()
            .and_then(|c| resolve_local_auth(&old, c, self.shared_host).ok().flatten());
        let previous = saved.map(|p| (p, old_auth.as_ref()));
        if config.proxy_scopes.shell {
            self.shell_env
                .check_enable(config.listen_port, auth.as_ref(), previous)?;
        }
        let status = self.service.active_checked();
        let active = matches!(status, Ok(true));
        let mut idle = if active {
            self.check_managed_handoff(&old)?;
            None
        } else {
            Some(self.unmanaged_handoff(&old, status.is_err())?)
        };
        let service_error = self.service.install().err();
        if active && let Some(err) = &service_error {
            return Err(format!("cannot update running user service: {err}"));
        }
        if status.is_err() && service_error.is_none() && self.service.active_checked()? {
            return Err("sbc service became active during registration; retry install".into());
        }

        if old.capture_mode == CaptureMode::Tun || self.tun.is_active() {
            let mut previous = self.storage.load_state()?;
            self.tun.teardown()?;
            if old.capture_mode == CaptureMode::Tun {
                old.capture_mode = CaptureMode::Off;
                self.storage.save_config(&old)?;
            }
            previous.active_tun = None;
            self.storage.save_state(&previous)?;
        }
        if active {
            self.stop_proxy_service()?;
            idle = Some(self.idle_supervisor(&old)?);
        }
        if old.capture_mode != CaptureMode::Off {
            old.capture_mode = CaptureMode::Off;
            self.storage.save_config(&old)?;
        }
        // An earlier cleanup could have failed after recording Off. Release
        // matching old settings before changing the endpoint, even on retry.
        if old_creds.is_some() {
            self.clear_proxy_scopes(&old, old_auth.as_ref())?;
        }

        config.listen_port = install_port(saved, creds.clash_api_port)?;
        if config.proxy_scopes.shell {
            self.shell_env
                .check_enable(config.listen_port, auth.as_ref(), None)?;
        }
        // Do not replace binaries, remove rules or edit shell rc before preflight.
        commit_artifacts()?;
        config.capture_mode = CaptureMode::Off;
        self.storage.save_config(config)?;
        self.storage.save_credentials(creds)?;
        self.storage.save_state(state)?;
        if let Some(err) = service_error {
            config.capture_mode = CaptureMode::Proxy;
            let candidate =
                self.storage
                    .synthesize_config_with(config, creds, state, &self.proxy_params())?;
            self.storage.write_runtime_config(&candidate)?;
            self.storage.save_config(config)?;
            return Ok(Some(err));
        }
        self.start_proxy(config, creds, state, true, idle)?;
        Ok(None)
    }

    /// Resolve `auto` once. Persist only a number, never a port-selection mode.
    pub fn set_proxy_port(&self, requested: Option<u16>) -> Result<(u16, bool), String> {
        let _lock = FileLock::acquire(&self.storage.layout().lock_file())?;
        let mut config = self.storage.load_config()?;
        let creds = self.storage.load_credentials()?;
        let api = creds.as_ref().map_or(0, |c| c.clash_api_port);
        let prev = config.listen_port;
        let port = match requested {
            Some(p) if p < 1024 => return Err("proxy port must be between 1024 and 65535".into()),
            Some(p) if p == api => return Err(format!("Port {p} is reserved for the Clash API")),
            Some(p) => p,
            None => pick_loopback_port(&[prev, api])?,
        };
        if port == prev {
            return Ok((port, false));
        }
        let mut next = config.clone();
        next.listen_port = port;
        if config.capture_mode != CaptureMode::Proxy {
            let _idle = if config.capture_mode == CaptureMode::Off {
                Some(self.idle_supervisor(&config)?)
            } else {
                None // A TUN timer owns the supervisor lock, not the mixed port.
            };
            // No scope is being enabled. Leave foreign settings untouched, but
            // don't lose the old address if we cannot verify ownership.
            if config.proxy_scopes.desktop && self.desktop.is_none() {
                return Err(
                    "cannot verify saved desktop proxy; retry from your desktop session".into(),
                );
            }
            if let Some(credentials) = &creds {
                let auth = resolve_local_auth(&config, credentials, self.shared_host)?;
                self.clear_proxy_scopes(&config, auth.as_ref())?;
                if config.capture_mode == CaptureMode::Off {
                    let state = self.storage.load_state()?;
                    if state.envelope.is_some() {
                        self.save_idle_port(&config, &next, credentials, &state)?;
                        return Ok((port, false));
                    }
                }
            }
            self.storage.save_config(&next)?;
            return Ok((port, false));
        }
        if proxy_port_busy(port)? {
            return Err(conflict_message(port));
        }
        let creds =
            creds.ok_or_else(|| "sbc is not installed; run `sbc install` first".to_string())?;
        let state = self.storage.load_state()?;
        let auth = resolve_local_auth(&config, &creds, self.shared_host)?;
        self.check_desktop(&config, auth.is_some())?;
        let params = self.proxy_params();
        self.storage
            .synthesize_config_with(&next, &creds, &state, &params)?;
        if config.proxy_scopes.shell {
            self.shell_env
                .check_enable(port, auth.as_ref(), Some((prev, auth.as_ref())))?;
        }
        let status = self.service.active_checked();
        if !matches!(status, Ok(true)) {
            // No managed service to reload. A stopped foreground installation must
            // still have a matching runtime file for the next `sbc run`.
            let _idle = self.unmanaged_handoff(&config, status.is_err())?;
            // networksetup needs an interactive sudo prompt. A login LaunchAgent
            // cannot restore these settings, so keep the old endpoint intact.
            if self.os == ClientOs::Darwin && config.proxy_scopes.desktop {
                return Err("macOS Desktop proxy is enabled but the service is stopped; run `sbc off`, change the port, then run `sbc on` from a terminal".into());
            }
            // A stopped service may still have proxy settings pointing at the
            // previous port. Do not leave them behind or direct them to a dead port.
            self.clear_proxy_scopes(&config, auth.as_ref())?;
            self.save_idle_port(&config, &next, &creds, &state)?;
            return Ok((port, false));
        }
        self.check_managed_handoff(&config)?;
        // Do not trust a service-manager job (e.g. systemd auto-restart) as
        // proof that it owns the listener. Stop the job and require a handoff
        // from the old supervisor before changing either endpoint on disk.
        if let Err(err) = self.clear_proxy_scopes(&config, auth.as_ref()) {
            self.apply_proxy_scopes(&config, auth.as_ref())
                .map_err(|restore| format!("{err}; restoring proxy scopes failed: {restore}"))?;
            return Err(err);
        }
        let idle = match self
            .stop_proxy_service()
            .and_then(|()| self.idle_supervisor(&config))
        {
            Ok(guard) => guard,
            Err(err) => {
                if self.verify_proxy_readiness(&creds).is_ok() {
                    self.apply_proxy_scopes(&config, auth.as_ref())
                        .map_err(|restore| {
                            format!("{err}; restoring proxy scopes failed: {restore}")
                        })?;
                }
                return Err(err);
            }
        };
        config.capture_mode = CaptureMode::Off;
        self.storage.save_config(&config)?;
        next.capture_mode = CaptureMode::Off;
        if let Err(err) = self.start_proxy(&mut next, &creds, &state, false, Some(idle)) {
            if next.capture_mode != CaptureMode::Off {
                // Shutdown wasn't confirmed. Never rewrite a possibly live endpoint.
                return Err(err);
            }
            // Restore the original number even when another program has already
            // taken it and restarting the old proxy is no longer possible.
            let idle = self.idle_supervisor(&config)?;
            self.storage.save_config(&config)?;
            if let Err(restore) = self.start_proxy(&mut config, &creds, &state, false, Some(idle)) {
                return Err(format!("{err}; restoring port {prev} failed: {restore}"));
            }
            return Err(err);
        }
        Ok((port, true))
    }

    fn save_idle_port(
        &self,
        old: &ClientConfig,
        next: &ClientConfig,
        creds: &CredentialsStore,
        state: &ClientState,
    ) -> Result<(), String> {
        let params = self.proxy_params();
        let render = |cfg| {
            let candidate = self
                .storage
                .synthesize_config_with(cfg, creds, state, &params)?;
            self.storage.write_runtime_config(&candidate)
        };
        render(next)?;
        if let Err(err) = self.storage.save_config(next) {
            render(old).map_err(|restore| format!("{err}; restoring runtime failed: {restore}"))?;
            return Err(err);
        }
        Ok(())
    }

    /// Reconcile a login-started service after the asynchronous readiness probe.
    /// Returns false only for lock contention; the caller retries without
    /// blocking the supervisor's ability to process shutdown signals.
    pub fn reconcile_service_scopes(&self, expected_port: u16) -> Result<bool, String> {
        let Some(lock) = FileLock::try_acquire(&self.storage.layout().lock_file())? else {
            return Ok(false);
        };
        self.reconcile_service_scopes_locked(&lock, expected_port)?;
        Ok(true)
    }

    /// Reconcile a manual start without reacquiring the caller's config lock.
    pub fn reconcile_service_scopes_locked(
        &self,
        lock: &FileLock,
        expected_port: u16,
    ) -> Result<(), String> {
        debug_assert_eq!(lock.path(), self.storage.layout().lock_file());
        let cfg = self.storage.load_config()?;
        if cfg.capture_mode != CaptureMode::Proxy
            || cfg.listen_port != expected_port
            || !self.service.active_checked()?
        {
            return Ok(());
        }
        let creds = self
            .storage
            .load_credentials()?
            .ok_or("missing credentials")?;
        let auth = resolve_local_auth(&cfg, &creds, self.shared_host)?;
        self.apply_proxy_scopes(&cfg, auth.as_ref())
    }

    /// Transition `Off -> Proxy`, `Tun -> Proxy`, or ensure `Proxy` is running cleanly.
    pub fn enable_proxy(&self) -> Result<(), String> {
        let lock = FileLock::acquire(&self.storage.layout().lock_file())?;
        self.enable_proxy_locked(&lock)
    }

    /// Start Proxy under the same lock as a manual service mode check.
    pub fn enable_proxy_locked(&self, lock: &FileLock) -> Result<(), String> {
        debug_assert_eq!(lock.path(), self.storage.layout().lock_file());
        let mut config = self.storage.load_config()?;
        let creds = self
            .storage
            .load_credentials()?
            .ok_or_else(|| "sbc is not installed; run `sbc install` first".to_string())?;
        let state = self.storage.load_state()?;
        self.start_proxy(&mut config, &creds, &state, false, None)
    }

    fn check_desktop(&self, config: &ClientConfig, auth: bool) -> Result<(), String> {
        if config.proxy_scopes.desktop {
            if auth {
                return Err(DESKTOP_AUTH_ERROR.into());
            }
            let desktop = self.desktop.as_ref().ok_or_else(|| {
                "cannot verify saved desktop proxy; retry from your desktop session".to_string()
            })?;
            validate_desktop_enable(desktop, config.listen_port, false)?;
        }
        Ok(())
    }

    fn stop_proxy_service(&self) -> Result<(), String> {
        self.service.stop()?;
        if self.service.active_checked()? {
            return Err("sbc service is still running; cannot confirm shutdown".into());
        }
        Ok(())
    }

    fn start_proxy(
        &self,
        config: &mut ClientConfig,
        creds: &CredentialsStore,
        state: &ClientState,
        mut retry_conflict: bool,
        mut idle: Option<FileLock>,
    ) -> Result<(), String> {
        let auth = resolve_local_auth(config, creds, self.shared_host)?;
        let params = self.proxy_params();
        loop {
            let port = config.listen_port;
            let candidate = self
                .storage
                .synthesize_config_with(config, creds, state, &params)?;
            self.check_desktop(config, auth.is_some())?;

            // A normal activation must not silently move an application's saved endpoint.
            // Install already checked the port after stopping the previous supervisor.
            let active = idle.is_none() && self.service.active_checked()?;
            if !active && idle.is_none() {
                idle = Some(self.unmanaged_handoff(config, false)?);
            }
            if !retry_conflict && !active && proxy_port_busy(port)? {
                return Err(conflict_message(port));
            }
            if config.capture_mode == CaptureMode::Tun || self.tun.is_active() {
                self.tun.teardown()?;
                let mut cleared = state.clone();
                cleared.active_tun = None;
                self.storage.save_state(&cleared)?;
            }

            self.storage.write_runtime_config(&candidate)?;
            let previous = config.capture_mode;
            config.capture_mode = CaptureMode::Proxy;
            if let Err(err) = self.storage.save_config(config) {
                config.capture_mode = previous;
                return Err(err);
            }
            drop(idle.take());
            let start = if active {
                self.service.restart()
            } else {
                self.service.start()
            };
            let started = start.is_ok();
            let ready = start.and_then(|()| self.verify_proxy_readiness(creds));
            let probe_failed = started && ready.is_err();
            let Err(err) = ready.and_then(|()| self.apply_proxy_scopes(config, auth.as_ref()))
            else {
                return Ok(());
            };

            self.stop_proxy_service()
                .map_err(|stop| format!("{err}; stop failed: {stop}"))?;
            // Another supervisor may have won the startup race. Only mutate
            // config/scopes after regaining ownership, through the next attempt.
            idle = Some(
                self.idle_supervisor(config)
                    .map_err(|owner| format!("{err}; {owner}"))?,
            );
            config.capture_mode = CaptureMode::Off;
            self.storage.save_config(config)?;
            self.clear_proxy_scopes(config, auth.as_ref())?;

            // Only a new bind after a confirmed stop can establish an outside owner.
            if !probe_failed || !proxy_port_busy(port)? {
                return Err(err);
            }
            if !retry_conflict {
                return Err(conflict_message(port));
            }
            retry_conflict = false;
            config.listen_port = pick_loopback_port(&[port, creds.clash_api_port])?;
            // A second conflict may be observed before the next service start.
            self.storage.save_config(config)?;
            if self.service.active_checked()? {
                return Err("sbc service became active during retry; retry install".into());
            }
        }
    }

    /// Transition `Proxy -> Tun` or `Off -> Tun` with prerequisite checks and truthful rollback.
    pub fn enable_tun(&self) -> Result<ActiveTunState, String> {
        let _lock = FileLock::acquire(&self.storage.layout().lock_file())?;
        self.tun.preflight()?;

        let mut config = self.storage.load_config()?;
        let creds = self
            .storage
            .load_credentials()?
            .ok_or_else(|| "sbc is not installed; run `sbc install` first".to_string())?;
        let mut state = self.storage.load_state()?;

        let prev_mode = config.capture_mode;
        let local_auth = resolve_local_auth(&config, &creds, self.shared_host)
            .ok()
            .flatten();
        let tun_api_port = if creds.clash_api_port > 0 {
            creds.clash_api_port
        } else {
            19091
        };
        let tun_paths = self.tun.tun_paths();

        let tun_params = SynthesisParams {
            os: ClientOs::Linux,
            for_tun: true,
            clash_port: Some(tun_api_port),
            shared_host: self.shared_host,
            local_sbc_version: self.local_sbc_version.clone(),
            tun_rules_dir: Some(tun_paths.rules_dir.to_string_lossy().to_string()),
            tun_cache_path: Some(tun_paths.cache.to_string_lossy().to_string()),
        };
        let tun_cfg = self
            .storage
            .synthesize_config_with(&config, &creds, &state, &tun_params)?;
        let tun_bytes = serde_json::to_vec_pretty(&tun_cfg)
            .map_err(|err| format!("serialize TUN config: {err}"))?;
        let ipv6_policy = derive_ipv6_policy(&tun_cfg);
        let source_hash = compute_tun_source_hash(&tun_bytes, &self.storage.layout().rules_dir())?;

        ensure_private_dir(&self.storage.layout().runtime_dir())?;
        let staged_cfg = self.storage.layout().runtime_dir().join("tun-staged.json");
        write_file_atomic(&staged_cfg, &tun_bytes, 0o600)?;

        // Clear Proxy-mode scopes and switch user supervisor into lightweight timer-only mode.
        if let Err(err) = self.clear_proxy_scopes(&config, local_auth.as_ref()) {
            let _ = remove_if_present(&staged_cfg);
            return Err(format!(
                "failed to clear Proxy scopes before TUN apply: {err}"
            ));
        }

        config.capture_mode = CaptureMode::Tun;
        if let Err(err) = self
            .storage
            .save_config(&config)
            .and_then(|()| self.start_or_restart_service())
        {
            let _ = remove_if_present(&staged_cfg);
            return Err(self.rollback_to_prior_mode(
                prev_mode,
                &mut config,
                &creds,
                &state,
                local_auth.as_ref(),
                format!("failed to hand off user supervisor before TUN apply: {err}"),
            ));
        }

        let apply_req = TunApplyRequest {
            staged_config: staged_cfg.clone(),
            bin_dir: self.storage.layout().bin_dir(),
            rules_dir: self.storage.layout().rules_dir(),
            api_port: tun_api_port,
            source_hash,
            ipv6_policy,
        };

        match self.tun.apply(&apply_req) {
            Ok(applied) => {
                let _ = remove_if_present(&staged_cfg);
                let active = ActiveTunState {
                    interface: applied.interface,
                    api_port: applied.api_port,
                    source_hash: applied.source_hash,
                    ipv6_policy: applied.ipv6_policy,
                    since: applied.since,
                    tun_update_available: false,
                };
                state.active_tun = Some(active.clone());
                if let Err(save_err) = self.storage.save_state(&state) {
                    return Err(format!(
                        "Linux TUN is ACTIVE ({}), but persisting state.json failed: {save_err}",
                        active.interface
                    ));
                }
                Ok(active)
            }
            Err(apply_err) => {
                let _ = remove_if_present(&staged_cfg);
                Err(self.rollback_to_prior_mode(
                    prev_mode,
                    &mut config,
                    &creds,
                    &state,
                    local_auth.as_ref(),
                    apply_err,
                ))
            }
        }
    }

    /// Transition `Proxy -> Off` or `Tun -> Off` cleanly, confirming service stop.
    pub fn disable(&self) -> Result<(), String> {
        let _lock = FileLock::acquire(&self.storage.layout().lock_file())?;
        let mut config = self.storage.load_config()?;
        let creds = self.storage.load_credentials()?;
        let mut state = self.storage.load_state()?;

        if config.capture_mode == CaptureMode::Tun || self.tun.is_active() {
            self.tun.teardown()?;
            state.active_tun = None;
            self.storage.save_state(&state)?;
        }

        let local_auth = creds.as_ref().and_then(|c| {
            resolve_local_auth(&config, c, self.shared_host)
                .ok()
                .flatten()
        });
        self.clear_proxy_scopes(&config, local_auth.as_ref())?;
        config.capture_mode = CaptureMode::Off;
        self.storage.save_config(&config)?;
        self.service.stop()?;
        Ok(())
    }

    /// Toggle the `desktop` proxy scope. Never refuses while in `Tun`; persists preference for return to `Proxy`.
    pub fn set_desktop_scope(&self, enabled: bool) -> Result<ScopeToggleOutcome, String> {
        let _lock = FileLock::acquire(&self.storage.layout().lock_file())?;
        let mut config = self.storage.load_config()?;
        let prev = config.proxy_scopes.desktop;
        config.proxy_scopes.desktop = enabled;

        match config.capture_mode {
            CaptureMode::Proxy => {
                let desktop = self.desktop.as_ref().ok_or_else(|| {
                    "desktop proxy integration is unavailable in this session".to_string()
                })?;
                if enabled {
                    let creds = self.storage.load_credentials()?;
                    let auth_active = creds
                        .as_ref()
                        .and_then(|c| resolve_local_auth(&config, c, self.shared_host).ok())
                        .flatten()
                        .is_some();
                    validate_desktop_enable(desktop, config.listen_port, auth_active)?;
                }
                self.storage.save_config(&config)?;
                let apply_res = if enabled {
                    desktop.enable(config.listen_port)
                } else if desktop.state(config.listen_port)? == ScopeState::On {
                    desktop.disable()
                } else {
                    Ok(())
                };
                if let Err(err) = apply_res {
                    config.proxy_scopes.desktop = prev;
                    let _ = self.storage.save_config(&config);
                    return Err(err);
                }
                Ok(ScopeToggleOutcome::AppliedNow)
            }
            CaptureMode::Tun => {
                self.storage.save_config(&config)?;
                Ok(ScopeToggleOutcome::DeferredWhileTunActive)
            }
            CaptureMode::Off => {
                self.storage.save_config(&config)?;
                Ok(ScopeToggleOutcome::SavedWhileOff)
            }
        }
    }

    /// Toggle the `shell` proxy scope (`env.sh` on Unix, `HKCU\Environment` on Windows).
    pub fn set_shell_scope(&self, enabled: bool) -> Result<ScopeToggleOutcome, String> {
        let _lock = FileLock::acquire(&self.storage.layout().lock_file())?;
        let mut config = self.storage.load_config()?;
        let prev = config.proxy_scopes.shell;
        config.proxy_scopes.shell = enabled;

        match config.capture_mode {
            CaptureMode::Proxy => {
                let creds = self.storage.load_credentials()?;
                let auth = creds
                    .as_ref()
                    .and_then(|c| resolve_local_auth(&config, c, self.shared_host).ok())
                    .flatten();
                self.storage.save_config(&config)?;
                let res = if enabled {
                    self.shell_env.enable(config.listen_port, auth.as_ref())
                } else {
                    self.shell_env.disable(config.listen_port, auth.as_ref())
                };
                if let Err(err) = res {
                    config.proxy_scopes.shell = prev;
                    let _ = self.storage.save_config(&config);
                    return Err(err);
                }
                Ok(ScopeToggleOutcome::AppliedNow)
            }
            CaptureMode::Tun => {
                self.storage.save_config(&config)?;
                Ok(ScopeToggleOutcome::DeferredWhileTunActive)
            }
            CaptureMode::Off => {
                self.storage.save_config(&config)?;
                Ok(ScopeToggleOutcome::SavedWhileOff)
            }
        }
    }

    fn rollback_to_prior_mode(
        &self,
        prev_mode: CaptureMode,
        config: &mut ClientConfig,
        creds: &CredentialsStore,
        state: &crate::storage::ClientState,
        local_auth: Option<&LocalProxyAuth>,
        cause: String,
    ) -> String {
        config.capture_mode = prev_mode;
        let _ = self.storage.save_config(config);
        let note = match prev_mode {
            CaptureMode::Proxy => {
                let params = self.proxy_params();
                let restored = self
                    .storage
                    .synthesize_config_with(config, creds, state, &params)
                    .and_then(|cfg| self.storage.write_runtime_config(&cfg))
                    .and_then(|_| self.start_or_restart_service())
                    .and_then(|()| self.verify_proxy_readiness(creds))
                    .and_then(|()| self.apply_proxy_scopes(config, local_auth));
                match restored {
                    Ok(()) => "previous Proxy mode restored".to_string(),
                    Err(rb_err) => format!("failed to restore Proxy mode: {rb_err}"),
                }
            }
            CaptureMode::Off => match self.service.stop() {
                Ok(()) => "returned to Off mode".to_string(),
                Err(stop_err) => format!("returned to Off mode (stop error: {stop_err})"),
            },
            CaptureMode::Tun => "remained in Tun mode".to_string(),
        };
        format!("{cause} ({note})")
    }

    fn verify_proxy_readiness(&self, creds: &CredentialsStore) -> Result<(), String> {
        if let Some(check) = &self.readiness_check {
            check(creds.clash_api_port, creds.clash_api_secret.expose_secret())?;
        }
        Ok(())
    }

    fn start_or_restart_service(&self) -> Result<(), String> {
        if self.service.is_active() {
            self.service.restart()
        } else {
            self.service.start()
        }
    }

    fn apply_proxy_scopes(
        &self,
        config: &ClientConfig,
        local_auth: Option<&LocalProxyAuth>,
    ) -> Result<(), String> {
        if config.proxy_scopes.shell {
            self.shell_env.enable(config.listen_port, local_auth)?;
        } else {
            self.shell_env.disable(config.listen_port, local_auth)?;
        }
        if config.proxy_scopes.desktop
            && let Some(desktop) = &self.desktop
        {
            let current =
                validate_desktop_enable(desktop, config.listen_port, local_auth.is_some())?;
            if self.os != ClientOs::Darwin || current != ScopeState::On {
                desktop.enable(config.listen_port)?;
            }
        }
        Ok(())
    }

    fn clear_proxy_scopes(
        &self,
        config: &ClientConfig,
        local_auth: Option<&LocalProxyAuth>,
    ) -> Result<(), String> {
        self.shell_env.disable(config.listen_port, local_auth)?;
        if config.proxy_scopes.desktop
            && let Some(desktop) = &self.desktop
            && desktop.state(config.listen_port)? == ScopeState::On
        {
            desktop.disable()?;
        }
        Ok(())
    }
}

const DESKTOP_AUTH_ERROR: &str = "desktop proxy cannot authenticate against a password-protected local proxy; disable desktop scope or set `sbc config auth off`";

fn validate_desktop_enable<D: DesktopProxy>(
    desktop: &D,
    port: u16,
    local_auth_enabled: bool,
) -> Result<ScopeState, String> {
    if local_auth_enabled {
        return Err(DESKTOP_AUTH_ERROR.into());
    }
    let current = desktop.state(port)?;
    if current == ScopeState::Other {
        return Err(format!(
            "{} desktop proxy is set to another proxy or PAC; clear it before enabling sbc desktop scope",
            desktop.name()
        ));
    }
    Ok(current)
}

/// Derive the TUN IPv6 policy directly from the synthesized `SingBoxConfig` (`ipv4-only` vs `dual-stack`).
pub fn derive_ipv6_policy(cfg: &sbm_config::SingBoxConfig) -> String {
    if cfg
        .dns
        .as_ref()
        .and_then(|d| d.strategy)
        .is_some_and(|s| s == "ipv4_only")
    {
        "ipv4-only".to_string()
    } else {
        "dual-stack".to_string()
    }
}

/// Compute a deterministic fingerprint covering BOTH the synthesized TUN config bytes AND
/// the sorted contents of every `.srs` rule snapshot in `rules_dir`.
pub fn compute_tun_source_hash(config_bytes: &[u8], rules_dir: &Path) -> Result<String, String> {
    let mut acc = Vec::with_capacity(config_bytes.len() + 256);
    acc.extend_from_slice(b"config:\n");
    acc.extend_from_slice(config_bytes);

    if rules_dir.is_dir() {
        let mut rule_files: Vec<(String, std::path::PathBuf)> = Vec::new();
        let entries = fs::read_dir(rules_dir)
            .map_err(|err| format!("read rules dir {}: {err}", rules_dir.display()))?;
        for entry_res in entries {
            let entry = entry_res
                .map_err(|err| format!("iterate rules dir {}: {err}", rules_dir.display()))?;
            let path = entry.path();
            if path.is_file()
                && let Some(name) = entry.file_name().to_str()
            {
                rule_files.push((name.to_string(), path));
            }
        }
        rule_files.sort_by(|a, b| a.0.cmp(&b.0));
        for (name, path) in rule_files {
            let bytes = fs::read(&path)
                .map_err(|err| format!("read rule snapshot {}: {err}", path.display()))?;
            let digest = sha256_hex(&bytes);
            acc.extend_from_slice(format!("\nrule:{name}:{digest}").as_bytes());
        }
    }
    Ok(sha256_hex(&acc))
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    use sbm_config::{default_rule_sets, direct_exceptions_from_host};
    use sbm_model::{
        AccountSummary, ENVELOPE_VERSION, Envelope, NodeProtocols, NodeSpec, NodeTlsSpec, Protocol,
        ReleasePointer, RouteStrategy, RoutingSpec, Secret, TrojanEndpoint,
    };

    use super::*;
    use crate::paths::Layout;
    use crate::storage::{ClientState, StoredProxyAuth};
    use crate::tun::TunApplyResult;

    #[derive(Clone, Default)]
    struct FakeService {
        active: Arc<Mutex<bool>>,
        fail_start: Arc<Mutex<bool>>,
        fail_stop: Arc<Mutex<bool>>,
        listener: Arc<Mutex<Option<TcpListener>>>,
        unavailable: bool,
        registered: bool,
        before_query: Option<Arc<dyn Fn() + Send + Sync>>,
    }

    impl ServiceManager for FakeService {
        fn foreground_only(&self) -> bool {
            !self.registered
        }
        fn install(&self) -> Result<(), String> {
            if self.unavailable {
                return Err("no service manager".into());
            }
            Ok(())
        }
        fn start(&self) -> Result<(), String> {
            if *self.fail_start.lock().unwrap() {
                return Err("start failed".to_string());
            }
            *self.active.lock().unwrap() = true;
            Ok(())
        }
        fn stop(&self) -> Result<(), String> {
            if *self.fail_stop.lock().unwrap() {
                return Err("stop failed".to_string());
            }
            self.listener.lock().unwrap().take();
            *self.active.lock().unwrap() = false;
            Ok(())
        }
        fn restart(&self) -> Result<(), String> {
            if *self.fail_start.lock().unwrap() {
                return Err("restart failed".to_string());
            }
            *self.active.lock().unwrap() = true;
            Ok(())
        }
        fn active_checked(&self) -> Result<bool, String> {
            if let Some(hook) = &self.before_query {
                hook();
            }
            if self.unavailable {
                return Err("no service manager".into());
            }
            Ok(*self.active.lock().unwrap())
        }
        fn remove(&self) -> Result<(), String> {
            *self.active.lock().unwrap() = false;
            Ok(())
        }
    }

    #[derive(Clone, Default)]
    struct FakeDesktop {
        state_override: Arc<Mutex<Option<ScopeState>>>,
        enabled_port: Arc<Mutex<Option<u16>>>,
        fail_clear: bool,
    }

    impl DesktopProxy for FakeDesktop {
        fn name(&self) -> &str {
            "FakeDesktop"
        }
        fn state(&self, port: u16) -> Result<ScopeState, String> {
            if let Some(forced) = *self.state_override.lock().unwrap() {
                return Ok(forced);
            }
            Ok(match *self.enabled_port.lock().unwrap() {
                None => ScopeState::Off,
                Some(p) if p == port => ScopeState::On,
                Some(_) => ScopeState::Other,
            })
        }
        fn enable(&self, port: u16) -> Result<(), String> {
            *self.enabled_port.lock().unwrap() = Some(port);
            Ok(())
        }
        fn disable(&self) -> Result<(), String> {
            if self.fail_clear {
                return Err("desktop denied".into());
            }
            *self.enabled_port.lock().unwrap() = None;
            Ok(())
        }
    }

    #[derive(Clone, Default)]
    struct FakeTun {
        active: Arc<Mutex<bool>>,
        fail_apply: Arc<Mutex<bool>>,
    }

    impl TunBackend for FakeTun {
        fn preflight(&self) -> Result<(), String> {
            Ok(())
        }
        fn is_active(&self) -> bool {
            *self.active.lock().unwrap()
        }
        fn apply(&self, req: &TunApplyRequest) -> Result<TunApplyResult, String> {
            if *self.fail_apply.lock().unwrap() {
                return Err("sudo cancelled".to_string());
            }
            *self.active.lock().unwrap() = true;
            Ok(TunApplyResult {
                interface: "sbc-tun0".to_string(),
                api_port: req.api_port,
                source_hash: req.source_hash.clone(),
                ipv6_policy: req.ipv6_policy.clone(),
                since: "2026-12-08T14:00:00Z".to_string(),
            })
        }
        fn teardown(&self) -> Result<(), String> {
            *self.active.lock().unwrap() = false;
            Ok(())
        }
    }

    fn seeded_storage(dir: &Path) -> ClientStorage {
        let storage = ClientStorage::new(Layout::in_dir(dir));
        let mut cfg = ClientConfig {
            listen_port: pick_loopback_port(&[19091]).unwrap(),
            ..ClientConfig::default()
        };
        cfg.proxy_scopes.desktop = true;
        storage.save_config(&cfg).unwrap();
        storage
            .save_credentials(&CredentialsStore {
                subscription_link: Secret::from(
                    "https://vpn.example.com/sub/Gs7Ne0JyRFlItsrdAAky8w",
                ),
                local_proxy_auth: None,
                clash_api_port: 19091,
                clash_api_secret: Secret::from("clash-sec"),
                tun_api_secret: Secret::from("tun-sec"),
            })
            .unwrap();
        storage
            .save_state(&ClientState {
                envelope: Some(Envelope {
                    version: ENVELOPE_VERSION,
                    account: AccountSummary {
                        username: "alice".to_string(),
                    },
                    release: ReleasePointer {
                        build_id: "b1".to_string(),
                        manifest_sha256: "a".repeat(64),
                        sbc_version: "2.0.0".to_string(),
                        minimum_sbc_version: "2.0.0".to_string(),
                        sing_box_version: "1.14.3".to_string(),
                        minimum_sing_box_version: "1.14.0".to_string(),
                    },
                    routing: RoutingSpec {
                        default_route: RouteStrategy::ChinaDirect,
                        default_protocol: Protocol::Trojan,
                        default_node: Some("main".to_string()),
                        node_selection_mode: sbm_model::NodeSelectionMode::Manual,
                        direct_exceptions: direct_exceptions_from_host("vpn.example.com", &[]),
                        rule_sets: default_rule_sets(),
                    },
                    nodes: vec![NodeSpec {
                        id: "main".to_string(),
                        name: "vpn.example.com".to_string(),
                        host: "vpn.example.com".to_string(),
                        ip: "198.51.100.1".to_string(),
                        billing_multiplier: 1.0,
                        tls: NodeTlsSpec {
                            enabled: true,
                            server_name: Some("vpn.example.com".to_string()),
                        },
                        protocols: NodeProtocols {
                            trojan: Some(TrojanEndpoint {
                                port: 8443,
                                password: Secret::from("pass"),
                            }),
                            ..NodeProtocols::default()
                        },
                    }],
                }),
                installed_sbc_version: Some("2.0.0".to_string()),
                ..ClientState::default()
            })
            .unwrap();
        storage
    }

    type TestController = CaptureController<FakeService, PosixShellEnv, FakeDesktop, FakeTun>;

    fn fixture(name: &str) -> (std::path::PathBuf, TestController) {
        let dir = std::env::temp_dir().join(format!("sbc-sm-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let storage = seeded_storage(&dir);
        let ctl = CaptureController {
            os: ClientOs::Linux,
            shared_host: false,
            local_sbc_version: "2.0.0".to_string(),
            service: FakeService::default(),
            desktop: Some(FakeDesktop::default()),
            tun: FakeTun::default(),
            shell_env: PosixShellEnv {
                layout: storage.layout().clone(),
            },
            storage,
            readiness_check: Some(Arc::new(|port, secret| {
                assert_eq!(port, 19091);
                assert_eq!(secret, "clash-sec");
                Ok(())
            })),
        };
        (dir, ctl)
    }

    fn reinstall(ctl: &TestController) -> Result<Option<String>, String> {
        let storage = &ctl.storage;
        let lock = FileLock::acquire(&storage.layout().lock_file())?;
        ctl.install_proxy(
            &lock,
            &mut storage.load_config()?,
            &storage.load_credentials()?.unwrap(),
            &storage.load_state()?,
            || Ok(()),
        )
    }

    #[test]
    fn incompatible_reinstall_never_commits_artifacts_or_stops_service() {
        let (dir, ctl) = fixture("preflight");
        ctl.enable_proxy().unwrap();
        let storage = &ctl.storage;
        let lock = FileLock::acquire(&storage.layout().lock_file()).unwrap();
        let old = storage.load_config().unwrap();
        let mut creds = storage.load_credentials().unwrap().unwrap();
        creds.local_proxy_auth = Some(StoredProxyAuth {
            username: "local".into(),
            password: Secret::from("fixture-only"),
        });
        let err = ctl
            .install_proxy(
                &lock,
                &mut old.clone(),
                &creds,
                &storage.load_state().unwrap(),
                || panic!("preflight must precede artifact commit"),
            )
            .unwrap_err();
        assert!(err.contains("desktop proxy"));
        assert!(ctl.service.is_active());
        assert_eq!(storage.load_config().unwrap(), old);
        assert!(storage.layout().env_file().exists());
        drop(lock);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn foreground_supervisor_blocks_handoff_even_during_child_backoff() {
        let (dir, mut ctl) = fixture("foreground-lock");
        let storage = &ctl.storage;
        let mut cfg = storage.load_config().unwrap();
        cfg.capture_mode = CaptureMode::Proxy;
        storage.save_config(&cfg).unwrap();
        let guard = FileLock::acquire(&storage.layout().supervisor_lock()).unwrap();
        for unavailable in [true, false] {
            ctl.service.unavailable = unavailable;
            assert!(ctl.set_proxy_port(None).unwrap_err().contains("foreground"));
            assert!(reinstall(&ctl).unwrap_err().contains("foreground"));
            assert_eq!(ctl.storage.load_config().unwrap(), cfg);
        }
        drop(guard);
        ctl.service.unavailable = true;
        let (new_port, reloaded) = ctl.set_proxy_port(None).unwrap();
        assert!(!reloaded);
        assert_ne!(cfg.listen_port, new_port);
        assert_eq!(storage.load_config().unwrap().listen_port, new_port);
        let runtime: serde_json::Value =
            serde_json::from_slice(&fs::read(storage.layout().runtime_config()).unwrap()).unwrap();
        assert_eq!(runtime["inbounds"][0]["listen_port"], new_port);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn legacy_backoff_with_a_competing_managed_job_requires_explicit_shutdown() {
        let (dir, ctl) = fixture("legacy-competing");
        let mut cfg = ctl.storage.load_config().unwrap();
        cfg.capture_mode = CaptureMode::Proxy;
        ctl.storage.save_config(&cfg).unwrap();
        *ctl.service.active.lock().unwrap() = true;
        assert!(
            ctl.set_proxy_port(None)
                .unwrap_err()
                .contains("legacy supervisor")
        );
        assert!(reinstall(&ctl).unwrap_err().contains("legacy supervisor"));
        assert_eq!(ctl.storage.load_config().unwrap(), cfg);
        assert!(!ctl.storage.layout().supervisor_lock().exists());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn stale_pid_does_not_block_reinstall_on_an_occupied_port() {
        let (dir, ctl) = fixture("stale-pid");
        ctl.enable_proxy().unwrap();
        let layout = ctl.storage.layout();
        let old = ctl.storage.load_config().unwrap().listen_port;
        let _other = TcpListener::bind(("127.0.0.1", old)).unwrap();
        fs::write(layout.pid_file(), std::process::id().to_string()).unwrap();
        assert!(layout.child_may_be_running());
        fs::write(layout.pid_file(), "2147483647\n").unwrap();
        assert!(!layout.child_may_be_running());
        reinstall(&ctl).unwrap();
        assert_ne!(ctl.storage.load_config().unwrap().listen_port, old);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn stopped_mac_desktop_requires_interactive_off_change_on() {
        let (dir, mut ctl) = fixture("mac-stopped");
        ctl.os = ClientOs::Darwin;
        ctl.enable_proxy().unwrap();
        let original = ctl.storage.load_config().unwrap();
        let desktop = ctl.desktop.as_ref().unwrap();
        ctl.service.stop().unwrap();
        let err = ctl.set_proxy_port(None).unwrap_err();
        assert!(err.contains("sbc off") && err.contains("sbc on"));
        assert_eq!(ctl.storage.load_config().unwrap(), original);
        assert!(ctl.storage.layout().env_file().exists());
        assert_eq!(desktop.state(original.listen_port).unwrap(), ScopeState::On);

        ctl.disable().unwrap();
        let (port, _) = ctl.set_proxy_port(None).unwrap();
        ctl.enable_proxy().unwrap();
        assert_eq!(desktop.state(port).unwrap(), ScopeState::On);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn login_start_reconciles_scopes_only_for_the_current_endpoint() {
        let (dir, ctl) = fixture("login");
        ctl.enable_proxy().unwrap();
        let old = ctl.storage.load_config().unwrap().listen_port;
        ctl.service.stop().unwrap();
        let (port, reloaded) = ctl.set_proxy_port(None).unwrap();
        assert!(!reloaded);
        assert!(!ctl.storage.layout().env_file().exists());
        ctl.service.start().unwrap();
        ctl.reconcile_service_scopes(old).unwrap();
        assert!(!ctl.storage.layout().env_file().exists());
        let lock = FileLock::acquire(&ctl.storage.layout().lock_file()).unwrap();
        assert!(!ctl.reconcile_service_scopes(port).unwrap());
        assert!(!ctl.storage.layout().env_file().exists());
        drop(lock);
        assert!(ctl.reconcile_service_scopes(port).unwrap());
        assert!(ctl.storage.layout().env_file().exists());
        assert_eq!(
            ctl.desktop.as_ref().unwrap().state(port).unwrap(),
            ScopeState::On
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn stopped_foreground_install_can_move_away_from_an_external_owner() {
        for install in [true, false] {
            let (dir, mut ctl) = fixture("headless-recovery");
            ctl.service.unavailable = true;
            reinstall(&ctl).unwrap();
            let old = ctl.storage.load_config().unwrap().listen_port;
            let _owner = TcpListener::bind(("127.0.0.1", old)).unwrap();
            if install {
                reinstall(&ctl).unwrap();
            } else {
                ctl.set_proxy_port(None).unwrap();
            }
            assert_ne!(ctl.storage.load_config().unwrap().listen_port, old);
            let _ = fs::remove_dir_all(dir);
        }
    }

    #[test]
    fn unreachable_registered_job_is_not_an_idle_foreground_install() {
        let (dir, mut ctl) = fixture("registered-job");
        ctl.enable_proxy().unwrap();
        let old = ctl.storage.load_config().unwrap();
        ctl.service.unavailable = true;
        ctl.service.registered = true;
        assert!(
            ctl.set_proxy_port(None)
                .unwrap_err()
                .contains("service manager")
        );
        assert!(reinstall(&ctl).unwrap_err().contains("service manager"));
        assert_eq!(ctl.storage.load_config().unwrap(), old);
        assert!(ctl.storage.layout().env_file().exists());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn live_change_requires_valid_cached_state_before_stopping() {
        let (dir, ctl) = fixture("missing-state");
        ctl.enable_proxy().unwrap();
        let old = ctl.storage.load_config().unwrap();
        fs::remove_file(ctl.storage.layout().state_file()).unwrap();
        assert!(
            ctl.set_proxy_port(None)
                .unwrap_err()
                .contains("no cached subscription")
        );
        assert!(ctl.service.is_active());
        assert_eq!(ctl.storage.load_config().unwrap(), old);
        assert!(ctl.storage.layout().env_file().exists());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn legacy_foreground_backoff_is_not_inactivity() {
        let (dir, mut ctl) = fixture("legacy-backoff");
        ctl.service.unavailable = true;
        let mut cfg = ctl.storage.load_config().unwrap();
        cfg.capture_mode = CaptureMode::Proxy;
        ctl.storage.save_config(&cfg).unwrap();
        for unavailable in [true, false] {
            ctl.service.unavailable = unavailable;
            assert!(reinstall(&ctl).unwrap_err().contains("legacy supervisor"));
            assert!(
                ctl.set_proxy_port(None)
                    .unwrap_err()
                    .contains("legacy supervisor")
            );
            assert!(!ctl.storage.layout().supervisor_lock().exists());
            assert_eq!(ctl.storage.load_config().unwrap(), cfg);
        }
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn inactive_port_changes_preserve_foreign_desktop_and_update_off_runtime() {
        let (dir, ctl) = fixture("inactive-desktop");
        let desktop = ctl.desktop.as_ref().unwrap();
        *desktop.state_override.lock().unwrap() = Some(ScopeState::Other);
        let (port, _) = ctl.set_proxy_port(None).unwrap();
        let runtime: serde_json::Value =
            serde_json::from_slice(&fs::read(ctl.storage.layout().runtime_config()).unwrap())
                .unwrap();
        assert_eq!(runtime["inbounds"][0]["listen_port"], port);
        let mut cfg = ctl.storage.load_config().unwrap();
        assert_eq!(cfg.capture_mode, CaptureMode::Off);
        cfg.capture_mode = CaptureMode::Tun;
        ctl.storage.save_config(&cfg).unwrap();
        assert!(!ctl.set_proxy_port(None).unwrap().1);
        assert_eq!(desktop.state(port).unwrap(), ScopeState::Other);
        assert!(!ctl.service.is_active());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn port_change_from_off_clears_leftover_shell_settings() {
        let (dir, ctl) = fixture("old-shell");
        let old = ctl.storage.load_config().unwrap();
        assert_eq!(old.capture_mode, CaptureMode::Off);
        ctl.shell_env.enable(old.listen_port, None).unwrap();
        ctl.set_proxy_port(None).unwrap();
        assert!(!ctl.storage.layout().env_file().exists());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn inaccessible_manager_cannot_move_an_existing_proxy() {
        for install in [false, true] {
            let (dir, mut ctl) = fixture("unreachable");
            ctl.enable_proxy().unwrap();
            let storage = &ctl.storage;
            let prev = storage.load_config().unwrap();
            let runtime = fs::read(storage.layout().runtime_config()).unwrap();
            let _owner = TcpListener::bind(("127.0.0.1", prev.listen_port)).unwrap();
            *ctl.service.active.lock().unwrap() = false;
            *ctl.service.fail_start.lock().unwrap() = true;
            *ctl.service.fail_stop.lock().unwrap() = true;
            ctl.service.unavailable = true;
            ctl.service.registered = true;
            if install {
                assert!(reinstall(&ctl).is_err());
            } else {
                assert!(ctl.set_proxy_port(None).is_err());
            }
            assert_eq!(storage.load_config().unwrap(), prev);
            assert_eq!(
                fs::read(storage.layout().runtime_config()).unwrap(),
                runtime
            );
            assert!(storage.layout().env_file().exists());
            let _ = fs::remove_dir_all(dir);
        }
    }

    #[test]
    fn failed_scope_cleanup_preserves_running_scopes_or_records_stopped_state() {
        let (dir, mut ctl) = fixture("scope-denied");
        ctl.enable_proxy().unwrap();
        let original = ctl.storage.load_config().unwrap();
        ctl.desktop.as_mut().unwrap().fail_clear = true;
        let err = ctl.set_proxy_port(None).unwrap_err();
        assert!(err.contains("desktop denied"), "{err}");
        assert!(ctl.service.is_active());
        assert_eq!(ctl.storage.load_config().unwrap(), original);
        assert!(ctl.storage.layout().env_file().is_file());
        assert!(reinstall(&ctl).unwrap_err().contains("desktop denied"));
        assert!(!ctl.service.is_active());
        assert_eq!(
            ctl.storage.load_config().unwrap().capture_mode,
            CaptureMode::Off
        );
        assert!(!ctl.storage.layout().env_file().exists());
        // A retry from Off must clear the stale desktop endpoint before committing.
        let _other = TcpListener::bind(("127.0.0.1", original.listen_port)).unwrap();
        assert!(reinstall(&ctl).unwrap_err().contains("desktop denied"));
        ctl.desktop.as_mut().unwrap().fail_clear = false;
        reinstall(&ctl).unwrap();
        let new = ctl.storage.load_config().unwrap().listen_port;
        assert_ne!(new, original.listen_port);
        assert_eq!(
            ctl.desktop.as_ref().unwrap().state(new).unwrap(),
            ScopeState::On
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn managed_job_cannot_reassign_a_foreground_supervisors_port() {
        let (dir, ctl) = fixture("competing");
        ctl.enable_proxy().unwrap();
        let storage = &ctl.storage;
        let lock = FileLock::acquire(&storage.layout().supervisor_lock()).unwrap();
        let old = storage.load_config().unwrap();
        let runtime = fs::read(storage.layout().runtime_config()).unwrap();
        assert!(ctl.set_proxy_port(None).unwrap_err().contains("foreground"));
        assert_eq!(storage.load_config().unwrap(), old);
        assert_eq!(
            fs::read(storage.layout().runtime_config()).unwrap(),
            runtime
        );
        assert!(storage.layout().env_file().exists());
        assert_eq!(
            ctl.desktop
                .as_ref()
                .unwrap()
                .state(old.listen_port)
                .unwrap(),
            ScopeState::On
        );
        drop(lock);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn failed_handoff_restores_the_live_proxy_scopes() {
        let (dir, ctl) = fixture("handoff");
        ctl.enable_proxy().unwrap();
        let old = ctl.storage.load_config().unwrap();
        *ctl.service.fail_stop.lock().unwrap() = true;
        assert!(
            ctl.set_proxy_port(None)
                .unwrap_err()
                .contains("stop failed")
        );
        assert_eq!(ctl.storage.load_config().unwrap(), old);
        assert!(ctl.storage.layout().env_file().exists());
        assert_eq!(
            ctl.desktop
                .as_ref()
                .unwrap()
                .state(old.listen_port)
                .unwrap(),
            ScopeState::On
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn failed_reinstall_does_not_leave_tun_active_after_teardown() {
        let (dir, ctl) = fixture("tun-handoff");
        ctl.enable_tun().unwrap();
        *ctl.service.fail_stop.lock().unwrap() = true;
        assert!(reinstall(&ctl).unwrap_err().contains("stop failed"));
        assert!(!ctl.tun.is_active());
        assert!(ctl.storage.load_state().unwrap().active_tun.is_none());
        assert_eq!(
            ctl.storage.load_config().unwrap().capture_mode,
            CaptureMode::Off
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn missing_desktop_adapter_blocks_migration_before_teardown() {
        let (dir, mut ctl) = fixture("ssh");
        ctl.enable_proxy().unwrap();
        let old = ctl.storage.load_config().unwrap();
        ctl.desktop = None;
        assert!(reinstall(&ctl).unwrap_err().contains("desktop session"));
        assert!(
            ctl.set_proxy_port(None)
                .unwrap_err()
                .contains("desktop session")
        );
        assert!(ctl.service.is_active());
        assert_eq!(ctl.storage.load_config().unwrap(), old);
        assert!(
            ctl.check_desktop(&old, true)
                .unwrap_err()
                .contains("cannot authenticate")
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn reinstall_releases_own_listener_and_only_moves_on_external_conflict() {
        let (dir, ctl) = fixture("reinstall");
        let storage = &ctl.storage;
        ctl.enable_proxy().unwrap();
        let prev = storage.load_config().unwrap().listen_port;
        *ctl.service.listener.lock().unwrap() =
            Some(TcpListener::bind(("127.0.0.1", prev)).unwrap());
        reinstall(&ctl).unwrap();
        assert_eq!(storage.load_config().unwrap().listen_port, prev);

        let other = TcpListener::bind(("127.0.0.1", prev)).unwrap();
        reinstall(&ctl).unwrap();
        let current = storage.load_config().unwrap().listen_port;
        assert_ne!(current, prev);
        assert_ne!(current, 19091);
        assert_eq!(other.local_addr().unwrap().port(), prev);
        assert_eq!(
            ctl.desktop.as_ref().unwrap().state(current).unwrap(),
            ScopeState::On
        );
        assert!(
            fs::read_to_string(storage.layout().env_file())
                .unwrap()
                .contains(&format!(":{current}"))
        );
        let runtime: serde_json::Value =
            serde_json::from_slice(&fs::read(storage.layout().runtime_config()).unwrap()).unwrap();
        assert_eq!(runtime["inbounds"][0]["listen_port"], current);
        assert!(ctl.set_proxy_port(Some(19091)).is_err());
        assert!(ctl.set_proxy_port(Some(prev)).is_err());
        assert_eq!(storage.load_config().unwrap().listen_port, current);

        let (selected, reloaded) = ctl.set_proxy_port(None).unwrap();
        assert!(reloaded);
        assert_ne!(selected, current);
        ctl.disable().unwrap();
        ctl.enable_proxy().unwrap();
        assert_eq!(storage.load_config().unwrap().listen_port, selected);
        assert_eq!(
            ctl.desktop.as_ref().unwrap().state(selected).unwrap(),
            ScopeState::On
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn live_port_change_restores_the_working_port_and_scopes_on_failure() {
        let (dir, mut ctl) = fixture("port-rollback");
        ctl.enable_proxy().unwrap();
        let storage = ctl.storage.clone();
        let prev = storage.load_config().unwrap().listen_port;
        ctl.readiness_check = Some(Arc::new(move |_, _| {
            if storage.load_config()?.listen_port == prev {
                Ok(())
            } else {
                Err("probe failed".into())
            }
        }));
        assert_eq!(ctl.set_proxy_port(None).unwrap_err(), "probe failed");
        let cfg = ctl.storage.load_config().unwrap();
        assert_eq!(cfg.listen_port, prev);
        assert_eq!(cfg.capture_mode, CaptureMode::Proxy);
        assert!(ctl.service.is_active());
        assert_eq!(
            ctl.desktop.as_ref().unwrap().state(prev).unwrap(),
            ScopeState::On
        );
        assert!(
            fs::read_to_string(ctl.storage.layout().env_file())
                .unwrap()
                .contains(&format!(":{prev}"))
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn rejected_port_is_not_saved_when_rollback_port_has_been_taken() {
        let (dir, mut ctl) = fixture("rollback-busy");
        ctl.enable_proxy().unwrap();
        let prev = ctl.storage.load_config().unwrap().listen_port;
        let owner = Mutex::new(None);
        ctl.readiness_check = Some(Arc::new(move |_, _| {
            *owner.lock().unwrap() = Some(TcpListener::bind(("127.0.0.1", prev)).unwrap());
            Err("probe failed".into())
        }));
        assert!(
            ctl.set_proxy_port(None)
                .unwrap_err()
                .contains("restoring port")
        );
        let cfg = ctl.storage.load_config().unwrap();
        assert_eq!(cfg.listen_port, prev);
        assert_eq!(cfg.capture_mode, CaptureMode::Off);
        assert!(!ctl.service.is_active());
        assert!(!ctl.storage.layout().env_file().exists());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn install_retries_a_confirmed_bind_race_only_once() {
        for fail_twice in [false, true] {
            let (dir, mut ctl) = fixture("race");
            let storage = ctl.storage.clone();
            let taken = Arc::new(Mutex::new(Vec::new()));
            let listeners = Arc::clone(&taken);
            ctl.readiness_check = Some(Arc::new(move |_, _| {
                let mut held = listeners.lock().unwrap();
                if held.is_empty() || fail_twice {
                    let port = storage.load_config()?.listen_port;
                    held.push(TcpListener::bind(("127.0.0.1", port)).unwrap());
                    return Err("not ready".into());
                }
                Ok(())
            }));
            let result = reinstall(&ctl);
            let cfg = ctl.storage.load_config().unwrap();
            let held = taken.lock().unwrap();
            assert_ne!(cfg.listen_port, held[0].local_addr().unwrap().port());
            if fail_twice {
                assert!(result.unwrap_err().contains("sbc config port auto"));
                assert_eq!(held.len(), 2);
                assert_eq!(cfg.listen_port, held[1].local_addr().unwrap().port());
                assert_eq!(cfg.capture_mode, CaptureMode::Off);
                assert!(!ctl.service.is_active());
                assert!(!ctl.storage.layout().env_file().exists());
                assert!(ctl.enable_proxy().unwrap_err().contains("already in use"));
                assert_eq!(
                    ctl.storage.load_config().unwrap().listen_port,
                    cfg.listen_port
                );
            } else {
                result.unwrap();
                assert_eq!(cfg.capture_mode, CaptureMode::Proxy);
                assert!(ctl.service.is_active());
            }
            let _ = fs::remove_dir_all(dir);
        }
    }

    #[test]
    fn recovery_cannot_reassign_a_port_owned_by_a_new_foreground_supervisor() {
        let (dir, mut ctl) = fixture("recovery-handoff");
        let storage = ctl.storage.clone();
        let old = storage.load_config().unwrap().listen_port;
        let foreground = Mutex::new(None);
        ctl.readiness_check = Some(Arc::new(move |_, _| {
            let guard = FileLock::try_acquire(&storage.layout().supervisor_lock())?.unwrap();
            let listener = TcpListener::bind(("127.0.0.1", old)).unwrap();
            *foreground.lock().unwrap() = Some((guard, listener));
            Err("managed service failed".into())
        }));
        assert!(reinstall(&ctl).unwrap_err().contains("foreground"));
        let cfg = ctl.storage.load_config().unwrap();
        assert_eq!(cfg.listen_port, old);
        assert_eq!(cfg.capture_mode, CaptureMode::Proxy);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn retry_port_is_persisted_before_the_second_preflight() {
        let (dir, mut ctl) = fixture("retry-preflight");
        let storage = ctl.storage.clone();
        let first = storage.load_config().unwrap().listen_port;
        let owners = Arc::new(Mutex::new(Vec::new()));
        let held = owners.clone();
        ctl.readiness_check = Some(Arc::new(move |_, _| {
            let mut held = held.lock().unwrap();
            assert!(
                held.is_empty(),
                "the second conflict should fail before start"
            );
            held.push(TcpListener::bind(("127.0.0.1", first)).unwrap());
            Err("not ready".into())
        }));
        let held = owners.clone();
        ctl.service.before_query = Some(Arc::new(move || {
            let cfg = storage.load_config().unwrap();
            let mut held = held.lock().unwrap();
            if held.len() == 1 && cfg.listen_port != first {
                assert_eq!(cfg.capture_mode, CaptureMode::Off);
                held.push(TcpListener::bind(("127.0.0.1", cfg.listen_port)).unwrap());
            }
        }));
        assert!(reinstall(&ctl).unwrap_err().contains("already in use"));
        let saved = ctl.storage.load_config().unwrap();
        assert_eq!(saved.capture_mode, CaptureMode::Off);
        assert_eq!(
            saved.listen_port,
            owners.lock().unwrap()[1].local_addr().unwrap().port()
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn installation_does_not_reselect_on_unrelated_failures_or_unconfirmed_stop() {
        let (dir, mut ctl) = fixture("failure");
        let port = ctl.storage.load_config().unwrap().listen_port;
        ctl.enable_proxy().unwrap();
        *ctl.service.fail_stop.lock().unwrap() = true;
        assert!(reinstall(&ctl).unwrap_err().contains("stop failed"));
        assert!(ctl.service.is_active());
        assert_eq!(
            ctl.storage.load_config().unwrap().capture_mode,
            CaptureMode::Proxy
        );
        *ctl.service.fail_stop.lock().unwrap() = false;
        ctl.readiness_check = Some(Arc::new(|_, _| Err("API timeout".into())));
        assert_eq!(reinstall(&ctl).unwrap_err(), "API timeout");
        let cfg = ctl.storage.load_config().unwrap();
        assert_eq!(cfg.listen_port, port);
        assert_eq!(cfg.capture_mode, CaptureMode::Off);
        assert!(!ctl.storage.layout().env_file().exists());
        assert!(!ctl.service.is_active());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn foreground_install_still_requires_auth_on_a_shared_host() {
        let (dir, mut ctl) = fixture("shared-foreground");
        ctl.shared_host = true;
        ctl.service.unavailable = true;
        let err = reinstall(&ctl).unwrap_err();
        assert!(
            err.contains("local proxy authentication is required"),
            "{err}"
        );
        assert!(!ctl.storage.layout().runtime_config().exists());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn fresh_foreground_install_materializes_assigned_port_without_a_service() {
        let (dir, mut ctl) = fixture("foreground");
        ctl.service.unavailable = true;
        let storage = &ctl.storage;
        let creds = storage.load_credentials().unwrap().unwrap();
        // Force stale metadata even on a single-user host. The same injected
        // policy and running version must be used as for managed activation.
        let mut state = storage.load_state().unwrap();
        state.installed_sbc_version = Some("1.0.0".into());
        let mut cfg = ClientConfig::default();
        fs::remove_file(storage.layout().credentials_file()).unwrap();
        fs::remove_file(storage.layout().config_file()).unwrap();
        let lock = FileLock::acquire(&storage.layout().lock_file()).unwrap();
        assert!(
            ctl.install_proxy(&lock, &mut cfg, &creds, &state, || Ok(()))
                .unwrap()
                .is_some()
        );
        assert!(!ctl.service.is_active());
        assert_ne!(cfg.listen_port, creds.clash_api_port);
        assert_eq!(storage.load_config().unwrap(), cfg);
        assert_eq!(cfg.capture_mode, CaptureMode::Proxy);
        let runtime: serde_json::Value =
            serde_json::from_slice(&fs::read(storage.layout().runtime_config()).unwrap()).unwrap();
        assert_eq!(runtime["inbounds"][0]["listen_port"], cfg.listen_port);
        drop(lock);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn full_capture_mode_lifecycle_ownership_guards_and_tun_fingerprint() {
        let (dir, ctl) = fixture("test");
        let storage = &ctl.storage;
        fs::create_dir_all(storage.layout().rules_dir()).unwrap();
        fs::write(storage.layout().rules_dir().join("cn.srs"), b"v1").unwrap();
        let port = storage.load_config().unwrap().listen_port;
        let service = &ctl.service;
        let desktop = ctl.desktop.as_ref().unwrap();
        let tun = &ctl.tun;

        // 1. Off -> Proxy enables service, env.sh, and opted-in desktop proxy.
        ctl.enable_proxy().unwrap();
        assert_eq!(
            storage.load_config().unwrap().capture_mode,
            CaptureMode::Proxy
        );
        assert!(service.is_active());
        assert!(storage.layout().env_file().is_file());
        assert_eq!(*desktop.enabled_port.lock().unwrap(), Some(port));

        // 2. Foreign desktop proxy (`Other`) is never disabled on `sbc off`.
        *desktop.state_override.lock().unwrap() = Some(ScopeState::Other);
        ctl.disable().unwrap();
        assert_eq!(*desktop.enabled_port.lock().unwrap(), Some(port)); // untouched!
        *desktop.state_override.lock().unwrap() = None;
        *desktop.enabled_port.lock().unwrap() = None;

        // 3. Re-enable Proxy -> Failed Proxy -> Tun rolls back cleanly to Proxy!
        ctl.enable_proxy().unwrap();
        *tun.fail_apply.lock().unwrap() = true;
        let err = ctl.enable_tun().unwrap_err();
        assert!(err.contains("previous Proxy mode restored"));
        assert_eq!(
            storage.load_config().unwrap().capture_mode,
            CaptureMode::Proxy
        );
        assert!(storage.layout().env_file().is_file());
        assert_eq!(*desktop.enabled_port.lock().unwrap(), Some(port));

        // 4. Successful Proxy -> Tun derives ipv4-only policy and rule-sensitive source hash!
        *tun.fail_apply.lock().unwrap() = false;
        let active_tun = ctl.enable_tun().unwrap();
        assert_eq!(active_tun.interface, "sbc-tun0");
        assert_eq!(active_tun.ipv6_policy, "ipv4-only");
        assert_eq!(
            storage.load_config().unwrap().capture_mode,
            CaptureMode::Tun
        );
        assert!(!storage.layout().env_file().exists());
        assert_eq!(*desktop.enabled_port.lock().unwrap(), None);

        // Changing rule snapshot bytes changes the computed source hash.
        let h1 = compute_tun_source_hash(b"{}", &storage.layout().rules_dir()).unwrap();
        fs::write(storage.layout().rules_dir().join("cn.srs"), b"v2").unwrap();
        let h2 = compute_tun_source_hash(b"{}", &storage.layout().rules_dir()).unwrap();
        assert_ne!(h1, h2);

        // 5. Tun -> Proxy failure after teardown persists honest Off (not dead Tun!).
        *service.fail_start.lock().unwrap() = true;
        assert!(ctl.enable_proxy().is_err());
        assert!(!tun.is_active());
        assert_eq!(
            storage.load_config().unwrap().capture_mode,
            CaptureMode::Off
        );
        *service.fail_start.lock().unwrap() = false;

        // 6. Auth-enabled local proxy refuses desktop scope cleanly.
        let mut creds = storage.load_credentials().unwrap().unwrap();
        creds.local_proxy_auth = Some(StoredProxyAuth {
            username: "sbc".to_string(),
            password: Secret::from("pw"),
        });
        storage.save_credentials(&creds).unwrap();
        assert!(ctl.enable_proxy().unwrap_err().contains("desktop proxy"));

        let _ = fs::remove_dir_all(&dir);
    }
}
