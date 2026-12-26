//! Unified single-axis `CaptureMode` state machine (`Off <-> Proxy <-> Tun`) with
//! atomic handoff, saved `ProxyScopes`, ownership-safe scope toggles, and truthful rollback.

use std::fs;
use std::path::Path;
use std::sync::Arc;

use sbm_config::LocalProxyAuth;
use sbm_crypto::sha256_hex;
use sbm_model::ClientOs;

use crate::paths::{FileLock, ensure_private_dir, remove_if_present, write_file_atomic};
use crate::scopes::{DesktopProxy, ScopeState};
use crate::service::ServiceManager;
use crate::storage::{
    ActiveTunState, CaptureMode, ClientConfig, ClientStorage, CredentialsStore, SynthesisParams,
    resolve_local_auth,
};
use crate::tun::{TunApplyRequest, TunBackend};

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
    fn enable(&self, port: u16, auth: Option<&LocalProxyAuth>) -> Result<(), String>;
    fn disable(&self, port: u16, auth: Option<&LocalProxyAuth>) -> Result<(), String>;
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
    /// Transition `Off -> Proxy`, `Tun -> Proxy`, or ensure `Proxy` is running cleanly.
    pub fn enable_proxy(&self) -> Result<(), String> {
        let _lock = FileLock::acquire(&self.storage.layout().lock_file())?;
        let mut config = self.storage.load_config()?;
        let creds = self
            .storage
            .load_credentials()?
            .ok_or_else(|| "sbc is not installed; run `sbc install` first".to_string())?;
        let mut state = self.storage.load_state()?;

        // 1. Synthesize & validate Proxy candidate FIRST before tearing down an active TUN.
        let local_auth = resolve_local_auth(&config, &creds, self.shared_host)?;
        let params = SynthesisParams::desktop_mixed(
            self.os,
            self.shared_host,
            self.local_sbc_version.clone(),
        );
        self.storage
            .synthesize_config_with(&config, &creds, &state, &params)?;

        self.storage.verify_runtime(&state)?;

        // Check desktop scope compatibility before mutating live capture.
        if config.proxy_scopes.desktop
            && let Some(desktop) = &self.desktop
        {
            validate_desktop_enable(desktop, config.listen_port, local_auth.is_some())?;
        }

        let was_tun = config.capture_mode == CaptureMode::Tun || self.tun.is_active();
        if was_tun {
            self.tun.teardown()?;
            state.active_tun = None;
            self.storage.save_state(&state)?;
        }

        // The supervisor renders its own launch config from the committed state.
        let fallback_mode = if was_tun {
            CaptureMode::Off
        } else {
            config.capture_mode
        };
        config.capture_mode = CaptureMode::Proxy;
        self.storage.save_config(&config)?;

        if let Err(err) = self
            .start_or_restart_service()
            .and_then(|()| self.verify_proxy_readiness(&creds))
        {
            let _ = self.service.stop();
            config.capture_mode = fallback_mode;
            if was_tun {
                config.last_capture_tun = true;
            }
            let _ = self.storage.save_config(&config);
            return Err(err);
        }

        if let Err(err) = self.apply_proxy_scopes(&config, local_auth.as_ref()) {
            let _ = self.clear_proxy_scopes(&config, local_auth.as_ref());
            let _ = self.service.stop();
            config.capture_mode = CaptureMode::Off;
            if was_tun {
                config.last_capture_tun = true;
            }
            let _ = self.storage.save_config(&config);
            return Err(err);
        }
        if state.pending_activation_retry {
            state.pending_activation_retry = false;
            self.storage.save_state(&state)?;
        }
        Ok(())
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

        let (core, mut bin_dir) = self.storage.verify_runtime(&state)?;
        bin_dir.pop();
        let prev_mode = config.capture_mode;
        let local_auth = resolve_local_auth(&config, &creds, self.shared_host)
            .ok()
            .flatten();
        let tun_api_port = if creds.clash_api_port > 0 {
            creds.clash_api_port
        } else {
            19091
        };
        let rules_dir = self.tun.rules_dir();

        let tun_params = SynthesisParams {
            os: ClientOs::Linux,
            for_tun: true,
            clash_port: Some(tun_api_port),
            shared_host: self.shared_host,
            local_sbc_version: self.local_sbc_version.clone(),
            tun_rules_dir: Some(rules_dir.to_string_lossy().to_string()),
        };
        let tun_cfg = self
            .storage
            .synthesize_config_with(&config, &creds, &state, &tun_params)?;
        let tun_bytes = serde_json::to_vec_pretty(&tun_cfg)
            .map_err(|err| format!("serialize TUN config: {err}"))?;
        let ipv6_policy = derive_ipv6_policy(&tun_cfg);
        // Never hand historical or uncommitted objects to the privileged copier.
        ensure_private_dir(&self.storage.layout().runtime_dir())?;
        let staged = TunRules::stage(&self.storage, &state)?;
        let source_hash = compute_tun_source_hash(&tun_bytes, &staged.path, &core.content_id)?;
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
            bin_dir,
            rules_dir: staged.path.clone(),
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
                state.pending_activation_retry = false;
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
        if config.capture_mode != CaptureMode::Off {
            config.last_capture_tun = config.capture_mode == CaptureMode::Tun;
        }
        config.capture_mode = CaptureMode::Off;
        self.storage.save_config(&config)?;
        if state.pending_activation_retry {
            state.pending_activation_retry = false;
            self.storage.save_state(&state)?;
        }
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
                let params = SynthesisParams::desktop_mixed(
                    self.os,
                    self.shared_host,
                    self.local_sbc_version.clone(),
                );
                let restored = self
                    .storage
                    .synthesize_config_with(config, creds, state, &params)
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
            validate_desktop_enable(desktop, config.listen_port, local_auth.is_some())?;
            desktop.enable(config.listen_port)?;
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

fn validate_desktop_enable<D: DesktopProxy>(
    desktop: &D,
    port: u16,
    local_auth_enabled: bool,
) -> Result<(), String> {
    if local_auth_enabled {
        return Err(
            "desktop proxy cannot authenticate against a password-protected local proxy; disable desktop scope or set `sbc config auth off`"
                .to_string(),
        );
    }
    if desktop.state(port)? == ScopeState::Other {
        return Err(format!(
            "{} desktop proxy is set to another proxy or PAC; clear it before enabling sbc desktop scope",
            desktop.name()
        ));
    }
    Ok(())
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

struct TunRules {
    path: std::path::PathBuf,
}

impl TunRules {
    fn stage(storage: &ClientStorage, state: &crate::storage::ClientState) -> Result<Self, String> {
        let source = storage.layout().rules_dir();
        let roles = state.effective_rule_role_digests()?;
        if roles.is_empty() {
            return Err("missing TUN rule bindings; run `sbc refresh`".into());
        }
        let nonce = crate::storage::random_hex_secret(12)?;
        let path = storage
            .layout()
            .runtime_dir()
            .join(format!("tun-rules-{}", nonce.expose_secret()));
        fs::create_dir(&path).map_err(|e| format!("stage TUN rules: {e}"))?;
        let staged = Self { path };
        for digest in roles.values().collect::<std::collections::BTreeSet<_>>() {
            let leaf = crate::storage::rule_blob(digest)?;
            let bytes = fs::read(source.join(&leaf)).map_err(|e| format!("read TUN rule: {e}"))?;
            if !sbm_crypto::verify_sha256_hex(&bytes, digest) {
                return Err("damaged TUN rule; run `sbc refresh`".into());
            }
            write_file_atomic(&staged.path.join(leaf), &bytes, 0o600)?;
        }
        Ok(staged)
    }
}

impl Drop for TunRules {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Fingerprint the actual core, synthesized config and committed rule bytes.
pub fn compute_tun_source_hash(
    config_bytes: &[u8],
    rules_dir: &Path,
    core_id: &str,
) -> Result<String, String> {
    let mut acc = Vec::with_capacity(config_bytes.len() + 256);
    acc.extend_from_slice(format!("core:{core_id}\nconfig:\n").as_bytes());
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
pub(crate) mod tests {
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

    #[derive(Default)]
    struct MockShellEnv(Mutex<Option<u16>>);

    impl ShellEnvAdapter for MockShellEnv {
        fn enable(&self, port: u16, _: Option<&LocalProxyAuth>) -> Result<(), String> {
            *self.0.lock().unwrap() = Some(port);
            Ok(())
        }
        fn disable(&self, port: u16, _: Option<&LocalProxyAuth>) -> Result<(), String> {
            if let Some(old) = self.0.lock().unwrap().take() {
                assert_eq!(old, port);
            }
            Ok(())
        }
    }

    #[derive(Clone, Default)]
    struct FakeService {
        active: Arc<Mutex<bool>>,
        fail_start: Arc<Mutex<bool>>,
        fail_stop: Arc<Mutex<bool>>,
    }

    impl ServiceManager for FakeService {
        fn install(&self) -> Result<(), String> {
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
        fn is_active(&self) -> bool {
            *self.active.lock().unwrap()
        }
        fn remove(&self) -> Result<(), String> {
            *self.active.lock().unwrap() = false;
            Ok(())
        }
    }

    #[derive(Clone, Default)]
    struct FakeDesktop {
        state_override: Arc<Mutex<Option<ScopeState>>>,
        fail_enable: bool,
        enabled_port: Arc<Mutex<Option<u16>>>,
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
            if self.fail_enable {
                return Err("desktop write denied".into());
            }
            *self.enabled_port.lock().unwrap() = Some(port);
            Ok(())
        }
        fn disable(&self) -> Result<(), String> {
            *self.enabled_port.lock().unwrap() = None;
            Ok(())
        }
    }

    #[derive(Clone, Default)]
    struct FakeTun {
        active: Arc<Mutex<bool>>,
        fail_apply: Arc<Mutex<bool>>,
        applied_dir: Arc<Mutex<std::path::PathBuf>>,
    }

    impl TunBackend for FakeTun {
        fn rules_dir(&self) -> std::path::PathBuf {
            "/etc/sbc/tun/rules".into()
        }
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
            self.applied_dir.lock().unwrap().clone_from(&req.bin_dir);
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

    pub(crate) fn seeded_storage(dir: &Path) -> ClientStorage {
        let storage = ClientStorage::new(Layout::in_dir(dir));
        let layout = storage.layout();
        let active_core = Some(crate::store::tests::publish_fixture(layout, b"initial"));
        let files = Layout::current_os()
            .host_members()
            .iter()
            .map(|name| {
                write_file_atomic(&layout.cli_dir().join(name), b"host", 0o755).unwrap();
                (name.to_string(), sha256_hex(b"host"))
            })
            .collect();
        let active_host = Some(crate::storage::HostSnapshot {
            archive_sha256: sha256_hex(b"archive"),
            files,
        });
        let mut cfg = ClientConfig::default();
        cfg.proxy_scopes.desktop = true;
        let digest = sha256_hex(b"current");
        ensure_private_dir(&storage.layout().rules_dir()).unwrap();
        fs::write(
            storage.layout().rules_dir().join(format!("{digest}.srs")),
            b"current",
        )
        .unwrap();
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
                        minimum_sbc_version: "0.7.0".to_string(),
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
                        note: None,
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
                active_host,
                active_core,
                installed_sbc_version: Some("2.0.0".to_string()),
                rule_role_digests: sbm_config::REQUIRED_CLIENT_RULE_TAGS
                    .map(|t| (t.into(), digest.clone()))
                    .into(),
                ..ClientState::default()
            })
            .unwrap();
        storage
    }

    #[test]
    fn tun_stages_only_referenced_blobs_and_checks_the_bytes() {
        let dir = std::env::temp_dir().join(format!("sbc-tun-objects-{}", std::process::id()));
        let storage = seeded_storage(&dir);
        let rules = storage.layout().rules_dir();
        ensure_private_dir(&rules).unwrap();
        ensure_private_dir(&storage.layout().runtime_dir()).unwrap();
        let mut state = storage.load_state().unwrap();
        let digest = sha256_hex(b"current");
        let leaf = crate::storage::rule_blob(&digest).unwrap();
        fs::write(rules.join(&leaf), b"current").unwrap();
        fs::write(rules.join("orphan.srs"), b"unused").unwrap();
        state.rule_role_digests = sbm_config::REQUIRED_CLIENT_RULE_TAGS
            .map(|t| (t.into(), digest.clone()))
            .into();
        let staged = TunRules::stage(&storage, &state).unwrap();
        let path = staged.path.clone();
        assert_eq!(fs::read_dir(&path).unwrap().count(), 1);
        assert_eq!(fs::read(path.join(&leaf)).unwrap(), b"current");
        drop(staged);
        assert!(!path.exists());
        fs::write(rules.join(leaf), b"changed").unwrap();
        assert!(TunRules::stage(&storage, &state).is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn full_capture_mode_lifecycle_ownership_guards_and_tun_fingerprint() {
        let dir = std::env::temp_dir().join(format!("sbc-sm-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let storage = seeded_storage(&dir);
        fs::create_dir_all(storage.layout().rules_dir()).unwrap();
        fs::write(storage.layout().rules_dir().join("cn.srs"), b"v1").unwrap();

        let service = FakeService::default();
        let desktop = FakeDesktop::default();
        let tun = FakeTun::default();

        let mut ctl = CaptureController {
            os: ClientOs::Linux,
            shared_host: false,
            local_sbc_version: "2.0.0".to_string(),
            storage: storage.clone(),
            service: service.clone(),
            shell_env: MockShellEnv::default(),
            desktop: Some(desktop.clone()),
            tun: tun.clone(),
            readiness_check: Some(Arc::new(|port, secret| {
                assert_eq!(port, 19091);
                assert_eq!(secret, "clash-sec");
                Ok(())
            })),
        };

        let mark_retry = || {
            let mut state = storage.load_state().unwrap();
            state.pending_activation_retry = true;
            storage.save_state(&state).unwrap();
        };
        mark_retry();
        let ready = ctl
            .readiness_check
            .replace(Arc::new(|_, _| Err("not ready".into())));
        assert_eq!(ctl.enable_proxy().unwrap_err(), "not ready");
        assert_eq!(*ctl.shell_env.0.lock().unwrap(), None);
        assert!(storage.load_state().unwrap().pending_activation_retry);
        ctl.readiness_check = ready;

        // 1. Off -> Proxy enables service, env.sh, and opted-in desktop proxy.
        ctl.enable_proxy().unwrap();
        assert!(!storage.load_state().unwrap().pending_activation_retry);
        assert_eq!(
            storage.load_config().unwrap().capture_mode,
            CaptureMode::Proxy
        );
        assert!(service.is_active());
        assert_eq!(*ctl.shell_env.0.lock().unwrap(), Some(1080));
        assert_eq!(*desktop.enabled_port.lock().unwrap(), Some(1080));

        // Fresh installs opt in only after the shell proxy is ready. A late
        // conflict or failed desktop write must leave that proxy running.
        ctl.set_desktop_scope(false).unwrap();
        assert_eq!(desktop.state(1080).unwrap(), ScopeState::Off);
        *desktop.state_override.lock().unwrap() = Some(ScopeState::Other);
        assert!(ctl.set_desktop_scope(true).unwrap_err().contains("PAC"));
        *desktop.state_override.lock().unwrap() = None;
        ctl.desktop.as_mut().unwrap().fail_enable = true;
        assert_eq!(
            ctl.set_desktop_scope(true).unwrap_err(),
            "desktop write denied"
        );
        let cfg = storage.load_config().unwrap();
        assert!(!cfg.proxy_scopes.desktop);
        assert_eq!(cfg.capture_mode, CaptureMode::Proxy);
        assert!(service.is_active());
        assert_eq!(*ctl.shell_env.0.lock().unwrap(), Some(1080));
        ctl.desktop.as_mut().unwrap().fail_enable = false;
        ctl.set_desktop_scope(true).unwrap();

        // 2. Foreign desktop proxy (`Other`) is never disabled on `sbc off`.
        *desktop.state_override.lock().unwrap() = Some(ScopeState::Other);
        ctl.disable().unwrap();
        assert_eq!(*ctl.shell_env.0.lock().unwrap(), None);
        assert_eq!(*desktop.enabled_port.lock().unwrap(), Some(1080)); // untouched!
        *desktop.state_override.lock().unwrap() = None;
        *desktop.enabled_port.lock().unwrap() = None;

        // 3. Re-enable Proxy -> Failed Proxy -> Tun rolls back cleanly to Proxy!
        ctl.enable_proxy().unwrap();
        mark_retry();
        *tun.fail_apply.lock().unwrap() = true;
        let err = ctl.enable_tun().unwrap_err();
        assert!(err.contains("previous Proxy mode restored"));
        assert!(storage.load_state().unwrap().pending_activation_retry);
        assert_eq!(
            storage.load_config().unwrap().capture_mode,
            CaptureMode::Proxy
        );
        assert_eq!(*ctl.shell_env.0.lock().unwrap(), Some(1080));
        assert_eq!(*desktop.enabled_port.lock().unwrap(), Some(1080));

        // 4. Successful Proxy -> Tun derives ipv4-only policy and rule-sensitive source hash!
        *tun.fail_apply.lock().unwrap() = false;
        let active_tun = ctl.enable_tun().unwrap();
        assert!(!storage.load_state().unwrap().pending_activation_retry);
        assert_eq!(active_tun.interface, "sbc-tun0");
        assert_eq!(active_tun.ipv6_policy, "ipv4-only");
        assert_eq!(
            storage.load_config().unwrap().capture_mode,
            CaptureMode::Tun
        );
        assert_eq!(*ctl.shell_env.0.lock().unwrap(), None);
        assert_eq!(*desktop.enabled_port.lock().unwrap(), None);

        assert_eq!(
            *tun.applied_dir.lock().unwrap(),
            storage
                .resolve_active_core_dir(&storage.load_state().unwrap())
                .unwrap()
        );
        // The privileged receipt follows explicit successful applies, never a user-side commit.
        let mut state = storage.load_state().unwrap();
        let mut applied = active_tun;
        for bytes in [b"core1", b"core2"] {
            let before = state.proxy_revision().unwrap();
            let old_dir = tun.applied_dir.lock().unwrap().clone();
            let next = crate::store::tests::publish_fixture(storage.layout(), bytes);
            let new_dir = storage
                .layout()
                .core_snapshot_dir(&next.content_id)
                .unwrap();
            state.active_core = Some(next);
            assert!(state.mark_runtime_change(Some(&before)).unwrap());
            storage.save_state(&state).unwrap();
            *tun.fail_apply.lock().unwrap() = true;
            assert!(ctl.enable_tun().is_err());
            let pending = storage.load_state().unwrap().active_tun.unwrap();
            assert_eq!(pending.source_hash, applied.source_hash);
            assert!(pending.tun_update_available);
            assert_eq!(*tun.applied_dir.lock().unwrap(), old_dir);

            *tun.fail_apply.lock().unwrap() = false;
            let updated = ctl.enable_tun().unwrap();
            assert_ne!(updated.source_hash, applied.source_hash);
            assert!(!updated.tun_update_available);
            assert_eq!(*tun.applied_dir.lock().unwrap(), new_dir);
            state = storage.load_state().unwrap();
            assert_eq!(state.active_tun.as_ref(), Some(&updated));
            applied = updated;
        }

        // Changing rule snapshot bytes changes the computed source hash.
        let h1 = compute_tun_source_hash(b"{}", &storage.layout().rules_dir(), "core").unwrap();
        fs::write(storage.layout().rules_dir().join("cn.srs"), b"v2").unwrap();
        let h2 = compute_tun_source_hash(b"{}", &storage.layout().rules_dir(), "core").unwrap();
        assert_ne!(h1, h2);

        ctl.disable().unwrap();
        ctl.disable().unwrap();
        assert!(storage.load_config().unwrap().last_capture_tun);
        ctl.enable_proxy().unwrap();
        ctl.disable().unwrap();
        assert!(!storage.load_config().unwrap().last_capture_tun);
        ctl.enable_tun().unwrap();

        // 5. Tun -> Proxy failure after teardown persists honest Off (not dead Tun!).
        mark_retry();
        *service.fail_start.lock().unwrap() = true;
        assert!(ctl.enable_proxy().is_err());
        assert!(storage.load_state().unwrap().pending_activation_retry);
        assert!(!tun.is_active());
        assert_eq!(
            storage.load_config().unwrap().capture_mode,
            CaptureMode::Off
        );
        assert!(storage.load_config().unwrap().last_capture_tun);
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
