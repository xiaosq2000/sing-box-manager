//! Unified single-axis `CaptureMode` state machine (`Off <-> Proxy <-> Tun`) with
//! atomic handoff, saved `ProxyScopes`, and full rollback on failure or cancellation.

use sbm_crypto::sha256_hex;
use sbm_model::ClientOs;

use crate::paths::{FileLock, write_file_atomic};
use crate::scopes::DesktopProxy;
use crate::service::ServiceManager;
use crate::shell::{remove_env_file, write_env_file};
use crate::storage::{ActiveTunState, CaptureMode, ClientStorage, StoredProxyAuth};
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

/// Transactional state-machine controller coordinating `ClientStorage`, `ServiceManager`,
/// optional `DesktopProxy`, and `TunBackend`.
pub struct CaptureController<S, D, T>
where
    S: ServiceManager,
    D: DesktopProxy,
    T: TunBackend,
{
    pub os: ClientOs,
    pub storage: ClientStorage,
    pub service: S,
    pub desktop: Option<D>,
    pub tun: T,
}

impl<S, D, T> CaptureController<S, D, T>
where
    S: ServiceManager,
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

        if config.capture_mode == CaptureMode::Tun || self.tun.is_active() {
            self.tun.teardown()?;
            state.active_tun = None;
            self.storage.save_state(&state)?;
        }

        let prev_mode = config.capture_mode;
        config.capture_mode = CaptureMode::Proxy;
        self.storage
            .materialize_runtime_config(self.os, &config, &creds, &state)?;
        self.storage.save_config(&config)?;

        if let Err(err) = self.start_or_restart_service() {
            config.capture_mode = prev_mode;
            let _ = self.storage.save_config(&config);
            return Err(err);
        }

        if let Err(err) = self.apply_proxy_scopes(&config, &creds) {
            let _ = self.clear_proxy_scopes(&config);
            let _ = self.service.stop();
            config.capture_mode = CaptureMode::Off;
            let _ = self.storage.save_config(&config);
            return Err(err);
        }
        Ok(())
    }

    /// Transition `Proxy -> Tun` or `Off -> Tun` with automatic rollback on failure or cancellation.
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
        let tun_api_port = if creds.clash_api_port > 0 {
            creds.clash_api_port
        } else {
            19091
        };

        let tun_json = self.storage.synthesize_config(
            ClientOs::Linux,
            &config,
            &creds,
            &state,
            true,
            Some(tun_api_port),
        )?;
        let tun_bytes = serde_json::to_vec_pretty(&tun_json)
            .map_err(|err| format!("serialize TUN config: {err}"))?;
        let source_hash = sha256_hex(&tun_bytes);
        let staged_cfg = self.storage.layout().runtime_dir().join("tun-staged.json");
        write_file_atomic(&staged_cfg, &tun_bytes, 0o600)?;

        // Clear Proxy-mode scopes and switch user supervisor into timer-only mode before TUN swap.
        let _ = self.clear_proxy_scopes(&config);
        config.capture_mode = CaptureMode::Tun;
        self.storage.save_config(&config)?;
        let _ = self.start_or_restart_service();

        let apply_req = TunApplyRequest {
            staged_config: staged_cfg.clone(),
            bin_dir: self.storage.layout().bin_dir(),
            rules_dir: self.storage.layout().rules_dir(),
            api_port: tun_api_port,
            source_hash,
            ipv6_policy: "dual-stack".to_string(),
        };

        match self.tun.apply(&apply_req) {
            Ok(applied) => {
                let _ = crate::paths::remove_if_present(&staged_cfg);
                let active = ActiveTunState {
                    interface: applied.interface,
                    api_port: applied.api_port,
                    source_hash: applied.source_hash,
                    ipv6_policy: applied.ipv6_policy,
                    since: applied.since,
                    tun_update_available: false,
                };
                state.active_tun = Some(active.clone());
                self.storage.save_state(&state)?;
                Ok(active)
            }
            Err(apply_err) => {
                let _ = crate::paths::remove_if_present(&staged_cfg);
                // Roll back cleanly to previous capture mode.
                config.capture_mode = prev_mode;
                let _ = self.storage.save_config(&config);
                let rollback_note = match prev_mode {
                    CaptureMode::Proxy => {
                        let _ = self
                            .storage
                            .materialize_runtime_config(self.os, &config, &creds, &state);
                        match self
                            .start_or_restart_service()
                            .and_then(|()| self.apply_proxy_scopes(&config, &creds))
                        {
                            Ok(()) => "previous Proxy mode restored".to_string(),
                            Err(rb_err) => format!("failed to restore Proxy mode: {rb_err}"),
                        }
                    }
                    CaptureMode::Off => {
                        let _ = self.service.stop();
                        "returned to Off mode".to_string()
                    }
                    CaptureMode::Tun => "remained in Tun mode".to_string(),
                };
                Err(format!("{apply_err} ({rollback_note})"))
            }
        }
    }

    /// Transition `Proxy -> Off` or `Tun -> Off` cleanly with zero background processes remaining.
    pub fn disable(&self) -> Result<(), String> {
        let _lock = FileLock::acquire(&self.storage.layout().lock_file())?;
        let mut config = self.storage.load_config()?;
        let mut state = self.storage.load_state()?;

        if config.capture_mode == CaptureMode::Tun || self.tun.is_active() {
            self.tun.teardown()?;
            state.active_tun = None;
            self.storage.save_state(&state)?;
        }

        self.clear_proxy_scopes(&config)?;
        config.capture_mode = CaptureMode::Off;
        self.storage.save_config(&config)?;
        let _ = self.service.stop();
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
                self.storage.save_config(&config)?;
                let apply_res = if enabled {
                    desktop.enable(config.listen_port)
                } else {
                    desktop.disable()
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

    /// Toggle the `shell` proxy scope (`<config>/env.sh`).
    pub fn set_shell_scope(&self, enabled: bool) -> Result<ScopeToggleOutcome, String> {
        let _lock = FileLock::acquire(&self.storage.layout().lock_file())?;
        let mut config = self.storage.load_config()?;
        config.proxy_scopes.shell = enabled;
        self.storage.save_config(&config)?;

        match config.capture_mode {
            CaptureMode::Proxy => {
                if enabled {
                    let creds = self.storage.load_credentials()?;
                    let auth = creds
                        .as_ref()
                        .and_then(|c| c.local_proxy_auth.as_ref())
                        .map(StoredProxyAuth::to_config_auth);
                    write_env_file(self.storage.layout(), config.listen_port, auth.as_ref())?;
                } else {
                    remove_env_file(self.storage.layout())?;
                }
                Ok(ScopeToggleOutcome::AppliedNow)
            }
            CaptureMode::Tun => Ok(ScopeToggleOutcome::DeferredWhileTunActive),
            CaptureMode::Off => Ok(ScopeToggleOutcome::SavedWhileOff),
        }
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
        config: &crate::storage::ClientConfig,
        creds: &crate::storage::CredentialsStore,
    ) -> Result<(), String> {
        if config.proxy_scopes.shell {
            let auth = creds
                .local_proxy_auth
                .as_ref()
                .map(StoredProxyAuth::to_config_auth);
            write_env_file(self.storage.layout(), config.listen_port, auth.as_ref())?;
        } else {
            remove_env_file(self.storage.layout())?;
        }
        if config.proxy_scopes.desktop
            && let Some(desktop) = &self.desktop
        {
            desktop.enable(config.listen_port)?;
        }
        Ok(())
    }

    fn clear_proxy_scopes(&self, config: &crate::storage::ClientConfig) -> Result<(), String> {
        remove_env_file(self.storage.layout())?;
        if config.proxy_scopes.desktop
            && let Some(desktop) = &self.desktop
        {
            desktop.disable()?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::{Arc, Mutex};

    use sbm_config::{default_rule_sets, direct_exceptions_from_host};
    use sbm_model::{
        AccountSummary, ENVELOPE_VERSION, EnvelopeV2, NodeProtocols, NodeSpec, NodeTlsSpec,
        Protocol, ReleasePointer, RouteStrategy, RoutingSpec, Secret, TrojanEndpoint,
    };

    use super::*;
    use crate::paths::Layout;
    use crate::scopes::ScopeState;
    use crate::storage::{ClientConfig, ClientState, CredentialsStore};
    use crate::tun::TunApplyResult;

    #[derive(Clone, Default)]
    struct FakeService {
        active: Arc<Mutex<bool>>,
    }

    impl ServiceManager for FakeService {
        fn install(&self) -> Result<(), String> {
            Ok(())
        }
        fn start(&self) -> Result<(), String> {
            *self.active.lock().unwrap() = true;
            Ok(())
        }
        fn stop(&self) -> Result<(), String> {
            *self.active.lock().unwrap() = false;
            Ok(())
        }
        fn restart(&self) -> Result<(), String> {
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
        enabled_port: Arc<Mutex<Option<u16>>>,
    }

    impl DesktopProxy for FakeDesktop {
        fn name(&self) -> &str {
            "FakeDesktop"
        }
        fn state(&self, port: u16) -> Result<ScopeState, String> {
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

    fn seeded_storage(dir: &std::path::Path) -> ClientStorage {
        let storage = ClientStorage::new(Layout::in_dir(dir));
        let mut cfg = ClientConfig::default();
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
                envelope: Some(EnvelopeV2 {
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
                        direct_exceptions: direct_exceptions_from_host("vpn.example.com", &[]),
                        rule_sets: default_rule_sets(),
                    },
                    nodes: vec![NodeSpec {
                        name: "vpn.example.com".to_string(),
                        host: "vpn.example.com".to_string(),
                        ip: "198.51.100.1".to_string(),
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
                ..ClientState::default()
            })
            .unwrap();
        storage
    }

    #[test]
    fn full_capture_mode_lifecycle_and_tun_rollback_preserve_scopes() {
        let dir = std::env::temp_dir().join(format!("sbc-sm-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let storage = seeded_storage(&dir);
        let service = FakeService::default();
        let desktop = FakeDesktop::default();
        let tun = FakeTun::default();

        let ctl = CaptureController {
            os: ClientOs::Linux,
            storage: storage.clone(),
            service: service.clone(),
            desktop: Some(desktop.clone()),
            tun: tun.clone(),
        };

        // 1. Off -> Proxy enables service, env.sh, and opted-in desktop proxy.
        ctl.enable_proxy().unwrap();
        assert_eq!(
            storage.load_config().unwrap().capture_mode,
            CaptureMode::Proxy
        );
        assert!(service.is_active());
        assert!(storage.layout().env_file().is_file());
        assert_eq!(*desktop.enabled_port.lock().unwrap(), Some(1080));

        // 2. Failed Proxy -> Tun rolls back cleanly to Proxy + env.sh + desktop proxy!
        *tun.fail_apply.lock().unwrap() = true;
        let err = ctl.enable_tun().unwrap_err();
        assert!(err.contains("previous Proxy mode restored"));
        assert_eq!(
            storage.load_config().unwrap().capture_mode,
            CaptureMode::Proxy
        );
        assert!(storage.layout().env_file().is_file());
        assert_eq!(*desktop.enabled_port.lock().unwrap(), Some(1080));

        // 3. Successful Proxy -> Tun clears env.sh & desktop proxy, persists Tun state.
        *tun.fail_apply.lock().unwrap() = false;
        let active_tun = ctl.enable_tun().unwrap();
        assert_eq!(active_tun.interface, "sbc-tun0");
        assert_eq!(
            storage.load_config().unwrap().capture_mode,
            CaptureMode::Tun
        );
        assert!(!storage.layout().env_file().exists());
        assert_eq!(*desktop.enabled_port.lock().unwrap(), None);

        // 4. Desktop scope toggle while in Tun defers without error.
        assert_eq!(
            ctl.set_desktop_scope(false).unwrap(),
            ScopeToggleOutcome::DeferredWhileTunActive
        );
        assert!(!storage.load_config().unwrap().proxy_scopes.desktop);
        assert_eq!(
            ctl.set_desktop_scope(true).unwrap(),
            ScopeToggleOutcome::DeferredWhileTunActive
        );

        // 5. Tun -> Proxy tears down TUN and restores remembered scopes.
        ctl.enable_proxy().unwrap();
        assert!(!tun.is_active());
        assert!(storage.load_state().unwrap().active_tun.is_none());
        assert!(storage.layout().env_file().is_file());
        assert_eq!(*desktop.enabled_port.lock().unwrap(), Some(1080));

        // 6. Proxy -> Off stops service and clears all scopes.
        ctl.disable().unwrap();
        assert_eq!(
            storage.load_config().unwrap().capture_mode,
            CaptureMode::Off
        );
        assert!(!service.is_active());
        assert!(!storage.layout().env_file().exists());
        assert_eq!(*desktop.enabled_port.lock().unwrap(), None);

        let _ = fs::remove_dir_all(&dir);
    }
}
