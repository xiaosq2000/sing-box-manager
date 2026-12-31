//! Client installation, uninstallation, and all-or-nothing Ed25519-verified artifact syncing.

use std::fs;
use std::path::Path;
use std::str::FromStr;

use sbc_core::model::compare_semver;
use sbc_core::paths::{
    FileLock, Layout, UninstallSentinel, clear_uninstall_sentinels, current_platform_tag,
    ensure_private_dir, now_utc_rfc3339,
};
use sbc_core::portal::{PortalClient, TransferEvent};
use sbc_core::scopes::{DesktopProxy, ScopeState};
use sbc_core::service::ServiceManager;
#[cfg(not(windows))]
use sbc_core::shell::{add_rc_block, detect_shell, rc_file_for, remove_rc_block};
use sbc_core::state_machine::ScopeToggleOutcome;
use sbc_core::storage::{
    AuthMode, CaptureMode, ClientConfig, ClientState, ClientStorage, CredentialsStore,
    DEFAULT_LOCAL_PROXY_USERNAME, StoredProxyAuth, random_hex_secret, resolve_local_auth,
    valid_installed_version,
};
use sbc_core::store::{HostSwapGuard, StagedHost, StagedRules, probe_windows_host};
use sbc_core::trust::{
    SubscriptionLink, is_shared_host, should_enable_local_auth, trusted_public_keys,
};
use sbc_core::tun::TunBackend;
#[cfg(windows)]
use sbc_platform::windows::win32::{WindowsEnvironment, native::NativeWindowsRegistry};
use sbm_model::{ClientOs, Protocol, RouteStrategy, Secret};
use sbm_ui::Ui;
use serde_json::json;

use crate::build_version;
use crate::cli::{InstallArgs, JSON_SCHEMA_VERSION, UninstallArgs};
use crate::platform::{
    build_controller, confirm_interactive, pick_loopback_port, read_subscription_link_from_stdin,
};
use crate::snapshots::{check_and_publish_core, stage_core};
#[cfg(not(windows))]
use sbc_platform::user_home_dir;
use sbc_platform::{detect_service, detect_tun};

/// Explicit reinstall already verified the installer. Enforce known
/// version and digest pins, but do not require the files being repaired to work.
fn check_reinstall(
    storage: &ClientStorage,
    sbc_version: &str,
    sbc_sha256: &str,
    core_version: &str,
) -> Result<ClientState, String> {
    // Only explicit reinstall may replace an unreadable subscription cache.
    let previous = storage.load_state().unwrap_or_default();
    if let Some(installed) = valid_installed_version(previous.installed_sbc_version.as_deref()) {
        let direction = compare_semver(sbc_version, installed)?;
        if direction.is_lt() {
            return Err("refusing to downgrade installed sbc".into());
        }
        if direction.is_eq()
            && let Some(host) = &previous.active_host
            && !host.archive_sha256.eq_ignore_ascii_case(sbc_sha256)
        {
            return Err(format!(
                "sbc {sbc_version}: same version but different digest; refusing replacement"
            ));
        }
    }
    if let Some(installed) = valid_installed_version(previous.installed_sing_box_version.as_deref())
        && compare_semver(core_version, installed)?.is_lt()
    {
        return Err("refusing to downgrade installed sing-box".into());
    }
    Ok(previous)
}

/// A running installation may itself own the saved port. Never probe or replace it.
fn install_ports(saved: Option<u16>, api: Option<u16>) -> Result<(u16, u16), String> {
    let proxy = match saved {
        Some(port) => port,
        None => pick_loopback_port(&[])?,
    };
    let api = match api {
        Some(port) if port >= 1024 && port != proxy => port,
        _ => pick_loopback_port(&[proxy])?,
    };
    Ok((proxy, api))
}

/// Restore settings and the selected state if saving or service migration fails. During
/// a link switch, change_link also keeps both links usable across process death.
fn save_install_files(
    layout: &Layout,
    save: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    let mut backups = Vec::new();
    for path in [
        layout.config_file(),
        layout.credentials_file(),
        layout.state_file(),
    ] {
        let original = match fs::read(&path) {
            Ok(bytes) => Some(bytes),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(format!("back up {}: {e}", path.display())),
        };
        backups.push((path, original));
    }
    if let Err(mut error) = save() {
        for (path, original) in backups.into_iter().rev() {
            let restore = match original {
                Some(bytes) => sbc_core::paths::write_file_atomic(&path, &bytes, 0o600),
                None => sbc_core::paths::remove_if_present(&path).map(|_| ()),
            };
            if let Err(e) = restore {
                error.push_str(&format!("; restoring {} failed: {e}", path.display()));
            }
        }
        return Err(error);
    }
    Ok(())
}

fn is_fresh_install(layout: &Layout, needs_initial_config: bool) -> bool {
    needs_initial_config
        && !layout.state_file().is_file()
        && !layout.credentials_file().is_file()
        && !layout.sbc_binary().is_file()
}

/// Check the effective credentials (including retained auth under Auto) before
/// stopping a working listener or publishing any replacement files.
fn preflight_install_auth(
    cfg: &ClientConfig,
    creds: &CredentialsStore,
    shared: bool,
) -> Result<bool, String> {
    let effective_local_auth = resolve_local_auth(cfg, creds, shared)?;
    if cfg.proxy_scopes.desktop && effective_local_auth.is_some() {
        return Err(
            "disable desktop scope (`sbc scope desktop off`) before enabling local proxy authentication"
                .into(),
        );
    }
    Ok(effective_local_auth.is_some())
}

/// Only a new installation may opt in automatically. Keep the probe lazy:
/// neither an authenticated proxy nor macOS needs a desktop settings read.
fn resolve_fresh_install_desktop_scope(
    fresh: bool,
    saved: bool,
    os: ClientOs,
    shared_or_authenticated: bool,
    probe: impl FnOnce() -> Option<Result<ScopeState, String>>,
) -> (bool, Option<String>) {
    if !fresh {
        return (saved, None);
    }
    if shared_or_authenticated {
        return (false, None);
    }
    match os {
        ClientOs::Darwin => (false, Some(
            "macOS system proxy stays off by default (requires sudo). Enable it with `sbc scope desktop on`.".into(),
        )),
        ClientOs::Windows | ClientOs::Linux => match probe() {
            None => (false, None),
            Some(Ok(ScopeState::Off | ScopeState::On)) => (true, None),
            Some(Ok(ScopeState::Other)) => (false, Some(
                "Another system proxy or PAC was detected. Desktop proxy left off; clear it and run `sbc scope desktop on` to enable.".into(),
            )),
            Some(Err(err)) => (false, Some(format!(
                "Could not check desktop proxy; left it off: {err}"
            ))),
        },
    }
}

fn foreground_guidance(error: &str) -> String {
    format!(
        "user service manager unavailable ({error}); start foreground proxy with `sbc run` and activate shell env with `eval \"$(sbc env on)\"`"
    )
}

/// Execute `sbc install` from a subscription link read on stdin (or hidden TTY prompt).
pub async fn cmd_install(
    storage: &ClientStorage,
    args: &InstallArgs,
    json_out: bool,
) -> Result<(), String> {
    let raw_link = read_subscription_link_from_stdin("Subscription link: ")?;
    let link = SubscriptionLink::parse(&raw_link)?;
    let layout = storage.layout();

    let platform_tag = current_platform_tag();
    if platform_tag == "unsupported" {
        return Err(
            "sbc is supported on Linux/macOS (amd64, arm64) and Windows (amd64)".to_string(),
        );
    }

    let initial = storage.load_state().unwrap_or_default();
    let portal = PortalClient {
        core_version: initial.installed_sing_box_version,
        progress: crate::commands::progress::observer(json_out),
        ..Default::default()
    };
    let local_version = build_version().to_string();

    // 1. Fetch & verify all remote inputs and binaries BEFORE mutating live disk state.
    let keys = trusted_public_keys();
    let fetched = portal
        .fetch_subscription(&link, None, &local_version)
        .await?;
    let catalog = portal.fetch_catalog(&link, &keys).await?;
    let sbc = catalog
        .sbc_archive(platform_tag)
        .ok_or("missing signed sbc archive for platform")?;
    if !compare_semver(&catalog.sbc_version, &local_version)?.is_eq() {
        return Err(
            "installer version does not match the signed sbc; download the current installer"
                .into(),
        );
    }
    let current = std::env::current_exe().map_err(|e| e.to_string())?;
    let archive = if let Some(path) = &args.archive {
        use std::io::Read;
        let mut bytes = Vec::new();
        fs::File::open(path)
            .and_then(|file| file.take(200 * 1024 * 1024 + 1).read_to_end(&mut bytes))
            .map_err(|e| format!("read host archive: {e}"))?;
        bytes
    } else {
        portal
            .download_verified_artifact(&link, &catalog, &sbc.path)
            .await?
    };
    let host = StagedHost::from_archive(layout, Layout::current_os(), sbc, &archive)?;
    drop(archive);
    let cli = host
        .cli_binary()
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or("missing staged CLI")?;
    let self_bytes = fs::read(current).map_err(|e| e.to_string())?;
    if !sbm_crypto::verify_sha256_hex(&self_bytes, &host.snapshot().files[cli]) {
        return Err("running installer does not match signed archive".into());
    }
    drop(self_bytes);
    probe_windows_host(
        &host.member_path(Layout::current_os().host_service_entry()),
        &catalog.sbc_version,
    )?;
    let initial_link_id = initial.link_id;
    let (usage, quota) = tokio::join!(portal.fetch_usage(&link), portal.fetch_quota(&link));

    let route_override = match &args.route {
        Some(raw) => Some(RouteStrategy::parse_with_alias(raw)?),
        None => None,
    };
    let protocol_override = match &args.protocol {
        Some(raw) => {
            let proto = Protocol::from_str(raw)?;
            let offered = sbm_config::ClientNodes::desktop(&fetched.snapshot)
                .map_err(|e| e.to_string())?
                .get(None)
                .is_some_and(|n| n.protocols.enabled_protocols().contains(&proto));
            if !offered {
                return Err(format!(
                    "protocol `{}` is not enabled on this subscription",
                    proto.as_str()
                ));
            }
            Some(proto)
        }
        None => None,
    };

    // Select and validate against one locked view, including during repair.
    let mut service_note = None;
    let (shell_rc_note, mut config_final, service, fresh_install, shared_or_authenticated) = {
        let _lock = FileLock::acquire(&layout.lock_file())?;
        ensure_private_dir(&layout.config)?;
        ensure_private_dir(&layout.data)?;
        let mut previous = check_reinstall(
            storage,
            &local_version,
            &sbc.sha256,
            &catalog.sing_box_version,
        )?;
        if previous.link_id != initial_link_id && previous.link_id.as_ref() != Some(&link.link_id())
        {
            return Err("subscription changed during install; retry".into());
        }
        let staged_sb =
            stage_core(storage, &previous, &portal, &link, &catalog, platform_tag).await?;
        let staged_rules = StagedRules::fetch(
            &portal,
            &link,
            &catalog,
            &catalog.sing_box_version,
            &layout.rules_dir(),
        )
        .await?;
        let saved_cfg = storage.load_config()?;
        let mut cfg = saved_cfg.clone();
        let (committed, recovered) = match storage.load_credentials() {
            Ok(creds) => (creds, None),
            Err(_) if storage.load_state().is_err() => {
                (None, storage.load_credentials_for_install()?)
            }
            Err(e) => return Err(e),
        };
        let existing_creds = committed.as_ref().or(recovered.as_ref());
        let shared = is_shared_host();

        let auth_mode = args.auth.map(AuthMode::from).unwrap_or(cfg.auth_mode);
        let need_auth = should_enable_local_auth(auth_mode, shared);

        let local_proxy_auth = match existing_creds.and_then(|c| c.local_proxy_auth.clone()) {
            Some(existing) => Some(existing),
            None if need_auth => Some(StoredProxyAuth {
                username: DEFAULT_LOCAL_PROXY_USERNAME.to_string(),
                password: random_hex_secret(16)?,
            }),
            None => None,
        };

        let needs_initial_config = !layout.config_file().is_file();
        let fresh_install = is_fresh_install(layout, needs_initial_config);
        let saved = (!needs_initial_config).then_some(cfg.listen_port);
        let (listen_port, clash_api_port) =
            install_ports(saved, existing_creds.map(|c| c.clash_api_port))?;
        let clash_api_secret = existing_creds
            .map(|c| c.clash_api_secret.clone())
            .filter(|s| !s.expose_secret().is_empty())
            .unwrap_or(random_hex_secret(16)?);
        let tun_api_secret = existing_creds
            .map(|c| c.tun_api_secret.clone())
            .filter(|s| !s.expose_secret().is_empty())
            .unwrap_or(random_hex_secret(16)?);

        let creds = CredentialsStore {
            subscription_link: Secret::from(link.base_url()),
            local_proxy_auth,
            clash_api_port,
            clash_api_secret,
            tun_api_secret,
        };

        cfg.listen_port = listen_port;
        cfg.auth_mode = auth_mode;
        let auth_active = preflight_install_auth(&cfg, &creds, shared)?;
        let same_link = committed.as_ref().map_or_else(
            || previous.link_id.as_ref() == Some(&link.link_id()),
            |c| c.subscription_link == creds.subscription_link,
        );
        if needs_initial_config {
            cfg.capture_mode = CaptureMode::Proxy;
        }
        if !same_link {
            cfg.active_route = fetched.snapshot.default_route;
            cfg.active_node = None;
            cfg.selection_revision = 0;
            cfg.active_protocol = Some(fetched.snapshot.default_protocol);
        }
        if let Some(route) = route_override {
            cfg.active_route = route;
        }
        if let Some(protocol) = protocol_override {
            cfg.active_protocol = Some(protocol);
        }

        let mut state = ClientState {
            active_core: previous.active_core.clone(),
            active_tun: previous.active_tun.clone(),
            invalidated_selection: if same_link {
                previous.invalidated_selection
            } else {
                None
            },
            envelope_schema_revision: sbc_core::storage::ENVELOPE_CACHE_REVISION,
            envelope: Some(fetched.envelope),
            link_id: previous.link_id.clone(),
            rule_role_digests: staged_rules.digests.clone(),
            active_host: Some(host.snapshot().clone()),
            usage: previous.usage.take(),
            usage_fetched_at: previous.usage_fetched_at.take(),
            usage_fetch_started_at: previous.usage_fetch_started_at.take(),
            quota_status: previous.quota_status.take(),
            quota_fetched_at: previous.quota_fetched_at.take(),
            quota_fetch_started_at: previous.quota_fetch_started_at.take(),
            installed_sbc_version: Some(local_version.clone()),
            installed_sing_box_version: Some(catalog.sing_box_version.clone()),
            pending_upgrade: None,
            last_refresh_at: Some(now_utc_rfc3339()),
            last_upgrade_check_at: Some(now_utc_rfc3339()),
            ..ClientState::default()
        };

        state.select_link(link.link_id());
        state.etag = fetched.etag;
        state.apply_usage_commit(usage);
        state.apply_quota_commit(quota);
        state.reconcile_selection(&cfg, &fetched.snapshot)?;

        // Synthesize candidate runtime config BEFORE committing any files to disk.
        let rendered =
            storage.synthesize_config(Layout::current_os(), &cfg, &creds, &state, false, None)?;

        let json = rendered.to_json_pretty().map_err(|e| e.to_string())?;
        portal.emit(TransferEvent::Verifying);
        check_and_publish_core(storage, &mut state, staged_sb, &staged_rules, &json)?;
        if let Some(tun) = &mut state.active_tun
            && (cfg != saved_cfg || !same_link)
        {
            tun.tun_update_available = true;
        }
        state.mark_runtime_change(previous.proxy_revision().ok().as_deref())?;
        staged_rules.publish(&layout.rules_dir())?;
        let service = match detect_service(layout) {
            Ok(svc) => Some(svc),
            Err(e) if !cfg!(windows) && cfg.capture_mode == CaptureMode::Proxy => {
                service_note = Some(foreground_guidance(&e));
                None
            }
            Err(e) => return Err(e),
        };
        #[cfg(not(windows))]
        let mut service = service;
        #[cfg(windows)]
        let logon = service
            .as_ref()
            .ok_or("missing Windows task manager")?
            .preflight_install()?;
        clear_uninstall_sentinels(layout)?;
        let active = service.as_ref().is_some_and(|svc| svc.is_active());
        let pre_stop = cfg!(windows) || (active && cfg.capture_mode == CaptureMode::Off);
        if pre_stop {
            service.as_ref().ok_or("missing service manager")?.stop()?;
        }
        let commit = HostSwapGuard::commit_after_promotion(layout, &host, || {
            save_install_files(layout, || {
                storage.save_config(&cfg)?;
                if let Some(old) = committed
                    && !same_link
                {
                    let pending = CredentialsStore {
                        subscription_link: old.subscription_link,
                        ..creds
                    };
                    storage.change_link(pending, link.base_url(), &mut state)?;
                } else {
                    storage.save_credentials(&creds)?;
                    storage.save_state(&state)?;
                }
                if let Some(svc) = &service {
                    #[cfg(windows)]
                    {
                        sbc_platform::register_toast_identity()?;
                        if svc.install_preflighted(logon)?
                            == sbc_platform::windows::service::WindowsTaskLogon::S4u
                        {
                            service_note = Some(
                                "Windows task registered with S4U; interactive desktop access is unavailable".to_owned()
                            );
                        }
                    }
                    #[cfg(not(windows))]
                    if let Err(e) = svc.install() {
                        if active || cfg.capture_mode != CaptureMode::Proxy {
                            return Err(e);
                        }
                        service_note = Some(foreground_guidance(&e));
                        service = None;
                    }
                }
                Ok(())
            })
        });
        if let Err(e) = commit {
            if pre_stop
                && active
                && cfg.capture_mode != CaptureMode::Off
                && let Some(svc) = service
            {
                let _ = svc.start();
            }
            return Err(e);
        }
        let rc_note = configure_shell_integration(layout, args)?;
        (rc_note, cfg, service, fresh_install, shared || auth_active)
    };

    // Activation takes its own lock after the install transaction commits.
    let service_installed = service.is_some();
    let mut desktop_note = None;
    if let Some(svc) = service {
        portal.emit(TransferEvent::Activating);
        match config_final.capture_mode {
            CaptureMode::Off => {}
            CaptureMode::Tun => svc.restart()?,
            CaptureMode::Proxy => {
                let controller = build_controller(storage)?;
                controller.enable_proxy().map_err(|err| {
                    format!(
                        "{err}; if port {} is busy, run `sbc off`, `sbc config port auto`, then `sbc on`",
                        config_final.listen_port
                    )
                })?;

                // Only opt in after service readiness. Foreground fallback never
                // redirects desktop apps, and a late conflict or write failure
                // cannot roll back the working shell proxy.
                let (desktop, note) = resolve_fresh_install_desktop_scope(
                    fresh_install,
                    config_final.proxy_scopes.desktop,
                    controller.os,
                    shared_or_authenticated,
                    || {
                        if controller.os == ClientOs::Linux
                            && sbc_platform::detect_desktop_session()
                                != sbc_platform::DesktopSession::Interactive
                        {
                            return None;
                        }
                        controller
                            .desktop
                            .as_ref()
                            .map(|d| d.state(config_final.listen_port))
                    },
                );
                desktop_note = note;
                if desktop && !config_final.proxy_scopes.desktop {
                    // Revalidates ownership under lock and rolls back the
                    // preference if the platform write fails.
                    match controller.set_desktop_scope(true) {
                        Ok(ScopeToggleOutcome::AppliedNow) => {
                            config_final.proxy_scopes.desktop = true
                        }
                        Ok(_) => {
                            desktop_note = Some(
                                "Desktop scope saved but not active; capture mode changed.".into(),
                            );
                        }
                        Err(err) => {
                            desktop_note = Some(format!("Could not enable desktop proxy: {err}"));
                        }
                    }
                }
            }
        }
    }
    drop(portal);
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "schema_version": JSON_SCHEMA_VERSION,
                "installed": true,
                "service_installed": service_installed,
                "service_note": service_note,
                "proxy_scopes": config_final.proxy_scopes,
                "desktop_note": desktop_note,
                "sbc_version": local_version,
                "sing_box_version": catalog.sing_box_version,
                "capture_mode": config_final.capture_mode.as_str(),
                "listen_port": config_final.listen_port,
                "route": config_final.active_route.as_str(),
                "protocol": config_final.active_protocol.map(|p| p.as_str()),
                "shell_integration": shell_rc_note,
            }))
            .map_err(|err| err.to_string())?
        );
    } else {
        let ui = Ui::detect();
        println!(
            "{}",
            ui.ok(&format!(
                "Installed sbc {local_version} (sing-box {})",
                catalog.sing_box_version
            ))
        );
        println!(
            "{}",
            ui.kv(
                "Capture",
                &match config_final.capture_mode {
                    CaptureMode::Proxy => format!("proxy (127.0.0.1:{})", config_final.listen_port),
                    other => other.as_str().to_owned(),
                },
                12
            )
        );
        let scopes = config_final.proxy_scopes;
        let label = match (scopes.shell, scopes.desktop) {
            (true, true) => "shell, desktop",
            (true, false) => "shell",
            (false, true) => "desktop",
            (false, false) => "none",
        };
        println!("{}", ui.kv("Scopes", label, 12));
        println!("{}", ui.kv("Route", config_final.active_route.as_str(), 12));
        if let Some(proto) = config_final.active_protocol {
            println!("{}", ui.kv("Protocol", proto.display_name(), 12));
        }
        if let Some(note) = shell_rc_note {
            println!("{}", ui.kv("Shell", &note, 12));
        }
        if let Some(note) = desktop_note {
            println!("{}", ui.warn(&note));
        }
        if let Some(note) = service_note {
            println!("{}", ui.warn(&note));
        } else if Layout::current_os() == ClientOs::Windows {
            println!("Open a new terminal to use `sbc` and proxy environment variables.");
        } else {
            println!("Open a new shell or reload your rc file to activate `sbc` proxy variables.");
        }
    }
    Ok(())
}

fn configure_shell_integration(
    layout: &Layout,
    args: &InstallArgs,
) -> Result<Option<String>, String> {
    #[cfg(windows)]
    {
        let _ = args;
        let win_env = WindowsEnvironment::new(NativeWindowsRegistry);
        win_env.update_path(&layout.cli_dir().to_string_lossy(), true)?;
        Ok(Some(format!(
            "added {} to user Path",
            layout.cli_dir().display()
        )))
    }
    #[cfg(not(windows))]
    {
        if args.no_rc {
            return Ok(Some("skipped (--no-rc)".to_string()));
        }
        let home = user_home_dir()?;
        let shell_name = args.shell.map(|s| s.as_str()).unwrap_or_else(detect_shell);
        let rc_path = rc_file_for(&home, shell_name, Layout::current_os())?;
        add_rc_block(&rc_path, &layout.sbc_binary(), shell_name)?;
        Ok(Some(format!("updated {}", rc_path.display())))
    }
}

/// Execute `sbc uninstall [--yes]` with confirmed capture teardown prior to file deletion.
pub async fn cmd_uninstall(
    storage: &ClientStorage,
    args: &UninstallArgs,
    json_out: bool,
) -> Result<(), String> {
    let layout = storage.layout();
    if !args.yes {
        let confirmed = confirm_interactive(
            "Stop sbc, disable active capture, and remove all local sbc files?",
        )?;
        if !confirmed {
            return Err("uninstall cancelled".to_string());
        }
    }

    let cfg = storage.load_config().unwrap_or_default();
    let tun_active = detect_tun(layout).is_active();
    let needs_teardown = cfg.capture_mode != CaptureMode::Off
        || tun_active
        || layout.env_file().is_file()
        || cfg.proxy_scopes.desktop;

    if needs_teardown {
        let ctl = build_controller(storage)?;
        ctl.disable().map_err(|err| {
            format!("refusing to delete sbc files because teardown failed: {err}")
        })?;
    }

    let service = detect_service(layout);
    if cfg!(windows) {
        service.as_ref().map_err(Clone::clone)?;
    }
    if let Ok(svc) = service {
        if cfg!(windows) || svc.is_active() {
            svc.remove().map_err(|err| {
                format!("refusing to delete sbc files because service removal failed: {err}")
            })?;
        } else {
            let _ = svc.remove();
        }
    }

    // Remove shell integration.
    #[cfg(windows)]
    {
        let win_env = WindowsEnvironment::new(NativeWindowsRegistry);
        if let Err(err) = sbc_platform::unregister_toast_identity()
            && !json_out
        {
            eprintln!("warning: failed to remove desktop notification registration: {err}");
        }
        let _ = win_env.update_path(&layout.cli_dir().to_string_lossy(), false);
    }
    #[cfg(not(windows))]
    {
        if let Ok(home) = user_home_dir() {
            for candidate in [".bashrc", ".bash_profile", ".zshrc"] {
                let _ = remove_rc_block(&home.join(candidate));
            }
        }
    }

    if Layout::current_os() == ClientOs::Windows {
        let sentinel = UninstallSentinel::create(layout)?;
        let sentinel_path = sentinel.path().to_path_buf();
        remove_non_locked_children(&layout.config, &sentinel_path);
        if layout.data != layout.config {
            remove_non_locked_children(&layout.data, &sentinel_path);
        }
        spawn_windows_detached_cleanup(layout, &sentinel_path);
        drop(sentinel);
    } else {
        remove_dir_best_effort(&layout.config)?;
        if layout.data != layout.config {
            remove_dir_best_effort(&layout.data)?;
        }
    }

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "schema_version": JSON_SCHEMA_VERSION,
                "uninstalled": true,
            }))
            .map_err(|err| err.to_string())?
        );
    } else {
        let ui = Ui::detect();
        println!("{}", ui.ok("sbc has been uninstalled"));
    }
    Ok(())
}

fn remove_dir_best_effort(dir: &Path) -> Result<(), String> {
    match fs::remove_dir_all(dir) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!("remove {}: {err}", dir.display())),
    }
}

fn remove_non_locked_children(dir: &Path, keep_sentinel: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path == keep_sentinel {
            continue;
        }
        if path.is_dir() {
            let _ = fs::remove_dir_all(&path);
        } else {
            let _ = fs::remove_file(&path);
        }
    }
}

#[cfg(windows)]
fn spawn_windows_detached_cleanup(layout: &Layout, sentinel: &Path) {
    use std::process::{Command, Stdio};

    let data_dir = layout.data.to_string_lossy().replace('\'', "''");
    let sentinel_str = sentinel.to_string_lossy().replace('\'', "''");
    let creds_str = layout
        .credentials_file()
        .to_string_lossy()
        .replace('\'', "''");
    let pid = std::process::id();
    // Abort immediately if the sentinel was cleared OR a fresh credentials.json appeared (reinstall).
    let script = format!(
        "for ($i = 0; $i -lt 30; $i++) {{ \
           if (-not (Test-Path -LiteralPath '{sentinel_str}') -or (Test-Path -LiteralPath '{creds_str}')) {{ break }} \
           if (-not (Get-Process -Id {pid} -ErrorAction SilentlyContinue)) {{ \
             if (-not (Test-Path -LiteralPath '{sentinel_str}') -or (Test-Path -LiteralPath '{creds_str}')) {{ break }} \
             Remove-Item -LiteralPath '{data_dir}' -Recurse -Force -ErrorAction SilentlyContinue; \
             if (-not (Test-Path -LiteralPath '{data_dir}')) {{ break }} \
           }} \
           Start-Sleep -Milliseconds 300 \
         }}"
    );
    let mut cmd = Command::new("powershell.exe");
    sbc_core::paths::hide_background_window(&mut cmd);
    let _ = cmd
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-WindowStyle",
            "Hidden",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            &script,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
}

#[cfg(not(windows))]
fn spawn_windows_detached_cleanup(_layout: &Layout, _sentinel: &Path) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_config_with_any_install_artifact_is_a_repair() {
        let root =
            std::env::temp_dir().join(format!("sbc-install-artifacts-{}", std::process::id()));
        let layout = Layout::in_dir(&root);
        assert!(is_fresh_install(&layout, true));
        assert!(!is_fresh_install(&layout, false));
        for path in [
            layout.state_file(),
            layout.credentials_file(),
            layout.sbc_binary(),
        ] {
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, "fixture").unwrap();
            let fresh = is_fresh_install(&layout, !layout.config_file().is_file());
            assert!(!fresh);
            assert_eq!(
                resolve_fresh_install_desktop_scope(
                    fresh,
                    false,
                    ClientOs::Windows,
                    false,
                    || panic!("repair probed desktop")
                ),
                (false, None)
            );
            fs::remove_file(path).unwrap();
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn install_preflight_rejects_desktop_with_explicit_or_retained_auth() {
        let creds: CredentialsStore = serde_json::from_value(json!({
            "subscription_link": "fixture",
            "local_proxy_auth": {"username": "fixture", "password": "fixture"}
        }))
        .unwrap();
        let mut cfg = ClientConfig::default();
        for mode in [AuthMode::On, AuthMode::Auto] {
            cfg.auth_mode = mode;
            cfg.proxy_scopes.desktop = false;
            assert!(preflight_install_auth(&cfg, &creds, false).unwrap());
            cfg.proxy_scopes.desktop = true;
            assert!(
                preflight_install_auth(&cfg, &creds, false)
                    .unwrap_err()
                    .contains("sbc scope desktop off")
            );
        }
        cfg.auth_mode = AuthMode::Off;
        assert!(!preflight_install_auth(&cfg, &creds, false).unwrap());
    }

    #[test]
    fn fresh_desktop_scope_requires_an_available_uncontested_backend() {
        for os in [ClientOs::Windows, ClientOs::Linux] {
            let decide =
                |state| resolve_fresh_install_desktop_scope(true, false, os, false, || state);
            assert_eq!(decide(None), (false, None));
            for state in [ScopeState::Off, ScopeState::On] {
                assert_eq!(decide(Some(Ok(state))), (true, None));
            }
            let (enabled, note) = decide(Some(Ok(ScopeState::Other)));
            assert!(!enabled);
            let note = note.unwrap();
            assert!(note.contains("proxy or PAC"));
            assert!(note.contains("sbc scope desktop on"));

            let (enabled, note) = decide(Some(Err("access denied".into())));
            assert!(!enabled);
            assert!(note.unwrap().contains("access denied"));
        }
    }

    #[test]
    fn shared_authenticated_and_existing_installs_never_probe_for_defaults() {
        for os in [ClientOs::Windows, ClientOs::Linux, ClientOs::Darwin] {
            let decide = |fresh, saved, blocked| {
                resolve_fresh_install_desktop_scope(fresh, saved, os, blocked, || {
                    panic!("unexpected probe")
                })
            };
            assert_eq!(decide(true, false, true), (false, None));
            for saved in [false, true] {
                for blocked in [false, true] {
                    assert_eq!(decide(false, saved, blocked), (saved, None));
                }
            }
        }
    }

    #[test]
    fn fresh_macos_install_only_suggests_opt_in() {
        let (enabled, note) =
            resolve_fresh_install_desktop_scope(true, false, ClientOs::Darwin, false, || {
                panic!("unexpected probe")
            });
        assert!(!enabled);
        let note = note.unwrap();
        assert!(note.contains("sudo"));
        assert!(note.contains("sbc scope desktop on"));
    }

    fn core_archive(layout: &Layout) -> Vec<u8> {
        let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        zip.start_file(
            format!("bin/sing-box{}", layout.exe_suffix),
            zip::write::SimpleFileOptions::default(),
        )
        .unwrap();
        std::io::Write::write_all(&mut zip, b"verified").unwrap();
        zip.finish().unwrap().into_inner()
    }

    #[test]
    fn reinstall_ignores_only_the_damaged_version_and_preserves_the_other_pin() {
        let root =
            std::env::temp_dir().join(format!("sbc-reinstall-version-{}", std::process::id()));
        let storage = ClientStorage::new(Layout::in_dir(&root));
        let digest = "a".repeat(64);
        for invalid in ["", "not-a-semver"] {
            let mut state = ClientState {
                installed_sbc_version: Some(invalid.into()),
                installed_sing_box_version: Some("1.14.3".into()),
                ..Default::default()
            };
            storage.save_state(&state).unwrap();
            check_reinstall(&storage, "0.8.0", &digest, "1.14.3").unwrap();
            assert!(
                check_reinstall(&storage, "0.8.0", &digest, "1.14.2")
                    .unwrap_err()
                    .contains("downgrade installed sing-box")
            );

            state.installed_sbc_version = Some("0.8.0".into());
            state.installed_sing_box_version = Some(invalid.into());
            state.active_host = Some(sbc_core::storage::HostSnapshot {
                archive_sha256: digest.clone(),
                files: Default::default(),
            });
            storage.save_state(&state).unwrap();
            check_reinstall(&storage, "0.8.0", &digest, "1.14.3").unwrap();
            assert!(
                check_reinstall(&storage, "0.7.0", &digest, "1.14.3")
                    .unwrap_err()
                    .contains("downgrade installed sbc")
            );
            assert!(
                check_reinstall(&storage, "0.8.0+build", &"b".repeat(64), "1.14.3")
                    .unwrap_err()
                    .contains("different digest")
            );
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn explicit_reinstall_repairs_missing_snapshots_but_honors_known_pins() {
        let root = std::env::temp_dir().join(format!("sbc-reinstall-{}", std::process::id()));
        let storage = ClientStorage::new(Layout::in_dir(&root));
        let layout = storage.layout();
        let archive = core_archive(layout);
        let digest = sbm_crypto::sha256_hex(b"installer");
        let mut previous = ClientState {
            installed_sbc_version: Some("0.7.1".into()),
            installed_sing_box_version: Some("1.14.3".into()),
            ..Default::default()
        };
        storage.save_state(&previous).unwrap();
        let artifact = sbm_model::ManifestArtifact {
            kind: sbm_model::ArtifactKind::SingBox,
            platform: Some(current_platform_tag().into()),
            tag: None,
            path: "sing-box/fixture.zip".into(),
            size: archive.len() as u64,
            sha256: sbm_crypto::sha256_hex(&archive),
        };
        let repair = || {
            let mut state = check_reinstall(&storage, "0.7.1", &digest, "1.14.3").unwrap();
            let core =
                sbc_core::store::StagedCore::from_archive(layout, &artifact, &archive).unwrap();
            state.active_core = Some(core.publish(layout).unwrap());
            sbc_core::paths::write_file_atomic(&layout.sbc_binary(), b"installer", 0o755).unwrap();
            let binary = storage.resolve_active_core_binary(&state).unwrap();
            assert_eq!(fs::read(&binary).unwrap(), b"verified");
            assert_eq!(fs::read(layout.sbc_binary()).unwrap(), b"installer");
            binary
        };
        assert!(!layout.sbc_binary().exists() && previous.active_core.is_none());
        let binary = repair();
        fs::write(&binary, b"truncated").unwrap();
        fs::write(layout.sbc_binary(), b"damaged").unwrap();
        repair();
        previous.active_host = Some(sbc_core::storage::HostSnapshot {
            archive_sha256: digest.clone(),
            files: Default::default(),
        });
        storage.save_state(&previous).unwrap();
        fs::remove_file(layout.sbc_binary()).unwrap();
        fs::remove_file(binary).unwrap();
        repair();

        for (sbc, sha, core, reason) in [
            (
                "0.7.0",
                digest.as_str(),
                "1.14.3",
                "downgrade installed sbc",
            ),
            (
                "0.7.2",
                digest.as_str(),
                "1.14.2",
                "downgrade installed sing-box",
            ),
            ("0.7.1+other", &"b".repeat(64), "1.14.3", "different digest"),
        ] {
            assert!(
                check_reinstall(&storage, sbc, sha, core)
                    .unwrap_err()
                    .contains(reason)
            );
        }
        assert_eq!(storage.load_state().unwrap(), previous);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn reinstall_recovers_local_credentials_without_resolving_a_pending_link() {
        let root = std::env::temp_dir().join(format!("sbc-reinstall-state-{}", std::process::id()));
        let storage = ClientStorage::new(Layout::in_dir(&root));
        let layout = storage.layout();
        ensure_private_dir(&layout.config).unwrap();
        fs::write(
            layout.credentials_file(),
            json!({
                "subscription_link": "old", "pending_link": "new", "clash_api_port": 19091,
                "clash_api_secret": "fixture", "tun_api_secret": "tun"
            })
            .to_string(),
        )
        .unwrap();
        for broken in ["{", r#"{"envelope":{"version":999}}"#] {
            fs::write(layout.state_file(), broken).unwrap();
            assert!(storage.load_state().is_err());
            assert!(storage.load_credentials().is_err());
            check_reinstall(&storage, "0.7.1", &"a".repeat(64), "1.14.3").unwrap();
            let creds = storage.load_credentials_for_install().unwrap().unwrap();
            assert_eq!(creds.clash_api_port, 19091);
            assert_eq!(creds.clash_api_secret.expose_secret(), "fixture");
            assert_eq!(fs::read_to_string(layout.state_file()).unwrap(), broken);
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn failed_reinstall_restores_committed_pending_link_and_config() {
        let root =
            std::env::temp_dir().join(format!("sbc-install-rollback-{}", std::process::id()));
        let storage = ClientStorage::new(Layout::in_dir(&root));
        let layout = storage.layout();
        let cfg = sbc_core::storage::ClientConfig {
            capture_mode: CaptureMode::Off,
            ..Default::default()
        };
        storage.save_config(&cfg).unwrap();
        let pending=json!({"subscription_link":"old","pending_link":"committed","clash_api_port":19091,"clash_api_secret":"fixture","tun_api_secret":"tun"}).to_string();
        fs::write(layout.credentials_file(), &pending).unwrap();
        storage
            .save_state(&ClientState {
                link_id: Some(sbm_crypto::sha256_hex(b"committed")),
                ..Default::default()
            })
            .unwrap();
        let creds = storage.load_credentials().unwrap().unwrap();
        assert_eq!(creds.subscription_link.expose_secret(), "committed");
        assert!(
            save_install_files(layout, || {
                storage.save_config(&sbc_core::storage::ClientConfig {
                    capture_mode: CaptureMode::Proxy,
                    ..cfg.clone()
                })?;
                storage.save_credentials(&creds)?;
                storage.save_state(&ClientState::default())?;
                Err("injected task migration error".into())
            })
            .is_err()
        );
        assert_eq!(
            fs::read_to_string(layout.credentials_file()).unwrap(),
            pending
        );
        assert_eq!(
            storage.load_state().unwrap().link_id,
            Some(sbm_crypto::sha256_hex(b"committed"))
        );
        assert_eq!(storage.load_credentials().unwrap(), Some(creds));
        assert_eq!(storage.load_config().unwrap(), cfg);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn install_selects_once_and_reinstall_keeps_a_bound_port() {
        let (proxy, api) = install_ports(None, None).unwrap();
        assert!(proxy >= 1024 && api >= 1024);
        assert_ne!(proxy, api);

        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let saved = listener.local_addr().unwrap().port();
        let (kept, api) = install_ports(Some(saved), Some(saved)).unwrap();
        assert_eq!(kept, saved);
        assert_ne!(api, saved);
        assert_eq!(install_ports(Some(saved), Some(api)).unwrap(), (saved, api));
    }
}
