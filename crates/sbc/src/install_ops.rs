//! Client installation, uninstallation, and all-or-nothing Ed25519-verified artifact syncing.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use sbc_core::paths::{
    FileLock, Layout, UninstallSentinel, cleanup_retired_binaries, clear_uninstall_sentinels,
    current_platform_tag, ensure_private_dir, now_utc_rfc3339, remove_if_present,
    write_file_atomic,
};
use sbc_core::portal::{EnvelopeAndManifestFetch, PortalClient, extract_sing_box_archive};
use sbc_core::service::ServiceManager;
#[cfg(not(windows))]
use sbc_core::shell::{add_rc_block, detect_shell, rc_file_for, remove_rc_block};
use sbc_core::storage::{
    AuthMode, CaptureMode, ClientState, ClientStorage, CredentialsStore,
    DEFAULT_LOCAL_PROXY_USERNAME, StoredProxyAuth, random_hex_secret,
};
use sbc_core::trust::{
    SubscriptionLink, is_shared_host, should_enable_local_auth, trusted_public_keys,
    verify_artifact_bytes,
};
use sbc_core::tun::TunBackend;
#[cfg(windows)]
use sbc_core::win32::{WindowsEnvironment, native::NativeWindowsRegistry};
use sbm_model::{
    ArtifactKind, ClientManifest, ClientOs, Envelope, Protocol, RouteStrategy, Secret,
};
use sbm_ui::Ui;
use serde_json::json;

use crate::build_version;
use crate::cli::{InstallArgs, JSON_SCHEMA_VERSION, UninstallArgs, theme_choice_from_setting};
#[cfg(not(windows))]
use crate::platform::user_home_dir;
use crate::platform::{
    PlatformService, PlatformTun, build_controller, confirm_interactive, install_self_binary,
    pick_loopback_port, read_subscription_link_from_stdin,
};

/// Verified rule-set `.srs` payload staged in memory prior to atomic disk commit.
pub struct StagedRuleSet {
    pub leaf: String,
    pub bytes: Option<Vec<u8>>, // None means existing file on disk already matches digest
}

/// Download and SHA-256 verify every rule set referenced by `envelope` before writing to disk.
///
/// Fails closed if any referenced rule set is missing from the signed manifest.
pub async fn stage_rule_sets_from_manifest(
    portal: &PortalClient,
    link: &SubscriptionLink,
    manifest: &ClientManifest,
    envelope: &Envelope,
    rules_dir: &Path,
) -> Result<Vec<StagedRuleSet>, String> {
    let mut staged = Vec::with_capacity(envelope.routing.rule_sets.len());

    for rs in &envelope.routing.rule_sets {
        let artifact = manifest
            .find_rule_set_by_path(&rs.path)
            .or_else(|| {
                manifest
                    .artifacts
                    .iter()
                    .find(|a| a.kind == ArtifactKind::RuleSet && a.tag.as_deref() == Some(&rs.tag))
            })
            .ok_or_else(|| {
                format!(
                    "rule set `{}` ({}) is missing from the signed manifest",
                    rs.tag, rs.path
                )
            })?;

        let leaf = Path::new(&rs.path)
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|n| !n.is_empty() && *n != "." && *n != "..")
            .ok_or_else(|| format!("invalid rule-set path in envelope: {:?}", rs.path))?
            .to_string();

        let dest = rules_dir.join(&leaf);
        if dest.is_file()
            && let Ok(existing) = fs::read(&dest)
            && verify_artifact_bytes(artifact, &existing).is_ok()
        {
            staged.push(StagedRuleSet { leaf, bytes: None });
            continue;
        }
        let bytes = portal
            .download_verified_artifact(link, manifest, &artifact.path)
            .await?;
        staged.push(StagedRuleSet {
            leaf,
            bytes: Some(bytes),
        });
    }

    Ok(staged)
}

/// Atomically write staged rule-set files and clean up retired `.srs` files no longer referenced.
pub fn commit_staged_rule_sets(
    rules_dir: &Path,
    staged: &[StagedRuleSet],
) -> Result<usize, String> {
    ensure_private_dir(rules_dir)?;
    let mut kept_names: BTreeSet<String> = BTreeSet::new();
    let mut updated = 0usize;

    for item in staged {
        kept_names.insert(item.leaf.clone());
        if let Some(ref bytes) = item.bytes {
            write_file_atomic(&rules_dir.join(&item.leaf), bytes, 0o600)?;
            updated += 1;
        }
    }

    if let Ok(entries) = fs::read_dir(rules_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            if let Some(s) = name.to_str()
                && s.ends_with(".srs")
                && !kept_names.contains(s)
            {
                let _ = remove_if_present(&entry.path());
            }
        }
    }

    Ok(updated)
}

/// Download and SHA-256 verify the platform `sing-box` archive without modifying `bin_dir`.
pub async fn download_sing_box_from_manifest(
    portal: &PortalClient,
    link: &SubscriptionLink,
    manifest: &ClientManifest,
    platform_tag: &str,
) -> Result<(Vec<u8>, bool), String> {
    let artifact = manifest
        .find_binary(ArtifactKind::SingBox, platform_tag)
        .ok_or_else(|| {
            format!("signed manifest does not include sing-box for platform {platform_tag}")
        })?;
    let bytes = portal
        .download_verified_artifact(link, manifest, &artifact.path)
        .await?;
    Ok((bytes, artifact.path.ends_with(".zip")))
}

/// Extract already-verified `sing-box` archive bytes into `bin_dir`.
pub fn commit_sing_box_archive(
    archive_bytes: &[u8],
    is_zip: bool,
    bin_dir: &Path,
) -> Result<PathBuf, String> {
    let extracted = extract_sing_box_archive(archive_bytes, is_zip, bin_dir)?;
    let _ = cleanup_retired_binaries(bin_dir);
    Ok(extracted)
}

/// Download and SHA-256 verify the platform `sbc` binary without modifying `sbc_dest`.
pub async fn download_sbc_from_manifest(
    portal: &PortalClient,
    link: &SubscriptionLink,
    manifest: &ClientManifest,
    platform_tag: &str,
) -> Result<Vec<u8>, String> {
    let artifact = manifest
        .find_binary(ArtifactKind::Sbc, platform_tag)
        .ok_or_else(|| {
            format!("signed manifest does not include sbc for platform {platform_tag}")
        })?;
    portal
        .download_verified_artifact(link, manifest, &artifact.path)
        .await
}

/// Atomically install already-verified `sbc` binary bytes into `sbc_dest`.
pub fn commit_sbc_binary(bytes: &[u8], sbc_dest: &Path) -> Result<(), String> {
    if let Some(parent) = sbc_dest.parent() {
        ensure_private_dir(parent)?;
    }
    write_file_atomic(sbc_dest, bytes, 0o755)?;
    if let Some(parent) = sbc_dest.parent() {
        let _ = cleanup_retired_binaries(parent);
    }
    Ok(())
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

/// Execute `sbc install` from a subscription link read on stdin (or hidden TTY prompt).
pub async fn cmd_install(
    storage: &ClientStorage,
    args: &InstallArgs,
    json_out: bool,
) -> Result<(), String> {
    let raw_link = read_subscription_link_from_stdin("Subscription link: ")?;
    let link = SubscriptionLink::parse(&raw_link)?;
    let layout = storage.layout();

    clear_uninstall_sentinels(layout)?;

    let platform_tag = current_platform_tag();
    if platform_tag == "unsupported" {
        return Err(
            "sbc is supported on Linux/macOS (amd64, arm64) and Windows (amd64)".to_string(),
        );
    }

    let portal = PortalClient::default();
    let local_version = build_version().to_string();

    // 1. Fetch & verify all remote inputs and binaries BEFORE mutating live disk state.
    let keys = trusted_public_keys();
    let (envelope, etag, manifest) = match portal
        .fetch_envelope_and_manifest(&link, None, &local_version, &keys, true)
        .await?
    {
        EnvelopeAndManifestFetch::Updated {
            envelope,
            etag,
            manifest: Some(manifest),
        } => (*envelope, etag, manifest),
        EnvelopeAndManifestFetch::Updated { manifest: None, .. } => {
            return Err("signed manifest was missing during initial install".to_string());
        }
        EnvelopeAndManifestFetch::NotModified => {
            return Err("unexpected 304 Not Modified during initial install".to_string());
        }
    };
    let usage = portal.fetch_usage(&link).await.ok().flatten();

    let route_override = match &args.route {
        Some(raw) => Some(RouteStrategy::parse_with_alias(raw)?),
        None => None,
    };
    let protocol_override = match &args.protocol {
        Some(raw) => {
            let proto = Protocol::from_str(raw)?;
            let offered = envelope
                .primary_node()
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

    let (sb_archive, sb_is_zip) =
        download_sing_box_from_manifest(&portal, &link, &manifest, platform_tag).await?;
    let staged_rules =
        stage_rule_sets_from_manifest(&portal, &link, &manifest, &envelope, &layout.rules_dir())
            .await?;

    // 2. Validate candidate config synthesis, then commit binaries, rules, config, and shell rc atomically.
    let (shell_rc_note, config_final) = {
        let _lock = FileLock::acquire(&layout.lock_file())?;
        ensure_private_dir(&layout.config)?;
        ensure_private_dir(&layout.data)?;

        let mut cfg = storage.load_config()?;
        let existing_creds = storage.load_credentials()?;
        let shared = is_shared_host();

        let auth_mode = args.auth.map(AuthMode::from).unwrap_or(cfg.auth_mode);
        let need_auth = should_enable_local_auth(auth_mode, shared);

        let local_proxy_auth = match existing_creds
            .as_ref()
            .and_then(|c| c.local_proxy_auth.clone())
        {
            Some(existing) => Some(existing),
            None if need_auth => Some(StoredProxyAuth {
                username: DEFAULT_LOCAL_PROXY_USERNAME.to_string(),
                password: random_hex_secret(16)?,
            }),
            None => None,
        };

        let saved =
            (existing_creds.is_some() && layout.config_file().is_file()).then_some(cfg.listen_port);
        let (listen_port, clash_api_port) =
            install_ports(saved, existing_creds.as_ref().map(|c| c.clash_api_port))?;
        let clash_api_secret = existing_creds
            .as_ref()
            .map(|c| c.clash_api_secret.clone())
            .filter(|s| !s.expose_secret().is_empty())
            .unwrap_or(random_hex_secret(16)?);
        let tun_api_secret = existing_creds
            .as_ref()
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
        cfg.capture_mode = CaptureMode::Proxy;
        cfg.active_route = route_override.unwrap_or(envelope.routing.default_route);
        cfg.active_protocol = protocol_override.or(Some(envelope.routing.default_protocol));

        let state = ClientState {
            envelope: Some(envelope),
            etag,
            usage,
            installed_sbc_version: Some(local_version.clone()),
            installed_sing_box_version: Some(manifest.sing_box_version.clone()),
            pending_upgrade: None,
            active_tun: None,
            last_refresh_at: Some(now_utc_rfc3339()),
        };

        // Synthesize candidate runtime config BEFORE committing any files to disk.
        let rendered =
            storage.synthesize_config(Layout::current_os(), &cfg, &creds, &state, false, None)?;

        commit_sing_box_archive(&sb_archive, sb_is_zip, &layout.bin_dir())?;
        commit_staged_rule_sets(&layout.rules_dir(), &staged_rules)?;
        install_self_binary(&layout.sbc_binary())?;
        storage.write_runtime_config(&rendered)?;
        storage.save_config(&cfg)?;
        storage.save_credentials(&creds)?;
        storage.save_state(&state)?;

        let rc_note = configure_shell_integration(layout, args)?;
        (rc_note, cfg)
    };

    // 3. Register OS user service and activate Proxy capture; fall back cleanly to foreground `sbc run`
    //    on headless containers/clusters that lack a user service manager (e.g. no `systemd --user`).
    let mut service_installed = false;
    let mut service_note: Option<String> = None;
    match PlatformService::detect(layout).and_then(|svc| svc.install()) {
        Ok(()) => {
            service_installed = true;
            let ctl = build_controller(storage)?;
            ctl.enable_proxy().map_err(|err| {
                format!("{err}; if port {} is busy, run `sbc off`, `sbc config port auto`, then `sbc on`", config_final.listen_port)
            })?;
        }
        Err(err) => {
            service_note = Some(format!(
                "user service manager unavailable ({err}); start foreground proxy with `sbc run` and activate shell env with `eval \"$(sbc env on)\"`"
            ));
        }
    }

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "schema_version": JSON_SCHEMA_VERSION,
                "installed": true,
                "service_installed": service_installed,
                "service_note": service_note,
                "sbc_version": local_version,
                "sing_box_version": manifest.sing_box_version,
                "capture_mode": config_final.capture_mode.as_str(),
                "listen_port": config_final.listen_port,
                "route": config_final.active_route.as_str(),
                "protocol": config_final.active_protocol.map(|p| p.as_str()),
                "shell_integration": shell_rc_note,
            }))
            .map_err(|err| err.to_string())?
        );
    } else {
        let ui = Ui::detect(theme_choice_from_setting(config_final.theme));
        println!(
            "{}",
            ui.ok(&format!(
                "Installed sbc {local_version} (sing-box {})",
                manifest.sing_box_version
            ))
        );
        println!(
            "{}",
            ui.kv(
                "Capture",
                &format!("proxy (127.0.0.1:{})", config_final.listen_port),
                12
            )
        );
        println!("{}", ui.kv("Route", config_final.active_route.as_str(), 12));
        if let Some(proto) = config_final.active_protocol {
            println!("{}", ui.kv("Protocol", proto.display_name(), 12));
        }
        if let Some(note) = shell_rc_note {
            println!("{}", ui.kv("Shell", &note, 12));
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
    let tun_active = PlatformTun::detect(layout).is_active();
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

    if let Ok(svc) = PlatformService::detect(layout) {
        if svc.is_active() {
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
        let ui = Ui::detect(sbm_ui::ThemeChoice::Auto);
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
    let _ = Command::new("powershell.exe")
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
