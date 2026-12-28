//! Idempotent Ubuntu/Debian VPS bootstrap (`sbm provision` and `sbm deploy --bootstrap`),
//! hardened systemd unit installation, and UFW + Hysteria2 NAT configuration.
//!
//! Zero Nginx, zero Certbot, zero Python on the VPS: `sbm` serves TLS 1.3 + HTTP/2 and
//! automates Let's Encrypt ACMEv2 certificates natively as unprivileged `User=sbm`.

use crate::config::{HttpsMode, SERVICE_USER, ServerSettings};
use crate::ssh::{SshSession, shell_quote};
use crate::systemd::{UnitRenderParams, render_systemd_units};

pub const DEFAULT_REMOTE_ROOT: &str = "/opt/sing-box-manager";

/// Options for [`provision_remote`].
#[derive(Debug, Clone)]
pub struct ProvisionOptions {
    pub remote_root: String,
    pub acme_staging: bool,
    pub dry_run: bool,
}

impl Default for ProvisionOptions {
    fn default() -> Self {
        Self {
            remote_root: DEFAULT_REMOTE_ROOT.to_string(),
            acme_staging: false,
            dry_run: false,
        }
    }
}

/// Format a loopback host for HTTP URLs (`localhost` -> `127.0.0.1`, IPv6 bracketed `[::1]`).
pub fn loopback_url_host(host: &str) -> String {
    let bare = host.trim().trim_start_matches('[').trim_end_matches(']');
    if bare.eq_ignore_ascii_case("localhost") {
        "127.0.0.1".to_string()
    } else if bare.contains(':') {
        format!("[{bare}]")
    } else {
        bare.to_string()
    }
}

/// Validate a remote absolute directory path (rejecting whitespace, control chars, traversal, or `/`).
pub fn validate_remote_root(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || !trimmed.starts_with('/')
        || trimmed.contains("//")
        || trimmed
            .chars()
            .any(|c| c.is_whitespace() || (c as u32) < 32 || (c as u32) == 127)
    {
        return Err(format!("invalid --remote-root path: {raw:?}"));
    }
    let normalized = trimmed.trim_end_matches('/');
    if normalized.is_empty() {
        return Err(format!("invalid --remote-root path: {raw:?}"));
    }
    for segment in normalized.trim_start_matches('/').split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(format!(
                "invalid --remote-root path (traversal or empty segment): {raw:?}"
            ));
        }
    }
    Ok(normalized.to_string())
}

/// Run the full idempotent VPS bootstrap sequence over an active [`SshSession`].
pub fn provision_remote(
    session: &SshSession,
    settings: &ServerSettings,
    opts: &ProvisionOptions,
) -> Result<(), String> {
    if !opts.dry_run && settings.requires_runtime_capability() {
        let binary = "/usr/local/bin/sbm";
        let probe = "if test -e /usr/local/bin/sbm; then echo installed; else echo absent; fi";
        match session.run_remote(probe, None)?.stdout.trim() {
            "installed" => crate::rollback::verify_portal_runtime_compatibility(
                session, binary, None, settings,
            )?,
            "absent" => (),
            _ => return Err("cannot determine whether /usr/local/bin/sbm is installed".into()),
        }
    }
    prepare_remote(session, settings, opts, true)?;
    // A fresh bootstrap has no units yet. Only resume an already published deployment.
    let root = validate_remote_root(&opts.remote_root)?;
    let probe = format!(
        "if sudo test -L {}/deployments/current && sudo test -f /etc/systemd/system/sbm-sync.path; then echo installed; fi",
        shell_quote(&root)
    );
    if !opts.dry_run && session.run_remote(&probe, None)?.stdout.trim() != "installed" {
        return Ok(());
    }
    let db = crate::deploy::resolve_remote_db_path(settings, &root);
    if !opts.dry_run && crate::deploy::migration_pending(session, &db)? {
        return Err(crate::deploy::RESUME.into());
    }
    let capable = opts.dry_run || supports_reconcile(session, "/usr/local/bin/sbm")?;
    start_sync_activators(session, capable, opts.dry_run)
}

/// Deploy performs activation itself after publishing the generation.
pub(crate) fn prepare_remote(
    session: &SshSession,
    settings: &ServerSettings,
    opts: &ProvisionOptions,
    write_initial_config: bool,
) -> Result<(), String> {
    let remote_root = validate_remote_root(&opts.remote_root)?;
    if settings.portal.health_port < 1024 {
        return Err(format!(
            "portal.health_port must be 1024..=65535 for VPS provisioning (got {})",
            settings.portal.health_port
        ));
    }

    for id in settings.nodes.keys() {
        settings.require_explicit_edge_access(id)?;
    }
    let mut effective_settings = settings.clone();

    let identity = crate::identity::HostIdentity::new(
        crate::deploy::DeploymentRole::Portal,
        settings.portal_node_id(),
    );
    let claimed = identity.verify(session)?;
    if opts.acme_staging {
        effective_settings.portal.https.staging = true;
    }

    // 1. Require Ubuntu/Debian (runs even on --dry-run).
    require_ubuntu_debian(session)?;

    // 2. Create `sbm` system user and root:sbm 0750 deploy root.
    create_service_user_and_root(session, &remote_root, opts.dry_run)?;
    if !claimed && !opts.dry_run {
        identity.claim(session)?;
    }

    // 3. Ship initial derived runtime.yaml (write-once if absent; strips client_signing_key & ssh_target).
    if write_initial_config {
        ship_initial_config(
            session,
            &effective_settings.to_remote_runtime_yaml_for_root(&remote_root)?,
            &remote_root,
            opts.dry_run,
        )?;
    }

    // 4. Configure UFW + optional Hysteria2 port-hopping NAT redirect in one batched SSH call.
    configure_ufw(session, &effective_settings, opts.dry_run)?;

    Ok(())
}

/// Atomically write a remote file via stdin -> `<path>.sbm.tmp` -> chmod -> chown -> `mv -f`.
pub fn ssh_write_file(
    session: &SshSession,
    remote_path: &str,
    content: &str,
    owner: &str,
    mode: &str,
    dry_run: bool,
) -> Result<(), String> {
    if dry_run {
        eprintln!("[dry-run] write remote {remote_path} ({owner} {mode})");
        return Ok(());
    }
    let tmp = format!("{remote_path}.sbm.tmp");
    let cmd = format!(
        "sudo tee {tmp_q} >/dev/null && sudo chmod {mode_q} {tmp_q} && sudo chown {owner_q} {tmp_q} && sudo mv -f {tmp_q} {dst_q}",
        tmp_q = shell_quote(&tmp),
        mode_q = shell_quote(mode),
        owner_q = shell_quote(owner),
        dst_q = shell_quote(remote_path),
    );
    session.run_remote(&cmd, Some(content.as_bytes()))?;
    Ok(())
}

fn require_ubuntu_debian(session: &SshSession) -> Result<(), String> {
    let out = session.run_remote("grep -E '^ID=' /etc/os-release || true", None)?;
    let id = out
        .stdout
        .lines()
        .find_map(|line| line.strip_prefix("ID="))
        .map(|s| {
            s.trim()
                .trim_matches('"')
                .trim_matches('\'')
                .to_ascii_lowercase()
        })
        .unwrap_or_default();
    if id != "ubuntu" && id != "debian" {
        return Err(format!(
            "provisioning requires Ubuntu or Debian (remote /etc/os-release ID={id:?})"
        ));
    }
    Ok(())
}

fn create_service_user_and_root(
    session: &SshSession,
    remote_root: &str,
    dry_run: bool,
) -> Result<(), String> {
    let root_q = shell_quote(remote_root);
    let user_q = shell_quote(SERVICE_USER);
    let cmd = format!(
        "set -eu; \
         if ! id -u {user_q} >/dev/null 2>&1; then \
           sudo useradd --system --no-create-home --home-dir {root_q} --shell /usr/sbin/nologin --user-group {user_q}; \
         fi; \
         sudo install -d -o root -g {user_q} -m 0750 {root_q}"
    );
    if dry_run {
        eprintln!("[dry-run] ssh {} {cmd}", session.hostname());
        return Ok(());
    }
    session.run_remote(&cmd, None)?;
    Ok(())
}

fn ship_initial_config(
    session: &SshSession,
    yaml: &str,
    remote_root: &str,
    dry_run: bool,
) -> Result<(), String> {
    let inv_dir = format!("{remote_root}/config/inventory");
    let cfg_dir = format!("{remote_root}/config");
    let runtime_path = format!("{inv_dir}/runtime.yaml");
    let prep_cmd = format!(
        "sudo install -d -o root -g {u} -m 0750 {cfg_q} {inv_q}",
        u = shell_quote(SERVICE_USER),
        cfg_q = shell_quote(&cfg_dir),
        inv_q = shell_quote(&inv_dir),
    );
    if dry_run {
        eprintln!("[dry-run] ssh {} {prep_cmd}", session.hostname());
        eprintln!("[dry-run] write initial runtime.yaml to {runtime_path} if absent");
        return Ok(());
    }
    session.run_remote(&prep_cmd, None)?;
    let probe = session.run_remote(
        &format!(
            "if sudo test -f {p}; then echo PRESENT; else echo ABSENT; fi",
            p = shell_quote(&runtime_path)
        ),
        None,
    )?;
    match probe.stdout.trim() {
        "PRESENT" => return Ok(()),
        "ABSENT" => {}
        other => {
            return Err(format!(
                "unexpected runtime.yaml probe response on {}: {other:?}",
                session.hostname()
            ));
        }
    }

    ssh_write_file(
        session,
        &runtime_path,
        yaml,
        &format!("root:{SERVICE_USER}"),
        "0640",
        false,
    )
}

/// Build the single batched UFW + optional Hysteria2 NAT redirect shell command.
pub fn render_ufw_command(settings: &ServerSettings) -> String {
    let node = settings.portal_node();
    let mut rules = Vec::new();
    if settings.portal.https.mode != HttpsMode::Off {
        if settings.portal.https.http_port > 0 {
            rules.push(format!(
                "sudo ufw allow {}/tcp comment 'HTTP'",
                settings.portal.https.http_port
            ));
        }
        rules.push(format!(
            "sudo ufw allow {}/tcp comment 'HTTPS'",
            settings.portal.https.https_port
        ));
    }
    proxy_rules(&node.into(), rules)
}
pub fn render_edge_ufw_command(cfg: &crate::edge::EdgeRuntimeConfig) -> Result<String, String> {
    let plan = cfg.listen_plan()?;
    let rules = [plan.alpn_port, plan.http_port]
        .into_iter()
        .flatten()
        .map(|port| format!("sudo ufw allow {port}/tcp comment 'ACME'"))
        .collect();
    Ok(proxy_rules(&cfg.node, rules))
}
fn proxy_rules(node: &crate::edge::EdgeNodeConfig, mut rules: Vec<String>) -> String {
    rules.push(format!(
        "sudo ufw allow {}/tcp comment 'Trojan'",
        node.trojan_port
    ));
    rules.push(format!(
        "sudo ufw allow {}/udp comment 'Hysteria2'",
        node.hysteria2_port
    ));
    rules.push(format!(
        "sudo ufw allow {}/tcp comment 'Naive'",
        node.naive_port
    ));
    if let Some(sp) = node.snell_port {
        rules.push(format!("sudo ufw allow {sp}/tcp comment 'Snell'"));
    }
    if let Some(ref range) = node.hysteria2_port_range {
        rules.push(format!(
            "sudo ufw allow {range}/udp comment 'Hysteria2 port hopping'"
        ));
    }

    let nat_snippet = if let Some(ref range) = node.hysteria2_port_range {
        let port = node.hysteria2_port;
        format!(
            "for rfile in /etc/ufw/before.rules /etc/ufw/before6.rules; do \
               if sudo test -f \"$rfile\"; then \
                 b_cnt=$(sudo grep -c '^# BEGIN sbm-hy2-nat$' \"$rfile\" || true); \
                 e_cnt=$(sudo grep -c '^# END sbm-hy2-nat$' \"$rfile\" || true); \
                 if [ \"$b_cnt\" != \"$e_cnt\" ]; then echo \"unbalanced sbm-hy2-nat markers in $rfile\" >&2; exit 1; fi; \
                 tmp=$(mktemp); \
                 if [ \"$b_cnt\" -gt 0 ]; then \
                   sudo awk '/^# BEGIN sbm-hy2-nat$/{{skip=1;next}} /^# END sbm-hy2-nat$/{{skip=0;next}} !skip{{print}}' \"$rfile\" > \"$tmp.rest\"; \
                 else \
                   sudo cat \"$rfile\" > \"$tmp.rest\"; \
                 fi; \
                 printf '# BEGIN sbm-hy2-nat\\n*nat\\n:PREROUTING ACCEPT [0:0]\\n-A PREROUTING -p udp --dport {range} -j REDIRECT --to-ports {port}\\nCOMMIT\\n# END sbm-hy2-nat\\n\\n' > \"$tmp\"; \
                 cat \"$tmp.rest\" >> \"$tmp\"; \
                 sudo install -o root -g root -m 0640 \"$tmp\" \"$rfile\"; \
                 rm -f \"$tmp\" \"$tmp.rest\"; \
               fi; \
             done"
        )
    } else {
        "for rfile in /etc/ufw/before.rules /etc/ufw/before6.rules; do \
           if sudo test -f \"$rfile\"; then \
             b_cnt=$(sudo grep -c '^# BEGIN sbm-hy2-nat$' \"$rfile\" || true); \
             e_cnt=$(sudo grep -c '^# END sbm-hy2-nat$' \"$rfile\" || true); \
             if [ \"$b_cnt\" != \"$e_cnt\" ]; then echo \"unbalanced sbm-hy2-nat markers in $rfile\" >&2; exit 1; fi; \
             if [ \"$b_cnt\" -gt 0 ]; then \
               tmp=$(mktemp); \
               sudo awk '/^# BEGIN sbm-hy2-nat$/{skip=1;next} /^# END sbm-hy2-nat$/{skip=0;next} !skip{print}' \"$rfile\" > \"$tmp\"; \
               sudo install -o root -g root -m 0640 \"$tmp\" \"$rfile\"; \
               rm -f \"$tmp\"; \
             fi; \
           fi; \
         done"
            .to_string()
    };

    format!(
        "set -eu; \
         ssh_ports=$( (sudo sshd -T 2>/dev/null | awk '$1==\"port\" {{print $2}}'; printf '%s\\n' \"${{SSH_CONNECTION##* }}\") | awk '/^[0-9]+$/ && !seen[$0]++' ); \
         if [ -z \"$ssh_ports\" ]; then ssh_ports=22; fi; \
         for p in $ssh_ports; do sudo ufw allow \"$p/tcp\" comment 'SSH'; done; \
         {rules}; \
         {nat}; \
         sudo ufw --force enable; \
         sudo ufw reload",
        rules = rules.join("; "),
        nat = nat_snippet,
    )
}

pub fn provision_edge(
    session: &SshSession,
    settings: &ServerSettings,
    id: &str,
    opts: &ProvisionOptions,
) -> Result<(), String> {
    settings.require_explicit_edge_access(id)?;
    let mut cfg = settings.to_edge_runtime_config(id)?;
    cfg.acme.staging |= opts.acme_staging;
    let root = validate_remote_root(&opts.remote_root)?;
    let identity = crate::identity::HostIdentity::new(crate::deploy::DeploymentRole::Edge, id);
    let claimed = identity.verify(session)?;
    require_ubuntu_debian(session)?;
    create_service_user_and_root(session, &root, opts.dry_run)?;
    if !opts.dry_run {
        if !claimed {
            identity.claim(session)?
        }
        session.run_remote(
            "sudo install -d -o sbm -g sbm -m 0700 /var/lib/sing-box-manager/tls",
            None,
        )?;
    }
    ship_initial_config(
        session,
        &serde_yaml_ng::to_string(&cfg).map_err(|e| e.to_string())?,
        &root,
        opts.dry_run,
    )?;
    let cmd = render_edge_ufw_command(&cfg)?;
    if !opts.dry_run {
        session.run_remote(&cmd, None)?;
    }
    Ok(())
}
fn configure_ufw(
    session: &SshSession,
    settings: &ServerSettings,
    dry_run: bool,
) -> Result<(), String> {
    let cmd = render_ufw_command(settings);
    if dry_run {
        eprintln!("[dry-run] ssh {} {cmd}", session.hostname());
        return Ok(());
    }
    session.run_remote(&cmd, None)?;
    Ok(())
}

pub(crate) fn supports_reconcile(session: &SshSession, binary: &str) -> Result<bool, String> {
    let probe = format!(
        r#"set -eu
help=$(sudo -u {SERVICE_USER} {} sync --help)
case "$help" in *--reconcile*) echo supported ;; *) echo legacy ;; esac"#,
        shell_quote(binary)
    );
    let out = session.run_remote(&probe, None)?;
    match out.stdout.trim() {
        "legacy" => Ok(false),
        "supported" => Ok(true),
        _ => Err("invalid reconcile capability response".into()),
    }
}

/// Stop activators before the worker. Missing units are normal on first install or upgrade.
pub(crate) fn drain_sync(session: &SshSession) -> Result<(), String> {
    // A oneshot is 'activating' throughout ExecStart. Do not kill it mid-swap.
    session.run_remote(
        r#"set -eu
for unit in sbm-sync.path sbm-sync.timer sbm-sync.service; do
  state=$(sudo systemctl show --property=LoadState --value "$unit")
  if [ "$state" = not-found ]; then continue; fi
  if [ "$unit" = sbm-sync.service ]; then
    remaining=120
    while :; do
      active=$(sudo systemctl show --property=ActiveState --value "$unit")
      if [ "$active" != activating ]; then break; fi
      if [ "$remaining" -eq 0 ]; then
        echo 'timed out waiting 120s for sbm-sync.service to finish' >&2
        exit 1
      fi
      remaining=$((remaining - 1))
      sleep 1
    done
  fi
  sudo systemctl stop "$unit"
done"#,
        None,
    )?;
    Ok(())
}

/// Install units without activating sync; return the installed binary's capability.
pub fn install_managed_units(
    session: &SshSession,
    settings: &ServerSettings,
    remote_root: &str,
    dry_run: bool,
) -> Result<bool, String> {
    let params = UnitRenderParams::for_deployment(remote_root, &settings.database_path);
    let mut units = render_systemd_units(&params);
    let capable = dry_run || supports_reconcile(session, "/usr/local/bin/sbm")?;
    if capable {
        if !dry_run {
            session.run_remote(
                &format!(
                    "sudo install -d -m 0750 -o root -g {SERVICE_USER} {}",
                    crate::config::DEFAULT_RECONCILE_STATUS_DIR
                ),
                None,
            )?;
        }
        ssh_write_file(
            session,
            "/etc/systemd/system/sbm-sync.timer",
            &units.sync_timer,
            "root:root",
            "0644",
            dry_run,
        )?;
    } else {
        units.sync_service = units.sync_service.replace(" sync --reconcile\n", " sync\n");
        session.run_remote(
            "set -eu; if test -f /etc/systemd/system/sbm-sync.timer; then \
            sudo systemctl disable --now sbm-sync.timer; \
            sudo rm -f /etc/systemd/system/sbm-sync.timer; fi",
            None,
        )?;
    }
    for (name, body) in [
        ("sbm.service", &units.sbm_service),
        ("sbm-sync.path", &units.sync_path),
        ("sbm-sync.service", &units.sync_service),
    ] {
        ssh_write_file(
            session,
            &format!("/etc/systemd/system/{name}"),
            body,
            "root:root",
            "0644",
            dry_run,
        )?;
    }

    let cmd = "set -eu; sudo systemctl daemon-reload; sudo systemctl enable --now sbm.service";
    if dry_run {
        eprintln!("[dry-run] ssh {} {cmd}", session.hostname());
    } else {
        session.run_remote(cmd, None)?;
    }
    Ok(capable)
}

pub fn start_sync_activators(
    session: &SshSession,
    reconcile_capable: bool,
    dry_run: bool,
) -> Result<(), String> {
    let cmd = if reconcile_capable {
        "sudo systemctl enable --now sbm-sync.path sbm-sync.timer"
    } else {
        "sudo systemctl enable --now sbm-sync.path"
    };
    if dry_run {
        eprintln!("[dry-run] ssh {} {cmd}", session.hostname());
        return Ok(());
    }
    session.run_remote(cmd, None)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::ssh::{CmdOutput, CmdRunner};

    struct RecordingRunner {
        capability: &'static str,
        commands: Mutex<Vec<String>>,
    }

    impl CmdRunner for RecordingRunner {
        fn run(
            &self,
            program: &str,
            args: &[String],
            stdin_data: Option<&[u8]>,
        ) -> Result<CmdOutput, String> {
            if args
                .join(" ")
                .contains("mktemp /var/lib/sbm-reconcile/identity.json")
            {
                return Ok(CmdOutput {
                    stdout: String::from_utf8_lossy(stdin_data.unwrap()).into_owned(),
                    ..Default::default()
                });
            }
            let joined = format!("{program} {}", args.join(" "));
            if let Some(data) = stdin_data {
                self.commands
                    .lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(data).into_owned());
            }
            let stdout = if joined.contains("sync --help") {
                if self.capability == "legacy" {
                    "legacy"
                } else {
                    "supported"
                }
                .into()
            } else if joined.contains("test -e /usr/local/bin/sbm") && self.capability == "fresh" {
                "absent".into()
            } else if joined.contains("_runtime-capabilities") {
                if self.capability == "supported" {
                    r#"{"schema_version":1,"runtime_fields":["nodes.note","portal.contact","nodes.quota","quota_sync.interval"]}"#
                        .into()
                } else if self.capability == "v0.15" {
                    r#"{"schema_version":1,"runtime_fields":["nodes.note","portal.contact"]}"#
                        .into()
                } else {
                    return Ok(CmdOutput {
                        exit_code: 2,
                        ..Default::default()
                    });
                }
            } else if joined.contains("then echo installed") && self.capability != "fresh" {
                "installed".into()
            } else if joined.contains(".sbm-migration-in-progress") {
                "CLEAR".into()
            } else if joined.contains("/etc/os-release") {
                "ID=ubuntu\n".to_string()
            } else if joined.contains("then echo PRESENT; else echo ABSENT; fi") {
                "ABSENT\n".to_string()
            } else {
                String::new()
            };
            self.commands.lock().unwrap().push(joined);
            Ok(CmdOutput {
                exit_code: 0,
                stdout,
                stderr: String::new(),
            })
        }
    }

    #[test]
    fn provision_configures_ufw_without_nginx_certbot_or_python() {
        let yaml = r#"
sing_box_version: 1.14.3
portal:
  host: vpn.example.com
  health_host: 127.0.0.1
  health_port: 47071
nodes:
  main:
    host: vpn.example.com
    ip: 198.51.100.1
    trojan_port: 8443
    hysteria2_port: 443
    hysteria2_port_range: 20000:50000
    naive_port: 9443
    snell_port: 10443
    tls:
      enabled: false
"#;
        let settings = ServerSettings::load_from_yaml_str(yaml, "test.yaml", None).unwrap();
        let ufw = render_ufw_command(&settings);
        assert!(ufw.contains("80/tcp comment 'HTTP'"));
        assert!(ufw.contains("443/tcp comment 'HTTPS'"));
        assert!(ufw.contains("443/udp comment 'Hysteria2'"));
        assert!(ufw.contains("10443/tcp comment 'Snell'"));
        assert!(!ufw.contains("10443/udp"));
        assert!(ufw.contains("20000:50000/udp"));
        assert!(ufw.contains("REDIRECT --to-ports 443"));
        assert!(ufw.contains("/etc/ufw/before6.rules"));
        assert!(
            !ufw.contains("PREROUTING.*REDIRECT.*--to-ports"),
            "must never delete unmarked system *nat blocks"
        );

        let mut no_hop = settings.clone();
        no_hop.nodes.get_mut("main").unwrap().hysteria2_port_range = None;
        let ufw_no_hop = render_ufw_command(&no_hop);
        assert!(
            ufw_no_hop.contains("# BEGIN sbm-hy2-nat"),
            "disabling hysteria2_port_range must strip any previously managed sbm-hy2-nat block"
        );
        assert!(!ufw_no_hop.contains("REDIRECT --to-ports"));

        for (field, marker) in [
            ("portal.contact", "private-contact"),
            ("nodes.quota", "billing_day: 7"),
        ] {
            let mut guarded = settings.clone();
            if field == "portal.contact" {
                guarded.portal.contact = Some(marker.into());
            } else {
                guarded.nodes.get_mut("main").unwrap().billing_day = Some(7);
            }
            for capability in ["fresh", "supported", "v0.15", "legacy"] {
                let runner = Arc::new(RecordingRunner {
                    capability,
                    commands: Mutex::default(),
                });
                let session = SshSession::with_runner("vps.example.com", runner.clone()).unwrap();
                let result = provision_remote(&session, &guarded, &ProvisionOptions::default());
                let commands = runner.commands.lock().unwrap().join("\n");
                let allowed = capability == "fresh"
                    || capability == "supported"
                    || (capability == "v0.15" && field == "portal.contact");
                if allowed {
                    result.unwrap();
                    assert!(commands.contains(marker));
                } else {
                    assert!(result.unwrap_err().contains(field));
                    assert!(!commands.contains(marker));
                }
            }
        }

        for capability in ["supported", "legacy"] {
            let runner = Arc::new(RecordingRunner {
                capability,
                commands: Mutex::default(),
            });
            let session = SshSession::with_runner("vps.example.com", runner.clone()).unwrap();
            drain_sync(&session).unwrap();
            let capable =
                install_managed_units(&session, &settings, DEFAULT_REMOTE_ROOT, false).unwrap();
            assert_eq!(capable, capability == "supported");
            let commands = runner.commands.lock().unwrap().join("\n");
            assert!(commands.contains("timed out waiting 120s"));
            assert!(commands.contains("TimeoutStartSec=120s"));
            assert!(commands.ends_with("enable --now sbm.service"));
            assert!(!commands.contains("enable --now sbm-sync"));
            start_sync_activators(&session, capable, false).unwrap();
            let commands = runner.commands.lock().unwrap().join("\n");
            assert!(commands.contains("enable --now sbm-sync.path"));
            assert_eq!(commands.contains("sync --reconcile\nUMask"), capable);
            assert_eq!(commands.contains("OnUnitActiveSec=60s"), capable);
            assert_eq!(
                commands.contains("enable --now sbm-sync.path sbm-sync.timer"),
                capable
            );
            assert_eq!(commands.contains("disable --now sbm-sync.timer"), !capable);
            assert_eq!(commands.contains(" sync\nUMask"), !capable);
        }
        let runner = Arc::new(RecordingRunner {
            capability: "supported",
            commands: Mutex::new(Vec::new()),
        });
        let session = SshSession::with_runner("vps.example.com", runner.clone()).unwrap();
        provision_remote(&session, &settings, &ProvisionOptions::default()).unwrap();

        let cmds = runner.commands.lock().unwrap();
        assert!(
            cmds.last()
                .unwrap()
                .ends_with("enable --now sbm-sync.path sbm-sync.timer")
        );
        let marker = cmds
            .iter()
            .position(|cmd| cmd.contains(".sbm-migration-in-progress"))
            .unwrap();
        assert!(
            cmds[..=marker]
                .iter()
                .all(|cmd| !cmd.contains("enable --now sbm-sync"))
        );
        assert!(
            cmds.iter()
                .all(|c| !c.contains("nginx") && !c.contains("certbot") && !c.contains("python")),
            "provisioning must not install or reference nginx, certbot, or python"
        );
    }
}
