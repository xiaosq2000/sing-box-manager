//! Idempotent Ubuntu/Debian VPS bootstrap (`sbm provision` and `sbm deploy --bootstrap`),
//! hardened systemd unit installation, UFW + Hysteria2 NAT configuration, and zero-Python
//! Nginx reverse-proxy & `/sub/[token]` log-redaction setup.

use crate::config::{SERVICE_USER, ServerSettings};
use crate::ssh::{SshSession, shell_quote};
use crate::systemd::{LEGACY_V1_UNITS, UnitRenderParams, render_systemd_units};

pub const DEFAULT_REMOTE_ROOT: &str = "/opt/sing-box-manager";
pub const NGINX_SITE_PATH: &str = "/etc/nginx/sites-available/sing-box-manager.conf";
pub const NGINX_ENABLED_PATH: &str = "/etc/nginx/sites-enabled/sing-box-manager.conf";
pub const NGINX_LOG_CONF_PATH: &str = "/etc/nginx/conf.d/sing-box-manager-log.conf";

/// Options for [`provision_remote`].
#[derive(Debug, Clone)]
pub struct ProvisionOptions {
    pub remote_root: String,
    pub certbot_email: Option<String>,
    pub dry_run: bool,
}

impl Default for ProvisionOptions {
    fn default() -> Self {
        Self {
            remote_root: DEFAULT_REMOTE_ROOT.to_string(),
            certbot_email: None,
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
    let remote_root = validate_remote_root(&opts.remote_root)?;
    if settings.control_plane.port < 1024 {
        return Err(format!(
            "control_plane.port must be 1024..=65535 for VPS provisioning (got {})",
            settings.control_plane.port
        ));
    }

    // 1. Require Ubuntu/Debian (runs even on --dry-run).
    require_ubuntu_debian(session)?;

    // 2. Create `sbm` system user and root:sbm 0750 deploy root.
    create_service_user_and_root(session, &remote_root, opts.dry_run)?;

    // 3. Install nginx + certbot packages.
    install_apt_packages(session, opts.dry_run)?;

    // 4. Ship initial derived runtime.yaml (write-once if absent; strips client_signing_key).
    ship_initial_config(session, settings, &remote_root, opts.dry_run)?;

    // 5. Configure UFW + optional Hysteria2 port-hopping NAT redirect in one batched SSH call.
    configure_ufw(session, settings, opts.dry_run)?;

    // 6. Install Nginx reverse-proxy site (blocking /health/ publicly) and reload.
    install_nginx_site(session, settings, opts.dry_run)?;

    // 7. Issue/refresh Let's Encrypt TLS certificate via certbot --nginx.
    run_certbot(
        session,
        &settings.deployment.host,
        opts.certbot_email.as_deref(),
        opts.dry_run,
    )?;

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
        println!("[dry-run] write remote {remote_path} ({owner} {mode})");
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
        println!("[dry-run] ssh {} {cmd}", session.hostname());
        return Ok(());
    }
    session.run_remote(&cmd, None)?;
    Ok(())
}

fn install_apt_packages(session: &SshSession, dry_run: bool) -> Result<(), String> {
    let cmd = "sudo DEBIAN_FRONTEND=noninteractive apt-get update -qq && \
               sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq nginx certbot python3-certbot-nginx";
    if dry_run {
        println!("[dry-run] ssh {} {cmd}", session.hostname());
        return Ok(());
    }
    session.run_remote(cmd, None)?;
    Ok(())
}

fn ship_initial_config(
    session: &SshSession,
    settings: &ServerSettings,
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
        println!("[dry-run] ssh {} {prep_cmd}", session.hostname());
        println!("[dry-run] write initial runtime.yaml to {runtime_path} if absent");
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
    let yaml = settings.derive_remote_runtime_yaml(None)?;
    ssh_write_file(
        session,
        &runtime_path,
        &yaml,
        &format!("root:{SERVICE_USER}"),
        "0640",
        false,
    )
}

/// Build the single batched UFW + optional Hysteria2 NAT redirect shell command.
pub fn render_ufw_command(settings: &ServerSettings) -> String {
    let mut rules = vec![
        "sudo ufw allow 80/tcp comment 'HTTP'".to_string(),
        "sudo ufw allow 443/tcp comment 'HTTPS'".to_string(),
        format!(
            "sudo ufw allow {}/tcp comment 'Trojan'",
            settings.deployment.trojan_port
        ),
        format!(
            "sudo ufw allow {}/udp comment 'Hysteria2'",
            settings.deployment.hysteria2_port
        ),
        format!(
            "sudo ufw allow {}/tcp comment 'Naive'",
            settings.deployment.naive_port
        ),
    ];
    if let Some(sp) = settings.deployment.snell_port {
        rules.push(format!("sudo ufw allow {sp}/tcp comment 'Snell'"));
    }
    if let Some(ref range) = settings.deployment.hysteria2_port_range {
        rules.push(format!(
            "sudo ufw allow {range}/udp comment 'Hysteria2 port hopping'"
        ));
    }

    let nat_snippet = if let Some(ref range) = settings.deployment.hysteria2_port_range {
        let port = settings.deployment.hysteria2_port;
        format!(
            "for rfile in /etc/ufw/before.rules /etc/ufw/before6.rules; do \
               if [ -f \"$rfile\" ]; then \
                 tmp=$(mktemp); \
                 if sudo grep -q '^# BEGIN sbm-hy2-nat$' \"$rfile\"; then \
                   sudo awk '/^# BEGIN sbm-hy2-nat$/{{skip=1;next}} /^# END sbm-hy2-nat$/{{skip=0;next}} !skip{{print}}' \"$rfile\" > \"$tmp.rest\"; \
                 elif sudo grep -q 'PREROUTING.*REDIRECT.*--to-ports' \"$rfile\"; then \
                   sudo awk '/^\\*nat$/{{nat=1}} nat && /^COMMIT$/{{nat=0;next}} !nat{{print}}' \"$rfile\" > \"$tmp.rest\"; \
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
        "true".to_string()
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

fn configure_ufw(
    session: &SshSession,
    settings: &ServerSettings,
    dry_run: bool,
) -> Result<(), String> {
    let cmd = render_ufw_command(settings);
    if dry_run {
        println!("[dry-run] ssh {} {cmd}", session.hostname());
        return Ok(());
    }
    session.run_remote(&cmd, None)?;
    Ok(())
}

/// Render the initial HTTP Nginx reverse-proxy vhost (Certbot subsequently adds TLS blocks).
pub fn render_nginx_site(settings: &ServerSettings) -> String {
    let url_host = loopback_url_host(&settings.control_plane.host);
    let port = settings.control_plane.port;
    let domain = &settings.deployment.host;
    format!(
        r#"server {{
    listen 80;
    listen [::]:80;
    server_name {domain};

    location = /health/ {{
        return 404;
    }}

    location / {{
        proxy_pass http://{url_host}:{port};
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_buffering off;
    }}
}}
"#
    )
}

fn install_nginx_site(
    session: &SshSession,
    settings: &ServerSettings,
    dry_run: bool,
) -> Result<(), String> {
    if !dry_run {
        let probe = session.run_remote(
            &format!(
                "if sudo test -f {site}; then echo PRESENT; else echo ABSENT; fi",
                site = shell_quote(NGINX_SITE_PATH)
            ),
            None,
        )?;
        match probe.stdout.trim() {
            "PRESENT" => {
                // Preserve an existing Certbot-managed HTTPS site on re-bootstrap; only ensure enabled & port sync.
                let link_cmd = format!(
                    "sudo ln -sfn {src} {dst}",
                    src = shell_quote(NGINX_SITE_PATH),
                    dst = shell_quote(NGINX_ENABLED_PATH),
                );
                session.run_remote(&link_cmd, None)?;
                return update_nginx_upstream_port(session, settings, false);
            }
            "ABSENT" => {}
            other => {
                return Err(format!(
                    "unexpected nginx site probe response on {}: {other:?}",
                    session.hostname()
                ));
            }
        }
    }

    let site = render_nginx_site(settings);
    ssh_write_file(
        session,
        NGINX_SITE_PATH,
        &site,
        "root:root",
        "0644",
        dry_run,
    )?;
    let cmd = format!(
        "sudo ln -sfn {src} {dst} && sudo nginx -t && sudo systemctl reload nginx",
        src = shell_quote(NGINX_SITE_PATH),
        dst = shell_quote(NGINX_ENABLED_PATH),
    );
    if dry_run {
        println!("[dry-run] ssh {} {cmd}", session.hostname());
        return Ok(());
    }
    session.run_remote(&cmd, None)?;
    Ok(())
}

fn run_certbot(
    session: &SshSession,
    domain: &str,
    email: Option<&str>,
    dry_run: bool,
) -> Result<(), String> {
    let email_flag = match email.map(str::trim).filter(|s| !s.is_empty()) {
        Some(addr) => format!("--email {}", shell_quote(addr)),
        None => "--register-unsafely-without-email".to_string(),
    };
    let cmd = format!(
        "sudo certbot --nginx -d {dom} --non-interactive --agree-tos {email_flag}",
        dom = shell_quote(domain),
    );
    if dry_run {
        println!("[dry-run] ssh {} {cmd}", session.hostname());
        return Ok(());
    }
    session.run_remote(&cmd, None)?;
    Ok(())
}

/// Install all 5 managed systemd units (`sbm.service`, `sbm-sync.{path,service}`,
/// `certbot-renew.{service,timer}`), retire all 6 legacy 1.x units, reload systemd,
/// and enable the active units.
pub fn install_managed_units(
    session: &SshSession,
    settings: &ServerSettings,
    remote_root: &str,
    dry_run: bool,
) -> Result<(), String> {
    let params = UnitRenderParams::for_deployment(remote_root, &settings.database_path);
    let units = render_systemd_units(&params);
    for (name, body) in [
        ("sbm.service", &units.sbm_service),
        ("sbm-sync.path", &units.sync_path),
        ("sbm-sync.service", &units.sync_service),
        ("certbot-renew.service", &units.certbot_renew_service),
        ("certbot-renew.timer", &units.certbot_renew_timer),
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

    let legacy_list = LEGACY_V1_UNITS
        .iter()
        .map(|u| shell_quote(u))
        .collect::<Vec<_>>()
        .join(" ");
    let cmd = format!(
        "set -eu; \
         for u in {legacy_list}; do \
           sudo systemctl disable --now \"$u\" >/dev/null 2>&1 || true; \
         done; \
         sudo systemctl daemon-reload; \
         sudo systemctl enable --now sbm.service sbm-sync.path certbot-renew.timer"
    );
    if dry_run {
        println!("[dry-run] ssh {} {cmd}", session.hostname());
        return Ok(());
    }
    session.run_remote(&cmd, None)?;
    Ok(())
}

/// Update loopback `proxy_pass http://<host>:<port>;` in the Nginx site config in place
/// (preserving Certbot TLS blocks) with atomic backup/rollback and zero remote Python.
pub fn update_nginx_upstream_port(
    session: &SshSession,
    settings: &ServerSettings,
    dry_run: bool,
) -> Result<(), String> {
    let url_host = loopback_url_host(&settings.control_plane.host);
    let port = settings.control_plane.port;
    let site_q = shell_quote(NGINX_SITE_PATH);
    let replacement = format!("proxy_pass http://{url_host}:{port};");
    let repl_q = shell_quote(&replacement);
    let cmd = format!(
        "set -eu; \
         if ! sudo test -f {site_q}; then echo 'missing nginx site config' >&2; exit 1; fi; \
         bak=$(mktemp -d); \
         trap 'rm -rf \"$bak\"' EXIT; \
         sudo cp -p {site_q} \"$bak/site.conf\"; \
         sudo sed -E 's#proxy_pass[[:space:]]+http://(127\\.[0-9]+\\.[0-9]+\\.[0-9]+|localhost|\\[::1\\]):[0-9]+;#{repl}#g' \"$bak/site.conf\" > \"$bak/site.new\"; \
         if ! grep -Fq {repl_q} \"$bak/site.new\"; then \
           echo 'nginx site config has no managed loopback proxy_pass directive' >&2; \
           exit 1; \
         fi; \
         if ! cmp -s \"$bak/site.conf\" \"$bak/site.new\"; then \
           sudo install -o root -g root -m 0644 \"$bak/site.new\" {site_q}; \
           if ! (sudo nginx -t && sudo systemctl reload nginx); then \
             sudo cp -p \"$bak/site.conf\" {site_q}; \
             sudo systemctl reload nginx >/dev/null 2>&1 || true; \
             exit 1; \
           fi; \
         fi",
        repl = replacement,
    );
    if dry_run {
        println!("[dry-run] ssh {} {cmd}", session.hostname());
        return Ok(());
    }
    session.run_remote(&cmd, None)?;
    Ok(())
}

/// Render `/etc/nginx/conf.d/sing-box-manager-log.conf` redacting `/sub/<token>` -> `/sub/[token]`.
///
/// Uses double-quoted regex syntax required by Nginx when expressions contain special characters,
/// matching the entire `/sub/` credential segment (including percent-encoded tokens).
pub fn render_nginx_log_redaction_conf() -> &'static str {
    r#"# Managed by sing-box-manager deploy.
map $request_uri $sbm_loggable_request_uri {
    "~^/sub/[^/?]+(?<sbm_after_token>.*)$" "/sub/[token]$sbm_after_token";
    default $request_uri;
}

log_format sbm_redacted '$remote_addr - $remote_user [$time_local] '
    '"$request_method $sbm_loggable_request_uri $server_protocol" '
    '$status $body_bytes_sent "$http_referer" "$http_user_agent"';
"#
}

/// Install Nginx `/sub/[token]` log redaction atomically with backup/restore rollback on `nginx -t` failure.
pub fn install_nginx_log_redaction(session: &SshSession, dry_run: bool) -> Result<(), String> {
    let staged_conf = format!("{NGINX_LOG_CONF_PATH}.new");
    ssh_write_file(
        session,
        &staged_conf,
        render_nginx_log_redaction_conf(),
        "root:root",
        "0644",
        dry_run,
    )?;

    let site_q = shell_quote(NGINX_SITE_PATH);
    let conf_q = shell_quote(NGINX_LOG_CONF_PATH);
    let staged_q = shell_quote(&staged_conf);
    let cmd = format!(
        "set -eu; \
         bak=$(mktemp -d); \
         trap 'rm -rf \"$bak\"' EXIT; \
         had_conf=0; \
         if sudo test -f {conf_q}; then sudo cp -p {conf_q} \"$bak/log.conf\"; had_conf=1; fi; \
         had_site=0; \
         if sudo test -f {site_q}; then \
           sudo cp -p {site_q} \"$bak/site.conf\"; \
           had_site=1; \
           if ! sudo grep -q 'access_log.*sbm_redacted' {site_q}; then \
             sudo sed -E '/server_name[[:space:]]+[^;]+;/a\\    access_log /var/log/nginx/access.log sbm_redacted;' \"$bak/site.conf\" > \"$bak/site.new\"; \
             sudo install -o root -g root -m 0644 \"$bak/site.new\" {site_q}; \
           fi; \
         fi; \
         sudo mv -f {staged_q} {conf_q}; \
         if ! (sudo nginx -t && sudo systemctl reload nginx); then \
           if [ \"$had_conf\" -eq 1 ]; then sudo cp -p \"$bak/log.conf\" {conf_q}; else sudo rm -f {conf_q}; fi; \
           if [ \"$had_site\" -eq 1 ]; then sudo cp -p \"$bak/site.conf\" {site_q}; fi; \
           sudo systemctl reload nginx >/dev/null 2>&1 || true; \
           exit 1; \
         fi"
    );
    if dry_run {
        println!("[dry-run] ssh {} {cmd}", session.hostname());
        return Ok(());
    }
    session.run_remote(&cmd, None)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::ssh::{CmdOutput, CmdRunner};

    struct RecordingRunner {
        commands: Mutex<Vec<String>>,
    }

    impl CmdRunner for RecordingRunner {
        fn run(
            &self,
            program: &str,
            args: &[String],
            _stdin_data: Option<&[u8]>,
        ) -> Result<CmdOutput, String> {
            let joined = format!("{program} {}", args.join(" "));
            let stdout = if joined.contains("/etc/os-release") {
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
    fn provision_configures_ufw_tcp_only_snell_and_hy2_nat_without_python() {
        let yaml = r#"
sing_box_version: 1.14.3
control_plane:
  host: 127.0.0.1
  port: 47071
deployment:
  host: vpn.example.com
  ip: 198.51.100.1
  trojan_port: 8443
  hysteria2_port: 58080
  hysteria2_port_range: 20000:50000
  naive_port: 9443
  snell_port: 10443
  tls:
    enabled: false
snell:
  psk: synthetic-private-snell-psk
"#;
        let settings = ServerSettings::load_from_yaml_str(yaml, "test.yaml", None).unwrap();
        let ufw = render_ufw_command(&settings);
        assert!(ufw.contains("10443/tcp comment 'Snell'"));
        assert!(!ufw.contains("10443/udp"));
        assert!(ufw.contains("20000:50000/udp"));
        assert!(ufw.contains("REDIRECT --to-ports 58080"));
        assert!(ufw.contains("/etc/ufw/before6.rules"));

        let site = render_nginx_site(&settings);
        assert!(site.contains("location = /health/"));
        assert!(site.contains("return 404;"));
        assert!(site.contains("proxy_pass http://127.0.0.1:47071;"));

        let runner = Arc::new(RecordingRunner {
            commands: Mutex::new(Vec::new()),
        });
        let session = SshSession::with_runner("vps.example.com", runner.clone()).unwrap();
        provision_remote(&session, &settings, &ProvisionOptions::default()).unwrap();
        update_nginx_upstream_port(&session, &settings, false).unwrap();
        install_nginx_log_redaction(&session, false).unwrap();

        let recorded = runner.commands.lock().unwrap();
        assert!(recorded.iter().any(|c| c.contains("apt-get install")));
        assert!(recorded.iter().any(|c| c.contains("certbot --nginx")));
        assert!(
            recorded
                .iter()
                .any(|c| c.contains("sing-box-manager-log.conf"))
        );
        assert!(
            recorded.iter().all(|c| !c.contains("python3 -c")),
            "remote provisioning/nginx must not require python3 -c"
        );

        // Verify quoted Nginx map regex (no unquoted `{22}` brace syntax error) and remote-root traversal guards.
        let log_conf = render_nginx_log_redaction_conf();
        assert!(log_conf.contains("\"~^/sub/[^/?]+(?<sbm_after_token>.*)$\""));
        assert!(!log_conf.contains("{22}"));
        assert!(validate_remote_root("/.").is_err());
        assert!(validate_remote_root("/opt/..").is_err());
        assert!(validate_remote_root("/opt/a/../b").is_err());
        assert_eq!(
            validate_remote_root("/opt/sing-box-manager/").unwrap(),
            "/opt/sing-box-manager"
        );
    }
}
