//! Edge deployment never builds a release, copies a client payload or opens a database.
use super::*;
use crate::{
    edge::remote,
    identity::HostIdentity,
    provision::{provision_edge, ssh_write_file},
    rollback::list_remote_generations,
    systemd::render_edge_systemd_units,
};

pub fn deploy_edge(
    edge: &SshSession,
    portal: &SshSession,
    s: &ServerSettings,
    id: &str,
    opts: &DeployOptions,
    from_release: Option<&str>,
) -> Result<DeployResult, String> {
    s.require_explicit_edge_access(id)?;
    let mut cfg = s.to_edge_runtime_config(id)?;
    cfg.acme.staging |= opts.acme_staging;
    let root = validate_remote_root(&opts.remote_root)?;
    let local = resolve_under_root(&opts.project_root, &s.releases_root);
    let name = match opts.release.as_deref() {
        Some(v) => normalize_release_dir_arg(v)?,
        None => resolve_latest_release_dir_name(&local)?
            .ok_or("deploy Portal first; no verified local release")?,
    };
    let release = local.join(&name);
    let store = local.join(STORE_DIR_NAME);
    let manifest = verify_local_release_artifacts(&name, &release, &store)?;
    if let Some(tag) = from_release
        && tag != "latest"
        && manifest
            .sbm_version
            .as_deref()
            .map(|v| v.trim_start_matches('v'))
            != Some(tag.trim_start_matches('v'))
    {
        return Err("requested --from-release does not match local latest; deploy Portal with this tag first".into());
    }
    if manifest.upstream_version != cfg.sing_box_version {
        return Err("verified release sing-box version differs from runtime".into());
    }
    let payloads = manifest
        .server_members
        .iter()
        .filter(|m| release.join(SERVER_DIR_NAME).join(&m.arcname).is_symlink())
        .map(|m| m.sha256.clone())
        .collect::<Vec<_>>();
    if payloads
        .iter()
        .any(|h| !manifest.payload_digests.contains(h))
    {
        return Err("undeclared server payload".into());
    }
    let identity = HostIdentity::new(DeploymentRole::Edge, id);
    let claimed = identity.verify(edge)?;
    HostIdentity::new(DeploymentRole::Portal, s.portal_node_id()).verify(portal)?;
    if remote::digest(portal, id)?.node_spec_digest != cfg.node_spec_digest() {
        return Err("node_spec_digest mismatch; deploy Portal first".into());
    }
    if opts.bootstrap {
        provision_edge(
            edge,
            s,
            id,
            &ProvisionOptions {
                remote_root: root.clone(),
                dry_run: opts.dry_run,
                acme_staging: opts.acme_staging,
            },
        )?;
    } else if !claimed && !opts.dry_run {
        identity.claim(edge)?
    }
    let inventory = list_remote_generations(edge, &root)?;
    if inventory.generations.iter().any(|g| {
        g.active
            && (g.role != DeploymentRole::Edge || g.node_id.as_deref().is_some_and(|n| n != id))
    }) {
        return Err("refusing incompatible active generation".into());
    }
    let sequence = inventory
        .generations
        .iter()
        .map(|g| g.sequence)
        .max()
        .unwrap_or(0)
        .checked_add(1)
        .ok_or("generation exhausted")?;
    let generation_id = format_generation_id(sequence);
    let meta = DeploymentGenerationMeta {
        role: DeploymentRole::Edge,
        node_id: Some(id.into()),
        generation_id: generation_id.clone(),
        sequence,
        release_dir_name: name.clone(),
        sbm_version: manifest.sbm_version.clone(),
        upstream_version: manifest.upstream_version.clone(),
        deployed_at: Utc::now().to_rfc3339(),
        previous_generation: inventory.current_generation,
    };
    let result = DeployResult {
        hostname: edge.hostname().into(),
        remote_root: root.clone(),
        generation_id: generation_id.clone(),
        release_dir_name: name.clone(),
        release_id: manifest.release_id,
        dry_run: opts.dry_run,
    };
    if opts.dry_run {
        return Ok(result);
    }
    let deps = format!("{root}/deployments");
    let releases = format!("{root}/releases");
    let payload = format!("{releases}/{STORE_DIR_NAME}/{PAYLOAD_DIR_NAME}");
    let remote_release = format!("{releases}/{name}");
    let rsync = remote_preflight(edge, &root, &releases, &payload, &deps, false)?;
    sync_referenced_payloads_and_release_dir(
        edge,
        &store,
        &release,
        &payloads,
        true,
        &payload,
        &remote_release,
        false,
        rsync.as_deref(),
    )?;
    edge.run_remote(
        &format!(
            "sudo chown -Rh root:sbm {r} && sudo chmod -R u+rwX,g+rX,g-w,o-rwx {r}",
            r = shell_quote(&releases)
        ),
        None,
    )?;
    let yaml = serde_yaml_ng::to_string(&cfg).map_err(|e| e.to_string())?;

    EdgeCutover {
        edge,
        portal,
        root: &root,
        generation_id: &generation_id,
        remote_release: &remote_release,
        cfg: &cfg,
        yaml: &yaml,
    }
    .run(CutoverSource::Deploy(&meta))?;
    Ok(result)
}

// Only a freshly staged generation belongs to this transaction. A retained
// rollback target must survive even when the apply fails.
pub(crate) enum CutoverSource<'a> {
    Deploy(&'a DeploymentGenerationMeta),
    RollbackFrom(&'a str),
}

pub(crate) struct EdgeCutover<'a> {
    pub edge: &'a SshSession,
    pub portal: &'a SshSession,
    pub root: &'a str,
    pub generation_id: &'a str,
    pub remote_release: &'a str,
    pub cfg: &'a crate::edge::EdgeRuntimeConfig,
    pub yaml: &'a str,
}
impl EdgeCutover<'_> {
    pub(crate) fn run(self, source: CutoverSource<'_>) -> Result<(), String> {
        let rollback_from = match source {
            CutoverSource::Deploy(_) => None,
            CutoverSource::RollbackFrom(id) => Some(id),
        };
        let Self {
            edge,
            portal,
            root,
            generation_id,
            remote_release,
            cfg,
            yaml,
        } = self;
        let id = &cfg.node_id;
        let runtime = format!("{root}/config/inventory/runtime.yaml");
        let transaction = |script: &str| {
            edge.run_remote(
                &format!(
                    "sudo -n sh -eu -c {} -- {} {} {}",
                    shell_quote(script),
                    shell_quote(root),
                    shell_quote(generation_id),
                    shell_quote(rollback_from.unwrap_or_default())
                ),
                None,
            )
        };
        transaction(
            r#"cd "$1"
b=deployments/.edge-cutover
mkdir -m 0700 deployments/.edge-cutover
if test -n "$3"; then
 if test "$(readlink deployments/current || true)" != "$3" || ! test -d "deployments/$2"; then rmdir "$b"; exit 1; fi
 printf '%s' "$3" > "$b/rollback"
elif test -e "deployments/$2" || test -L "deployments/$2"; then rmdir "$b"; exit 1
fi
printf '%s' "$2" > "$b/owner""#,
        )?;
        let apply = (|| -> Result<(), String> {
            if let CutoverSource::Deploy(meta) = source {
                stage_deployment_generation(
                    edge,
                    &format!("{root}/deployments"),
                    yaml,
                    meta,
                    false,
                )?;
            }
            transaction(BACKUP)?;
            install_sbm_binary_for_cutover(edge, remote_release, false)?;
            ssh_write_file(edge, &runtime, yaml, "root:sbm", "0640", false)?;
            for (unit, body) in render_edge_systemd_units(&runtime) {
                ssh_write_file(
                    edge,
                    &format!("/etc/systemd/system/{unit}"),
                    &body,
                    "root:root",
                    "0644",
                    false,
                )?;
            }
            edge.run_remote("sudo systemctl daemon-reload", None)?;
            let plan = cfg.listen_plan()?;
            edge.run_remote(
                "sudo install -d -o sbm -g sbm -m 0700 /var/lib/sing-box-manager/tls",
                None,
            )?;
            if plan.http_port.is_some() || plan.alpn_port.is_some() {
                edge.run_remote("sudo systemctl start sbm-tls.service", None)?;
            }
            // Root publishes the generation and starts the timer only inside the verified install callback.
            remote::push_inner(
                portal,
                edge,
                id,
                root,
                Some(&format!("{remote_release}/server")),
                true,
                rollback_from.map(|_| cfg),
            )
            .map(|_| ())
        })();
        if let Err(error) = apply {
            transaction(RESTORE).map_err(|e| format!("{error}; automatic rollback failed: {e}; check dataplane, old access may still be valid"))?;
            let status = if error.contains("automatic rollback ALSO failed") {
                "restored previous deployment files, but dataplane rollback failed"
            } else if error.contains("old access may still be valid") {
                "restored previous deployment"
            } else {
                "restored previous deployment; old access may still be valid"
            };
            return Err(format!("{error}; {status}"));
        }
        transaction(
            r#"cd "$1"
if test "$(cat deployments/.edge-cutover/owner 2>/dev/null || true)" = "$2"; then
 rm -rf -- deployments/.edge-cutover
fi"#,
        )
        .map_err(|_| "edge committed but cutover cleanup failed")?;
        Ok(())
    }
}

// The transaction owns only these files. Config, binary and sysctl rollback are owned
// by install_dataplane under .sync.lock; never restore a historical roster or receipt.
const BACKUP: &str = r#"
cd "$1"
b=deployments/.edge-cutover
test "$(readlink deployments/current || true)" != "$2"
for f in /usr/local/bin/sbm config/inventory/runtime.yaml /etc/systemd/system/sing-box.service /etc/systemd/system/sbm-tls.service /etc/systemd/system/sbm-tls.timer deployments/current deployments/previous releases/current; do
 if test -e "$f" || test -L "$f"; then cp -a --parents "$f" "$b"; fi
done
if systemctl is-active --quiet sbm-tls.timer; then touch "$b/active"; fi
if systemctl is-enabled --quiet sbm-tls.timer; then touch "$b/enabled"; fi
touch "$b/ready"
if test -f /etc/systemd/system/sbm-tls.timer; then systemctl stop sbm-tls.timer; fi
if test -f /etc/systemd/system/sbm-tls.service; then
 # Let a oneshot finish its atomic certificate/key writes instead of killing it.
 for attempt in $(seq 1 180); do
  state=$(systemctl show -p ActiveState --value sbm-tls.service)
  case "$state" in inactive|failed) break ;; esac
  test "$attempt" -lt 180 || exit 1
  sleep 1
 done
fi
printf '%s' "$2" > "$b/target"
"#;
const RESTORE: &str = r#"
cd "$1"
b=deployments/.edge-cutover
test "$(cat "$b/owner")" = "$2"
if test -f "$b/ready"; then
 if test -f /etc/systemd/system/sbm-tls.timer; then systemctl disable --now sbm-tls.timer; fi
 for f in /usr/local/bin/sbm config/inventory/runtime.yaml /etc/systemd/system/sing-box.service /etc/systemd/system/sbm-tls.service /etc/systemd/system/sbm-tls.timer deployments/current deployments/previous releases/current; do
  if test -e "$b/$f" || test -L "$b/$f"; then cp -aT --remove-destination "$b/$f" "$f"; else rm -f "$f"; fi
 done
 systemctl daemon-reload
 if test -f "$b/enabled"; then systemctl enable sbm-tls.timer; fi
 if test -f "$b/active"; then systemctl start sbm-tls.timer; fi
fi
test "$(readlink deployments/current || true)" != "$2"
if test -z "$3"; then rm -rf -- "deployments/$2"; fi
rm -rf -- "$b"
"#;
