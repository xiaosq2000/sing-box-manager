//! One-click atomic VPS rollback (`sbm rollback [host] [--list] [--to <dep-id|rel-id>]`)
//! backed by sequential immutable deployment generations (`deployments/dep-<seq>/`).
//!
//! Because each deployment generation snapshots `{ release_dir_name, runtime.yaml, meta.json }`
//! under its own `dep-<seq>/` directory, `sbm rollback` atomically reverts BOTH binary upgrades
//! AND config-only deployments!

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::Serialize;

use crate::config::{SERVICE_USER, ServerSettings};
use crate::deploy::{
    BackupKind, CutoverMutations, DEPLOYMENTS_DIR_NAME, DeploymentGenerationMeta, RECOVERY, RESUME,
    RemoteLiveState, apply_and_verify_sing_box, auto_rollback_live_cutover, backup_remote_db,
    flip_active_generation_symlinks, format_generation_id, install_sbm_binary_for_cutover,
    migration_pending, normalize_release_dir_arg, parse_generation_sequence,
    require_matching_schema, resolve_remote_db_path, restart_and_verify_sbm,
    validate_generation_dir_name,
};
use crate::provision::{DEFAULT_REMOTE_ROOT, install_managed_units, validate_remote_root};
use crate::release::{
    MANIFEST_FILENAME, RELEASE_DIR_PREFIX, RELEASE_ID_SHORT_LEN, ReleaseManifest, SERVER_DIR_NAME,
    SERVER_SBM_FILENAME, validate_release_dir_name,
};
use crate::ssh::{SshSession, shell_quote};

/// Options controlling [`rollback_remote`].
#[derive(Debug, Clone)]
pub struct RollbackOptions {
    pub remote_root: String,
    /// Optional explicit rollback target (`dep-<seq>`, bare `<seq>`, `rel-<12hex>`, or `<12hex>`).
    /// When `None`, rolls back to `deployments/previous` (or the newest ready prior generation).
    pub target: Option<String>,
    pub dry_run: bool,
}

impl Default for RollbackOptions {
    fn default() -> Self {
        Self {
            remote_root: DEFAULT_REMOTE_ROOT.to_string(),
            target: None,
            dry_run: false,
        }
    }
}

/// One retained deployment generation discovered on the VPS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RemoteGenerationEntry {
    pub role: crate::deploy::DeploymentRole,
    pub node_id: Option<String>,
    pub generation_id: String,
    pub sequence: u64,
    pub release_dir_name: String,
    pub active: bool,
    pub is_previous: bool,
    pub has_runtime_yaml: bool,
    pub has_manifest: bool,
    pub has_sbm: bool,
    pub has_sing_box: bool,
    pub rollback_ready: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sbm_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upstream_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deployed_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_generation: Option<String>,
}

/// Complete retained generation inventory on the VPS (`sbm rollback --list`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RemoteGenerationInventory {
    pub hostname: String,
    pub remote_root: String,
    pub current_generation: Option<String>,
    pub previous_generation: Option<String>,
    pub current_release: Option<String>,
    pub generations: Vec<RemoteGenerationEntry>,
}

/// Summary returned by [`rollback_remote`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RollbackResult {
    pub hostname: String,
    pub remote_root: String,
    pub from_generation: Option<String>,
    pub to_generation: String,
    pub from_release: Option<String>,
    pub to_release: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sbm_version: Option<String>,
    pub dry_run: bool,
}

/// Parsed explicit `--to` / `--release` rollback selector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RollbackSelector {
    Generation(String),
    Release(String),
}

/// Parse a user-supplied rollback selector (`dep-000001`, `1`, `rel-0123456789ab`, or `0123456789ab`).
pub fn parse_rollback_selector(raw: &str) -> Result<RollbackSelector, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("rollback target must not be empty".to_string());
    }
    if let Some(seq) = parse_generation_sequence(trimmed) {
        return Ok(RollbackSelector::Generation(format_generation_id(seq)));
    }
    if trimmed.bytes().all(|b| b.is_ascii_digit()) && trimmed.len() < 12 {
        let seq = trimmed
            .parse::<u64>()
            .map_err(|_| format!("invalid generation sequence: {trimmed:?}"))?;
        if seq == 0 {
            return Err("generation sequence must be >= 1".to_string());
        }
        return Ok(RollbackSelector::Generation(format_generation_id(seq)));
    }
    let rel = normalize_release_dir_arg(trimmed)?;
    Ok(RollbackSelector::Release(rel))
}

/// Inspect retained deployment generations and their referenced releases on the remote VPS.
pub fn list_remote_generations(
    session: &SshSession,
    remote_root_raw: &str,
) -> Result<RemoteGenerationInventory, String> {
    let remote_root = validate_remote_root(remote_root_raw)?;
    let releases_root = format!("{remote_root}/releases");
    let deps_root = format!("{remote_root}/{DEPLOYMENTS_DIR_NAME}");
    let cur_gen_link = format!("{deps_root}/current");
    let prev_gen_link = format!("{deps_root}/previous");
    let cur_rel_link = format!("{releases_root}/current");

    let inner_script = format!(
        "set -eu; \
         cur_gen=''; if test -L {cur_gen}; then cur_gen=$(basename \"$(readlink {cur_gen})\"); fi; \
         prev_gen=''; if test -L {prev_gen}; then prev_gen=$(basename \"$(readlink {prev_gen})\"); fi; \
         cur_rel=''; if test -L {cur_rel}; then cur_rel=$(basename \"$(readlink {cur_rel})\"); fi; \
         printf 'CURRENT_GEN=%s\\nPREVIOUS_GEN=%s\\nCURRENT_REL=%s\\n' \"$cur_gen\" \"$prev_gen\" \"$cur_rel\"; \
         if ! test -d {deps}; then exit 0; fi; \
         for g in {deps}/dep-*; do \
           if ! test -d \"$g\" || test -L \"$g\"; then continue; fi; \
           gname=$(basename \"$g\"); \
           if ! test -f \"$g/meta.json\"; then continue; fi; \
           hrt=0; if test -f \"$g/runtime.yaml\"; then hrt=1; fi; \
           mb64=$(cat \"$g/meta.json\" | base64 | tr -d '\\n'); \
           printf 'GEN\\t%s\\t%s\\t%s\\n' \"$gname\" \"$hrt\" \"$mb64\"; \
         done; \
         if test -d {rroot}; then \
           for d in {rroot}/rel-*; do \
             if ! test -d \"$d\" || test -L \"$d\"; then continue; fi; \
             rname=$(basename \"$d\"); \
             hm=0; if test -f \"$d/{mf}\"; then hm=1; fi; \
             hsbm=0; if test -f \"$d/{srv}/{sbm}\"; then hsbm=1; fi; \
             hsb=0; if test -f \"$d/{srv}/sing-box\"; then hsb=1; fi; \
             printf 'REL\\t%s\\t%s\\t%s\\t%s\\n' \"$rname\" \"$hm\" \"$hsbm\" \"$hsb\"; \
           done; \
         fi",
        cur_gen = shell_quote(&cur_gen_link),
        prev_gen = shell_quote(&prev_gen_link),
        cur_rel = shell_quote(&cur_rel_link),
        deps = shell_quote(&deps_root),
        rroot = shell_quote(&releases_root),
        mf = MANIFEST_FILENAME,
        srv = SERVER_DIR_NAME,
        sbm = SERVER_SBM_FILENAME,
    );
    let cmd = format!("sudo sh -eu -c {}", shell_quote(&inner_script));
    let out = session.run_remote(&cmd, None)?;
    let mut inventory = parse_remote_generations(session.hostname(), &remote_root, &out.stdout)?;
    let db = if inventory
        .generations
        .iter()
        .any(|g| g.rollback_ready && g.role == crate::deploy::DeploymentRole::Portal)
    {
        let raw = read_remote_required_file(
            session,
            &format!("{remote_root}/config/inventory/runtime.yaml"),
        )?;
        let live = ServerSettings::load_existing_remote_yaml_str(&raw, "remote:runtime.yaml")?;
        Some(resolve_remote_db_path(&live, &remote_root))
    } else {
        None
    };
    let mut checked = std::collections::HashMap::new();
    for g in inventory
        .generations
        .iter_mut()
        .filter(|g| g.rollback_ready)
    {
        let portal = g.role == crate::deploy::DeploymentRole::Portal;
        g.rollback_ready = *checked
            .entry((g.release_dir_name.clone(), portal))
            .or_insert_with(|| {
                let dir = format!("{releases_root}/{}", g.release_dir_name);
                verify_remote_target_release_integrity(session, &dir, &g.release_dir_name).is_ok()
                    && (!portal
                        || db
                            .as_deref()
                            .is_some_and(|path| check_rollback_schema(session, &dir, path).is_ok()))
            });
    }
    Ok(inventory)
}

fn parse_remote_generations(
    hostname: &str,
    remote_root: &str,
    stdout: &str,
) -> Result<RemoteGenerationInventory, String> {
    let mut current_generation: Option<String> = None;
    let mut previous_generation: Option<String> = None;
    let mut current_release: Option<String> = None;
    let mut raw_gens: Vec<(String, u64, bool, DeploymentGenerationMeta)> = Vec::new();
    let mut rel_health: std::collections::BTreeMap<String, (bool, bool, bool)> =
        std::collections::BTreeMap::new();

    for line in stdout.lines() {
        if let Some(val) = line.strip_prefix("CURRENT_GEN=") {
            let trimmed = val.trim();
            if validate_generation_dir_name(trimmed).is_ok() {
                current_generation = Some(trimmed.to_string());
            }
        } else if let Some(val) = line.strip_prefix("PREVIOUS_GEN=") {
            let trimmed = val.trim();
            if validate_generation_dir_name(trimmed).is_ok() {
                previous_generation = Some(trimmed.to_string());
            }
        } else if let Some(val) = line.strip_prefix("CURRENT_REL=") {
            let trimmed = val.trim();
            if !trimmed.is_empty() && validate_release_dir_name(trimmed).is_ok() {
                current_release = Some(trimmed.to_string());
            }
        } else if let Some(rest) = line.strip_prefix("GEN\t") {
            let cols: Vec<&str> = rest.split('\t').collect();
            if cols.len() < 3 {
                continue;
            }
            let gname = cols[0].trim();
            let Ok(seq) = validate_generation_dir_name(gname) else {
                continue;
            };
            let has_rt = cols[1].trim() == "1";
            let Ok(bytes) = STANDARD.decode(cols[2].trim()) else {
                continue;
            };
            let Ok(meta) = serde_json::from_slice::<DeploymentGenerationMeta>(&bytes) else {
                continue;
            };
            if meta.generation_id != gname
                || validate_release_dir_name(&meta.release_dir_name).is_err()
            {
                continue;
            }
            raw_gens.push((gname.to_string(), seq, has_rt, meta));
        } else if let Some(rest) = line.strip_prefix("REL\t") {
            let cols: Vec<&str> = rest.split('\t').collect();
            if cols.len() < 4 {
                continue;
            }
            let rname = cols[0].trim();
            if validate_release_dir_name(rname).is_ok() {
                rel_health.insert(
                    rname.to_string(),
                    (
                        cols[1].trim() == "1",
                        cols[2].trim() == "1",
                        cols[3].trim() == "1",
                    ),
                );
            }
        }
    }

    let mut generations: Vec<RemoteGenerationEntry> = raw_gens
        .into_iter()
        .map(|(gname, seq, has_runtime_yaml, meta)| {
            let (has_manifest, has_sbm, has_sing_box) = rel_health
                .get(&meta.release_dir_name)
                .copied()
                .unwrap_or((false, false, false));
            let rollback_ready = has_runtime_yaml && has_manifest && has_sbm && has_sing_box;
            RemoteGenerationEntry {
                role: meta.role,
                node_id: meta.node_id,
                active: current_generation.as_deref() == Some(gname.as_str()),
                is_previous: previous_generation.as_deref() == Some(gname.as_str()),
                generation_id: gname,
                sequence: seq,
                release_dir_name: meta.release_dir_name,
                has_runtime_yaml,
                has_manifest,
                has_sbm,
                has_sing_box,
                rollback_ready,
                sbm_version: meta.sbm_version,
                upstream_version: Some(meta.upstream_version),
                deployed_at: Some(meta.deployed_at),
                previous_generation: meta.previous_generation,
            }
        })
        .collect();

    generations.sort_by_key(|a| std::cmp::Reverse(a.sequence));

    Ok(RemoteGenerationInventory {
        hostname: hostname.to_string(),
        remote_root: remote_root.to_string(),
        current_generation,
        previous_generation,
        current_release,
        generations,
    })
}

/// Select the target generation from `inventory`.
pub fn select_rollback_generation<'a>(
    inventory: &'a RemoteGenerationInventory,
    explicit: Option<&str>,
) -> Result<&'a RemoteGenerationEntry, String> {
    if let Some(raw) = explicit {
        match parse_rollback_selector(raw)? {
            RollbackSelector::Generation(gen_id) => {
                let entry = inventory
                    .generations
                    .iter()
                    .find(|g| g.generation_id == gen_id)
                    .ok_or_else(|| {
                        format!(
                            "generation {gen_id} not found on {} under {}/{DEPLOYMENTS_DIR_NAME}; run `sbm rollback --list`",
                            inventory.hostname, inventory.remote_root
                        )
                    })?;
                if inventory.current_generation.as_deref() == Some(entry.generation_id.as_str()) {
                    return Err(format!(
                        "generation {} is already active on {}",
                        entry.generation_id, inventory.hostname
                    ));
                }
                return Ok(entry);
            }
            RollbackSelector::Release(rel_name) => {
                let entry = inventory
                    .generations
                    .iter()
                    .find(|g| {
                        g.release_dir_name == rel_name
                            && inventory.current_generation.as_deref()
                                != Some(g.generation_id.as_str())
                            && g.rollback_ready
                    })
                    .or_else(|| {
                        inventory
                            .generations
                            .iter()
                            .find(|g| g.release_dir_name == rel_name)
                    })
                    .ok_or_else(|| {
                        format!(
                            "no deployment generation referencing {rel_name} found on {}; run `sbm rollback --list`",
                            inventory.hostname
                        )
                    })?;
                if inventory.current_generation.as_deref() == Some(entry.generation_id.as_str()) {
                    return Err(format!(
                        "generation {} ({rel_name}) is already active on {}",
                        entry.generation_id, inventory.hostname
                    ));
                }
                return Ok(entry);
            }
        }
    }

    // 1. Prefer `deployments/previous` symlink when present, distinct from `current`, and ready.
    if let Some(ref prev_id) = inventory.previous_generation
        && inventory.current_generation.as_deref() != Some(prev_id.as_str())
        && let Some(entry) = inventory
            .generations
            .iter()
            .find(|g| g.generation_id == *prev_id)
    {
        if !entry.rollback_ready {
            return Err(format!(
                "previous generation is incomplete or incompatible; {RECOVERY}"
            ));
        }
        return Ok(entry);
    }

    // 2. Next prefer `previous_generation` recorded in the active generation's `meta.json`.
    if let Some(ref cur_id) = inventory.current_generation
        && let Some(cur_entry) = inventory
            .generations
            .iter()
            .find(|g| g.generation_id == *cur_id)
        && let Some(ref prev_id) = cur_entry.previous_generation
        && prev_id != cur_id
        && let Some(entry) = inventory
            .generations
            .iter()
            .find(|g| g.generation_id == *prev_id)
    {
        return Ok(entry);
    }

    // 3. Fallback: newest rollback-ready generation other than `current_generation`.
    inventory
        .generations
        .iter()
        .find(|g| {
            inventory.current_generation.as_deref() != Some(g.generation_id.as_str())
                && g.rollback_ready
        })
        .ok_or_else(|| {
            format!(
                "no prior rollback-ready deployment generation found on {} under {}/{DEPLOYMENTS_DIR_NAME}; {RECOVERY}",
                inventory.hostname, inventory.remote_root
            )
        })
}

pub(crate) fn verify_portal_runtime_compatibility(
    session: &SshSession,
    binary: &str,
    raw_runtime_yaml: Option<&str>,
    settings: &ServerSettings,
) -> Result<(), String> {
    let mut notes = settings.has_node_notes();
    let mut contact = settings.has_portal_contact();
    // When raw_runtime_yaml is supplied (deploy derived YAML or rollback historical snapshot),
    // derive node-quota and quota_sync capabilities strictly from keys actually written in YAML so
    // rolling back to a historical snapshot never falsely requires newer capabilities, while a
    // snapshot containing an explicit `quota_sync` block (even with `interval: 15m`) still fails
    // closed against binaries with `deny_unknown_fields`.
    let mut quota = raw_runtime_yaml.is_none() && settings.has_node_quota_fields();
    let mut quota_sync_interval =
        raw_runtime_yaml.is_none() && settings.has_custom_quota_sync_interval();
    // Rollback preserves the original keys, even those normalized away by validation.
    if let Some(raw) = raw_runtime_yaml {
        let yaml: serde_yaml_ng::Value = serde_yaml_ng::from_str(raw)
            .map_err(|_| "cannot inspect runtime.yaml for required capabilities")?;
        crate::config::reject_tagged_yaml_keys(&yaml, "runtime.yaml")?;
        contact |= yaml["portal"].get("contact").is_some();
        quota_sync_interval |= yaml.get("quota_sync").is_some();
        if let Some(nodes) = yaml["nodes"].as_mapping() {
            for node in nodes.values() {
                notes |= node.get("note").is_some();
                quota |= [
                    "billing_day",
                    "plan_total",
                    "plan_total_bytes",
                    "privileged_reserve",
                    "protection_source",
                ]
                .iter()
                .any(|key| node.get(*key).is_some());
            }
        }
    }
    if !notes && !contact && !quota && !quota_sync_interval {
        return Ok(());
    }

    #[derive(serde::Deserialize)]
    struct Capabilities {
        schema_version: u32,
        runtime_fields: Vec<String>,
    }
    let command = format!(
        "sudo -n -u sbm {} _runtime-capabilities",
        shell_quote(binary)
    );
    let quota_sync_error = "target sbm lacks confirmed support for quota_sync.interval; upgrade sbm or use default 15m interval";
    let quota_error = "target sbm lacks confirmed support for nodes.quota; upgrade sbm or select a snapshot without node quota fields";
    let note_error = "target sbm cannot read nodes.<id>.note in runtime.yaml";
    let contact_error = "target sbm lacks confirmed support for portal.contact; upgrade sbm or remove portal.contact";
    let out = session.run_remote_raw(&command, None)?;
    if !out.success() {
        if out.exit_code == 2 {
            if quota_sync_interval {
                return Err(quota_sync_error.into());
            }
            if quota {
                return Err(quota_error.into());
            }
            if contact {
                return Err(contact_error.into());
            }
            // v0.13.x and v0.14 support notes but predate the machine-readable probe.
            return supports_node_notes(session, binary)?
                .then_some(())
                .ok_or_else(|| note_error.into());
        }
        let detail = out.stderr.trim();
        return Err(if detail.is_empty() {
            format!(
                "remote sbm _runtime-capabilities probe failed with exit code {}",
                out.exit_code
            )
        } else {
            format!(
                "remote sbm _runtime-capabilities probe failed (exit {}): {detail}",
                out.exit_code
            )
        });
    }
    // Serde also accepts a positional array for a struct; the wire format is an object.
    if !out.stdout.trim_start().starts_with('{') {
        return Err("invalid sbm _runtime-capabilities response".into());
    }
    let caps: Capabilities = serde_json::from_str(&out.stdout)
        .map_err(|_| "invalid sbm _runtime-capabilities response")?;
    if caps.schema_version != 1 {
        return Err("unsupported sbm _runtime-capabilities schema".into());
    }
    if quota_sync_interval
        && !caps
            .runtime_fields
            .iter()
            .any(|field| field == "quota_sync.interval")
    {
        return Err(quota_sync_error.into());
    }
    if quota
        && !caps
            .runtime_fields
            .iter()
            .any(|field| field == "nodes.quota")
    {
        return Err(quota_error.into());
    }
    if contact
        && !caps
            .runtime_fields
            .iter()
            .any(|field| field == "portal.contact")
    {
        return Err(contact_error.into());
    }
    if notes
        && !caps
            .runtime_fields
            .iter()
            .any(|field| field == "nodes.note")
    {
        return Err(note_error.into());
    }
    Ok(())
}

fn supports_node_notes(session: &SshSession, binary: &str) -> Result<bool, String> {
    let out = session.run_remote(
        &format!("sudo -n -u sbm {} check --help", shell_quote(binary)),
        None,
    )?;
    Ok(out
        .stdout
        .split(|c: char| !c.is_alphabetic())
        .any(|word| word == "notes"))
}

fn supports_edge_access(session: &SshSession, binary: &str) -> Result<bool, String> {
    let out = session.run_remote(
        &format!("sudo -n -u sbm {} sync --help", shell_quote(binary)),
        None,
    )?;
    Ok(out.stdout.split_whitespace().any(|s| s == "--node"))
}
fn check_rollback_schema(session: &SshSession, dir: &str, db: &str) -> Result<i64, String> {
    let binary = format!("{dir}/{SERVER_DIR_NAME}/{SERVER_SBM_FILENAME}");
    require_matching_schema(session, db, &binary)
}

fn patch_database_path(raw: &str, db: &str) -> Result<String, String> {
    use serde_yaml_ng::Value;
    let mut value: Value = serde_yaml_ng::from_str(raw).map_err(|_| "invalid snapshot YAML")?;
    value
        .as_mapping_mut()
        .ok_or("expected a snapshot mapping")?
        .insert(
            Value::String("database_path".into()),
            Value::String(db.into()),
        );
    serde_yaml_ng::to_string(&value).map_err(|_| "cannot serialize patched snapshot".into())
}

/// Restore only a retained binary and runtime. Authorization always comes from Portal.
pub fn rollback_edge_remote(
    edge: &SshSession,
    portal: &SshSession,
    s: &ServerSettings,
    id: &str,
    opts: &RollbackOptions,
) -> Result<RollbackResult, String> {
    use crate::{
        deploy::{CutoverSource, DeploymentRole, EdgeCutover},
        edge::{EdgeRuntimeConfig, remote},
    };
    s.require_explicit_edge_access(id)?;
    if id == s.portal_node_id() {
        return Err("expected non-Portal target".into());
    }
    let root = validate_remote_root(&opts.remote_root)?;
    remote::verified_portal(s, portal)?;
    let state = remote::state(edge, id, &root)?;
    let inv = list_remote_generations(edge, &root)?;
    let source = inv
        .current_generation
        .as_deref()
        .ok_or("missing active edge generation")?;
    validate_generation_dir_name(source)?;
    if state.current_generation.as_deref() != Some(source)
        || !inv.generations.iter().any(|g| {
            g.active
                && g.role == DeploymentRole::Edge
                && g.node_id.as_deref().is_none_or(|n| n == id)
        })
    {
        return Err("incompatible active edge generation".into());
    }
    let target = select_rollback_generation(&inv, opts.target.as_deref())?.clone();
    if target.role != DeploymentRole::Edge
        || target.node_id.as_deref().is_some_and(|n| n != id)
        || !target.rollback_ready
    {
        return Err("incomplete or incompatible edge rollback target".into());
    }
    let release = format!("{root}/releases/{}", target.release_dir_name);
    verify_remote_target_release_integrity(edge, &release, &target.release_dir_name)?;
    let yaml = read_remote_required_file(
        edge,
        &format!("{root}/deployments/{}/runtime.yaml", target.generation_id),
    )?;
    let cfg: EdgeRuntimeConfig =
        serde_yaml_ng::from_str(&yaml).map_err(|_| "invalid edge generation runtime")?;
    cfg.validate()?;
    cfg.validate_installed_paths()?;
    if cfg.node_id != id {
        return Err("edge rollback runtime node_id mismatch".into());
    }
    let help = edge.run_remote(
        &format!(
            "sudo -n -u sbm {} _apply-edge --help",
            shell_quote(&format!("{release}/server/sbm"))
        ),
        None,
    )?;
    if !help.stdout.contains("--allow-spec-drift") {
        return Err("target sbm lacks rollback capability --allow-spec-drift".into());
    }
    let live = remote::digest(portal, id).map_err(|e| {
        format!("edge node '{id}' is absent from portal inventory or its node_secrets cannot be verified; refusing to roll back or start with stale authorization: {e}")
    })?;
    if cfg.node.snell_port.is_some() {
        remote::live_roster(portal, id)?.render_for(&cfg, true)?;
    }
    if live.node_spec_digest != cfg.node_spec_digest() {
        eprintln!(
            "WARNING: Edge {id} rollback node_spec_digest differs from Portal; status will show drift until redeployed"
        );
    }
    if !opts.dry_run {
        EdgeCutover {
            edge,
            portal,
            root: &root,
            generation_id: &target.generation_id,
            remote_release: &release,
            cfg: &cfg,
            yaml: &yaml,
        }
        .run(CutoverSource::RollbackFrom(source))?;
    }
    Ok(RollbackResult {
        hostname: edge.hostname().into(),
        remote_root: root,
        from_generation: inv.current_generation,
        to_generation: target.generation_id,
        from_release: inv.current_release,
        to_release: target.release_dir_name,
        sbm_version: target.sbm_version,
        dry_run: opts.dry_run,
    })
}

/// Execute a one-click atomic generation rollback on the remote VPS.
pub fn rollback_remote(
    session: &SshSession,
    opts: &RollbackOptions,
) -> Result<RollbackResult, String> {
    let remote_root = validate_remote_root(&opts.remote_root)?;
    let inventory = list_remote_generations(session, &remote_root)?;
    let target = select_rollback_generation(&inventory, opts.target.as_deref())?.clone();

    if target.role != crate::deploy::DeploymentRole::Portal {
        return Err("edge rollback requires a matching workstation inventory and Portal".into());
    }
    if !target.rollback_ready {
        return Err(format!(
            "generation {} ({}) on {} is incomplete or incompatible (runtime.yaml={}, manifest={}, server/sbm={}, server/sing-box={}); {RECOVERY}",
            target.generation_id,
            target.release_dir_name,
            session.hostname(),
            target.has_runtime_yaml,
            target.has_manifest,
            target.has_sbm,
            target.has_sing_box,
        ));
    }

    let releases_root = format!("{remote_root}/releases");
    let deployments_root = format!("{remote_root}/{DEPLOYMENTS_DIR_NAME}");
    let target_release_dir = format!("{releases_root}/{}", target.release_dir_name);
    let target_gen_dir = format!("{deployments_root}/{}", target.generation_id);

    // 1. Cryptographically verify target release manifest and SHA-256 of `server/sbm` + `server/sing-box`.
    verify_remote_target_release_integrity(session, &target_release_dir, &target.release_dir_name)?;

    // 2. Read live `runtime.yaml` to preserve `database_path` and capture previous settings for recovery.
    let live_runtime_path = format!("{remote_root}/config/inventory/runtime.yaml");
    let live_yaml = read_remote_required_file(session, &live_runtime_path)?;
    let live_settings =
        ServerSettings::load_existing_remote_yaml_str(&live_yaml, "remote:runtime.yaml")?;

    crate::identity::HostIdentity::new(
        crate::deploy::DeploymentRole::Portal,
        live_settings.portal_node_id(),
    )
    .verify(session)?;
    let db_path = resolve_remote_db_path(&live_settings, &remote_root);
    if migration_pending(session, &db_path)? {
        return Err(RESUME.into());
    }
    let schema = check_rollback_schema(session, &target_release_dir, &db_path)?;
    let snap_yaml = read_remote_required_file(session, &format!("{target_gen_dir}/runtime.yaml"))?;
    let merged_runtime_yaml = patch_database_path(&snap_yaml, &db_path)?;
    let target_settings = ServerSettings::load_existing_remote_yaml_str(
        &merged_runtime_yaml,
        "remote:merged-rollback-runtime.yaml",
    )?;
    let target_binary = format!("{target_release_dir}/{SERVER_DIR_NAME}/{SERVER_SBM_FILENAME}");
    if live_settings.portal_node_id() != target_settings.portal_node_id()
        || target
            .node_id
            .as_deref()
            .is_some_and(|id| id != live_settings.portal_node_id())
    {
        return Err("rollback node_id differs from live Portal".into());
    }
    verify_portal_runtime_compatibility(
        session,
        &target_binary,
        Some(&merged_runtime_yaml),
        &target_settings,
    )?;
    if (live_settings.nodes.len() > 1
        || target_settings.nodes.len() > 1
        || target_settings.portal_node().access.is_some())
        && !supports_edge_access(session, &target_binary)?
    {
        return Err("unsafe downgrade: database v4 compatibility does not imply runtime or authorization compatibility. Stop and verify all Edge dataplanes, remove edges and access fields from inventory, deploy the single-node Portal, then roll back to a compatible single-node generation.".into());
    }
    if !crate::provision::supports_reconcile(session, &target_binary)? {
        // Only pre-v4 databases are guaranteed not to contain quota intent.
        let configured = if schema >= 4 {
            let cmd = format!(
                "sudo -u {SERVICE_USER} env SBM_LOCAL=1 /usr/local/bin/sbm --config {} quota status --json",
                shell_quote(&live_runtime_path)
            );
            let out = session.run_remote(&cmd, None)?;
            serde_json::from_str::<serde_json::Value>(&out.stdout)
                .map_err(|_| "invalid quota status")?["quota_configured"]
                .as_bool()
                .ok_or("cannot verify quota configuration")?
        } else {
            false
        };
        if configured
            || live_settings.any_node_has_privileged_reserve()
            || target_settings.any_node_has_privileged_reserve()
        {
            return Err(
                "rollback target lacks sync --reconcile; quota enforcement is configured".into(),
            );
        }
    }
    if opts.dry_run {
        eprintln!(
            "[dry-run] rollback {} from {} ({}) to {} ({})",
            session.hostname(),
            inventory.current_generation.as_deref().unwrap_or("(none)"),
            inventory.current_release.as_deref().unwrap_or("(none)"),
            target.generation_id,
            target.release_dir_name,
        );
        return Ok(RollbackResult {
            hostname: session.hostname().to_string(),
            remote_root,
            from_generation: inventory.current_generation,
            to_generation: target.generation_id,
            from_release: inventory.current_release,
            to_release: target.release_dir_name,
            sbm_version: target.sbm_version,
            dry_run: true,
        });
    }

    backup_remote_db(
        session,
        &remote_root,
        &db_path,
        BackupKind::Ordinary(&format!("rollback-to-{}", target.generation_id)),
    )?;

    // 5. Transactional live cutover with automatic self-healing recovery on failure.
    let live_before = RemoteLiveState {
        current_release: inventory.current_release.clone(),
        current_generation: inventory.current_generation.clone(),
        max_generation_seq: target.sequence,
        has_sbm: true,
        has_runtime: true,
        previous_settings: Some(live_settings.clone()),
    };
    let mut mutated = CutoverMutations::default();
    mutated.backup_sbm(session)?;
    mutated.backup_runtime(session, &remote_root)?;
    let cutover_res: Result<(), String> = (|| {
        crate::provision::drain_sync(session)?;
        mutated.runtime_yaml = true;
        install_remote_runtime_yaml_with_backup(session, &remote_root, &merged_runtime_yaml)?;

        install_sbm_binary_for_cutover(session, &target_release_dir, false)?;

        mutated.units = true;
        let capable = install_managed_units(session, &target_settings, &remote_root, false)?;

        restart_and_verify_sbm(session, &target_settings, false)?;

        mutated.sing_box = true;
        apply_and_verify_sing_box(session, &remote_root, &target_release_dir, false)?;

        mutated.symlinks = true;
        flip_active_generation_symlinks(
            session,
            &releases_root,
            &deployments_root,
            &target.generation_id,
            &target.release_dir_name,
            inventory.current_generation.as_deref(),
        )?;

        crate::provision::start_sync_activators(session, capable, false)
    })();

    if let Err(rb_cutover_err) = cutover_res {
        if mutated.any() {
            match auto_rollback_live_cutover(
                session,
                &live_settings,
                &remote_root,
                &releases_root,
                &deployments_root,
                &live_before,
                &mutated,
            ) {
                Ok(note) => {
                    return Err(format!(
                        "rollback to {} failed ({rb_cutover_err}); automatically restored previous live state ({note})",
                        target.generation_id
                    ));
                }
                Err(rec_err) => {
                    return Err(format!(
                        "rollback to {} failed ({rb_cutover_err}); automatic recovery ALSO failed: {rec_err}",
                        target.generation_id
                    ));
                }
            }
        }
        return Err(rb_cutover_err);
    }

    mutated.discard_backup(session);
    Ok(RollbackResult {
        hostname: session.hostname().to_string(),
        remote_root,
        from_generation: inventory.current_generation,
        to_generation: target.generation_id,
        from_release: inventory.current_release,
        to_release: target.release_dir_name,
        sbm_version: target.sbm_version,
        dry_run: false,
    })
}

fn verify_remote_target_release_integrity(
    session: &SshSession,
    target_release_dir: &str,
    expected_dir_name: &str,
) -> Result<(), String> {
    let manifest_raw = read_remote_required_file(
        session,
        &format!("{target_release_dir}/{MANIFEST_FILENAME}"),
    )?;
    let manifest = ReleaseManifest::parse_and_verify(&manifest_raw).map_err(|err| {
        format!("remote target release {expected_dir_name} manifest failed verification: {err}")
    })?;
    let expected_from_id = format!(
        "{RELEASE_DIR_PREFIX}{}",
        &manifest.release_id[..RELEASE_ID_SHORT_LEN]
    );
    if expected_from_id != expected_dir_name {
        return Err(format!(
            "remote target release directory {expected_dir_name} does not match manifest release_id ({expected_from_id})"
        ));
    }

    let mut checks = Vec::new();
    for required_member in [SERVER_SBM_FILENAME, "sing-box"] {
        let member = manifest
            .server_members
            .iter()
            .find(|m| m.arcname == required_member)
            .ok_or_else(|| {
                format!(
                    "target release {expected_dir_name} manifest is missing server member {required_member:?}"
                )
            })?;
        let rel_path = if member.src.is_empty() {
            format!("{SERVER_DIR_NAME}/{required_member}")
        } else {
            member.src.clone()
        };
        if rel_path != format!("{SERVER_DIR_NAME}/{required_member}") {
            return Err("noncanonical server member path".into());
        }
        let remote_file = format!("{target_release_dir}/{rel_path}");
        checks.push(format!("{}  {remote_file}", member.sha256));
    }
    let check_payload = format!("{}\n", checks.join("\n"));
    session
        .run_remote("sudo sha256sum -c - >/dev/null", Some(check_payload.as_bytes()))
        .map_err(|err| {
            format!(
                "target release {expected_dir_name} failed remote SHA-256 verification before rollback: {err}"
            )
        })?;
    Ok(())
}

fn read_remote_required_file(session: &SshSession, remote_path: &str) -> Result<String, String> {
    let out = session.run_remote(
        &format!(
            "set -eu; sudo test -f {p} && sudo cat {p}",
            p = shell_quote(remote_path)
        ),
        None,
    )?;
    Ok(out.stdout)
}

fn install_remote_runtime_yaml_with_backup(
    session: &SshSession,
    remote_root: &str,
    yaml_content: &str,
) -> Result<(), String> {
    let inv_dir = format!("{remote_root}/config/inventory");
    let dst = format!("{inv_dir}/runtime.yaml");
    let tmp = format!("{inv_dir}/.runtime.yaml.rollback.tmp");

    let cmd = format!(
        "set -eu; \
         sudo install -d -o root -g {u} -m 0750 {dir}; \
         sudo tee {tmp} >/dev/null; \
         sudo chown root:{u} {tmp}; \
         sudo chmod 0640 {tmp}; \
         sudo mv -f {tmp} {dst}",
        u = shell_quote(SERVICE_USER),
        dir = shell_quote(&inv_dir),
        dst = shell_quote(&dst),
        tmp = shell_quote(&tmp),
    );
    session.run_remote(&cmd, Some(yaml_content.as_bytes()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::ssh::{CmdOutput, CmdRunner};

    struct ScriptedRollbackRunner {
        inventory_stdout: String,
        target_schema: i64,
        db_quota: bool,
        legacy: std::sync::atomic::AtomicBool,
        fail_binary_backup: std::sync::atomic::AtomicBool,
        target_manifest_json: String,
        live_runtime_yaml: String,
        snap_runtime_yaml: String,
        calls: Mutex<Vec<String>>,
        stdin_payloads: Mutex<Vec<String>>,
    }

    impl CmdRunner for ScriptedRollbackRunner {
        fn run(
            &self,
            program: &str,
            args: &[String],
            stdin_data: Option<&[u8]>,
        ) -> Result<CmdOutput, String> {
            let line = format!("{program} {}", args.join(" "));
            if line.contains("sync --help") {
                return Ok(CmdOutput {
                    exit_code: 0,
                    stdout: if line.contains("case ") {
                        if self.legacy.load(std::sync::atomic::Ordering::SeqCst) {
                            "legacy"
                        } else {
                            "supported"
                        }
                    } else if self.legacy.load(std::sync::atomic::Ordering::SeqCst) {
                        "sync --dry-run"
                    } else {
                        "sync --node --reconcile"
                    }
                    .into(),
                    stderr: String::new(),
                });
            }
            self.calls.lock().unwrap().push(line.clone());
            if let Some(bytes) = stdin_data {
                self.stdin_payloads
                    .lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(bytes).to_string());
            }

            if line.contains("_runtime-capabilities") {
                return Ok(CmdOutput {
                    exit_code: 2,
                    ..Default::default()
                });
            }
            if line.contains("sudo ln -LT")
                && self
                    .fail_binary_backup
                    .swap(false, std::sync::atomic::Ordering::SeqCst)
            {
                return Err("SSH failed before binary backup".into());
            }
            if line.contains("echo PENDING") {
                return Ok(CmdOutput {
                    stdout: "CLEAR".into(),
                    ..Default::default()
                });
            }
            if line.contains("quota status --json") {
                return Ok(CmdOutput {
                    stdout: serde_json::json!({"quota_configured": self.db_quota}).to_string(),
                    ..Default::default()
                });
            }
            if line.contains("db status --json") {
                return Ok(CmdOutput {
                    stdout: serde_json::json!({
                        "schema_version": self.target_schema,
                        "user_version": crate::store::SCHEMA_VERSION
                    })
                    .to_string(),
                    ..Default::default()
                });
            }
            if line.contains("CURRENT_GEN=%s") {
                return Ok(CmdOutput {
                    exit_code: 0,
                    stdout: self.inventory_stdout.clone(),
                    stderr: String::new(),
                });
            }
            if line.contains("manifest.json") && line.contains("sudo cat") {
                return Ok(CmdOutput {
                    exit_code: 0,
                    stdout: self.target_manifest_json.clone(),
                    stderr: String::new(),
                });
            }
            if line.contains("deployments/dep-") && line.contains("sudo cat") {
                return Ok(CmdOutput {
                    exit_code: 0,
                    stdout: self.snap_runtime_yaml.clone(),
                    stderr: String::new(),
                });
            }
            if line.contains("config/inventory/runtime.yaml") && line.contains("sudo cat") {
                return Ok(CmdOutput {
                    exit_code: 0,
                    stdout: self.live_runtime_yaml.clone(),
                    stderr: String::new(),
                });
            }
            Ok(CmdOutput::default())
        }
    }

    #[test]
    fn capabilities_check_raw_keys_and_reject_invalid_success_responses() {
        struct Probe(&'static str);
        impl CmdRunner for Probe {
            fn run(&self, _: &str, args: &[String], _: Option<&[u8]>) -> Result<CmdOutput, String> {
                if args.join(" ").contains("check --help") && self.0 == "legacy-notes" {
                    return Ok(CmdOutput {
                        stdout: "IPs, notes, TLS paths".into(),
                        ..Default::default()
                    });
                }
                assert!(args.join(" ").contains("_runtime-capabilities"));
                Ok(CmdOutput {
                    exit_code: if matches!(self.0, "" | "legacy-notes") {
                        2
                    } else {
                        0
                    },
                    stdout: self.0.into(),
                    ..Default::default()
                })
            }
        }
        let settings =
            ServerSettings::load_existing_remote_yaml_str(&sample_runtime_yaml(47071), "fixture")
                .unwrap();
        let verify = |reply, raw: &str| {
            let session =
                SshSession::with_runner("fixture.example.com", Arc::new(Probe(reply))).unwrap();
            verify_portal_runtime_compatibility(&session, "/bin/sbm", Some(raw), &settings)
        };
        let both = r#"{"schema_version":1,"runtime_fields":["nodes.note","portal.contact"]}"#;
        let contact = r#"{"schema_version":1,"runtime_fields":["portal.contact"]}"#;
        for raw in ["portal: {contact: null}", "portal: {contact: '   '}"] {
            assert!(verify("", raw).unwrap_err().contains("portal.contact"));
            verify(contact, raw).unwrap();
            for bad in [
                "not json",
                r#"[1,["portal.contact"]]"#,
                "{}",
                r#"{"schema_version":2,"runtime_fields":["portal.contact"]}"#,
                r#"{"schema_version":1,"runtime_fields":["portal.contact",1]}"#,
                r#"{"schema_version":1,"runtime_fields":["nodes.note"]}"#,
            ] {
                assert!(verify(bad, raw).is_err());
            }
        }
        let raw = "portal: {contact: null}\nnodes: {main: {note: null}}";
        assert!(verify(contact, raw).unwrap_err().contains("note"));
        verify(both, raw).unwrap();
        assert!(verify("invalid", "nodes: {main: {note: '  '}}").is_err());

        verify("legacy-notes", "nodes: {main: {note: null}}").unwrap();
        let quota = r#"{"schema_version":1,"runtime_fields":["nodes.quota"]}"#;
        let quota_sync = r#"{"schema_version":1,"runtime_fields":["quota_sync.interval"]}"#;
        for key in [
            "billing_day",
            "plan_total",
            "plan_total_bytes",
            "privileged_reserve",
            "protection_source",
        ] {
            let raw = format!("nodes: {{edge: {{{key}: null}}}}");
            for reply in ["", both] {
                assert!(verify(reply, &raw).unwrap_err().contains("nodes.quota"));
            }
            verify(quota, &raw).unwrap();
        }
        // Any raw snapshot containing top-level `quota_sync` (even with default 15m or null)
        // must fail closed on older binaries whose ServerSettings uses deny_unknown_fields.
        for raw in [
            "quota_sync: {interval: 30m}",
            "quota_sync: {interval: 15m}",
            "quota_sync: {}",
        ] {
            for reply in ["", both, quota] {
                assert!(
                    verify(reply, raw)
                        .unwrap_err()
                        .contains("quota_sync.interval")
                );
            }
            verify(quota_sync, raw).unwrap();
        }
        let mut custom_sync = settings.clone();
        custom_sync.quota_sync.interval = crate::config::QuotaSyncInterval::parse("30m").unwrap();
        for reply in ["", both, quota, quota_sync] {
            let session =
                SshSession::with_runner("fixture.example.com", Arc::new(Probe(reply))).unwrap();
            let result =
                verify_portal_runtime_compatibility(&session, "/bin/sbm", None, &custom_sync);
            assert_eq!(result.is_ok(), reply == quota_sync);
        }
        // Default 15m without raw `quota_sync` key requires no capability probe at all.
        let default_sync = settings.clone();
        let session = SshSession::with_runner("fixture.example.com", Arc::new(Probe(""))).unwrap();
        verify_portal_runtime_compatibility(&session, "/bin/sbm", None, &default_sync).unwrap();

        // Tagged YAML mapping keys (`? !custom quota_sync`) must be rejected so they can never
        // bypass raw-key capability checks.
        let tagged = "? !custom quota_sync\n: {interval: 30m}\n";
        assert!(
            verify(quota_sync, tagged)
                .unwrap_err()
                .contains("tagged mapping keys")
        );
        let patched = patch_database_path(
            &format!(
                "{}\nquota_sync:\n  interval: 30m\n",
                sample_runtime_yaml(47071)
            ),
            "/var/lib/sing-box-manager/sbm.db",
        )
        .unwrap();
        assert!(
            verify(quota, &patched)
                .unwrap_err()
                .contains("quota_sync.interval")
        );
        verify(quota_sync, &patched).unwrap();
        let mut normalized = settings.clone();
        normalized.nodes.get_mut("main").unwrap().billing_day = Some(1);
        for reply in ["", both, quota] {
            let session =
                SshSession::with_runner("fixture.example.com", Arc::new(Probe(reply))).unwrap();
            let result =
                verify_portal_runtime_compatibility(&session, "/bin/sbm", None, &normalized);
            assert_eq!(result.is_ok(), reply == quota);
        }

        // Historical v0.7..v0.15 snapshot with legacy traffic_stats.{billing_day, plan_total_bytes}
        // projects onto target_settings in memory, yet writes zero `nodes.<id>` quota keys on
        // rollback and must succeed against both v0.15 (`both`) and pre-v0.15 (exit 2) binaries.
        let v15_raw = format!(
            "{}traffic_stats:\n  enabled: true\n  timezone: Asia/Shanghai\n  billing_day: 1\n  plan_total_bytes: 1024\n",
            sample_runtime_yaml(47071)
        );
        let v15_settings =
            ServerSettings::load_existing_remote_yaml_str(&v15_raw, "v15-snapshot").unwrap();
        assert!(v15_settings.has_node_quota_fields());
        for reply in ["", both] {
            let session =
                SshSession::with_runner("fixture.example.com", Arc::new(Probe(reply))).unwrap();
            verify_portal_runtime_compatibility(
                &session,
                "/bin/sbm",
                Some(&v15_raw),
                &v15_settings,
            )
            .unwrap();
        }

        struct TransportFail;
        impl CmdRunner for TransportFail {
            fn run(&self, _: &str, _: &[String], _: Option<&[u8]>) -> Result<CmdOutput, String> {
                Ok(CmdOutput {
                    exit_code: 1,
                    stderr: "sudo: a password is required".into(),
                    ..Default::default()
                })
            }
        }
        let session =
            SshSession::with_runner("fixture.example.com", Arc::new(TransportFail)).unwrap();
        let err = verify_portal_runtime_compatibility(
            &session,
            "/bin/sbm",
            Some("portal: {contact: null}"),
            &settings,
        )
        .unwrap_err();
        assert!(err.contains("exit 1") && err.contains("password is required"));
        assert!(!err.contains("upgrade sbm or remove portal.contact"));
    }

    #[test]
    fn raw_patch_preserves_historical_fields_without_defaults() {
        let raw = format!(
            "{}database_path: /old/db\nhistorical: {{nested: 42}}\n",
            sample_runtime_yaml(47071)
        );
        let mut expected: serde_yaml_ng::Value = serde_yaml_ng::from_str(&raw).unwrap();
        expected["database_path"] = serde_yaml_ng::Value::String("/new/db".into());
        let actual: serde_yaml_ng::Value =
            serde_yaml_ng::from_str(&patch_database_path(&raw, "/new/db").unwrap()).unwrap();
        assert_eq!(expected, actual);
        assert!(actual.get("minimum_sbc_version").is_none());
    }
    fn sample_runtime_yaml(port: u16) -> String {
        format!(
            "sing_box_version: 1.14.3\nportal:\n  host: vpn.example.com\n  health_host: 127.0.0.1\n  health_port: {port}\nnodes:\n  main:\n    host: vpn.example.com\n    ip: 198.51.100.1\n    tls:\n      enabled: false\n"
        )
    }

    fn sample_verified_manifest() -> (String, String) {
        use crate::release::{EXECUTABLE_ARCHIVE_MODE, ManifestMember};
        let manifest = ReleaseManifest::build(
            "1.14.3".to_string(),
            vec![
                ManifestMember {
                    arcname: SERVER_SBM_FILENAME.to_string(),
                    mode: EXECUTABLE_ARCHIVE_MODE,
                    sha256: "a".repeat(64),
                    size: 100,
                    src: "server/sbm".to_string(),
                },
                ManifestMember {
                    arcname: "sing-box".to_string(),
                    mode: EXECUTABLE_ARCHIVE_MODE,
                    sha256: "b".repeat(64),
                    size: 200,
                    src: "server/sing-box".to_string(),
                },
            ],
            Vec::new(),
            vec!["a".repeat(64), "b".repeat(64)],
        )
        .unwrap();
        let dir_name = format!("{RELEASE_DIR_PREFIX}{}", &manifest.release_id[..12]);
        (dir_name, manifest.to_pretty_json().unwrap())
    }

    #[test]
    fn rollback_handles_config_only_same_release_generations_and_strict_order() {
        // Both dep-000001 and dep-000002 reference the SAME release binary (`same_rel`),
        // proving config-only deployments roll back cleanly!
        let (same_rel, manifest_json) = sample_verified_manifest();
        let meta_2 = DeploymentGenerationMeta {
            role: Default::default(),
            node_id: None,
            generation_id: "dep-000002".to_string(),
            sequence: 2,
            release_dir_name: same_rel.clone(),
            sbm_version: Some("0.3.0".to_string()),
            upstream_version: "1.14.3".to_string(),
            deployed_at: "2026-12-09T12:00:00Z".to_string(),
            previous_generation: Some("dep-000001".to_string()),
        };
        let meta_1 = DeploymentGenerationMeta {
            role: Default::default(),
            node_id: None,
            generation_id: "dep-000001".to_string(),
            sequence: 1,
            release_dir_name: same_rel.clone(),
            sbm_version: Some("0.3.0".to_string()),
            upstream_version: "1.14.3".to_string(),
            deployed_at: "2026-12-08T12:00:00Z".to_string(),
            previous_generation: None,
        };
        let b64_2 = STANDARD.encode(serde_json::to_vec(&meta_2).unwrap());
        let b64_1 = STANDARD.encode(serde_json::to_vec(&meta_1).unwrap());
        let inv_stdout = format!(
            "CURRENT_GEN=dep-000002\n\
             PREVIOUS_GEN=dep-000001\n\
             CURRENT_REL={same_rel}\n\
             GEN\tdep-000002\t1\t{b64_2}\n\
             GEN\tdep-000001\t1\t{b64_1}\n\
             REL\t{same_rel}\t1\t1\t1\n"
        );

        let old_runner = Arc::new(ScriptedRollbackRunner {
            // A v4 binary cannot roll back a migrated v5 database.
            target_schema: 4,
            db_quota: false,
            legacy: Default::default(),
            fail_binary_backup: Default::default(),
            inventory_stdout: inv_stdout.clone(),
            target_manifest_json: manifest_json.clone(),
            live_runtime_yaml: sample_runtime_yaml(47072),
            snap_runtime_yaml: sample_runtime_yaml(47071),
            calls: Mutex::default(),
            stdin_payloads: Mutex::default(),
        });
        let old_session = SshSession::with_runner("vps.example.com", old_runner.clone()).unwrap();
        assert!(
            !list_remote_generations(&old_session, DEFAULT_REMOTE_ROOT)
                .unwrap()
                .generations[1]
                .rollback_ready
        );
        assert!(
            rollback_remote(&old_session, &RollbackOptions::default())
                .unwrap_err()
                .contains("sbm-pre-")
        );
        assert!(
            !old_runner
                .calls
                .lock()
                .unwrap()
                .iter()
                .any(|c| c.contains("_backup-db")
                    || c.contains("systemctl")
                    || c.contains("sudo mv"))
        );
        // No database quota and a quota-free target: live node intent alone blocks downgrade.
        let runner = Arc::new(ScriptedRollbackRunner {
            target_schema: crate::store::SCHEMA_VERSION,
            db_quota: false,
            legacy: true.into(),
            fail_binary_backup: false.into(),
            inventory_stdout: inv_stdout.clone(),
            target_manifest_json: manifest_json.clone(),
            live_runtime_yaml: sample_runtime_yaml(47072).replace(
                "  main:\n",
                "  main:\n    protection_source: provider\n    privileged_reserve: 10%\n",
            ),
            snap_runtime_yaml: sample_runtime_yaml(47071),
            calls: Default::default(),
            stdin_payloads: Default::default(),
        });
        let ssh = SshSession::with_runner("rollback", runner).unwrap();
        let err = rollback_remote(&ssh, &RollbackOptions::default()).unwrap_err();
        assert!(err.contains("quota enforcement is configured"), "{err}");

        // A pre-note binary with reconcile support can still restore its own note-less snapshot.
        for target_has_notes in [false, true] {
            let noted = |port| {
                sample_runtime_yaml(port).replace("  main:\n", "  main:\n    note: private\n")
            };
            let runner = Arc::new(ScriptedRollbackRunner {
                target_schema: crate::store::SCHEMA_VERSION,
                db_quota: false,
                legacy: false.into(),
                fail_binary_backup: false.into(),
                inventory_stdout: inv_stdout.clone(),
                target_manifest_json: manifest_json.clone(),
                live_runtime_yaml: noted(47072),
                snap_runtime_yaml: if target_has_notes {
                    noted(47071)
                } else {
                    sample_runtime_yaml(47071)
                },
                calls: Default::default(),
                stdin_payloads: Default::default(),
            });
            let ssh = SshSession::with_runner("rollback", runner.clone()).unwrap();
            let result = rollback_remote(&ssh, &RollbackOptions::default());
            let calls = runner.calls.lock().unwrap();
            assert_eq!(
                calls.iter().any(|c| c.contains("check --help")),
                target_has_notes
            );
            if target_has_notes {
                assert!(result.unwrap_err().contains("nodes.<id>.note"));
                assert!(
                    calls
                        .iter()
                        .all(|c| !c.contains("systemctl") && !c.contains("_backup-db"))
                );
            } else {
                result.unwrap();
            }
        }
        for (live, snapshot, access_only, modern) in [
            (true, false, false, false),
            (false, true, false, false),
            (false, false, true, false),
            (true, true, false, true),
        ] {
            let runtime = |port, include| {
                let mut yaml = sample_runtime_yaml(port);
                if include {
                    yaml = yaml.replace("portal:\n", "portal:\n  node: main\n");
                    yaml.push_str("  edge:\n    access: explicit\n    host: edge.example.org\n    ip: 192.0.2.3\n    tls: {enabled: false}\n");
                }
                yaml
            };
            let legacy = Arc::new(ScriptedRollbackRunner {
                target_schema: crate::store::SCHEMA_VERSION,
                db_quota: false,
                legacy: (!modern).into(),
                fail_binary_backup: false.into(),
                inventory_stdout: inv_stdout.clone(),
                target_manifest_json: manifest_json.clone(),
                live_runtime_yaml: runtime(47072, live),
                snap_runtime_yaml: if access_only {
                    sample_runtime_yaml(47071)
                        .replace("  main:\n", "  main:\n    access: default\n")
                } else {
                    runtime(47071, snapshot)
                },
                calls: Default::default(),
                stdin_payloads: Default::default(),
            });
            let ssh = SshSession::with_runner("rollback", legacy.clone()).unwrap();
            if modern {
                rollback_remote(&ssh, &RollbackOptions::default()).unwrap();
                continue;
            }
            let err = rollback_remote(&ssh, &RollbackOptions::default()).unwrap_err();
            assert!(err.contains("unsafe downgrade"), "{err}");
            assert!(
                legacy
                    .calls
                    .lock()
                    .unwrap()
                    .iter()
                    .all(|c| !c.contains("systemctl") && !c.contains("_backup-db"))
            );
        }
        let runner = Arc::new(ScriptedRollbackRunner {
            target_schema: crate::store::SCHEMA_VERSION,
            db_quota: true,
            legacy: std::sync::atomic::AtomicBool::new(true),
            fail_binary_backup: std::sync::atomic::AtomicBool::new(true),
            inventory_stdout: inv_stdout,
            target_manifest_json: manifest_json,
            live_runtime_yaml: sample_runtime_yaml(47072),
            snap_runtime_yaml: sample_runtime_yaml(47071),
            calls: Mutex::new(Vec::new()),
            stdin_payloads: Mutex::new(Vec::new()),
        });
        let session = SshSession::with_runner("vps.example.com", runner.clone()).unwrap();

        let inv = list_remote_generations(&session, DEFAULT_REMOTE_ROOT).unwrap();
        assert_eq!(inv.current_generation.as_deref(), Some("dep-000002"));
        assert_eq!(inv.previous_generation.as_deref(), Some("dep-000001"));
        assert_eq!(inv.generations.len(), 2);
        assert!(inv.generations[0].active);
        assert!(inv.generations[1].is_previous);

        for dry_run in [true, false] {
            let refused = rollback_remote(
                &session,
                &RollbackOptions {
                    dry_run,
                    ..Default::default()
                },
            )
            .unwrap_err();
            assert!(refused.contains("quota enforcement is configured"));
        }
        assert!(
            !runner
                .calls
                .lock()
                .unwrap()
                .iter()
                .any(|c| c.contains("_backup-db") || c.contains("systemctl"))
        );
        runner
            .legacy
            .store(false, std::sync::atomic::Ordering::SeqCst);
        let err = rollback_remote(&session, &RollbackOptions::default()).unwrap_err();
        assert!(err.contains("SSH failed before binary backup"));
        {
            let mut calls = runner.calls.lock().unwrap();
            assert!(calls.last().unwrap().contains("sudo ln -LT"));
            assert!(
                calls
                    .iter()
                    .all(|c| !c.contains("sudo mv") && !c.contains("systemctl"))
            );
            calls.clear();
        }

        let res = rollback_remote(&session, &RollbackOptions::default()).unwrap();
        assert_eq!(res.from_generation.as_deref(), Some("dep-000002"));
        assert_eq!(res.to_generation, "dep-000001");
        assert_eq!(res.to_release, same_rel);

        let payloads = runner.stdin_payloads.lock().unwrap();
        let written_rt = payloads
            .iter()
            .find(|p| p.contains("sing_box_version:"))
            .expect("runtime.yaml payload");
        assert!(written_rt.contains("health_port: 47071"));

        let calls = runner.calls.lock().unwrap();
        assert!(
            calls
                .iter()
                .all(|c| !c.contains("cd '/opt/sing-box-manager' && sudo")
                    && !c.contains("server-install.sh"))
        );
        let pos = |needle: &str| {
            calls
                .iter()
                .position(|c| c.contains(needle))
                .unwrap_or_else(|| panic!("expected command containing {needle:?}"))
        };
        let idx_verify = pos("sha256sum -c -");
        let idx_backup = pos("_backup-db");
        let idx_rt = pos(".runtime.yaml.rollback.tmp");
        let idx_sbm = pos("sudo install -o root -g root -m 0755");
        let idx_health = pos("127.0.0.1:47071/health/");
        let idx_apply = pos("_apply-node");
        let idx_flip = pos("ln -sfn 'dep-000001'");

        assert!(idx_verify < idx_backup);
        let backup = pos("sudo ln -LT");
        let drain = pos("sbm-sync.path sbm-sync.timer sbm-sync.service");
        assert!(idx_backup < backup && backup < drain && drain < idx_rt);
        assert!(calls[backup].contains("/sbm.prev."));
        assert!(idx_flip < pos("sudo rm -f '/usr/local/bin/sbm.prev."));
        assert!(idx_backup < idx_rt);
        assert!(idx_rt < idx_sbm);
        assert!(idx_sbm < idx_health);
        assert!(idx_health < idx_apply);
        assert!(idx_apply < idx_flip);
        let sync = pos("enable --now sbm-sync.path");
        assert!(idx_flip < sync && calls[sync].contains("sbm-sync.timer"));
        assert!(!calls[pos("enable --now sbm.service")].contains("sbm-sync"));
    }

    #[test]
    fn parses_generation_and_release_selectors_and_rejects_traversal() {
        assert_eq!(
            parse_rollback_selector("dep-000003").unwrap(),
            RollbackSelector::Generation("dep-000003".to_string())
        );
        assert_eq!(
            parse_rollback_selector("dep-3").unwrap(),
            RollbackSelector::Generation("dep-000003".to_string())
        );
        assert_eq!(
            parse_rollback_selector("3").unwrap(),
            RollbackSelector::Generation("dep-000003".to_string())
        );
        assert_eq!(
            parse_rollback_selector("aaaaaaaaaaaa").unwrap(),
            RollbackSelector::Release("rel-aaaaaaaaaaaa".to_string())
        );
        assert_eq!(
            parse_rollback_selector("rel-aaaaaaaaaaaa").unwrap(),
            RollbackSelector::Release("rel-aaaaaaaaaaaa".to_string())
        );
        assert!(parse_rollback_selector("../escape").is_err());
        assert!(parse_rollback_selector("0").is_err());
    }
}
