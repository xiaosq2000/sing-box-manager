use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::Serialize;

use super::{
    check_rollback_schema, read_remote_required_file, verify_remote_target_release_integrity,
};
use crate::config::ServerSettings;
use crate::deploy::{
    DEPLOYMENTS_DIR_NAME, DeploymentGenerationMeta, RECOVERY, format_generation_id,
    normalize_release_dir_arg, parse_generation_sequence, resolve_remote_db_path,
    validate_generation_dir_name,
};
use crate::provision::{DEFAULT_REMOTE_ROOT, validate_remote_root};
use crate::release::{
    MANIFEST_FILENAME, SERVER_DIR_NAME, SERVER_SBM_FILENAME, validate_release_dir_name,
};
use crate::ssh::{SshSession, shell_quote};

/// Options controlling [`rollback_remote`](super::rollback_remote).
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

/// Summary returned by [`rollback_remote`](super::rollback_remote).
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
