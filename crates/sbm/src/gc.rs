//! Fail-closed, reference-counted release & deployment generation garbage collector (`sbm gc`).
//!
//! Safety invariants:
//! - Rejects `keep < 1`.
//! - Always protects `releases/latest` (workstation) and `releases/current` (VPS), failing closed
//!   if either pointer is broken or targets a missing release directory.
//! - When `deployments/` exists on a VPS:
//!   - Always protects `deployments/current` AND `deployments/previous` (so `sbm rollback` is
//!     guaranteed to remain available even immediately after `sbm gc --keep 1`!), plus the
//!     newest `keep` sequential generations (`dep-<seq>`).
//!   - Fails closed if any retained generation's `meta.json` is malformed or references a missing
//!     `rel-*` directory, and protects every `rel-*` referenced by any retained generation.
//! - Fails closed before deleting anything if ANY retained release's `manifest.json` is
//!   unreadable, malformed, or fails `release_id` integrity verification.
//! - Only prunes `store/payload/<digest>` and `store/upstream/<platform>/<digest>/` trees
//!   unreferenced by all retained releases.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use serde::Serialize;

use crate::config::ServerSettings;
use crate::deploy::{
    DEPLOYMENTS_DIR_NAME, DeploymentGenerationMeta, parse_generation_sequence,
    validate_generation_dir_name,
};
use crate::release::{
    LATEST_RELEASE_SYMLINK, MANIFEST_FILENAME, PAYLOAD_DIR_NAME, RELEASE_DIR_PREFIX,
    ReleaseManifest, STORE_DIR_NAME, UPSTREAM_DIR_NAME, UPSTREAM_VERSION_MARKER,
    acquire_release_lock, is_sha256_hex, resolve_under_root, validate_release_dir_name,
};

/// Structured report emitted by `sbm gc [--dry-run] [--json]`.
#[derive(Debug, Clone, Default, Serialize)]
pub struct GcResult {
    pub dry_run: bool,
    pub kept_generations: Vec<String>,
    pub removed_generations: Vec<String>,
    pub kept_releases: Vec<String>,
    pub removed_releases: Vec<String>,
    pub removed_store_entries: usize,
    pub removed_upstream_trees: usize,
    pub reclaimed_bytes: u64,
    pub notes: Vec<String>,
}

/// Execute garbage collection under `<project_root>` (`releases/` and optional `deployments/`).
pub fn run_local_gc(
    settings: &ServerSettings,
    project_root: &Path,
    keep: usize,
    dry_run: bool,
) -> Result<GcResult, String> {
    let releases_root = resolve_under_root(project_root, &settings.releases_root);
    let deployments_root = project_root.join(DEPLOYMENTS_DIR_NAME);
    collect_releases(&releases_root, Some(&deployments_root), keep, dry_run)
}

/// Core garbage collector usable for local repos or deployed VPS roots.
pub fn collect_releases(
    releases_root: &Path,
    deployments_root: Option<&Path>,
    keep: usize,
    dry_run: bool,
) -> Result<GcResult, String> {
    if keep < 1 {
        return Err("gc --keep must be at least 1".to_string());
    }
    let mut result = GcResult {
        dry_run,
        ..GcResult::default()
    };
    if !releases_root.is_dir() {
        result.notes.push(format!(
            "releases directory does not exist: {}",
            releases_root.display()
        ));
        return Ok(result);
    }

    let _release_lock = if !dry_run {
        Some(acquire_release_lock(releases_root)?)
    } else {
        None
    };

    // 1. Discover `rel-*` directories containing `manifest.json`, ordered by mtime descending.
    let mut candidates: Vec<(String, PathBuf, SystemTime)> = Vec::new();
    for entry in fs::read_dir(releases_root)
        .map_err(|err| format!("read {}: {err}", releases_root.display()))?
    {
        let entry = entry.map_err(|err| format!("read release entry: {err}"))?;
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if !name.starts_with(RELEASE_DIR_PREFIX) {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }
        if !path.join(MANIFEST_FILENAME).is_file() {
            continue;
        }
        let mtime = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
        candidates.push((name, path, mtime));
    }
    candidates.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| b.0.cmp(&a.0)));

    let mut protected_releases: BTreeSet<String> = BTreeSet::new();
    let mut extra_retained_manifests: Vec<(String, PathBuf)> = Vec::new();

    // 2. Protect `releases/latest` (workstation) and `releases/current` (VPS).
    for link_name in [LATEST_RELEASE_SYMLINK, "current"] {
        let link_path = releases_root.join(link_name);
        match fs::symlink_metadata(&link_path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                let target = fs::read_link(&link_path)
                    .map_err(|err| format!("read {}: {err}", link_path.display()))?;
                let active_name = target
                    .file_name()
                    .and_then(|n| n.to_str())
                    .ok_or_else(|| {
                        format!(
                            "invalid {} symlink target: {}",
                            link_path.display(),
                            target.display()
                        )
                    })?
                    .to_string();
                validate_release_dir_name(&active_name)?;
                if !candidates.iter().any(|(name, _, _)| name == &active_name) {
                    return Err(format!(
                        "release {active_name} referenced by {} is missing; refusing to collect garbage",
                        link_path.display()
                    ));
                }
                protected_releases.insert(active_name);
            }
            Ok(meta) if meta.is_file() && link_name == LATEST_RELEASE_SYMLINK => {
                let active_name = fs::read_to_string(&link_path)
                    .map_err(|err| format!("read {}: {err}", link_path.display()))?
                    .trim()
                    .to_string();
                validate_release_dir_name(&active_name)?;
                if !candidates.iter().any(|(name, _, _)| name == &active_name) {
                    return Err(format!(
                        "release {active_name} referenced by {} is missing; refusing to collect garbage",
                        link_path.display()
                    ));
                }
                protected_releases.insert(active_name);
            }
            Ok(meta) if meta.is_dir() && link_name == "current" => {
                if !link_path.join(MANIFEST_FILENAME).is_file() {
                    return Err(format!(
                        "{} is a directory without {}; refusing to collect garbage",
                        link_path.display(),
                        MANIFEST_FILENAME
                    ));
                }
                extra_retained_manifests.push(("current".to_string(), link_path));
            }
            Ok(_) => {
                return Err(format!(
                    "{} has unexpected file type; refusing to collect garbage",
                    link_path.display()
                ));
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(format!(
                    "inspect {}: {err}; refusing to collect garbage",
                    link_path.display()
                ));
            }
        }
    }

    // 3. Process `deployments/dep-*` generations when present, always protecting `current` and `previous`!
    let mut kept_gen_names: Vec<String> = Vec::new();
    let mut removed_gen_dirs: Vec<(String, PathBuf)> = Vec::new();
    if let Some(deps_root) = deployments_root {
        match fs::symlink_metadata(deps_root) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(format!(
                    "refusing to garbage-collect symlinked deployments directory {}",
                    deps_root.display()
                ));
            }
            Ok(meta) if meta.is_dir() => {
                let mut gen_candidates: Vec<(u64, String, PathBuf)> = Vec::new();
                for entry in fs::read_dir(deps_root)
                    .map_err(|err| format!("read {}: {err}", deps_root.display()))?
                {
                    let entry = entry.map_err(|err| format!("read generation entry: {err}"))?;
                    let path = entry.path();
                    let name = entry.file_name().to_string_lossy().to_string();
                    let Some(seq) = parse_generation_sequence(&name) else {
                        continue;
                    };
                    let Ok(emeta) = fs::symlink_metadata(&path) else {
                        continue;
                    };
                    if emeta.file_type().is_symlink() || !emeta.is_dir() {
                        continue;
                    }
                    gen_candidates.push((seq, name, path));
                }
                gen_candidates.sort_by_key(|a| std::cmp::Reverse(a.0));

                let mut protected_gens: BTreeSet<String> = BTreeSet::new();
                for ptr in ["current", "previous"] {
                    let link_path = deps_root.join(ptr);
                    match fs::symlink_metadata(&link_path) {
                        Ok(lmeta) if lmeta.file_type().is_symlink() => {
                            let target = fs::read_link(&link_path)
                                .map_err(|err| format!("read {}: {err}", link_path.display()))?;
                            let gen_name = target
                                .file_name()
                                .and_then(|n| n.to_str())
                                .ok_or_else(|| {
                                    format!(
                                        "invalid {} symlink target: {}",
                                        link_path.display(),
                                        target.display()
                                    )
                                })?
                                .to_string();
                            validate_generation_dir_name(&gen_name)?;
                            if !gen_candidates.iter().any(|(_, n, _)| n == &gen_name) {
                                return Err(format!(
                                    "generation {gen_name} referenced by {} is missing; refusing to collect garbage",
                                    link_path.display()
                                ));
                            }
                            protected_gens.insert(gen_name);
                        }
                        Ok(_) => {
                            return Err(format!(
                                "{} is not a symlink; refusing to collect garbage",
                                link_path.display()
                            ));
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                        Err(err) => {
                            return Err(format!(
                                "inspect {}: {err}; refusing to collect garbage",
                                link_path.display()
                            ));
                        }
                    }
                }

                for (idx, (_seq, name, path)) in gen_candidates.into_iter().enumerate() {
                    if idx < keep || protected_gens.contains(&name) {
                        let meta_path = path.join("meta.json");
                        let raw = fs::read_to_string(&meta_path).map_err(|err| {
                            format!(
                                "retained generation {name} missing readable meta.json ({err}); refusing to collect garbage"
                            )
                        })?;
                        let meta: DeploymentGenerationMeta =
                            serde_json::from_str(&raw).map_err(|err| {
                                format!(
                                    "retained generation {name} has malformed meta.json ({err}); refusing to collect garbage"
                                )
                            })?;
                        if meta.generation_id != name {
                            return Err(format!(
                                "retained generation {name} meta.json records mismatched generation_id {:?}; refusing to collect garbage",
                                meta.generation_id
                            ));
                        }
                        if !path.join("runtime.yaml").is_file() {
                            return Err(format!(
                                "retained generation {name} is missing runtime.yaml; refusing to collect garbage"
                            ));
                        }
                        validate_release_dir_name(&meta.release_dir_name)?;
                        if !candidates
                            .iter()
                            .any(|(rname, _, _)| rname == &meta.release_dir_name)
                        {
                            return Err(format!(
                                "retained generation {name} references missing release {}; refusing to collect garbage",
                                meta.release_dir_name
                            ));
                        }
                        protected_releases.insert(meta.release_dir_name);
                        kept_gen_names.push(name);
                    } else {
                        removed_gen_dirs.push((name, path));
                    }
                }
            }
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(format!(
                    "inspect {}: {err}; refusing to collect garbage",
                    deps_root.display()
                ));
            }
        }
    }

    let mut kept_dirs: Vec<(String, PathBuf)> = Vec::new();
    let mut removed_dirs: Vec<(String, PathBuf)> = Vec::new();
    for (idx, (name, path, _)) in candidates.into_iter().enumerate() {
        if idx < keep || protected_releases.contains(&name) {
            kept_dirs.push((name, path));
        } else {
            removed_dirs.push((name, path));
        }
    }

    // 4. Fail-closed: verify every retained release manifest BEFORE touching anything on disk.
    let mut referenced_payloads: BTreeSet<String> = BTreeSet::new();
    let mut referenced_versions: BTreeSet<String> = BTreeSet::new();

    for (name, path) in kept_dirs.iter().chain(extra_retained_manifests.iter()) {
        let manifest = ReleaseManifest::load_and_verify(&path.join(MANIFEST_FILENAME)).map_err(
            |err| {
                format!(
                    "retained release {name} has invalid manifest ({err}); refusing to collect garbage"
                )
            },
        )?;
        for digest in manifest.payload_digests {
            referenced_payloads.insert(digest);
        }
        referenced_versions.insert(manifest.upstream_version);
    }

    let store_root = releases_root.join(STORE_DIR_NAME);
    let payload_root = store_root.join(PAYLOAD_DIR_NAME);
    let mut unreferenced_payload_dirs: Vec<PathBuf> = Vec::new();
    if let Ok(meta) = fs::symlink_metadata(&payload_root) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "refusing to garbage-collect symlinked payload store {}",
                payload_root.display()
            ));
        }
        if meta.is_dir() {
            for entry in fs::read_dir(&payload_root)
                .map_err(|err| format!("read {}: {err}", payload_root.display()))?
            {
                let entry = entry.map_err(|err| format!("read payload entry: {err}"))?;
                let path = entry.path();
                let name = entry.file_name().to_string_lossy().to_string();
                let Ok(emeta) = fs::symlink_metadata(&path) else {
                    continue;
                };
                if !emeta.file_type().is_symlink()
                    && emeta.is_dir()
                    && is_sha256_hex(&name)
                    && !referenced_payloads.contains(&name)
                {
                    unreferenced_payload_dirs.push(path);
                }
            }
            unreferenced_payload_dirs.sort();
        }
    }

    let upstream_root = store_root.join(UPSTREAM_DIR_NAME);
    let mut unreferenced_upstream_dirs: Vec<PathBuf> = Vec::new();
    if let Ok(meta) = fs::symlink_metadata(&upstream_root) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "refusing to garbage-collect symlinked upstream store {}",
                upstream_root.display()
            ));
        }
        if meta.is_dir() {
            for plat_entry in fs::read_dir(&upstream_root)
                .map_err(|err| format!("read {}: {err}", upstream_root.display()))?
            {
                let plat_entry = plat_entry.map_err(|err| format!("read upstream entry: {err}"))?;
                let plat_dir = plat_entry.path();
                let Ok(pmeta) = fs::symlink_metadata(&plat_dir) else {
                    continue;
                };
                if pmeta.file_type().is_symlink() || !pmeta.is_dir() {
                    continue;
                }
                for tree_entry in fs::read_dir(&plat_dir)
                    .map_err(|err| format!("read {}: {err}", plat_dir.display()))?
                {
                    let tree_entry =
                        tree_entry.map_err(|err| format!("read upstream tree: {err}"))?;
                    let tree_dir = tree_entry.path();
                    let Ok(tmeta) = fs::symlink_metadata(&tree_dir) else {
                        continue;
                    };
                    if tmeta.file_type().is_symlink() || !tmeta.is_dir() {
                        continue;
                    }
                    let marker = tree_dir.join(UPSTREAM_VERSION_MARKER);
                    if let Ok(ver_raw) = fs::read_to_string(&marker) {
                        let ver = ver_raw.trim();
                        if !ver.is_empty() && !referenced_versions.contains(ver) {
                            unreferenced_upstream_dirs.push(tree_dir);
                        }
                    }
                }
            }
            unreferenced_upstream_dirs.sort();
        }
    }

    let mut reclaimed_bytes: u64 = 0;
    for (_, path) in &removed_gen_dirs {
        reclaimed_bytes = reclaimed_bytes.saturating_add(dir_regular_file_bytes(path));
    }
    for (_, path) in &removed_dirs {
        reclaimed_bytes = reclaimed_bytes.saturating_add(dir_regular_file_bytes(path));
    }
    for path in &unreferenced_payload_dirs {
        reclaimed_bytes = reclaimed_bytes.saturating_add(dir_regular_file_bytes(path));
    }
    for path in &unreferenced_upstream_dirs {
        reclaimed_bytes = reclaimed_bytes.saturating_add(dir_regular_file_bytes(path));
    }

    let removed_store_entries = unreferenced_payload_dirs.len();
    let removed_upstream_trees = unreferenced_upstream_dirs.len();

    if !dry_run {
        for (_, path) in &removed_gen_dirs {
            fs::remove_dir_all(path)
                .map_err(|err| format!("remove generation {}: {err}", path.display()))?;
        }
        for (_, path) in &removed_dirs {
            fs::remove_dir_all(path)
                .map_err(|err| format!("remove release {}: {err}", path.display()))?;
        }
        for path in &unreferenced_payload_dirs {
            fs::remove_dir_all(path)
                .map_err(|err| format!("remove payload {}: {err}", path.display()))?;
        }
        for path in &unreferenced_upstream_dirs {
            fs::remove_dir_all(path)
                .map_err(|err| format!("remove upstream tree {}: {err}", path.display()))?;
        }
    }

    result.kept_generations = kept_gen_names;
    result.removed_generations = removed_gen_dirs.into_iter().map(|(n, _)| n).collect();
    result.kept_releases = kept_dirs.into_iter().map(|(n, _)| n).collect();
    result.removed_releases = removed_dirs.into_iter().map(|(n, _)| n).collect();
    result.removed_store_entries = removed_store_entries;
    result.removed_upstream_trees = removed_upstream_trees;
    result.reclaimed_bytes = reclaimed_bytes;
    Ok(result)
}

fn dir_regular_file_bytes(root: &Path) -> u64 {
    let mut total: u64 = 0;
    let Ok(entries) = fs::read_dir(root) else {
        return 0;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            total = total.saturating_add(dir_regular_file_bytes(&path));
        } else if meta.is_file() {
            total = total.saturating_add(meta.len());
        }
    }
    total
}

/// Format human-readable GC summary.
pub fn format_gc_summary(res: &GcResult) -> String {
    let mut lines = Vec::new();
    for note in &res.notes {
        lines.push(note.clone());
    }
    let verb = if res.dry_run {
        "Would remove"
    } else {
        "Removed"
    };
    if !res.kept_generations.is_empty() || !res.removed_generations.is_empty() {
        let kept_g = if res.kept_generations.is_empty() {
            "(none)".to_string()
        } else {
            res.kept_generations.join(", ")
        };
        let rem_g = if res.removed_generations.is_empty() {
            "(none)".to_string()
        } else {
            res.removed_generations.join(", ")
        };
        lines.push(format!("Kept generations: {kept_g}"));
        lines.push(format!("{verb} generations: {rem_g}"));
    }
    let kept = if res.kept_releases.is_empty() {
        "(none)".to_string()
    } else {
        res.kept_releases.join(", ")
    };
    let removed = if res.removed_releases.is_empty() {
        "(none)".to_string()
    } else {
        res.removed_releases.join(", ")
    };
    lines.push(format!("Kept releases: {kept}"));
    lines.push(format!("{verb} releases: {removed}"));
    lines.push(format!(
        "{verb} {} store entries",
        res.removed_store_entries
    ));
    if res.removed_upstream_trees > 0 {
        lines.push(format!(
            "{verb} {} extracted upstream trees",
            res.removed_upstream_trees
        ));
    }
    lines.push(format!(
        "{verb} {:.1} MB of release data",
        (res.reclaimed_bytes as f64) / 1_000_000.0
    ));
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::release::{
        EXECUTABLE_ARCHIVE_MODE, ManifestMember, REGULAR_ARCHIVE_MODE,
        update_latest_release_symlink, write_file_with_mode,
    };

    fn make_release(
        releases_root: &Path,
        upstream_ver: &str,
        payload_digest: &str,
        payload_bytes: &[u8],
    ) -> String {
        let manifest = ReleaseManifest::build(
            upstream_ver.to_string(),
            vec![ManifestMember {
                arcname: "sbm".to_string(),
                mode: EXECUTABLE_ARCHIVE_MODE,
                sha256: sbm_crypto::sha256_hex(upstream_ver.as_bytes()),
                size: 10,
                src: "server/sbm".to_string(),
            }],
            Vec::new(),
            vec![payload_digest.to_string()],
        )
        .unwrap();
        let name = format!("rel-{}", &manifest.release_id[..12]);
        let dir = releases_root.join(&name);
        fs::create_dir_all(dir.join("server")).unwrap();
        fs::write(dir.join("server/sbm"), b"0123456789").unwrap();
        write_file_with_mode(
            &dir.join(MANIFEST_FILENAME),
            manifest.to_pretty_json().unwrap().as_bytes(),
            REGULAR_ARCHIVE_MODE,
        )
        .unwrap();
        let pdir = releases_root
            .join(STORE_DIR_NAME)
            .join(PAYLOAD_DIR_NAME)
            .join(payload_digest);
        fs::create_dir_all(&pdir).unwrap();
        fs::write(pdir.join("sing-box"), payload_bytes).unwrap();
        name
    }

    #[test]
    fn gc_protects_current_and_previous_generations_plus_latest_and_prunes_unreferenced() {
        let root = std::env::temp_dir().join(format!("sbm-gc-gen-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let releases = root.join("releases");
        let deps = root.join("deployments");
        fs::create_dir_all(&releases).unwrap();
        fs::create_dir_all(&deps).unwrap();

        let d1 = "1".repeat(64);
        let d2 = "2".repeat(64);
        let d3 = "3".repeat(64);
        let r1 = make_release(&releases, "1.14.1", &d1, &[0u8; 1000]);
        std::thread::sleep(std::time::Duration::from_millis(20));
        let r2 = make_release(&releases, "1.14.2", &d2, &[0u8; 2000]);
        std::thread::sleep(std::time::Duration::from_millis(20));
        let r3 = make_release(&releases, "1.14.3", &d3, &[0u8; 3000]);

        fs::create_dir_all(releases.join("store/upstream/linux-amd64/old")).unwrap();
        fs::write(
            releases.join("store/upstream/linux-amd64/old/.upstream-version"),
            "1.14.2\n",
        )
        .unwrap();

        // Create 3 generations: dep-000001 -> r1 (`previous`), dep-000002 -> r2 (stale), dep-000003 -> r3 (`current`).
        for (seq, gname, rel, ver) in [
            (1, "dep-000001", &r1, "1.14.1"),
            (2, "dep-000002", &r2, "1.14.2"),
            (3, "dep-000003", &r3, "1.14.3"),
        ] {
            let gdir = deps.join(gname);
            fs::create_dir_all(&gdir).unwrap();
            let meta = DeploymentGenerationMeta {
                role: Default::default(),
                node_id: None,
                generation_id: gname.to_string(),
                sequence: seq,
                release_dir_name: rel.clone(),
                sbm_version: Some("0.3.0".to_string()),
                upstream_version: ver.to_string(),
                deployed_at: "2026-12-09T00:00:00Z".to_string(),
                previous_generation: None,
            };
            fs::write(gdir.join("meta.json"), serde_json::to_vec(&meta).unwrap()).unwrap();
            fs::write(gdir.join("runtime.yaml"), "nodes: {}\n").unwrap();
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("dep-000003", deps.join("current")).unwrap();
            std::os::unix::fs::symlink("dep-000001", deps.join("previous")).unwrap();
            std::os::unix::fs::symlink(&r3, releases.join("current")).unwrap();
        }
        update_latest_release_symlink(&releases, &r3).unwrap();

        // With keep=1, `current` (dep-000003 -> r3) AND `previous` (dep-000001 -> r1) MUST both be kept,
        // while dep-000002, r2, d2, and upstream 1.14.2 are pruned!
        let res = collect_releases(&releases, Some(&deps), 1, false).unwrap();
        assert_eq!(res.kept_generations, vec!["dep-000003", "dep-000001"]);
        assert_eq!(res.removed_generations, vec!["dep-000002"]);
        assert_eq!(res.kept_releases, vec![r3.clone(), r1.clone()]);
        assert_eq!(res.removed_releases, vec![r2.clone()]);
        assert_eq!(res.removed_store_entries, 1);
        assert_eq!(res.removed_upstream_trees, 1);
        assert!(releases.join("store/payload").join(&d1).exists());
        assert!(!releases.join("store/payload").join(&d2).exists());
        assert!(releases.join("store/payload").join(&d3).exists());

        let _ = fs::remove_dir_all(&root);
    }
}
