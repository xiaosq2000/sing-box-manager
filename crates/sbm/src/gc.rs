//! Fail-closed, reference-counted release garbage collector (`sbm gc`).
//!
//! Safety invariants:
//! - Rejects `keep < 1`.
//! - Fails closed without deleting anything if `config/generated/release-info.json` exists
//!   (even as a broken symlink) and cannot be parsed, or points to a missing release dir.
//! - Always retains the active release (from `release-info.json`, or `releases/current`
//!   symlink on remote/deployed hosts) in addition to the newest `keep` releases by mtime.
//! - Fails closed before deleting anything if ANY retained release's `manifest.json` is
//!   unreadable, malformed, or fails `release_id` integrity verification.
//! - Only prunes `store/upstream/<platform>/<digest>/` trees carrying `.upstream-version`
//!   whose version is unreferenced by all retained releases.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use serde::Serialize;

use crate::config::ServerSettings;
use crate::deploy::DEPLOY_SNAPSHOTS_DIR;
use crate::release::{
    MANIFEST_FILENAME, PAYLOAD_DIR_NAME, RELEASE_DIR_PREFIX, ReleaseInfo, ReleaseManifest,
    STORE_DIR_NAME, UPSTREAM_DIR_NAME, UPSTREAM_VERSION_MARKER, acquire_release_lock,
    is_sha256_hex, resolve_under_root,
};

/// Structured report emitted by `sbm gc [--dry-run] [--json]`.
#[derive(Debug, Clone, Default, Serialize)]
pub struct GcResult {
    pub dry_run: bool,
    pub kept_releases: Vec<String>,
    pub removed_releases: Vec<String>,
    pub removed_store_entries: usize,
    pub removed_upstream_trees: usize,
    pub reclaimed_bytes: u64,
    pub notes: Vec<String>,
}

/// Execute local release garbage collection under `<project_root>/<settings.releases_root>`.
pub fn run_local_gc(
    settings: &ServerSettings,
    project_root: &Path,
    keep: usize,
    dry_run: bool,
) -> Result<GcResult, String> {
    let releases_root = resolve_under_root(project_root, &settings.releases_root);
    let config_root = resolve_under_root(project_root, &settings.config_root);
    let release_info_path = config_root.join("generated").join("release-info.json");
    collect_releases(&releases_root, Some(&release_info_path), keep, dry_run)
}

/// Core garbage collector usable for local repos or deployed VPS release roots.
pub fn collect_releases(
    releases_root: &Path,
    release_info_path: Option<&Path>,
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

    // List `rel-*` directories that contain a `manifest.json`, ordered by mtime descending
    // (tie-broken by directory name descending for determinism).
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

    // Resolve active release from `release-info.json` (fail-closed on I/O, permission, parse, or missing target).
    let mut protected_names: BTreeSet<String> = BTreeSet::new();
    if let Some(info_path) = release_info_path {
        match fs::symlink_metadata(info_path) {
            Ok(_) => {
                let info = ReleaseInfo::read(info_path)?;
                if !candidates
                    .iter()
                    .any(|(name, _, _)| name == &info.release_dir_name)
                {
                    return Err(format!(
                        "active release {} referenced by {} is missing from {}; refusing to collect garbage",
                        info.release_dir_name,
                        info_path.display(),
                        releases_root.display()
                    ));
                }
                protected_names.insert(info.release_dir_name);
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(format!(
                    "inspect active release metadata {}: {err}; refusing to collect garbage",
                    info_path.display()
                ));
            }
        }
    }

    // Also protect `releases/current` symlink OR real directory (fail-closed on unreadable/broken state).
    let current_link = releases_root.join("current");
    let mut extra_retained_manifests: Vec<(String, PathBuf)> = Vec::new();
    match fs::symlink_metadata(&current_link) {
        Ok(meta) if meta.file_type().is_symlink() => {
            let target = fs::read_link(&current_link)
                .map_err(|err| format!("read {}: {err}", current_link.display()))?;
            let active_name = target
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(|| format!("invalid current symlink target: {}", target.display()))?
                .to_string();
            if !candidates.iter().any(|(name, _, _)| name == &active_name) {
                return Err(format!(
                    "active release {active_name} referenced by {} is missing; refusing to collect garbage",
                    current_link.display()
                ));
            }
            protected_names.insert(active_name);
        }
        Ok(meta) if meta.is_dir() => {
            if !current_link.join(MANIFEST_FILENAME).is_file() {
                return Err(format!(
                    "{} is a directory without {}; refusing to collect garbage",
                    current_link.display(),
                    MANIFEST_FILENAME
                ));
            }
            extra_retained_manifests.push(("current".to_string(), current_link.clone()));
        }
        Ok(_) => {
            return Err(format!(
                "{} is neither a symlink nor a directory; refusing to collect garbage",
                current_link.display()
            ));
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(format!(
                "inspect {}: {err}; refusing to collect garbage",
                current_link.display()
            ));
        }
    }

    let mut kept_dirs: Vec<(String, PathBuf)> = Vec::new();
    let mut removed_dirs: Vec<(String, PathBuf)> = Vec::new();
    for (idx, (name, path, _)) in candidates.into_iter().enumerate() {
        if idx < keep || protected_names.contains(&name) {
            kept_dirs.push((name, path));
        } else {
            removed_dirs.push((name, path));
        }
    }

    // Fail-closed: verify every retained release manifest BEFORE touching anything on disk.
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

    // Compute exact reclaimed bytes across all regular files to be removed.
    let snapshots_root = releases_root.join(DEPLOY_SNAPSHOTS_DIR);
    let mut removed_snapshot_dirs: Vec<PathBuf> = Vec::new();
    if let Ok(meta) = fs::symlink_metadata(&snapshots_root) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "refusing to garbage-collect symlinked deploy snapshots dir {}",
                snapshots_root.display()
            ));
        }
        if meta.is_dir() {
            for (name, _) in &removed_dirs {
                let snap_dir = snapshots_root.join(name);
                if fs::symlink_metadata(&snap_dir)
                    .is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
                {
                    removed_snapshot_dirs.push(snap_dir);
                }
            }
        }
    }

    let mut reclaimed_bytes: u64 = 0;
    for (_, path) in &removed_dirs {
        reclaimed_bytes = reclaimed_bytes.saturating_add(dir_regular_file_bytes(path));
    }
    for path in &removed_snapshot_dirs {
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
        // Delete unreferenced store entries, upstream trees, deploy snapshots, then removable release dirs.
        for path in &unreferenced_payload_dirs {
            fs::remove_dir_all(path)
                .map_err(|err| format!("remove payload {}: {err}", path.display()))?;
        }
        for path in &unreferenced_upstream_dirs {
            fs::remove_dir_all(path)
                .map_err(|err| format!("remove upstream tree {}: {err}", path.display()))?;
        }
        for path in &removed_snapshot_dirs {
            fs::remove_dir_all(path)
                .map_err(|err| format!("remove deploy snapshot {}: {err}", path.display()))?;
        }
        for (_, path) in &removed_dirs {
            fs::remove_dir_all(path)
                .map_err(|err| format!("remove release {}: {err}", path.display()))?;
        }
    }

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

/// Format human-readable GC summary matching Python `cli.py` output.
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
    use crate::release::{ManifestMember, REGULAR_ARCHIVE_MODE, write_file_with_mode};

    fn make_release(
        releases_root: &Path,
        upstream_ver: &str,
        payload_digest: &str,
        payload_bytes: &[u8],
    ) -> (String, String) {
        let manifest = ReleaseManifest::build(
            upstream_ver.to_string(),
            vec![ManifestMember {
                arcname: "config.json".to_string(),
                mode: REGULAR_ARCHIVE_MODE,
                sha256: sbm_crypto::sha256_hex(upstream_ver.as_bytes()),
                size: 10,
                src: "server/config.json".to_string(),
            }],
            Vec::new(),
            vec![payload_digest.to_string()],
        )
        .unwrap();
        let name = format!("rel-{}", &manifest.release_id[..12]);
        let dir = releases_root.join(&name);
        fs::create_dir_all(dir.join("server")).unwrap();
        fs::write(dir.join("server/config.json"), b"0123456789").unwrap();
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
        (name, manifest.release_id)
    }

    #[test]
    fn gc_protects_active_release_prunes_unreferenced_payloads_and_fails_closed() {
        let root = std::env::temp_dir().join(format!("sbm-gc-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let releases = root.join("releases");
        fs::create_dir_all(&releases).unwrap();

        let d1 = "1".repeat(64);
        let d2 = "2".repeat(64);
        let d3 = "3".repeat(64);
        let (r1, id1) = make_release(&releases, "1.14.1", &d1, &[0u8; 1000]);
        std::thread::sleep(std::time::Duration::from_millis(20));
        let (r2, _id2) = make_release(&releases, "1.14.2", &d2, &[0u8; 2000]);
        std::thread::sleep(std::time::Duration::from_millis(20));
        let (r3, _id3) = make_release(&releases, "1.14.3", &d3, &[0u8; 3000]);

        // Add marked and unmarked upstream trees.
        fs::create_dir_all(releases.join("store/upstream/linux-amd64/old")).unwrap();
        fs::write(
            releases.join("store/upstream/linux-amd64/old/.upstream-version"),
            "1.14.2\n",
        )
        .unwrap();
        fs::create_dir_all(releases.join("store/upstream/linux-amd64/unmarked")).unwrap();

        // Mark oldest release r1 as active -> keep=1 must retain r3 (newest) AND r1 (active), removing r2.
        let info_path = root.join("release-info.json");
        ReleaseInfo {
            release_dir_name: r1.clone(),
            commit_sha: "deadbeef".to_string(),
            dirty: false,
            date: "20261209".to_string(),
            upstream_version: "1.14.1".to_string(),
            sbm_version: Some("1.0.0".to_string()),
            deployment_host: Some("vpn.example.com".to_string()),
            release_id: Some(id1),
            client_build_id: None,
        }
        .write(&info_path)
        .unwrap();

        // Dry run deletes nothing.
        let dry = collect_releases(&releases, Some(&info_path), 1, true).unwrap();
        assert_eq!(dry.kept_releases, vec![r3.clone(), r1.clone()]);
        assert_eq!(dry.removed_releases, vec![r2.clone()]);
        assert_eq!(dry.removed_store_entries, 1); // d2
        assert_eq!(dry.removed_upstream_trees, 1); // marked 1.14.2 tree
        assert!(releases.join(&r2).is_dir());

        // Real run deletes r2, d2, and marked upstream tree, preserving unmarked tree.
        let real = collect_releases(&releases, Some(&info_path), 1, false).unwrap();
        assert_eq!(real.removed_releases, vec![r2.clone()]);
        assert!(!releases.join(&r2).exists());
        assert!(releases.join(&r1).is_dir());
        assert!(releases.join(&r3).is_dir());
        assert!(!releases.join("store/payload").join(&d2).exists());
        assert!(releases.join("store/payload").join(&d1).is_dir());
        assert!(!releases.join("store/upstream/linux-amd64/old").exists());
        assert!(
            releases
                .join("store/upstream/linux-amd64/unmarked")
                .is_dir()
        );

        // Fail-closed when retained manifest is corrupted.
        fs::write(releases.join(&r3).join(MANIFEST_FILENAME), "{corrupt").unwrap();
        assert!(collect_releases(&releases, Some(&info_path), 1, false).is_err());

        // Fail-closed when keep < 1.
        assert!(collect_releases(&releases, Some(&info_path), 0, false).is_err());

        // Fail-closed when store/payload is replaced with a symlink escaping outside store.
        #[cfg(unix)]
        {
            let escape_root = root.join("outside-target");
            fs::create_dir_all(escape_root.join("9".repeat(64))).unwrap();
            let bad_rel_root = root.join("bad-releases");
            fs::create_dir_all(bad_rel_root.join("store")).unwrap();
            std::os::unix::fs::symlink(&escape_root, bad_rel_root.join("store/payload")).unwrap();
            assert!(
                collect_releases(&bad_rel_root, None, 1, false)
                    .unwrap_err()
                    .contains("symlinked payload store")
            );
            assert!(escape_root.join("9".repeat(64)).is_dir());
        }

        let _ = fs::remove_dir_all(&root);
    }
}
