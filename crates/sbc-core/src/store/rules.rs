//! One signed, offline snapshot pipeline for installation, subscription changes and upgrades.
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::Path;

use super::{Workspace, ensure_store, require_directory};
use crate::model::{ArtifactCatalog, check_core_rule_compatibility};
use crate::paths::{Layout, ensure_private_dir, write_file_atomic};
use crate::portal::PortalClient;
use crate::storage::rule_blob;
use crate::trust::{SubscriptionLink, verify_artifact_bytes};
use sbm_config::rule_snapshot_leaf;

#[derive(Default)]
pub struct StagedRules {
    pub digests: BTreeMap<String, String>,
    updates: BTreeMap<String, Vec<u8>>,
}

impl StagedRules {
    pub async fn fetch(
        portal: &PortalClient,
        link: &SubscriptionLink,
        catalog: &ArtifactCatalog,
        core_version: &str,
        rules_dir: &Path,
    ) -> Result<Self, String> {
        if fs::symlink_metadata(rules_dir).is_ok() {
            require_directory(rules_dir)?;
        }
        check_core_rule_compatibility(core_version, &catalog.minimum_sing_box_version)?;
        let mut staged = Self::default();
        let rules = catalog.resolve_required_rules()?;
        let count = rules.len();
        for (index, (tag, artifact)) in rules.into_iter().enumerate() {
            let leaf = rule_snapshot_leaf(&artifact.path).map_err(|e| e.to_string())?;
            let digest = artifact.sha256.to_ascii_lowercase();
            let blob = rule_blob(&digest)?;
            staged.digests.insert(tag, digest.clone());
            if let Some(bytes) = staged.updates.get(&digest) {
                verify_artifact_bytes(&artifact, bytes)?;
                continue;
            }
            let verified = |name: &str| {
                let path = rules_dir.join(name);
                fs::symlink_metadata(&path).ok()?.is_file().then_some(())?;
                let bytes = fs::read(path).ok()?;
                verify_artifact_bytes(&artifact, &bytes).ok()?;
                Some(bytes)
            };
            if verified(&blob).is_some() {
                continue;
            }
            // Reuse signed v0.3 bytes without moving a file that an old core may be watching.
            let bytes = match verified(leaf) {
                Some(bytes) => bytes,
                None => {
                    portal
                        .download(link, catalog, &artifact.path, Some((index + 1, count)))
                        .await?
                }
            };
            staged.updates.insert(digest, bytes);
        }
        Ok(staged)
    }

    pub fn has_updates(&self) -> bool {
        !self.updates.is_empty()
    }

    /// Validate a staged `sing-box` binary + staged rule-sets + synthesized config inside an
    /// isolated temporary directory via `sing-box check -D <tmp> -c stdin` BEFORE
    /// committing any file to the live installation.
    pub fn validate(
        &self,
        layout: &Layout,
        check_bin: &Path,
        cfg_json: &str,
    ) -> Result<(), String> {
        let workspace = self.prepare_check(layout)?;
        Self::check(&workspace.0, check_bin, cfg_json)
    }

    pub(crate) fn prepare_check(&self, layout: &Layout) -> Result<Workspace, String> {
        let workspace = Workspace::new(layout)?;
        let tmp_root = &workspace.0;
        let tmp_rules = tmp_root.join("rules");
        ensure_private_dir(&tmp_rules)?;
        // Stage exactly the signed set. Copying the whole live directory would let
        // a retired file satisfy a reference that will break after the commit.
        for digest in self
            .digests
            .values()
            .collect::<std::collections::BTreeSet<_>>()
        {
            let leaf = rule_blob(digest)?;
            let retained;
            let bytes = if let Some(bytes) = self.updates.get(digest) {
                bytes
            } else {
                retained = fs::read(layout.rules_dir().join(&leaf))
                    .map_err(|e| format!("read retained snapshot {leaf}: {e}"))?;
                &retained
            };
            if !sbm_crypto::verify_sha256_hex(bytes, digest) {
                return Err(format!(
                    "rule snapshot {leaf} no longer matches the signed manifest"
                ));
            }
            write_file_atomic(&tmp_rules.join(leaf), bytes, 0o600)?;
        }

        Ok(workspace)
    }

    /// The candidate process never writes config or credentials to disk.
    pub(crate) fn check(tmp_root: &Path, check_bin: &Path, cfg_json: &str) -> Result<(), String> {
        let mut check = std::process::Command::new(check_bin);
        crate::paths::hide_background_window(&mut check);
        #[cfg(target_os = "linux")]
        check.env("LD_LIBRARY_PATH", check_bin.parent().unwrap());
        #[cfg(target_os = "macos")]
        check.env("DYLD_LIBRARY_PATH", check_bin.parent().unwrap());
        let mut child = check
            .args(["check", "-D"])
            .arg(tmp_root)
            .arg("-c")
            .arg("stdin")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .map_err(|err| format!("run candidate sing-box check: {err}"))?;
        let sent = child.stdin.take().unwrap().write_all(cfg_json.as_bytes());
        let status = child
            .wait()
            .map_err(|e| format!("wait for sing-box check: {e}"))?;
        if sent.is_err() || !status.success() {
            return Err(
                "candidate sing-box check failed; keeping current installation unchanged"
                    .to_string(),
            );
        }
        Ok(())
    }

    /// Publish only new objects. The atomic state.json replacement is the
    /// commit point. Old cores can keep watching their original paths.
    pub fn publish(&self, rules_dir: &Path) -> Result<usize, String> {
        ensure_store(rules_dir)?;
        let mut count = 0;
        for digest in self
            .digests
            .values()
            .chain(self.updates.keys())
            .collect::<std::collections::BTreeSet<_>>()
        {
            let path = rules_dir.join(rule_blob(digest)?);
            if fs::symlink_metadata(&path).is_ok_and(|m| !m.is_file()) {
                return Err("unexpected non-file in the rule store".into());
            }
            if fs::read(&path).is_ok_and(|b| sbm_crypto::verify_sha256_hex(&b, digest)) {
                continue;
            }
            let bytes = self
                .updates
                .get(digest)
                .ok_or("retained rule changed before publication")?;
            if !sbm_crypto::verify_sha256_hex(bytes, digest) {
                return Err("staged rule no longer matches the signed manifest".into());
            }
            write_file_atomic(&path, bytes, 0o600)?;
            count += 1;
        }
        Ok(count)
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    #[test]
    fn partial_publication_and_retry_never_replace_existing_rule_objects() {
        let dir = std::env::temp_dir().join(format!("sbc-objects-{}", std::process::id()));
        let layout = Layout::in_dir(&dir);
        let rules = layout.rules_dir();
        ensure_private_dir(&rules).unwrap();
        let old = rules.join(rule_blob(&sbm_crypto::sha256_hex(b"live")).unwrap());
        fs::write(&old, b"live").unwrap();
        let mut stage = StagedRules::default();
        for bytes in [b"one", b"two"] {
            stage
                .updates
                .insert(sbm_crypto::sha256_hex(bytes), bytes.to_vec());
        }
        let objects: Vec<_> = stage
            .updates
            .keys()
            .map(|d| rules.join(rule_blob(d).unwrap()))
            .collect();
        // Fail after writing exactly one orphan. No restore step is needed.
        fs::create_dir(&objects[1]).unwrap();
        assert!(stage.publish(&rules).is_err());
        assert_eq!(fs::read(&old).unwrap(), b"live");
        assert!(objects[0].is_file());
        fs::remove_dir(&objects[1]).unwrap();
        use std::os::unix::fs::MetadataExt;
        let original = fs::metadata(&objects[0]).unwrap();
        stage.publish(&rules).unwrap();
        assert_eq!(original.ino(), fs::metadata(&objects[0]).unwrap().ino());
        assert!(objects[1].is_file());
        assert_eq!(fs::read(old).unwrap(), b"live");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn snapshot_validation_aborts_on_failing_check_without_touching_live_files() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("sbc-upg-check-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let layout = Layout {
            config: dir.join("config"),
            data: dir.join("data"),
            exe_suffix: String::new(),
        };
        std::fs::create_dir_all(layout.bin_dir()).unwrap();
        std::fs::create_dir_all(layout.rules_dir()).unwrap();

        let fake_sb = layout.legacy_sing_box_binary();
        std::fs::write(&fake_sb, "#!/bin/sh\nexit 1\n").unwrap();
        std::fs::set_permissions(&fake_sb, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(layout.rules_dir().join("existing.srs"), b"live-rule").unwrap();

        let cfg_json = r#"{"inbounds":[]}"#;
        let mut staged = StagedRules::default();
        let bytes = b"new-bad-rule".to_vec();
        staged
            .digests
            .insert("existing.srs".into(), sbm_crypto::sha256_hex(&bytes));
        staged.updates.insert(sbm_crypto::sha256_hex(&bytes), bytes);
        let err = staged.validate(&layout, &fake_sb, cfg_json).unwrap_err();
        assert!(err.contains("keeping current installation unchanged"));
        assert_eq!(
            std::fs::read(layout.rules_dir().join("existing.srs")).unwrap(),
            b"live-rule"
        );

        // Passing check succeeds and still never touches live files.
        std::fs::write(
            &fake_sb,
            "#!/bin/sh\ntest \"$5\" = stdin && grep inbounds >/dev/null\n",
        )
        .unwrap();
        staged.validate(&layout, &fake_sb, cfg_json).unwrap();
        assert_eq!(
            std::fs::read(layout.rules_dir().join("existing.srs")).unwrap(),
            b"live-rule"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
