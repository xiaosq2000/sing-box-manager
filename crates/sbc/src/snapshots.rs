//! One signed, offline snapshot pipeline for installation, subscription changes and upgrades.
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use sbc_core::paths::{Layout, ensure_private_dir, write_file_atomic};
use sbc_core::portal::{PortalClient, extract_sing_box_archive};
use sbc_core::storage::rule_blob;
use sbc_core::trust::{SubscriptionLink, verify_artifact_bytes};
use sbm_config::{client_rule_sets, rule_snapshot_leaf};
use sbm_model::{ArtifactKind, ClientManifest, Envelope};

#[derive(Default)]
pub(crate) struct StagedRules {
    pub digests: BTreeMap<String, String>,
    updates: BTreeMap<String, Vec<u8>>,
}

impl StagedRules {
    pub async fn fetch(
        portal: &PortalClient,
        link: &SubscriptionLink,
        manifest: &ClientManifest,
        envelope: &Envelope,
        rules_dir: &Path,
    ) -> Result<Self, String> {
        let mut staged = Self::default();
        for rs in client_rule_sets(envelope).iter() {
            let leaf = rule_snapshot_leaf(&rs.path).map_err(|e| e.to_string())?;
            let artifact = manifest
                .find_rule_set_by_path(&rs.path)
                .or_else(|| {
                    manifest.artifacts.iter().find(|a| {
                        a.kind == ArtifactKind::RuleSet && a.tag.as_deref() == Some(&rs.tag)
                    })
                })
                .ok_or_else(|| format!("rule set {} missing from the signed manifest", rs.tag))?;
            if artifact.tag.as_ref().is_some_and(|tag| tag != &rs.tag) {
                return Err(format!(
                    "rule set {} does not match its manifest tag",
                    rs.tag
                ));
            }
            if staged.digests.keys().any(|s| s.eq_ignore_ascii_case(leaf)) {
                return Err(format!("duplicate rule snapshot filename: {leaf}"));
            }
            let digest = artifact.sha256.to_ascii_lowercase();
            let blob = rule_blob(&digest)?;
            staged.digests.insert(leaf.into(), digest.clone());
            if let Some(bytes) = staged.updates.get(&digest) {
                verify_artifact_bytes(artifact, bytes)?;
                continue;
            }
            let verified = |name: &str| {
                let path = rules_dir.join(name);
                fs::symlink_metadata(&path).ok()?.is_file().then_some(())?;
                let bytes = fs::read(path).ok()?;
                verify_artifact_bytes(artifact, &bytes).ok()?;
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
                        .download_verified_artifact(link, manifest, &artifact.path)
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
    /// isolated temporary directory via `sing-box check -D <tmp> -c <tmp/config.json>` BEFORE
    /// committing any file to the live installation.
    pub fn validate(
        &self,
        layout: &Layout,
        staged_sb: Option<&(Vec<u8>, bool)>,
        cfg_json: &str,
    ) -> Result<(), String> {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        // Stage inside `layout.data` (same executable filesystem as `bin/sing-box`) so hardened
        // hosts mounting `/tmp` with `noexec` can still execute the candidate binary.
        let tmp_root = layout
            .data
            .join(format!(".snapshot-check-{}-{nonce}", std::process::id()));
        ensure_private_dir(&tmp_root)?;
        struct DirGuard(std::path::PathBuf);
        impl Drop for DirGuard {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _guard = DirGuard(tmp_root.clone());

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

        let tmp_cfg = tmp_root.join("config.json");
        write_file_atomic(&tmp_cfg, cfg_json.as_bytes(), 0o600)?;

        let check_bin = if let Some((sb_bytes, is_zip)) = staged_sb {
            let tmp_bin_dir = tmp_root.join("bin");
            ensure_private_dir(&tmp_bin_dir)?;
            extract_sing_box_archive(sb_bytes, *is_zip, &tmp_bin_dir)?
        } else {
            layout.sing_box_binary()
        };

        let mut check = std::process::Command::new(&check_bin);
        #[cfg(target_os = "linux")]
        check.env("LD_LIBRARY_PATH", check_bin.parent().unwrap());
        #[cfg(target_os = "macos")]
        check.env("DYLD_LIBRARY_PATH", check_bin.parent().unwrap());
        let status = check
            .args(["check", "-D"])
            .arg(&tmp_root)
            .arg("-c")
            .arg(&tmp_cfg)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map_err(|err| format!("run candidate sing-box check: {err}"))?;
        if !status.success() {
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
        ensure_private_dir(rules_dir)?;
        for (digest, bytes) in &self.updates {
            let path = rules_dir.join(rule_blob(digest)?);
            if fs::symlink_metadata(&path).is_ok_and(|m| !m.is_file()) {
                return Err("unexpected non-file in the rule store".into());
            }
            if fs::read(&path).is_ok_and(|b| sbm_crypto::verify_sha256_hex(&b, digest)) {
                continue;
            }
            write_file_atomic(&path, bytes, 0o600)?;
        }
        Ok(self.updates.len())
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

        let fake_sb = layout.sing_box_binary();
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
        let err = staged.validate(&layout, None, cfg_json).unwrap_err();
        assert!(err.contains("keeping current installation unchanged"));
        assert_eq!(
            std::fs::read(layout.rules_dir().join("existing.srs")).unwrap(),
            b"live-rule"
        );

        // Passing check succeeds and still never touches live files.
        std::fs::write(&fake_sb, "#!/bin/sh\nexit 0\n").unwrap();
        staged.validate(&layout, None, cfg_json).unwrap();
        assert_eq!(
            std::fs::read(layout.rules_dir().join("existing.srs")).unwrap(),
            b"live-rule"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
