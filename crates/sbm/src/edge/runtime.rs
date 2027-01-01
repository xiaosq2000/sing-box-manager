//! All receipt comparisons and writes happen inside the dataplane lock.
use super::{EdgeRuntimeConfig, MAX_WIRE, Push};
use crate::{
    deploy::{DeploymentGenerationMeta, DeploymentRole},
    reconcile::{self, VerificationLevel},
    sync,
};
use chrono::Utc;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
    process::Command,
};

pub const CONFLICT: &str = "EDGE_REVISION_CONFLICT";
pub const STALE_GENERATION: &str = "EDGE_STALE_GENERATION";

// Keep status.json readable by strict v1 rollback binaries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EdgeAuthorizationFence {
    pub format_version: u32,
    pub node_id: String,
    pub database_identity: String,
    pub applied_generation: i64,
    pub updated_at: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EdgeStatus {
    pub format_version: u32,
    pub role: String,
    pub node_id: String,
    pub database_identity: String,
    pub revision: u64,
    pub node_spec_digest: String,
    pub roster_digest: String,
    pub config_sha256: String,
    pub cert_pem_sha256: Option<String>,
    pub execution_digest: String,
    pub service_instance: String,
    pub verification_level: VerificationLevel,
    pub verified_at: String,
    pub updated_at: String,
}
#[derive(Debug, Serialize, Deserialize)]
pub struct EdgeState {
    pub role: String,
    pub node_id: String,
    pub wire_version: u32,
    #[serde(default)]
    pub supports_generation_fence: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applied_generation: Option<i64>,
    pub current_generation: Option<String>,
    pub generation_matches_runtime: bool,
    pub runtime_node_spec_digest: String,
    pub status: Option<EdgeStatus>,
    pub sing_box_active: bool,
    pub sing_box_invocation_id: Option<String>,
    pub tls_status: String,
    pub tls_days_remaining: Option<i64>,
    pub live_cert_pem_sha256: Option<String>,
    pub live_config_sha256: Option<String>,
}
impl EdgeState {
    pub fn revision(&self) -> u64 {
        self.status.as_ref().map_or(0, |s| s.revision)
    }
}
fn sha(data: impl AsRef<[u8]>) -> String {
    format!("{:x}", Sha256::digest(data))
}

impl EdgeRuntimeConfig {
    pub(crate) fn validate_installed_paths(&self) -> Result<(), String> {
        use crate::config::*;
        if self.server_config_path != Path::new(DEFAULT_SERVER_CONFIG_PATH)
            || self.tls_storage_dir != Path::new(DEFAULT_TLS_DIR)
            || self.sing_box_binary != Path::new(DEFAULT_SING_BOX_BINARY)
            || self.reconcile_status_path != Path::new(DEFAULT_RECONCILE_STATUS_PATH)
        {
            return Err("edge paths disagree with installed unit or lock".into());
        }
        Ok(())
    }
    fn status(&self) -> Result<Option<EdgeStatus>, String> {
        let bytes = match fs::read(&self.reconcile_status_path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.to_string()),
        };
        let s: EdgeStatus = serde_json::from_slice(&bytes)
            .map_err(|_| "invalid edge receipt; refusing to reset revision")?;
        if s.format_version != 1 || s.role != "edge" || s.node_id != self.node_id || s.revision == 0
        {
            return Err("invalid edge receipt identity".into());
        }
        Ok(Some(s))
    }
    fn fence_path(&self) -> PathBuf {
        self.reconcile_status_path.with_file_name("edge-fence.json")
    }
    fn read_fence(&self) -> Result<Option<EdgeAuthorizationFence>, String> {
        let bytes = match fs::read(self.fence_path()) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.to_string()),
        };
        let fence: EdgeAuthorizationFence =
            serde_json::from_slice(&bytes).map_err(|_| "invalid edge authorization fence")?;
        if fence.format_version != 1
            || fence.node_id != self.node_id
            || fence.database_identity.is_empty()
            || fence.applied_generation < 1
        {
            return Err("invalid edge authorization fence identity or generation".into());
        }
        Ok(Some(fence))
    }
    fn write_fence(&self, database_identity: &str, applied_generation: i64) -> Result<(), String> {
        if applied_generation < 1 {
            return Err("invalid authorization generation".into());
        }
        let bytes = serde_json::to_vec(&EdgeAuthorizationFence {
            format_version: 1,
            node_id: self.node_id.clone(),
            database_identity: database_identity.into(),
            applied_generation,
            updated_at: Utc::now().to_rfc3339(),
        })
        .map_err(|e| e.to_string())?;
        reconcile::publish_file(&self.fence_path(), &bytes)
    }
    fn pem(&self) -> Result<Option<Vec<u8>>, String> {
        match self.target() {
            Some(t) if t.cert_path.starts_with(&self.tls_storage_dir) => {
                reconcile::read_public_cert_confined(&self.tls_storage_dir, &t.cert_path)
            }
            Some(t) => reconcile::read_public_cert(&t.cert_path),
            None => Ok(None),
        }
    }
    fn cert_hash(&self) -> Result<Option<String>, String> {
        let cert = self.pem()?.map(sha);
        if self.node.tls.enabled && cert.is_none() {
            return Err("missing edge certificate".into());
        }
        Ok(cert)
    }
    fn config_hash(&self) -> Option<String> {
        fs::read(&self.server_config_path).ok().map(sha)
    }
    fn instance(&self) -> Result<Option<String>, String> {
        if sync::active(&self.sing_box_service)? {
            Ok(Some(sync::service_instance(&self.sing_box_service)?))
        } else {
            Ok(None)
        }
    }
    fn state(&self, path: &Path) -> Result<EdgeState, String> {
        let instance = self.instance()?;
        let pem = self.pem()?;
        let (tls_status, tls_days_remaining) =
            crate::tls::public_cert_health(self.node.tls.enabled, pem.as_deref());
        let current_generation = deployment_dir(path)
            .and_then(|dir| fs::read_link(dir).ok())
            .and_then(|p| p.file_name()?.to_str().map(String::from));
        let status = self.status()?;
        let fence = self.read_fence()?;
        Ok(EdgeState {
            supports_generation_fence: true,
            applied_generation: fence
                .filter(|f| {
                    status
                        .as_ref()
                        .is_none_or(|s| s.database_identity == f.database_identity)
                })
                .map(|f| f.applied_generation),
            wire_version: 1,
            role: self.role.clone(),
            node_id: self.node_id.clone(),
            current_generation,
            generation_matches_runtime: sync::verify_generation(path).is_ok(),
            runtime_node_spec_digest: self.node_spec_digest(),
            status,
            sing_box_active: instance.is_some(),
            sing_box_invocation_id: instance,
            tls_status: tls_status.into(),
            tls_days_remaining,
            live_cert_pem_sha256: pem.map(sha),
            live_config_sha256: self.config_hash(),
        })
    }
    fn staged<'a>(
        &self,
        path: &'a Path,
    ) -> Result<Option<(&'a Path, DeploymentGenerationMeta)>, String> {
        let Some(current) = deployment_dir(path) else {
            return Ok(None);
        };
        let deps = current.parent().ok_or("invalid deployments root")?;
        let pending = deps.join(".edge-cutover");
        if !pending.try_exists().map_err(|e| e.to_string())? {
            return Ok(None);
        }
        let target = fs::read_to_string(pending.join("target")).map_err(|_| "cutover not ready")?;
        crate::deploy::validate_generation_dir_name(&target)?;
        let dir = deps.join(&target);
        let mut meta: DeploymentGenerationMeta =
            serde_json::from_slice(&fs::read(dir.join("meta.json")).map_err(|e| e.to_string())?)
                .map_err(|_| "invalid staged meta")?;
        crate::release::validate_release_dir_name(&meta.release_dir_name)?;
        if pending.join("rollback").exists() {
            let previous = fs::read_to_string(pending.join("rollback"))
                .map_err(|_| "missing rollback source")?;
            crate::deploy::validate_generation_dir_name(&previous)?;
            meta.previous_generation = Some(previous);
            meta.node_id.get_or_insert_with(|| self.node_id.clone());
        }
        if meta.role != DeploymentRole::Edge
            || meta.node_id.as_ref() != Some(&self.node_id)
            || meta.generation_id != target
            || meta.previous_generation.as_deref().map(Path::new)
                != fs::read_link(current).ok().as_deref()
            || fs::read(path).map_err(|e| e.to_string())?
                != fs::read(dir.join("runtime.yaml")).map_err(|e| e.to_string())?
        {
            return Err("staged generation mismatch".into());
        }
        Ok(Some((path.ancestors().nth(3).ok_or("invalid root")?, meta)))
    }
    fn renew(&self, prior: Option<EdgeStatus>) -> Result<(), String> {
        let Some(mut status) = prior else {
            return Ok(());
        };
        let Some(instance) = self.instance()? else {
            return Ok(());
        };
        if self.config_hash().as_ref() != Some(&status.config_sha256)
            || status.node_spec_digest != self.node_spec_digest()
        {
            return Err("edge config drift; run sbm sync --node before TLS reconciliation".into());
        }
        let cert = self.cert_hash()?;
        if cert == status.cert_pem_sha256 && instance == status.service_instance {
            return Ok(());
        }
        if !Command::new(&self.sing_box_binary)
            .args(["check", "-c"])
            .arg(&self.server_config_path)
            .output()
            .map_err(|e| e.to_string())?
            .status
            .success()
        {
            return Err("sing-box check failed after TLS renewal".into());
        }
        if !sync::active(&self.sing_box_service)? {
            return Ok(());
        }
        status.cert_pem_sha256 = cert;
        sync::restart_and_verify_service(&self.sing_box_service)?;
        status.commit(self, Some(&instance))
    }
    fn push(
        &self,
        prior: Option<EdgeStatus>,
        push: Push,
        rollback: bool,
        install: Option<&sync::ApplyNodeOptions<'_>>,
    ) -> Result<i64, String> {
        let fence = self.read_fence()?;
        let revision = prior.as_ref().map_or(0, |s| s.revision);
        if revision != push.expected_revision {
            return Err(CONFLICT.into());
        }
        let d = push.roster.summary();
        if let (Some(a), Some(b)) = (push.authorization_generation, d.authorization_generation)
            && a != b
        {
            return Err("authorization generation mismatch".into());
        }
        let generation = push
            .authorization_generation
            .or(d.authorization_generation)
            .ok_or(STALE_GENERATION)?;
        if generation < 1 {
            return Err("invalid authorization generation".into());
        }
        let applied = fence
            .filter(|f| f.database_identity == d.database_identity)
            .map(|f| f.applied_generation);
        if applied.is_some_and(|prior| generation < prior) {
            return Err(STALE_GENERATION.into());
        }
        let rendered = push.roster.render_for(self, rollback)?;
        let config_sha256 = sha(&rendered);
        let cert_pem_sha256 = self.cert_hash()?;
        let execution_digest =
            reconcile::execution_digest(&config_sha256, cert_pem_sha256.as_deref());
        let instance = self.instance()?;
        if install.is_none()
            && !push.force
            && let Some(mut s) = prior
            && s.verification_level != VerificationLevel::Unverified
            && s.database_identity == d.database_identity
            && s.node_spec_digest == d.node_spec_digest
            && s.roster_digest == d.roster_digest
            && s.execution_digest == execution_digest
            && s.config_sha256 == config_sha256
            && s.cert_pem_sha256 == cert_pem_sha256
            && instance.as_ref() == Some(&s.service_instance)
            && self.config_hash().as_ref() == Some(&config_sha256)
        {
            s.verification_level = VerificationLevel::VerifiedUnchanged;
            // A no-op preserves the revision, but must still fence older rosters.
            if applied != Some(generation) {
                self.write_fence(&d.database_identity, generation)?;
            }
            s.publish(self)?;
            return Ok(generation);
        }
        let status = EdgeStatus {
            format_version: 1,
            role: "edge".into(),
            node_id: d.node_id,
            database_identity: d.database_identity.clone(),
            revision,
            node_spec_digest: self.node_spec_digest(),
            roster_digest: d.roster_digest,
            config_sha256,
            cert_pem_sha256,
            execution_digest,
            service_instance: String::new(),
            verification_level: VerificationLevel::Unverified,
            verified_at: String::new(),
            updated_at: String::new(),
        };
        if let Some(opts) = install {
            sync::install_dataplane(opts, &self.sing_box_service, &rendered, |prev| {
                if let Some(path) = opts.config_path
                    && let Some((root, meta)) = self.staged(path)?
                {
                    publish_generation(root, &meta)?;
                    status.commit(self, prev)?;
                    // The receipt is durable: cleanup must never trigger dataplane rollback.
                    if let Err(err) = fs::remove_dir_all(root.join("deployments/.edge-cutover")) {
                        eprintln!("edge committed; cutover cleanup failed: {err}");
                    }
                    return Ok(());
                }
                status.commit(self, prev)
            })?;
        } else {
            let opts = sync::SyncOptions {
                output_path: &self.server_config_path,
                sing_box_binary: &self.sing_box_binary,
                systemd_service: &self.sing_box_service,
                dry_run: false,
                reload_service: true,
                force: push.force,
                reconcile: false,
            };
            sync::replace_config(
                &opts,
                &rendered,
                || Ok(true),
                || status.commit(self, instance.as_deref()),
            )?;
        }
        // Once status is committed, a fence I/O error must not roll back the dataplane.
        self.write_fence(&d.database_identity, generation)?;
        Ok(generation)
    }
}
fn publish_generation(root: &Path, meta: &DeploymentGenerationMeta) -> Result<(), String> {
    let link = |target: &str, name: &str| -> Result<(), String> {
        if !Command::new("ln")
            .args(["-sfn", target])
            .arg(root.join(name))
            .status()
            .map_err(|e| e.to_string())?
            .success()
        {
            return Err(format!("publish {name} failed"));
        }
        Ok(())
    };
    if let Some(previous) = &meta.previous_generation {
        crate::deploy::validate_generation_dir_name(previous)?;
        link(previous, "deployments/previous")?
    }
    link(&meta.release_dir_name, "releases/current")?;
    link(&meta.generation_id, "deployments/current")?;
    if !Command::new("systemctl")
        .args(["enable", "--now", "sbm-tls.timer"])
        .status()
        .map_err(|e| e.to_string())?
        .success()
    {
        return Err("enable sbm-tls.timer failed".into());
    }
    Ok(())
}
fn deployment_dir(path: &Path) -> Option<std::path::PathBuf> {
    if !path.ends_with("config/inventory/runtime.yaml") {
        return None;
    }
    Some(path.ancestors().nth(3)?.join("deployments/current"))
}

impl EdgeStatus {
    fn commit(mut self, cfg: &EdgeRuntimeConfig, previous: Option<&str>) -> Result<(), String> {
        self.service_instance = sync::service_instance(&cfg.sing_box_service)?;
        if Some(self.service_instance.as_str()) == previous {
            return Err("restart did not change InvocationID".into());
        }
        if cfg.cert_hash()? != self.cert_pem_sha256
            || cfg.config_hash().as_ref() != Some(&self.config_sha256)
        {
            return Err("edge dataplane changed during restart".into());
        }
        self.revision = self
            .revision
            .checked_add(1)
            .ok_or("edge revision exhausted")?;
        self.execution_digest =
            reconcile::execution_digest(&self.config_sha256, self.cert_pem_sha256.as_deref());
        self.verified_at = Utc::now().to_rfc3339();
        self.verification_level = VerificationLevel::VerifiedRestarted;
        self.publish(cfg)
    }
    fn publish(mut self, cfg: &EdgeRuntimeConfig) -> Result<(), String> {
        self.updated_at = Utc::now().to_rfc3339();
        reconcile::publish_file(
            &cfg.reconcile_status_path,
            &serde_json::to_vec(&self).map_err(|e| e.to_string())?,
        )
    }
}

pub enum Operation<'a> {
    State,
    Renew,
    Sync,
    Apply(&'a Path, bool),
}
pub fn run(path: &Path, sysroot: Option<&Path>, op: Operation<'_>) -> Result<(), String> {
    #[cfg(unix)]
    if sysroot.is_none() && !sync::is_running_as_root() {
        return Err("edge operations require root".into());
    }
    let config = sync::sysroot_join(sysroot, crate::config::DEFAULT_SERVER_CONFIG_PATH);
    let _lock = sync::acquire_sync_lock(config.parent().ok_or("invalid config path")?)?;
    let mut cfg = EdgeRuntimeConfig::load(path)?;
    if let Some(root) = sysroot {
        cfg.server_config_path = config;
        cfg.reconcile_status_path =
            sync::sysroot_join(Some(root), crate::config::DEFAULT_RECONCILE_STATUS_PATH);
        cfg.sing_box_binary =
            sync::sysroot_join(Some(root), crate::config::DEFAULT_SING_BOX_BINARY);
    } else {
        cfg.validate_installed_paths()?;
    }
    if matches!(op, Operation::State) {
        println!(
            "{}",
            serde_json::to_string(&cfg.state(path)?).map_err(|e| e.to_string())?
        );
        return Ok(());
    }
    if sysroot.is_none() {
        let identity = crate::identity::HostIdentity::new(DeploymentRole::Edge, &cfg.node_id);
        identity.check(
            &fs::read_to_string(crate::identity::FILE).map_err(|_| "missing host identity")?,
        )?;
    }
    let rollback = matches!(op, Operation::Apply(_, true));
    if let Some((root, meta)) = cfg.staged(path)? {
        if matches!(op, Operation::Apply(..))
            && rollback != root.join("deployments/.edge-cutover/rollback").exists()
        {
            return Err("spec drift allowed only for a staged rollback".into());
        }
        match op {
            Operation::Renew => return Ok(()),
            Operation::Apply(package, _)
                if package
                    == root
                        .join("releases")
                        .join(&meta.release_dir_name)
                        .join("server") => {}
            _ => return Err("edge deployment in progress or wrong package".into()),
        }
    } else {
        if rollback {
            return Err("rollback requires staged generation".into());
        }
        sync::verify_generation(path)?
    }
    let prior = cfg.status()?;
    if matches!(op, Operation::Renew) {
        return cfg.renew(prior);
    }
    let mut input = Vec::new();
    std::io::stdin()
        .lock()
        .take(MAX_WIRE as u64 + 1)
        .read_to_end(&mut input)
        .map_err(|e| e.to_string())?;
    if input.len() > MAX_WIRE {
        return Err("edge push exceeds 8 MiB".into());
    }
    let push = serde_json::from_slice(&input).map_err(|_| "invalid edge push")?;
    let opts = match op {
        Operation::Apply(package_dir, _) => Some(sync::ApplyNodeOptions {
            sysroot,
            package_dir,
            config_path: Some(path),
            after_migration: false,
        }),
        _ => None,
    };
    let applied_generation = cfg.push(prior, push, rollback, opts.as_ref())?;
    let receipt = cfg.status()?.ok_or("missing edge receipt")?;
    let outcome = if receipt.verification_level == VerificationLevel::VerifiedUnchanged {
        "unchanged"
    } else {
        "restarted"
    };
    println!(
        "{}",
        serde_json::json!({
            "outcome": outcome,
            "revision": receipt.revision,
            "roster_digest": receipt.roster_digest,
            "applied_generation": applied_generation,
            "verified_at_unix": Utc::now().timestamp(),
        })
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ServerSettings;

    #[test]
    fn read_fence_rejects_structurally_invalid_files_and_fence_blocks_downgrades() {
        let dir = std::env::temp_dir().join(format!(
            "sbm-edge-fence-unit-{}-{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap()
        ));
        fs::create_dir_all(&dir).unwrap();
        let yaml = r#"
sing_box_version: 1.14.10
portal:
  node: main
  host: vpn.example.com
  https: { mode: off }
  health_host: 127.0.0.1
  health_port: 47071
nodes:
  main:
    host: vpn.example.com
    ip: 198.51.100.1
    tls: { enabled: false }
  edge:
    access: explicit
    host: edge.example.com
    ip: 198.51.100.2
    tls: { enabled: false }
"#;
        let settings = ServerSettings::load_from_yaml_str(yaml, "fixture", None).unwrap();
        let mut cfg = settings.to_edge_runtime_config("edge").unwrap();
        cfg.reconcile_status_path = dir.join("status.json");
        let fence_path = cfg.fence_path();
        assert!(cfg.read_fence().unwrap().is_none());

        for bad in [
            "{",
            r#"{"format_version":2,"node_id":"edge","database_identity":"db1","applied_generation":1,"updated_at":"2026-01-01T00:00:00Z"}"#,
            r#"{"format_version":1,"node_id":"other","database_identity":"db1","applied_generation":1,"updated_at":"2026-01-01T00:00:00Z"}"#,
            r#"{"format_version":1,"node_id":"edge","database_identity":"","applied_generation":1,"updated_at":"2026-01-01T00:00:00Z"}"#,
            r#"{"format_version":1,"node_id":"edge","database_identity":"db1","applied_generation":0,"updated_at":"2026-01-01T00:00:00Z"}"#,
            r#"{"format_version":1,"node_id":"edge","database_identity":"db1","applied_generation":1,"updated_at":"2026-01-01T00:00:00Z","extra":true}"#,
        ] {
            fs::write(&fence_path, bad).unwrap();
            assert!(cfg.read_fence().is_err(), "expected invalid fence: {bad}");
        }

        let dummy_roster = |generation: Option<i64>| {
            let mut r: super::super::WireNodeRoster = serde_json::from_value(serde_json::json!({
                "format_version": 1,
                "node_id": "edge",
                "database_identity": "db1",
                "node_spec_digest": cfg.node_spec_digest(),
                "roster_digest": "deadbeef",
                "hysteria2_obfs": "obfs",
                "roster": []
            }))
            .unwrap();
            r.authorization_generation = generation;
            r
        };

        // Fresh Edge with no edge-fence.json still rejects missing or non-positive generation.
        let _ = fs::remove_file(&fence_path);
        for (push_gen, expected_err) in [
            (None, STALE_GENERATION),
            (Some(0), "invalid authorization generation"),
        ] {
            let err = cfg
                .push(
                    None,
                    Push {
                        expected_revision: 0,
                        authorization_generation: push_gen,
                        force: true,
                        roster: dummy_roster(None),
                    },
                    false,
                    None,
                )
                .unwrap_err();
            assert!(err.contains(expected_err), "fresh {push_gen:?} -> {err}");
        }
        assert!(!fence_path.exists());

        // Valid fence at generation 5 rejects None, Some(0), and Some(4).
        fs::write(
            &fence_path,
            r#"{"format_version":1,"node_id":"edge","database_identity":"db1","applied_generation":5,"updated_at":"2026-01-01T00:00:00Z"}"#,
        )
        .unwrap();
        let valid = cfg.read_fence().unwrap().unwrap();
        assert_eq!(valid.applied_generation, 5);
        for (push_gen, expected_err) in [
            (None, STALE_GENERATION),
            (Some(0), "invalid authorization generation"),
            (Some(4), STALE_GENERATION),
        ] {
            let err = cfg
                .push(
                    None,
                    Push {
                        expected_revision: 0,
                        authorization_generation: push_gen,
                        force: true,
                        roster: dummy_roster(None),
                    },
                    false,
                    None,
                )
                .unwrap_err();
            assert!(err.contains(expected_err), "{push_gen:?} -> {err}");
        }
        fs::remove_dir_all(dir).unwrap();
    }
}
