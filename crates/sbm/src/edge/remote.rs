//! Workstation-only orchestration. Neither VPS knows how to connect to the other.
use super::{CONFLICT, EdgeState, NodeRosterDigest, Push, WireNodeRoster};
use crate::{
    config::ServerSettings,
    deploy::DeploymentRole,
    identity::HostIdentity,
    operator::resolve_node_ssh_target,
    reconcile::{self, VerificationLevel},
    ssh::{SshSession, shell_quote},
};
use serde_json::{Value, json};

pub fn session(s: &ServerSettings, id: &str) -> Result<SshSession, String> {
    let (_, host) = resolve_node_ssh_target(None, s, Some(id))?;
    SshSession::connect(&host)
}
fn export_command(id: &str) -> String {
    format!(
        "sudo -n -u sbm env SBM_LOCAL=1 /usr/local/bin/sbm _export-node --node {}",
        shell_quote(id)
    )
}
pub fn digest(portal: &SshSession, id: &str) -> Result<NodeRosterDigest, String> {
    let out = portal
        .run_remote_secret(&format!("{} --digest-only", export_command(id)), None)
        .map_err(|e| format!("{e}; deploy Portal first with {id} and node_secrets"))?;
    let d: NodeRosterDigest = serde_json::from_str(out.expose_secret())
        .map_err(|_| "invalid Portal response; deploy Portal first")?;
    if d.node_id != id || d.format_version != 1 {
        return Err("Portal wire version or node mismatch".into());
    }
    Ok(d)
}
fn state(edge: &SshSession, id: &str, root: &str) -> Result<EdgeState, String> {
    if !HostIdentity::new(DeploymentRole::Edge, id).verify(edge)? {
        return Err("missing edge identity; provision first".into());
    }
    let runtime = shell_quote(&format!("{root}/config/inventory/runtime.yaml"));
    let out = edge.run_remote_secret(
        &format!("sudo -n /usr/local/bin/sbm --config {runtime} _edge-state"),
        None,
    )?;
    let s: EdgeState =
        serde_json::from_str(out.expose_secret()).map_err(|_| "invalid edge handshake")?;
    if s.wire_version != 1 || s.role != "edge" || s.node_id != id {
        return Err("incompatible edge wire version or identity".into());
    }
    Ok(s)
}
pub fn push(
    portal: &SshSession,
    edge: &SshSession,
    id: &str,
    root: &str,
    package: Option<&str>,
    force: bool,
) -> Result<(), String> {
    let runtime = shell_quote(&format!("{root}/config/inventory/runtime.yaml"));
    let operation = package.map_or_else(
        || "_sync-edge".into(),
        |dir| format!("_apply-edge --package-dir {}", shell_quote(dir)),
    );
    let command = format!("sudo -n /usr/local/bin/sbm --config {runtime} {operation}");
    for _ in 0..3 {
        let current = state(edge, id, root)?;
        if package.is_none()
            && (!current.generation_matches_runtime || current.current_generation.is_none())
        {
            return Err("edge generation drift; redeploy edge".into());
        }
        let raw = portal
            .run_remote_secret(&export_command(id), None)
            .map_err(|e| format!("{e}; deploy Portal first"))?;
        let roster: WireNodeRoster =
            serde_json::from_str(raw.expose_secret()).map_err(|_| "invalid Portal roster")?;
        if roster.format_version != 1
            || roster.node_id != id
            || roster.node_spec_digest != current.runtime_node_spec_digest
        {
            return Err(
                "node_spec_digest or wire identity mismatch; deploy Portal then Edge".into(),
            );
        }
        let input = serde_json::to_vec(&Push {
            expected_revision: current.revision(),
            force,
            roster,
        })
        .map_err(|_| "serialize edge push")?;
        match edge.run_remote_secret(&command, Some(&input)) {
            Ok(_) => return Ok(()),
            Err(e) if e == CONFLICT => continue,
            Err(e) => return Err(e),
        }
    }
    Err(format!("{CONFLICT}; retry sbm sync --node {id}"))
}
pub fn sync(s: &ServerSettings, id: &str, root: &str, force: bool) -> Result<(), String> {
    s.require_explicit_edge_access(id)?;
    s.to_edge_runtime_config(id)?;
    let portal = session(s, s.portal_node_id())?;
    HostIdentity::new(DeploymentRole::Portal, s.portal_node_id()).verify(&portal)?;
    push(&portal, &session(s, id)?, id, root, None, force)
}
pub fn compare(d: &NodeRosterDigest, s: &EdgeState) -> Vec<&'static str> {
    let mut reasons = vec![];
    if !s.generation_matches_runtime || s.current_generation.is_none() {
        reasons.push("generation")
    }
    if !s.sing_box_active {
        reasons.push("sing_box_inactive")
    }
    if !matches!(s.tls_status.as_str(), "valid" | "disabled") {
        reasons.push("tls")
    }
    if s.runtime_node_spec_digest != d.node_spec_digest {
        reasons.push("node_spec_digest")
    }
    let Some(r) = &s.status else {
        reasons.push("missing_receipt");
        return reasons;
    };
    if d.database_identity != r.database_identity {
        reasons.push("database_identity")
    }
    if d.node_spec_digest != r.node_spec_digest && !reasons.contains(&"node_spec_digest") {
        reasons.push("node_spec_digest")
    }
    if d.roster_digest != r.roster_digest {
        reasons.push("roster_digest")
    }
    if r.verification_level == VerificationLevel::Unverified {
        reasons.push("unverified")
    }
    if s.sing_box_invocation_id.as_ref() != Some(&r.service_instance) {
        reasons.push("InvocationID")
    }
    if s.live_config_sha256.as_ref() != Some(&r.config_sha256)
        || s.live_cert_pem_sha256 != r.cert_pem_sha256
        || r.execution_digest
            != reconcile::execution_digest(&r.config_sha256, s.live_cert_pem_sha256.as_deref())
    {
        reasons.push("execution_digest")
    }
    reasons
}
fn report(id: &str, reasons: Vec<&str>, days: Option<i64>) -> Value {
    json!({"node_id":id,"status":if reasons.is_empty(){"in_sync"}else{"drifted"},"reasons":reasons,"tls_days_remaining":days})
}
pub fn portal_report(s: &ServerSettings, path: &std::path::Path) -> Result<Value, String> {
    let mut reasons = vec![];
    if crate::sync::verify_generation(path).is_err() {
        reasons.push("generation")
    }
    if !crate::sync::active("sbm.service")? {
        reasons.push("portal_inactive")
    }
    if !crate::sync::active(&s.sing_box_service)? {
        reasons.push("sing_box_inactive")
    }
    if let Some(r) = reconcile::ReconcileStatus::read(&s.reconcile_status_path) {
        if r.identity.node_id != s.portal_node_id() {
            reasons.push("node_id")
        }
        if !r.execution.verified() {
            reasons.push("unverified")
        }
        if crate::sync::service_instance(&s.sing_box_service).ok() != r.execution.service_instance {
            reasons.push("InvocationID")
        }
        let cert = match s.portal_node().tls.certificate_path.as_deref() {
            Some(path) if s.portal_node().tls.enabled => {
                reconcile::read_public_cert_pem_digest(path.as_ref())?
            }
            _ => None,
        };
        if !std::fs::read_to_string(&s.server_config_path).is_ok_and(|c| {
            reconcile::execution_digest(&c, cert.as_deref()) == r.execution.execution_digest
        }) {
            reasons.push("execution_digest")
        }
    } else {
        reasons.push("missing_receipt")
    }
    let tls = &s.portal_node().tls;
    let portal =
        (s.portal.https.mode != crate::config::HttpsMode::Off).then(|| s.portal_tls_paths().0);
    let node = tls
        .certificate_path
        .as_deref()
        .filter(|_| tls.enabled)
        .map(std::path::Path::new);
    let mut days = None;
    if tls.enabled && node.is_none() {
        reasons.push("tls");
    }
    for path in [portal.as_deref(), node].into_iter().flatten() {
        let pem = reconcile::read_public_cert(path)?;
        let (health, remaining) = crate::tls::public_cert_health(true, pem.as_deref());
        if health != "valid" && !reasons.contains(&"tls") {
            reasons.push("tls");
        }
        days = days.into_iter().chain(remaining).min();
    }
    Ok(report(s.portal_node_id(), reasons, days))
}
pub(crate) fn reports(
    s: &ServerSettings,
    root: &str,
    connect: impl Fn(&str) -> Result<SshSession, String>,
) -> Result<Vec<Value>, String> {
    let portal = connect(s.portal_node_id())?;
    let mut reports = vec![];
    let identity = HostIdentity::new(DeploymentRole::Portal, s.portal_node_id()).verify(&portal);
    for id in s.nodes.keys() {
        let row = (|| -> Result<Value, String> {
            identity.as_ref().map_err(Clone::clone)?;
            if id == s.portal_node_id() {
                let raw = portal.run_remote_secret(
                    "sudo -n env SBM_LOCAL=1 /usr/local/bin/sbm _portal-state",
                    None,
                )?;
                let value: Value = serde_json::from_str(raw.expose_secret())
                    .map_err(|_| "invalid Portal response")?;
                if value["node_id"].as_str() != Some(id) {
                    return Err("Portal identity mismatch".into());
                }
                return Ok(value);
            }
            let d = digest(&portal, id)?;
            let state = state(&connect(id)?, id, root)?;
            Ok(report(id, compare(&d, &state), state.tls_days_remaining))
        })()
        .unwrap_or_else(|e| json!({"node_id":id,"status":"unknown","reasons":[e]}));
        reports.push(row)
    }
    Ok(reports)
}
pub fn status(s: &ServerSettings, root: &str, json: bool) -> Result<(), String> {
    let reports = reports(s, root, |id| session(s, id))?;
    if json {
        println!("{}", json!({"nodes":reports}))
    } else {
        for row in reports {
            println!(
                "{}: {} {} TLS days: {}",
                row["node_id"].as_str().unwrap_or("?"),
                row["status"].as_str().unwrap_or("unknown"),
                row["reasons"],
                row["tls_days_remaining"]
            )
        }
    }
    Ok(())
}
