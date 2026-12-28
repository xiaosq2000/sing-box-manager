//! Workstation-only orchestration. Neither VPS knows how to connect to the other.
use super::{
    CONFLICT, EdgeReceiptWrite, EdgeState, NodeRosterDigest, Push, STALE_GENERATION, WireNodeRoster,
};
use crate::quota::NodeEnforcementReceipt;
use crate::{
    config::ServerSettings,
    deploy::DeploymentRole,
    identity::HostIdentity,
    operator::resolve_node_ssh_target,
    reconcile::{self, VerificationLevel},
    ssh::{SshSession, shell_quote},
};
use chrono::Utc;
use serde_json::{Value, json};
use std::io::Write;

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
pub(crate) fn state(edge: &SshSession, id: &str, root: &str) -> Result<EdgeState, String> {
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeSyncOutcome {
    Restarted,
    Unchanged,
}

pub(crate) fn live_roster(portal: &SshSession, id: &str) -> Result<WireNodeRoster, String> {
    let raw = portal
        .run_remote_secret(&export_command(id), None)
        .map_err(|e| format!("{e}; deploy Portal first"))?;
    let roster: WireNodeRoster =
        serde_json::from_str(raw.expose_secret()).map_err(|_| "invalid Portal roster")?;
    if roster.format_version != 1 || roster.node_id != id {
        return Err("Portal wire version or node mismatch".into());
    }
    Ok(roster)
}

pub fn record_edge_receipt(
    portal: &SshSession,
    database_identity: &str,
    receipt: &NodeEnforcementReceipt,
) -> Result<bool, String> {
    #[derive(serde::Deserialize)]
    struct Response {
        recorded: bool,
    }
    let input = serde_json::to_vec(&EdgeReceiptWrite {
        database_identity: database_identity.into(),
        receipt: receipt.clone(),
    })
    .map_err(|_| "serialize edge receipt")?;
    let raw = portal.run_remote_secret(
        "sudo -n -u sbm env SBM_LOCAL=1 /usr/local/bin/sbm _record-edge-receipt",
        Some(&input),
    )?;
    serde_json::from_str::<Response>(raw.expose_secret())
        .map(|response| response.recorded)
        .map_err(|_| "invalid Portal receipt response".into())
}

pub fn push(
    portal: &SshSession,
    edge: &SshSession,
    id: &str,
    root: &str,
    package: Option<&str>,
    force: bool,
) -> Result<EdgeSyncOutcome, String> {
    push_inner(portal, edge, id, root, package, force, None)
}
pub(crate) fn push_inner(
    portal: &SshSession,
    edge: &SshSession,
    id: &str,
    root: &str,
    package: Option<&str>,
    force: bool,
    rollback: Option<&super::EdgeRuntimeConfig>,
) -> Result<EdgeSyncOutcome, String> {
    let (outcome, writeback) = push_with_receipt(portal, edge, id, root, package, force, rollback)?;
    if let ReceiptWriteback::Failed(err) = writeback {
        let _ = writeln!(
            std::io::stderr(),
            "WARNING: Edge {id} synced, but Portal receipt writeback failed ({err})"
        );
    }
    Ok(outcome)
}

pub(crate) enum ReceiptWriteback {
    NotApplicable,
    Recorded,
    StaleRejected,
    Failed(String),
}

pub(crate) fn push_with_receipt(
    portal: &SshSession,
    edge: &SshSession,
    id: &str,
    root: &str,
    package: Option<&str>,
    force: bool,
    rollback: Option<&super::EdgeRuntimeConfig>,
) -> Result<(EdgeSyncOutcome, ReceiptWriteback), String> {
    #[derive(serde::Deserialize)]
    struct Receipt {
        outcome: EdgeSyncOutcome,
        applied_generation: Option<i64>,
        roster_digest: Option<String>,
    }

    let runtime = shell_quote(&format!("{root}/config/inventory/runtime.yaml"));
    let operation = package.map_or_else(
        || "_sync-edge".into(),
        |dir| format!("_apply-edge --package-dir {}", shell_quote(dir)),
    );
    let flag = if rollback.is_some() {
        " --allow-spec-drift"
    } else {
        ""
    };
    let command = format!("sudo -n /usr/local/bin/sbm --config {runtime} {operation}{flag}");
    let mut conflict = CONFLICT.to_owned();
    for _ in 0..3 {
        let current = state(edge, id, root)?;
        if package.is_none()
            && (!current.generation_matches_runtime || current.current_generation.is_none())
        {
            return Err("edge generation drift; redeploy edge".into());
        }
        let mut roster = live_roster(portal, id)?;
        // Both Push and its nested roster are strict v1 types on legacy Edges.
        let exported_gen = roster.authorization_generation.take();
        let db_identity = roster.database_identity.clone();
        let roster_digest = roster.roster_digest.clone();
        if let Some(cfg) = rollback {
            if cfg.node_spec_digest() != current.runtime_node_spec_digest {
                return Err("rollback runtime changed".into());
            }
            if cfg.node.snell_port.is_some() && roster.snell_psk.is_none() {
                return Err("live roster lacks snell_psk".into());
            }
        } else if roster.node_spec_digest != current.runtime_node_spec_digest {
            return Err("node_spec_digest mismatch; deploy Portal then Edge".into());
        }
        let input = serde_json::to_vec(&Push {
            expected_revision: current.revision(),
            authorization_generation: if current.supports_generation_fence {
                exported_gen
            } else {
                None
            },
            force,
            roster,
        })
        .map_err(|_| "serialize edge push")?;
        let reply = match edge.run_remote_secret(&command, Some(&input)) {
            Ok(raw) if raw.expose_secret().trim().is_empty() => Receipt {
                outcome: EdgeSyncOutcome::Restarted,
                applied_generation: None,
                roster_digest: None,
            },
            Ok(raw) => serde_json::from_str::<Receipt>(raw.expose_secret())
                .map_err(|_| "invalid edge receipt")?,
            Err(e) if e == CONFLICT || e == STALE_GENERATION => {
                conflict = e;
                continue;
            }
            Err(e) => return Err(e),
        };
        if let Some(applied) = reply.applied_generation
            && Some(applied) != exported_gen
        {
            return Err("edge receipt applied_generation mismatch".into());
        }
        if current.supports_generation_fence
            && exported_gen.is_some()
            && reply.applied_generation != exported_gen
        {
            return Err("edge receipt missing applied_generation".into());
        }
        if let Some(ref digest) = reply.roster_digest
            && digest != &roster_digest
        {
            return Err("edge receipt roster_digest mismatch".into());
        }
        let writeback = if let Some(applied_generation) = exported_gen {
            let receipt = NodeEnforcementReceipt {
                node_id: id.into(),
                applied_generation,
                roster_digest,
                verification_level: match reply.outcome {
                    EdgeSyncOutcome::Restarted => "verified_restarted",
                    EdgeSyncOutcome::Unchanged => "verified_unchanged",
                }
                .into(),
                verified_at_unix: Utc::now().timestamp(),
            };
            match record_edge_receipt(portal, &db_identity, &receipt) {
                Ok(true) => ReceiptWriteback::Recorded,
                Ok(false) => ReceiptWriteback::StaleRejected,
                Err(err) => ReceiptWriteback::Failed(err),
            }
        } else {
            ReceiptWriteback::NotApplicable
        };
        return Ok((reply.outcome, writeback));
    }
    Err(format!("{conflict}; retry sbm sync --node {id}"))
}
pub fn verify_portal_classified(
    s: &ServerSettings,
    portal: &SshSession,
) -> Result<(), crate::identity::IdentityVerifyError> {
    if !HostIdentity::new(DeploymentRole::Portal, s.portal_node_id()).verify_classified(portal)? {
        return Err(crate::identity::IdentityVerifyError::Mismatch(
            "missing Portal identity; deploy Portal first".into(),
        ));
    }
    Ok(())
}

pub fn verified_portal(s: &ServerSettings, portal: &SshSession) -> Result<(), String> {
    verify_portal_classified(s, portal).map_err(crate::identity::IdentityVerifyError::into_message)
}

pub fn sync(s: &ServerSettings, id: &str, root: &str, force: bool) -> Result<(), String> {
    s.require_explicit_edge_access(id)?;
    s.to_edge_runtime_config(id)?;
    let portal = session(s, s.portal_node_id())?;
    verified_portal(s, &portal)?;
    push(&portal, &session(s, id)?, id, root, None, force).map(|_| ())
}

pub fn fanout(
    s: &ServerSettings,
    portal_override: Option<&str>,
    only: Option<&str>,
    root: &str,
    force: bool,
    json: bool,
) -> Result<(), String> {
    let ids = match only {
        Some(id) if id == s.portal_node_id() => return Ok(()),
        Some(id) => vec![id],
        None => s
            .nodes
            .keys()
            .map(String::as_str)
            .filter(|id| *id != s.portal_node_id())
            .collect(),
    };
    // Open at most one Portal session, and none for an empty inventory.
    let mut verified = None;
    run_batch(ids, json, |id| {
        s.require_explicit_edge_access(id)?;
        s.to_edge_runtime_config(id)?;
        let portal = verified
            .get_or_insert_with(|| {
                let p = match portal_override {
                    Some(host) => SshSession::connect(host)?,
                    None => session(s, s.portal_node_id())?,
                };
                verified_portal(s, &p)?;
                Ok::<_, String>(p)
            })
            .as_ref()
            .map_err(Clone::clone)?;
        push(portal, &session(s, id)?, id, root, None, force)
    })
}

fn run_batch(
    ids: Vec<&str>,
    json: bool,
    mut send: impl FnMut(&str) -> Result<EdgeSyncOutcome, String>,
) -> Result<(), String> {
    let mut rows = vec![];
    let mut failed = false;
    if ids.is_empty() && !json {
        let _ = writeln!(
            std::io::stderr(),
            "No edge nodes configured; nothing to sync."
        );
    }
    for id in ids {
        let row = match send(id) {
            Ok(outcome) => {
                if !json {
                    let _ = writeln!(
                        std::io::stderr(),
                        "Edge {id}: {}",
                        match outcome {
                            EdgeSyncOutcome::Restarted => "synced (restarted)",
                            EdgeSyncOutcome::Unchanged => "unchanged",
                        }
                    );
                }
                json!({"node_id":id,"outcome":outcome})
            }
            Err(error) => {
                failed = true;
                let retry = format!("sbm sync --node {id}");
                let _ = writeln!(
                    std::io::stderr(),
                    "Edge {id}: FAILED ({error}) — retry with: {retry}"
                );
                json!({"node_id":id,"outcome":"failed","error":error,"retry":retry})
            }
        };
        rows.push(row)
    }
    if json {
        println!("{}", json!({"nodes":rows}))
    }
    if failed {
        Err("edge sync failed; old access may still be valid".into())
    } else {
        Ok(())
    }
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
    let receipt = reconcile::ReconcileStatus::read(&s.reconcile_status_path);
    if let Some(r) = &receipt {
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
                match crate::sync::service_cert_base(s, path.as_ref()) {
                    Some(base) => {
                        reconcile::read_public_cert_pem_digest_confined(base, path.as_ref())?
                    }
                    None => reconcile::read_public_cert_pem_digest(path.as_ref())?,
                }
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
        let pem = match crate::sync::service_cert_base(s, path) {
            Some(base) => reconcile::read_public_cert_confined(base, path)?,
            None => reconcile::read_public_cert(path)?,
        };
        let (health, remaining) = crate::tls::public_cert_health(true, pem.as_deref());
        if health != "valid" && !reasons.contains(&"tls") {
            reasons.push("tls");
        }
        days = days.into_iter().chain(remaining).min();
    }
    let mut row = report(s.portal_node_id(), reasons, days);
    row["generation"] = json!(
        path.ancestors()
            .nth(3)
            .and_then(|root| std::fs::read_link(root.join("deployments/current")).ok())
            .and_then(|p| p.file_name()?.to_str().map(String::from))
    );
    if let Some(r) = receipt {
        row["database_identity"] = json!(r.identity.database_identity);
        row["execution_digest"] = json!(r.execution.execution_digest);
    }
    Ok(row)
}
pub(crate) fn reports(
    s: &ServerSettings,
    root: &str,
    connect: impl Fn(&str) -> Result<SshSession, String>,
) -> Result<Vec<Value>, String> {
    let portal = connect(s.portal_node_id());
    let mut reports = vec![];
    let identity = portal
        .as_ref()
        .map_err(Clone::clone)
        .and_then(|p| verified_portal(s, p).map(|_| p));
    for id in s.nodes.keys() {
        let mut row = (|| -> Result<Value, String> {
            let portal = identity.clone()?;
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
            let d = digest(portal, id)?;
            let state = state(&connect(id)?, id, root)?;
            let mut row = report(id, compare(&d, &state), state.tls_days_remaining);
            row["revision"] = json!(state.revision());
            row["generation"] = json!(state.current_generation);
            row["node_spec_digest"] = json!(state.runtime_node_spec_digest);
            if let Some(r) = state.status {
                row["database_identity"] = json!(r.database_identity);
                row["roster_digest"] = json!(r.roster_digest);
                row["execution_digest"] = json!(r.execution_digest);
            }
            Ok(row)
        })()
        .unwrap_or_else(|e| json!({"node_id":id,"status":"unknown","reasons":[e]}));
        row["role"] = json!(if id == s.portal_node_id() {
            "portal"
        } else {
            "edge"
        });
        row["name"] = json!(s.redacted_node_name(id, false));
        for key in [
            "generation",
            "revision",
            "tls_days_remaining",
            "database_identity",
            "node_spec_digest",
            "roster_digest",
            "execution_digest",
        ] {
            if row.get(key).is_none() {
                row[key] = Value::Null
            }
        }
        reports.push(row)
    }
    Ok(reports)
}
pub fn status(s: &ServerSettings, root: &str, json: bool) -> Result<(), String> {
    let reports = reports(s, root, |id| session(s, id))?;
    if json {
        println!("{}", json!({"nodes":reports}))
    } else {
        let rows = reports
            .iter()
            .map(|row| {
                let field = |key: &str| row[key].as_str().unwrap_or("-").to_string();
                let name = row["name"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("-")
                    .to_string();
                vec![
                    field("node_id"),
                    name,
                    field("role"),
                    field("status"),
                    field("generation"),
                    row["tls_days_remaining"]
                        .as_i64()
                        .map_or_else(|| "-".into(), |d| format!("{d}d")),
                    row["reasons"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join(", "),
                ]
            })
            .collect::<Vec<_>>();
        println!(
            "{}",
            sbm_ui::Ui::detect().table(
                &[
                    "Node",
                    "Name",
                    "Role",
                    "Status",
                    "Generation",
                    "TLS",
                    "Reasons"
                ],
                &rows
            )
        );
    }
    Ok(())
}
