//! Mutations must never go through the retrying SSH runner. Only roster pushes may retry.
use super::*;
use sbm::edge::remote;
use sbm::operator::{discover_operator_inventory_path, matches_node_host, resolve_node_ssh_target};
use std::io::Write;

pub(super) const COMMITTED_TRIGGER_FAILED: &str = "sbm: portal_commit=committed_trigger_failed";

#[derive(Debug, PartialEq)]
pub(super) enum Targets<'a> {
    None,
    All,
    One(&'a str),
}

pub(super) fn account_targets(action: &AccountAction) -> Targets<'static> {
    use AccountAction::*;
    match action {
        Add { .. }
        | Enable { .. }
        | Disable { .. }
        | Delete { .. }
        | Rotate { .. }
        | Privilege { .. } => Targets::All,
        Policy {
            mode,
            nodes,
            add_node,
            remove_node,
            prefer,
            ..
        } if [mode, nodes, add_node, remove_node, prefer]
            .iter()
            .any(|v| v.is_some()) =>
        {
            Targets::All
        }
        _ => Targets::None,
    }
}

#[test]
fn privilege_fans_out_but_personal_quota_is_portal_only() {
    assert_eq!(
        account_targets(&AccountAction::Privilege {
            username: "alice".into(),
            state: account::Privilege::On,
            json: false,
        }),
        Targets::All
    );
    assert_eq!(
        account_targets(&AccountAction::Quota {
            username: "alice".into(),
            limit: "unlimited".into(),
            json: false,
        }),
        Targets::None
    );
}

enum PortalCommitState {
    Committed { trigger_ok: bool },
    NotCommitted(String),
    CommitUnknown(String),
}

fn classify(result: std::io::Result<std::process::Output>) -> PortalCommitState {
    use PortalCommitState::*;
    let out = match result {
        Ok(o) => o,
        Err(e) => return CommitUnknown(e.to_string()),
    };
    // Even a closed output pipe must not interrupt revocation.
    let _ = std::io::stdout().write_all(&out.stdout);
    let _ = std::io::stderr().write_all(&out.stderr);
    let err = format!("remote sbm exited with status {}", out.status);
    match out.status.code() {
        Some(0) => Committed { trigger_ok: true },
        _ if String::from_utf8_lossy(&out.stderr)
            .lines()
            .any(|l| l == COMMITTED_TRIGGER_FAILED) =>
        {
            Committed { trigger_ok: false }
        }
        Some(1 | 2 | 126 | 127) => NotCommitted(err),
        _ => CommitUnknown(err),
    }
}

fn forward_and_fanout(
    mutate: impl FnOnce() -> PortalCommitState,
    sync: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    use PortalCommitState::*;
    let portal = match mutate() {
        NotCommitted(e) => return Err(e),
        CommitUnknown(e) => {
            let _ = writeln!(
                std::io::stderr(),
                "WARNING: Portal commit state unknown ({e}); verify before retrying. Mutation not replayed."
            );
            Err("Portal commit state unknown".to_string())
        }
        Committed { trigger_ok } => {
            let _ = writeln!(std::io::stderr(), "Portal: saved");
            if trigger_ok {
                Ok(())
            } else {
                Err("Portal saved but sync trigger failed".into())
            }
        }
    };
    let edges = sync();
    edges.and(portal)
}

pub(super) fn forward(
    cli: &Cli,
    host: &str,
    settings: Option<&ServerSettings>,
    targets: Targets<'_>,
) -> Result<(), String> {
    let args = forward_args_without_remote();
    if targets == Targets::None {
        return forward_over_ssh(host, &args);
    }
    let discovered;
    let mut mismatch = false;
    let settings = if settings.is_none() {
        let root = resolve_project_root();
        let dotenv = load_local_env(&root);
        let explicit = cli.config.is_some()
            || sbm::config::resolve_env_var("SBM_CONFIG", &dotenv)
                .is_some_and(|v| !v.trim().is_empty());
        discovered = discover_operator_inventory_path(
            cli.config.as_deref(),
            &root,
            &dotenv,
            default_operator_dir()
                .as_deref()
                .filter(|_| !cli.no_edge_sync),
        )?
        .map(|p| ServerSettings::load_file_with_dotenv(&p, &dotenv))
        .transpose()?;
        mismatch = !explicit
            && discovered
                .as_ref()
                .is_some_and(|s| !matches_node_host(host, s.portal_node()));
        discovered.as_ref().filter(|_| !mismatch)
    } else {
        settings
    };
    if let Some(s) = settings {
        resolve_node_ssh_target(Some(host), s, Some(s.portal_node_id()))?;
    }
    let only = match targets {
        Targets::One(id) => Some(id),
        _ => None,
    };
    if settings.is_some_and(|s| only == Some(s.portal_node_id())) {
        return forward_over_ssh(host, &args);
    }
    forward_and_fanout(
        || classify(forwarding_ssh(host, &args).output()),
        || {
            let retry = only.map_or_else(|| "--all-edges".into(), |id| format!("--node {id}"));
            if cli.no_edge_sync {
                let _ = writeln!(
                    std::io::stderr(),
                    "skipped edge sync (--no-edge-sync); run 'sbm sync {retry}'"
                );
                return Ok(());
            }
            let Some(s) = settings else {
                if mismatch {
                    let _ = writeln!(
                        std::io::stderr(),
                        "WARNING: --remote {host} does not match the workstation inventory Portal; skipped edge sync. Run sbm --config <path> sync {retry} with the matching inventory."
                    );
                } else {
                    let _ = writeln!(
                        std::io::stderr(),
                        "--remote: no workstation inventory; cannot discover edges. Run sbm sync {retry} with an inventory."
                    );
                }
                return Ok(());
            };
            remote::fanout(s, Some(host), only, DEFAULT_REMOTE_ROOT, false, false)
        },
    )
}
