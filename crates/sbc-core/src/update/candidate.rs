//! Offline protocol. The parent owns the lock, the signed inputs and the only
//! writable workspace. The interpreter that will run the config checks it.
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use crate::paths::{Layout, current_euid, write_file_atomic};
use crate::storage::ClientStorage;
use crate::store::StagedRules;

pub(super) fn incompatible(error: impl std::fmt::Display) -> String {
    format!(
        "offline candidate check failed: {error}; use a compatible transitional version or reinstall sbc"
    )
}

fn require_user() -> Result<(), String> {
    if current_euid() == 0 {
        return Err("run sbc upgrade as the unprivileged installation owner, not root".into());
    }
    Ok(())
}

fn receipt(subscription: bool) -> &'static str {
    if subscription {
        "sbc-check-v1:subscription"
    } else {
        "sbc-check-v1:software"
    }
}

#[test]
fn v070_updater_receipts_are_stable() {
    assert_eq!(receipt(true), "sbc-check-v1:subscription");
    assert_eq!(receipt(false), "sbc-check-v1:software");
}

pub(super) async fn run(
    layout: &Layout,
    executable: &Path,
    core: &Path,
    rules: &StagedRules,
    offline_snapshot: bool,
) -> Result<(), String> {
    require_user()?;
    let workspace = rules.prepare_check(layout)?;
    let roles = serde_json::to_vec(&offline_snapshot.then_some(&rules.digests))
        .map_err(|e| e.to_string())?;
    write_file_atomic(&workspace.0.join("roles.json"), &roles, 0o600)?;
    let mut command = tokio::process::Command::new(executable);
    crate::paths::hide_background_window(command.as_std_mut());
    command
        .arg("_verify-candidate")
        .arg("--config-dir")
        .arg(&layout.config)
        .arg("--data-dir")
        .arg(&layout.data)
        .arg("--core")
        .arg(core)
        .arg("--candidate-dir")
        .arg(&workspace.0)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let result = tokio::time::timeout(Duration::from_secs(60), command.output())
        .await
        .map_err(|_| incompatible("timeout"))?
        .map_err(incompatible)?;
    // An older executable that simply exits successfully did not check anything.
    if !result.status.success()
        || result.stdout.trim_ascii() != receipt(offline_snapshot).as_bytes()
    {
        return Err(incompatible(
            "candidate rejected the saved snapshot or software",
        ));
    }
    Ok(())
}

/// Hidden CLI fast path. Do not acquire sbc.lock, initialize services, or use
/// the network here. The explicit paths also work outside the default layout.
pub fn verify_candidate(
    layout: Layout,
    core: &Path,
    candidate_dir: &Path,
) -> Result<&'static str, String> {
    require_user()?;
    let storage = ClientStorage::new(layout);
    let mut state = storage.load_state()?;
    let config = storage.load_config()?;
    let credentials = storage.load_credentials()?.ok_or("missing credentials")?;
    let roles: Option<BTreeMap<String, String>> = serde_json::from_slice(
        &fs::read(candidate_dir.join("roles.json")).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    let subscription = state.envelope.is_some();
    if subscription != roles.is_some() {
        return Err("committed subscription changed during verification".into());
    }
    let json = if let Some(roles) = roles {
        state.rule_role_digests = roles;
        let mut staged = storage.layout().clone();
        staged.data = candidate_dir.to_owned();
        ClientStorage::new(staged).check_local_rules(&state)?;
        storage
            .synthesize_config(
                Layout::current_os(),
                &config,
                &credentials,
                &state,
                false,
                None,
            )?
            .to_json_pretty()
            .map_err(|e| e.to_string())?
    } else {
        "{}".into()
    };
    StagedRules::check(candidate_dir, core, &json)?;
    Ok(receipt(subscription))
}
