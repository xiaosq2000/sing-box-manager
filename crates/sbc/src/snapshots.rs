//! Bind the signed platform archive to the immutable object store.
use sbc_core::model::{ArtifactCatalog, BinaryChangeDecision, compare_semver};
use sbc_core::portal::{PortalClient, TransferEvent};
use sbc_core::storage::{ClientState, ClientStorage};
use sbc_core::store::{StagedCore, StagedRules, verify_core_snapshot};
use sbc_core::trust::SubscriptionLink;

/// Never infer the contents of a legacy bin/ directory from an installed version.
/// Even on a version match, only a complete, verified immutable snapshot is reusable.
pub(crate) async fn stage_core(
    storage: &ClientStorage,
    state: &ClientState,
    portal: &PortalClient,
    link: &SubscriptionLink,
    catalog: &ArtifactCatalog,
    platform: &str,
) -> Result<Option<StagedCore>, String> {
    let installed = state.installed_sing_box_version.as_deref();
    if state.active_core.is_none()
        && let Some(version) = installed
        && compare_semver(&catalog.sing_box_version, version)?.is_lt()
    {
        storage.resolve_active_core_binary(state)?;
        return Ok(None);
    }
    let artifact = catalog.sing_box_archive(platform).ok_or_else(|| {
        format!("signed manifest does not include sing-box for platform {platform}")
    })?;
    if let Some(core) = &state.active_core {
        let intact = verify_core_snapshot(storage.layout(), core).is_ok();
        match BinaryChangeDecision::decide(
            installed.ok_or("missing version for selected sing-box snapshot")?,
            &core.archive_sha256,
            &catalog.sing_box_version,
            &artifact.sha256,
            intact,
        )? {
            BinaryChangeDecision::SkipDowngrade if !intact => {
                return Err("installed sing-box is missing or damaged; refusing downgrade".into());
            }
            BinaryChangeDecision::SkipDowngrade | BinaryChangeDecision::UpToDate => {
                return Ok(None);
            }
            BinaryChangeDecision::RejectSameVersionDigestMismatch => {
                return Err(
                    "sing-box: same version but different archive digest; refusing replacement"
                        .into(),
                );
            }
            BinaryChangeDecision::Upgrade | BinaryChangeDecision::Repair => {}
        }
    }
    let bytes = portal
        .download_verified_artifact(link, catalog, &artifact.path)
        .await?;
    portal.emit(TransferEvent::Verifying);
    StagedCore::from_archive(storage.layout(), artifact, &bytes).map(Some)
}

/// Both install and upgrade check the exact files they publish. The caller
/// still owns the commit point and may abandon the candidate state.
pub(crate) fn check_and_publish_core(
    storage: &ClientStorage,
    state: &mut ClientState,
    core: Option<StagedCore>,
    rules: &StagedRules,
    config: &str,
) -> Result<(), String> {
    let layout = storage.layout();
    if let Some(core) = core {
        rules.validate(layout, core.binary(), config)?;
        state.active_core = Some(core.publish(layout)?);
    } else {
        rules.validate(layout, &storage.resolve_active_core_binary(state)?, config)?;
    }
    Ok(())
}
