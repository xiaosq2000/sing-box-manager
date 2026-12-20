use crate::{HostChildLifecycle, HostDesktopNotifier, detect_desktop_notifier, detect_service};
use sbc_core::notify::{
    DesktopNotifier, DesktopNotifyOutcome, current_unix_secs, installation_present,
    reconcile_desktop_notification,
};
use sbc_core::service::ServiceManager;
use sbc_core::storage::ClientStorage;
use sbc_core::supervisor::{MaintenanceRunner, RotatingLog, SupervisorOptions, Tick};
use sbc_core::update::{ScheduledOutcome, UpdateExecutor, UpdateIntent};
use std::sync::Arc;
use tokio::sync::watch;

pub struct UpdateMaintenance<S, N = HostDesktopNotifier> {
    pub storage: ClientStorage,
    pub service: S,
    pub notifier: N,
    pub now_unix: Arc<dyn Fn() -> i64 + Send + Sync>,
    pub log: Option<RotatingLog>,
    pub keys: Option<Vec<String>>,
}

impl<S: ServiceManager, N: DesktopNotifier> UpdateMaintenance<S, N> {
    pub fn new(storage: ClientStorage, service: S, notifier: N) -> Self {
        Self {
            log: Some(RotatingLog::for_layout(storage.layout())),
            storage,
            service,
            notifier,
            now_unix: Arc::new(current_unix_secs),
            keys: None,
        }
    }

    fn tick(&self, intent: UpdateIntent) -> Result<Tick, String> {
        let mut executor = UpdateExecutor::new(&self.storage, &self.service)?;
        if let Some(keys) = &self.keys {
            executor.keys = keys.iter().map(String::as_str).collect();
        }
        let outcome = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| format!("build maintenance runtime: {e}"))?
            .block_on(executor.scheduled(intent))?;

        // The writer lock is gone. Only a busy writer warrants a short retry.
        match outcome {
            ScheduledOutcome::Busy => return Ok(Tick::Busy),
            ScheduledOutcome::Skipped => (),
            ScheduledOutcome::Refreshed {
                rules_not_updated: true,
            } => return Ok(Tick::RulesNotUpdated),
            ScheduledOutcome::Refreshed {
                rules_not_updated: false,
            } => (),
            ScheduledOutcome::Checked { link_id, notice } => {
                let result = reconcile_desktop_notification(
                    &self.storage,
                    &link_id,
                    notice.as_ref(),
                    (self.now_unix)(),
                    &self.notifier,
                );
                // Do not log arbitrary backend errors or private paths.
                let message = match result {
                    DesktopNotifyOutcome::Failed(_) => "desktop upgrade notification failed",
                    DesktopNotifyOutcome::ReceiptError(_) => "desktop upgrade receipt unavailable",
                    _ => return Ok(Tick::Done),
                };
                if let Some(log) = &self.log
                    && installation_present(self.storage.layout())
                {
                    log.write_event(message);
                }
            }
        }
        Ok(Tick::Done)
    }
}

impl<S: ServiceManager, N: DesktopNotifier> MaintenanceRunner for UpdateMaintenance<S, N> {
    fn run_refresh(&self) -> Result<Tick, String> {
        self.tick(UpdateIntent::ScheduledRefresh)
    }

    fn run_upgrade_check(&self) -> Result<Tick, String> {
        self.tick(UpdateIntent::ScheduledUpgradeCheck)
    }
}

pub async fn run_production_supervisor(storage: &ClientStorage) -> Result<(), String> {
    // An older CLI can upgrade the host archive without re-registering the task.
    #[cfg(windows)]
    crate::windows::service::cleanup_legacy_task_xml(storage.layout());

    let maintenance = Arc::new(UpdateMaintenance::new(
        storage.clone(),
        detect_service(storage.layout())?,
        detect_desktop_notifier(),
    ));
    let opts = SupervisorOptions {
        log: maintenance.log.clone(),
        ..SupervisorOptions::production(maintenance, Arc::new(HostChildLifecycle))
    };
    let (tx, rx) = watch::channel(false);
    let signal_task = tokio::spawn(async move {
        wait_for_shutdown_signal().await;
        let _ = tx.send(true);
    });
    let result = sbc_core::supervisor::run_supervisor(storage, opts, rx).await;
    signal_task.abort();
    result
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut term = signal(SignalKind::terminate()).ok();
        let ctrl_c = tokio::signal::ctrl_c();
        match term.as_mut() {
            Some(sigterm) => {
                tokio::select! {
                    _ = ctrl_c => {}
                    _ = sigterm.recv() => {}
                }
            }
            None => {
                let _ = ctrl_c.await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        if tokio::signal::ctrl_c().await.is_err() {
            // A console-less Windows host cannot register a console control handler.
            std::future::pending::<()>().await;
        }
    }
}
