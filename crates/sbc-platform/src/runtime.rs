use crate::{HostChildLifecycle, detect_service};
use sbc_core::storage::ClientStorage;
use sbc_core::supervisor::{SupervisorOptions, UpdateMaintenance};
use std::sync::Arc;
use tokio::sync::watch;

pub async fn run_production_supervisor(storage: &ClientStorage) -> Result<(), String> {
    let opts = SupervisorOptions::production(
        Arc::new(UpdateMaintenance {
            storage: storage.clone(),
            service: detect_service(storage.layout())?,
        }),
        Arc::new(HostChildLifecycle),
    );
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
