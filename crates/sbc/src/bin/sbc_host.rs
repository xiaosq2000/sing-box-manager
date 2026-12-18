#![cfg_attr(windows, windows_subsystem = "windows")]

use std::process::ExitCode;

use sbc_core::{paths::Layout, storage::ClientStorage, supervisor::RotatingLog};

fn main() -> ExitCode {
    let layout = match Layout::default_for_current_os() {
        Ok(layout) => layout,
        Err(err) => {
            // No log directory is available until layout resolution succeeds.
            eprintln!("{}", sbm_model::redact_subscription_tokens(&err));
            return ExitCode::FAILURE;
        }
    };
    let storage = ClientStorage::new(layout.clone());
    let log = RotatingLog::for_layout(&layout);
    log.write_event(&format!(
        "sbc-host {} starting",
        sbc_core::model::build_version()
    ));
    match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|err| err.to_string())
        .and_then(|runtime| runtime.block_on(sbc_platform::run_production_supervisor(&storage)))
    {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            log.write_event(&sbm_model::redact_subscription_tokens(&err));
            ExitCode::FAILURE
        }
    }
}
