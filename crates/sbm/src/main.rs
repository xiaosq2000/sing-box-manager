//! `sbm` single-binary VPS server and pure-CLI operator entrypoint.

mod cmd;
use sbm_ui::Ui;
use std::process::ExitCode;
fn main() -> ExitCode {
    match cmd::run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            let ui = Ui::detect_stderr();
            eprintln!("{}", ui.err(&err));
            ExitCode::FAILURE
        }
    }
}
