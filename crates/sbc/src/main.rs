//! `sbc 2.0` client binary entrypoint (M0 skeleton with pre-Tokio fast path).

use std::env;
use std::process::ExitCode;

fn build_version() -> &'static str {
    option_env!("SBC_VERSION").unwrap_or(env!("CARGO_PKG_VERSION"))
}

fn main() -> ExitCode {
    let mut args = env::args().skip(1);
    match args.next().as_deref() {
        Some("version" | "--version" | "-V") | None => {
            // Synchronous pre-Tokio fast path.
            println!("sbc {}", sbm_ui::safe_text(build_version()));
            ExitCode::SUCCESS
        }
        Some("_m0-probe") => match sbc_core::m0_self_check() {
            Ok(summary) => {
                println!(
                    "m0-ok version={} envelope={} roots={} ed25519={} ffi={}",
                    build_version(),
                    sbm_config::ENVELOPE_VERSION,
                    summary.root_cert_count,
                    summary.ed25519_ok,
                    summary.platform_ffi_ok,
                );
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("m0-error: {err}");
                ExitCode::FAILURE
            }
        },
        Some(other) => {
            eprintln!(
                "sbc {} (M0 skeleton): unknown command {:?}",
                build_version(),
                sbm_ui::safe_text(other)
            );
            ExitCode::from(2)
        }
    }
}
