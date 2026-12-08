//! `sbm 2.0` single-binary server & operator CLI entrypoint (M0 skeleton).

use std::env;
use std::process::ExitCode;

use rusqlite::Connection;

fn build_version() -> &'static str {
    option_env!("SBM_VERSION").unwrap_or(env!("CARGO_PKG_VERSION"))
}

fn sqlite_probe() -> Result<String, String> {
    let conn = Connection::open_in_memory().map_err(|err| format!("open sqlite: {err}"))?;
    let version: String = conn
        .query_row("SELECT sqlite_version()", [], |row| row.get(0))
        .map_err(|err| format!("query sqlite_version: {err}"))?;
    Ok(version)
}

fn main() -> ExitCode {
    let mut args = env::args().skip(1);
    match args.next().as_deref() {
        Some("version" | "--version" | "-V") | None => {
            println!("sbm {}", sbm_ui::safe_text(build_version()));
            ExitCode::SUCCESS
        }
        Some("_m0-probe") => match sqlite_probe() {
            Ok(sqlite_ver) => {
                let digest = sbm_crypto::sha256_hex(sqlite_ver.as_bytes());
                println!(
                    "m0-ok version={} envelope={} sqlite={} digest={}",
                    build_version(),
                    sbm_web::ENVELOPE_VERSION,
                    sqlite_ver,
                    &digest[..12],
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
                "sbm {} (M0 skeleton): unknown command {:?}",
                build_version(),
                sbm_ui::safe_text(other)
            );
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundled_sqlite_opens_in_memory() {
        let ver = sqlite_probe().expect("sqlite probe");
        assert!(ver.starts_with("3."));
    }
}
