use super::Cli;
use clap::Subcommand;
use sbm::config::ServerSettings;
use sbm::store::Store;
use std::path::PathBuf;

#[derive(Subcommand)]
pub(super) enum DbAction {
    Status {
        #[arg(long)]
        json: bool,
        #[arg(long)]
        database_path: Option<PathBuf>,
    },
    /// Stop all writers first. Creates and checks a hot backup before migration.
    Migrate {
        #[arg(long)]
        json: bool,
        #[arg(long)]
        database_path: Option<PathBuf>,
    },
}

pub(super) fn run(cli: &Cli, action: DbAction) -> Result<(), String> {
    if cli.remote.is_some() {
        return Err("db operations require a local database".into());
    }
    let path = |p: Option<PathBuf>| match p {
        Some(p) => Ok(p),
        None => ServerSettings::load(cli.config.as_deref()).map(|s| s.database_path),
    };
    match action {
        DbAction::Status {
            json,
            database_path,
        } => {
            let status = Store::status(&path(database_path)?)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string(&status).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "schema_version={} user_version={}",
                    status.schema_version, status.user_version
                );
            }
        }
        DbAction::Migrate {
            json,
            database_path,
        } => {
            let report = Store::migrate_file(&path(database_path)?)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string(&report).map_err(|e| e.to_string())?
                );
            } else {
                println!("{report:#?}");
            }
        }
    }
    Ok(())
}
