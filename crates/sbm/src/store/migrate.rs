use std::path::Path;

use super::schema::require_current;
use super::{MigrationReport, Store};

impl Store {
    /// Explicit schema migration entry point (`sbm db migrate` / `sbm deploy --migrate`).
    ///
    /// Current baseline is `v5`: already-current databases return a read-only no-op report,
    /// while legacy `< v5` and unsupported `> v5` databases fail closed. Future `v5 -> v6+`
    /// migrations plug directly into this entry point.
    pub fn migrate_file(path: &Path) -> Result<MigrationReport, String> {
        Self::check_service_user(path)?;
        let current_status = Self::status(path)?;
        require_current(current_status.user_version)?;
        Ok(MigrationReport::default())
    }
}
