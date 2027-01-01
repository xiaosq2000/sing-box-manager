//! SQLite WAL credentials store (`sbm.db`) for accounts, protocol credentials, and node secrets.
//!
//! As of schema `v3`, high-frequency telemetry (`daily_usage`, `daily_domains`) lives in the
//! sibling `telemetry.db` owned exclusively by `sbm serve` (see [`crate::telemetry`]).

mod accounts;
mod migrate;
mod quota;
mod schema;

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::ErrorKind;
use std::path::Path;

use chrono::Utc;
use rusqlite::{Connection, OpenFlags, params};

use crate::config::{ServerSettings, generate_hex_secret};
use crate::telemetry::{ensure_not_same_file, existing_telemetry_artifact, telemetry_db_path};

pub use accounts::AccountMeta;
pub(crate) use schema::AccountWithCredentials;
pub use schema::{
    AccountNodePolicy, AccountRecord, CredentialRecord, DbStatus, MIN_SUPPORTED_SCHEMA_VERSION,
    MINIMUM_SQLITE_VERSION, MigrationReport, NodeQuotaOverride, NodeSecretKind, NodeSecretMeta,
    NodeSecretSet, SCHEMA_VERSION, assert_safe_sqlite_version, random_secret,
    random_subscription_token,
};
use schema::{SCHEMA_V5_SQL, now_rfc3339, require_current, user_version};

fn sync_file(path: &Path) -> Result<(), String> {
    File::open(path)
        .and_then(|f| f.sync_all())
        .map_err(|err| format!("fsync {}: {err}", path.display()))
}

fn sync_parent_dir(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        let dir = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        File::open(dir)
            .and_then(|d| d.sync_all())
            .map_err(|err| format!("fsync dir {}: {err}", dir.display()))?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

/// SQLite WAL credentials store handle.
pub struct Store {
    conn: Connection,
    #[cfg(test)]
    pub(crate) before_credentials: std::cell::RefCell<Option<Box<dyn FnOnce() + Send>>>,
}

fn bump_authorization_generation(tx: &Connection) -> Result<i64, String> {
    tx.query_row(
        "UPDATE authorization_generation SET generation=generation+1, updated_at=?1
                  WHERE id=1 RETURNING generation",
        [now_rfc3339()],
        |r| r.get(0),
    )
    .map_err(|e| format!("advance authorization generation: {e}"))
}

impl Store {
    fn from_connection(conn: Connection) -> Self {
        Self {
            conn,
            #[cfg(test)]
            before_credentials: Default::default(),
        }
    }

    pub fn status(path: &Path) -> Result<DbStatus, String> {
        Self::check_service_user(path)?;
        ensure_not_same_file(path, &telemetry_db_path(path))?;
        let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(|e| format!("open database for status: {e}"))?;
        Ok(DbStatus {
            schema_version: SCHEMA_VERSION,
            user_version: user_version(&conn)?,
        })
    }

    pub(crate) fn check_service_user(path: &Path) -> Result<(), String> {
        #[cfg(unix)]
        Self::check_service_owner(path, rustix::process::geteuid().is_root())?;
        #[cfg(not(unix))]
        let _ = path;
        Ok(())
    }

    #[cfg(unix)]
    fn check_service_owner(path: &Path, is_root: bool) -> Result<(), String> {
        if is_root && path.starts_with(crate::config::DEFAULT_STATE_DIR) {
            return Err(format!(
                "refusing to open service database {} as root (would create root-owned WAL files); run as `{}` (`sudo -u {} sbm ...`)",
                path.display(),
                crate::config::SERVICE_USER,
                crate::config::SERVICE_USER,
            ));
        }
        Ok(())
    }

    /// Open a current credentials database without creating or migrating it.
    pub fn open_existing_rw(path: &Path) -> Result<Self, String> {
        Self::check_service_user(path)?;
        ensure_not_same_file(path, &telemetry_db_path(path))?;
        let meta =
            fs::metadata(path).map_err(|e| format!("open sqlite {}: {e}", path.display()))?;
        if !meta.is_file() {
            return Err(format!(
                "open sqlite {}: not a regular file",
                path.display()
            ));
        }
        let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)
            .map_err(|e| format!("open sqlite {}: {e}", path.display()))?;
        assert_safe_sqlite_version(&conn)?;
        if conn.is_readonly("main").map_err(|e| e.to_string())? {
            return Err("sbm.db is read-only".into());
        }
        conn.execute_batch("PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;")
            .map_err(|e| e.to_string())?;
        require_current(user_version(&conn)?)?;
        let mode: String = conn
            .pragma_query_value(None, "journal_mode", |r| r.get(0))
            .map_err(|e| format!("read sqlite journal_mode: {e}"))?;
        if !mode.eq_ignore_ascii_case("wal") {
            let _: String = conn
                .query_row("PRAGMA journal_mode = WAL;", [], |row| row.get(0))
                .map_err(|e| format!("enable sqlite WAL: {e}"))?;
        }
        Ok(Self::from_connection(conn))
    }

    /// Open `sbm.db` read-write (initializing `v5` when empty).
    ///
    /// Refuses to initialize a brand-new `sbm.db` next to an orphaned `telemetry.db*` artifact
    /// so fresh `AUTOINCREMENT` account IDs can never silently inherit prior accounts' telemetry.
    pub fn open(path: &Path) -> Result<Self, String> {
        Self::check_service_user(path)?;
        ensure_not_same_file(path, &telemetry_db_path(path))?;
        let nonexistent = match fs::metadata(path) {
            Ok(_) => false,
            Err(err) if err.kind() == ErrorKind::NotFound => true,
            Err(err) => return Err(format!("inspect sqlite {}: {err}", path.display())),
        };
        if nonexistent {
            let tpath = telemetry_db_path(path);
            if let Some(orphan) = existing_telemetry_artifact(&tpath)? {
                return Err(format!(
                    "refusing to initialize fresh sbm.db next to orphaned telemetry artifact {}; move aside old {}* files first to prevent cross-account telemetry attribution",
                    orphan.display(),
                    tpath.display()
                ));
            }
        }
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .map_err(|err| format!("create DB dir {}: {err}", parent.display()))?;
        }
        let conn = Connection::open(path)
            .map_err(|err| format!("open sqlite {}: {err}", path.display()))?;
        assert_safe_sqlite_version(&conn)?;
        let store = Self::from_connection(conn);
        store.configure_or_initialize(Some(path), true)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
        }
        Ok(store)
    }

    /// Load per-node shared secrets for `sbm serve` with **zero RW opens** on normal restarts.
    ///
    /// - Confirmed absent `sbm.db`: cold bootstrap via `Store::open` + `ensure_all_nodes_secrets`.
    /// - Existing `sbm.db` with complete node secrets: strictly `open_read_only`.
    /// - Existing `sbm.db` missing secret bundle(s) for newly configured node(s): brief RW open
    ///   to insert missing bundles only, immediately dropped, then reloaded read-only.
    /// - Permission/corruption/old-schema errors propagate directly (never treated as absence).
    pub fn load_or_bootstrap_serve_secrets(
        path: &Path,
        settings: &ServerSettings,
    ) -> Result<BTreeMap<String, NodeSecretSet>, String> {
        Self::check_service_user(path)?;
        match fs::metadata(path) {
            Err(err) if err.kind() == ErrorKind::NotFound => {
                let mut rw = Self::open(path)?;
                let secrets = rw.ensure_all_nodes_secrets(settings)?;
                drop(rw);
                return Ok(secrets);
            }
            Err(err) => {
                return Err(format!(
                    "inspect credentials database {}: {err}",
                    path.display()
                ));
            }
            Ok(_) => {}
        }

        let ro = Self::open_read_only(path)?;
        let mut secrets = BTreeMap::new();
        let mut missing = Vec::new();
        for node_id in settings.nodes.keys() {
            match ro.get_node_secrets(node_id)? {
                Some(set) => {
                    secrets.insert(node_id.clone(), set);
                }
                None => missing.push(node_id.clone()),
            }
        }
        if missing.is_empty() {
            return Ok(secrets);
        }
        drop(ro);

        let mut rw = Self::open(path)?;
        for node_id in &missing {
            rw.ensure_node_secrets(node_id)?;
        }
        drop(rw);

        let ro = Self::open_read_only(path)?;
        let mut reloaded = BTreeMap::new();
        for node_id in settings.nodes.keys() {
            let set = ro.get_node_secrets(node_id)?.ok_or_else(|| {
                format!("node_secrets still missing for {node_id} after initialization")
            })?;
            reloaded.insert(node_id.clone(), set);
        }
        Ok(reloaded)
    }

    /// SQLite may still need writable WAL sidecars; never bypass them with immutable=1.
    pub fn open_read_only(path: &Path) -> Result<Self, String> {
        Self::check_service_user(path)?;
        ensure_not_same_file(path, &telemetry_db_path(path))?;
        match fs::metadata(path) {
            Ok(meta) if meta.is_file() => {}
            Ok(_) => {
                return Err(format!(
                    "database path is not a regular file: {}",
                    path.display()
                ));
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                return Err(format!("database file does not exist: {}", path.display()));
            }
            Err(err) => {
                return Err(format!("inspect database file {}: {err}", path.display()));
            }
        }
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|err| format!("open sqlite read-only {}: {err}", path.display()))?;
        assert_safe_sqlite_version(&conn)?;
        conn.execute_batch(
            "PRAGMA busy_timeout = 5000; PRAGMA query_only = ON; PRAGMA temp_store = MEMORY;",
        )
        .map_err(|err| format!("configure read-only sqlite pragmas: {err}"))?;
        require_current(user_version(&conn)?)?;
        Ok(Self::from_connection(conn))
    }

    /// Open an in-memory SQLite database (for isolated unit/integration tests).
    pub fn open_in_memory() -> Result<Self, String> {
        let conn =
            Connection::open_in_memory().map_err(|err| format!("open memory sqlite: {err}"))?;
        assert_safe_sqlite_version(&conn)?;
        let store = Self::from_connection(conn);
        store.configure_or_initialize(None, false)?;
        Ok(store)
    }

    fn configure_or_initialize(
        &self,
        db_path: Option<&Path>,
        enable_wal: bool,
    ) -> Result<(), String> {
        self.conn
            .execute_batch("PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;")
            .map_err(|err| format!("configure sqlite pragmas: {err}"))?;
        let version = user_version(&self.conn)?;
        if version != 0 {
            require_current(version)?;
        }
        if enable_wal {
            let _: String = self
                .conn
                .query_row("PRAGMA journal_mode = WAL;", [], |row| row.get(0))
                .map_err(|err| format!("enable sqlite WAL: {err}"))?;
        }

        if version == 0 {
            let tx = rusqlite::Transaction::new_unchecked(
                &self.conn,
                rusqlite::TransactionBehavior::Immediate,
            )
            .map_err(|e| e.to_string())?;
            let current = user_version(&tx)?;
            if current == 0 {
                if tx
                    .query_row("SELECT EXISTS(SELECT 1 FROM sqlite_schema)", [], |r| {
                        r.get::<_, bool>(0)
                    })
                    .map_err(|e| e.to_string())?
                {
                    return Err("refusing to initialize a nonempty unversioned database".into());
                }
                if let Some(path) = db_path {
                    let tpath = telemetry_db_path(path);
                    if let Some(orphan) = existing_telemetry_artifact(&tpath)? {
                        return Err(format!(
                            "refusing to initialize fresh sbm.db next to orphaned telemetry artifact {}; move aside old {}* files first to prevent cross-account telemetry attribution",
                            orphan.display(),
                            tpath.display()
                        ));
                    }
                }
                tx.execute_batch(SCHEMA_V5_SQL)
                    .map_err(|e| format!("initialize sbm.db schema: {e}"))?;
                tx.execute(
                    "INSERT INTO database_identity VALUES (1, ?1)",
                    [generate_hex_secret(16)?],
                )
                .map_err(|e| format!("initialize database identity: {e}"))?;
                tx.execute(
                    "INSERT INTO authorization_generation VALUES (1, 1, ?1)",
                    [now_rfc3339()],
                )
                .map_err(|e| format!("initialize authorization generation: {e}"))?;
                tx.pragma_update(None, "user_version", SCHEMA_VERSION)
                    .map_err(|e| e.to_string())?;
            } else {
                require_current(current)?;
            }
            tx.commit().map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    /// Health readiness check (`SELECT 1`).
    pub fn ping(&self) -> Result<(), String> {
        let val: i64 = self
            .conn
            .query_row("SELECT 1", [], |row| row.get(0))
            .map_err(|err| format!("sqlite ping failed: {err}"))?;
        if val == 1 {
            Ok(())
        } else {
            Err("unexpected sqlite ping result".to_string())
        }
    }

    pub fn authorization_generation(&self) -> Result<i64, String> {
        self.conn
            .query_row(
                "SELECT generation FROM authorization_generation WHERE id=1",
                [],
                |r| r.get(0),
            )
            .map_err(|e| e.to_string())
    }

    // Single-statement account mutations and their generation must commit together.
    fn execute_authorization_change(
        &self,
        sql: &str,
        params: impl rusqlite::Params,
    ) -> Result<usize, String> {
        let tx = rusqlite::Transaction::new_unchecked(
            &self.conn,
            rusqlite::TransactionBehavior::Immediate,
        )
        .map_err(|e| e.to_string())?;
        let changed = tx.execute(sql, params).map_err(|e| e.to_string())?;
        if changed != 0 {
            bump_authorization_generation(&tx)?;
        }
        tx.commit().map_err(|e| e.to_string())?;
        Ok(changed)
    }

    pub fn database_identity(&self) -> Result<String, String> {
        self.conn
            .query_row(
                "SELECT identity FROM database_identity WHERE id=1",
                [],
                |r| r.get(0),
            )
            .map_err(|e| format!("read database identity: {e}"))
    }

    /// rusqlite's default transaction is BEGIN DEFERRED. An early return rolls it back.
    pub fn read_snapshot<T>(
        &self,
        read: impl FnOnce(&Self) -> Result<T, String>,
    ) -> Result<T, String> {
        let tx = self
            .conn
            .unchecked_transaction()
            .map_err(|err| format!("begin read snapshot: {err}"))?;
        let result = read(self)?;
        tx.commit()
            .map_err(|err| format!("finish read snapshot: {err}"))?;
        Ok(result)
    }

    /// Open an existing `sbm.db` (refusing to create missing files) and write a transactional
    /// WAL-safe hot backup at `dest_path` (`0600`) via `VACUUM INTO`, optionally pruning older
    /// `sbm-pre-*.db` backups in the same directory to `keep_latest`.
    pub fn backup_database_file(
        db_path: &Path,
        dest_path: &Path,
        keep_latest: Option<usize>,
    ) -> Result<(), String> {
        if !db_path.is_file() {
            return Err(format!(
                "refusing to back up missing database {}",
                db_path.display()
            ));
        }
        let store = Self::open(db_path)?;
        store.hot_backup_to(dest_path, keep_latest)
    }

    /// Create a transactional WAL-safe hot backup at `dest_path` (`0600`) via `VACUUM INTO`,
    /// optionally pruning older `sbm-pre-*.db` backups in the same directory to `keep_latest`.
    pub fn hot_backup_to(
        &self,
        dest_path: &Path,
        keep_latest: Option<usize>,
    ) -> Result<(), String> {
        let parent = dest_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)
            .map_err(|err| format!("create backup dir {}: {err}", parent.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o750));
        }

        let leaf = dest_path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| format!("invalid backup destination path: {}", dest_path.display()))?;
        let tmp_path = parent.join(format!(
            ".{leaf}.{}.{}.tmp",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        if tmp_path.exists() {
            let _ = fs::remove_file(&tmp_path);
        }
        let tmp_str = tmp_path
            .to_str()
            .ok_or_else(|| format!("non-UTF-8 backup path: {}", tmp_path.display()))?;

        if let Err(err) = self.conn.execute("VACUUM INTO ?1", params![tmp_str]) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("VACUUM INTO backup {}: {err}", dest_path.display()));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Err(err) = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600)) {
                let _ = fs::remove_file(&tmp_path);
                return Err(format!("chmod 0600 {}: {err}", tmp_path.display()));
            }
        }
        if let Err(err) = sync_file(&tmp_path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }
        fs::rename(&tmp_path, dest_path).map_err(|err| {
            let _ = fs::remove_file(&tmp_path);
            format!(
                "commit backup {} -> {}: {err}",
                tmp_path.display(),
                dest_path.display()
            )
        })?;
        sync_parent_dir(dest_path)?;

        if let Some(keep) = keep_latest.filter(|&k| k > 0) {
            prune_old_db_backups(parent, keep);
        }
        Ok(())
    }
}

fn prune_old_db_backups(dir: &Path, keep: usize) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut backups: Vec<(std::time::SystemTime, String, std::path::PathBuf)> = entries
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().to_string();
            if !(name.starts_with("sbm-pre-") && name.ends_with(".db")) {
                return None;
            }
            let path = e.path();
            let meta = fs::symlink_metadata(&path).ok()?;
            if meta.file_type().is_symlink() || !meta.is_file() {
                return None;
            }
            let mtime = meta.modified().unwrap_or(std::time::SystemTime::UNIX_EPOCH);
            Some((mtime, name, path))
        })
        .collect();
    backups.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    for (_, _, old_path) in backups.into_iter().skip(keep) {
        let _ = fs::remove_file(old_path);
    }
}

#[cfg(test)]
mod tests;
