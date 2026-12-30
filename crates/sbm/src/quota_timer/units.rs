use std::{
    env, fs,
    io::Write,
    path::{Path, PathBuf},
};

use super::{InstalledUnitMetadata, SERVICE_UNIT_NAME, TIMER_UNIT_NAME};
use crate::config::{QuotaSyncInterval, generate_hex_secret};

pub(super) const MANAGED_MARKER: &str = "# sbm-managed: quota-sync-timer";
const UNIT_SCHEMA_VERSION: u32 = 1;

// systemd rejects *:0/60; the hourly form must be *:00.
pub(super) fn calendar_expr(interval: QuotaSyncInterval) -> String {
    match interval.minutes() {
        60 => "*:00".into(),
        mins => format!("*:0/{mins}"),
    }
}

pub(super) fn normalized_calendar_suffix(interval: QuotaSyncInterval) -> String {
    match interval.minutes() {
        60 => "*:00:00".into(),
        mins => format!("*:00/{mins}:00"),
    }
}

pub(super) fn randomized_delay_secs(interval: QuotaSyncInterval) -> u64 {
    60.min((interval.secs() / 10) as u64)
}

pub(super) fn validate_systemd_path<'a>(label: &str, path: &'a Path) -> Result<&'a str, String> {
    if !path.is_absolute() {
        return Err(format!("{label} must be an absolute path"));
    }
    let raw = path
        .to_str()
        .ok_or_else(|| format!("{label} must be valid UTF-8"))?;
    if raw.chars().any(|c| {
        c.is_control()
            || c.is_whitespace()
            || matches!(c, '%' | '$' | '"' | '\'' | '\\' | ';' | '`')
    }) {
        return Err(format!(
            "{label} contains characters unsafe for systemd unit files (whitespace, quotes, control chars, %, $, ;, ` or \\)"
        ));
    }
    Ok(raw)
}

pub(super) fn validate_stable_sbm_binary(path: &Path) -> Result<&str, String> {
    let rendered = validate_systemd_path("sbm binary path", path)?;
    if path
        .ancestors()
        .any(|p| p.ends_with("target/debug") || p.ends_with("target/release"))
    {
        return Err(format!(
            "refusing to register development build binary ({rendered}) in systemd unit; install a stable binary (for example ~/.local/bin/sbm) first"
        ));
    }
    Ok(rendered)
}

fn build_unit_path_env(sops: &Path, ssh: &Path) -> Result<String, String> {
    let mut dirs = Vec::new();
    let defaults = ["/usr/local/bin", "/usr/bin", "/bin"].map(Path::new);
    for dir in [sops, ssh]
        .into_iter()
        .filter_map(Path::parent)
        .chain(defaults)
    {
        let dir = validate_systemd_path("PATH directory", dir)?;
        if dir.contains(':') {
            return Err(format!("PATH directory contains ':' ({dir})"));
        }
        if !dirs.contains(&dir) {
            dirs.push(dir);
        }
    }
    Ok(dirs.join(":"))
}

pub(super) struct QuotaTimerUnitParams {
    pub(super) interval: QuotaSyncInterval,
    pub(super) sbm_binary: PathBuf,
    pub(super) inventory_path: PathBuf,
    pub(super) age_key_path: PathBuf,
    pub(super) sops_binary: PathBuf,
    pub(super) ssh_binary: PathBuf,
}

pub(super) struct RenderedQuotaTimerUnits {
    pub(super) service: String,
    pub(super) timer: String,
    pub(super) calendar: String,
    pub(super) randomized_delay_secs: u64,
}

pub(super) fn render_timer_units(
    params: &QuotaTimerUnitParams,
) -> Result<RenderedQuotaTimerUnits, String> {
    let sbm_bin = validate_stable_sbm_binary(&params.sbm_binary)?;
    let inventory = validate_systemd_path("inventory path", &params.inventory_path)?;
    let age_key = validate_systemd_path("Age key path", &params.age_key_path)?;
    validate_systemd_path("sops binary path", &params.sops_binary)?;
    validate_systemd_path("ssh binary path", &params.ssh_binary)?;
    let path_env = build_unit_path_env(&params.sops_binary, &params.ssh_binary)?;
    let interval = params.interval;
    let calendar = calendar_expr(interval);
    let delay = randomized_delay_secs(interval);
    let header = format!(
        "{MANAGED_MARKER}\n# sbm-schema: {UNIT_SCHEMA_VERSION}\n\
         # sbm-interval: {interval}\n# sbm-inventory: {inventory}\n"
    );
    let service = format!(
        "{header}# sbm-binary: {sbm_bin}\n# sbm-age-key: {age_key}\n\
         [Unit]\nDescription=Sync sbm provider quotas and reconcile enforcement\n\n\
         [Service]\nType=oneshot\n\
         UnsetEnvironment=SOPS_AGE_KEY SOPS_AGE_KEY_CMD SSH_AUTH_SOCK\n\
         Environment=PATH={path_env}\nEnvironment=SOPS_AGE_KEY_FILE={age_key}\n\
         ExecStart={sbm_bin} --config {inventory} quota sync --notify\n\
         TimeoutStartSec=300\nNoNewPrivileges=yes\n"
    );
    let timer = format!(
        "{header}[Unit]\nDescription=Sync sbm quotas every {interval}\n\n\
         [Timer]\nOnCalendar={calendar}\nAccuracySec=15s\n\
         RandomizedDelaySec={delay}s\nPersistent=true\nUnit={SERVICE_UNIT_NAME}\n\n\
         [Install]\nWantedBy=timers.target\n"
    );
    Ok(RenderedQuotaTimerUnits {
        service,
        timer,
        calendar,
        randomized_delay_secs: delay,
    })
}

fn config_dir(mut getenv: impl FnMut(&str) -> Option<String>) -> Option<PathBuf> {
    let mut absolute = |key: &str| {
        getenv(key)
            .map(|s| PathBuf::from(s.trim()))
            .filter(|p| p.is_absolute())
    };
    absolute("XDG_CONFIG_HOME").or_else(|| absolute("HOME").map(|p| p.join(".config")))
}

pub(super) fn default_user_unit_dir() -> Result<PathBuf, String> {
    default_user_unit_dir_with(|k| env::var(k).ok())
}

fn default_user_unit_dir_with(
    getenv: impl FnMut(&str) -> Option<String>,
) -> Result<PathBuf, String> {
    let dir = config_dir(getenv).ok_or(
        "cannot resolve systemd user unit directory: set an absolute XDG_CONFIG_HOME or HOME",
    )?;
    Ok(dir.join("systemd/user"))
}

/// Resolve the workstation Age private key path (strictly from env/XDG/HOME, never `.env`).
pub fn resolve_age_key_path() -> Result<PathBuf, String> {
    resolve_age_key_path_with(|k| env::var(k).ok())
}

fn resolve_age_key_path_with(
    mut getenv: impl FnMut(&str) -> Option<String>,
) -> Result<PathBuf, String> {
    if let Some(explicit) = getenv("SOPS_AGE_KEY_FILE").filter(|v| !v.trim().is_empty()) {
        let p = PathBuf::from(explicit.trim());
        if !p.is_absolute() {
            return Err(
                "SOPS_AGE_KEY_FILE must be an absolute path for unattended systemd runs".into(),
            );
        }
        return Ok(p);
    }
    let dir = config_dir(getenv).ok_or(
        "cannot resolve SOPS Age key file: set SOPS_AGE_KEY_FILE, XDG_CONFIG_HOME, or HOME",
    )?;
    Ok(dir.join("sops/age/keys.txt"))
}

pub(super) fn validate_age_key_file(path: &Path) -> Result<PathBuf, String> {
    let name = path.display();
    let key = path
        .canonicalize()
        .map_err(|e| format!("SOPS Age private key file not found or unreadable at {name}: {e}"))?;
    let name = key.display();
    let meta = key
        .metadata()
        .map_err(|e| format!("inspect SOPS Age private key {name}: {e}"))?;
    if !meta.is_file() || meta.len() == 0 {
        return Err(format!(
            "SOPS Age private key path {name} must be a non-empty regular file"
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let euid = rustix::process::geteuid().as_raw();
        if meta.uid() != euid {
            return Err(format!(
                "SOPS Age private key {name} must be owned by current user (uid {euid})"
            ));
        }
        let mode = meta.mode() & 0o7777;
        if !matches!(mode, 0o600 | 0o400) {
            return Err(format!(
                "SOPS Age private key {name} has permissions {mode:04o}; expected 0600 (run `chmod 600 {name}`)"
            ));
        }
    }
    fs::File::open(&key)
        .map_err(|e| format!("SOPS Age private key {name} is not readable: {e}"))?;
    validate_systemd_path("Age key path", &key)?;
    Ok(key)
}

pub(super) enum UnitFilesState {
    NotInstalled,
    Managed {
        metadata: InstalledUnitMetadata,
        service_exists: bool,
        timer_exists: bool,
    },
    Unmanaged {
        paths: Vec<String>,
    },
}

fn parse_unit_metadata(service: Option<&str>, timer: Option<&str>) -> InstalledUnitMetadata {
    let field = |prefix: &str| {
        [service, timer]
            .into_iter()
            .flatten()
            .flat_map(str::lines)
            .find_map(|line| line.trim().strip_prefix(prefix))
            .map(|v| v.trim().to_owned())
    };
    InstalledUnitMetadata {
        managed: true,
        interval: field("# sbm-interval:"),
        inventory_path: field("# sbm-inventory:"),
        sbm_binary: field("# sbm-binary:"),
        age_key_path: field("# sbm-age-key:"),
    }
}

pub(super) fn inspect_unit_files(dir: &Path) -> Result<UnitFilesState, String> {
    match fs::metadata(dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(UnitFilesState::NotInstalled);
        }
        Err(e) => return Err(format!("inspect unit directory {}: {e}", dir.display())),
        Ok(m) if !m.is_dir() => return Err(format!("{} is not a directory", dir.display())),
        Ok(_) => {}
    }
    let mut paths = Vec::new();
    let mut read = |name| {
        let path = dir.join(name);
        let meta = match fs::symlink_metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("inspect unit {}: {e}", path.display())),
            Ok(meta) => meta,
        };
        let name = path.display();
        if !meta.is_file() {
            return Err(format!("expected regular file for systemd unit: {name}"));
        }
        if meta.len() > 64 * 1024 {
            return Err(format!("systemd unit {name} exceeds 64 KiB"));
        }
        let text = fs::read_to_string(&path).map_err(|e| format!("read unit {name}: {e}"))?;
        if !text.lines().any(|l| l.trim() == MANAGED_MARKER) {
            paths.push(name.to_string());
        }
        Ok(Some(text))
    };
    let service = read(SERVICE_UNIT_NAME)?;
    let timer = read(TIMER_UNIT_NAME)?;
    if !paths.is_empty() {
        return Ok(UnitFilesState::Unmanaged { paths });
    }
    if service.is_none() && timer.is_none() {
        return Ok(UnitFilesState::NotInstalled);
    }
    Ok(UnitFilesState::Managed {
        metadata: parse_unit_metadata(service.as_deref(), timer.as_deref()),
        service_exists: service.is_some(),
        timer_exists: timer.is_some(),
    })
}

pub(super) fn atomic_write_unit_file(path: &Path, content: &str) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| format!("unit path {} has no parent directory", path.display()))?;
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("unit");
    let tmp = parent.join(format!(".{name}.{}.tmp", generate_hex_secret(8)?));
    let mut file =
        fs::File::create_new(&tmp).map_err(|e| format!("create {}: {e}", tmp.display()))?;
    let publish = || {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o644))?;
        }
        file.write_all(content.as_bytes())?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, path)
    };
    publish().map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("install unit file {}: {e}", path.display())
    })
}
