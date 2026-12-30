use super::{SERVICE_UNIT_NAME, SystemdServiceUnitState, SystemdTimerUnitState, TIMER_UNIT_NAME};
use crate::ssh::CmdOutput;
use std::{
    env,
    ffi::OsStr,
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

const SYSTEMCTL_TIMEOUT: Duration = Duration::from_secs(15);
pub(super) const SYSTEMCTL_RUN_TIMEOUT: Duration = Duration::from_secs(320);

pub(crate) trait SystemdRunner {
    fn is_linux(&self) -> bool;
    fn run(&self, program: &str, args: &[&str], timeout: Duration) -> Result<CmdOutput, String>;
    fn current_user(&self) -> Option<String>;
    fn resolve_binary(&self, name: &str) -> Option<PathBuf>;
}

pub(super) struct RealSystemdRunner;

impl SystemdRunner for RealSystemdRunner {
    fn is_linux(&self) -> bool {
        cfg!(target_os = "linux")
    }

    fn run(&self, program: &str, args: &[&str], timeout: Duration) -> Result<CmdOutput, String> {
        let mut cmd = Command::new(program);
        cmd.args(args);
        let out = crate::process::run_bounded(cmd, None, Some(timeout), Some(256 * 1024), program)?;
        Ok(CmdOutput {
            exit_code: out.exit_code,
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        })
    }

    fn current_user(&self) -> Option<String> {
        env::var("USER")
            .ok()
            .or_else(|| env::var("LOGNAME").ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }

    fn resolve_binary(&self, name: &str) -> Option<PathBuf> {
        resolve_binary_on_path(name, env::var_os("PATH").as_deref())
    }
}

// Keep the lookup directory (e.g. a Nix profile), not a versioned symlink target.
pub(super) fn resolve_binary_on_path(name: &str, path_env: Option<&OsStr>) -> Option<PathBuf> {
    env::split_paths(path_env?)
        .filter_map(|dir| std::path::absolute(dir.join(name)).ok())
        .find(|path| {
            let Ok(meta) = path.metadata() else {
                return false;
            };
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if meta.mode() & 0o111 == 0 {
                    return false;
                }
            }
            meta.is_file()
        })
}

pub(super) fn systemctl(runner: &dyn SystemdRunner, args: &[&str]) -> Result<String, String> {
    let out = runner
        .run("systemctl", args, SYSTEMCTL_TIMEOUT)
        .map_err(|e| format!("systemctl {}: {e}", args.join(" ")))?;
    let missing =
        matches!(args, ["--user", "stop" | "disable", ..]) && is_benign_unit_missing(&out.stderr);
    if !out.success() && !missing {
        let action = args.join(" ");
        let code = out.exit_code;
        return Err(format!(
            "systemctl {action} failed (exit {code}): {}",
            out.stderr.trim()
        ));
    }
    Ok(out.stdout)
}

pub(super) fn check_systemd_user_reachable(runner: &dyn SystemdRunner) -> Result<(), String> {
    if !runner.is_linux() {
        return Err("sbm quota timer manages Linux systemd --user units and is only supported on Linux workstations".into());
    }
    systemctl(runner, &["--user", "show-environment"])
        .map(|_| ())
        .map_err(|e| {
            format!(
                "systemd --user is not reachable ({e}); ensure a systemd user session is running"
            )
        })
}

pub(super) fn query_linger(runner: &dyn SystemdRunner) -> Option<bool> {
    let user = runner.current_user()?;
    let args = ["show-user", &user, "-p", "Linger", "--value"];
    let out = runner.run("loginctl", &args, SYSTEMCTL_TIMEOUT).ok()?;
    if !out.success() {
        return None;
    }
    match out.stdout.trim().to_ascii_lowercase().as_str() {
        "yes" => Some(true),
        "no" => Some(false),
        _ => None,
    }
}

fn show(runner: &dyn SystemdRunner, unit: &str, properties: &str) -> Result<String, String> {
    systemctl(runner, &["--user", "show", unit, properties, "--no-pager"])
}

fn properties(raw: &str) -> impl Iterator<Item = (&str, &str)> {
    raw.lines()
        .filter_map(|line| line.split_once('='))
        .map(|(k, v)| (k.trim(), v.trim()))
}

fn optional(value: &str) -> Option<String> {
    (!value.is_empty() && value != "n/a").then(|| value.into())
}

pub(super) fn query_systemd_timer(
    runner: &dyn SystemdRunner,
) -> Result<SystemdTimerUnitState, String> {
    let raw = show(
        runner,
        TIMER_UNIT_NAME,
        "--property=LoadState,UnitFileState,ActiveState,SubState,FragmentPath,NeedDaemonReload,TimersCalendar,NextElapseUSecRealtime,LastTriggerUSec",
    )?;

    let mut timer = SystemdTimerUnitState::default();
    for (key, v) in properties(&raw) {
        match key {
            "LoadState" => timer.load_state = v.into(),
            "ActiveState" => timer.active_state = v.into(),
            "UnitFileState" => timer.unit_file_state = v.into(),
            "SubState" => timer.sub_state = v.into(),
            "FragmentPath" => timer.fragment_path = optional(v),
            "NeedDaemonReload" => timer.need_daemon_reload = v.eq_ignore_ascii_case("yes"),
            "TimersCalendar" => timer.timers_calendar.extend(optional(v)),
            "NextElapseUSecRealtime" => timer.next_elapse_realtime = optional(v),
            "LastTriggerUSec" => timer.last_trigger = optional(v),
            _ => {}
        }
    }
    Ok(timer)
}

pub(super) fn query_systemd_service(
    runner: &dyn SystemdRunner,
) -> Result<SystemdServiceUnitState, String> {
    let raw = show(
        runner,
        SERVICE_UNIT_NAME,
        "--property=LoadState,ActiveState,SubState,Result,ExecMainStatus,ExecMainExitTimestamp,FragmentPath,NeedDaemonReload",
    )?;

    let mut svc = SystemdServiceUnitState::default();
    for (key, v) in properties(&raw) {
        match key {
            "LoadState" => svc.load_state = v.into(),
            "ActiveState" => svc.active_state = v.into(),
            "SubState" => svc.sub_state = v.into(),
            "FragmentPath" => svc.fragment_path = optional(v),
            "NeedDaemonReload" => svc.need_daemon_reload = v.eq_ignore_ascii_case("yes"),
            "Result" => svc.result = v.into(),
            "ExecMainStatus" => svc.exec_main_status = v.parse().ok(),
            "ExecMainExitTimestamp" => svc.last_exit_timestamp = optional(v),
            _ => {}
        }
    }
    svc.healthy = is_oneshot_service_healthy(
        &svc.load_state,
        &svc.active_state,
        &svc.result,
        svc.exec_main_status,
    );
    Ok(svc)
}

fn is_foreign_fragment(fragment: &Path, expected: &Path) -> bool {
    fragment.canonicalize().as_deref().unwrap_or(fragment)
        != expected.canonicalize().as_deref().unwrap_or(expected)
}

pub(super) fn ensure_local_fragment(
    dir: &Path,
    name: &str,
    fragment: Option<&str>,
) -> Result<(), String> {
    if let Some(path) = fragment
        && is_foreign_fragment(Path::new(path), &dir.join(name))
    {
        return Err(format!(
            "effective {name} is loaded from unmanaged path {path}"
        ));
    }
    Ok(())
}

pub(super) fn timers_calendar_matches_exact(entries: &[String], expected_suffix: &str) -> bool {
    let [entry] = entries else { return false };
    let Some((_, rest)) = entry.split_once("OnCalendar=") else {
        return false;
    };
    let expr = rest.split_once(';').map_or(rest, |(expr, _)| expr);
    expr.trim().trim_end_matches('}').trim() == format!("*-*-* {expected_suffix}")
}

pub(super) fn is_oneshot_service_healthy(
    load_state: &str,
    active_state: &str,
    result: &str,
    exec_main_status: Option<i32>,
) -> bool {
    load_state == "loaded"
        && (active_state == "activating"
            || (active_state == "inactive" && result == "success" && exec_main_status == Some(0)))
}

pub(super) fn is_benign_unit_missing(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    if lower.contains("failed to connect") || lower.contains("bus") || lower.contains("permission")
    {
        return false;
    }
    lower.contains("not loaded")
        || lower.contains("unit file") && lower.contains("does not exist")
        || lower.contains("unit ") && lower.contains("not found")
        || lower.contains("unit ") && lower.contains("does not exist")
}
