//! Single-unit user service managers across Linux (`systemd --user`), macOS (`launchd`),
//! and Windows (Scheduled Task with `S4U` -> `InteractiveToken` fallback), running one
//! thin supervisor unit (`sbc run`).

use std::fs;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use crate::paths::{FileLock, Layout, remove_if_present, write_file_atomic};
use crate::scopes::CommandRunner;
use crate::storage::{CaptureMode, ClientStorage};

/// Unified user-space service manager controlling the single `sbc run` supervisor unit.
pub trait ServiceManager: Send + Sync {
    fn install(&self) -> Result<(), String>;
    fn start(&self) -> Result<(), String>;
    fn stop(&self) -> Result<(), String>;
    fn restart(&self) -> Result<(), String>;
    /// Mutations must distinguish an inactive unit from an unreachable manager.
    fn active_checked(&self) -> Result<bool, String>;
    /// Only an installation without a job can be edited while the manager is offline.
    fn foreground_only(&self) -> bool {
        false
    }
    fn is_active(&self) -> bool {
        self.active_checked().unwrap_or(false)
    }
    fn remove(&self) -> Result<(), String>;
}

// ---------------------------------------------------------------------------
// Linux: ~/.config/systemd/user/sbc.service
// ---------------------------------------------------------------------------

pub const SYSTEMD_UNIT_NAME: &str = "sbc.service";

/// Linux `systemd --user` service manager for `sbc.service`.
pub struct SystemdUserService<R: CommandRunner> {
    pub unit_dir: PathBuf,
    pub sbc_bin: PathBuf,
    pub runner: R,
}

impl<R: CommandRunner> SystemdUserService<R> {
    pub fn render_unit(&self) -> String {
        // systemd also counts explicit, successful starts (install, config
        // changes, upgrade, refresh, on). Permit bursts without removing the
        // crash-loop limit: ten automatic retries at 5s would trip it.
        let escaped = systemd_quote_arg(&self.sbc_bin.to_string_lossy());
        format!(
            "[Unit]\n\
             Description=sbc user supervisor\n\
             After=network-online.target\n\
             StartLimitIntervalSec=60s\n\
             StartLimitBurst=10\n\
             \n\
             [Service]\n\
             ExecStart={escaped} run\n\
             Restart=on-failure\n\
             RestartSec=5s\n\
             \n\
             [Install]\n\
             WantedBy=default.target\n"
        )
    }

    fn systemctl(&self, args: &[&str]) -> Result<String, String> {
        let mut full = Vec::with_capacity(args.len() + 1);
        full.push("--user");
        full.extend_from_slice(args);
        self.runner.run("systemctl", &full, None)
    }
}

impl<R: CommandRunner> ServiceManager for SystemdUserService<R> {
    fn foreground_only(&self) -> bool {
        matches!(
            self.unit_dir.join(SYSTEMD_UNIT_NAME).try_exists(),
            Ok(false)
        )
    }

    fn install(&self) -> Result<(), String> {
        // A headless installation must not leave a dormant service definition.
        self.systemctl(&["show", "--property=Version", "--value"])?;
        fs::create_dir_all(&self.unit_dir)
            .map_err(|err| format!("create {}: {err}", self.unit_dir.display()))?;
        let unit_path = self.unit_dir.join(SYSTEMD_UNIT_NAME);
        write_file_atomic(&unit_path, self.render_unit().as_bytes(), 0o644)?;
        self.systemctl(&["daemon-reload"])?;
        self.systemctl(&["enable", SYSTEMD_UNIT_NAME])?;
        Ok(())
    }

    fn start(&self) -> Result<(), String> {
        self.systemctl(&["start", SYSTEMD_UNIT_NAME])?;
        Ok(())
    }

    fn stop(&self) -> Result<(), String> {
        self.systemctl(&["stop", SYSTEMD_UNIT_NAME])?;
        Ok(())
    }

    fn restart(&self) -> Result<(), String> {
        self.systemctl(&["restart", SYSTEMD_UNIT_NAME])?;
        Ok(())
    }

    fn active_checked(&self) -> Result<bool, String> {
        // Unlike is-active --quiet, show distinguishes a stopped unit from a bus error.
        let state = self.systemctl(&[
            "show",
            "--property=ActiveState",
            "--value",
            SYSTEMD_UNIT_NAME,
        ])?;
        match state.trim() {
            "inactive" | "failed" => Ok(false),
            "active" | "activating" | "deactivating" | "reloading" | "refreshing" => Ok(true),
            other => Err(format!("uncertain sbc.service state: {other}")),
        }
    }

    fn remove(&self) -> Result<(), String> {
        let _ = self.systemctl(&["disable", "--now", SYSTEMD_UNIT_NAME]);
        let _ = remove_if_present(&self.unit_dir.join(SYSTEMD_UNIT_NAME))?;
        let _ = self.systemctl(&["daemon-reload"]);
        Ok(())
    }
}

fn systemd_quote_arg(text: &str) -> String {
    let escaped = text.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
}

// ---------------------------------------------------------------------------
// macOS: ~/Library/LaunchAgents/io.sbc.service.plist
// ---------------------------------------------------------------------------

pub const LAUNCHD_LABEL: &str = "io.sbc.service";

/// macOS `launchd` LaunchAgent manager for `io.sbc.service.plist`.
pub struct LaunchdUserService<R: CommandRunner> {
    pub agents_dir: PathBuf,
    pub sbc_bin: PathBuf,
    pub log_path: PathBuf,
    pub uid: u32,
    pub runner: R,
}

impl<R: CommandRunner> LaunchdUserService<R> {
    pub fn plist_path(&self) -> PathBuf {
        self.agents_dir.join(format!("{LAUNCHD_LABEL}.plist"))
    }

    pub fn render_plist(&self) -> String {
        let bin = escape_xml(&self.sbc_bin.to_string_lossy());
        let log = escape_xml(&self.log_path.to_string_lossy());
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
             <plist version=\"1.0\">\n\
             <dict>\n\
               <key>Label</key>\n\
               <string>{LAUNCHD_LABEL}</string>\n\
               <key>ProgramArguments</key>\n\
               <array>\n\
                 <string>{bin}</string>\n\
                 <string>run</string>\n\
               </array>\n\
               <key>RunAtLoad</key>\n\
               <true/>\n\
               <key>KeepAlive</key>\n\
               <dict>\n\
                 <key>SuccessfulExit</key>\n\
                 <false/>\n\
               </dict>\n\
               <key>StandardOutPath</key>\n\
               <string>{log}</string>\n\
               <key>StandardErrorPath</key>\n\
               <string>{log}</string>\n\
             </dict>\n\
             </plist>\n"
        )
    }

    fn domain(&self) -> String {
        format!("gui/{}", self.uid)
    }
}

impl<R: CommandRunner> ServiceManager for LaunchdUserService<R> {
    fn foreground_only(&self) -> bool {
        matches!(self.plist_path().try_exists(), Ok(false))
    }

    fn install(&self) -> Result<(), String> {
        self.runner
            .run("launchctl", &["print", &self.domain()], None)?;
        fs::create_dir_all(&self.agents_dir)
            .map_err(|err| format!("create {}: {err}", self.agents_dir.display()))?;
        write_file_atomic(&self.plist_path(), self.render_plist().as_bytes(), 0o644)
    }

    fn start(&self) -> Result<(), String> {
        let dom = self.domain();
        let path_s = self.plist_path().to_string_lossy().to_string();
        let _ = self
            .runner
            .run("launchctl", &["bootout", &dom, &path_s], None);
        self.runner
            .run("launchctl", &["bootstrap", &dom, &path_s], None)?;
        Ok(())
    }

    fn stop(&self) -> Result<(), String> {
        let target = format!("{}/{LAUNCHD_LABEL}", self.domain());
        let _ = self.runner.run("launchctl", &["bootout", &target], None);
        Ok(())
    }

    fn restart(&self) -> Result<(), String> {
        let target = format!("{}/{LAUNCHD_LABEL}", self.domain());
        self.runner
            .run("launchctl", &["kickstart", "-k", &target], None)?;
        Ok(())
    }

    fn active_checked(&self) -> Result<bool, String> {
        let target = format!("{}/{LAUNCHD_LABEL}", self.domain());
        // An unqualified `list` may refer to an SSH bootstrap domain. Only
        // accept explicit absence in the target GUI domain as a stopped job.
        match self.runner.run("launchctl", &["print", &target], None) {
            Ok(_) => Ok(true),
            Err(err) if err.contains(&format!("Could not find service \"{LAUNCHD_LABEL}\"")) => {
                Ok(false)
            }
            Err(err) => Err(err),
        }
    }

    fn remove(&self) -> Result<(), String> {
        let dom = self.domain();
        let path = self.plist_path();
        let path_s = path.to_string_lossy().to_string();
        let _ = self
            .runner
            .run("launchctl", &["bootout", &dom, &path_s], None);
        let _ = remove_if_present(&path)?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Windows: Single Scheduled Task `sbc` (S4U with InteractiveToken fallback)
// ---------------------------------------------------------------------------

pub const WINDOWS_TASK_NAME: &str = "sbc";

/// Windows Task Scheduler manager for the single `sbc` supervisor task.
pub struct WindowsTaskService<R: CommandRunner> {
    pub layout: Layout,
    pub user_id: String,
    pub runner: R,
}

impl<R: CommandRunner> WindowsTaskService<R> {
    pub fn xml_path(&self) -> PathBuf {
        self.layout
            .tasks_dir()
            .join(format!("{WINDOWS_TASK_NAME}.xml"))
    }

    pub fn render_xml(&self, logon_type: &str) -> String {
        let user = escape_xml(&self.user_id);
        let cmd = escape_xml(&self.layout.sbc_binary().to_string_lossy());
        let work_dir = self.layout.data.to_string_lossy();
        let work_dir_xml = escape_xml(&work_dir);

        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\n\
             <Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\n\
               <RegistrationInfo>\n\
                 <Description>sbc user supervisor</Description>\n\
               </RegistrationInfo>\n\
               <Triggers>\n\
                 <LogonTrigger>\n\
                   <Enabled>true</Enabled>\n\
                   <UserId>{user}</UserId>\n\
                 </LogonTrigger>\n\
               </Triggers>\n\
               <Principals>\n\
                 <Principal id=\"Author\">\n\
                   <UserId>{user}</UserId>\n\
                   <LogonType>{logon_type}</LogonType>\n\
                   <RunLevel>LeastPrivilege</RunLevel>\n\
                 </Principal>\n\
               </Principals>\n\
               <Settings>\n\
                 <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\n\
                 <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\n\
                 <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\n\
                 <AllowHardTerminate>true</AllowHardTerminate>\n\
                 <StartWhenAvailable>true</StartWhenAvailable>\n\
                 <AllowStartOnDemand>true</AllowStartOnDemand>\n\
                 <Enabled>true</Enabled>\n\
                 <Hidden>false</Hidden>\n\
                 <RunOnlyIfIdle>false</RunOnlyIfIdle>\n\
                 <WakeToRun>false</WakeToRun>\n\
                 <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\n\
                 <Priority>4</Priority>\n\
                 <RestartOnFailure>\n\
                   <Interval>PT1M</Interval>\n\
                   <Count>3</Count>\n\
                 </RestartOnFailure>\n\
               </Settings>\n\
               <Actions Context=\"Author\">\n\
                 <Exec>\n\
                   <Command>{cmd}</Command>\n\
                   <Arguments>run</Arguments>\n\
                   <WorkingDirectory>{work_dir_xml}</WorkingDirectory>\n\
                 </Exec>\n\
               </Actions>\n\
             </Task>\n"
        )
    }

    fn task_state(&self) -> Result<String, String> {
        let cmd = format!(
            r"$task = Get-ScheduledTask -ErrorAction Stop | Where-Object {{ $_.TaskPath -eq '\' -and $_.TaskName -eq '{WINDOWS_TASK_NAME}' }}; if ($null -eq $task) {{ 'Absent' }} else {{ $task.State }}"
        );
        let out = self.runner.run(
            "powershell.exe",
            &[
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                &cmd,
            ],
            None,
        )?;
        match out.trim() {
            state @ ("Running" | "Queued" | "Ready" | "Disabled" | "Absent") => {
                Ok(state.to_string())
            }
            state => Err(format!("uncertain sbc scheduled task state: {state}")),
        }
    }

    fn register_with_logon(&self, logon_type: &str) -> Result<(), String> {
        let tasks_dir = self.layout.tasks_dir();
        fs::create_dir_all(&tasks_dir)
            .map_err(|err| format!("create {}: {err}", tasks_dir.display()))?;
        let xml_path = self.xml_path();
        let utf16 = encode_utf16le_bom(&self.render_xml(logon_type));
        write_file_atomic(&xml_path, &utf16, 0o644)?;
        let path_s = xml_path.to_string_lossy().to_string();
        self.runner.run(
            "schtasks.exe",
            &["/Create", "/TN", WINDOWS_TASK_NAME, "/XML", &path_s, "/F"],
            None,
        )?;
        Ok(())
    }
}

impl<R: CommandRunner> ServiceManager for WindowsTaskService<R> {
    fn foreground_only(&self) -> bool {
        matches!(self.xml_path().try_exists(), Ok(false))
    }

    fn install(&self) -> Result<(), String> {
        self.active_checked()?;
        let fresh = self.foreground_only();
        let result = self.register_with_logon("S4U").or_else(|s4u_err| {
            self.register_with_logon("InteractiveToken")
                .map_err(|int_err| format!("S4U: {s4u_err}; InteractiveToken: {int_err}"))
        });
        if fresh && result.is_err() {
            remove_if_present(&self.xml_path())?;
        }
        result
    }

    fn start(&self) -> Result<(), String> {
        self.runner
            .run("schtasks.exe", &["/Run", "/TN", WINDOWS_TASK_NAME], None)?;
        // /Run only acknowledges the request. A queued task is not running,
        // and an Off-mode supervisor is allowed to exit immediately.
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let state = self.task_state()?;
            match state.as_str() {
                "Running" => return Ok(()),
                "Ready"
                    if ClientStorage::new(self.layout.clone())
                        .load_config()?
                        .capture_mode
                        == CaptureMode::Off =>
                {
                    return Ok(());
                }
                "Ready" | "Queued" if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(200));
                }
                _ => {
                    return Err(format!(
                        "Windows scheduled task `sbc` did not start (state: {state})"
                    ));
                }
            }
        }
    }

    fn stop(&self) -> Result<(), String> {
        let end_res = self
            .runner
            .run("schtasks.exe", &["/End", "/TN", WINDOWS_TASK_NAME], None);
        if let Err(err) = end_res
            && self.active_checked()?
        {
            return Err(err);
        }
        // Wait for Task Scheduler to terminate the task before returning so a subsequent
        // `/Run` is not dropped by `MultipleInstancesPolicy=IgnoreNew`.
        let deadline = Instant::now() + Duration::from_secs(15);
        // Scheduler state can change before the old process releases its
        // lock. Starting in that gap makes the replacement exit immediately.
        let lock = self.layout.supervisor_lock();
        while self.active_checked()?
            || (lock
                .try_exists()
                .map_err(|e| format!("check {}: {e}", lock.display()))?
                && FileLock::try_acquire(&lock)?.is_none())
        {
            if Instant::now() >= deadline {
                return Err(
                    "Windows scheduled task `sbc` or its supervisor did not stop within 15s"
                        .to_string(),
                );
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        Ok(())
    }

    fn restart(&self) -> Result<(), String> {
        self.stop()?;
        self.start()
    }

    fn active_checked(&self) -> Result<bool, String> {
        Ok(matches!(self.task_state()?.as_str(), "Running" | "Queued"))
    }

    fn remove(&self) -> Result<(), String> {
        let _ = self
            .runner
            .run("schtasks.exe", &["/End", "/TN", WINDOWS_TASK_NAME], None);
        let _ = self.runner.run(
            "schtasks.exe",
            &["/Delete", "/TN", WINDOWS_TASK_NAME, "/F"],
            None,
        );
        let _ = remove_if_present(&self.xml_path())?;
        Ok(())
    }
}

pub fn escape_xml(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// Encode UTF-16LE with BOM as consumed by Windows `schtasks.exe /Create /XML`.
pub fn encode_utf16le_bom(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + text.len() * 2);
    out.push(0xFF);
    out.push(0xFE);
    for unit in text.encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;

    #[derive(Clone, Default)]
    struct RecordingRunner {
        calls: Arc<Mutex<Vec<Vec<String>>>>,
        fail_if_contains: Option<String>,
        output: Option<String>,
    }

    impl CommandRunner for RecordingRunner {
        fn run(
            &self,
            program: &str,
            args: &[&str],
            _stdin: Option<&[u8]>,
        ) -> Result<String, String> {
            let mut full = vec![program.to_string()];
            full.extend(args.iter().map(|s| (*s).to_string()));
            self.calls.lock().unwrap().push(full.clone());
            if let Some(needle) = &self.fail_if_contains
                && full.iter().any(|a| a.contains(needle))
            {
                return Err("simulated failure".to_string());
            }
            Ok(self
                .output
                .clone()
                .unwrap_or_else(|| "active\n".to_string()))
        }
    }

    #[test]
    fn systemd_unit_is_single_sbc_run() {
        let dir = std::env::temp_dir().join(format!("sbc-svc-linux-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let runner = RecordingRunner::default();
        let svc = SystemdUserService {
            unit_dir: dir.clone(),
            sbc_bin: PathBuf::from("/opt/sbc/cli/sbc"),
            runner: runner.clone(),
        };
        svc.install().unwrap();
        let text = fs::read_to_string(dir.join(SYSTEMD_UNIT_NAME)).unwrap();
        assert!(text.contains("ExecStart=\"/opt/sbc/cli/sbc\" run"));
        // Allow a short burst of legitimate CLI operations while still
        // cutting off repeated automatic restart failures.
        assert!(text.contains("StartLimitIntervalSec=60s\n"));
        assert!(text.contains("StartLimitBurst=10\n"));
        assert!(text.contains("RestartSec=5s\n"));

        svc.start().unwrap();
        assert!(svc.is_active());
        svc.remove().unwrap();
        assert!(!dir.join(SYSTEMD_UNIT_NAME).exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn systemd_status_query_failure_is_not_confirmed_inactivity() {
        let svc = SystemdUserService {
            unit_dir: PathBuf::new(),
            sbc_bin: PathBuf::new(),
            runner: RecordingRunner {
                fail_if_contains: Some("show".into()),
                ..RecordingRunner::default()
            },
        };
        assert!(svc.active_checked().is_err());
    }

    #[test]
    fn launchd_does_not_use_the_callers_domain_to_confirm_absence() {
        let svc = LaunchdUserService {
            agents_dir: PathBuf::new(),
            sbc_bin: PathBuf::new(),
            log_path: PathBuf::new(),
            uid: 501,
            runner: RecordingRunner {
                fail_if_contains: Some("print".into()),
                ..Default::default()
            },
        };
        assert!(svc.active_checked().is_err());
        let calls = svc.runner.calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0][2], format!("gui/501/{LAUNCHD_LABEL}"));
    }

    #[test]
    fn launchd_uses_crash_only_keepalive() {
        let dir = std::env::temp_dir().join(format!("sbc-svc-mac-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let svc = LaunchdUserService {
            agents_dir: dir.clone(),
            sbc_bin: PathBuf::from("/Users/alice/Library/Application Support/sbc/cli/sbc"),
            log_path: PathBuf::from("/Users/alice/Library/Application Support/sbc/sing-box.log"),
            uid: 501,
            runner: RecordingRunner::default(),
        };
        svc.install().unwrap();
        let plist = fs::read_to_string(svc.plist_path()).unwrap();
        assert!(plist.contains("<key>SuccessfulExit</key>"));
        assert!(plist.contains("<false/>"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unreachable_managers_do_not_create_dormant_jobs() {
        let dir = std::env::temp_dir().join(format!("sbc-no-job-{}", std::process::id()));
        let mac = LaunchdUserService {
            agents_dir: dir.clone(),
            sbc_bin: dir.join("sbc"),
            log_path: dir.join("log"),
            uid: 501,
            runner: RecordingRunner {
                fail_if_contains: Some("print".into()),
                ..Default::default()
            },
        };
        assert!(mac.install().is_err());
        assert!(mac.foreground_only());
        for failure in ["powershell.exe", "/Create"] {
            let win = WindowsTaskService {
                layout: Layout::in_dir(&dir),
                user_id: String::new(),
                runner: RecordingRunner {
                    fail_if_contains: Some(failure.into()),
                    output: Some("Absent".into()),
                    ..Default::default()
                },
            };
            assert!(win.install().is_err());
            assert!(win.foreground_only());
        }
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn windows_shutdown_requires_an_unambiguous_state() {
        for state in [
            "Unknown", "", "Ready", "Disabled", "Absent", "Running", "Queued",
        ] {
            let svc = WindowsTaskService {
                layout: Layout::in_dir(std::path::Path::new("unused")),
                user_id: String::new(),
                runner: RecordingRunner {
                    output: Some(state.into()),
                    ..Default::default()
                },
            };
            match state {
                "Ready" | "Disabled" | "Absent" => assert_eq!(svc.active_checked(), Ok(false)),
                "Running" | "Queued" => assert_eq!(svc.active_checked(), Ok(true)),
                _ => assert!(svc.active_checked().is_err()),
            }
        }
    }

    #[test]
    fn windows_restart_does_not_report_success_for_a_disabled_task() {
        let svc = WindowsTaskService {
            layout: Layout::in_dir(&std::env::temp_dir().join("sbc-disabled-task")),
            user_id: String::new(),
            runner: RecordingRunner {
                output: Some("Disabled".into()),
                ..Default::default()
            },
        };
        // schtasks /Run can accept a request without the task ever running.
        assert!(svc.restart().unwrap_err().contains("Disabled"));
    }

    #[test]
    fn windows_restart_waits_for_supervisor_exit_and_new_task_start() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct DelayedTask {
            old: Mutex<Option<FileLock>>,
            polls: AtomicUsize,
        }
        impl CommandRunner for DelayedTask {
            fn run(
                &self,
                program: &str,
                args: &[&str],
                _: Option<&[u8]>,
            ) -> Result<String, String> {
                if program == "schtasks.exe" {
                    if args[0] == "/Run" {
                        assert!(
                            self.old.lock().unwrap().is_none(),
                            "old supervisor still running"
                        );
                    }
                    return Ok(String::new());
                }
                // The scheduler reports Ready before the previous process exits.
                Ok(match self.polls.fetch_add(1, Ordering::SeqCst) {
                    0 => "Ready",
                    1 => {
                        self.old.lock().unwrap().take();
                        "Ready"
                    }
                    2 => "Queued",
                    3 => "Running",
                    _ => panic!("unexpected task poll"),
                }
                .into())
            }
        }

        let dir = std::env::temp_dir().join(format!("sbc-restart-{}", std::process::id()));
        let layout = Layout::in_dir(&dir);
        let old = FileLock::acquire(&layout.supervisor_lock()).unwrap();
        let svc = WindowsTaskService {
            layout,
            user_id: String::new(),
            runner: DelayedTask {
                old: Mutex::new(Some(old)),
                polls: AtomicUsize::new(0),
            },
        };
        svc.restart().unwrap();
        assert_eq!(svc.runner.polls.load(Ordering::SeqCst), 4);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn windows_task_falls_back_from_s4u_to_interactive_token() {
        let dir = std::env::temp_dir().join(format!("sbc-svc-win-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let attempts = Arc::new(Mutex::new(0usize));

        struct FailFirstCreate(Arc<Mutex<usize>>);
        impl CommandRunner for FailFirstCreate {
            fn run(
                &self,
                program: &str,
                args: &[&str],
                _stdin: Option<&[u8]>,
            ) -> Result<String, String> {
                if program == "schtasks.exe" && args.first() == Some(&"/Create") {
                    let mut n = self.0.lock().unwrap();
                    *n += 1;
                    if *n == 1 {
                        return Err("S4U denied by policy".to_string());
                    }
                }
                Ok("Absent".to_string())
            }
        }

        let svc = WindowsTaskService {
            layout: Layout::in_dir(&dir),
            user_id: "S-1-5-21-1000".to_string(),
            runner: FailFirstCreate(Arc::clone(&attempts)),
        };
        svc.install().unwrap();
        assert_eq!(*attempts.lock().unwrap(), 2);
        let raw = fs::read(svc.xml_path()).unwrap();
        assert_eq!(&raw[..2], &[0xFF, 0xFE]); // UTF-16LE BOM
        let _ = fs::remove_dir_all(&dir);
    }
}
