use crate::command::{CommandRunner, escape_xml};
use crate::{DesktopSession, layout::HostLayout};
use sbc_core::paths::{FileLock, Layout, remove_if_present, write_file_atomic};
use sbc_core::service::ServiceManager;
use sbm_model::ClientOs;
use std::env;
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowsTaskLogon {
    InteractiveToken,
    S4u,
}

impl WindowsTaskLogon {
    fn xml(self) -> &'static str {
        match self {
            Self::InteractiveToken => "InteractiveToken",
            Self::S4u => "S4U",
        }
    }
}
const FOREIGN_TASK: &str = "refusing to modify another SID's \\sbc task";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TaskState {
    Absent,
    Ready,
    Running,
    Queued,
    Disabled,
}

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
        let entry = HostLayout::for_os(ClientOs::Windows)
            .service_entry
            .installed_path(&self.layout);
        let cmd = escape_xml(&entry.to_string_lossy());
        let work_dir_xml = escape_xml(&self.layout.data.to_string_lossy());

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
                   <WorkingDirectory>{work_dir_xml}</WorkingDirectory>\n\
                 </Exec>\n\
               </Actions>\n\
             </Task>\n"
        )
    }

    // Resolve account names too: Task Scheduler may normalize a SID when storing XML.
    fn owned_state(&self) -> Result<TaskState, String> {
        let script = r#"
$ErrorActionPreference='Stop'
try { $t=Get-ScheduledTask -TaskName 'sbc' -TaskPath '\' }
catch { if ($_.CategoryInfo.Category -eq 'ObjectNotFound') { 'NotFound'; exit 0 }; throw }
$id=$t.Principal.UserId
if (!$id) { throw 'Missing task principal' }
if ($id -notmatch '^S-1-') { $id=([Security.Principal.NTAccount]::new($id)).Translate([Security.Principal.SecurityIdentifier]).Value }
if ($id -ne [Security.Principal.WindowsIdentity]::GetCurrent().User.Value) { 'Foreign'; exit 0 }
$t.State.ToString()
"#;
        let out = self.runner.run(
            "powershell.exe",
            &["-NoProfile", "-NonInteractive", "-Command", script],
            None,
        )?;
        match out.trim() {
            "NotFound" | "ObjectNotFound" => Ok(TaskState::Absent),
            "Ready" => Ok(TaskState::Ready),
            "Running" => Ok(TaskState::Running),
            "Queued" => Ok(TaskState::Queued),
            "Disabled" => Ok(TaskState::Disabled),
            "Foreign" => Err(FOREIGN_TASK.into()),
            _ => Err("cannot determine Windows task state".into()),
        }
    }

    fn register_with_logon(&self, logon: WindowsTaskLogon, replace: bool) -> Result<(), String> {
        let xml_path = self.xml_path();
        let utf16 = encode_utf16le_bom(&self.render_xml(logon.xml()));
        write_file_atomic(&xml_path, &utf16, 0o644)?;
        let path = xml_path.to_string_lossy();
        let mut args = vec!["/Create", "/TN", WINDOWS_TASK_NAME, "/XML", &path];
        if replace {
            args.push("/F");
        }
        self.runner.run("schtasks.exe", &args, None)?;
        Ok(())
    }

    pub fn install_with_logon(&self) -> Result<WindowsTaskLogon, String> {
        #[cfg(windows)]
        let session = super::session::task_session();
        #[cfg(not(windows))]
        let session = DesktopSession::Unknown("not running on Windows".into());
        self.install_for_session(session)
    }

    /// Check both ownership and the account session before stopping a legacy task.
    #[cfg(windows)]
    pub fn preflight_install(&self) -> Result<WindowsTaskLogon, String> {
        self.owned_state()?;
        Self::preferred_logon(super::session::task_session())
    }

    fn install_for_session(&self, session: DesktopSession) -> Result<WindowsTaskLogon, String> {
        self.install_preflighted(Self::preferred_logon(session)?)
    }

    fn preferred_logon(session: DesktopSession) -> Result<WindowsTaskLogon, String> {
        Ok(match session {
            DesktopSession::Interactive => WindowsTaskLogon::InteractiveToken,
            DesktopSession::Headless => WindowsTaskLogon::S4u,
            DesktopSession::Unknown(e) => {
                return Err(format!("cannot determine interactive session: {e}"));
            }
        })
    }

    pub fn install_preflighted(
        &self,
        preferred: WindowsTaskLogon,
    ) -> Result<WindowsTaskLogon, String> {
        // Check ownership again immediately before /Create /F.
        let replace = self.owned_state()? != TaskState::Absent;
        match self.register_with_logon(preferred, replace) {
            Ok(()) => Ok(preferred),
            Err(e)
                if preferred == WindowsTaskLogon::InteractiveToken
                    && [
                        "access is denied",
                        "access denied",
                        "denied by policy",
                        "0x80070005",
                    ]
                    .iter()
                    .any(|s| e.to_ascii_lowercase().contains(s)) =>
            {
                self.register_with_logon(
                    WindowsTaskLogon::S4u,
                    self.owned_state()? != TaskState::Absent,
                )?;
                Ok(WindowsTaskLogon::S4u)
            }
            Err(e) => Err(e),
        }
    }
}

impl<R: CommandRunner> ServiceManager for WindowsTaskService<R> {
    fn install(&self) -> Result<(), String> {
        self.install_with_logon().map(|_| ())
    }
    fn start(&self) -> Result<(), String> {
        if self.owned_state()? == TaskState::Absent {
            return Err("Windows task not installed".into());
        }
        self.runner
            .run("schtasks.exe", &["/Run", "/TN", WINDOWS_TASK_NAME], None)?;
        Ok(())
    }
    fn stop(&self) -> Result<(), String> {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
        let mut ended = false;
        loop {
            let status = self.owned_state();
            match &status {
                Ok(TaskState::Absent | TaskState::Ready | TaskState::Disabled)
                    if FileLock::try_acquire(&self.layout.proxy_lock())?.is_some() =>
                {
                    return Ok(());
                }
                Ok(TaskState::Running | TaskState::Queued) if !ended => {
                    if let Err(e) =
                        self.runner
                            .run("schtasks.exe", &["/End", "/TN", WINDOWS_TASK_NAME], None)
                        && !matches!(
                            self.owned_state(),
                            Ok(TaskState::Absent | TaskState::Ready | TaskState::Disabled)
                        )
                    {
                        return Err(e);
                    }
                    ended = true;
                }
                Err(e) if e == FOREIGN_TASK => return Err(e.clone()),
                _ => {}
            }
            if std::time::Instant::now() >= deadline {
                return Err(status.err().unwrap_or_else(|| {
                    "Windows task not Ready or proxy.lock still held after 15s".into()
                }));
            }
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
    }
    fn restart(&self) -> Result<(), String> {
        self.stop()?;
        self.start()
    }
    fn is_active(&self) -> bool {
        matches!(self.owned_state(), Ok(TaskState::Running))
    }
    fn remove(&self) -> Result<(), String> {
        self.stop()?;
        if self.owned_state()? != TaskState::Absent
            && let Err(e) = self.runner.run(
                "schtasks.exe",
                &["/Delete", "/TN", WINDOWS_TASK_NAME, "/F"],
                None,
            )
            && !matches!(self.owned_state(), Ok(TaskState::Absent))
        {
            return Err(e);
        }
        remove_if_present(&self.xml_path())?;
        Ok(())
    }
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

/// Resolve the Windows user SID or domain\account for Task Scheduler XML.
pub fn detect_windows_user_id(runner: &dyn CommandRunner) -> Result<String, String> {
    if let Ok(out) = runner.run(
        "powershell.exe",
        &[
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            "[Security.Principal.WindowsIdentity]::GetCurrent().User.Value",
        ],
        None,
    ) && let Some(sid) = parse_windows_sid(&out)
    {
        return Ok(sid);
    }
    let user =
        env::var("USERNAME").map_err(|_| "cannot determine Windows user name".to_string())?;
    if let Ok(domain) = env::var("USERDOMAIN")
        && !domain.is_empty()
    {
        return Ok(format!("{domain}\\{user}"));
    }
    Ok(user)
}

fn parse_windows_sid(output: &str) -> Option<String> {
    let line = output.lines().find(|l| !l.trim().is_empty())?.trim();
    (line.starts_with("S-1-") && line.len() > 8).then(|| line.to_string())
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    use std::fs;
    #[test]
    fn parses_windows_sid_output() {
        assert_eq!(
            parse_windows_sid("S-1-5-21-1234567890-1001\r\n"),
            Some("S-1-5-21-1234567890-1001".to_string())
        );
        assert_eq!(parse_windows_sid("garbage"), None);
    }

    #[test]
    fn foreign_task_is_never_modified() {
        struct Foreign;
        impl CommandRunner for Foreign {
            fn run(&self, program: &str, _: &[&str], _: Option<&[u8]>) -> Result<String, String> {
                assert_eq!(program, "powershell.exe");
                Ok("Foreign".into())
            }
        }
        let svc = WindowsTaskService {
            layout: Layout::in_dir(&std::env::temp_dir()),
            user_id: "test".into(),
            runner: Foreign,
        };
        assert!(
            svc.install_for_session(DesktopSession::Interactive)
                .is_err()
        );
        assert!(svc.remove().is_err());
        assert!(svc.start().is_err());
    }

    #[test]
    fn disabled_task_is_idle_and_removable() {
        struct Disabled;
        impl CommandRunner for Disabled {
            fn run(
                &self,
                program: &str,
                args: &[&str],
                _: Option<&[u8]>,
            ) -> Result<String, String> {
                if program == "powershell.exe" {
                    return Ok("Disabled".into());
                }
                assert_eq!(args.first(), Some(&"/Delete"));
                Ok(String::new())
            }
        }
        let root = std::env::temp_dir().join(format!("sbc-disabled-{}", std::process::id()));
        let svc = WindowsTaskService {
            layout: Layout::in_dir(&root),
            user_id: "fixture".into(),
            runner: Disabled,
        };
        svc.remove().unwrap();
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn windows_restart_waits_for_the_old_proxy_owner_after_task_ready() {
        // Model two Ready observations. Only the second releases the old owner.
        struct StoppingTask(Mutex<(usize, Option<FileLock>)>);
        impl CommandRunner for StoppingTask {
            fn run(
                &self,
                program: &str,
                args: &[&str],
                _: Option<&[u8]>,
            ) -> Result<String, String> {
                let mut state = self.0.lock().unwrap();
                match (program, args.first().copied()) {
                    ("schtasks.exe", Some("/End")) => {}
                    ("powershell.exe", _) => {
                        state.0 += 1;
                        match state.0 {
                            1 => return Ok("Queued".into()),
                            2 => return Err("transient".into()),
                            3 => {}
                            _ => state.1 = None,
                        }
                        return Ok("Ready".into());
                    }
                    ("schtasks.exe", Some("/Run")) => assert!(state.1.is_none(), "early /Run"),
                    _ => panic!("unexpected task command"),
                }
                Ok(String::new())
            }
        }

        let root = std::env::temp_dir().join(format!("sbc-task-restart-{}", std::process::id()));
        let layout = Layout::in_dir(&root);
        let path = layout.proxy_lock();
        let owner = FileLock::acquire(&path).unwrap();
        let svc = WindowsTaskService {
            layout,
            user_id: "test".into(),
            runner: StoppingTask(Mutex::new((0, Some(owner)))),
        };
        svc.restart().unwrap();
        assert!(
            FileLock::try_acquire(&path).unwrap().is_some(),
            "restarted while proxy.lock was still held"
        );
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn interactive_preferred_with_explicit_policy_and_headless_fallback() {
        let dir = std::env::temp_dir().join(format!("sbc-svc-win-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        struct FailFirstCreate(Mutex<Vec<String>>);
        impl CommandRunner for FailFirstCreate {
            fn run(
                &self,
                program: &str,
                args: &[&str],
                _stdin: Option<&[u8]>,
            ) -> Result<String, String> {
                if program == "powershell.exe" {
                    return Ok("Ready".into());
                }
                if args.first() == Some(&"/Delete") {
                    return Err("delete failed".into());
                }
                if program == "schtasks.exe" && args.first() == Some(&"/Create") {
                    // The fallback overwrites this path, so snapshot each attempt now.
                    let path = args.windows(2).find(|pair| pair[0] == "/XML").unwrap()[1];
                    let raw = fs::read(path).unwrap();
                    let bytes = raw.strip_prefix(&[0xFF, 0xFE]).expect("UTF-16LE BOM");
                    let (pairs, remainder) = bytes.as_chunks::<2>();
                    assert!(remainder.is_empty());
                    let units: Vec<_> = pairs.iter().copied().map(u16::from_le_bytes).collect();
                    let mut attempts = self.0.lock().unwrap();
                    attempts.push(String::from_utf16(&units).unwrap());
                    if attempts.len() == 1 {
                        return Err("InteractiveToken denied by policy".to_string());
                    }
                }
                Ok(String::new())
            }
        }

        let svc = WindowsTaskService {
            layout: Layout {
                exe_suffix: ".exe".to_string(),
                ..Layout::in_dir(&dir)
            },
            user_id: "S-1-5-21-1000".to_string(),
            runner: FailFirstCreate(Mutex::default()),
        };
        assert_eq!(
            svc.install_for_session(DesktopSession::Interactive)
                .unwrap(),
            WindowsTaskLogon::S4u
        );
        assert_eq!(
            svc.install_for_session(DesktopSession::Interactive)
                .unwrap(),
            WindowsTaskLogon::InteractiveToken
        );
        assert_eq!(
            svc.install_for_session(DesktopSession::Headless).unwrap(),
            WindowsTaskLogon::S4u
        );
        assert!(
            svc.install_for_session(DesktopSession::Unknown("error".into()))
                .is_err()
        );
        assert_eq!(svc.remove().unwrap_err(), "delete failed");
        let attempts = svc.runner.0.into_inner().unwrap();
        assert_eq!(attempts.len(), 4);
        for (xml, logon) in
            attempts
                .iter()
                .zip(["InteractiveToken", "S4U", "InteractiveToken", "S4U"])
        {
            assert!(xml.contains(&format!("<LogonType>{logon}</LogonType>")));
        }
        let command = escape_xml(&svc.layout.cli_dir().join("sbc-host.exe").to_string_lossy());
        for xml in attempts {
            assert!(xml.contains(&format!("<Command>{command}</Command>")));
            assert!(!xml.contains("<Arguments"));
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
