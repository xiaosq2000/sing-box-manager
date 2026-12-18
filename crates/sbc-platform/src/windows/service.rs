use crate::command::CommandRunner;
use crate::command::escape_xml;
use sbc_core::paths::{FileLock, Layout};
use sbc_core::paths::{remove_if_present, write_file_atomic};
use sbc_core::service::ServiceManager;
use std::env;
use std::path::PathBuf;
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
                   <Arguments>run</Arguments>\n\
                   <WorkingDirectory>{work_dir_xml}</WorkingDirectory>\n\
                 </Exec>\n\
               </Actions>\n\
             </Task>\n"
        )
    }

    fn register_with_logon(&self, logon_type: &str) -> Result<(), String> {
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
    fn install(&self) -> Result<(), String> {
        match self.register_with_logon("S4U") {
            Ok(()) => Ok(()),
            Err(s4u_err) => self
                .register_with_logon("InteractiveToken")
                .map_err(|int_err| format!("S4U: {s4u_err}; InteractiveToken: {int_err}")),
        }
    }

    fn start(&self) -> Result<(), String> {
        self.runner
            .run("schtasks.exe", &["/Run", "/TN", WINDOWS_TASK_NAME], None)?;
        Ok(())
    }

    fn stop(&self) -> Result<(), String> {
        let end_res = self
            .runner
            .run("schtasks.exe", &["/End", "/TN", WINDOWS_TASK_NAME], None);
        if let Err(err) = end_res
            && self.is_active()
        {
            return Err(err);
        }
        // Task Scheduler can report Ready before the terminated process has
        // released its handles. Wait for both before /Run (IgnoreNew policy).
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
        let lock = self.layout.proxy_lock();
        while self.is_active()
            || (lock
                .try_exists()
                .map_err(|e| format!("stat {}: {e}", lock.display()))?
                && FileLock::try_acquire(&lock)?.is_none())
        {
            if std::time::Instant::now() >= deadline {
                return Err("Windows task or proxy runtime still active after 15s".into());
            }
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
        Ok(())
    }

    fn restart(&self) -> Result<(), String> {
        self.stop()?;
        self.start()
    }

    fn is_active(&self) -> bool {
        let cmd =
            format!("(Get-ScheduledTask -TaskName '{WINDOWS_TASK_NAME}' -ErrorAction Stop).State");
        self.runner
            .run(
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
            )
            .is_ok_and(|out| out.trim() == "Running")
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
    fn windows_restart_waits_for_the_old_proxy_owner_after_task_ready() {
        // Model two Ready observations. Only the second releases the old owner.
        struct StoppingTask(Mutex<(bool, Option<FileLock>)>);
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
                        if state.0 {
                            state.1 = None;
                        }
                        state.0 = true;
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
            runner: StoppingTask(Mutex::new((false, Some(owner)))),
        };
        svc.restart().unwrap();
        assert!(
            FileLock::try_acquire(&path).unwrap().is_some(),
            "restarted while proxy.lock was still held"
        );
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn windows_task_falls_back_from_s4u_to_interactive_token() {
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
                        return Err("S4U denied by policy".to_string());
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
        svc.install().unwrap();
        let attempts = svc.runner.0.into_inner().unwrap();
        assert_eq!(attempts.len(), 2);
        assert!(attempts[0].contains("<LogonType>S4U</LogonType>"));
        assert!(attempts[1].contains("<LogonType>InteractiveToken</LogonType>"));
        let command = escape_xml(&svc.layout.sbc_binary().to_string_lossy());
        assert!(command.ends_with("sbc.exe"));
        for xml in attempts {
            assert!(xml.contains(&format!("<Command>{command}</Command>")));
            assert!(xml.contains("<Arguments>run</Arguments>"));
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
