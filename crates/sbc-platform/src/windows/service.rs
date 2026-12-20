#![cfg(any(windows, test))]

use crate::command::escape_xml;
use crate::{DesktopSession, layout::HostLayout};
use sbc_core::paths::{FileLock, Layout, remove_if_present};
use sbc_core::service::ServiceManager;
use sbm_model::ClientOs;
use std::path::PathBuf;

#[cfg(windows)]
mod scheduler;
#[cfg(windows)]
mod sid;
#[cfg(windows)]
pub use scheduler::NativeTaskSchedulerBackend;
#[cfg(windows)]
pub use sid::detect_windows_user_id;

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

pub const WINDOWS_TASK_NAME: &str = "sbc";

mod backend {
    use super::WindowsTaskLogon;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum TaskState {
        Absent,
        Ready,
        Running,
        Queued,
        Disabled,
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct RegisteredTaskInfo {
        pub state: TaskState,
        pub principal_user_id: String,
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum TaskRegisterError {
        AccessDenied(String),
        Other(String),
    }

    // Scheduler setup failures are never eligible for a logon retry.
    impl From<String> for TaskRegisterError {
        fn from(message: String) -> Self {
            Self::Other(message)
        }
    }

    impl From<TaskRegisterError> for String {
        fn from(error: TaskRegisterError) -> Self {
            match error {
                TaskRegisterError::AccessDenied(message) | TaskRegisterError::Other(message) => {
                    message
                }
            }
        }
    }

    pub trait TaskSchedulerBackend: Send + Sync {
        fn query_task(&self, name: &str) -> Result<Option<RegisteredTaskInfo>, String>;
        fn resolve_principal_sid(&self, principal: &str) -> Result<String, String>;
        fn register_task_xml(
            &self,
            name: &str,
            xml: &str,
            logon: WindowsTaskLogon,
            replace: bool,
        ) -> Result<(), TaskRegisterError>;
        fn run_task(&self, name: &str) -> Result<(), String>;
        fn stop_task(&self, name: &str) -> Result<(), String>;
        fn delete_task(&self, name: &str) -> Result<(), String>;
    }
}
use backend::{RegisteredTaskInfo, TaskRegisterError, TaskSchedulerBackend, TaskState};

pub(crate) fn is_interactive_fallback_hresult(code: i32) -> bool {
    matches!(
        code as u32,
        0x80070005 // E_ACCESSDENIED
        | 0x80041320 // SCHED_E_USER_NOT_LOGGED_ON
        | 0x80070569 // ERROR_LOGON_TYPE_NOT_GRANTED
        | 0x80070522 // ERROR_PRIVILEGE_NOT_HELD
    )
}

/// Windows Task Scheduler manager for the single `sbc` supervisor task.
pub struct WindowsTaskService<B: TaskSchedulerBackend> {
    pub layout: Layout,
    pub user_id: String,
    pub(crate) backend: B,
}

fn legacy_task_xml(layout: &Layout) -> PathBuf {
    layout.tasks_dir().join(format!("{WINDOWS_TASK_NAME}.xml"))
}

pub(crate) fn cleanup_legacy_task_xml(layout: &Layout) {
    let _ = remove_if_present(&legacy_task_xml(layout));
}

impl<B: TaskSchedulerBackend> WindowsTaskService<B> {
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
        let Some(info) = self.backend.query_task(WINDOWS_TASK_NAME)? else {
            return Ok(TaskState::Absent);
        };
        let principal = info.principal_user_id.trim();
        if principal.is_empty() {
            return Err("missing task principal".into());
        }
        let sid = self.backend.resolve_principal_sid(principal)?;
        if !sid.eq_ignore_ascii_case(&self.user_id) {
            return Err(FOREIGN_TASK.into());
        }
        Ok(info.state)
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
        let register = |logon: WindowsTaskLogon, replace| {
            self.backend.register_task_xml(
                WINDOWS_TASK_NAME,
                &self.render_xml(logon.xml()),
                logon,
                replace,
            )
        };
        let replace = self.owned_state()? != TaskState::Absent;
        let installed = match register(preferred, replace) {
            Ok(()) => preferred,
            Err(TaskRegisterError::AccessDenied(_))
                if preferred == WindowsTaskLogon::InteractiveToken =>
            {
                // A task might have appeared or changed owners since the first attempt.
                register(
                    WindowsTaskLogon::S4u,
                    self.owned_state()? != TaskState::Absent,
                )?;
                WindowsTaskLogon::S4u
            }
            Err(error) => return Err(error.into()),
        };
        // Older versions staged the task definition on disk.
        cleanup_legacy_task_xml(&self.layout);
        Ok(installed)
    }
}

impl<B: TaskSchedulerBackend> ServiceManager for WindowsTaskService<B> {
    fn install(&self) -> Result<(), String> {
        self.install_with_logon().map(|_| ())
    }
    fn start(&self) -> Result<(), String> {
        if self.owned_state()? == TaskState::Absent {
            return Err("Windows task not installed".into());
        }
        self.backend.run_task(WINDOWS_TASK_NAME)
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
                    cleanup_legacy_task_xml(&self.layout);
                    return Ok(());
                }
                Ok(TaskState::Running | TaskState::Queued) if !ended => {
                    if let Err(e) = self.backend.stop_task(WINDOWS_TASK_NAME)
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
            && let Err(e) = self.backend.delete_task(WINDOWS_TASK_NAME)
            && !matches!(self.owned_state(), Ok(TaskState::Absent))
        {
            return Err(e);
        }
        remove_if_present(&legacy_task_xml(&self.layout))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use WindowsTaskLogon::{InteractiveToken, S4u};
    use std::{collections::VecDeque, fs, sync::Mutex};

    const OWNER: &str = "S-1-5-21-1000";
    const OTHER: &str = "S-1-5-21-2000";

    #[derive(Debug, PartialEq, Eq)]
    enum Action {
        Register(WindowsTaskLogon, bool),
        Run,
        Stop,
        Delete,
    }

    #[derive(Default)]
    struct Fake {
        observations: VecDeque<Result<Option<RegisteredTaskInfo>, String>>,
        actions: Vec<Action>,
        registration_error: Option<TaskRegisterError>,
        delete_error: Option<String>,
        old_owner: Option<FileLock>,
    }

    fn task(state: TaskState, principal: &str) -> Option<RegisteredTaskInfo> {
        (state != TaskState::Absent).then(|| RegisteredTaskInfo {
            state,
            principal_user_id: principal.into(),
        })
    }

    impl TaskSchedulerBackend for Mutex<Fake> {
        fn query_task(&self, name: &str) -> Result<Option<RegisteredTaskInfo>, String> {
            assert_eq!(name, WINDOWS_TASK_NAME);
            let mut fake = self.lock().unwrap();
            if fake.observations.len() > 1 {
                return fake.observations.pop_front().unwrap();
            }
            fake.old_owner = None;
            fake.observations.front().unwrap().clone()
        }

        fn resolve_principal_sid(&self, principal: &str) -> Result<String, String> {
            match principal {
                r"DOMAIN\owner" => Ok(OWNER.to_ascii_lowercase()),
                r"DOMAIN\other" => Ok(OTHER.into()),
                OWNER | OTHER => Ok(principal.into()),
                _ => Err("unresolved account".into()),
            }
        }

        fn register_task_xml(
            &self,
            name: &str,
            xml: &str,
            logon: WindowsTaskLogon,
            replace: bool,
        ) -> Result<(), TaskRegisterError> {
            assert_eq!(name, WINDOWS_TASK_NAME);
            assert!(xml.starts_with("<?xml version=\"1.0\" encoding=\"UTF-16\"?>"));
            assert!(xml.contains(&format!("<LogonType>{}</LogonType>", logon.xml())));
            assert!(xml.contains(&format!("<UserId>{OWNER}</UserId>")));
            assert!(xml.contains("sbc-host.exe</Command>"));
            assert!(!xml.contains("<Arguments"));
            let mut fake = self.lock().unwrap();
            fake.actions.push(Action::Register(logon, replace));
            fake.registration_error.take().map_or(Ok(()), Err)
        }

        fn run_task(&self, name: &str) -> Result<(), String> {
            assert_eq!(name, WINDOWS_TASK_NAME);
            let mut fake = self.lock().unwrap();
            assert!(fake.old_owner.is_none());
            fake.actions.push(Action::Run);
            Ok(())
        }

        fn stop_task(&self, name: &str) -> Result<(), String> {
            assert_eq!(name, WINDOWS_TASK_NAME);
            self.lock().unwrap().actions.push(Action::Stop);
            Ok(())
        }

        fn delete_task(&self, name: &str) -> Result<(), String> {
            assert_eq!(name, WINDOWS_TASK_NAME);
            let mut fake = self.lock().unwrap();
            fake.actions.push(Action::Delete);
            fake.delete_error.take().map_or(Ok(()), Err)
        }
    }

    fn service(label: &str, state: TaskState, principal: &str) -> WindowsTaskService<Mutex<Fake>> {
        let root = std::env::temp_dir().join(format!("sbc-task-{label}-{}", std::process::id()));
        WindowsTaskService {
            layout: Layout {
                exe_suffix: ".exe".into(),
                ..Layout::in_dir(&root)
            },
            user_id: OWNER.into(),
            backend: Mutex::new(Fake {
                observations: [Ok(task(state, principal))].into(),
                ..Fake::default()
            }),
        }
    }

    #[test]
    fn fallback_is_limited_to_logon_and_permission_errors() {
        for code in [0x80070005u32, 0x80041320, 0x80070569, 0x80070522] {
            assert!(is_interactive_fallback_hresult(code as i32));
        }
        for code in [0x80070057u32, 0x80004005, 0x80070002, 0] {
            assert!(!is_interactive_fallback_hresult(code as i32));
        }
    }

    #[test]
    fn foreign_task_is_never_modified() {
        for principal in [OTHER, r"DOMAIN\other"] {
            let svc = service("foreign", TaskState::Running, principal);
            assert_eq!(
                svc.install_preflighted(InteractiveToken).unwrap_err(),
                FOREIGN_TASK
            );
            assert_eq!(svc.start().unwrap_err(), FOREIGN_TASK);
            assert_eq!(svc.stop().unwrap_err(), FOREIGN_TASK);
            assert_eq!(svc.remove().unwrap_err(), FOREIGN_TASK);
            assert!(!svc.is_active());
            assert!(svc.backend.lock().unwrap().actions.is_empty());
        }
    }

    #[test]
    fn missing_or_unresolvable_principal_fails_closed() {
        for principal in ["", "  ", "unknown"] {
            let svc = service("missing", TaskState::Ready, principal);
            assert!(svc.install_preflighted(InteractiveToken).is_err());
            assert!(svc.start().is_err());
            assert!(svc.backend.lock().unwrap().actions.is_empty());
        }
    }

    #[test]
    fn create_then_update_by_account_and_remove_disabled_task_without_staging_xml() {
        let svc = service("upgrade", TaskState::Absent, OWNER);
        let path = legacy_task_xml(&svc.layout);
        let command = escape_xml(&svc.layout.cli_dir().join("sbc-host.exe").to_string_lossy());
        assert!(
            svc.render_xml(InteractiveToken.xml())
                .contains(&format!("<Command>{command}</Command>"))
        );
        assert!(svc.start().is_err());
        assert_eq!(
            svc.install_for_session(DesktopSession::Interactive)
                .unwrap(),
            InteractiveToken
        );
        assert!(!svc.layout.tasks_dir().exists());
        svc.backend.lock().unwrap().observations =
            [Ok(task(TaskState::Disabled, r"DOMAIN\owner"))].into();
        fs::create_dir_all(svc.layout.tasks_dir()).unwrap();
        fs::write(&path, "legacy").unwrap();
        assert_eq!(
            svc.install_for_session(DesktopSession::Headless).unwrap(),
            S4u
        );
        assert!(!path.exists());
        fs::write(&path, "legacy").unwrap();
        svc.remove().unwrap();
        assert!(!path.exists());
        assert_eq!(
            svc.backend.lock().unwrap().actions,
            [
                Action::Register(InteractiveToken, false),
                Action::Register(S4u, true),
                Action::Delete
            ]
        );
        fs::remove_dir_all(svc.layout.data.parent().unwrap()).unwrap();
    }

    #[test]
    fn fallback_rechecks_ownership_and_cleans_legacy_xml() {
        for principal in [OWNER, OTHER] {
            let svc = service("fallback", TaskState::Absent, OWNER);
            {
                let mut fake = svc.backend.lock().unwrap();
                fake.observations
                    .push_back(Ok(task(TaskState::Ready, principal)));
                fake.registration_error = Some(TaskRegisterError::AccessDenied("拒绝访问".into()));
            }
            fs::create_dir_all(svc.layout.tasks_dir()).unwrap();
            let path = legacy_task_xml(&svc.layout);
            fs::write(&path, "legacy").unwrap();
            let result = svc.install_for_session(DesktopSession::Interactive);
            let mut expected = vec![Action::Register(InteractiveToken, false)];
            if principal == OWNER {
                assert_eq!(result.unwrap(), S4u);
                expected.push(Action::Register(S4u, true));
                assert!(!path.exists());
            } else {
                assert_eq!(result.unwrap_err(), FOREIGN_TASK);
                assert!(path.exists());
            }
            assert_eq!(svc.backend.lock().unwrap().actions, expected);
            fs::remove_dir_all(svc.layout.data.parent().unwrap()).unwrap();
        }
    }

    #[test]
    fn no_retry_for_other_errors_or_headless_and_no_registration_for_unknown_session() {
        let svc = service("policy", TaskState::Absent, OWNER);
        svc.backend.lock().unwrap().registration_error =
            Some(TaskRegisterError::Other("access denied".into()));
        assert_eq!(
            svc.install_for_session(DesktopSession::Interactive)
                .unwrap_err(),
            "access denied"
        );
        svc.backend.lock().unwrap().registration_error =
            Some(TaskRegisterError::AccessDenied("policy".into()));
        assert_eq!(
            svc.install_for_session(DesktopSession::Headless)
                .unwrap_err(),
            "policy"
        );
        assert!(
            svc.install_for_session(DesktopSession::Unknown("error".into()))
                .is_err()
        );
        assert_eq!(
            svc.backend.lock().unwrap().actions,
            [
                Action::Register(InteractiveToken, false),
                Action::Register(S4u, false)
            ]
        );
    }

    #[test]
    fn delete_failure_is_reported_if_task_still_exists() {
        let svc = service("delete", TaskState::Ready, OWNER);
        svc.backend.lock().unwrap().delete_error = Some("delete failed".into());
        assert_eq!(svc.remove().unwrap_err(), "delete failed");
        fs::remove_dir_all(svc.layout.data.parent().unwrap()).unwrap();
    }

    #[test]
    fn stop_cleans_up_legacy_task_xml() {
        let svc = service("stop-legacy", TaskState::Ready, OWNER);
        let path = svc.layout.tasks_dir().join("sbc.xml");
        fs::create_dir_all(svc.layout.tasks_dir()).unwrap();
        fs::write(&path, "legacy").unwrap();
        svc.stop().unwrap();
        assert!(!path.exists());
        fs::remove_dir_all(svc.layout.data.parent().unwrap()).unwrap();
    }

    #[test]
    fn restart_waits_for_idle_even_when_proxy_lock_is_free() {
        let svc = service("restart", TaskState::Running, OWNER);
        svc.backend.lock().unwrap().observations.extend([
            Ok(task(TaskState::Running, OWNER)),
            Ok(task(TaskState::Queued, OWNER)),
            Ok(task(TaskState::Ready, OTHER)),
        ]);
        assert_eq!(svc.restart().unwrap_err(), FOREIGN_TASK);
        assert_eq!(svc.backend.lock().unwrap().actions, [Action::Stop]);
    }

    #[test]
    fn stop_waits_for_idle_state_and_the_old_proxy_owner() {
        for initial in [TaskState::Queued, TaskState::Running] {
            let svc = service("stop", initial, OWNER);
            {
                let mut fake = svc.backend.lock().unwrap();
                fake.old_owner = Some(FileLock::acquire(&svc.layout.proxy_lock()).unwrap());
                fake.observations.extend([
                    Err("transient".into()),
                    Ok(task(TaskState::Running, OWNER)),
                    Ok(task(TaskState::Ready, OWNER)),
                    // Only this last observation releases proxy.lock.
                    Ok(task(TaskState::Ready, OWNER)),
                ]);
            }
            svc.stop().unwrap();
            assert!(
                FileLock::try_acquire(&svc.layout.proxy_lock())
                    .unwrap()
                    .is_some()
            );
            svc.start().unwrap();
            assert_eq!(
                svc.backend.lock().unwrap().actions,
                [Action::Stop, Action::Run]
            );
            fs::remove_dir_all(svc.layout.data.parent().unwrap()).unwrap();
        }
    }

    #[cfg(windows)]
    #[test]
    fn process_token_matches_sid_and_sam_account() {
        use windows_sys::Win32::Security::Authentication::Identity::{
            GetUserNameExW, NameSamCompatible,
        };
        let sid = detect_windows_user_id().unwrap();
        assert!(sid.starts_with("S-1-"));
        let backend = NativeTaskSchedulerBackend;
        assert_eq!(backend.resolve_principal_sid(&sid).unwrap(), sid);
        let mut account = [0u16; 512];
        let mut len = account.len() as u32;
        // SAFETY: account has space for len UTF-16 units.
        #[allow(unsafe_code)]
        let ok = unsafe { GetUserNameExW(NameSamCompatible, account.as_mut_ptr(), &mut len) };
        assert!(ok);
        let account = String::from_utf16(&account[..len as usize]).unwrap();
        assert_eq!(backend.resolve_principal_sid(&account).unwrap(), sid);
    }

    #[cfg(windows)]
    #[test]
    fn scheduler_reports_missing_task() {
        let name = format!("sbc-nonexistent-test-task-{}", std::process::id());
        assert_eq!(NativeTaskSchedulerBackend.query_task(&name).unwrap(), None);
    }
}
