use super::{
    RegisteredTaskInfo, TaskRegisterError, TaskSchedulerBackend, TaskState, WindowsTaskLogon,
    is_interactive_fallback_hresult, sid,
};
use windows::{
    Win32::{
        Foundation::RPC_E_CHANGED_MODE,
        System::{
            Com::{
                CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx,
                CoUninitialize,
            },
            TaskScheduler::{
                ITaskFolder, ITaskService, TASK_CREATE, TASK_LOGON_INTERACTIVE_TOKEN,
                TASK_LOGON_S4U, TASK_STATE_DISABLED, TASK_STATE_QUEUED, TASK_STATE_READY,
                TASK_STATE_RUNNING, TASK_UPDATE, TaskScheduler,
            },
            Variant::VARIANT,
        },
    },
    core::{BSTR, Error, Result as ComResult},
};

pub struct NativeTaskSchedulerBackend;

struct ComGuard;

impl ComGuard {
    fn initialize() -> ComResult<Option<Self>> {
        // SAFETY: null reserved argument; balance both S_OK and S_FALSE on this thread.
        #[allow(unsafe_code)]
        let status = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
        if status == RPC_E_CHANGED_MODE {
            return Ok(None); // Use the caller's apartment without taking ownership.
        }
        status.ok()?;
        Ok(Some(Self))
    }
}

impl Drop for ComGuard {
    fn drop(&mut self) {
        // SAFETY: with_root drops the guard on the initializing thread after all interfaces.
        #[allow(unsafe_code)]
        unsafe {
            CoUninitialize()
        }
    }
}

// Convert errors here too: a windows::core::Error can retain an IErrorInfo interface.
fn with_root<T, E: From<String>>(
    operation_error: fn(Error) -> E,
    operation: impl FnOnce(&ITaskFolder) -> ComResult<T>,
) -> Result<T, E> {
    let _guard = ComGuard::initialize().map_err(describe)?;
    let empty = VARIANT::default();
    // SAFETY: COM is initialized; empty variants select the local scheduler and caller.
    #[allow(unsafe_code)]
    let root = unsafe {
        let service: ITaskService =
            CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER).map_err(describe)?;
        service
            .Connect(&empty, &empty, &empty, &empty)
            .map_err(describe)?;
        service.GetFolder(&BSTR::from("\\")).map_err(describe)?
    };
    operation(&root).map_err(operation_error)
}

fn registration_error(error: Error) -> TaskRegisterError {
    if is_interactive_fallback_hresult(error.code().0) {
        TaskRegisterError::AccessDenied(describe(error))
    } else {
        TaskRegisterError::Other(describe(error))
    }
}

fn optional<T>(result: ComResult<T>) -> ComResult<Option<T>> {
    match result {
        // HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND / ERROR_PATH_NOT_FOUND)
        Err(e) if matches!(e.code().0 as u32, 0x80070002 | 0x80070003) => Ok(None),
        other => other.map(Some),
    }
}

fn describe(error: Error) -> String {
    format!("Windows Task Scheduler: {error}")
}

impl TaskSchedulerBackend for NativeTaskSchedulerBackend {
    fn query_task(&self, name: &str) -> Result<Option<RegisteredTaskInfo>, String> {
        let info = with_root(describe, |root| {
            let mut user = BSTR::default();
            // SAFETY: the task and its definition belong to this apartment. UserId
            // writes an owned BSTR into the initially empty output slot.
            #[allow(unsafe_code)]
            unsafe {
                let Some(task) = optional(root.GetTask(&BSTR::from(name)))? else {
                    return Ok(None);
                };
                let state = task.State()?;
                task.Definition()?.Principal()?.UserId(&mut user)?;
                Ok(Some((state, user)))
            }
        })?;
        let Some((state, user)) = info else {
            return Ok(None);
        };
        let state = match state {
            TASK_STATE_DISABLED => TaskState::Disabled,
            TASK_STATE_QUEUED => TaskState::Queued,
            TASK_STATE_READY => TaskState::Ready,
            TASK_STATE_RUNNING => TaskState::Running,
            _ => return Err("cannot determine Windows task state".into()),
        };
        let principal_user_id = String::try_from(user).map_err(|e| e.to_string())?;
        if principal_user_id.trim().is_empty() {
            return Err("missing task principal".into());
        }
        Ok(Some(RegisteredTaskInfo {
            state,
            principal_user_id,
        }))
    }

    fn resolve_principal_sid(&self, principal: &str) -> Result<String, String> {
        sid::resolve_principal_to_sid(principal)
    }

    fn register_task_xml(
        &self,
        name: &str,
        xml: &str,
        logon: WindowsTaskLogon,
        replace: bool,
    ) -> Result<(), TaskRegisterError> {
        let flags = if replace { TASK_UPDATE } else { TASK_CREATE };
        let logon_type = match logon {
            WindowsTaskLogon::InteractiveToken => TASK_LOGON_INTERACTIVE_TOKEN,
            WindowsTaskLogon::S4u => TASK_LOGON_S4U,
        };
        with_root(registration_error, |root| {
            let empty = VARIANT::default();
            // SAFETY: the in-memory XML specifies the principal. Both BSTRs and all
            // optional arguments remain valid through synchronous registration.
            #[allow(unsafe_code)]
            unsafe {
                root.RegisterTask(
                    &BSTR::from(name),
                    &BSTR::from(xml),
                    flags.0,
                    &empty,
                    &empty,
                    logon_type,
                    &empty,
                )?;
            }
            Ok(())
        })
    }

    fn run_task(&self, name: &str) -> Result<(), String> {
        with_root(describe, |root| {
            // SAFETY: both interfaces are local to this apartment; no arguments are required.
            #[allow(unsafe_code)]
            unsafe {
                root.GetTask(&BSTR::from(name))?.Run(&VARIANT::default())?;
            }
            Ok(())
        })
    }

    fn stop_task(&self, name: &str) -> Result<(), String> {
        with_root(describe, |root| {
            // SAFETY: use the task in its apartment with the reserved flags set to zero.
            #[allow(unsafe_code)]
            unsafe {
                if let Some(task) = optional(root.GetTask(&BSTR::from(name)))? {
                    optional(task.Stop(0))?;
                }
            }
            Ok(())
        })
    }

    fn delete_task(&self, name: &str) -> Result<(), String> {
        with_root(describe, |root| {
            // SAFETY: the task name lives through the call and reserved flags are zero.
            #[allow(unsafe_code)]
            unsafe {
                optional(root.DeleteTask(&BSTR::from(name), 0))?;
            }
            Ok(())
        })
    }
}
