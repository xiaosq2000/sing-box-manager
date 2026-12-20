use crate::DesktopSession;
#[cfg(not(windows))]
use crate::command::RealCommandRunner;
use sbc_core::notify::Locale;
use sbc_core::paths::Layout;
use sbc_core::supervisor::ChildLifecycle;
use std::env;
use std::path::PathBuf;

#[cfg(target_os = "linux")]
mod native {
    use super::*;
    use crate::linux::{
        desktop::{GnomeDesktopProxy, is_gnome_session},
        service::SystemdUserService,
        session,
        tun::{LinuxTunPaths, SystemdTunBackend},
    };

    pub type HostService = SystemdUserService<RealCommandRunner>;
    pub type HostDesktop = GnomeDesktopProxy<RealCommandRunner>;
    pub type HostTun = SystemdTunBackend<RealCommandRunner>;

    pub fn detect_service(layout: &Layout) -> Result<HostService, String> {
        let home = user_home_dir()?;
        let cfg_root = env::var("XDG_CONFIG_HOME")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".config"));
        Ok(SystemdUserService {
            unit_dir: cfg_root.join("systemd").join("user"),
            sbc_bin: layout.sbc_binary(),
            runner: RealCommandRunner,
        })
    }
    pub fn detect_desktop() -> Option<HostDesktop> {
        is_gnome_session(|k| env::var(k).ok()).then_some(GnomeDesktopProxy {
            runner: RealCommandRunner,
        })
    }
    pub fn detect_tun(layout: &Layout) -> HostTun {
        let sbc_bin = if layout.sbc_binary().is_file() {
            layout.sbc_binary()
        } else {
            env::current_exe().unwrap_or_else(|_| layout.sbc_binary())
        };
        SystemdTunBackend {
            sbc_bin,
            paths: LinuxTunPaths::default(),
            runner: RealCommandRunner,
        }
    }
    pub fn detect_desktop_session() -> DesktopSession {
        session::probe(|key| env::var(key).ok())
    }
}

#[cfg(target_os = "macos")]
mod native {
    use super::*;
    use crate::macos::{desktop::MacOsDesktopProxy, service::LaunchdUserService, session};
    use sbc_core::paths::current_uid;

    pub type HostService = LaunchdUserService<RealCommandRunner>;
    pub type HostDesktop = MacOsDesktopProxy<RealCommandRunner>;

    pub fn detect_service(layout: &Layout) -> Result<HostService, String> {
        let home = user_home_dir()?;
        Ok(LaunchdUserService {
            agents_dir: home.join("Library").join("LaunchAgents"),
            sbc_bin: layout.sbc_binary(),
            log_path: layout.log_file(),
            uid: current_uid(),
            runner: RealCommandRunner,
        })
    }
    pub fn detect_desktop() -> Option<HostDesktop> {
        MacOsDesktopProxy::detect(RealCommandRunner).ok()
    }
    pub fn detect_desktop_session() -> DesktopSession {
        session::probe(&RealCommandRunner, current_uid())
    }
}

#[cfg(windows)]
mod native {
    use super::*;
    use crate::windows::{
        service::{NativeTaskSchedulerBackend, WindowsTaskService, detect_windows_user_id},
        session,
        win32::{
            WindowsEnvironment, WindowsInternetProxy, WindowsShellEnv,
            native::NativeWindowsRegistry,
        },
    };

    pub type HostService = WindowsTaskService<NativeTaskSchedulerBackend>;
    pub type HostDesktop = WindowsInternetProxy<NativeWindowsRegistry>;
    pub type HostShellEnv = WindowsShellEnv<NativeWindowsRegistry>;

    pub fn detect_service(layout: &Layout) -> Result<HostService, String> {
        Ok(WindowsTaskService {
            layout: layout.clone(),
            user_id: detect_windows_user_id()?,
            backend: NativeTaskSchedulerBackend,
        })
    }
    pub fn detect_desktop() -> Option<HostDesktop> {
        Some(WindowsInternetProxy::new(NativeWindowsRegistry))
    }
    pub fn detect_shell_env(_: &Layout) -> HostShellEnv {
        WindowsShellEnv {
            env: WindowsEnvironment::new(NativeWindowsRegistry),
        }
    }
    pub fn detect_desktop_session() -> DesktopSession {
        session::probe()
    }
}
pub use native::*;

#[cfg(unix)]
pub fn detect_system_locale() -> Locale {
    sbc_core::notify::parse_unix_locale(|key| env::var(key).ok())
}

#[cfg(windows)]
pub fn detect_system_locale() -> Locale {
    // SAFETY: queries the calling user's UI language without any pointer arguments.
    #[allow(unsafe_code)]
    let id = unsafe { windows_sys::Win32::Globalization::GetUserDefaultUILanguage() };
    sbc_core::notify::locale_from_windows_lang_id(id)
}

#[cfg(target_os = "linux")]
pub use crate::linux::notify::LinuxDesktopNotifier as HostDesktopNotifier;
#[cfg(windows)]
pub use crate::windows::notify::WindowsDesktopNotifier as HostDesktopNotifier;
#[cfg(target_os = "macos")]
pub use sbc_core::notify::NoopDesktopNotifier as HostDesktopNotifier;

pub fn detect_desktop_notifier() -> HostDesktopNotifier {
    #[cfg(target_os = "macos")]
    {
        HostDesktopNotifier
    }
    #[cfg(not(target_os = "macos"))]
    {
        HostDesktopNotifier::new()
    }
}

#[cfg(windows)]
use crate::windows::{toast_identity::WindowsToastIdentity, win32::native::NativeWindowsRegistry};

pub fn register_toast_identity() -> Result<(), String> {
    #[cfg(windows)]
    WindowsToastIdentity::new(NativeWindowsRegistry).register()?;
    Ok(())
}

pub fn unregister_toast_identity() -> Result<(), String> {
    #[cfg(windows)]
    WindowsToastIdentity::new(NativeWindowsRegistry).unregister()?;
    Ok(())
}

#[cfg(not(windows))]
pub type HostShellEnv = crate::shell::PosixShellEnv;
#[cfg(not(windows))]
pub fn detect_shell_env(layout: &Layout) -> HostShellEnv {
    HostShellEnv {
        layout: layout.clone(),
    }
}
#[cfg(not(target_os = "linux"))]
pub type HostTun = sbc_core::tun::UnsupportedTunBackend;
#[cfg(not(target_os = "linux"))]
pub fn detect_tun(_: &Layout) -> HostTun {
    sbc_core::tun::UnsupportedTunBackend
}

pub struct HostChildLifecycle;

impl ChildLifecycle for HostChildLifecycle {
    #[cfg(target_os = "linux")]
    fn configure_command(&self, cmd: &mut tokio::process::Command) {
        // SAFETY: the post-fork hook uses only async-signal-safe calls and no allocation.
        #[allow(unsafe_code)]
        unsafe {
            let parent_pid = libc::getpid();
            // SAFETY: prctl(PR_SET_PDEATHSIG, SIGKILL) and getppid() are async-signal-safe;
            // checking getppid() != parent_pid closes the race if the supervisor exited before prctl.
            cmd.pre_exec(move || {
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::getppid() != parent_pid {
                    return Err(std::io::ErrorKind::BrokenPipe.into());
                }
                Ok(())
            });
        }
    }
    #[cfg(windows)]
    fn attach_child(&self, child: &tokio::process::Child) -> Result<Box<dyn Send>, String> {
        let job = crate::windows::win32::native::WindowsJobObject::new_kill_on_close()?;
        let raw = child
            .raw_handle()
            .ok_or_else(|| "spawned child has no Win32 process handle".to_string())?;
        job.assign_process_handle(raw)?;
        Ok(Box::new(job))
    }
}

/// Resolve the current user's home directory across Unix and Windows.
pub fn user_home_dir() -> Result<PathBuf, String> {
    env::var("HOME")
        .or_else(|_| env::var("USERPROFILE"))
        .map(PathBuf::from)
        .map_err(|_| "cannot find the home directory".to_string())
}
