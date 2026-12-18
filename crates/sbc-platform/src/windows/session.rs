use crate::DesktopSession;

pub fn classify_station(flags: Result<u32, String>) -> DesktopSession {
    #[cfg(windows)]
    use windows_sys::Win32::UI::WindowsAndMessaging::WSF_VISIBLE;
    #[cfg(not(windows))]
    const WSF_VISIBLE: i32 = 1;
    match flags {
        Ok(bits) if bits & WSF_VISIBLE as u32 != 0 => DesktopSession::Interactive,
        Ok(_) => DesktopSession::Headless,
        Err(err) => DesktopSession::Unknown(err),
    }
}

#[cfg(windows)]
pub fn probe() -> DesktopSession {
    classify_station(station_flags())
}

/// A non-visible installer (e.g. SSH) may share an account with an active
/// console or RDP session. Do not use this wider test for desktop UI calls.
#[cfg(windows)]
pub fn task_session() -> DesktopSession {
    match probe() {
        DesktopSession::Headless => match active_session_for_user() {
            Ok(true) => DesktopSession::Interactive,
            Ok(false) => DesktopSession::Headless,
            Err(e) => DesktopSession::Unknown(e),
        },
        session => session,
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn active_session_for_user() -> Result<bool, String> {
    use windows_sys::Win32::{
        Security::Authentication::Identity::{GetUserNameExW, NameSamCompatible},
        System::RemoteDesktop::{
            WTS_CURRENT_SERVER_HANDLE, WTS_INFO_CLASS, WTSActive, WTSDomainName,
            WTSEnumerateSessionsW, WTSFreeMemory, WTSQuerySessionInformationW, WTSUserName,
        },
    };
    fn field(id: u32, kind: WTS_INFO_CLASS) -> Result<String, String> {
        let mut ptr = std::ptr::null_mut();
        let mut size = 0;
        // SAFETY: WTS allocates the requested UTF-16 account field and returns
        // its length in bytes. Copy before freeing it exactly once.
        unsafe {
            if WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, id, kind, &mut ptr, &mut size)
                == 0
                || ptr.is_null()
            {
                return Err(format!(
                    "query session {id}: {}",
                    std::io::Error::last_os_error()
                ));
            }
            let value =
                String::from_utf16_lossy(std::slice::from_raw_parts(ptr, size as usize / 2));
            WTSFreeMemory(ptr.cast());
            Ok(value.trim_end_matches('\0').to_owned())
        }
    }
    let mut account = [0u16; 512];
    let mut len = account.len() as u32;
    // SAFETY: the writable buffer has exactly len UTF-16 code units.
    if !unsafe { GetUserNameExW(NameSamCompatible, account.as_mut_ptr(), &mut len) } {
        return Err(format!(
            "get task account: {}",
            std::io::Error::last_os_error()
        ));
    }
    let account = String::from_utf16_lossy(&account[..len as usize]).to_lowercase();
    let mut ptr = std::ptr::null_mut();
    let mut count = 0;
    // SAFETY: on success the WTS-owned array contains count sessions. Copy
    // only active IDs, then free the array before any fallible lookups.
    let ids = unsafe {
        if WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &mut ptr, &mut count) == 0 {
            return Err(format!(
                "enumerate desktop sessions: {}",
                std::io::Error::last_os_error()
            ));
        }
        if ptr.is_null() {
            return Ok(false);
        }
        let ids = std::slice::from_raw_parts(ptr, count as usize)
            .iter()
            .filter(|s| s.State == WTSActive)
            .map(|s| s.SessionId)
            .collect::<Vec<_>>();
        WTSFreeMemory(ptr.cast());
        ids
    };
    let mut result = Ok(false);
    for id in ids {
        match field(id, WTSUserName)
            .and_then(|name| field(id, WTSDomainName).map(|domain| format!("{domain}\\{name}")))
        {
            Ok(user) if user.to_lowercase() == account => return Ok(true),
            Ok(_) => {}
            Err(e) => result = Err(e),
        }
    }
    result
}

#[cfg(windows)]
fn station_flags() -> Result<u32, String> {
    use windows_sys::Win32::System::StationsAndDesktops::{
        GetProcessWindowStation, GetUserObjectInformationW, UOI_FLAGS, USEROBJECTFLAGS,
    };
    // SAFETY: no arguments; this is a borrowed process window station, not ours to close.
    #[allow(unsafe_code)]
    let station = unsafe { GetProcessWindowStation() };
    if station.is_null() {
        return Err(format!(
            "GetProcessWindowStation: {}",
            std::io::Error::last_os_error()
        ));
    }
    let mut flags = USEROBJECTFLAGS::default();
    // SAFETY: station is live; UOI_FLAGS writes into a properly sized USEROBJECTFLAGS.
    #[allow(unsafe_code)]
    let ok = unsafe {
        GetUserObjectInformationW(
            station,
            UOI_FLAGS,
            std::ptr::from_mut(&mut flags).cast(),
            size_of::<USEROBJECTFLAGS>() as u32,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(format!(
            "GetUserObjectInformationW: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(flags.dwFlags)
}

#[test]
fn visibility_is_a_bit_and_failure_is_not_headless() {
    assert_eq!(classify_station(Ok(3)), DesktopSession::Interactive);
    assert_eq!(classify_station(Ok(2)), DesktopSession::Headless);
    assert_eq!(
        classify_station(Err("denied".into())),
        DesktopSession::Unknown("denied".into())
    );
}
