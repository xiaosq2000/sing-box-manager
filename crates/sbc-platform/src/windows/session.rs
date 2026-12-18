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
