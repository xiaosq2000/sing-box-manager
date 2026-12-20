use std::io;
use std::ptr::{null, null_mut};
use windows::core::PWSTR;
use windows_sys::Win32::{
    Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, HANDLE, HLOCAL, LocalFree},
    Security::{
        Authorization::{ConvertSidToStringSidW, ConvertStringSidToSidW},
        GetTokenInformation, LookupAccountNameW, PSID, TOKEN_QUERY, TOKEN_USER, TokenUser,
    },
    System::Threading::{GetCurrentProcess, OpenProcessToken},
};

struct HandleGuard(HANDLE);

impl Drop for HandleGuard {
    fn drop(&mut self) {
        // SAFETY: the guard owns the handle returned by OpenProcessToken.
        #[allow(unsafe_code)]
        unsafe {
            CloseHandle(self.0);
        }
    }
}

struct LocalFreeGuard(HLOCAL);

impl Drop for LocalFreeGuard {
    fn drop(&mut self) {
        // SAFETY: both SID conversion APIs transfer a LocalAlloc allocation to us.
        #[allow(unsafe_code)]
        unsafe {
            LocalFree(self.0);
        }
    }
}

fn check_sizing(operation: &str) -> Result<(), String> {
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(ERROR_INSUFFICIENT_BUFFER as i32) {
        Ok(())
    } else {
        Err(format!("{operation}: {error}"))
    }
}

/// SAFETY: `sid` must point to a live, valid SID for the duration of the call.
#[allow(unsafe_code)]
unsafe fn sid_string(sid: PSID) -> Result<String, String> {
    let mut text = null_mut();
    // SAFETY: the caller keeps the SID alive and text is a writable output slot.
    if unsafe { ConvertSidToStringSidW(sid, &mut text) } == 0 {
        return Err(format!("convert SID: {}", io::Error::last_os_error()));
    }
    let _allocation = LocalFreeGuard(text.cast());
    // SAFETY: the API returns a NUL-terminated string owned by _allocation.
    unsafe { PWSTR(text).to_string() }.map_err(|e| e.to_string())
}

pub fn detect_windows_user_id() -> Result<String, String> {
    let mut token = null_mut();
    // SAFETY: the current process pseudo-handle is valid and token is writable.
    #[allow(unsafe_code)]
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(format!(
            "open process token: {}",
            io::Error::last_os_error()
        ));
    }
    let token = HandleGuard(token);
    let mut bytes = 0;
    // SAFETY: a null buffer with zero length requests the required byte count.
    #[allow(unsafe_code)]
    unsafe {
        GetTokenInformation(token.0, TokenUser, null_mut(), 0, &mut bytes);
    }
    check_sizing("size token user")?;
    // TOKEN_USER gives the header its required alignment and leaves room for the trailing SID.
    let mut user = vec![TOKEN_USER::default(); (bytes as usize).div_ceil(size_of::<TOKEN_USER>())];
    // SAFETY: the buffer spans at least `bytes`; the embedded SID is used before it drops.
    #[allow(unsafe_code)]
    unsafe {
        if GetTokenInformation(
            token.0,
            TokenUser,
            user.as_mut_ptr().cast(),
            bytes,
            &mut bytes,
        ) == 0
        {
            return Err(format!("read token user: {}", io::Error::last_os_error()));
        }
        sid_string(user[0].User.Sid)
    }
}

fn is_numeric_sid(principal: &str) -> bool {
    principal
        .as_bytes()
        .get(..4)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"S-1-"))
}

#[test]
fn sddl_aliases_are_account_names_not_numeric_sids() {
    assert!(is_numeric_sid("s-1-5-18"));
    assert!(!is_numeric_sid("BA"));
    assert!(!is_numeric_sid("域用户"));
}

pub(super) fn resolve_principal_to_sid(principal: &str) -> Result<String, String> {
    let principal = principal.trim();
    if principal.is_empty() {
        return Err("missing task principal".into());
    }
    if principal.contains('\0') {
        return Err("invalid task principal".into());
    }
    let name: Vec<u16> = principal.encode_utf16().chain([0]).collect();
    let mut sid = null_mut();
    // SAFETY: name is NUL-terminated; on success the guard owns the returned SID.
    #[allow(unsafe_code)]
    unsafe {
        if is_numeric_sid(principal) && ConvertStringSidToSidW(name.as_ptr(), &mut sid) != 0 {
            let _allocation = LocalFreeGuard(sid);
            return sid_string(sid);
        }
    }

    let (mut bytes, mut chars, mut kind) = (0, 0, 0);
    // SAFETY: both null buffers have zero length and the size outputs are writable.
    #[allow(unsafe_code)]
    unsafe {
        LookupAccountNameW(
            null(),
            name.as_ptr(),
            null_mut(),
            &mut bytes,
            null_mut(),
            &mut chars,
            &mut kind,
        );
    }
    check_sizing("size task account SID")?;
    let mut sid = vec![0u32; (bytes as usize).div_ceil(size_of::<u32>())];
    let mut domain = vec![0u16; chars as usize];
    // SAFETY: SID storage is DWORD-aligned and sized in bytes, domain in UTF-16 units.
    // Both buffers live through the lookup and conversion.
    #[allow(unsafe_code)]
    unsafe {
        if LookupAccountNameW(
            null(),
            name.as_ptr(),
            sid.as_mut_ptr().cast(),
            &mut bytes,
            domain.as_mut_ptr(),
            &mut chars,
            &mut kind,
        ) == 0
        {
            return Err(format!(
                "resolve task account: {}",
                io::Error::last_os_error()
            ));
        }
        sid_string(sid.as_mut_ptr().cast())
    }
}
