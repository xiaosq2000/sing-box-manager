pub mod desktop;
#[cfg(target_os = "linux")]
pub(crate) mod notify;
pub mod service;
pub mod session;
#[cfg(any(target_os = "linux", test))]
pub mod tun;

pub fn linux_tun_interface_present() -> bool {
    #[cfg(target_os = "linux")]
    {
        std::path::Path::new("/sys/class/net")
            .join(sbc_core::tun::TUN_INTERFACE)
            .exists()
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}
