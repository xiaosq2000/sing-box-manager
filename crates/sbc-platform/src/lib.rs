//! Concrete host adapters for the portable sbc-core ports.
pub mod command;
mod host;
pub mod layout;
pub mod linux;
pub mod macos;
mod runtime;
pub mod session;
pub mod shell;
pub mod windows;

pub use host::*;
pub use linux::linux_tun_interface_present;
pub use runtime::{UpdateMaintenance, run_production_supervisor};
pub use session::DesktopSession;
