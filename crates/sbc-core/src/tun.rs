use std::path::PathBuf;

pub const TUN_INTERFACE: &str = "sbc-tun0";
pub const TUN_SERVICE_NAME: &str = "sbc-tun.service";
pub const TUN_SERVICE_USER: &str = "sbc-tun";
pub const TUN_SERVICE_GROUP: &str = "sbc-tun";
pub const TUN_ACTIVE_MARKER: &str = "/run/sbc-tun/active";

/// Request passed to [`TunBackend::apply`].
#[derive(Debug, Clone)]
pub struct TunApplyRequest {
    pub staged_config: PathBuf,
    pub bin_dir: PathBuf,
    pub rules_dir: PathBuf,
    pub api_port: u16,
    pub source_hash: String,
    pub ipv6_policy: String,
}

/// Successful TUN activation metadata returned by [`TunBackend::apply`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunApplyResult {
    pub interface: String,
    pub api_port: u16,
    pub source_hash: String,
    pub ipv6_policy: String,
    pub since: String,
}

/// Pluggable OS TUN backend abstraction (`SystemdTunBackend` on Linux).
pub trait TunBackend: Send + Sync {
    fn preflight(&self) -> Result<(), String>;
    fn is_active(&self) -> bool;
    fn rules_dir(&self) -> PathBuf;
    fn apply(&self, req: &TunApplyRequest) -> Result<TunApplyResult, String>;
    fn teardown(&self) -> Result<(), String>;
}

/// Non-Linux placeholder backend refusing TUN cleanly.
#[derive(Debug, Clone, Copy, Default)]
pub struct UnsupportedTunBackend;

impl TunBackend for UnsupportedTunBackend {
    fn preflight(&self) -> Result<(), String> {
        Err("TUN mode is currently available only on native Linux".to_string())
    }

    fn is_active(&self) -> bool {
        false
    }

    fn rules_dir(&self) -> PathBuf {
        PathBuf::new()
    }
    fn apply(&self, _req: &TunApplyRequest) -> Result<TunApplyResult, String> {
        self.preflight()?;
        unreachable!()
    }

    fn teardown(&self) -> Result<(), String> {
        Ok(())
    }
}
