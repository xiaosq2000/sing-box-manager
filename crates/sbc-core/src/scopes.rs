/// Detected state of the desktop system proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopeState {
    Off,
    On,
    Other,
}

impl ScopeState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::On => "on",
            Self::Other => "other",
        }
    }
}

/// Unified desktop proxy controller implemented for GNOME, macOS, and Windows.
pub trait DesktopProxy: Send + Sync {
    fn name(&self) -> &str;
    fn state(&self, port: u16) -> Result<ScopeState, String>;
    fn enable(&self, port: u16) -> Result<(), String>;
    fn disable(&self) -> Result<(), String>;
}
