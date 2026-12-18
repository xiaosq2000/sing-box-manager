/// Whether the current process has an interactive desktop session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DesktopSession {
    Interactive,
    Headless,
    Unknown(String),
}
