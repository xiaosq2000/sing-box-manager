/// Unified user-space service manager controlling the single `sbc run` supervisor unit.
pub trait ServiceManager: Send + Sync {
    fn install(&self) -> Result<(), String>;
    fn start(&self) -> Result<(), String>;
    fn stop(&self) -> Result<(), String>;
    fn restart(&self) -> Result<(), String>;
    fn is_active(&self) -> bool;
    fn remove(&self) -> Result<(), String>;
}
