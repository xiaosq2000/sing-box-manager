//! `sbc` client library modules (pre-Tokio fast path, CLI, OS adapters, Ratatui line selector).

pub mod cli;
pub mod commands;
pub mod fast_path;
pub mod install_ops;
pub mod platform;
mod snapshots;
pub mod tui;

/// Compile-time `sbc` release version (overridable via `SBC_VERSION` during release builds).
pub fn build_version() -> &'static str {
    option_env!("SBC_VERSION").unwrap_or(env!("CARGO_PKG_VERSION"))
}
