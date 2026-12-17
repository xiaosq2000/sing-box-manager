//! `sbc` client library modules (pre-Tokio fast path, CLI, OS adapters, Ratatui line selector).

pub mod cli;
pub mod commands;
pub mod fast_path;
pub mod install_ops;
pub mod platform;
mod snapshots;
pub mod tui;

pub use sbc_core::model::build_version;
