//! Client core runtime for `sbc`:
//! - Consolidated 3-file typed storage (`config.toml`, `credentials.json`, `state.json`) & atomic writes
//! - Cryptographic trust boundary (`ClientManifest` Ed25519 + SHA-256 verification)
//! - Single-axis `CaptureMode` (`Off <-> Proxy <-> Tun`) transactional state machine
//! - Thin single-unit `sbc run` supervisor (`PR_SET_PDEATHSIG` / Win32 Job Object + rotating logs)
//! - Loopback Clash API REST + RFC 6455 WebSocket client
//! - Pure-Rust `tokio` + `hyper` + `tokio-rustls` diagnostic engine
//! - Portal client & immutable core and rule store
//! - Private reminder receipts and ports for notifications, services, shell, desktop proxy and TUN

pub mod clash;
pub mod diagnostic;
mod http_io;
pub mod model;
pub mod notify;
pub mod paths;
pub mod portal;
pub mod scopes;
pub mod service;
pub mod shell;
pub mod state_machine;
pub mod storage;
pub mod store;
pub mod supervisor;
pub mod trust;
pub mod tun;
pub mod update;
pub mod usage;
