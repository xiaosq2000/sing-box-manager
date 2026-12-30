//! `sbm` library modules: server configuration, SQLite WAL store, pure-Rust
//! gRPC stream collector, strictly read-only HTTP server, node config sync,
//! hardened systemd units, and local release/provision/deploy tooling.

pub mod acme;
pub mod collector;
pub mod config;
pub mod deploy;
pub mod edge;
pub mod gc;
pub mod http_client;
pub mod identity;
pub mod notify;
pub mod operator;
pub(crate) mod process;
pub mod proto;
pub mod provider;
pub mod provision;
pub mod quota;
pub mod quota_alert;
pub mod quota_sync;
pub mod quota_timer;
pub mod reconcile;
pub mod release;
pub mod rollback;
pub mod server;
pub mod ssh;
pub mod store;
pub mod sync;
pub mod systemd;
pub mod telemetry;
pub mod time;
pub mod tls;
