//! `sbm 2.0` library modules: server configuration, SQLite WAL store, lossless
//! legacy migration, pure-Rust gRPC stream collector, strictly read-only HTTP
//! server, node config sync, and hardened systemd units.

pub mod collector;
pub mod config;
pub mod deploy;
pub mod gc;
pub mod http_client;
pub mod migrate;
pub mod operator;
pub mod proto;
pub mod provision;
pub mod release;
pub mod server;
pub mod ssh;
pub mod store;
pub mod sync;
pub mod systemd;
pub mod time;
