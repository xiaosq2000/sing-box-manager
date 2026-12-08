//! Committed `prost` protobuf message definitions matching
//! `sing_box_manager/proto/sing_box_api.proto` (`sing-box` 1.14 `daemon.StartedService`).
//!
//! Kept in pure Rust so builds require zero `protoc` toolchain dependencies.

use prost::Message;

/// gRPC HTTP/2 method path for `sing-box` 1.14 connection event streaming.
pub const SUBSCRIBE_CONNECTIONS_PATH: &str = "/daemon.StartedService/SubscribeConnections";

/// Default streaming update interval (5 seconds in nanoseconds; `sing-box` interprets
/// `interval` as `time.Duration` nanoseconds).
pub const DEFAULT_STREAM_INTERVAL_NS: i64 = 5_000_000_000;

pub const EVENT_NEW: i32 = 0;
pub const EVENT_UPDATE: i32 = 1;
pub const EVENT_CLOSED: i32 = 2;

#[derive(Clone, PartialEq, Message)]
pub struct SubscribeConnectionsRequest {
    #[prost(int64, tag = "1")]
    pub interval: i64,
}

#[derive(Clone, PartialEq, Message)]
pub struct ConnectionEvent {
    #[prost(int32, tag = "1")]
    pub r#type: i32,
    #[prost(string, tag = "2")]
    pub id: String,
    #[prost(message, optional, tag = "3")]
    pub connection: Option<Connection>,
    #[prost(int64, tag = "4")]
    pub uplink_delta: i64,
    #[prost(int64, tag = "5")]
    pub downlink_delta: i64,
    #[prost(int64, tag = "6")]
    pub closed_at: i64,
}

#[derive(Clone, PartialEq, Message)]
pub struct ConnectionEvents {
    #[prost(message, repeated, tag = "1")]
    pub events: Vec<ConnectionEvent>,
    #[prost(bool, tag = "2")]
    pub reset: bool,
}

#[derive(Clone, PartialEq, Message)]
pub struct Connection {
    #[prost(string, tag = "1")]
    pub id: String,
    #[prost(string, tag = "2")]
    pub inbound: String,
    #[prost(string, tag = "3")]
    pub inbound_type: String,
    #[prost(int32, tag = "4")]
    pub ip_version: i32,
    #[prost(string, tag = "5")]
    pub network: String,
    #[prost(string, tag = "6")]
    pub source: String,
    #[prost(string, tag = "7")]
    pub destination: String,
    #[prost(string, tag = "8")]
    pub domain: String,
    #[prost(string, tag = "9")]
    pub protocol: String,
    #[prost(string, tag = "10")]
    pub user: String,
    #[prost(string, tag = "11")]
    pub from_outbound: String,
    #[prost(int64, tag = "12")]
    pub created_at: i64,
    #[prost(int64, tag = "13")]
    pub closed_at: i64,
    #[prost(int64, tag = "14")]
    pub uplink: i64,
    #[prost(int64, tag = "15")]
    pub downlink: i64,
    #[prost(int64, tag = "16")]
    pub uplink_total: i64,
    #[prost(int64, tag = "17")]
    pub downlink_total: i64,
    #[prost(string, tag = "18")]
    pub rule: String,
    #[prost(string, tag = "19")]
    pub outbound: String,
    #[prost(string, tag = "20")]
    pub outbound_type: String,
    #[prost(string, repeated, tag = "21")]
    pub chain_list: Vec<String>,
}

/// Encode a protobuf message into a 5-byte length-prefixed uncompressed gRPC frame.
pub fn encode_grpc_frame<M: Message>(msg: &M) -> Vec<u8> {
    let payload = msg.encode_to_vec();
    let mut frame = Vec::with_capacity(5 + payload.len());
    frame.push(0u8); // uncompressed
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(&payload);
    frame
}
