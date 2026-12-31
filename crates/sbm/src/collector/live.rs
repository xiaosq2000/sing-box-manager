use std::collections::HashMap;

use sbm_ui::safe_text;
use serde::Serialize;

use super::tracker::{
    canonical_event_id, extract_domain, extract_source_ip, parse_protocol_and_user,
};
use crate::proto::{ConnectionEvents, EVENT_CLOSED, EVENT_NEW, EVENT_UPDATE};
use crate::telemetry::{parse_canonical_ip, redact_destination, redact_ip};

/// Snapshot of a currently active connection for `sbm live`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LiveConnectionView {
    pub id: String,
    pub username: String,
    pub protocol: String,
    pub network: String,
    pub source_ip: Option<String>,
    pub destination: String,
    pub domain: String,
    pub upload_bytes: u64,
    pub download_bytes: u64,
}

impl LiveConnectionView {
    /// Return a redacted copy masking `source_ip`, bare/scoped-IP `destination`, and any
    /// IP-like `domain` BEFORE table rendering or JSON serialization.
    pub fn redacted(&self) -> Self {
        let mut out = self.clone();
        out.source_ip = out
            .source_ip
            .as_deref()
            .and_then(parse_canonical_ip)
            .map(redact_ip);
        out.destination = redact_destination(&out.destination);
        out.domain = redact_destination(&out.domain);
        out
    }
}

#[derive(Debug, Clone)]
struct LiveConnection {
    account_id: i64,
    protocol: String,
    source_ip: Option<String>,
    domain: String,
    network: String,
    destination: String,
    upload_bytes: u64,
    download_bytes: u64,
}

/// Minimal live-connection state machine for `sbm live` (zero persistent rollup accumulation).
#[derive(Debug, Default)]
pub struct LiveTracker {
    live: HashMap<String, LiveConnection>,
}

impl LiveTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Apply one `ConnectionEvents` frame to the live snapshot.
    pub fn apply_frame(&mut self, frame: &ConnectionEvents) {
        if frame.reset {
            self.live.clear();
        }
        for event in &frame.events {
            let Some(conn_id) = canonical_event_id(event) else {
                continue;
            };
            match event.r#type {
                EVENT_NEW => {
                    let Some(conn) = &event.connection else {
                        continue;
                    };
                    let Some((protocol, account_id)) = parse_protocol_and_user(conn) else {
                        continue;
                    };
                    if self
                        .live
                        .get(conn_id)
                        .is_some_and(|r| r.account_id != account_id || r.protocol != protocol)
                    {
                        continue;
                    }
                    if conn.closed_at > 0 {
                        self.live.remove(conn_id);
                        continue;
                    }
                    let upload_bytes = conn.uplink_total.max(conn.uplink).max(0) as u64;
                    let download_bytes = conn.downlink_total.max(conn.downlink).max(0) as u64;
                    self.live.insert(
                        conn_id.to_owned(),
                        LiveConnection {
                            account_id,
                            protocol,
                            source_ip: extract_source_ip(conn),
                            domain: extract_domain(conn),
                            network: safe_text(&conn.network),
                            destination: safe_text(&conn.destination),
                            upload_bytes,
                            download_bytes,
                        },
                    );
                }
                EVENT_UPDATE => {
                    let Some(rec) = self.live.get_mut(conn_id) else {
                        continue;
                    };
                    if let Some(conn) = &event.connection {
                        let Some((protocol, account_id)) = parse_protocol_and_user(conn) else {
                            continue;
                        };
                        if rec.account_id != account_id || rec.protocol != protocol {
                            continue;
                        }
                        if rec.source_ip.is_none() {
                            rec.source_ip = extract_source_ip(conn);
                        }
                    }
                    rec.upload_bytes = rec
                        .upload_bytes
                        .saturating_add(event.uplink_delta.max(0) as u64);
                    rec.download_bytes = rec
                        .download_bytes
                        .saturating_add(event.downlink_delta.max(0) as u64);
                }
                EVENT_CLOSED => {
                    if let Some(conn) = &event.connection {
                        let Some((protocol, account_id)) = parse_protocol_and_user(conn) else {
                            continue;
                        };
                        if self
                            .live
                            .get(conn_id)
                            .is_some_and(|r| r.account_id != account_id || r.protocol != protocol)
                        {
                            continue;
                        }
                    }
                    self.live.remove(conn_id);
                }
                _ => {}
            }
        }
    }

    /// Return current active connections sorted by descending total bytes, then ID.
    pub fn live_connections(
        &self,
        names: &HashMap<i64, String>,
        filter: Option<i64>,
    ) -> Vec<LiveConnectionView> {
        let mut list: Vec<LiveConnectionView> = self
            .live
            .iter()
            .filter(|(_, rec)| filter.is_none_or(|id| id == rec.account_id))
            .filter_map(|(id, rec)| {
                Some(LiveConnectionView {
                    id: id.clone(),
                    username: names.get(&rec.account_id)?.clone(),
                    protocol: rec.protocol.clone(),
                    network: rec.network.clone(),
                    source_ip: rec.source_ip.clone(),
                    destination: rec.destination.clone(),
                    domain: rec.domain.clone(),
                    upload_bytes: rec.upload_bytes,
                    download_bytes: rec.download_bytes,
                })
            })
            .collect();
        list.sort_by(|a, b| {
            (b.upload_bytes + b.download_bytes)
                .cmp(&(a.upload_bytes + a.download_bytes))
                .then_with(|| a.id.cmp(&b.id))
        });
        list
    }
}
