//! Pure-Rust `sing-box` 1.14 `services: [{ type: "api" }]` gRPC stream client,
//! deterministic best-effort `ConnectionTracker`, minimal `LiveTracker`, and
//! single-owner `TelemetryWriter` for `telemetry.db`.

use std::sync::Arc;
use std::time::Duration;

use bytes::{Buf, Bytes, BytesMut};
use chrono::Utc;
use http::{Request, header};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo};
use prost::Message;
use tokio::net::TcpStream;
use tokio::sync::{Notify, watch};

use crate::proto::{
    ConnectionEvents, DEFAULT_STREAM_INTERVAL_NS, SUBSCRIBE_CONNECTIONS_PATH,
    SubscribeConnectionsRequest, encode_grpc_frame,
};
use crate::time::local_date;

mod live;
mod tracker;
mod writer;

pub use live::{LiveConnectionView, LiveTracker};
pub use tracker::{
    ConnectionTracker, TelemetryRollup, extract_domain, extract_source_ip, parse_protocol_and_user,
};
pub use writer::TelemetryWriterConfig;
use writer::WriterMailbox;

const MAX_DOMAIN_LEN: usize = 253;
const MAX_GRPC_FRAME_BYTES: usize = 32 * 1024 * 1024;
const DEFAULT_FLUSH_INTERVAL: Duration = Duration::from_secs(60);
const DEFAULT_PRUNE_INTERVAL: Duration = Duration::from_secs(3600);
const DEFAULT_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(3);
const DEFAULT_MAX_SEEN_CLOSED: usize = 2048;
const MAX_PENDING_USAGE_KEYS: usize = 10_000;
const MAX_PENDING_DOMAIN_KEYS: usize = 20_000;
const MAX_PENDING_SOURCE_KEYS: usize = 20_000;
const WRITER_BUSY_TIMEOUT_MS: u64 = 200;
const WARN_RATE_LIMIT: Duration = Duration::from_secs(60);

struct ConnDriver(tokio::task::JoinHandle<()>);

impl Drop for ConnDriver {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Pure-Rust HTTP/2 gRPC server-streaming subscription to `sing-box` 1.14 `SubscribeConnections`.
pub struct ConnectionStream {
    body: Incoming,
    buf: BytesMut,
    _driver: ConnDriver,
}

impl ConnectionStream {
    /// Open a streaming gRPC connection to `listen_addr` (`host:port`) with optional bearer `secret`.
    pub async fn connect(
        listen_addr: &str,
        secret: &str,
        interval_ns: i64,
    ) -> Result<Self, String> {
        let tcp = TcpStream::connect(listen_addr)
            .await
            .map_err(|err| format!("connect sing-box API {listen_addr}: {err}"))?;
        let (mut sender, conn) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tcp))
                .await
                .map_err(|err| format!("http2 handshake with {listen_addr}: {err}"))?;

        let driver = ConnDriver(tokio::spawn(async move {
            let _ = conn.await;
        }));

        let payload = encode_grpc_frame(&SubscribeConnectionsRequest {
            interval: interval_ns,
        });
        let mut req_builder =
            Request::post(format!("http://{listen_addr}{SUBSCRIBE_CONNECTIONS_PATH}"))
                .header(header::CONTENT_TYPE, "application/grpc")
                .header(concat!("t", "e"), "trailers");
        if !secret.is_empty() {
            req_builder = req_builder.header(header::AUTHORIZATION, format!("Bearer {secret}"));
        }
        let req = req_builder
            .body(Full::new(Bytes::from(payload)))
            .map_err(|err| format!("build gRPC request: {err}"))?;

        let resp = sender
            .send_request(req)
            .await
            .map_err(|err| format!("send SubscribeConnections request: {err}"))?;
        if !resp.status().is_success() {
            return Err(format!(
                "SubscribeConnections rejected with HTTP {}",
                resp.status()
            ));
        }
        if let Some(grpc_status) = resp
            .headers()
            .get("grpc-status")
            .and_then(|v| v.to_str().ok())
            && grpc_status != "0"
        {
            let msg = resp
                .headers()
                .get("grpc-message")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("gRPC error");
            return Err(format!(
                "SubscribeConnections failed (grpc-status={grpc_status}): {msg}"
            ));
        }

        Ok(Self {
            body: resp.into_body(),
            buf: BytesMut::with_capacity(8192),
            _driver: driver,
        })
    }

    /// Read and decode the next [`ConnectionEvents`] message from the gRPC stream.
    pub async fn next_frame(&mut self) -> Result<Option<ConnectionEvents>, String> {
        loop {
            if self.buf.len() >= 5 {
                let compressed = self.buf[0];
                if compressed != 0 {
                    return Err("compressed gRPC frames are not supported".to_string());
                }
                let msg_len =
                    u32::from_be_bytes([self.buf[1], self.buf[2], self.buf[3], self.buf[4]])
                        as usize;
                if msg_len > MAX_GRPC_FRAME_BYTES {
                    return Err(format!("gRPC frame exceeds limit: {msg_len} bytes"));
                }
                if self.buf.len() >= 5 + msg_len {
                    self.buf.advance(5);
                    let frame_bytes = self.buf.split_to(msg_len);
                    let decoded = ConnectionEvents::decode(frame_bytes)
                        .map_err(|err| format!("decode ConnectionEvents protobuf: {err}"))?;
                    return Ok(Some(decoded));
                }
            }

            match self.body.frame().await {
                Some(Ok(frame)) => {
                    if let Some(data) = frame.data_ref() {
                        self.buf.extend_from_slice(data);
                    } else if let Some(trailers) = frame.trailers_ref()
                        && let Some(status) =
                            trailers.get("grpc-status").and_then(|v| v.to_str().ok())
                        && status != "0"
                    {
                        let msg = trailers
                            .get("grpc-message")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("stream terminated with error");
                        return Err(format!("gRPC trailer error (status={status}): {msg}"));
                    }
                }
                Some(Err(err)) => return Err(format!("read gRPC stream frame: {err}")),
                None => return Ok(None),
            }
        }
    }
}

/// Configuration for the optional gRPC data-plane stream subscriber inside `sbm serve`.
#[derive(Debug, Clone)]
pub struct CollectorConfig {
    pub node_id: String,
    pub listen_addr: String,
    pub secret: String,
    pub timezone: String,
    pub record_domains: bool,
}

/// Run the fault-isolated background telemetry writer, TTL pruner, and optional gRPC collector.
///
/// Never propagates fatal errors to `sbm serve`; all recoverable I/O, gRPC, or lock contention
/// conditions degrade gracefully while portal HTTP remains available.
pub async fn run_telemetry_service(
    collector_cfg: Option<CollectorConfig>,
    writer_cfg: TelemetryWriterConfig,
    mut shutdown: watch::Receiver<bool>,
) {
    if *shutdown.borrow() {
        return;
    }

    let mailbox = WriterMailbox::new();
    let done_notify = Arc::new(Notify::new());
    let (lock_owned_tx, mut lock_owned_rx) = watch::channel(false);

    let worker = match writer::spawn_worker(
        &writer_cfg,
        mailbox.clone(),
        Arc::clone(&done_notify),
        lock_owned_tx,
    ) {
        Ok(handle) => handle,
        Err(err) => {
            eprintln!("sbm telemetry: failed to spawn writer thread: {err}");
            return;
        }
    };

    let mut prune_tick = tokio::time::interval(writer_cfg.prune_interval);
    prune_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Run an initial non-blocking TTL prune soon after startup.
    let initial_today =
        local_date(Utc::now(), &writer_cfg.timezone).unwrap_or_else(|_| Utc::now().date_naive());
    mailbox.submit_prune(initial_today);
    prune_tick.tick().await;

    let mut tracker: Option<ConnectionTracker> = None;

    if let Some(cfg) = collector_cfg.as_ref() {
        // Gate gRPC subscription and usage accumulation on owning `telemetry.db.lock` so two
        // overlapping processes can never double-charge across lock handoff.
        let mut acquired = *lock_owned_rx.borrow();
        while !acquired && !*shutdown.borrow() {
            tokio::select! {
                _ = shutdown.changed() => break,
                res = lock_owned_rx.changed() => {
                    if res.is_err() {
                        break;
                    }
                    acquired = *lock_owned_rx.borrow();
                }
                _ = prune_tick.tick() => {
                    let today = local_date(Utc::now(), &writer_cfg.timezone)
                        .unwrap_or_else(|_| Utc::now().date_naive());
                    mailbox.submit_prune(today);
                }
            }
        }

        if acquired && !*shutdown.borrow() {
            let mut tracker_inst = ConnectionTracker::new(
                cfg.node_id.clone(),
                cfg.timezone.clone(),
                cfg.record_domains,
            );
            let mut flush_tick = tokio::time::interval(writer_cfg.flush_interval);
            flush_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut backoff = Duration::from_secs(1);
            let mut stream: Option<ConnectionStream> = None;
            let mut connected = false;
            let mut delay = Duration::ZERO;
            // Consume initial immediate tick so first flush waits one interval.
            flush_tick.tick().await;

            'collect: while !*shutdown.borrow() {
                let event = async {
                    if stream.is_none() {
                        tokio::time::sleep(delay).await;
                        stream = Some(
                            ConnectionStream::connect(
                                &cfg.listen_addr,
                                &cfg.secret,
                                DEFAULT_STREAM_INTERVAL_NS,
                            )
                            .await?,
                        );
                        connected = false;
                    }
                    stream.as_mut().unwrap().next_frame().await
                };
                let frame = {
                    tokio::pin!(event);
                    loop {
                        tokio::select! {
                            _ = shutdown.changed() => break 'collect,
                            _ = flush_tick.tick() => {
                                let rollup = tracker_inst.drain_rollups();
                                mailbox.submit_flush(rollup, Utc::now());
                            }
                            _ = prune_tick.tick() => {
                                let today = local_date(Utc::now(), &writer_cfg.timezone)
                                    .unwrap_or_else(|_| Utc::now().date_naive());
                                mailbox.submit_prune(today);
                            }
                            frame = &mut event => break frame,
                        }
                    }
                };
                match frame {
                    Ok(Some(events)) => {
                        tracker_inst.apply_frame(&events, Utc::now());
                        if !connected && tracker_inst.is_initialized() {
                            mailbox.set_connected_node(Some(cfg.node_id.clone()));
                            backoff = Duration::from_secs(1);
                            connected = true;
                        }
                    }
                    disconnected => {
                        if let Err(err) = disconnected {
                            eprintln!("sbm collector stream error (retry in {backoff:?}): {err}");
                        }
                        mailbox.set_connected_node(None);
                        stream = None;
                        if tracker_inst.has_pending() {
                            let rollup = tracker_inst.drain_rollups();
                            mailbox.submit_flush(rollup, Utc::now());
                        }
                        delay = backoff;
                        backoff = (backoff * 2).min(Duration::from_secs(30));
                    }
                }
            }
            mailbox.set_connected_node(None);
            tracker = Some(tracker_inst);
        }
    } else {
        // Data-plane collection disabled (`traffic_stats.enabled = false` or `--no-collector`):
        // worker independently retries lock self-healing every `flush_interval` and drains TTL.
        while !*shutdown.borrow() {
            tokio::select! {
                _ = shutdown.changed() => break,
                _ = prune_tick.tick() => {
                    let today = local_date(Utc::now(), &writer_cfg.timezone)
                        .unwrap_or_else(|_| Utc::now().date_naive());
                    mailbox.submit_prune(today);
                }
            }
        }
    }

    // Bounded asynchronous shutdown: submit non-blockingly and await worker completion
    // notification without spawning a blocking join task that could hang Tokio runtime drop.
    let final_rollup = tracker.map(|mut t| t.drain_rollups()).unwrap_or_default();
    let recorded_at = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let done_fut = done_notify.notified();
    tokio::pin!(done_fut);
    done_fut.as_mut().enable();
    let already_exited = mailbox.submit_shutdown(final_rollup, recorded_at);
    if !already_exited
        && tokio::time::timeout(writer_cfg.shutdown_timeout, done_fut)
            .await
            .is_err()
    {
        eprintln!(
            "sbm telemetry: writer shutdown timed out after {:?}; exiting gracefully",
            writer_cfg.shutdown_timeout
        );
        // Detach OS thread handle so Tokio runtime teardown never blocks past the deadline;
        // the thread retains its advisory lock until its in-flight SQLite call exits.
        drop(worker);
        return;
    }
    if worker.join().is_err() {
        eprintln!("sbm telemetry: writer thread panicked during shutdown");
    }
}

#[cfg(test)]
mod tests;
