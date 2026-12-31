use std::collections::HashMap;
use std::fs::File;
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use chrono::{DateTime, NaiveDate, Utc};
use tokio::sync::{Notify, watch};

use super::{
    DEFAULT_FLUSH_INTERVAL, DEFAULT_PRUNE_INTERVAL, DEFAULT_SHUTDOWN_TIMEOUT,
    MAX_PENDING_DOMAIN_KEYS, MAX_PENDING_SOURCE_KEYS, MAX_PENDING_USAGE_KEYS, TelemetryRollup,
    WARN_RATE_LIMIT, WRITER_BUSY_TIMEOUT_MS,
};
use crate::telemetry::{
    ClientObservation, ClientObserver, DomainRowDelta, PRUNE_BATCH_SIZE, SourceIpRowDelta,
    TelemetryStore, UsageCommitError, UsageRowDelta, client_retention_cutoff,
    domain_retention_start, ensure_distinct_telemetry_path, source_ip_retention_start,
    try_acquire_telemetry_lock,
};
use crate::time::format_utc_rfc3339;

/// Configuration for the single-owner `telemetry.db` writer & TTL pruner.
#[derive(Clone)]
pub struct TelemetryWriterConfig {
    pub telemetry_path: PathBuf,
    pub credentials_path: Option<PathBuf>,
    pub client_observer: Option<ClientObserver>,
    pub timezone: String,
    pub flush_interval: Duration,
    pub prune_interval: Duration,
    pub shutdown_timeout: Duration,
    #[cfg(test)]
    pub(crate) on_flush_hook: Option<Arc<dyn Fn() + Send + Sync>>,
}

impl std::fmt::Debug for TelemetryWriterConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TelemetryWriterConfig")
            .field("telemetry_path", &self.telemetry_path)
            .field("credentials_path", &self.credentials_path)
            .field("timezone", &self.timezone)
            .field("flush_interval", &self.flush_interval)
            .field("prune_interval", &self.prune_interval)
            .field("shutdown_timeout", &self.shutdown_timeout)
            .finish()
    }
}

impl TelemetryWriterConfig {
    pub fn new(telemetry_path: PathBuf, timezone: String) -> Self {
        Self {
            telemetry_path,
            credentials_path: None,
            client_observer: None,
            timezone,
            flush_interval: DEFAULT_FLUSH_INTERVAL,
            prune_interval: DEFAULT_PRUNE_INTERVAL,
            shutdown_timeout: DEFAULT_SHUTDOWN_TIMEOUT,
            #[cfg(test)]
            on_flush_hook: None,
        }
    }
}

type RetainedUsageKey = (String, NaiveDate, i64, String);
type PendingDomainKey = (String, NaiveDate, i64, String);
type PendingSourceKey = (String, NaiveDate, i64, String);

pub(super) struct WriterMailboxState {
    dropped_usage: bool,
    pending_usage: HashMap<RetainedUsageKey, (u64, u64)>,
    pending_domains: HashMap<PendingDomainKey, (u64, u64, u64)>,
    pending_sources: HashMap<PendingSourceKey, (u64, u64, u64)>,
    pending_recorded_at: Option<String>,
    flush_requested: bool,
    connected_node: Option<String>,
    pub(super) heartbeat: Option<(String, DateTime<Utc>)>,
    prune_requested: Option<NaiveDate>,
    shutdown: bool,
    exited: bool,
    last_warn: Option<Instant>,
}

impl WriterMailboxState {
    pub(super) fn new() -> Self {
        Self {
            dropped_usage: false,
            pending_usage: HashMap::new(),
            pending_domains: HashMap::new(),
            pending_sources: HashMap::new(),
            pending_recorded_at: None,
            flush_requested: false,
            connected_node: None,
            heartbeat: None,
            prune_requested: None,
            shutdown: false,
            exited: false,
            last_warn: None,
        }
    }

    fn warn_rate_limited(&mut self, msg: &str) {
        let now = Instant::now();
        if self
            .last_warn
            .is_none_or(|prev| now.duration_since(prev) >= WARN_RATE_LIMIT)
        {
            eprintln!("sbm telemetry: {msg}");
            self.last_warn = Some(now);
        }
    }

    pub(super) fn merge_rollup(&mut self, rollup: TelemetryRollup, recorded_at: String) {
        let mut dropped_usage = 0usize;
        for d in rollup.usage {
            if d.upload_bytes == 0 && d.download_bytes == 0 {
                continue;
            }
            let key = (d.node_id, d.usage_date, d.account_id, d.protocol);
            if let Some(entry) = self.pending_usage.get_mut(&key) {
                entry.0 = entry.0.saturating_add(d.upload_bytes);
                entry.1 = entry.1.saturating_add(d.download_bytes);
            } else if self.pending_usage.len() < MAX_PENDING_USAGE_KEYS {
                self.pending_usage
                    .insert(key, (d.upload_bytes, d.download_bytes));
            } else {
                dropped_usage += 1;
            }
        }
        let mut dropped_domains = 0usize;
        for d in rollup.domains {
            if d.domain.is_empty()
                || (d.upload_bytes == 0 && d.download_bytes == 0 && d.connections == 0)
            {
                continue;
            }
            let key = (d.node_id, d.usage_date, d.account_id, d.domain);
            if let Some(entry) = self.pending_domains.get_mut(&key) {
                entry.0 = entry.0.saturating_add(d.upload_bytes);
                entry.1 = entry.1.saturating_add(d.download_bytes);
                entry.2 = entry.2.saturating_add(d.connections);
            } else if self.pending_domains.len() < MAX_PENDING_DOMAIN_KEYS {
                self.pending_domains
                    .insert(key, (d.upload_bytes, d.download_bytes, d.connections));
            } else {
                dropped_domains += 1;
            }
        }
        let mut dropped_sources = 0usize;
        for d in rollup.sources {
            if d.source_ip.is_empty()
                || (d.upload_bytes == 0 && d.download_bytes == 0 && d.connections == 0)
            {
                continue;
            }
            let key = (d.node_id, d.usage_date, d.account_id, d.source_ip);
            if let Some(entry) = self.pending_sources.get_mut(&key) {
                entry.0 = entry.0.saturating_add(d.upload_bytes);
                entry.1 = entry.1.saturating_add(d.download_bytes);
                entry.2 = entry.2.saturating_add(d.connections);
            } else if self.pending_sources.len() < MAX_PENDING_SOURCE_KEYS {
                self.pending_sources
                    .insert(key, (d.upload_bytes, d.download_bytes, d.connections));
            } else {
                dropped_sources += 1;
            }
        }
        self.dropped_usage |= rollup.dropped_usage || dropped_usage > 0;
        if dropped_usage > 0 || dropped_domains > 0 || dropped_sources > 0 {
            self.warn_rate_limited(&format!(
                "writer mailbox saturated; dropped {dropped_usage} usage, {dropped_domains} domain, and {dropped_sources} source keys"
            ));
        }
        self.pending_recorded_at = Some(recorded_at);
    }

    pub(super) fn take_rollup(&mut self) -> (TelemetryRollup, String) {
        self.flush_requested = false;
        let usage = self
            .pending_usage
            .drain()
            .map(
                |((node_id, usage_date, account_id, protocol), (upload_bytes, download_bytes))| {
                    UsageRowDelta {
                        node_id,
                        usage_date,
                        account_id,
                        protocol,
                        upload_bytes,
                        download_bytes,
                    }
                },
            )
            .collect();
        let domains = self
            .pending_domains
            .drain()
            .map(
                |(
                    (node_id, usage_date, account_id, domain),
                    (upload_bytes, download_bytes, connections),
                )| {
                    DomainRowDelta {
                        node_id,
                        usage_date,
                        account_id,
                        domain,
                        upload_bytes,
                        download_bytes,
                        connections,
                    }
                },
            )
            .collect();
        let sources = self
            .pending_sources
            .drain()
            .map(
                |(
                    (node_id, usage_date, account_id, source_ip),
                    (upload_bytes, download_bytes, connections),
                )| {
                    SourceIpRowDelta {
                        node_id,
                        usage_date,
                        account_id,
                        source_ip,
                        upload_bytes,
                        download_bytes,
                        connections,
                    }
                },
            )
            .collect();
        let recorded_at = self
            .pending_recorded_at
            .take()
            .unwrap_or_else(|| format_utc_rfc3339(Utc::now()));
        (
            TelemetryRollup {
                dropped_usage: std::mem::take(&mut self.dropped_usage),
                usage,
                domains,
                sources,
            },
            recorded_at,
        )
    }
}

/// Non-blocking coalescing mailbox between async `run_telemetry_service` and the dedicated
/// blocking SQLite writer thread. Never blocks callers on disk/SQLite I/O.
#[derive(Clone)]
pub(super) struct WriterMailbox {
    pub(super) inner: Arc<(Mutex<WriterMailboxState>, Condvar)>,
}

impl WriterMailbox {
    pub(super) fn new() -> Self {
        Self {
            inner: Arc::new((Mutex::new(WriterMailboxState::new()), Condvar::new())),
        }
    }

    pub(super) fn set_connected_node(&self, node: Option<String>) {
        let mut mb = self.inner.0.lock().unwrap_or_else(|e| e.into_inner());
        mb.connected_node = node;
        mb.heartbeat = None;
    }

    pub(super) fn submit_flush(&self, rollup: TelemetryRollup, now: DateTime<Utc>) {
        let mut mb = self.inner.0.lock().unwrap_or_else(|e| e.into_inner());
        if mb.exited {
            if !rollup.is_empty() {
                mb.warn_rate_limited("telemetry writer thread exited; dropping rollup");
            }
            return;
        }
        mb.heartbeat = mb.connected_node.clone().map(|node| (node, now));
        mb.merge_rollup(rollup, format_utc_rfc3339(now));
        mb.flush_requested = true;
        self.inner.1.notify_one();
    }

    pub(super) fn submit_prune(&self, today: NaiveDate) {
        let mut mb = self.inner.0.lock().unwrap_or_else(|e| e.into_inner());
        if mb.exited {
            return;
        }
        mb.prune_requested = Some(mb.prune_requested.map_or(today, |prev| prev.max(today)));
        self.inner.1.notify_one();
    }

    /// Submit shutdown non-blockingly and report whether the worker has already exited.
    pub(super) fn submit_shutdown(&self, rollup: TelemetryRollup, recorded_at: String) -> bool {
        let mut mb = self.inner.0.lock().unwrap_or_else(|e| e.into_inner());
        if mb.exited {
            return true;
        }
        if !rollup.is_empty() {
            mb.merge_rollup(rollup, recorded_at);
        }
        mb.flush_requested = true;
        mb.shutdown = true;
        self.inner.1.notify_one();
        false
    }

    fn mark_exited(&self) {
        let mut mb = self.inner.0.lock().unwrap_or_else(|e| e.into_inner());
        mb.exited = true;
        self.inner.1.notify_all();
    }
}

struct WorkerExitGuard {
    mailbox: WriterMailbox,
    done: Arc<Notify>,
}

impl Drop for WorkerExitGuard {
    fn drop(&mut self) {
        self.mailbox.mark_exited();
        self.done.notify_waiters();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PruneBatchOutcome {
    Done,
    MoreBacklog,
    Error,
}

/// Single-owner blocking writer managing the sole `TelemetryStore` connection, advisory lock,
/// bounded pre-commit usage retry buffer, and chunked pure date-TTL pruning.
///
/// Field drop order invariant: `store` is declared BEFORE `lock` so the SQLite connection (and
/// any WAL checkpoint/cleanup on close) is always closed before releasing `telemetry.db.lock`.
pub(super) struct TelemetryWriterState {
    path: PathBuf,
    credentials_path: Option<PathBuf>,
    store: Option<TelemetryStore>,
    lock: Option<File>,
    pub(super) retained_usage: HashMap<RetainedUsageKey, (u64, u64)>,
    last_warn: Option<Instant>,
    #[cfg(test)]
    on_flush_hook: Option<Arc<dyn Fn() + Send + Sync>>,
}

impl TelemetryWriterState {
    pub(super) fn new(path: PathBuf, credentials_path: Option<PathBuf>) -> Self {
        Self {
            path,
            credentials_path,
            store: None,
            lock: None,
            retained_usage: HashMap::new(),
            last_warn: None,
            #[cfg(test)]
            on_flush_hook: None,
        }
    }

    fn has_lock(&self) -> bool {
        self.lock.is_some()
    }

    pub(super) fn close_store(&mut self) {
        if let Some(store) = self.store.take() {
            let _ = store.close();
        }
    }

    fn warn_rate_limited(&mut self, msg: &str) {
        let now = Instant::now();
        if self
            .last_warn
            .is_none_or(|prev| now.duration_since(prev) >= WARN_RATE_LIMIT)
        {
            eprintln!("sbm telemetry: {msg}");
            self.last_warn = Some(now);
        }
    }

    pub(super) fn ensure_lock(&mut self) -> bool {
        if self.lock.is_some() {
            return true;
        }
        match try_acquire_telemetry_lock(&self.path) {
            Ok(Some(lock)) => {
                self.lock = Some(lock);
                true
            }
            Ok(None) => {
                self.warn_rate_limited(
                    "telemetry writer lock held by another process; collector degraded until lock clears",
                );
                false
            }
            Err(err) => {
                self.warn_rate_limited(&format!("failed to acquire telemetry lock: {err}"));
                false
            }
        }
    }

    fn ensure_store(&mut self) -> Result<&mut TelemetryStore, UsageCommitError> {
        if let Some(ref cred) = self.credentials_path {
            ensure_distinct_telemetry_path(cred, &self.path)
                .map_err(UsageCommitError::UncertainOrPermanent)?;
        }
        if self.store.is_none() {
            let store = TelemetryStore::open_for_writer_with_busy_timeout(
                &self.path,
                WRITER_BUSY_TIMEOUT_MS,
            )?;
            self.store = Some(store);
        }
        Ok(self.store.as_mut().expect("telemetry store initialized"))
    }

    fn merge_retained_usage(&mut self, deltas: Vec<UsageRowDelta>) -> bool {
        let mut dropped = 0usize;
        for d in deltas {
            if d.upload_bytes == 0 && d.download_bytes == 0 {
                continue;
            }
            let key = (d.node_id, d.usage_date, d.account_id, d.protocol);
            if let Some(entry) = self.retained_usage.get_mut(&key) {
                entry.0 = entry.0.saturating_add(d.upload_bytes);
                entry.1 = entry.1.saturating_add(d.download_bytes);
            } else if self.retained_usage.len() < MAX_PENDING_USAGE_KEYS {
                self.retained_usage
                    .insert(key, (d.upload_bytes, d.download_bytes));
            } else {
                dropped += 1;
            }
        }
        if dropped > 0 {
            self.warn_rate_limited(&format!(
                "retained usage retry buffer saturated; dropped {dropped} usage keys"
            ));
        }
        dropped > 0
    }

    pub(super) fn heartbeat(&mut self, pending: Option<(String, DateTime<Utc>)>) {
        let Some((node, now)) = pending else { return };
        if !self.has_lock() {
            return;
        }
        let result = match self.ensure_store() {
            Ok(store) => store.record_collector_health(&node, now, true),
            Err(UsageCommitError::RetryablePreCommit(err)) => {
                self.warn_rate_limited(&format!("collector heartbeat deferred: {err}"));
                return;
            }
            Err(UsageCommitError::UncertainOrPermanent(err)) => Err(err),
        };
        if let Err(err) = result {
            self.warn_rate_limited(&format!("collector heartbeat failed: {err}"));
            self.close_store();
        }
    }

    pub(super) fn flush_and_heartbeat(
        &mut self,
        rollup: TelemetryRollup,
        recorded_at: &str,
        heartbeat: Option<(String, DateTime<Utc>)>,
    ) {
        if self.flush(rollup, recorded_at) {
            self.heartbeat(heartbeat);
        }
    }

    pub(super) fn flush(&mut self, rollup: TelemetryRollup, recorded_at: &str) -> bool {
        #[cfg(test)]
        if let Some(ref hook) = self.on_flush_hook {
            hook();
        }
        // Check ownership BEFORE buffering usage so an unowned collector never queues or
        // replays overlapping traffic across lock handoff.
        if !self.ensure_lock() {
            if !rollup.is_empty() {
                self.warn_rate_limited(
                    "dropping telemetry rollup while writer lock is held by another process",
                );
            }
            return false;
        }
        let dropped_usage = self.merge_retained_usage(rollup.usage) || rollup.dropped_usage;
        // Idle ticks can report health; dropped or retained usage cannot.
        let mut usage_ok = self.retained_usage.is_empty();
        if !usage_ok {
            let batch: Vec<UsageRowDelta> = self
                .retained_usage
                .iter()
                .map(
                    |((node_id, usage_date, account_id, protocol), &(up, down))| UsageRowDelta {
                        node_id: node_id.clone(),
                        usage_date: *usage_date,
                        account_id: *account_id,
                        protocol: protocol.clone(),
                        upload_bytes: up,
                        download_bytes: down,
                    },
                )
                .collect();
            let result = match self.ensure_store() {
                Ok(store) => store.apply_usage_deltas(&batch, recorded_at),
                Err(err) => Err(err),
            };
            match result {
                Ok(()) => {
                    self.retained_usage.clear();
                    usage_ok = true;
                }
                Err(UsageCommitError::RetryablePreCommit(err)) => {
                    // Definitely uncommitted; retain bounded buffer for next flush tick.
                    self.warn_rate_limited(&format!(
                        "retaining {} usage rows after pre-commit busy: {err}",
                        self.retained_usage.len()
                    ));
                }
                Err(UsageCommitError::UncertainOrPermanent(err)) => {
                    // Never replay an uncertain additive commit or hoard usage across permanent errors.
                    self.warn_rate_limited(&format!(
                        "dropping {} usage rows after non-retryable error: {err}",
                        self.retained_usage.len()
                    ));
                    self.retained_usage.clear();
                    self.close_store();
                }
            }
        }

        if !rollup.domains.is_empty() {
            match self.ensure_store() {
                Ok(store) => {
                    if let Err(err) = store.apply_domain_deltas(&rollup.domains, recorded_at) {
                        self.warn_rate_limited(&format!("domain rollup flush failed: {err}"));
                        self.close_store();
                    }
                }
                Err(err) => {
                    self.warn_rate_limited(&format!(
                        "failed to open telemetry store for domains: {err}"
                    ));
                    if matches!(err, UsageCommitError::UncertainOrPermanent(_)) {
                        self.close_store();
                    }
                }
            }
        }

        if !rollup.sources.is_empty() {
            match self.ensure_store() {
                Ok(store) => {
                    if let Err(err) = store.apply_source_ip_deltas(&rollup.sources, recorded_at) {
                        self.warn_rate_limited(&format!("source_ip rollup flush failed: {err}"));
                        self.close_store();
                    }
                }
                Err(err) => {
                    self.warn_rate_limited(&format!(
                        "failed to open telemetry store for source_ips: {err}"
                    ));
                    if matches!(err, UsageCommitError::UncertainOrPermanent(_)) {
                        self.close_store();
                    }
                }
            }
        }
        !dropped_usage && usage_ok && self.retained_usage.is_empty()
    }

    fn flush_clients(&mut self, deltas: &[ClientObservation], now: DateTime<Utc>) {
        if !self.has_lock() {
            return;
        }
        let result = self
            .ensure_store()
            .map_err(|err| err.to_string())
            .and_then(|store| store.apply_client_deltas(deltas, client_retention_cutoff(now)));
        if let Err(err) = result {
            self.warn_rate_limited(&format!("client flush failed: {err}"));
            self.close_store();
        }
    }

    fn prune_clients_once(&mut self, now: DateTime<Utc>) {
        if self.prepare_prune().is_err() {
            return;
        }
        let result = self
            .ensure_store()
            .map_err(|err| err.to_string())
            .and_then(|store| store.prune_expired_clients(client_retention_cutoff(now)));
        if let Err(err) = result {
            self.warn_rate_limited(&format!("client TTL prune failed: {err}"));
            self.close_store();
        }
    }

    fn prepare_prune(&mut self) -> Result<bool, PruneBatchOutcome> {
        // When stats are disabled and no telemetry.db exists yet, never create an empty file.
        if self.store.is_none() {
            match std::fs::symlink_metadata(&self.path) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    self.warn_rate_limited(&format!(
                        "refusing to prune symlinked telemetry path {}",
                        self.path.display()
                    ));
                    return Err(PruneBatchOutcome::Error);
                }
                Ok(_) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    return Err(PruneBatchOutcome::Done);
                }
                Err(err) => {
                    self.warn_rate_limited(&format!(
                        "inspect telemetry database before prune {}: {err}",
                        self.path.display()
                    ));
                    return Err(PruneBatchOutcome::Error);
                }
            }
        }
        if !self.ensure_lock() {
            return Err(PruneBatchOutcome::MoreBacklog);
        }
        Ok(true)
    }

    fn prune_domains_one_batch(&mut self, today: NaiveDate) -> PruneBatchOutcome {
        if let Err(outcome) = self.prepare_prune() {
            return outcome;
        }
        let cutoff = domain_retention_start(today);
        let result = match self.ensure_store() {
            Ok(store) => store.prune_expired_domains_batch(cutoff, PRUNE_BATCH_SIZE),
            Err(err) => {
                self.warn_rate_limited(&format!(
                    "failed to open telemetry store for domain prune: {err}"
                ));
                if matches!(err, UsageCommitError::UncertainOrPermanent(_)) {
                    self.close_store();
                }
                return PruneBatchOutcome::Error;
            }
        };
        match result {
            Ok(deleted) if deleted >= PRUNE_BATCH_SIZE as usize => PruneBatchOutcome::MoreBacklog,
            Ok(_) => PruneBatchOutcome::Done,
            Err(err) => {
                self.warn_rate_limited(&format!("domain TTL prune failed: {err}"));
                self.close_store();
                PruneBatchOutcome::Error
            }
        }
    }

    fn prune_sources_one_batch(&mut self, today: NaiveDate) -> PruneBatchOutcome {
        if let Err(outcome) = self.prepare_prune() {
            return outcome;
        }
        let cutoff = source_ip_retention_start(today);
        let result = match self.ensure_store() {
            Ok(store) => store.prune_expired_source_ips_batch(cutoff, PRUNE_BATCH_SIZE),
            Err(err) => {
                self.warn_rate_limited(&format!(
                    "failed to open telemetry store for source_ip prune: {err}"
                ));
                if matches!(err, UsageCommitError::UncertainOrPermanent(_)) {
                    self.close_store();
                }
                return PruneBatchOutcome::Error;
            }
        };
        match result {
            Ok(deleted) if deleted >= PRUNE_BATCH_SIZE as usize => PruneBatchOutcome::MoreBacklog,
            Ok(_) => PruneBatchOutcome::Done,
            Err(err) => {
                self.warn_rate_limited(&format!("source_ip TTL prune failed: {err}"));
                self.close_store();
                PruneBatchOutcome::Error
            }
        }
    }
}

pub(super) fn spawn_worker(
    writer_cfg: &TelemetryWriterConfig,
    worker_mailbox: WriterMailbox,
    worker_done: Arc<Notify>,
    lock_owned_tx: watch::Sender<bool>,
) -> std::io::Result<std::thread::JoinHandle<()>> {
    let worker_path = writer_cfg.telemetry_path.clone();
    let worker_cred_path = writer_cfg.credentials_path.clone();
    let flush_interval = writer_cfg.flush_interval;
    let lock_retry_interval = flush_interval.max(Duration::from_millis(10));
    let client_observer = writer_cfg.client_observer.clone();
    #[cfg(test)]
    let on_flush_hook = writer_cfg.on_flush_hook.clone();

    std::thread::Builder::new()
        .name("sbm-telemetry".into())
        .spawn(move || {
            let _exit_guard = WorkerExitGuard {
                mailbox: worker_mailbox.clone(),
                done: worker_done,
            };
            let mut state = TelemetryWriterState::new(worker_path, worker_cred_path);
            #[cfg(test)]
            {
                state.on_flush_hook = on_flush_hook;
            }
            let mut lock_notified = false;
            if state.ensure_lock() {
                let _ = lock_owned_tx.send(true);
                lock_notified = true;
            }
            // Independent per-table TTL backlogs so a failure on one table never blocks
            // physical retention cleanup on the other table.
            let mut domains_backlog: Option<NaiveDate> = None;
            let mut sources_backlog: Option<NaiveDate> = None;
            let mut next_client_flush = Instant::now() + flush_interval;

            let (mailbox, ready) = &*worker_mailbox.inner;
            loop {
                let (batch, dataplane_flush, clients_due, heartbeat, prune_today, shutting_down) = {
                    let mut mb = mailbox.lock().unwrap_or_else(|e| e.into_inner());
                    let (dp_flush, c_due) = loop {
                        let has_flush = mb.flush_requested
                            || !mb.pending_usage.is_empty()
                            || !mb.pending_domains.is_empty()
                            || !mb.pending_sources.is_empty();
                        let has_prune = mb.prune_requested.is_some()
                            || domains_backlog.is_some()
                            || sources_backlog.is_some();
                        let c_due = client_observer.is_some()
                            && state.has_lock()
                            && Instant::now() >= next_client_flush;
                        if mb.shutdown || has_flush || c_due || (has_prune && state.has_lock()) {
                            break (has_flush, c_due);
                        }
                        let timeout = if !state.has_lock() {
                            lock_retry_interval
                        } else if client_observer.is_some() {
                            next_client_flush.saturating_duration_since(Instant::now())
                        } else {
                            mb = ready.wait(mb).unwrap_or_else(|e| e.into_inner());
                            continue;
                        };
                        let (guard, result) = ready
                            .wait_timeout(mb, timeout)
                            .unwrap_or_else(|e| e.into_inner());
                        mb = guard;
                        if result.timed_out() && !state.has_lock() {
                            break (false, false);
                        }
                    };
                    let batch = mb.take_rollup();
                    let heartbeat = mb.heartbeat.take();
                    // Leave the initial prune pending across advisory lock retries.
                    let prune_today = if state.has_lock() {
                        mb.prune_requested.take()
                    } else {
                        None
                    };
                    (batch, dp_flush, c_due, heartbeat, prune_today, mb.shutdown)
                };
                let (rollup, recorded_at) = batch;

                if let Some(today) = prune_today {
                    domains_backlog = Some(domains_backlog.map_or(today, |d| d.max(today)));
                    sources_backlog = Some(sources_backlog.map_or(today, |d| d.max(today)));
                }

                if !state.has_lock() {
                    state.ensure_lock();
                }
                if !lock_notified && state.has_lock() {
                    let _ = lock_owned_tx.send(true);
                    lock_notified = true;
                }

                if dataplane_flush || !rollup.is_empty() || !state.retained_usage.is_empty() {
                    state.flush_and_heartbeat(rollup, &recorded_at, heartbeat);
                    if !lock_notified && state.has_lock() {
                        let _ = lock_owned_tx.send(true);
                        lock_notified = true;
                    }
                }

                if let Some(observer) = client_observer.as_ref()
                    && state.has_lock()
                    && (clients_due || shutting_down || Instant::now() >= next_client_flush)
                {
                    next_client_flush = Instant::now() + flush_interval;
                    let (clients, dropped) = observer.take_all();
                    if dropped > 0 {
                        state.warn_rate_limited(&format!("dropped {dropped} client observations"));
                    }
                    if !clients.is_empty() {
                        state.flush_clients(&clients, Utc::now());
                    }
                }

                if shutting_down {
                    break;
                }

                if state.has_lock() {
                    if prune_today.is_some() {
                        state.prune_clients_once(Utc::now());
                    }
                    if let Some(today) = domains_backlog {
                        domains_backlog = match state.prune_domains_one_batch(today) {
                            PruneBatchOutcome::Done | PruneBatchOutcome::Error => None,
                            PruneBatchOutcome::MoreBacklog => Some(today),
                        };
                    }
                    if let Some(today) = sources_backlog {
                        sources_backlog = match state.prune_sources_one_batch(today) {
                            PruneBatchOutcome::Done | PruneBatchOutcome::Error => None,
                            PruneBatchOutcome::MoreBacklog => Some(today),
                        };
                    }
                }
            }

            // Explicitly close SQLite connection before dropping the advisory lock file.
            state.close_store();
            drop(state);
        })
}
