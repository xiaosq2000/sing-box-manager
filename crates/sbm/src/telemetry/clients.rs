use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::Serialize;

use super::{SourcesReport, SourcesStatus, TelemetryStore};
use crate::config::TrafficStatsSettings;
use crate::store::AccountMeta;
use crate::time::{format_utc_rfc3339, local_date};

pub const CLIENTS_SCHEMA_VERSION: u32 = 1;
pub const CLIENT_RETENTION_DAYS: usize = 30;
pub const MAX_PENDING_CLIENT_KEYS: usize = 10_000;
const MAX_VERSION_LEN: usize = 32;

pub fn client_retention_cutoff(now_utc: DateTime<Utc>) -> DateTime<Utc> {
    now_utc - ChronoDuration::days(CLIENT_RETENTION_DAYS as i64)
}

// Keep the closed set and both directions of the storage mapping in sync.
macro_rules! client_keys {
    ($($variant:ident => $key:literal),+ $(,)?) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub enum ClientKey { $($variant),+ }

        impl ClientKey {
            pub fn as_str(&self) -> &'static str {
                match self { $(Self::$variant => $key),+ }
            }

            pub fn from_str_key(key: &str) -> Option<Self> {
                match key { $($key => Some(Self::$variant),)+ _ => None }
            }
        }
    };
}

client_keys! {
    SbcLinuxAmd64 => "sbc:linux-amd64",
    SbcLinuxArm64 => "sbc:linux-arm64",
    SbcDarwinAmd64 => "sbc:darwin-amd64",
    SbcDarwinArm64 => "sbc:darwin-arm64",
    SbcWindowsAmd64 => "sbc:windows-amd64",
    SbcWindowsArm64 => "sbc:windows-arm64",
    SbcOther => "sbc:other",
    SbcLegacy => "sbc-legacy",
    Sfa => "sfa",
    Sfi => "sfi",
    Sfm => "sfm",
    Sft => "sft",
    SingBox => "sing-box",
    MobileUnknown => "mobile-unknown",
}

impl ClientKey {
    pub fn is_sbc(&self) -> bool {
        !self.is_mobile()
    }

    pub fn is_mobile(&self) -> bool {
        matches!(
            self,
            Self::Sfa | Self::Sfi | Self::Sfm | Self::Sft | Self::SingBox | Self::MobileUnknown
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientRouteKind {
    SbcSubscription,
    SbcMetadata,
    MobileSubscription,
}

impl ClientRouteKind {
    pub fn is_subscription(self) -> bool {
        self != Self::SbcMetadata
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct ClassifiedClient {
    pub client_key: ClientKey,
    pub client_version: Option<String>,
    pub core_version: Option<String>,
}

fn semver_token(raw: &str) -> Option<String> {
    let v = raw.trim();
    ((1..=MAX_VERSION_LEN).contains(&v.len()) && semver::Version::parse(v).is_ok())
        .then(|| v.to_owned())
}

fn mobile_token(v: &str) -> Option<String> {
    (v.len() <= MAX_VERSION_LEN
        && v.as_bytes().first()?.is_ascii_digit()
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b)))
    .then(|| v.to_owned())
}

fn classify_sbc(ua: &str, core: Option<&str>) -> Option<ClassifiedClient> {
    let (version, platform) = ua
        .strip_prefix("sbc/")?
        .strip_suffix(')')?
        .split_once(" (")?;
    if version != version.trim()
        || !(1..=32).contains(&platform.len())
        || !platform
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'(' | b')'))
    {
        return None;
    }
    let version = semver_token(version)?;
    Some(ClassifiedClient {
        client_key: ClientKey::from_str_key(&format!("sbc:{platform}"))
            .unwrap_or(ClientKey::SbcOther),
        client_version: Some(version),
        core_version: core.and_then(semver_token),
    })
}

fn mobile_version(s: &str) -> Option<String> {
    mobile_token(s.split(|c: char| c == '(' || c.is_whitespace()).next()?)
}

fn comment_core(ua: &str) -> Option<String> {
    ua.split('(').skip(1).find_map(|rest| {
        let (comment, _) = rest.split_once(')')?;
        comment.split(';').find_map(|part| {
            let version = part.trim().strip_prefix("sing-box ")?;
            mobile_token(version.split_whitespace().next()?)
        })
    })
}

fn classify_mobile(ua: &str) -> Option<ClassifiedClient> {
    if let Some(rest) = ua.strip_prefix("sing-box/") {
        return Some(ClassifiedClient {
            client_key: ClientKey::SingBox,
            client_version: None,
            core_version: Some(mobile_version(rest)?),
        });
    }
    let (name, rest) = ua.split_at_checked(3)?;
    let client_key = match name {
        "SFA" => ClientKey::Sfa,
        "SFI" => ClientKey::Sfi,
        "SFM" => ClientKey::Sfm,
        "SFT" => ClientKey::Sft,
        _ => return None,
    };
    if !rest.is_empty() && !rest.starts_with(['/', ' ', '(']) {
        return None;
    }
    Some(ClassifiedClient {
        client_key,
        client_version: rest.strip_prefix('/').and_then(mobile_version),
        core_version: comment_core(rest),
    })
}

pub fn classify_client_request(
    route: ClientRouteKind,
    user_agent: Option<&str>,
    core_header: Option<&str>,
) -> ClassifiedClient {
    let ua = user_agent.unwrap_or_default();
    let (classified, fallback) = match route {
        ClientRouteKind::SbcSubscription | ClientRouteKind::SbcMetadata => {
            (classify_sbc(ua, core_header), ClientKey::SbcLegacy)
        }
        ClientRouteKind::MobileSubscription => {
            (classify_mobile(ua.trim()), ClientKey::MobileUnknown)
        }
    };
    classified.unwrap_or(ClassifiedClient {
        client_key: fallback,
        client_version: None,
        core_version: None,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientObservation {
    pub account_id: i64,
    pub client_key: ClientKey,
    pub client_version: Option<String>,
    pub core_version: Option<String>,
    pub first_seen_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    pub last_subscription_at: Option<DateTime<Utc>>,
}

impl ClientObservation {
    pub fn merge(&mut self, incoming: Self) {
        if incoming.last_seen_at >= self.last_seen_at {
            self.client_version = incoming.client_version;
            self.core_version = incoming.core_version;
        }
        self.first_seen_at = self.first_seen_at.min(incoming.first_seen_at);
        self.last_seen_at = self.last_seen_at.max(incoming.last_seen_at);
        self.last_subscription_at = self.last_subscription_at.max(incoming.last_subscription_at);
    }
}

#[derive(Default)]
struct ClientBuffer {
    pending: Mutex<HashMap<(i64, ClientKey), ClientObservation>>,
    dropped: AtomicUsize,
}

/// Best-effort portal observations never wait for the dataplane mailbox or SQLite.
#[derive(Clone, Default)]
pub struct ClientObserver(Arc<ClientBuffer>);

impl ClientObserver {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record(&self, obs: ClientObservation) {
        let Ok(mut pending) = self.0.pending.try_lock() else {
            self.0.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let key = (obs.account_id, obs.client_key);
        if let Some(current) = pending.get_mut(&key) {
            current.merge(obs);
            return;
        }
        if pending.len() >= MAX_PENDING_CLIENT_KEYS {
            self.0.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        pending.insert(key, obs);
    }

    pub(crate) fn take_all(&self) -> (Vec<ClientObservation>, usize) {
        let mut pending = self.0.pending.lock().unwrap_or_else(|e| e.into_inner());
        let batch = std::mem::take(&mut *pending);
        let dropped = self.0.dropped.swap(0, Ordering::Relaxed);
        drop(pending);
        (batch.into_values().collect(), dropped)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientsStatus {
    Ok,
    NoRecords,
    NoTelemetry,
}

#[derive(Debug, Default, PartialEq, Eq, Serialize)]
pub struct ClientsCoverage {
    pub enabled_accounts: usize,
    pub observed_accounts: usize,
    pub dataplane_only_accounts: usize,
    pub idle_accounts: usize,
}

#[derive(Debug, Default, PartialEq, Eq, Serialize)]
pub struct ClientsDistribution {
    pub sbc_versions: BTreeMap<String, usize>,
    pub mobile_clients: BTreeMap<String, usize>,
    pub core_versions: BTreeMap<String, usize>,
}

#[derive(Debug, Serialize)]
pub struct ClientEndpointRecord {
    pub client_key: String,
    pub client_version: Option<String>,
    pub core_version: Option<String>,
    pub first_seen_at: String,
    pub last_seen_at: String,
    pub last_subscription_at: Option<String>,
}

impl ClientEndpointRecord {
    pub fn label(&self) -> String {
        match &self.client_version {
            Some(version) => format!("{} {version}", self.client_key),
            None => self.client_key.clone(),
        }
    }
}

impl ClientsDistribution {
    fn count_account(&mut self, clients: &[ClientEndpointRecord]) {
        // Several platform keys can share the same sbc or core version.
        let mut sbc = HashSet::new();
        let mut cores = HashSet::new();
        for client in clients {
            let Some(key) = ClientKey::from_str_key(&client.client_key) else {
                continue;
            };
            if key.is_sbc() {
                sbc.insert(client.client_version.as_deref().unwrap_or("legacy"));
            } else {
                // The primary key already guarantees one row per mobile type.
                *self.mobile_clients.entry(client.label()).or_default() += 1;
            }
            cores.insert(client.core_version.as_deref().unwrap_or("unknown"));
        }
        for version in sbc {
            *self.sbc_versions.entry(version.to_owned()).or_default() += 1;
        }
        for version in cores {
            *self.core_versions.entry(version.to_owned()).or_default() += 1;
        }
    }
}

#[derive(Debug, Default, Serialize)]
pub struct AccountClientsSummary {
    pub username: String,
    pub enabled: bool,
    pub clients: Vec<ClientEndpointRecord>,
    pub latest_seen_at: Option<String>,
    pub distinct_source_ips: usize,
    pub distinct_prefixes: usize,
}

impl AccountClientsSummary {
    fn sort_key(&self) -> (Reverse<Option<&str>>, Reverse<usize>, &str) {
        let dataplane_only = if self.clients.is_empty() {
            self.distinct_source_ips
        } else {
            0
        };
        (
            Reverse(self.latest_seen_at.as_deref()),
            Reverse(dataplane_only),
            &self.username,
        )
    }
}

#[derive(Debug, Serialize)]
pub struct ClientsReport {
    pub schema_version: u32,
    pub status: ClientsStatus,
    pub sources_status: SourcesStatus,
    pub client_scope: &'static str,
    pub client_window_start: String,
    pub client_window_end: String,
    pub client_retention_days: usize,
    pub source_scope: &'static str,
    pub scope_node: String,
    pub timezone: String,
    pub source_window_start: String,
    pub source_window_end: String,
    pub source_retention_days: usize,
    pub traffic_stats_enabled: bool,
    pub telemetry_present: bool,
    pub redacted: bool,
    pub all: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub coverage: Option<ClientsCoverage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub distribution: Option<ClientsDistribution>,
    pub accounts: Vec<AccountClientsSummary>,
    // Keep one owner of IP/prefix redaction; only the per-IP array goes on the wire.
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_sources"
    )]
    pub sources: Option<SourcesReport>,
}

fn serialize_sources<S: serde::Serializer>(
    report: &Option<SourcesReport>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    report
        .as_ref()
        .and_then(|r| r.sources.as_deref())
        .unwrap_or_default()
        .serialize(serializer)
}

impl ClientsReport {
    pub fn apply_redaction(&mut self) {
        if let Some(sources) = &mut self.sources {
            sources.apply_redaction();
        }
        self.redacted = true;
    }
}

impl TelemetryStore {
    fn read_clients(
        &self,
        window_start: &str,
        window_end: &str,
        target: Option<i64>,
        accounts: &mut HashMap<i64, AccountClientsSummary>,
    ) -> rusqlite::Result<()> {
        const SELECT: &str =
            "SELECT account_id, client_key, client_version, core_version, first_seen_at, last_seen_at,
                    CASE WHEN last_subscription_at BETWEEN ?1 AND ?2 THEN last_subscription_at END
             FROM account_clients WHERE last_seen_at BETWEEN ?1 AND ?2";
        let mut stmt;
        let mut rows = if let Some(id) = target {
            stmt = self
                .conn
                .prepare(&format!("{SELECT} AND account_id = ?3"))?;
            stmt.query((window_start, window_end, id))?
        } else {
            stmt = self.conn.prepare(SELECT)?;
            stmt.query((window_start, window_end))?
        };
        while let Some(row) = rows.next()? {
            let Some(account) = accounts.get_mut(&row.get::<_, i64>(0)?) else {
                continue;
            };
            let client_key = row.get::<_, String>(1)?;
            if ClientKey::from_str_key(&client_key).is_none() {
                continue;
            }
            account.clients.push(ClientEndpointRecord {
                client_key,
                client_version: row.get(2)?,
                core_version: row.get(3)?,
                first_seen_at: row.get(4)?,
                last_seen_at: row.get(5)?,
                last_subscription_at: row.get(6)?,
            });
        }
        Ok(())
    }

    /// Both windows share one instant, one account roster and one telemetry snapshot.
    pub fn build_clients_report(
        telemetry: Option<&Self>,
        metadata: &[AccountMeta],
        user: Option<&str>,
        all: bool,
        scope_node: &str,
        stats: &TrafficStatsSettings,
        now: DateTime<Utc>,
    ) -> Result<ClientsReport, String> {
        let target = user
            .map(|name| {
                metadata
                    .iter()
                    .find(|a| a.username == name)
                    .ok_or_else(|| format!("account not found: {name}"))
            })
            .transpose()?;
        // Target resolution and source membership include disabled users only in single-user mode.
        let mut active = HashMap::new();
        let mut accounts = HashMap::new();
        for a in metadata
            .iter()
            .filter(|a| target.map_or(a.enabled, |t| t.id == a.id))
        {
            active.insert(a.id, a.username.clone());
            accounts.insert(
                a.id,
                AccountClientsSummary {
                    username: a.username.clone(),
                    enabled: a.enabled,
                    ..Default::default()
                },
            );
        }
        let today = local_date(now, &stats.timezone)?;
        let window_start = format_utc_rfc3339(client_retention_cutoff(now));
        let window_end = format_utc_rfc3339(now);
        let read_sources = |db: Option<&Self>| {
            Self::build_sources_report(
                db,
                &active,
                target.map(|a| (a.id, a.username.clone())),
                scope_node,
                &stats.timezone,
                today,
                stats.enabled,
            )
        };
        let (telemetry_present, sources) = match telemetry {
            Some(t) => t.read_snapshot(|t| {
                let present = t.has_table("account_clients")?;
                if present && !accounts.is_empty() {
                    t.read_clients(
                        &window_start,
                        &window_end,
                        target.map(|a| a.id),
                        &mut accounts,
                    )
                    .map_err(|e| format!("read account clients: {e}"))?;
                }
                Ok((present, read_sources(Some(t))?))
            })?,
            None => (false, read_sources(None)?),
        };
        let counts: HashMap<_, _> = sources.users.iter().map(|u| (&u.username, u)).collect();
        let mut coverage = ClientsCoverage {
            enabled_accounts: accounts.len(),
            ..Default::default()
        };
        let mut distribution = ClientsDistribution::default();
        let mut accounts: Vec<_> = accounts.into_values().collect();
        for a in &mut accounts {
            if let Some(source) = counts.get(&a.username) {
                a.distinct_source_ips = source.distinct_source_ips;
                a.distinct_prefixes = source.distinct_prefixes;
            }
            a.clients.sort_by(|a, b| {
                b.last_seen_at
                    .cmp(&a.last_seen_at)
                    .then_with(|| a.client_key.cmp(&b.client_key))
            });
            a.latest_seen_at = a.clients.first().map(|c| c.last_seen_at.clone());
            if a.latest_seen_at.is_some() {
                coverage.observed_accounts += 1;
                if target.is_none() {
                    distribution.count_account(&a.clients);
                }
            } else if a.distinct_source_ips > 0 {
                coverage.dataplane_only_accounts += 1;
            } else {
                coverage.idle_accounts += 1;
            }
        }
        if !all && target.is_none() {
            accounts.retain(|a| a.latest_seen_at.is_some() || a.distinct_source_ips > 0);
        }
        accounts.sort_by(|a, b| a.sort_key().cmp(&b.sort_key()));
        let status = if !telemetry_present {
            ClientsStatus::NoTelemetry
        } else if coverage.observed_accounts == 0 {
            ClientsStatus::NoRecords
        } else {
            ClientsStatus::Ok
        };
        Ok(ClientsReport {
            schema_version: CLIENTS_SCHEMA_VERSION,
            status,
            sources_status: sources.status,
            client_scope: "portal_wide_control_plane",
            client_window_start: window_start,
            client_window_end: window_end,
            client_retention_days: CLIENT_RETENTION_DAYS,
            source_scope: "portal_node_dataplane",
            scope_node: sources.scope_node.clone(),
            timezone: sources.timezone.clone(),
            source_window_start: sources.window_start.clone(),
            source_window_end: sources.window_end.clone(),
            source_retention_days: sources.retention_days,
            traffic_stats_enabled: stats.enabled,
            telemetry_present,
            redacted: false,
            all,
            user: user.map(str::to_owned),
            user_enabled: target.map(|a| a.enabled),
            coverage: target.is_none().then_some(coverage),
            distribution: target.is_none().then_some(distribution),
            accounts,
            sources: target.map(|_| sources),
        })
    }
}

#[test]
fn record_drops_on_contention_and_drains_cleanly() {
    let observer = ClientObserver::new();
    let now = Utc::now();
    let obs = ClientObservation {
        account_id: 1,
        client_key: ClientKey::MobileUnknown,
        client_version: None,
        core_version: None,
        first_seen_at: now,
        last_seen_at: now,
        last_subscription_at: Some(now),
    };
    let guard = observer.0.pending.lock().unwrap();
    observer.record(obs.clone());
    drop(guard);
    assert_eq!(observer.take_all(), (vec![], 1));
    observer.record(obs.clone());
    assert_eq!(observer.take_all(), (vec![obs], 0));
}
