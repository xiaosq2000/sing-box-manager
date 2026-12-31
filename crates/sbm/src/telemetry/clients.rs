use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Duration as ChronoDuration, Utc};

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
