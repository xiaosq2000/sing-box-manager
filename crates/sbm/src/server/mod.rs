//! Strictly `GET`-only, 100% read-only HTTP server (`sbm serve` via `axum`).
//!
//! Security invariants:
//! - Zero HTTP write routes (`POST`/`PUT`/`PATCH`/`DELETE`), zero `/admin/`, zero login/CSRF.
//! - `Host` header validated against `portal.allowed_hosts` + canonical `portal.host`.
//! - Portal links, QR codes, and install commands always use canonical `https://<portal.host>`.
//! - Constant-time subscription token lookup across enabled accounts (without N+1 credential reads).
//! - `Cache-Control: private, no-store` and `Referrer-Policy: no-referrer` on all `/sub/*` routes.
//! - Manifest-allowlisted `/sub/{token}/files/{*path}` streamed asynchronously with path traversal prevention.

use std::path::Path;
use std::sync::{Arc, Mutex};

use axum::http::{HeaderMap, StatusCode, header};
use chrono::Utc;

use crate::config::ServerSettings;
use crate::store::{AccountWithCredentials, Store};
use crate::telemetry::{
    ClientObservation, ClientObserver, ClientRouteKind, TelemetryStore, classify_client_request,
    telemetry_db_path,
};
use crate::tls::TlsRuntime;

mod envelope;
mod files;
mod quota_view;
mod routes;

pub use routes::{build_health_router, build_public_router, build_router};

#[cfg(test)]
use routes::{health, subscription, subscription_page, subscription_usage};
#[cfg(test)]
use {
    crate::time::local_date,
    axum::extract::{Path as AxumPath, Query, State},
    axum::response::Response,
    sbm_model::{Envelope, Protocol, Secret},
    serde_json::json,
    std::{collections::HashMap, fs, path::PathBuf},
};

#[cfg(test)]
mod tests;

type PoolOpener<T> = Arc<dyn Fn() -> Result<Option<T>, String> + Send + Sync>;

/// Only the idle list is locked. Wait for capacity asynchronously, then move
/// one connection and its permit into the blocking job (even on cancellation).
pub struct ReadOnlyPool<T> {
    idle: Arc<Mutex<Vec<T>>>,
    permits: Arc<tokio::sync::Semaphore>,
    acquire_timeout: std::time::Duration,
    opener: PoolOpener<T>,
}

impl<T> Clone for ReadOnlyPool<T> {
    fn clone(&self) -> Self {
        Self {
            idle: Arc::clone(&self.idle),
            permits: Arc::clone(&self.permits),
            acquire_timeout: self.acquire_timeout,
            opener: Arc::clone(&self.opener),
        }
    }
}

pub type ReadOnlyStorePool = ReadOnlyPool<Store>;
pub type ReadOnlyTelemetryPool = ReadOnlyPool<TelemetryStore>;

impl ReadOnlyPool<Store> {
    pub fn open(path: &Path, size: usize) -> Result<Self, String> {
        if size == 0 || size > tokio::sync::Semaphore::MAX_PERMITS {
            return Err("invalid SQLite reader count".into());
        }
        let idle = (0..size)
            .map(|_| Store::open_read_only(path))
            .collect::<Result<_, _>>()?;
        let path_buf = path.to_path_buf();
        Ok(Self {
            idle: Arc::new(Mutex::new(idle)),
            permits: Arc::new(tokio::sync::Semaphore::new(size)),
            acquire_timeout: std::time::Duration::from_secs(5),
            opener: Arc::new(move || Store::open_read_only(&path_buf).map(Some)),
        })
    }
}

impl ReadOnlyPool<TelemetryStore> {
    /// Create a lazy, self-healing read-only pool for the sibling `telemetry.db`.
    ///
    /// Never fails startup if `telemetry.db` does not exist yet; connections are opened on demand
    /// and broken handles are discarded so recovery works without restarting `sbm serve`.
    pub fn open_telemetry(database_path: &Path, size: usize) -> Result<Self, String> {
        if size == 0 || size > tokio::sync::Semaphore::MAX_PERMITS {
            return Err("invalid telemetry SQLite reader count".into());
        }
        let tpath = telemetry_db_path(database_path);
        Ok(Self {
            idle: Arc::new(Mutex::new(Vec::with_capacity(size))),
            permits: Arc::new(tokio::sync::Semaphore::new(size)),
            acquire_timeout: std::time::Duration::from_millis(500),
            opener: Arc::new(move || TelemetryStore::open_read_only(&tpath)),
        })
    }
}

impl<T: Send + 'static> ReadOnlyPool<T> {
    async fn read<R: Send + 'static>(
        &self,
        read: impl FnOnce(&T) -> Result<R, String> + Send + 'static,
    ) -> Result<R, String> {
        self.read_optional(read)
            .await?
            .ok_or_else(|| "SQLite database file is absent".to_string())
    }

    async fn read_optional<R: Send + 'static>(
        &self,
        read: impl FnOnce(&T) -> Result<R, String> + Send + 'static,
    ) -> Result<Option<R>, String> {
        let permit =
            tokio::time::timeout(self.acquire_timeout, self.permits.clone().acquire_owned())
                .await
                .map_err(|_| "SQLite read pool overloaded: timed out waiting for a reader")?
                .map_err(|e| e.to_string())?;
        let idle = self.idle.clone();
        let opener = self.opener.clone();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let cached = idle.lock().expect("idle readers").pop();
            let store = match cached {
                Some(s) => s,
                None => match (opener)()? {
                    Some(s) => s,
                    None => return Ok(None),
                },
            };
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| read(&store)));
            match result {
                Ok(Ok(val)) => {
                    idle.lock().expect("idle readers").push(store);
                    Ok(Some(val))
                }
                Ok(Err(err)) => Err(err),
                Err(_) => Err("SQLite reader panicked".into()),
            }
        })
        .await
        .map_err(|e| e.to_string())?
    }
}

/// Shared application state for `sbm serve`.
#[derive(Clone)]
pub struct AppState {
    pub settings: Arc<ServerSettings>,
    pub readers: ReadOnlyStorePool,
    pub telemetry: ReadOnlyTelemetryPool,
    pub client_observer: Option<ClientObserver>,
    pub tls: Option<TlsRuntime>,
}

impl AppState {
    pub(super) fn observe_client(
        &self,
        account_id: i64,
        route: ClientRouteKind,
        headers: &HeaderMap,
    ) {
        let Some(observer) = &self.client_observer else {
            return;
        };
        let client = classify_client_request(
            route,
            headers
                .get(header::USER_AGENT)
                .and_then(|v| v.to_str().ok()),
            headers
                .get("x-sbc-core-version")
                .and_then(|v| v.to_str().ok()),
        );
        let now = Utc::now();
        observer.record(ClientObservation {
            account_id,
            client_key: client.client_key,
            client_version: client.client_version,
            core_version: client.core_version,
            first_seen_at: now,
            last_seen_at: now,
            last_subscription_at: route.is_subscription().then_some(now),
        });
    }

    async fn authenticated<T: Send + 'static>(
        &self,
        token: String,
        read: impl FnOnce(&Store, &ServerSettings, AccountWithCredentials) -> Result<T, String>
        + Send
        + 'static,
    ) -> Result<T, StatusCode> {
        let settings = self.settings.clone();
        self.readers
            .read(move |store| {
                store.read_snapshot(|store| {
                    store
                        .find_account_by_token_with_credentials(&token)?
                        .map(|row| read(store, &settings, row))
                        .transpose()
                })
            })
            .await
            .map_err(|err| {
                eprintln!("sbm subscription snapshot unavailable: {err}");
                StatusCode::SERVICE_UNAVAILABLE
            })?
            .ok_or(StatusCode::NOT_FOUND)
    }
}
