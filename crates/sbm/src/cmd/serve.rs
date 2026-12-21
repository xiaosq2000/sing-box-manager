use super::build_version;
use chrono::Utc;
use sbm::collector::{CollectorConfig, run_collector_loop};
use sbm::config::{HttpsMode, ServerSettings};
use sbm::server::{AppState, build_health_router, build_public_router, build_router};
use sbm::store::Store;
use sbm::tls::{
    TlsRuntime, acme_cert_is_usable, acme_directory_url, bind_dual_stack, resolve_acme_targets,
    run_acme_manager, run_manual_cert_watcher, serve_http_redirect, serve_https,
};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::watch;

struct StopOnExit(watch::Sender<bool>);

impl Drop for StopOnExit {
    fn drop(&mut self) {
        let _ = self.0.send(true);
    }
}

#[cfg(test)]
#[tokio::test]
async fn collector_unwind_notifies_serve() {
    let (tx, mut rx) = watch::channel(false);
    let guard = StopOnExit(tx.clone());
    let task = tokio::spawn(async move {
        let _guard = guard;
        panic!("simulated collector panic");
    });
    assert!(task.await.unwrap_err().is_panic());
    assert!(rx.has_changed().unwrap());
    assert!(*rx.borrow_and_update());
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

fn parse_loopback_bind_addr(host: &str, port: u16) -> Result<SocketAddr, String> {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    let ip: IpAddr = if trimmed.eq_ignore_ascii_case("localhost") {
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    } else {
        trimmed
            .parse::<IpAddr>()
            .map_err(|err| format!("invalid bind host '{host}': {err}"))?
    };
    if !ip.is_loopback() {
        return Err(format!(
            "refusing to bind loopback health listener on non-loopback address {ip}:{port}"
        ));
    }
    Ok(SocketAddr::new(ip, port))
}

pub(super) fn run_serve(
    settings: ServerSettings,
    host_override: Option<String>,
    port_override: Option<u16>,
    no_collector: bool,
) -> Result<(), String> {
    let bind_host = host_override.unwrap_or_else(|| settings.portal.health_host.clone());
    let bind_port = port_override.unwrap_or(settings.portal.health_port);
    let health_addr = parse_loopback_bind_addr(&bind_host, bind_port)?;

    let mut raw_store = Store::open(&settings.database_path)?;
    let node_secrets = raw_store.ensure_all_nodes_secrets(&settings)?;
    let portal_api_secret = node_secrets
        .get(settings.portal_node_id())
        .map(|s| s.connection_api.expose_secret().clone())
        .unwrap_or_default();
    let collector = (!no_collector && settings.traffic_stats.enabled).then_some(raw_store);
    let readers = sbm::server::ReadOnlyStorePool::open(&settings.database_path, 4)?;
    let tls_mode = settings.portal.https.mode;
    let tls_runtime = TlsRuntime::new(tls_mode);
    let (portal_cert_path, portal_key_path) = settings.portal_tls_paths();

    match tls_mode {
        HttpsMode::Manual => {
            let not_after =
                tls_runtime.load_live_from_disk(&portal_cert_path, &portal_key_path, true)?;
            eprintln!(
                "sbm tls: loaded manual certificate {} (valid until {})",
                portal_cert_path.display(),
                not_after.to_rfc3339()
            );
        }
        HttpsMode::Acme => {
            let dir_url = acme_directory_url(settings.portal.https.staging);
            let now = Utc::now();
            let targets = resolve_acme_targets(&settings);
            let all_usable = targets
                .iter()
                .all(|t| acme_cert_is_usable(&t.cert_path, &t.key_path, dir_url, &t.domain, now));
            if acme_cert_is_usable(
                &portal_cert_path,
                &portal_key_path,
                dir_url,
                &settings.portal.host,
                now,
            ) && let Ok(not_after) =
                tls_runtime.load_live_from_disk(&portal_cert_path, &portal_key_path, all_usable)
            {
                eprintln!(
                    "sbm tls: preloaded cached certificate for {} (valid until {})",
                    settings.portal.host,
                    not_after.to_rfc3339()
                );
            }
        }
        HttpsMode::Off => {}
    }

    let settings = Arc::new(settings);
    let app_state = AppState {
        settings: Arc::clone(&settings),
        readers,
        tls: Some(tls_runtime.clone()),
    };

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|err| format!("build tokio runtime: {err}"))?;

    rt.block_on(async move {
        let health_listener = TcpListener::bind(health_addr)
            .await
            .map_err(|err| format!("bind health listener {health_addr}: {err}"))?;
        let https_listener = if tls_mode != HttpsMode::Off {
            Some(bind_dual_stack(settings.portal.https.https_port)?)
        } else {
            None
        };
        let http_listener = if tls_mode != HttpsMode::Off && settings.portal.https.http_port > 0 {
            Some(bind_dual_stack(settings.portal.https.http_port)?)
        } else {
            None
        };

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut bg_handles = Vec::new();

        let collector_handle = if let Some(store) = collector {
            let node = settings.portal_node();
            let cfg = CollectorConfig {
                node_id: settings.portal_node_id().to_string(),
                listen_addr: node.connection_api_listen.clone(),
                secret: portal_api_secret,
                timezone: settings.traffic_stats.timezone.clone(),
                record_domains: settings.traffic_stats.record_domains,
            };
            let rx = shutdown_rx.clone();
            let path = settings.database_path.clone();
            let stop = StopOnExit(shutdown_tx.clone());
            Some(tokio::spawn(async move {
                let _stop = stop;
                run_collector_loop(cfg, store, path, rx).await
            }))
        } else {
            None
        };

        let alpn_available = https_listener.is_some();
        let http_available = http_listener.is_some();

        if let Some(listener) = https_listener {
            let resolver = Arc::clone(&tls_runtime.resolver);
            let public_app = build_public_router(app_state.clone());
            let rx = shutdown_rx.clone();
            let port = settings.portal.https.https_port;
            eprintln!(
                "sbm {} serving read-only HTTPS on [::]:{port} (mode={})",
                build_version(),
                tls_mode.as_str()
            );
            bg_handles.push(tokio::spawn(async move {
                if let Err(err) = serve_https(listener, resolver, public_app, rx).await {
                    eprintln!("sbm https server error: {err}");
                }
            }));
        }

        if let Some(listener) = http_listener {
            let challenges = Arc::clone(&tls_runtime.http_challenges);
            let canonical_origin = settings.canonical_public_origin();
            let http_port = settings.portal.https.http_port;
            let rx = shutdown_rx.clone();
            eprintln!(
                "sbm {} serving HTTP-01 + HTTPS redirect on [::]:{http_port}",
                build_version()
            );
            bg_handles.push(tokio::spawn(async move {
                if let Err(err) =
                    serve_http_redirect(listener, challenges, canonical_origin, rx).await
                {
                    eprintln!("sbm http redirect error: {err}");
                }
            }));
        }

        match tls_mode {
            HttpsMode::Acme => {
                let dir_url = acme_directory_url(settings.portal.https.staging).to_string();
                bg_handles.push(tokio::spawn(run_acme_manager(
                    Arc::clone(&settings),
                    tls_runtime.clone(),
                    dir_url,
                    alpn_available,
                    http_available,
                    Vec::new(),
                    shutdown_rx.clone(),
                )));
            }
            HttpsMode::Manual => {
                bg_handles.push(tokio::spawn(run_manual_cert_watcher(
                    portal_cert_path,
                    portal_key_path,
                    tls_runtime.clone(),
                    shutdown_rx.clone(),
                )));
            }
            HttpsMode::Off => {}
        }

        let loopback_app = if tls_mode == HttpsMode::Off {
            eprintln!(
                "sbm {} serving read-only HTTP (TLS off) on http://{health_addr}",
                build_version()
            );
            build_router(app_state)
        } else {
            eprintln!(
                "sbm {} serving loopback /health/ on http://{health_addr}/health/",
                build_version()
            );
            build_health_router(app_state)
        };

        let signal = shutdown_tx.clone();
        let mut stop = shutdown_rx;
        let serve_result = axum::serve(health_listener, loopback_app)
            .with_graceful_shutdown(async move {
                tokio::select! {
                    _ = wait_for_shutdown_signal() => { let _ = signal.send(true); }
                    _ = stop.changed() => {}
                }
            })
            .await;

        let _ = shutdown_tx.send(true);
        if let Some(handle) = collector_handle {
            handle.await.map_err(|e| format!("collector task: {e}"))??;
        }
        for handle in bg_handles {
            let _ = handle.await;
        }
        serve_result.map_err(|err| format!("axum serve error: {err}"))
    })
}
