use super::build_version;
use chrono::Utc;
use sbm::collector::{CollectorConfig, TelemetryWriterConfig, run_telemetry_service};
use sbm::config::{HttpsMode, ServerSettings};
use sbm::server::{
    AppState, ReadOnlyStorePool, ReadOnlyTelemetryPool, build_health_router, build_public_router,
    build_router,
};
use sbm::store::Store;
use sbm::telemetry::{ClientObserver, telemetry_db_path};
use sbm::tls::{
    TlsRuntime, acme_cert_is_usable, acme_directory_url, bind_dual_stack, resolve_acme_targets,
    run_acme_manager, run_manual_cert_watcher, serve_http_redirect, serve_https,
};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::watch;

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

    // Zero RW opens of `sbm.db` on normal restarts; cold bootstrap or missing node bundles
    // briefly open RW, seed missing secrets, and close before opening read-only pools.
    let node_secrets = Store::load_or_bootstrap_serve_secrets(&settings.database_path, &settings)?;
    let portal_api_secret = node_secrets
        .get(settings.portal_node_id())
        .map(|s| s.connection_api.expose_secret().clone())
        .unwrap_or_default();
    let readers = ReadOnlyStorePool::open(&settings.database_path, 4)?;
    let telemetry = ReadOnlyTelemetryPool::open_telemetry(&settings.database_path, 4)?;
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
    let observer = ClientObserver::new();
    let app_state = AppState {
        client_observer: Some(observer.clone()),
        settings: Arc::clone(&settings),
        readers,
        telemetry,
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

        // Fault-isolated single-writer telemetry service: always owns lock self-healing and
        // date-TTL pruning for existing `telemetry.db`, even when gRPC collection is disabled
        // (`--no-collector` or `traffic_stats.enabled = false`).
        let collector_cfg = (!no_collector && settings.traffic_stats.enabled).then(|| {
            let node = settings.portal_node();
            CollectorConfig {
                node_id: settings.portal_node_id().to_string(),
                listen_addr: node.connection_api_listen.clone(),
                secret: portal_api_secret,
                timezone: settings.traffic_stats.timezone.clone(),
                record_domains: settings.traffic_stats.record_domains,
            }
        });
        let mut writer_cfg = TelemetryWriterConfig::new(
            telemetry_db_path(&settings.database_path),
            settings.traffic_stats.timezone.clone(),
        );
        writer_cfg.credentials_path = Some(settings.database_path.clone());
        writer_cfg.client_observer = Some(observer);
        let telemetry_handle = Some(tokio::spawn(run_telemetry_service(
            collector_cfg,
            writer_cfg,
            shutdown_rx.clone(),
        )));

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
        if let Some(handle) = telemetry_handle
            && let Err(err) = handle.await
        {
            eprintln!("sbm telemetry task exited abnormally: {err}");
        }
        for handle in bg_handles {
            let _ = handle.await;
        }
        serve_result.map_err(|err| format!("axum serve error: {err}"))
    })
}
