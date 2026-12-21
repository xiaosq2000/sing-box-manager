use chrono::Utc;
use clap::Subcommand;
use sbm::config::{HttpsMode, ServerSettings};
use sbm::sync::request_node_sync;
use sbm::tls::{
    AcmeEnsureOptions, RENEWAL_WINDOW_DAYS, TlsRuntime, acme_cert_needs_renewal,
    acme_directory_url, bind_dual_stack, ensure_target_certificate, inspect_cert_expiry,
    resolve_acme_targets, serve_http_redirect, serve_https,
};
use sbm_ui::Ui;
use std::sync::Arc;
use tokio::sync::watch;

#[derive(Subcommand)]
pub(super) enum TlsAction {
    /// Inspect managed TLS certificates on disk and their remaining validity.
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Ensure valid ACME certificates exist on disk (no-op if >30 days remain unless `--force`).
    Ensure {
        /// Use Let's Encrypt staging directory instead of production.
        #[arg(long)]
        staging: bool,
        /// Force immediate re-issuance even if the existing certificate is still valid.
        #[arg(long)]
        force: bool,
    },
}

pub(super) fn run_tls_command(
    settings: &ServerSettings,
    action: TlsAction,
    ui: &Ui,
) -> Result<(), String> {
    match action {
        TlsAction::Status { json } => {
            let now = Utc::now();
            let targets = resolve_acme_targets(settings);
            let mut entries = Vec::new();
            for t in &targets {
                let inspection = inspect_cert_expiry(&t.cert_path, &t.key_path);
                let (state, not_after, days_left, error) = match inspection {
                    Ok(na) => {
                        let days = (na - now).num_days();
                        let st = if days <= 0 {
                            "expired"
                        } else if days <= RENEWAL_WINDOW_DAYS {
                            "expiring"
                        } else {
                            "valid"
                        };
                        (st.to_string(), Some(na.to_rfc3339()), Some(days), None)
                    }
                    Err(err) => ("missing".to_string(), None, None, Some(err)),
                };
                entries.push(serde_json::json!({
                    "domain": t.domain,
                    "cert_path": t.cert_path,
                    "key_path": t.key_path,
                    "status": state,
                    "not_after": not_after,
                    "days_remaining": days_left,
                    "error": error,
                }));
            }
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "mode": settings.portal.https.mode.as_str(),
                        "staging": settings.portal.https.staging,
                        "targets": entries,
                    }))
                    .map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "{}",
                    ui.kv("HTTPS Mode", settings.portal.https.mode.as_str(), 14)
                );
                let rows: Vec<Vec<String>> = entries
                    .iter()
                    .map(|e| {
                        vec![
                            e["domain"].as_str().unwrap_or("-").to_string(),
                            e["status"].as_str().unwrap_or("-").to_string(),
                            e["not_after"].as_str().unwrap_or("-").to_string(),
                            e["days_remaining"]
                                .as_i64()
                                .map(|d| format!("{d}d"))
                                .unwrap_or_else(|| "-".to_string()),
                        ]
                    })
                    .collect();
                println!(
                    "{}",
                    ui.table(&["Domain", "Status", "Expires (UTC)", "Left"], &rows)
                );
            }
            Ok(())
        }
        TlsAction::Ensure { staging, force } => {
            if settings.portal.https.mode != HttpsMode::Acme {
                return Err(format!(
                    "sbm tls ensure requires portal.https.mode: acme (got {})",
                    settings.portal.https.mode.as_str()
                ));
            }
            let targets = resolve_acme_targets(settings);
            let dir_url = acme_directory_url(staging || settings.portal.https.staging);
            let now = Utc::now();
            if !force
                && targets.iter().all(|t| {
                    !acme_cert_needs_renewal(&t.cert_path, &t.key_path, dir_url, &t.domain, now)
                })
            {
                println!(
                    "{}",
                    ui.ok("all managed TLS certificates are valid (>30 days remaining)")
                );
                return Ok(());
            }

            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .map_err(|err| format!("build tokio runtime: {err}"))?;

            rt.block_on(async move {
                let tls_runtime = TlsRuntime::new(HttpsMode::Acme);
                let https_listener = bind_dual_stack(settings.portal.https.https_port).map_err(
                    |err| {
                        format!(
                            "{err} (if sbm.service is running, stop it first or let sbm.service handle automatic renewal)"
                        )
                    },
                )?;
                let http_listener = if settings.portal.https.http_port > 0 {
                    Some(bind_dual_stack(settings.portal.https.http_port).map_err(|err| {
                        format!(
                            "{err} (if sbm.service is running, stop it first or let sbm.service handle automatic renewal)"
                        )
                    })?)
                } else {
                    None
                };
                let (shutdown_tx, shutdown_rx) = watch::channel(false);
                let mut handles = Vec::new();

                let resolver = Arc::clone(&tls_runtime.resolver);
                let rx_https = shutdown_rx.clone();
                handles.push(tokio::spawn(async move {
                    let _ =
                        serve_https(https_listener, resolver, axum::Router::new(), rx_https).await;
                }));
                let http_available = http_listener.is_some();
                if let Some(listener) = http_listener {
                    let challenges = Arc::clone(&tls_runtime.http_challenges);
                    let canonical_origin = settings.canonical_public_origin();
                    let rx_http = shutdown_rx.clone();
                    handles.push(tokio::spawn(async move {
                        let _ =
                            serve_http_redirect(listener, challenges, canonical_origin, rx_http)
                                .await;
                    }));
                }

                let account_file = settings.tls_storage_dir().join("acme-account.json");
                let mut any_renewed = false;
                let mut result = Ok(());
                for target in &targets {
                    let ensure_opts = AcmeEnsureOptions {
                        directory_url: dir_url,
                        email: settings.portal.https.email.as_deref(),
                        challenge_mode: settings.portal.https.challenge,
                        alpn_available: true,
                        http_available,
                        account_file: &account_file,
                        custom_ca_roots: &[],
                        force,
                    };
                    match ensure_target_certificate(target, &ensure_opts, &tls_runtime).await {
                        Ok(renewed) => {
                            if renewed {
                                any_renewed = true;
                            }
                        }
                        Err(err) => {
                            result = Err(err);
                            break;
                        }
                    }
                }

                let _ = shutdown_tx.send(true);
                for h in handles {
                    let _ = h.await;
                }
                result?;

                if any_renewed {
                    let _ = request_node_sync(&settings.sync_trigger_path);
                    println!("{}", ui.ok("TLS certificate(s) issued and installed"));
                } else {
                    println!("{}", ui.ok("TLS certificate(s) already up to date"));
                }
                Ok(())
            })
        }
    }
}
