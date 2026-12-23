use sbm::collector::{ConnectionStream, LiveTracker};
use sbm::config::ServerSettings;
use sbm::proto::DEFAULT_STREAM_INTERVAL_NS;
use sbm::store::Store;
use sbm_ui::{Ui, format_bytes};

pub(super) fn run_live_command(
    settings: &ServerSettings,
    user_filter: Option<String>,
    once: bool,
    json: bool,
    redact: bool,
    ui: &Ui,
) -> Result<(), String> {
    let store = Store::open_read_only(&settings.database_path)?;
    let filter = user_filter
        .as_deref()
        .map(|name| {
            store
                .get_account(name)?
                .map(|a| a.id)
                .ok_or_else(|| format!("account not found: {name}"))
        })
        .transpose()?;
    let api_secret = {
        store
            .get_node_secrets(settings.portal_node_id())?
            .ok_or_else(|| {
                format!(
                    "missing node_secrets for {}; run sbm serve or sbm sync first",
                    settings.portal_node_id()
                )
            })?
            .connection_api
    };

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|err| format!("build tokio runtime: {err}"))?;

    rt.block_on(async move {
        let node = settings.portal_node();
        let mut stream = ConnectionStream::connect(
            &node.connection_api_listen,
            api_secret.expose_secret(),
            DEFAULT_STREAM_INTERVAL_NS,
        )
        .await?;

        let mut live = LiveTracker::new();

        while let Some(frame) = stream.next_frame().await? {
            live.apply_frame(&frame);
            // Apply typed redaction BEFORE branching into JSON or table rendering so
            // both `source_ip` and bare-IP `destination` are masked consistently.
            let mut conns = live.live_connections(&store.account_names()?, filter);
            if redact {
                for conn in &mut conns {
                    *conn = conn.redacted();
                }
            }
            if json {
                println!(
                    "{}",
                    serde_json::to_string(&conns).map_err(|e| e.to_string())?
                );
            } else {
                let rows: Vec<Vec<String>> = conns
                    .iter()
                    .map(|c| {
                        vec![
                            c.username.clone(),
                            c.protocol.clone(),
                            c.source_ip.as_deref().unwrap_or("-").to_string(),
                            if c.domain.is_empty() {
                                c.destination.clone()
                            } else {
                                c.domain.clone()
                            },
                            format_bytes(c.upload_bytes),
                            format_bytes(c.download_bytes),
                        ]
                    })
                    .collect();
                println!(
                    "{}",
                    ui.table(&["User", "Proto", "Source", "Target", "Up", "Down"], &rows)
                );
            }
            if once {
                break;
            }
        }
        Ok(())
    })
}
