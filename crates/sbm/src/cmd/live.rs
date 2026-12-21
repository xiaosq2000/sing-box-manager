use chrono::Utc;
use sbm::collector::ConnectionStream;
use sbm::config::ServerSettings;
use sbm::proto::DEFAULT_STREAM_INTERVAL_NS;
use sbm::store::Store;
use sbm_ui::{Ui, format_bytes};

pub(super) fn run_live_command(
    settings: &ServerSettings,
    user_filter: Option<String>,
    once: bool,
    json: bool,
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

        let mut agg = sbm::collector::ConnectionAggregator::new(
            settings.portal_node_id().to_string(),
            settings.traffic_stats.timezone.clone(),
            false,
            std::collections::HashMap::new(),
        );

        while let Some(frame) = stream.next_frame().await? {
            agg.apply_frame(&frame, Utc::now());
            let conns = agg.live_connections(&store.account_names()?, filter);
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
                    ui.table(&["User", "Proto", "Target", "Up", "Down"], &rows)
                );
            }
            if once {
                break;
            }
        }
        Ok(())
    })
}
