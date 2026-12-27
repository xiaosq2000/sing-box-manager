use super::*;
use sbm_model::{ClientManifest, MANIFEST_VERSION, ManifestArtifact};
use std::sync::Mutex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{Instant, sleep, timeout};

const TOKEN: &str = "Gs7Ne0JyRFlItsrdAAky8w";
const PATH: &str = "rules/geosite-cn.srs";
const HEAD: &str = "HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\n";
const PAYLOAD: &[u8] = b"abcdefgh";

fn catalog(path: &str) -> ArtifactCatalog {
    ArtifactCatalog::from_verified(ClientManifest {
        version: MANIFEST_VERSION,
        build_id: "fixture".into(),
        sbc_version: "1.0.0".into(),
        sing_box_version: "1.14.3".into(),
        minimum_sing_box_version: "1.14.0".into(),
        artifacts: vec![ManifestArtifact {
            kind: ArtifactKind::RuleSet,
            platform: None,
            tag: Some("GeoSite-CN".into()),
            path: path.into(),
            size: PAYLOAD.len() as u64,
            sha256: sbm_crypto::sha256_hex(PAYLOAD),
        }],
    })
    .unwrap()
}

fn observed() -> (PortalClient, Arc<Mutex<Vec<TransferEvent>>>) {
    let events = Arc::new(Mutex::new(Vec::new()));
    let log = events.clone();
    (
        PortalClient {
            progress: Some(Arc::new(move |event| log.lock().unwrap().push(event))),
            ..Default::default()
        },
        events,
    )
}

// Each response gets a new connection. A missing tail simulates a peer that
// will not send any more data until the client closes the connection.
async fn serve(responses: Vec<(String, Option<&'static [u8]>)>) -> SubscriptionLink {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        for (prefix, tail) in responses {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0; 4096];
            let _ = socket.read(&mut buf).await.unwrap();
            socket.write_all(prefix.as_bytes()).await.unwrap();
            if let Some(tail) = tail {
                for byte in tail {
                    sleep(Duration::from_millis(50)).await;
                    if socket.write_u8(*byte).await.is_err() {
                        break;
                    }
                }
            } else {
                let _ = socket.read_to_end(&mut Vec::new()).await;
            }
        }
    });
    SubscriptionLink::parse(&format!("http://{addr}/sub/{TOKEN}")).unwrap()
}

#[tokio::test]
async fn untrusted_ca_rejects_artifact_without_retry() {
    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
    use rustls::pki_types::PrivatePkcs8KeyDer;

    let mut ca = CertificateParams::default();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let issuer = Issuer::new(ca, KeyPair::generate().unwrap());
    let key = KeyPair::generate().unwrap();
    let cert = CertificateParams::new(vec!["127.0.0.1".into()])
        .unwrap()
        .signed_by(&key, &issuer)
        .unwrap();
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let link = SubscriptionLink::parse(&format!("https://{addr}/sub/{TOKEN}")).unwrap();
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        assert!(acceptor.accept(tcp).await.is_err());
    });
    let (mut client, events) = observed();
    client.artifact_retries = 2;
    let error = client
        .download_verified_artifact(&link, &catalog(PATH), PATH)
        .await
        .unwrap_err();
    assert!(error.contains("UnknownIssuer"), "{error}");
    server.await.unwrap();
    assert!(matches!(
        events.lock().unwrap().as_slice(),
        [TransferEvent::Started { .. }]
    ));
}

#[tokio::test]
async fn slow_stream_outlives_header_and_idle_budgets() {
    let link = serve(vec![(HEAD.into(), Some(PAYLOAD))]).await;
    let (mut client, events) = observed();
    client.timeout = Duration::from_millis(200);
    client.stall_timeout = Duration::from_millis(200);
    client.artifact_retries = 0;
    let bytes = client
        .download_verified_artifact(&link, &catalog(PATH), PATH)
        .await
        .unwrap();
    assert_eq!(bytes, PAYLOAD);
    let events = events.lock().unwrap();
    assert!(matches!(
        events.first(),
        Some(TransferEvent::Started {
            total_bytes: Some(8),
            ..
        })
    ));
    assert_eq!(events.last(), Some(&TransferEvent::Completed));
    let mut last = 0;
    for event in &events[1..events.len() - 1] {
        let TransferEvent::Bytes {
            bytes_received,
            total_bytes: Some(8),
        } = event
        else {
            panic!("{event:?}")
        };
        assert!(*bytes_received > last);
        last = *bytes_received;
    }
    assert_eq!(last, 8);
    assert!(events.len() > 3);
}

#[tokio::test]
async fn stalled_and_overall_deadlines_are_distinct_and_redacted() {
    for (overall, phase) in [
        (false, "download stalled"),
        (true, "download exceeded time limit"),
    ] {
        let link = serve(vec![(format!("{HEAD}ab"), None)]).await;
        let mut client = PortalClient {
            artifact_retries: 0,
            ..Default::default()
        };
        let budget = Duration::from_millis(150);
        if overall {
            client.artifact_timeout = budget;
        } else {
            client.stall_timeout = budget;
        }
        let start = Instant::now();
        let err = client
            .download_verified_artifact(&link, &catalog(PATH), PATH)
            .await
            .unwrap_err();
        assert!(start.elapsed() >= budget && start.elapsed() < Duration::from_secs(2));
        assert!(
            err.contains(PATH) && err.contains(phase) && !err.contains(TOKEN),
            "{err}"
        );
    }
}

#[tokio::test]
async fn truncated_body_restarts_from_zero_and_verifies_only_the_new_response() {
    let link = serve(vec![
        (format!("{HEAD}bad"), Some(b"")),
        (format!("{HEAD}abcdefgh"), Some(b"")),
    ])
    .await;
    let (client, events) = observed();
    let path = format!("rules/{TOKEN}.srs");
    let bytes = client
        .download_verified_artifact(&link, &catalog(&path), &path)
        .await
        .unwrap();
    assert_eq!(bytes, PAYLOAD);
    let events = events.lock().unwrap();
    assert!(!format!("{events:?}").contains(TOKEN));
    assert!(events.iter().any(|e| matches!(
        e,
        TransferEvent::Retry {
            attempt: 2,
            max_attempts: 3,
            ..
        }
    )));
    assert_eq!(
        events
            .iter()
            .filter(|e| matches!(e, TransferEvent::Started { .. }))
            .count(),
        2
    );
    assert_eq!(events.last(), Some(&TransferEvent::Completed));
}

#[tokio::test]
async fn a_retry_still_rejects_a_complete_bad_digest() {
    let link = serve(vec![
        (format!("{HEAD}ab"), Some(b"")),
        (format!("{HEAD}tampered"), Some(b"")),
        (format!("{HEAD}abcdefgh"), Some(b"")),
    ])
    .await;
    let (client, events) = observed();
    let err = client
        .download_verified_artifact(&link, &catalog(PATH), PATH)
        .await
        .unwrap_err();
    assert!(err.contains("signed manifest"));
    let events = events.lock().unwrap();
    assert_eq!(
        events
            .iter()
            .filter(|e| matches!(e, TransferEvent::Retry { .. }))
            .count(),
        1
    );
    assert!(!events.contains(&TransferEvent::Completed));
}

#[tokio::test]
async fn completed_tamper_oversize_and_http_rejections_never_retry() {
    for (response, reason) in [
        (format!("{HEAD}tampered"), "signed manifest"),
        (
            "HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nabcdefghi".into(),
            "maximum allowed size",
        ),
        (
            "HTTP/1.1 403 Forbidden\r\nContent-Length: 8\r\n\r\n".into(),
            "HTTP 403",
        ),
    ] {
        let link = serve(vec![(response, Some(b""))]).await;
        let (client, events) = observed();
        let err = client
            .download_verified_artifact(&link, &catalog(PATH), PATH)
            .await
            .unwrap_err();
        assert!(err.contains(PATH) && err.contains(reason), "{err}");
        assert!(
            !events
                .lock()
                .unwrap()
                .iter()
                .any(|e| matches!(e, TransferEvent::Retry { .. } | TransferEvent::Completed))
        );
    }
}

#[tokio::test]
async fn quota_rejects_wrong_version_and_echoed_credentials() {
    for (version, timezone, expected) in [
        (99, "UTC", "unsupported quota version"),
        (1, TOKEN, "refusing to cache"),
    ] {
        let body = serde_json::json!({
            "version": version, "observed_at": "2026-01-01T00:00:00Z", "timezone": timezone,
        })
        .to_string();
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let link = serve(vec![(response, Some(b""))]).await;
        let err = PortalClient::default()
            .fetch_quota(&link)
            .await
            .result
            .unwrap_err();
        assert!(err.contains(expected) && !err.contains(TOKEN));
    }
}

#[tokio::test]
async fn metadata_timeout_names_resource_and_phase() {
    let client = PortalClient {
        timeout: Duration::from_millis(150),
        ..Default::default()
    };
    let link = serve(vec![(String::new(), None)]).await;
    let err = client.fetch_usage(&link).await.result.unwrap_err();
    assert_eq!(err, "usage: response headers timed out");
    let link = serve(vec![(String::new(), None)]).await;
    let https = SubscriptionLink::parse(&link.base_url().replacen("http:", "https:", 1)).unwrap();
    let err = client
        .fetch_subscription(&https, None, "1.0.0")
        .await
        .unwrap_err();
    assert_eq!(err, "subscription: TLS handshake timed out");
    let link = serve(vec![(HEAD.into(), Some(PAYLOAD))]).await;
    let err = client.fetch_catalog(&link, &[]).await.unwrap_err();
    assert_eq!(err, "manifest.json: response body timed out");
}

#[tokio::test]
async fn staggered_race_skips_a_blackholed_family() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let local = listener.local_addr().unwrap();
    let dead = "[2001:db8::1]:443".parse().unwrap();
    let attempts = Arc::new(Mutex::new(Vec::new()));
    let start = Instant::now();
    let race = transport::race([dead, dead, local].into_iter(), |addr| {
        attempts.lock().unwrap().push(addr);
        async move {
            if addr == dead {
                std::future::pending().await
            } else {
                TcpStream::connect(addr).await
            }
        }
    });
    let socket = timeout(Duration::from_secs(2), race)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(socket.peer_addr().unwrap(), local);
    assert!(start.elapsed() >= Duration::from_millis(200));
    assert_eq!(*attempts.lock().unwrap(), [dead, local]);
}
