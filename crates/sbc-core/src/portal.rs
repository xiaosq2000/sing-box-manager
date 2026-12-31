//! Portal client (`Envelope` with `ETag`/304 & `minimum_sbc_version` floor,
//! `Usage`, Ed25519-verified `ClientManifest` downloads).

use std::sync::Arc;
use std::time::Duration;

use rustls::RootCertStore;
use sbm_model::{ArtifactKind, ENVELOPE_VERSION, Envelope, QuotaStatus, Usage};

mod transport;
use transport::{Failure, RawHttpResponse, RequestKind};

pub use crate::model::check_minimum_sbc_version;
use crate::model::{ArtifactCatalog, SubscriptionSnapshot};
use crate::storage::ClientState;
use crate::trust::{SubscriptionLink, verify_artifact_bytes, verify_client_manifest};

const MAX_ENVELOPE_BYTES: usize = 2 * 1024 * 1024;
const MAX_ARTIFACT_BYTES: usize = 200 * 1024 * 1024;

/// A validated subscription and its v1 cache representation. A 304 reuses only
/// the subscription, never a manifest or a local artifact integrity decision.
#[derive(Debug)]
pub struct SubscriptionFetch {
    pub snapshot: SubscriptionSnapshot,
    pub not_modified: bool,
    pub envelope: Envelope,
    pub etag: Option<String>,
}

#[derive(Debug)]
pub enum UsageFetchResult {
    Available(Box<Usage>, chrono::DateTime<chrono::Utc>),
    Disabled,
}

/// Bind the response to the request, not to the state at commit time.
#[derive(Debug)]
pub struct UsageOutcome {
    pub(crate) link_id: String,
    pub(crate) started_at: chrono::DateTime<chrono::Utc>,
    pub result: Result<UsageFetchResult, String>,
}

#[derive(Debug)]
pub enum QuotaFetchResult {
    Available(Box<QuotaStatus>, chrono::DateTime<chrono::Utc>),
    Unsupported,
}

/// Bind the response to the request, not to the state at commit time.
#[derive(Debug)]
pub struct QuotaOutcome {
    pub(crate) link_id: String,
    pub(crate) started_at: chrono::DateTime<chrono::Utc>,
    pub result: Result<QuotaFetchResult, String>,
}

/// Each `Started` resets byte counts. `Completed` follows successful size and SHA-256 checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransferEvent {
    FetchingSubscription,
    FetchingUsage,
    FetchingManifest,
    Started {
        resource: String,
        total_bytes: Option<u64>,
    },
    Bytes {
        bytes_received: u64,
        total_bytes: Option<u64>,
    },
    Retry {
        attempt: usize,
        max_attempts: usize,
        reason: String,
    },
    Completed,
    Verifying,
    Activating,
}

pub type ProgressObserver = Arc<dyn Fn(TransferEvent) + Send + Sync>;

/// Portal HTTP/HTTPS client with optional custom `RootCertStore` for isolated tests.
#[derive(Clone)]
pub struct PortalClient {
    pub roots: Option<Arc<RootCertStore>>,
    pub core_version: Option<String>,
    /// Entire metadata request, or through response headers for artifacts.
    pub timeout: Duration,
    pub stall_timeout: Duration,
    pub artifact_timeout: Duration,
    pub artifact_retries: usize,
    pub progress: Option<ProgressObserver>,
}

impl Default for PortalClient {
    fn default() -> Self {
        Self {
            roots: None,
            core_version: None,
            timeout: Duration::from_secs(30),
            stall_timeout: Duration::from_secs(30),
            artifact_timeout: Duration::from_secs(600),
            artifact_retries: 2,
            progress: None,
        }
    }
}

impl PortalClient {
    pub fn emit(&self, event: TransferEvent) {
        if let Some(observer) = &self.progress {
            observer(event);
        }
    }

    async fn metadata(
        &self,
        link: &SubscriptionLink,
        resource: &str,
        url: &str,
        etag: Option<&str>,
        limit: usize,
        kind: RequestKind,
    ) -> Result<RawHttpResponse, String> {
        self.get_raw(url, etag, limit, kind)
            .await
            .map_err(|err| link.redact(&format!("{resource}: {}", err.message())))
    }

    pub async fn fetch_subscription(
        &self,
        link: &SubscriptionLink,
        committed: Option<&ClientState>,
        running: &str,
    ) -> Result<SubscriptionFetch, String> {
        self.emit(TransferEvent::FetchingSubscription);
        let cached = committed.and_then(|state| {
            if state.envelope_schema_revision != crate::storage::ENVELOPE_CACHE_REVISION
                || state.link_id.as_deref() != Some(&link.link_id())
            {
                return None;
            }
            let etag = state.etag.as_deref()?;
            // Never send a wildcard or a list as the validator for one cached response.
            let opaque = etag
                .strip_prefix("W/")
                .unwrap_or(etag)
                .strip_prefix('"')?
                .strip_suffix('"')?;
            if !opaque.bytes().all(|b| b.is_ascii_graphic() && b != b'"') {
                return None;
            }
            let envelope = state.envelope.as_ref()?;
            let snapshot = SubscriptionSnapshot::from_envelope(envelope, running).ok()?;
            Some((etag, envelope, snapshot))
        });
        let resp = self
            .metadata(
                link,
                "subscription",
                &link.envelope_url(),
                cached.as_ref().map(|c| c.0),
                MAX_ENVELOPE_BYTES,
                RequestKind::Metadata,
            )
            .await?;
        if resp.status == 304 {
            let (etag, envelope, snapshot) =
                cached.ok_or("unexpected 304 without a valid subscription for this link")?;
            return Ok(SubscriptionFetch {
                snapshot,
                not_modified: true,
                envelope: envelope.clone(),
                etag: Some(etag.to_owned()),
            });
        }
        if resp.status == 404 {
            return Err("subscription link was rejected or revoked (HTTP 404)".to_string());
        }
        if resp.status != 200 {
            return Err(format!(
                "subscription: portal answered HTTP {}",
                resp.status
            ));
        }
        let envelope: Envelope = serde_json::from_slice(&resp.body)
            .map_err(|_| "invalid or unsupported subscription; run `sbc upgrade`".to_string())?;
        link.check_cacheable(&(&envelope, &resp.etag))?;
        let snapshot = SubscriptionSnapshot::from_envelope(&envelope, running)?;
        Ok(SubscriptionFetch {
            snapshot,
            not_modified: false,
            envelope,
            etag: resp.etag,
        })
    }

    /// Fetch structured billing-cycle usage (`GET /sub/<token>/usage`).
    pub async fn fetch_usage(&self, link: &SubscriptionLink) -> UsageOutcome {
        UsageOutcome {
            link_id: link.link_id(),
            started_at: chrono::Utc::now(),
            result: self.request_usage(link).await,
        }
    }

    async fn request_usage(&self, link: &SubscriptionLink) -> Result<UsageFetchResult, String> {
        self.emit(TransferEvent::FetchingUsage);
        let resp = self
            .metadata(
                link,
                "usage",
                &link.usage_url(),
                None,
                MAX_ENVELOPE_BYTES,
                RequestKind::Metadata,
            )
            .await?;
        if resp.status == 404 {
            return Ok(UsageFetchResult::Disabled);
        }
        if resp.status != 200 {
            return Err(format!("usage endpoint answered HTTP {}", resp.status));
        }
        let received_at = chrono::Utc::now();
        let usage: Usage = serde_json::from_slice(&resp.body)
            .map_err(|err| link.redact(&format!("parse Usage: {err}")))?;
        if usage.version != ENVELOPE_VERSION {
            return Err(format!(
                "unsupported usage version {}; upgrade sbc",
                usage.version
            ));
        }
        link.check_cacheable(&usage)?;
        Ok(UsageFetchResult::Available(Box::new(usage), received_at))
    }

    /// Fetch subscriber protection notices (`GET /sub/<token>/quota`).
    pub async fn fetch_quota(&self, link: &SubscriptionLink) -> QuotaOutcome {
        QuotaOutcome {
            link_id: link.link_id(),
            started_at: chrono::Utc::now(),
            result: self.request_quota(link).await,
        }
    }

    async fn request_quota(&self, link: &SubscriptionLink) -> Result<QuotaFetchResult, String> {
        let resp = self
            .metadata(
                link,
                "quota",
                &link.quota_url(),
                None,
                MAX_ENVELOPE_BYTES,
                RequestKind::Metadata,
            )
            .await?;
        if resp.status == 404 {
            return Ok(QuotaFetchResult::Unsupported);
        }
        if resp.status != 200 {
            return Err(format!("quota endpoint answered HTTP {}", resp.status));
        }
        let received_at = chrono::Utc::now();
        let quota: QuotaStatus = serde_json::from_slice(&resp.body)
            .map_err(|err| link.redact(&format!("parse Quota: {err}")))?;
        if quota.version != ENVELOPE_VERSION {
            return Err(format!(
                "unsupported quota version {}; upgrade sbc",
                quota.version
            ));
        }
        link.check_cacheable(&quota)?;
        Ok(QuotaFetchResult::Available(Box::new(quota), received_at))
    }

    /// Only the signed bytes authorize artifact identities. A signature does not prove freshness.
    pub async fn fetch_catalog(
        &self,
        link: &SubscriptionLink,
        trusted_keys: &[&str],
    ) -> Result<ArtifactCatalog, String> {
        self.emit(TransferEvent::FetchingManifest);
        let manifest_url = link.file_url("manifest.json")?;
        let sig_url = link.file_url("manifest.json.sig")?;
        let manifest_resp = self
            .metadata(
                link,
                "manifest.json",
                &manifest_url,
                None,
                MAX_ENVELOPE_BYTES,
                RequestKind::Metadata,
            )
            .await?;
        if !(200..300).contains(&manifest_resp.status) {
            return Err(format!(
                "download manifest.json failed with HTTP {}",
                manifest_resp.status
            ));
        }
        let sig_resp = self
            .metadata(
                link,
                "manifest.json.sig",
                &sig_url,
                None,
                16 * 1024,
                RequestKind::Signature,
            )
            .await?;
        if !(200..300).contains(&sig_resp.status) {
            return Err(format!(
                "download manifest.json.sig failed with HTTP {}",
                sig_resp.status
            ));
        }
        let sig_text = String::from_utf8(sig_resp.body)
            .map_err(|_| "manifest signature is not valid UTF-8".to_string())?;
        verify_client_manifest(&manifest_resp.body, &sig_text, trusted_keys)
            .map_err(|err| link.redact(&err))
    }

    /// Download an artifact selected from the signed catalog and check size and SHA-256.
    pub async fn download_verified_artifact(
        &self,
        link: &SubscriptionLink,
        catalog: &ArtifactCatalog,
        path: &str,
    ) -> Result<Vec<u8>, String> {
        self.download(link, catalog, path, None).await
    }

    pub(crate) async fn download(
        &self,
        link: &SubscriptionLink,
        catalog: &ArtifactCatalog,
        path: &str,
        rule_position: Option<(usize, usize)>,
    ) -> Result<Vec<u8>, String> {
        let artifact = catalog
            .artifact(path)
            .ok_or("artifact is not listed in the signed catalog")?;
        let label = match artifact.kind {
            ArtifactKind::SingBox => format!("sing-box {}", catalog.sing_box_version),
            ArtifactKind::Sbc => format!("sbc {}", catalog.sbc_version),
            ArtifactKind::RuleSet => match rule_position {
                Some((index, count)) => format!("rules ({index}/{count})"),
                None => artifact.path.clone(),
            },
        };
        let limit = artifact.size.min(MAX_ARTIFACT_BYTES as u64) as usize;
        let url = link
            .file_url(&artifact.path)
            .map_err(|err| link.redact(&err))?;
        let max_attempts = self.artifact_retries.saturating_add(1);
        let total_bytes = Some(artifact.size);
        let mut attempt = 1;
        loop {
            self.emit(TransferEvent::Started {
                resource: link.redact(&label),
                total_bytes,
            });
            let result = tokio::time::timeout(
                self.artifact_timeout,
                self.get_raw(&url, None, limit, RequestKind::Artifact(artifact.size)),
            )
            .await
            .unwrap_or_else(|_| Err(Failure::Transport("download exceeded time limit".into())));
            match result {
                Ok(resp) => {
                    // A complete response is authoritative: never retry a size or SHA mismatch.
                    verify_artifact_bytes(artifact, &resp.body).map_err(|err| link.redact(&err))?;
                    self.emit(TransferEvent::Completed);
                    return Ok(resp.body);
                }
                Err(err) => {
                    let reason = link.redact(&format!("{}: {}", artifact.path, err.message()));
                    if attempt == max_attempts || matches!(err, Failure::Rejected(_)) {
                        return Err(reason);
                    }
                    self.emit(TransferEvent::Retry {
                        attempt: attempt + 1,
                        max_attempts,
                        reason,
                    });
                    let delay = if attempt == 1 { 500 } else { 1500 };
                    attempt += 1;
                    tokio::time::sleep(Duration::from_millis(delay)).await;
                }
            }
        }
    }
}

#[cfg(test)]
mod transfer_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_identity(req: &str, suffix: &str, agent: Option<&str>, core: Option<&str>) {
        let path = req.split_whitespace().nth(1).unwrap();
        assert!(path.ends_with(suffix), "{path} should end with {suffix}");
        for (name, expected) in [("user-agent", agent), ("x-sbc-core-version", core)] {
            let values: Vec<_> = req
                .lines()
                .filter_map(|line| line.split_once(':'))
                .filter(|(key, _)| key.eq_ignore_ascii_case(name))
                .map(|(_, value)| value.trim())
                .collect();
            assert_eq!(values, expected.as_slice(), "{name} on {suffix}");
        }
    }

    #[tokio::test]
    async fn portal_identity_headers_304_version_floor_and_signed_downloads() {
        use sbm_config::{default_rule_sets, direct_exceptions_from_host};
        use sbm_crypto::{encode_key_b64, public_key_from_seed, sha256_hex, sign_manifest_b64};
        use sbm_model::{
            AccountSummary, ArtifactKind, ClientManifest, ManifestArtifact, NodeProtocols,
            NodeSpec, NodeTlsSpec, Protocol, ReleasePointer, RouteStrategy, RoutingSpec, Secret,
            TrojanEndpoint,
        };
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::TcpListener;

        let seed = [0x55u8; 32];
        let seed_b64 = encode_key_b64(&seed);
        let pub_b64 = encode_key_b64(&public_key_from_seed(&seed));

        let rule_bytes = b"verified-srs-payload".to_vec();
        let manifest = ClientManifest {
            version: sbm_model::MANIFEST_VERSION,
            build_id: "build-99".to_string(),
            sbc_version: "2.0.0".to_string(),
            sing_box_version: "1.14.3".to_string(),
            minimum_sing_box_version: "1.14.0".to_string(),
            artifacts: vec![ManifestArtifact {
                kind: ArtifactKind::RuleSet,
                platform: None,
                tag: Some("GeoSite-CN".to_string()),
                path: "rules/cn.srs".to_string(),
                size: rule_bytes.len() as u64,
                sha256: sha256_hex(&rule_bytes),
            }],
        };
        let manifest_bytes = serde_json::to_vec(&manifest).unwrap();
        let manifest_sig = sign_manifest_b64(&seed_b64, &manifest_bytes).unwrap();

        let envelope = Envelope {
            version: ENVELOPE_VERSION,
            account: AccountSummary {
                username: "alice".to_string(),
            },
            release: ReleasePointer {
                build_id: "build-99".to_string(),
                manifest_sha256: sha256_hex(&manifest_bytes),
                sbc_version: "2.0.0".to_string(),
                minimum_sbc_version: "2.0.0".to_string(),
                sing_box_version: "1.14.3".to_string(),
                minimum_sing_box_version: "1.14.0".to_string(),
            },
            routing: RoutingSpec {
                default_route: RouteStrategy::ChinaDirect,
                default_protocol: Protocol::Trojan,
                default_node: Some("main".to_string()),
                node_selection_mode: sbm_model::NodeSelectionMode::Manual,
                direct_exceptions: direct_exceptions_from_host("vpn.example.com", &[]),
                rule_sets: default_rule_sets(),
            },
            nodes: vec![NodeSpec {
                note: None,
                id: "main".to_string(),
                name: "vpn.example.com".to_string(),
                host: "vpn.example.com".to_string(),
                ip: "198.51.100.1".to_string(),
                billing_multiplier: 1.0,
                tls: NodeTlsSpec {
                    enabled: true,
                    server_name: Some("vpn.example.com".to_string()),
                },
                protocols: NodeProtocols {
                    trojan: Some(TrojanEndpoint {
                        port: 8443,
                        password: Secret::from("pass"),
                    }),
                    ..NodeProtocols::default()
                },
            }],
        };
        let env_bytes = serde_json::to_vec(&envelope).unwrap();
        let usage_bytes = serde_json::to_vec(&Usage {
            version: ENVELOPE_VERSION,
            cycle_start: "2026-12-03".to_string(),
            cycle_end: "2027-01-02".to_string(),
            timezone: "Asia/Shanghai".to_string(),
            upload_bytes: 100,
            download_bytes: 200,
            total_bytes: 300,
            billed_bytes: 600,
            relay_multiplier: 2.0,
            plan_total_bytes: Some(1000),
            account_quota: None,
            quota_protected_nodes: vec![],
            updated_at: "2026-12-08T14:00:00Z".to_string(),
            nodes: Vec::new(),
        })
        .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, requests) = std::sync::mpsc::channel();
        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let eb = env_bytes.clone();
                let ub = usage_bytes.clone();
                let mb = manifest_bytes.clone();
                let ms = manifest_sig.clone();
                let rb = rule_bytes.clone();
                let tx = tx.clone();
                tokio::spawn(async move {
                    let mut reader = BufReader::new(&mut sock);
                    let mut req = String::new();
                    while !req.ends_with("\r\n\r\n") {
                        assert_ne!(reader.read_line(&mut req).await.unwrap(), 0);
                    }
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/");
                    let has_etag = req.contains("If-None-Match: \"env-etag\"")
                        || req.contains("if-none-match: \"env-etag\"");

                    let (status, extra_hdr, body): (&str, &str, Vec<u8>) =
                        if path.ends_with("?format=sbc") {
                            if has_etag || path.contains("Xs7Ne0JyRFlItsrdAAky8w") {
                                ("304 Not Modified", "ETag: \"env-etag\"\r\n", Vec::new())
                            } else {
                                ("200 OK", "ETag: \"env-etag\"\r\n", eb)
                            }
                        } else if path.ends_with("/usage") {
                            ("200 OK", "", ub)
                        } else if path.ends_with("/files/manifest.json") {
                            ("200 OK", "", mb)
                        } else if path.ends_with("/files/manifest.json.sig") {
                            ("200 OK", "", ms.into_bytes())
                        } else if path.ends_with("/files/rules/cn.srs") {
                            ("200 OK", "", rb)
                        } else {
                            ("404 Not Found", "", Vec::new())
                        };
                    tx.send(req).unwrap();
                    let head = format!(
                        "HTTP/1.1 {status}\r\n{extra_hdr}Content-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = sock.write_all(head.as_bytes()).await;
                    let _ = sock.write_all(&body).await;
                });
            }
        });

        let link = SubscriptionLink::parse(&format!(
            "http://127.0.0.1:{port}/sub/Gs7Ne0JyRFlItsrdAAky8w"
        ))
        .unwrap();
        let agent = format!(
            "sbc/{} ({})",
            crate::model::build_version(),
            crate::paths::current_platform_tag()
        );
        let mut client = PortalClient::default();
        let oversized = format!("1.14.10+{}", "a".repeat(32));
        for core in [
            None,
            Some("not-a-semver"),
            Some("1.14.10\r\nInjected: yes"),
            Some(oversized.as_str()),
        ] {
            client.core_version = core.map(str::to_owned);
            client.fetch_usage(&link).await.result.unwrap();
            assert_identity(&requests.try_recv().unwrap(), "/usage", Some(&agent), None);
        }
        client.core_version = Some("1.14.10".into());

        // 1. Version floor rejects older sbc, prerelease < final, and unparsable floor.
        assert!(
            client
                .fetch_subscription(&link, None, "1.9.0")
                .await
                .unwrap_err()
                .contains("requires sbc 2.0.0")
        );
        assert!(
            client
                .fetch_subscription(&link, None, "2.0.0-alpha.0")
                .await
                .unwrap_err()
                .contains("requires sbc 2.0.0")
        );
        assert!(check_minimum_sbc_version("2.0.0", "not-a-semver").is_err());
        assert!(check_minimum_sbc_version("2.0.0-alpha.1", "2.0.0-alpha.0").is_ok());

        // 2. Fresh fetch + ETag 304 Not Modified.
        let fetched = client
            .fetch_subscription(&link, None, "2.0.0")
            .await
            .unwrap();
        assert_eq!(fetched.snapshot.account.username, "alice");
        assert!(!fetched.not_modified);
        let mut state = ClientState {
            envelope: Some(fetched.envelope),
            etag: fetched.etag,
            link_id: Some(link.link_id()),
            ..Default::default()
        };
        let mut legacy = serde_json::to_value(&state).unwrap();
        legacy
            .as_object_mut()
            .unwrap()
            .remove("envelope_schema_revision");
        state = serde_json::from_value(legacy).unwrap();
        assert_eq!(state.envelope_schema_revision, 0);
        let migrated = client
            .fetch_subscription(&link, Some(&state), "2.0.0")
            .await
            .unwrap();
        assert!(!migrated.not_modified);
        state.envelope_schema_revision = crate::storage::ENVELOPE_CACHE_REVISION;
        state.envelope = Some(migrated.envelope);
        state.etag = migrated.etag;
        assert!(
            client
                .fetch_subscription(&link, Some(&state), "2.0.0")
                .await
                .unwrap()
                .not_modified
        );
        state.link_id = None;
        assert!(
            !client
                .fetch_subscription(&link, Some(&state), "2.0.0")
                .await
                .unwrap()
                .not_modified
        );

        let other = SubscriptionLink::parse(&format!(
            "http://127.0.0.1:{port}/sub/Xs7Ne0JyRFlItsrdAAky8w"
        ))
        .unwrap();
        state.link_id = Some(link.link_id());
        // Even an unconditional GET can receive a spurious 304.
        assert!(
            client
                .fetch_subscription(&other, Some(&state), "2.0.0")
                .await
                .is_err()
        );
        state.link_id = Some(other.link_id());
        assert!(
            client
                .fetch_subscription(&other, Some(&state), "1.9.0")
                .await
                .is_err()
        );
        state.envelope.as_mut().unwrap().nodes.clear();
        assert!(
            client
                .fetch_subscription(&other, Some(&state), "2.0.0")
                .await
                .is_err()
        );
        state.envelope = None;
        assert!(
            client
                .fetch_subscription(&other, Some(&state), "2.0.0")
                .await
                .is_err()
        );

        for req in requests.try_iter() {
            assert_identity(&req, "?format=sbc", Some(&agent), Some("1.14.10"));
        }

        // 3. Usage and Ed25519-verified manifest + artifact download.
        let UsageFetchResult::Available(usage, _) = client.fetch_usage(&link).await.result.unwrap()
        else {
            panic!("expected usage")
        };
        assert_eq!(usage.total_bytes, 300);
        assert!(matches!(
            client.fetch_quota(&link).await.result,
            Ok(QuotaFetchResult::Unsupported)
        ));

        let catalog = client
            .fetch_catalog(&link, &[pub_b64.as_str()])
            .await
            .unwrap();
        assert_eq!(catalog.sbc_version, "2.0.0");
        assert!(
            client
                .download_verified_artifact(&link, &catalog, "rules/unlisted.srs")
                .await
                .is_err()
        );
        let downloaded = client
            .download_verified_artifact(&link, &catalog, "rules/cn.srs")
            .await
            .unwrap();
        assert_eq!(downloaded, b"verified-srs-payload");
        for suffix in ["/usage", "/quota", "/files/manifest.json"] {
            let req = requests.try_recv().unwrap();
            assert_identity(&req, suffix, Some(&agent), Some("1.14.10"));
        }
        for suffix in ["/files/manifest.json.sig", "/files/rules/cn.srs"] {
            let req = requests.try_recv().unwrap();
            assert_identity(&req, suffix, None, None);
        }
        srv.abort();
    }
}
