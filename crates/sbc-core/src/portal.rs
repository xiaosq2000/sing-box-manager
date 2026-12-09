//! Portal client (`Envelope` with `ETag`/304 & `minimum_sbc_version` floor,
//! `Usage`, Ed25519-verified `ClientManifest` downloads, and safe archive extraction).

use std::io::{Cursor, Read};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use flate2::read::GzDecoder;
use http::{Method, Request, Uri, header};
use http_body_util::{BodyExt, Empty};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use rustls::RootCertStore;
use rustls::pki_types::ServerName;
use sbm_model::{ClientManifest, ENVELOPE_VERSION, Envelope, Usage};
use tokio::net::TcpStream;

use crate::diagnostic::tls_connector_with_roots;
use crate::paths::{ensure_private_dir, write_file_atomic};
use crate::trust::{SubscriptionLink, verify_artifact_bytes, verify_client_manifest};

const MAX_ENVELOPE_BYTES: usize = 2 * 1024 * 1024;
const MAX_ARTIFACT_BYTES: usize = 200 * 1024 * 1024;
const MAX_EXTRACTED_TOTAL_BYTES: u64 = 256 * 1024 * 1024;

/// Enforce `local_sbc_version >= minimum_sbc_version` using strict SemVer 2.0 precedence
/// (including prerelease ordering: `2.0.0-alpha.0 < 2.0.0`). Fails closed on unparsable versions.
pub fn check_minimum_sbc_version(
    local_sbc_version: &str,
    minimum_sbc_version: &str,
) -> Result<(), String> {
    let min_ver = ParsedSemVer::parse(minimum_sbc_version).ok_or_else(|| {
        format!(
            "subscription declares unparsable minimum_sbc_version {minimum_sbc_version:?}; upgrade sbc"
        )
    })?;
    let local_ver = ParsedSemVer::parse(local_sbc_version).ok_or_else(|| {
        format!(
            "local sbc version {local_sbc_version:?} cannot satisfy minimum_sbc_version {minimum_sbc_version}"
        )
    })?;
    if local_ver < min_ver {
        return Err(format!(
            "this subscription requires sbc {minimum_sbc_version} or later (installed {local_sbc_version}); run `sbc upgrade`"
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedSemVer {
    major: u64,
    minor: u64,
    patch: u64,
    prerelease: Option<Vec<String>>,
}

impl ParsedSemVer {
    fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim().strip_prefix('v').unwrap_or(raw.trim());
        let without_build = trimmed.split('+').next()?;
        let (core, pre) = match without_build.split_once('-') {
            Some((c, p)) if !p.is_empty() => (c, Some(p)),
            Some(_) => return None,
            None => (without_build, None),
        };
        let mut parts = core.split('.');
        let major = parts.next()?.parse::<u64>().ok()?;
        let minor = parts.next()?.parse::<u64>().ok()?;
        let patch = parts.next()?.parse::<u64>().ok()?;
        if parts.next().is_some() {
            return None;
        }
        let prerelease = match pre {
            Some(p) => {
                let ids: Vec<String> = p.split('.').map(str::to_string).collect();
                if ids.iter().any(|s| s.is_empty()) {
                    return None;
                }
                Some(ids)
            }
            None => None,
        };
        Some(Self {
            major,
            minor,
            patch,
            prerelease,
        })
    }
}

impl Ord for ParsedSemVer {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(|| match (&self.prerelease, &other.prerelease) {
                (None, None) => std::cmp::Ordering::Equal,
                (None, Some(_)) => std::cmp::Ordering::Greater,
                (Some(_), None) => std::cmp::Ordering::Less,
                (Some(a), Some(b)) => {
                    for (x, y) in a.iter().zip(b.iter()) {
                        let ord = match (x.parse::<u64>(), y.parse::<u64>()) {
                            (Ok(nx), Ok(ny)) => nx.cmp(&ny),
                            (Ok(_), Err(_)) => std::cmp::Ordering::Less,
                            (Err(_), Ok(_)) => std::cmp::Ordering::Greater,
                            (Err(_), Err(_)) => x.cmp(y),
                        };
                        if ord != std::cmp::Ordering::Equal {
                            return ord;
                        }
                    }
                    a.len().cmp(&b.len())
                }
            })
    }
}

impl PartialOrd for ParsedSemVer {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// Result of fetching `GET /sub/<token>?format=sbc`.
#[derive(Debug, Clone, PartialEq)]
pub enum EnvelopeFetch {
    NotModified,
    Updated {
        envelope: Box<Envelope>,
        etag: Option<String>,
    },
}

/// Result of consistently fetching `Envelope` paired with its matching signed
/// `ClientManifest` (verifying `sha256(manifest.json) == envelope.release.manifest_sha256`).
#[derive(Debug, Clone, PartialEq)]
pub enum EnvelopeAndManifestFetch {
    NotModified,
    Updated {
        envelope: Box<Envelope>,
        etag: Option<String>,
        manifest: Option<ClientManifest>,
    },
}

/// Portal HTTP/HTTPS client with optional custom `RootCertStore` for isolated tests.
#[derive(Clone)]
pub struct PortalClient {
    pub roots: Option<Arc<RootCertStore>>,
    pub timeout: Duration,
}

impl Default for PortalClient {
    fn default() -> Self {
        Self {
            roots: None,
            timeout: Duration::from_secs(30),
        }
    }
}

struct RawHttpResponse {
    status: u16,
    etag: Option<String>,
    body: Vec<u8>,
}

impl PortalClient {
    async fn get_raw(
        &self,
        url_str: &str,
        if_none_match: Option<&str>,
        max_bytes: usize,
    ) -> Result<RawHttpResponse, String> {
        let uri: Uri = url_str
            .parse()
            .map_err(|err| format!("invalid portal URL: {err}"))?;
        let scheme = uri
            .scheme_str()
            .ok_or_else(|| "portal URL missing scheme".to_string())?;
        let authority = uri
            .authority()
            .ok_or_else(|| "portal URL missing host".to_string())?;
        let host = authority
            .host()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string();
        let port = authority
            .port_u16()
            .unwrap_or(if scheme == "https" { 443 } else { 80 });
        let path_and_query = uri
            .path_and_query()
            .map(|pq| pq.as_str())
            .unwrap_or("/")
            .to_string();
        let host_hdr = authority.as_str().to_string();

        let fut = async {
            let tcp = TcpStream::connect((host.as_str(), port))
                .await
                .map_err(|err| format!("connect to portal: {err}"))?;
            if scheme == "https" {
                let connector = tls_connector_with_roots(self.roots.clone())?;
                let server_name = ServerName::try_from(host.clone())
                    .map_err(|err| format!("invalid portal TLS host: {err}"))?;
                let tls = connector
                    .connect(server_name, tcp)
                    .await
                    .map_err(|err| format!("portal TLS handshake: {err}"))?;
                send_http1_get(
                    TokioIo::new(tls),
                    &path_and_query,
                    &host_hdr,
                    if_none_match,
                    max_bytes,
                )
                .await
            } else if scheme == "http" {
                send_http1_get(
                    TokioIo::new(tcp),
                    &path_and_query,
                    &host_hdr,
                    if_none_match,
                    max_bytes,
                )
                .await
            } else {
                Err(format!("unsupported portal URL scheme: {scheme}"))
            }
        };

        tokio::time::timeout(self.timeout, fut)
            .await
            .map_err(|_| "portal request timed out".to_string())?
    }

    /// Fetch `Envelope` (`?format=sbc`) with `If-None-Match` 304 support and
    /// `release.minimum_sbc_version` compatibility floor enforcement.
    pub async fn fetch_envelope(
        &self,
        link: &SubscriptionLink,
        etag: Option<&str>,
        local_sbc_version: &str,
    ) -> Result<EnvelopeFetch, String> {
        let resp = self
            .get_raw(&link.envelope_url(), etag, MAX_ENVELOPE_BYTES)
            .await
            .map_err(|err| link.redact(&err))?;

        if resp.status == 304 {
            return Ok(EnvelopeFetch::NotModified);
        }
        if resp.status == 404 {
            return Err("subscription link was rejected or revoked (HTTP 404)".to_string());
        }
        if !(200..300).contains(&resp.status) {
            return Err(format!("portal answered HTTP {}", resp.status));
        }

        let envelope: Envelope =
            serde_json::from_slice(&resp.body).map_err(|err| format!("parse Envelope: {err}"))?;
        if envelope.version != ENVELOPE_VERSION {
            return Err(format!(
                "unsupported envelope version {}; upgrade sbc",
                envelope.version
            ));
        }
        check_minimum_sbc_version(local_sbc_version, &envelope.release.minimum_sbc_version)?;

        Ok(EnvelopeFetch::Updated {
            envelope: Box::new(envelope),
            etag: resp.etag,
        })
    }

    /// Fetch structured billing-cycle usage (`GET /sub/<token>/usage`).
    /// Returns `Ok(None)` when traffic collection is disabled (`404`).
    pub async fn fetch_usage(&self, link: &SubscriptionLink) -> Result<Option<Usage>, String> {
        let resp = self
            .get_raw(&link.usage_url(), None, MAX_ENVELOPE_BYTES)
            .await
            .map_err(|err| link.redact(&err))?;
        if resp.status == 404 {
            return Ok(None);
        }
        if !(200..300).contains(&resp.status) {
            return Err(format!("usage endpoint answered HTTP {}", resp.status));
        }
        let usage: Usage =
            serde_json::from_slice(&resp.body).map_err(|err| format!("parse Usage: {err}"))?;
        if usage.version != ENVELOPE_VERSION {
            return Err(format!(
                "unsupported usage version {}; upgrade sbc",
                usage.version
            ));
        }
        Ok(Some(usage))
    }

    /// Fetch and Ed25519-verify `ClientManifest` (`files/manifest.json` + `.sig`),
    /// returning both the parsed manifest and the lowercase SHA-256 hex digest of raw bytes.
    pub async fn fetch_verified_manifest_with_digest(
        &self,
        link: &SubscriptionLink,
        trusted_keys: &[&str],
    ) -> Result<(ClientManifest, String), String> {
        let manifest_url = link.file_url("manifest.json")?;
        let sig_url = link.file_url("manifest.json.sig")?;
        let manifest_resp = self
            .get_raw(&manifest_url, None, MAX_ENVELOPE_BYTES)
            .await
            .map_err(|err| link.redact(&err))?;
        if !(200..300).contains(&manifest_resp.status) {
            return Err(format!(
                "download manifest.json failed with HTTP {}",
                manifest_resp.status
            ));
        }
        let sig_resp = self
            .get_raw(&sig_url, None, 16 * 1024)
            .await
            .map_err(|err| link.redact(&err))?;
        if !(200..300).contains(&sig_resp.status) {
            return Err(format!(
                "download manifest.json.sig failed with HTTP {}",
                sig_resp.status
            ));
        }
        let sig_text = String::from_utf8(sig_resp.body)
            .map_err(|_| "manifest signature is not valid UTF-8".to_string())?;
        let manifest = verify_client_manifest(&manifest_resp.body, &sig_text, trusted_keys)?;
        let digest = sbm_crypto::sha256_hex(&manifest_resp.body);
        Ok((manifest, digest))
    }

    /// Fetch and Ed25519-verify `ClientManifest` (`files/manifest.json` + `.sig`).
    pub async fn fetch_verified_manifest(
        &self,
        link: &SubscriptionLink,
        trusted_keys: &[&str],
    ) -> Result<ClientManifest, String> {
        self.fetch_verified_manifest_with_digest(link, trusted_keys)
            .await
            .map(|(manifest, _)| manifest)
    }

    /// Fetch `Envelope` (with optional `If-None-Match`) and, when updated and
    /// `require_manifest` is true or `envelope.routing.rule_sets` is non-empty,
    /// fetch and verify `ClientManifest` ensuring its raw SHA-256 matches
    /// `envelope.release.manifest_sha256`. Retries once if a release publication
    /// raced between the two requests.
    pub async fn fetch_envelope_and_manifest(
        &self,
        link: &SubscriptionLink,
        if_none_match: Option<&str>,
        local_sbc_version: &str,
        trusted_keys: &[&str],
        require_manifest: bool,
    ) -> Result<EnvelopeAndManifestFetch, String> {
        let mut current_etag = if_none_match;
        for attempt in 0..2 {
            match self
                .fetch_envelope(link, current_etag, local_sbc_version)
                .await?
            {
                EnvelopeFetch::NotModified => return Ok(EnvelopeAndManifestFetch::NotModified),
                EnvelopeFetch::Updated { envelope, etag } => {
                    let need_manifest = require_manifest || !envelope.routing.rule_sets.is_empty();
                    if !need_manifest {
                        return Ok(EnvelopeAndManifestFetch::Updated {
                            envelope,
                            etag,
                            manifest: None,
                        });
                    }
                    let (manifest, digest) = self
                        .fetch_verified_manifest_with_digest(link, trusted_keys)
                        .await?;
                    if digest.eq_ignore_ascii_case(&envelope.release.manifest_sha256) {
                        return Ok(EnvelopeAndManifestFetch::Updated {
                            envelope,
                            etag,
                            manifest: Some(manifest),
                        });
                    }
                    if attempt == 0 {
                        // A release may have been published between the envelope and manifest GETs; retry once.
                        current_etag = None;
                        continue;
                    }
                    return Err(
                        "signed manifest digest does not match subscription envelope".to_string(),
                    );
                }
            }
        }
        Err("signed manifest digest does not match subscription envelope".to_string())
    }

    /// Download an artifact listed in a verified `ClientManifest` and verify exact size + SHA-256.
    pub async fn download_verified_artifact(
        &self,
        link: &SubscriptionLink,
        manifest: &ClientManifest,
        rel_path: &str,
    ) -> Result<Vec<u8>, String> {
        let artifact = manifest
            .artifacts
            .iter()
            .find(|a| a.path == rel_path)
            .ok_or_else(|| format!("{rel_path} is not listed in the signed manifest"))?;
        let limit = (artifact.size as usize)
            .saturating_add(1)
            .min(MAX_ARTIFACT_BYTES);
        let url = link.file_url(&artifact.path)?;
        let resp = self
            .get_raw(&url, None, limit)
            .await
            .map_err(|err| link.redact(&err))?;
        if !(200..300).contains(&resp.status) {
            return Err(format!(
                "download {} failed with HTTP {}",
                artifact.path, resp.status
            ));
        }
        verify_artifact_bytes(artifact, &resp.body)?;
        Ok(resp.body)
    }
}

async fn send_http1_get<T>(
    io: TokioIo<T>,
    path_and_query: &str,
    host_hdr: &str,
    if_none_match: Option<&str>,
    max_bytes: usize,
) -> Result<RawHttpResponse, String>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, conn) = http1::handshake(io)
        .await
        .map_err(|err| format!("HTTP handshake: {err}"))?;
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });

    let mut builder = Request::builder()
        .method(Method::GET)
        .uri(path_and_query)
        .header(header::HOST, host_hdr)
        .header(header::CONNECTION, "close")
        .header(header::ACCEPT_ENCODING, "identity");
    if let Some(etag) = if_none_match {
        builder = builder.header(header::IF_NONE_MATCH, etag);
    }
    let req = builder
        .body(Empty::<Bytes>::new())
        .map_err(|err| format!("build portal request: {err}"))?;

    let resp = sender
        .send_request(req)
        .await
        .map_err(|err| format!("portal HTTP request: {err}"))?;
    let status = resp.status().as_u16();
    let etag = resp
        .headers()
        .get(header::ETAG)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let mut stream = resp.into_body();
    let mut body = Vec::new();
    while let Some(frame) = stream.frame().await {
        let frame = frame.map_err(|err| format!("read portal body: {err}"))?;
        if let Ok(chunk) = frame.into_data() {
            if body.len().saturating_add(chunk.len()) > max_bytes {
                conn_task.abort();
                return Err("portal response exceeded maximum allowed size".to_string());
            }
            body.extend_from_slice(&chunk);
        }
    }
    conn_task.abort();
    Ok(RawHttpResponse { status, etag, body })
}

/// Safely extract `sing-box` binary (and optional companion `.so`/`.dylib`/`.dll`) from an
/// already SHA-256-verified `.tar.gz` or `.zip` archive into `dest_dir`.
///
/// Rejects path traversal, symlinks, and uncompressed zip-bombs (> 256 MiB).
pub fn extract_sing_box_archive(
    archive_bytes: &[u8],
    is_zip: bool,
    dest_dir: &Path,
) -> Result<PathBuf, String> {
    ensure_private_dir(dest_dir)?;
    let mut total_written: u64 = 0;
    let mut binary_path: Option<PathBuf> = None;

    if is_zip {
        let cursor = Cursor::new(archive_bytes);
        let mut archive =
            zip::ZipArchive::new(cursor).map_err(|err| format!("open zip archive: {err}"))?;
        for i in 0..archive.len() {
            let entry = archive
                .by_index(i)
                .map_err(|err| format!("read zip entry: {err}"))?;
            if entry.is_dir() {
                continue;
            }
            if entry.is_symlink() {
                return Err("archive contains disallowed symlink".to_string());
            }
            let Some(name) = validate_archive_member_leaf(entry.name())? else {
                continue;
            };
            let Some((is_bin, mode)) = classify_sing_box_member(&name) else {
                continue;
            };
            let mut data = Vec::new();
            let mut limited = entry.take(MAX_EXTRACTED_TOTAL_BYTES - total_written + 1);
            limited
                .read_to_end(&mut data)
                .map_err(|err| format!("extract {name}: {err}"))?;
            total_written = total_written.saturating_add(data.len() as u64);
            if total_written > MAX_EXTRACTED_TOTAL_BYTES {
                return Err("extracted archive exceeded size limit".to_string());
            }
            let target = dest_dir.join(&name);
            write_file_atomic(&target, &data, mode)?;
            if is_bin {
                binary_path = Some(target);
            }
        }
    } else {
        let gz = GzDecoder::new(Cursor::new(archive_bytes));
        let mut archive = tar::Archive::new(gz);
        let entries = archive
            .entries()
            .map_err(|err| format!("read tar.gz entries: {err}"))?;
        for entry_res in entries {
            let entry = entry_res.map_err(|err| format!("read tar entry: {err}"))?;
            let kind = entry.header().entry_type();
            if kind.is_dir() {
                continue;
            }
            if kind.is_symlink() || kind.is_hard_link() {
                return Err("archive contains disallowed link".to_string());
            }
            if !kind.is_file() {
                continue;
            }
            let raw_path = entry
                .path()
                .map_err(|err| format!("invalid tar entry path: {err}"))?
                .to_string_lossy()
                .to_string();
            let Some(name) = validate_archive_member_leaf(&raw_path)? else {
                continue;
            };
            let Some((is_bin, mode)) = classify_sing_box_member(&name) else {
                continue;
            };
            let mut data = Vec::new();
            let mut limited = entry.take(MAX_EXTRACTED_TOTAL_BYTES - total_written + 1);
            limited
                .read_to_end(&mut data)
                .map_err(|err| format!("extract {name}: {err}"))?;
            total_written = total_written.saturating_add(data.len() as u64);
            if total_written > MAX_EXTRACTED_TOTAL_BYTES {
                return Err("extracted archive exceeded size limit".to_string());
            }
            let target = dest_dir.join(&name);
            write_file_atomic(&target, &data, mode)?;
            if is_bin {
                binary_path = Some(target);
            }
        }
    }

    binary_path.ok_or_else(|| "archive does not contain a sing-box binary".to_string())
}

fn validate_archive_member_leaf(raw: &str) -> Result<Option<String>, String> {
    if raw.contains('\\') || raw.contains('\0') {
        return Err(format!("unsafe archive member path: {raw:?}"));
    }
    let p = Path::new(raw);
    if p.is_absolute() {
        return Err(format!("archive contains absolute path: {raw:?}"));
    }
    for comp in p.components() {
        if matches!(
            comp,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        ) {
            return Err(format!("archive contains path traversal: {raw:?}"));
        }
    }
    Ok(p.file_name().and_then(|n| n.to_str()).map(str::to_string))
}

fn classify_sing_box_member(leaf: &str) -> Option<(bool, u32)> {
    if leaf == "sing-box" || leaf.eq_ignore_ascii_case("sing-box.exe") {
        Some((true, 0o755))
    } else if leaf.ends_with(".so")
        || leaf.contains(".so.")
        || leaf.ends_with(".dylib")
        || leaf.eq_ignore_ascii_case("libcronet.dll")
        || leaf.to_ascii_lowercase().ends_with(".dll")
    {
        Some((false, 0o644))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use flate2::Compression;
    use flate2::write::GzEncoder;

    use super::*;

    #[test]
    fn extracts_sing_box_tar_gz_and_rejects_traversal() {
        let mut tar_buf = Vec::new();
        {
            let gz = GzEncoder::new(&mut tar_buf, Compression::fast());
            let mut builder = tar::Builder::new(gz);
            let data = b"fake-sing-box-elf";
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o755);
            header.set_cksum();
            builder
                .append_data(
                    &mut header,
                    "sing-box-1.14.3-linux-amd64/sing-box",
                    &data[..],
                )
                .unwrap();
            builder.finish().unwrap();
        }
        let dir = std::env::temp_dir().join(format!("sbc-extract-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let bin = extract_sing_box_archive(&tar_buf, false, &dir).unwrap();
        assert_eq!(bin, dir.join("sing-box"));
        assert_eq!(fs::read(&bin).unwrap(), b"fake-sing-box-elf");
        let _ = fs::remove_dir_all(&dir);

        // Path traversal rejected.
        assert!(validate_archive_member_leaf("../evil/sing-box").is_err());
        assert!(validate_archive_member_leaf("/etc/passwd").is_err());
    }

    #[tokio::test]
    async fn portal_client_handles_304_version_floor_usage_and_signed_downloads() {
        use sbm_config::{default_rule_sets, direct_exceptions_from_host};
        use sbm_crypto::{encode_key_b64, public_key_from_seed, sha256_hex, sign_manifest_b64};
        use sbm_model::{
            AccountSummary, ArtifactKind, ManifestArtifact, NodeProtocols, NodeSpec, NodeTlsSpec,
            Protocol, ReleasePointer, RouteStrategy, RoutingSpec, Secret, TrojanEndpoint,
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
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
            updated_at: "2026-12-08T14:00:00Z".to_string(),
            nodes: Vec::new(),
        })
        .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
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
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/");
                    let has_etag = req.contains("If-None-Match: \"env-etag\"")
                        || req.contains("if-none-match: \"env-etag\"");

                    let (status, extra_hdr, body): (&str, &str, Vec<u8>) =
                        if path.ends_with("?format=sbc") {
                            if has_etag {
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
        let client = PortalClient::default();

        // 1. Version floor rejects older sbc, prerelease < final, and unparsable floor.
        assert!(
            client
                .fetch_envelope(&link, None, "1.9.0")
                .await
                .unwrap_err()
                .contains("requires sbc 2.0.0")
        );
        assert!(
            client
                .fetch_envelope(&link, None, "2.0.0-alpha.0")
                .await
                .unwrap_err()
                .contains("requires sbc 2.0.0")
        );
        assert!(check_minimum_sbc_version("2.0.0", "not-a-semver").is_err());
        assert!(check_minimum_sbc_version("2.0.0-alpha.1", "2.0.0-alpha.0").is_ok());

        // 2. Fresh fetch + ETag 304 Not Modified.
        let fetched = client.fetch_envelope(&link, None, "2.0.0").await.unwrap();
        let etag = match fetched {
            EnvelopeFetch::Updated { envelope, etag } => {
                assert_eq!(envelope.account.username, "alice");
                etag.unwrap()
            }
            EnvelopeFetch::NotModified => panic!("expected updated envelope"),
        };
        assert_eq!(
            client
                .fetch_envelope(&link, Some(&etag), "2.0.0")
                .await
                .unwrap(),
            EnvelopeFetch::NotModified
        );

        // 3. Usage and Ed25519-verified manifest + artifact download.
        let usage = client.fetch_usage(&link).await.unwrap().unwrap();
        assert_eq!(usage.total_bytes, 300);

        let verified_manifest = client
            .fetch_verified_manifest(&link, &[pub_b64.as_str()])
            .await
            .unwrap();
        let downloaded = client
            .download_verified_artifact(&link, &verified_manifest, "rules/cn.srs")
            .await
            .unwrap();
        assert_eq!(downloaded, b"verified-srs-payload");

        srv.abort();
    }

    #[tokio::test]
    async fn envelope_and_manifest_verifies_digest_and_retries_publication_race() {
        use sbm_model::{
            AccountSummary, DirectExceptions, MANIFEST_VERSION, Protocol, ReleasePointer,
            RouteStrategy, RoutingSpec,
        };
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let seed = [0x33u8; 32];
        let seed_b64 = sbm_crypto::encode_key_b64(&seed);
        let pub_b64 = sbm_crypto::encode_key_b64(&sbm_crypto::public_key_from_seed(&seed));

        let manifest = ClientManifest {
            version: MANIFEST_VERSION,
            build_id: "b-new".to_string(),
            sbc_version: "2.0.0".to_string(),
            sing_box_version: "1.14.3".to_string(),
            minimum_sing_box_version: "1.14.0".to_string(),
            artifacts: Vec::new(),
        };
        let manifest_bytes = serde_json::to_vec(&manifest).unwrap();
        let manifest_sig = sbm_crypto::sign_manifest_b64(&seed_b64, &manifest_bytes).unwrap();
        let manifest_sha = sbm_crypto::sha256_hex(&manifest_bytes);

        let make_env = |digest: String, build_id: &str| {
            serde_json::to_vec(&Envelope {
                version: ENVELOPE_VERSION,
                account: AccountSummary {
                    username: "alice".to_string(),
                },
                release: ReleasePointer {
                    build_id: build_id.to_string(),
                    manifest_sha256: digest,
                    sbc_version: "2.0.0".to_string(),
                    minimum_sbc_version: "2.0.0".to_string(),
                    sing_box_version: "1.14.3".to_string(),
                    minimum_sing_box_version: "1.14.0".to_string(),
                },
                routing: RoutingSpec {
                    default_route: RouteStrategy::ChinaDirect,
                    default_protocol: Protocol::Trojan,
                    default_node: None,
                    node_selection_mode: sbm_model::NodeSelectionMode::Manual,
                    direct_exceptions: DirectExceptions::default(),
                    rule_sets: Vec::new(),
                },
                nodes: Vec::new(),
            })
            .unwrap()
        };

        let stale_env = make_env("0".repeat(64), "b-old");
        let fresh_env = make_env(manifest_sha, "b-new");
        let env_calls = Arc::new(AtomicUsize::new(0));
        let env_calls_srv = Arc::clone(&env_calls);

        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let first = String::from_utf8_lossy(&buf[..n])
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string();
                let path = first.split_whitespace().nth(1).unwrap_or("/");
                let (status, body): (&str, Vec<u8>) = if path.contains("format=sbc") {
                    let count = env_calls_srv.fetch_add(1, Ordering::SeqCst);
                    // First call simulates stale envelope before publication; second serves matching envelope;
                    // calls >= 2 stay stale to test fail-closed mismatch rejection.
                    if count == 1 {
                        ("200 OK", fresh_env.clone())
                    } else {
                        ("200 OK", stale_env.clone())
                    }
                } else if path.ends_with("/files/manifest.json") {
                    ("200 OK", manifest_bytes.clone())
                } else if path.ends_with("/files/manifest.json.sig") {
                    ("200 OK", manifest_sig.as_bytes().to_vec())
                } else {
                    ("404 Not Found", Vec::new())
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.write_all(&body).await;
            }
        });

        let link = SubscriptionLink::parse(&format!(
            "http://127.0.0.1:{port}/sub/Gs7Ne0JyRFlItsrdAAky8w"
        ))
        .unwrap();
        let client = PortalClient::default();

        // Attempt 1 sees stale envelope -> retries once -> succeeds with matching release.
        let fetched = client
            .fetch_envelope_and_manifest(&link, None, "2.0.0", &[pub_b64.as_str()], true)
            .await
            .unwrap();
        match fetched {
            EnvelopeAndManifestFetch::Updated {
                envelope,
                manifest: Some(m),
                ..
            } => {
                assert_eq!(envelope.release.build_id, "b-new");
                assert_eq!(m.build_id, "b-new");
            }
            other => panic!("expected updated envelope + manifest, got {other:?}"),
        }

        // Persistent mismatch fails closed after retry.
        let err = client
            .fetch_envelope_and_manifest(&link, None, "2.0.0", &[pub_b64.as_str()], true)
            .await
            .unwrap_err();
        assert!(err.contains("signed manifest digest does not match"));

        srv.abort();
    }
}
