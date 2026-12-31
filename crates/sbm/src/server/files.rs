use std::collections::HashMap;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::task::{Context, Poll};

use axum::body::Body;
use axum::extract::{Path as AxumPath, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use hyper::body::{Body as HttpBody, Frame};
use sbm_crypto::sha256_hex;
use sbm_model::ClientManifest;
use serde::Deserialize;
use tokio::io::{AsyncRead, ReadBuf};

use super::AppState;
use super::routes::private_headers;
use crate::config::ServerSettings;
use crate::telemetry::ClientRouteKind;

const EMBEDDED_INSTALL_SH: &str = include_str!("../../../../scripts/client/install.sh");
const EMBEDDED_INSTALL_PS1: &str = include_str!("../../../../scripts/client/install.ps1");
const FILE_STREAM_CHUNK_BYTES: usize = 64 * 1024;

fn resolve_release_dir(settings: &ServerSettings) -> Option<PathBuf> {
    let current = settings.releases_root.join("current");
    if current.is_dir() {
        return Some(current);
    }
    if settings
        .releases_root
        .join("client/manifest.json")
        .is_file()
        || settings.releases_root.join("manifest.json").is_file()
    {
        return Some(settings.releases_root.clone());
    }
    None
}

#[derive(Debug, Deserialize)]
struct ReleaseMemberEntry {
    arcname: String,
    #[serde(default)]
    src: String,
}

#[derive(Debug, Deserialize)]
struct ReleaseManifestFile {
    manifest_version: u64,
    #[serde(default)]
    client_members: Vec<ReleaseMemberEntry>,
}

pub(super) struct ClientReleaseInfo {
    pub(super) manifest_sha256: String,
    pub(super) build_id: String,
    pub(super) sbc_version: String,
    files: HashMap<String, PathBuf>,
}

pub(super) fn load_client_release(settings: &ServerSettings) -> Option<ClientReleaseInfo> {
    let release_dir = resolve_release_dir(settings)?;
    let has_client_subdir = release_dir.join("client/manifest.json").is_file();
    let client_dir = if has_client_subdir {
        release_dir.join("client")
    } else if release_dir.join("manifest.json").is_file() {
        release_dir.clone()
    } else {
        return None;
    };

    let manifest_path = client_dir.join("manifest.json");
    let manifest_bytes = fs::read(&manifest_path).ok()?;
    let manifest_sha256 = sha256_hex(&manifest_bytes);

    let manifest: ClientManifest = serde_json::from_slice(&manifest_bytes).ok()?;
    if manifest.version != sbm_model::MANIFEST_VERSION {
        return None;
    }

    let mut files = HashMap::new();
    files.insert("manifest.json".to_string(), manifest_path);
    files.insert(
        "manifest.json.sig".to_string(),
        client_dir.join("manifest.json.sig"),
    );

    // Optional release-level `client_members` mapping (`arcname -> src`) for paths staged outside
    // `client/` (such as shared `rules/<hash>.srs` snapshots), strictly allowlisted by `manifest.artifacts`.
    let mut storage_map: HashMap<String, PathBuf> = HashMap::new();
    if has_client_subdir {
        let top_manifest_path = release_dir.join("manifest.json");
        if let Ok(top_bytes) = fs::read(&top_manifest_path)
            && let Ok(top) = serde_json::from_slice::<ReleaseManifestFile>(&top_bytes)
            && top.manifest_version == u64::from(crate::release::RELEASE_MANIFEST_VERSION)
        {
            for member in top.client_members {
                let src = if member.src.is_empty() {
                    member.arcname.as_str()
                } else {
                    member.src.as_str()
                };
                if is_safe_relative_path(&member.arcname) && is_safe_relative_path(src) {
                    let target = release_dir.join(src);
                    storage_map.insert(member.arcname, target);
                }
            }
        }
    }

    for art in &manifest.artifacts {
        if !is_safe_relative_path(&art.path) {
            continue;
        }
        let target = if let Some(mapped) = storage_map.remove(&art.path) {
            mapped
        } else {
            let in_client = client_dir.join(&art.path);
            if in_client.is_file() {
                in_client
            } else {
                release_dir.join(&art.path)
            }
        };
        files.insert(art.path.clone(), target);
    }

    Some(ClientReleaseInfo {
        manifest_sha256,
        build_id: manifest.build_id,
        sbc_version: manifest.sbc_version,
        files,
    })
}

fn static_content_type(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("html" | "htm") => "text/html; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("js" | "mjs") => "application/javascript; charset=utf-8",
        Some("json") => "application/json",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("webp") => "image/webp",
        Some("ico") => "image/x-icon",
        Some("txt" | "xml") => "text/plain; charset=utf-8",
        Some("woff2") => "font/woff2",
        _ => "application/octet-stream",
    }
}

pub(super) async fn static_or_silent_404(
    State(state): State<AppState>,
    method: Method,
    uri: Uri,
) -> Response {
    if method != Method::GET && method != Method::HEAD {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    let Some(static_root) = state.settings.portal.static_dir.as_deref() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Ok(canon_root) = fs::canonicalize(static_root) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let rel = uri.path().trim_start_matches('/');
    let rel_path = if rel.is_empty() {
        "index.html"
    } else if rel.ends_with('/') {
        return serve_static_candidate(
            &canon_root,
            &format!("{rel}index.html"),
            method == Method::HEAD,
        )
        .await;
    } else {
        rel
    };
    serve_static_candidate(&canon_root, rel_path, method == Method::HEAD).await
}

async fn serve_static_candidate(canon_root: &Path, rel_path: &str, head_only: bool) -> Response {
    if !is_safe_relative_path(rel_path) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let mut candidate = canon_root.join(rel_path);
    if candidate.is_dir() {
        candidate = candidate.join("index.html");
    }
    let Ok(canon_file) = fs::canonicalize(&candidate) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if !canon_file.starts_with(canon_root) || !canon_file.is_file() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let Ok(file) = tokio::fs::File::open(&canon_file).await else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let content_length = file.metadata().await.ok().map(|m| m.len());
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(static_content_type(&canon_file)),
    );
    if let Some(len) = content_length
        && let Ok(val) = HeaderValue::from_str(&len.to_string())
    {
        headers.insert(header::CONTENT_LENGTH, val);
    }
    if head_only {
        (StatusCode::OK, headers).into_response()
    } else {
        (StatusCode::OK, headers, Body::new(AsyncFileBody::new(file))).into_response()
    }
}

pub(super) async fn install_sh() -> Response {
    let mut headers = private_headers(None);
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    (StatusCode::OK, headers, EMBEDDED_INSTALL_SH).into_response()
}

pub(super) async fn install_ps1() -> Response {
    let mut headers = private_headers(None);
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    headers.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_static(r#"inline; filename="install.ps1""#),
    );
    (StatusCode::OK, headers, EMBEDDED_INSTALL_PS1).into_response()
}

fn is_safe_relative_path(path: &str) -> bool {
    let p = Path::new(path);
    !path.is_empty()
        && !p.is_absolute()
        && p.components().all(|c| matches!(c, Component::Normal(_)))
}

struct AsyncFileBody {
    file: tokio::fs::File,
    buf: Vec<u8>,
    done: bool,
}

impl AsyncFileBody {
    fn new(file: tokio::fs::File) -> Self {
        Self {
            file,
            buf: vec![0u8; FILE_STREAM_CHUNK_BYTES],
            done: false,
        }
    }
}

impl HttpBody for AsyncFileBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        if this.done {
            return Poll::Ready(None);
        }
        let mut read_buf = ReadBuf::new(&mut this.buf);
        match Pin::new(&mut this.file).poll_read(cx, &mut read_buf) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(err)) => {
                this.done = true;
                Poll::Ready(Some(Err(err)))
            }
            Poll::Ready(Ok(())) => {
                let filled = read_buf.filled();
                if filled.is_empty() {
                    this.done = true;
                    Poll::Ready(None)
                } else {
                    Poll::Ready(Some(Ok(Frame::data(Bytes::copy_from_slice(filled)))))
                }
            }
        }
    }
}

// Download authorization checks the token only; it does not consume node_secrets.
pub(super) async fn subscription_file(
    State(state): State<AppState>,
    AxumPath((token, rel_path)): AxumPath<(String, String)>,
    method: Method,
    req_headers: HeaderMap,
) -> Response {
    let account_id = match state
        .authenticated(token, |_, _, row| Ok(row.account.id))
        .await
    {
        Ok(id) => id,
        Err(status) => return status.into_response(),
    };
    if !is_safe_relative_path(&rel_path) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let Some(release) = load_client_release(&state.settings) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Some(full) = release.files.get(&rel_path) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Ok(file) = tokio::fs::File::open(full).await else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let content_length = file.metadata().await.ok().map(|m| m.len());

    let media_type = if rel_path == "manifest.json" {
        "application/json"
    } else if rel_path == "manifest.json.sig" {
        "text/plain"
    } else {
        "application/octet-stream"
    };
    let mut headers = private_headers(None);
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(media_type));
    if let Some(len) = content_length
        && let Ok(val) = HeaderValue::from_str(&len.to_string())
    {
        headers.insert(header::CONTENT_LENGTH, val);
    }
    if method == Method::GET && rel_path == "manifest.json" {
        state.observe_client(account_id, ClientRouteKind::SbcMetadata, &req_headers);
    }
    (StatusCode::OK, headers, Body::new(AsyncFileBody::new(file))).into_response()
}
