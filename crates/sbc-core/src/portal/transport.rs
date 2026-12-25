//! One HTTP attempt. Transport failures are retryable; policy failures are not.
use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;
use http::{Request, Response, Uri, header};
use http_body_util::{BodyExt, Empty};
use hyper::body::Incoming;
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use tokio::net::{TcpStream, lookup_host};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, timeout_at};

use super::{PortalClient, TransferEvent};
use crate::http_io::{ConnDriver, tls_connector_with_roots};

pub(super) enum Failure {
    Transport(String),
    Rejected(String),
}

impl Failure {
    pub fn message(&self) -> &str {
        match self {
            Self::Transport(s) | Self::Rejected(s) => s,
        }
    }
}

pub(super) struct RawHttpResponse {
    pub status: u16,
    pub etag: Option<String>,
    pub body: Vec<u8>,
}

// Preserve resolver preference and order within each family. Dropping the
// JoinSet cancels every losing socket, including on an outer timeout.
pub(super) async fn race<F>(
    addresses: impl Iterator<Item = SocketAddr>,
    dial: impl Fn(SocketAddr) -> F,
) -> io::Result<TcpStream>
where
    F: Future<Output = io::Result<TcpStream>> + Send + 'static,
{
    let mut addresses = addresses.peekable();
    let first_v6 = addresses.peek().is_some_and(SocketAddr::is_ipv6);
    let (first, second): (Vec<_>, Vec<_>) = addresses.partition(|a| a.is_ipv6() == first_v6);
    let mut first = first.into_iter();
    let mut second = second.into_iter();
    let mut pending = JoinSet::new();
    let mut last_error = io::Error::other("no addresses resolved");
    loop {
        if let Some(addr) = first.next().or_else(|| second.next()) {
            pending.spawn(dial(addr));
            std::mem::swap(&mut first, &mut second);
        }
        let delay = sleep(Duration::from_millis(250));
        tokio::pin!(delay);
        while !pending.is_empty() {
            tokio::select! {
                result = pending.join_next() => match result.unwrap()? {
                    Ok(socket) => return Ok(socket),
                    Err(err) => last_error = err,
                },
                _ = &mut delay, if first.len() + second.len() > 0 => break,
            }
        }
        if first.len() + second.len() == 0 && pending.is_empty() {
            return Err(last_error);
        }
    }
}

async fn phase<T, E: std::fmt::Display>(
    deadline: Instant,
    name: &str,
    request: impl Future<Output = Result<T, E>>,
) -> Result<T, Failure> {
    timeout_at(deadline, request)
        .await
        .map_err(|_| Failure::Transport(format!("{name} timed out")))?
        .map_err(|err| Failure::Transport(format!("{name}: {err}")))
}

async fn headers<T>(
    io: T,
    request: Request<Empty<Bytes>>,
) -> Result<(Response<Incoming>, ConnDriver), hyper::Error>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, connection) = http1::handshake(TokioIo::new(io)).await?;
    let driver = ConnDriver(tokio::spawn(async move {
        let _ = connection.await;
    }));
    Ok((sender.send_request(request).await?, driver))
}

impl PortalClient {
    pub(super) async fn get_raw(
        &self,
        url: &str,
        if_none_match: Option<&str>,
        max_bytes: usize,
        artifact_size: Option<u64>,
    ) -> Result<RawHttpResponse, Failure> {
        let deadline = Instant::now() + self.timeout;
        let uri: Uri = url
            .parse()
            .map_err(|_| Failure::Rejected("invalid portal URL".into()))?;
        let authority = uri
            .authority()
            .ok_or_else(|| Failure::Rejected("missing portal host".into()))?;
        let host = authority.host().trim_matches(['[', ']']);
        let tls = match uri.scheme_str() {
            Some("https") => true,
            Some("http") => false,
            _ => return Err(Failure::Rejected("unsupported portal URL scheme".into())),
        };
        let port = authority.port_u16().unwrap_or(if tls { 443 } else { 80 });
        let mut builder = Request::get(uri.path_and_query().map_or("/", |p| p.as_str()))
            .header(header::HOST, authority.as_str())
            .header(header::CONNECTION, "close")
            .header(header::ACCEPT_ENCODING, "identity");
        if let Some(etag) = if_none_match {
            builder = builder.header(header::IF_NONE_MATCH, etag);
        }
        let request = builder
            .body(Empty::new())
            .map_err(|_| Failure::Rejected("invalid portal request".into()))?;
        let addresses = phase(deadline, "connect (DNS)", lookup_host((host, port))).await?;
        let tcp = phase(deadline, "connect", race(addresses, TcpStream::connect)).await?;
        let (response, _driver) = if tls {
            let connector =
                tls_connector_with_roots(self.roots.clone()).map_err(Failure::Rejected)?;
            let server = ServerName::try_from(host.to_owned())
                .map_err(|_| Failure::Rejected("invalid portal TLS host".into()))?;
            let stream = timeout_at(deadline, connector.connect(server, tcp))
                .await
                .map_err(|_| Failure::Transport("TLS handshake timed out".into()))?
                .map_err(|err| {
                    let message = format!("TLS handshake: {err}");
                    if err
                        .get_ref()
                        .and_then(|e| e.downcast_ref::<rustls::Error>())
                        .is_some()
                    {
                        Failure::Rejected(message)
                    } else {
                        Failure::Transport(message)
                    }
                })?;
            phase(deadline, "response headers", headers(stream, request)).await?
        } else {
            phase(deadline, "response headers", headers(tcp, request)).await?
        };
        let status = response.status().as_u16();
        // Never reclassify a rejection as a transient error on its error page.
        if artifact_size.is_some() && !response.status().is_success() {
            return Err(Failure::Rejected(format!(
                "download failed with HTTP {status}"
            )));
        }
        let etag = response
            .headers()
            .get(header::ETAG)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let mut stream = response.into_body();
        let mut body = Vec::new();
        loop {
            let (until, error) = if artifact_size.is_some() {
                (Instant::now() + self.stall_timeout, "download stalled")
            } else {
                (deadline, "response body timed out")
            };
            let Some(frame) = timeout_at(until, stream.frame())
                .await
                .map_err(|_| Failure::Transport(error.into()))?
            else {
                break;
            };
            let frame =
                frame.map_err(|err| Failure::Transport(format!("read response body: {err}")))?;
            if let Ok(chunk) = frame.into_data() {
                if body.len().saturating_add(chunk.len()) > max_bytes {
                    return Err(Failure::Rejected(
                        "response exceeded maximum allowed size".into(),
                    ));
                }
                body.extend_from_slice(&chunk);
                if artifact_size.is_some() {
                    self.emit(TransferEvent::Bytes {
                        bytes_received: body.len() as u64,
                        total_bytes: artifact_size,
                    });
                }
            }
        }
        Ok(RawHttpResponse { status, etag, body })
    }
}
