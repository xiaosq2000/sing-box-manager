//! One HTTP attempt. Transport failures are retryable; policy failures are not.
use reqwest::{Url, header};
use tokio::time::{Instant, timeout_at};

use super::{PortalClient, TransferEvent};
use crate::http_io;

pub(super) enum Failure {
    Transport(String),
    Rejected(String),
}

impl Failure {
    fn from_reqwest(err: reqwest::Error) -> Self {
        if let Some(tls) = http_io::find_tls_error(&err) {
            return Self::Rejected(format!("TLS handshake: {tls}"));
        }
        if err.is_timeout() {
            return Self::Transport("response headers timed out".into());
        }
        let err = err.without_url();
        if err.is_builder() || err.is_redirect() {
            Self::Rejected(err.to_string())
        } else {
            Self::Transport(err.to_string())
        }
    }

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

impl PortalClient {
    pub(super) async fn get_raw(
        &self,
        url: &str,
        if_none_match: Option<&str>,
        max_bytes: usize,
        artifact_size: Option<u64>,
    ) -> Result<RawHttpResponse, Failure> {
        let deadline = Instant::now() + self.timeout;
        let url = Url::parse(url).map_err(|_| Failure::Rejected("invalid portal URL".into()))?;
        if !matches!(url.scheme(), "http" | "https") {
            return Err(Failure::Rejected("unsupported portal URL scheme".into()));
        }
        let client = http_io::client_builder(self.roots.clone())
            .map_err(Failure::Rejected)?
            .connect_timeout(self.timeout)
            .build()
            .map_err(|err| Failure::Rejected(format!("build HTTP client: {err}")))?;
        let mut request = client.get(url).header(header::ACCEPT_ENCODING, "identity");
        if let Some(etag) = if_none_match {
            request = request.header(header::IF_NONE_MATCH, etag);
        }
        let mut response = timeout_at(deadline, request.send())
            .await
            .map_err(|_| Failure::Transport("response headers timed out".into()))?
            .map_err(Failure::from_reqwest)?;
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
        let mut body = Vec::new();
        loop {
            let (until, error) = if artifact_size.is_some() {
                (Instant::now() + self.stall_timeout, "download stalled")
            } else {
                (deadline, "response body timed out")
            };
            let Some(chunk) = timeout_at(until, response.chunk())
                .await
                .map_err(|_| Failure::Transport(error.into()))?
                .map_err(Failure::from_reqwest)?
            else {
                break;
            };
            if body.len().saturating_add(chunk.len()) > max_bytes {
                return Err(Failure::Rejected(
                    "response exceeded maximum allowed size".into(),
                ));
            }
            if !chunk.is_empty() {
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
