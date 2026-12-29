//! Pure workstation notification transport (SMTP over mandatory TLS via `lettre`).
//!
//! Architectural & security invariants:
//! - Strictly transport-only (no quota or scheduling terminology); reusable by future alert sources.
//! - Mandatory TLS only: implicit TLS (`465`) or required `STARTTLS` (`587`); never plaintext.
//! - Uses `rustls` + `ring` + `webpki-roots` (zero OpenSSL / `aws-lc-rs` / native cert stores).
//! - Compliant non-leaking `EHLO` (`[127.0.0.1]`), avoiding leaking internal workstation hostnames.
//! - Bounded total wall-clock timeout covering DNS, TCP, TLS, AUTH, and DATA; redacted diagnostics
//!   never echo SMTP passwords or untrusted remote server lines.

use std::fmt;
use std::net::Ipv4Addr;
use std::time::Duration;

use lettre::Message;
use lettre::message::{Mailbox, header::ContentType};
use lettre::transport::smtp::authentication::{Credentials, DEFAULT_MECHANISMS};
use lettre::transport::smtp::client::{AsyncSmtpConnection, TlsParameters};
use lettre::transport::smtp::extension::ClientId;
use serde::{Deserialize, Serialize};

use crate::config::{EmailNotificationSettings, SmtpTlsMode};

pub const DEFAULT_EMAIL_TIMEOUT: Duration = Duration::from_secs(30);
const SMTP_QUIT_GRACE: Duration = Duration::from_secs(1);
const RUNTIME_SHUTDOWN_GRACE: Duration = Duration::from_millis(50);

/// Generic plain-text notification payload decoupled from any specific event producer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotificationMessage {
    pub subject: String,
    pub body: String,
}

/// Stable, machine-readable delivery failure classification (safe for state files & `--json`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryErrorKind {
    InvalidConfig,
    Connect,
    Tls,
    Auth,
    Rejected,
    Timeout,
    Other,
}

impl DeliveryErrorKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidConfig => "invalid_config",
            Self::Connect => "connect",
            Self::Tls => "tls",
            Self::Auth => "auth",
            Self::Rejected => "rejected",
            Self::Timeout => "timeout",
            Self::Other => "other",
        }
    }
}

impl fmt::Display for DeliveryErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Redacted delivery error that never leaks SMTP credentials or untrusted remote payloads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliveryError {
    pub kind: DeliveryErrorKind,
    pub message: String,
}

impl DeliveryError {
    fn new(kind: DeliveryErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }
}

impl fmt::Display for DeliveryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for DeliveryError {}

/// Send one UTF-8 plain-text email over mandatory TLS with a bounded wall-clock timeout.
///
/// Must be called outside any outer Tokio runtime (creates an isolated single-threaded runtime).
pub fn send_email(
    cfg: &EmailNotificationSettings,
    msg: &NotificationMessage,
) -> Result<(), DeliveryError> {
    send_email_with_options(cfg, msg, DEFAULT_EMAIL_TIMEOUT, None)
}

/// Verify SMTP connectivity, TLS certificate/hostname, and credentials without sending an email.
///
/// Must be called outside any outer Tokio runtime.
pub fn test_email_connection(cfg: &EmailNotificationSettings) -> Result<(), DeliveryError> {
    test_email_connection_with_options(cfg, DEFAULT_EMAIL_TIMEOUT, None)
}

fn timeout_error(timeout: Duration) -> DeliveryError {
    DeliveryError::new(
        DeliveryErrorKind::Timeout,
        format!("SMTP operation timed out after {}s", timeout.as_secs()),
    )
}

fn send_email_with_options(
    cfg: &EmailNotificationSettings,
    msg: &NotificationMessage,
    timeout: Duration,
    custom_tls: Option<TlsParameters>,
) -> Result<(), DeliveryError> {
    let email = build_message(cfg, msg)?;
    let tls_params = build_tls_params(cfg, custom_tls)?;
    let creds = Credentials::new(
        cfg.username.clone(),
        cfg.password.expose_secret().to_string(),
    );
    let host = cfg.host.clone();
    let port = cfg.effective_port();
    let tls_mode = cfg.effective_tls();
    let envelope = email.envelope().clone();
    let payload = email.formatted();
    run_in_isolated_runtime(async move {
        let mut conn = tokio::time::timeout(timeout, async {
            let mut conn =
                connect_and_auth(&host, port, tls_mode, tls_params, creds, timeout).await?;
            conn.send(&envelope, &payload)
                .await
                .map_err(classify_smtp_error)?;
            Ok::<AsyncSmtpConnection, DeliveryError>(conn)
        })
        .await
        .unwrap_or_else(|_| Err(timeout_error(timeout)))?;
        // DATA has already been accepted by the server with 250; run best-effort QUIT OUTSIDE
        // the delivery timeout so cleanup latency can never turn an accepted delivery into Timeout.
        let _ = tokio::time::timeout(SMTP_QUIT_GRACE, conn.abort()).await;
        Ok(())
    })
}

fn test_email_connection_with_options(
    cfg: &EmailNotificationSettings,
    timeout: Duration,
    custom_tls: Option<TlsParameters>,
) -> Result<(), DeliveryError> {
    let tls_params = build_tls_params(cfg, custom_tls)?;
    let creds = Credentials::new(
        cfg.username.clone(),
        cfg.password.expose_secret().to_string(),
    );
    let host = cfg.host.clone();
    let port = cfg.effective_port();
    let tls_mode = cfg.effective_tls();
    run_in_isolated_runtime(async move {
        let (mut conn, ok) = tokio::time::timeout(timeout, async {
            let mut conn =
                connect_and_auth(&host, port, tls_mode, tls_params, creds, timeout).await?;
            let ok = conn.test_connected().await;
            Ok::<(AsyncSmtpConnection, bool), DeliveryError>((conn, ok))
        })
        .await
        .unwrap_or_else(|_| Err(timeout_error(timeout)))?;
        let _ = tokio::time::timeout(SMTP_QUIT_GRACE, conn.abort()).await;
        if ok {
            Ok(())
        } else {
            Err(DeliveryError::new(
                DeliveryErrorKind::Connect,
                "SMTP server did not acknowledge NOOP connectivity check",
            ))
        }
    })
}

fn run_in_isolated_runtime<F>(fut: F) -> Result<(), DeliveryError>
where
    F: std::future::Future<Output = Result<(), DeliveryError>>,
{
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| {
            DeliveryError::new(
                DeliveryErrorKind::Other,
                "failed to initialize async SMTP runtime",
            )
        })?;
    let result = rt.block_on(fut);
    // Bound runtime teardown explicitly so a stalled blocking DNS lookup (`getaddrinfo` inside
    // `tokio::net::lookup_host`) can never wait indefinitely on normal `Runtime::drop`.
    rt.shutdown_timeout(RUNTIME_SHUTDOWN_GRACE);
    result
}

fn build_message(
    cfg: &EmailNotificationSettings,
    msg: &NotificationMessage,
) -> Result<Message, DeliveryError> {
    if msg.subject.trim().is_empty() || msg.subject.chars().any(char::is_control) {
        return Err(DeliveryError::new(
            DeliveryErrorKind::InvalidConfig,
            "notification subject must be a non-empty single-line string",
        ));
    }
    let from: Mailbox = cfg.effective_from().parse().map_err(|_| {
        DeliveryError::new(
            DeliveryErrorKind::InvalidConfig,
            "invalid notifications.email.from address",
        )
    })?;
    let mut builder = Message::builder()
        .from(from)
        .subject(msg.subject.trim())
        .header(ContentType::TEXT_PLAIN);
    let recipients = cfg.effective_to();
    if recipients.is_empty() {
        return Err(DeliveryError::new(
            DeliveryErrorKind::InvalidConfig,
            "notifications.email requires at least one recipient",
        ));
    }
    for raw in recipients {
        let to: Mailbox = raw.parse().map_err(|_| {
            DeliveryError::new(
                DeliveryErrorKind::InvalidConfig,
                "invalid notifications.email.to recipient address",
            )
        })?;
        builder = builder.to(to);
    }
    builder.body(msg.body.clone()).map_err(|_| {
        DeliveryError::new(
            DeliveryErrorKind::InvalidConfig,
            "failed to build plain-text email message",
        )
    })
}

fn build_tls_params(
    cfg: &EmailNotificationSettings,
    custom_tls: Option<TlsParameters>,
) -> Result<TlsParameters, DeliveryError> {
    match custom_tls {
        Some(params) => Ok(params),
        None => TlsParameters::builder(cfg.host.clone())
            .build_rustls()
            .map_err(|_| {
                DeliveryError::new(
                    DeliveryErrorKind::Tls,
                    "failed to configure rustls TLS parameters for SMTP host",
                )
            }),
    }
}

async fn connect_and_auth(
    host: &str,
    port: u16,
    tls_mode: SmtpTlsMode,
    tls_params: TlsParameters,
    creds: Credentials,
    timeout: Duration,
) -> Result<AsyncSmtpConnection, DeliveryError> {
    let hello = ClientId::Ipv4(Ipv4Addr::LOCALHOST);
    let mut conn = match tls_mode {
        SmtpTlsMode::Implicit => AsyncSmtpConnection::connect_tokio1(
            (host, port),
            Some(timeout),
            &hello,
            Some(tls_params),
            None,
        )
        .await
        .map_err(classify_smtp_error)?,
        SmtpTlsMode::Starttls => {
            let mut c = AsyncSmtpConnection::connect_tokio1(
                (host, port),
                Some(timeout),
                &hello,
                None,
                None,
            )
            .await
            .map_err(classify_smtp_error)?;
            c.starttls(tls_params, &hello)
                .await
                .map_err(classify_smtp_error)?;
            c
        }
    };
    conn.auth(DEFAULT_MECHANISMS, &creds)
        .await
        .map_err(classify_smtp_error)?;
    Ok(conn)
}

fn classify_smtp_error(err: lettre::transport::smtp::Error) -> DeliveryError {
    if err.is_timeout() {
        return DeliveryError::new(DeliveryErrorKind::Timeout, "SMTP operation timed out");
    }
    if err.is_tls() {
        return DeliveryError::new(
            DeliveryErrorKind::Tls,
            "SMTP TLS negotiation or certificate verification failed",
        );
    }
    if let Some(code) = err.status() {
        let num = u16::from(code.severity as u8) * 100
            + u16::from(code.category as u8) * 10
            + u16::from(code.detail as u8);
        if matches!(num, 530 | 534 | 535 | 538) {
            return DeliveryError::new(
                DeliveryErrorKind::Auth,
                format!(
                    "SMTP authentication failed (status {num}); check username and app password"
                ),
            );
        }
        if (500..600).contains(&num) {
            return DeliveryError::new(
                DeliveryErrorKind::Rejected,
                format!("SMTP server rejected message or recipient (status {num})"),
            );
        }
        if (400..500).contains(&num) {
            return DeliveryError::new(
                DeliveryErrorKind::Connect,
                format!("SMTP server returned transient error (status {num})"),
            );
        }
    }
    let lower = err.to_string().to_ascii_lowercase();
    if lower.contains("tls")
        || lower.contains("certificate")
        || lower.contains("handshake")
        || lower.contains("starttls")
        || lower.contains("invalid dns name")
    {
        return DeliveryError::new(
            DeliveryErrorKind::Tls,
            "SMTP TLS negotiation or certificate verification failed",
        );
    }
    if lower.contains("auth") || lower.contains("535") || lower.contains("credentials") {
        return DeliveryError::new(
            DeliveryErrorKind::Auth,
            "SMTP authentication failed; check username and app password",
        );
    }
    if err.is_client()
        || err.is_transport_shutdown()
        || lower.contains("connection")
        || lower.contains("dns")
        || lower.contains("resolve")
    {
        return DeliveryError::new(
            DeliveryErrorKind::Connect,
            "failed to connect to SMTP server",
        );
    }
    if err.is_permanent() || err.is_response() {
        return DeliveryError::new(
            DeliveryErrorKind::Rejected,
            "SMTP server rejected the request",
        );
    }
    DeliveryError::new(DeliveryErrorKind::Other, "SMTP delivery failed")
}

#[cfg(test)]
mod tests {
    use super::*;
    use lettre::transport::smtp::client::Certificate;
    use rcgen::{CertificateParams, KeyPair};
    use sbm_model::Secret;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    #[derive(Clone, Copy)]
    enum MockMode {
        ImplicitTlsOk,
        StarttlsOk,
        RefuseStarttls,
        RejectAuth,
        RejectRcpt,
        Hang,
        HangAfterData,
    }

    struct MockSmtpServer {
        port: u16,
        ca_pem: Vec<u8>,
        transcript: Arc<Mutex<Vec<String>>>,
        handle: std::thread::JoinHandle<()>,
    }

    impl MockSmtpServer {
        fn start(mode: MockMode, cert_san: &str) -> Self {
            let ca_key = KeyPair::generate().unwrap();
            let mut ca_params =
                CertificateParams::new(vec!["mock-smtp-ca.local".to_string()]).unwrap();
            ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            let ca_cert = ca_params.self_signed(&ca_key).unwrap();
            let ca_pem = ca_cert.pem().into_bytes();
            let issuer = rcgen::Issuer::new(ca_params, ca_key);

            let leaf_key = KeyPair::generate().unwrap();
            let leaf_params = CertificateParams::new(vec![cert_san.to_string()]).unwrap();
            let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).unwrap();
            let cert_der = leaf_cert.der().clone();
            let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into());

            #[allow(deprecated)]
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let tls_cfg = rustls::ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert_der], key_der)
                .unwrap();
            let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));

            let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            std_listener.set_nonblocking(true).unwrap();
            let port = std_listener.local_addr().unwrap().port();
            let transcript = Arc::new(Mutex::new(Vec::new()));
            let log = Arc::clone(&transcript);

            let handle = std::thread::spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                rt.block_on(async move {
                    let listener = TcpListener::from_std(std_listener).unwrap();
                    let Ok(Ok((stream, _))) =
                        tokio::time::timeout(Duration::from_secs(5), listener.accept()).await
                    else {
                        return;
                    };
                    if matches!(mode, MockMode::Hang) {
                        tokio::time::sleep(Duration::from_secs(5)).await;
                        return;
                    }
                    match mode {
                        MockMode::ImplicitTlsOk
                        | MockMode::RejectAuth
                        | MockMode::RejectRcpt
                        | MockMode::HangAfterData => {
                            let Ok(tls) = acceptor.accept(stream).await else {
                                return;
                            };
                            serve_smtp_session(tls, mode, log).await;
                        }
                        MockMode::StarttlsOk | MockMode::RefuseStarttls => {
                            let mut reader = BufReader::new(stream);
                            let _ = reader
                                .get_mut()
                                .write_all(b"220 mock.local ESMTP\r\n")
                                .await;
                            loop {
                                let mut line = String::new();
                                if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                                    return;
                                }
                                let trimmed = line.trim().to_string();
                                log.lock().unwrap().push(trimmed.clone());
                                let upper = trimmed.to_ascii_uppercase();
                                if upper.starts_with("EHLO ") {
                                    if matches!(mode, MockMode::StarttlsOk) {
                                        let _ = reader
                                            .get_mut()
                                            .write_all(b"250-mock.local\r\n250 STARTTLS\r\n")
                                            .await;
                                    } else {
                                        let _ = reader
                                            .get_mut()
                                            .write_all(b"250-mock.local\r\n250 AUTH PLAIN\r\n")
                                            .await;
                                    }
                                } else if upper == "STARTTLS"
                                    && matches!(mode, MockMode::StarttlsOk)
                                {
                                    let _ = reader.get_mut().write_all(b"220 Ready\r\n").await;
                                    let raw = reader.into_inner();
                                    let Ok(tls) = acceptor.accept(raw).await else {
                                        return;
                                    };
                                    serve_smtp_session_after_starttls(tls, log).await;
                                    return;
                                } else {
                                    let _ = reader
                                        .get_mut()
                                        .write_all(b"500 Unexpected command\r\n")
                                        .await;
                                    return;
                                }
                            }
                        }
                        MockMode::Hang => unreachable!(),
                    }
                });
            });
            Self {
                port,
                ca_pem,
                transcript,
                handle,
            }
        }

        fn tls_params(&self, domain: &str) -> TlsParameters {
            TlsParameters::builder(domain.to_string())
                .add_root_certificate(Certificate::from_pem(&self.ca_pem).unwrap())
                .build_rustls()
                .unwrap()
        }

        fn finish(self) -> Vec<String> {
            let _ = self.handle.join();
            self.transcript.lock().unwrap().clone()
        }
    }

    async fn serve_smtp_session<S>(stream: S, mode: MockMode, log: Arc<Mutex<Vec<String>>>)
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        let mut reader = BufReader::new(stream);
        let _ = reader
            .get_mut()
            .write_all(b"220 mock.local ESMTP\r\n")
            .await;
        serve_smtp_loop(&mut reader, mode, log).await;
    }

    async fn serve_smtp_session_after_starttls<S>(stream: S, log: Arc<Mutex<Vec<String>>>)
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        let mut reader = BufReader::new(stream);
        serve_smtp_loop(&mut reader, MockMode::StarttlsOk, log).await;
    }

    async fn serve_smtp_loop<S>(
        reader: &mut BufReader<S>,
        mode: MockMode,
        log: Arc<Mutex<Vec<String>>>,
    ) where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        let mut in_data = false;
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                return;
            }
            if in_data {
                if line == ".\r\n" || line == ".\n" {
                    in_data = false;
                    let _ = reader.get_mut().write_all(b"250 2.0.0 OK\r\n").await;
                } else {
                    log.lock()
                        .unwrap()
                        .push(format!("DATA:{}", line.trim_end()));
                }
                continue;
            }
            let trimmed = line.trim().to_string();
            log.lock().unwrap().push(trimmed.clone());
            let upper = trimmed.to_ascii_uppercase();
            if upper.starts_with("EHLO ") {
                let _ = reader
                    .get_mut()
                    .write_all(b"250-mock.local\r\n250 AUTH PLAIN LOGIN\r\n")
                    .await;
            } else if upper.starts_with("AUTH ") {
                if matches!(mode, MockMode::RejectAuth) {
                    let _ = reader
                        .get_mut()
                        .write_all(b"535 5.7.8 Authentication failed\r\n")
                        .await;
                } else {
                    let _ = reader
                        .get_mut()
                        .write_all(b"235 2.7.0 Authentication successful\r\n")
                        .await;
                }
            } else if upper.starts_with("MAIL FROM:") {
                let _ = reader.get_mut().write_all(b"250 2.1.0 OK\r\n").await;
            } else if upper.starts_with("RCPT TO:") {
                if matches!(mode, MockMode::RejectRcpt) {
                    let _ = reader
                        .get_mut()
                        .write_all(b"550 5.1.1 User unknown\r\n")
                        .await;
                } else {
                    let _ = reader.get_mut().write_all(b"250 2.1.5 OK\r\n").await;
                }
            } else if upper == "DATA" {
                in_data = true;
                let _ = reader
                    .get_mut()
                    .write_all(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                    .await;
            } else if upper == "NOOP" {
                let _ = reader.get_mut().write_all(b"250 OK\r\n").await;
            } else if upper == "QUIT" {
                if matches!(mode, MockMode::HangAfterData) {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    return;
                }
                let _ = reader.get_mut().write_all(b"221 Bye\r\n").await;
                return;
            } else {
                let _ = reader.get_mut().write_all(b"500 Unknown\r\n").await;
            }
        }
    }

    fn test_cfg(port: u16, tls: SmtpTlsMode, secret: &str) -> EmailNotificationSettings {
        EmailNotificationSettings {
            host: "127.0.0.1".into(),
            port: Some(port),
            tls: Some(tls),
            username: "op@gmail.com".into(),
            password: Secret::new(secret.into()),
            from: Some("op@gmail.com".into()),
            to: vec!["admin@um.edu.mo".into()],
        }
    }

    #[test]
    fn implicit_tls_send_and_test_connection_use_compliant_ehlo() {
        let srv = MockSmtpServer::start(MockMode::ImplicitTlsOk, "127.0.0.1");
        let cfg = test_cfg(srv.port, SmtpTlsMode::Implicit, "SENTINEL-APP-PASS");
        let tls = srv.tls_params("127.0.0.1");
        send_email_with_options(
            &cfg,
            &NotificationMessage {
                subject: "[sbm] Test alert".into(),
                body: "Quota sync ok.".into(),
            },
            Duration::from_secs(5),
            Some(tls),
        )
        .unwrap();
        let log = srv.finish();
        assert!(log.iter().any(|l| l == "EHLO [127.0.0.1]"), "{log:?}");
        assert!(log.iter().any(|l| l.starts_with("AUTH PLAIN ")), "{log:?}");
        assert!(
            log.iter().any(|l| l == "DATA:Quota sync ok."),
            "missing body: {log:?}"
        );

        let srv2 = MockSmtpServer::start(MockMode::ImplicitTlsOk, "127.0.0.1");
        let cfg2 = test_cfg(srv2.port, SmtpTlsMode::Implicit, "SENTINEL-APP-PASS");
        let tls2 = srv2.tls_params("127.0.0.1");
        test_email_connection_with_options(&cfg2, Duration::from_secs(5), Some(tls2)).unwrap();
        let log2 = srv2.finish();
        assert!(log2.iter().any(|l| l == "NOOP"), "{log2:?}");
        assert!(!log2.iter().any(|l| l == "DATA"), "{log2:?}");
    }

    #[test]
    fn starttls_succeeds_when_upgraded_and_fails_closed_without_starttls() {
        let srv = MockSmtpServer::start(MockMode::StarttlsOk, "127.0.0.1");
        let cfg = test_cfg(srv.port, SmtpTlsMode::Starttls, "SENTINEL-STARTTLS");
        let tls = srv.tls_params("127.0.0.1");
        send_email_with_options(
            &cfg,
            &NotificationMessage {
                subject: "[sbm] STARTTLS test".into(),
                body: "Encrypted body.".into(),
            },
            Duration::from_secs(5),
            Some(tls),
        )
        .unwrap();
        let log = srv.finish();
        assert!(log.iter().any(|l| l == "STARTTLS"), "{log:?}");
        assert!(log.iter().any(|l| l == "DATA:Encrypted body."), "{log:?}");

        // Plaintext server refusing STARTTLS must fail closed before AUTH is ever sent.
        let srv2 = MockSmtpServer::start(MockMode::RefuseStarttls, "127.0.0.1");
        let cfg2 = test_cfg(srv2.port, SmtpTlsMode::Starttls, "SENTINEL-NEVER-SEND");
        let tls2 = srv2.tls_params("127.0.0.1");
        let err = send_email_with_options(
            &cfg2,
            &NotificationMessage {
                subject: "test".into(),
                body: "body".into(),
            },
            Duration::from_secs(5),
            Some(tls2),
        )
        .unwrap_err();
        let log2 = srv2.finish();
        assert!(
            !log2
                .iter()
                .any(|l| l.to_ascii_uppercase().starts_with("AUTH")),
            "must never send AUTH without STARTTLS: {log2:?}"
        );
        assert!(
            matches!(
                err.kind,
                DeliveryErrorKind::Tls | DeliveryErrorKind::Other | DeliveryErrorKind::Rejected
            ),
            "{err:?}"
        );
        assert!(!err.message.contains("SENTINEL-NEVER-SEND"));
    }

    #[test]
    fn tls_hostname_mismatch_auth_rejection_rcpt_rejection_and_timeout_are_classified_and_redacted()
    {
        // Untrusted / hostname mismatch certificate fails with Tls.
        let srv = MockSmtpServer::start(MockMode::ImplicitTlsOk, "other.example.com");
        let cfg = test_cfg(srv.port, SmtpTlsMode::Implicit, "SENTINEL-TLS-FAIL");
        let tls = srv.tls_params("127.0.0.1");
        let err = test_email_connection_with_options(&cfg, Duration::from_secs(5), Some(tls))
            .unwrap_err();
        let _ = srv.finish();
        assert_eq!(err.kind, DeliveryErrorKind::Tls, "{err:?}");
        assert!(!err.message.contains("SENTINEL-TLS-FAIL"));

        // 535 Auth failure classified as Auth and never leaks secret.
        let srv = MockSmtpServer::start(MockMode::RejectAuth, "127.0.0.1");
        let cfg = test_cfg(srv.port, SmtpTlsMode::Implicit, "SENTINEL-BAD-PASS");
        let tls = srv.tls_params("127.0.0.1");
        let err = send_email_with_options(
            &cfg,
            &NotificationMessage {
                subject: "test".into(),
                body: "body".into(),
            },
            Duration::from_secs(5),
            Some(tls),
        )
        .unwrap_err();
        let _ = srv.finish();
        assert_eq!(err.kind, DeliveryErrorKind::Auth, "{err:?}");
        assert!(!err.message.contains("SENTINEL-BAD-PASS"));

        // 550 Recipient rejected classified as Rejected.
        let srv = MockSmtpServer::start(MockMode::RejectRcpt, "127.0.0.1");
        let cfg = test_cfg(srv.port, SmtpTlsMode::Implicit, "SENTINEL-RCPT");
        let tls = srv.tls_params("127.0.0.1");
        let err = send_email_with_options(
            &cfg,
            &NotificationMessage {
                subject: "test".into(),
                body: "body".into(),
            },
            Duration::from_secs(5),
            Some(tls),
        )
        .unwrap_err();
        let _ = srv.finish();
        assert_eq!(err.kind, DeliveryErrorKind::Rejected, "{err:?}");

        // Hanging server triggers bounded timeout.
        let srv = MockSmtpServer::start(MockMode::Hang, "127.0.0.1");
        let cfg = test_cfg(srv.port, SmtpTlsMode::Implicit, "SENTINEL-TIMEOUT");
        let tls = srv.tls_params("127.0.0.1");
        let err = test_email_connection_with_options(&cfg, Duration::from_millis(250), Some(tls))
            .unwrap_err();
        assert_eq!(err.kind, DeliveryErrorKind::Timeout, "{err:?}");
    }

    #[test]
    fn accepted_data_with_hung_quit_succeeds_without_false_retry() {
        let srv = MockSmtpServer::start(MockMode::HangAfterData, "127.0.0.1");
        let cfg = test_cfg(srv.port, SmtpTlsMode::Implicit, "SENTINEL-QUIT-HANG");
        let tls = srv.tls_params("127.0.0.1");
        let started = std::time::Instant::now();
        // Delivery timeout (400ms) is deliberately shorter than SMTP_QUIT_GRACE (1s), proving
        // best-effort QUIT runs outside the delivery deadline once DATA is accepted with 250.
        send_email_with_options(
            &cfg,
            &NotificationMessage {
                subject: "[sbm] Test delivery".into(),
                body: "Body accepted before hung QUIT.".into(),
            },
            Duration::from_millis(400),
            Some(tls),
        )
        .expect("accepted DATA must succeed even if QUIT stalls past delivery timeout");
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "QUIT grace bound exceeded: {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn runtime_teardown_does_not_block_on_stalled_blocking_task() {
        let started = std::time::Instant::now();
        let err = run_in_isolated_runtime(async {
            tokio::time::timeout(Duration::from_millis(100), async {
                let _ = tokio::task::spawn_blocking(|| {
                    std::thread::sleep(Duration::from_secs(10));
                })
                .await;
                Ok(())
            })
            .await
            .unwrap_or_else(|_| Err(timeout_error(Duration::from_millis(100))))
        })
        .unwrap_err();
        assert_eq!(err.kind, DeliveryErrorKind::Timeout);
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "runtime drop blocked on stalled blocking task: {:?}",
            started.elapsed()
        );
    }
}
