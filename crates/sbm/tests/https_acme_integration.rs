//! Offline end-to-end integration tests for pure-Rust built-in HTTPS (TLS 1.3 + HTTP/2),
//! RFC 8555 ACMEv2 (`TLS-ALPN-01` & `HTTP-01`), live `ResolvesServerCert` hot-reload,
//! loopback-only `/health/`, silent 404 / `portal.static_dir`, and canonical 308 HTTP redirect.

use std::collections::{BTreeMap, HashMap};
use std::env;
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, head, post};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http_body_util::{BodyExt, Empty};
use hyper::Request;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rcgen::{
    BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, PKCS_ECDSA_P256_SHA256,
    PublicKeyData, SignatureAlgorithm,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use sbm::acme::{AcmeOrderConfig, issue_certificate};
use sbm::config::{
    AcmeChallengeMode, HttpsMode, HttpsSettings, Hysteria2Settings, NodeSettings, PortalSettings,
    RoutingSettings, ServerSettings, TlsSettings, TrafficStatsSettings,
};
use sbm::server::{AppState, build_health_router, build_public_router};
use sbm::store::Store;
use sbm::tls::{
    AcmeEnsureOptions, LiveCertResolver, TlsDomainTarget, TlsRuntime, ensure_target_certificate,
    load_certified_key_from_pem, serve_http_redirect, serve_https,
};
use sbm_model::{Envelope, Protocol};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio_rustls::TlsConnector;

/// Permissive TLS verifier ONLY for inspecting the self-signed `TLS-ALPN-01` validation cert
/// inside the mock ACME CA (mirrors real ACME CAs validating self-signed `acme-tls/1` certs).
#[derive(Debug)]
struct AlpnProbeVerifier;

impl ServerCertVerifier for AlpnProbeVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        #[allow(deprecated)]
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[derive(Clone)]
struct MockCaState {
    base_url: String,
    target_https_port: u16,
    target_http_port: u16,
    ca_cert_pem: String,
    ca_key_pem: String,
    inner: Arc<Mutex<MockCaInner>>,
}

#[derive(Default)]
struct MockCaInner {
    registrations: usize,
    thumbprint: String,
    nonce_counter: u64,
    order_counter: u64,
    alpn_verified: usize,
    http_verified: usize,
    fail_alpn: bool,
    orders: HashMap<String, MockOrder>,
}

struct MockOrder {
    domain: String,
    token: String,
    authz_status: String,
    status: String,
    cert_pem: Option<String>,
}

fn next_nonce(state: &MockCaState) -> String {
    let mut g = state.inner.lock().unwrap();
    g.nonce_counter += 1;
    format!("nonce-{}", g.nonce_counter)
}

fn decode_jws_parts(body: &[u8]) -> (Value, Value) {
    let outer: Value = serde_json::from_slice(body).expect("parse JWS");
    let prot_bytes = URL_SAFE_NO_PAD
        .decode(outer["protected"].as_str().unwrap())
        .unwrap();
    let prot: Value = serde_json::from_slice(&prot_bytes).unwrap();
    let payload_str = outer["payload"].as_str().unwrap();
    let payload = if payload_str.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload_str).unwrap()).unwrap()
    };
    (prot, payload)
}

fn jwk_thumbprint(jwk: &Value) -> String {
    let canonical = format!(
        r#"{{"crv":"{}","kty":"{}","x":"{}","y":"{}"}}"#,
        jwk["crv"].as_str().unwrap(),
        jwk["kty"].as_str().unwrap(),
        jwk["x"].as_str().unwrap(),
        jwk["y"].as_str().unwrap(),
    );
    URL_SAFE_NO_PAD.encode(Sha256::digest(canonical.as_bytes()))
}

fn with_nonce(
    state: &MockCaState,
    status: StatusCode,
    body: Value,
    location: Option<String>,
) -> Response {
    let mut headers = HeaderMap::new();
    headers.insert(
        "replay-nonce",
        HeaderValue::from_str(&next_nonce(state)).unwrap(),
    );
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    if let Some(loc) = location {
        headers.insert(header::LOCATION, HeaderValue::from_str(&loc).unwrap());
    }
    (status, headers, serde_json::to_vec(&body).unwrap()).into_response()
}

async fn mock_ca_directory(State(st): State<MockCaState>) -> Response {
    with_nonce(
        &st,
        StatusCode::OK,
        json!({
            "newNonce": format!("{}/new-nonce", st.base_url),
            "newAccount": format!("{}/new-account", st.base_url),
            "newOrder": format!("{}/new-order", st.base_url),
        }),
        None,
    )
}

async fn mock_ca_new_nonce(State(st): State<MockCaState>) -> Response {
    let mut headers = HeaderMap::new();
    headers.insert(
        "replay-nonce",
        HeaderValue::from_str(&next_nonce(&st)).unwrap(),
    );
    (StatusCode::OK, headers).into_response()
}

async fn mock_ca_new_account(State(st): State<MockCaState>, body: Bytes) -> Response {
    let (prot, _payload) = decode_jws_parts(&body);
    let thumb = jwk_thumbprint(&prot["jwk"]);
    {
        let mut inner = st.inner.lock().unwrap();
        inner.thumbprint = thumb;
        inner.registrations += 1;
    }
    with_nonce(
        &st,
        StatusCode::CREATED,
        json!({"status": "valid"}),
        Some(format!("{}/acct/1", st.base_url)),
    )
}

async fn mock_ca_new_order(State(st): State<MockCaState>, body: Bytes) -> Response {
    let (_prot, payload) = decode_jws_parts(&body);
    let domain = payload["identifiers"][0]["value"]
        .as_str()
        .unwrap()
        .to_string();
    let id = {
        let mut g = st.inner.lock().unwrap();
        g.order_counter += 1;
        let id = g.order_counter.to_string();
        g.orders.insert(
            id.clone(),
            MockOrder {
                domain,
                token: format!("tok-order-{id}"),
                authz_status: "pending".to_string(),
                status: "pending".to_string(),
                cert_pem: None,
            },
        );
        id
    };
    with_nonce(
        &st,
        StatusCode::CREATED,
        json!({
            "status": "pending",
            "authorizations": [format!("{}/authz/{id}", st.base_url)],
            "finalize": format!("{}/finalize/{id}", st.base_url),
        }),
        Some(format!("{}/order/{id}", st.base_url)),
    )
}

async fn mock_ca_authz(
    State(st): State<MockCaState>,
    axum::extract::Path(id): axum::extract::Path<String>,
) -> Response {
    let (domain, token, status) = {
        let g = st.inner.lock().unwrap();
        let o = &g.orders[&id];
        (o.domain.clone(), o.token.clone(), o.authz_status.clone())
    };
    with_nonce(
        &st,
        StatusCode::OK,
        json!({
            "status": status,
            "identifier": { "type": "dns", "value": domain },
            "challenges": [
                {
                    "type": "dns-persist-01",
                    "url": format!("{}/chall/persist/{id}", st.base_url),
                    "status": "pending"
                },
                {
                    "type": "tls-alpn-01",
                    "url": format!("{}/chall/alpn/{id}", st.base_url),
                    "token": token,
                    "status": status
                },
                {
                    "type": "http-01",
                    "url": format!("{}/chall/http/{id}", st.base_url),
                    "token": token,
                    "status": status
                }
            ]
        }),
        None,
    )
}

async fn mock_ca_trigger_alpn(
    State(st): State<MockCaState>,
    axum::extract::Path(id): axum::extract::Path<String>,
) -> Response {
    let (domain, token, thumbprint, fail_alpn) = {
        let g = st.inner.lock().unwrap();
        let o = &g.orders[&id];
        (
            o.domain.clone(),
            o.token.clone(),
            g.thumbprint.clone(),
            g.fail_alpn,
        )
    };
    let response = |status: &str| {
        with_nonce(
            &st,
            StatusCode::OK,
            json!({
                "type": "tls-alpn-01", "url": format!("{}/chall/alpn/{id}", st.base_url),
                "token": token, "status": status
            }),
            None,
        )
    };
    if fail_alpn {
        {
            let mut g = st.inner.lock().unwrap();
            let o = g.orders.get_mut(&id).unwrap();
            o.authz_status = "invalid".to_string();
            o.status = "invalid".to_string();
        }
        return response("invalid");
    }
    let expected_digest = Sha256::digest(format!("{token}.{thumbprint}").as_bytes());

    // Actively connect to the server's HTTPS listener with ALPN `acme-tls/1` and SNI `domain`!
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AlpnProbeVerifier))
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"acme-tls/1".to_vec()];
    let connector = TlsConnector::from(Arc::new(cfg));
    let tcp = TcpStream::connect(("127.0.0.1", st.target_https_port))
        .await
        .expect("mock CA connect TLS-ALPN-01");
    let tls = connector
        .connect(ServerName::try_from(domain).unwrap(), tcp)
        .await
        .expect("mock CA TLS-ALPN-01 handshake");
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"acme-tls/1"[..]));
    let peer_certs = tls.get_ref().1.peer_certificates().expect("challenge cert");
    let der = peer_certs[0].as_ref();
    assert!(
        der.windows(expected_digest.len())
            .any(|w| w == expected_digest.as_slice()),
        "TLS-ALPN-01 cert must contain SHA-256(token.thumbprint) in acmeIdentifier extension"
    );

    {
        let mut g = st.inner.lock().unwrap();
        g.alpn_verified += 1;
        let o = g.orders.get_mut(&id).unwrap();
        o.authz_status = "valid".to_string();
        o.status = "ready".to_string();
    }
    response("valid")
}

async fn mock_ca_trigger_http(
    State(st): State<MockCaState>,
    axum::extract::Path(id): axum::extract::Path<String>,
) -> Response {
    let (domain, token, thumbprint) = {
        let g = st.inner.lock().unwrap();
        let o = &g.orders[&id];
        (o.domain.clone(), o.token.clone(), g.thumbprint.clone())
    };
    let expected = format!("{token}.{thumbprint}");

    let stream = TcpStream::connect(("127.0.0.1", st.target_http_port))
        .await
        .expect("mock CA connect HTTP-01");
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .method("GET")
        .uri(format!("/.well-known/acme-challenge/{token}"))
        .header("host", &domain)
        .body(Empty::<bytes::Bytes>::new())
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status().as_u16(), 200);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(String::from_utf8_lossy(&body), expected);

    {
        let mut g = st.inner.lock().unwrap();
        g.http_verified += 1;
        let o = g.orders.get_mut(&id).unwrap();
        o.authz_status = "valid".to_string();
        o.status = "ready".to_string();
    }
    with_nonce(
        &st,
        StatusCode::OK,
        json!({
            "type": "http-01", "url": format!("{}/chall/http/{id}", st.base_url),
            "token": token, "status": "valid"
        }),
        None,
    )
}

async fn mock_ca_order(
    State(st): State<MockCaState>,
    axum::extract::Path(id): axum::extract::Path<String>,
) -> Response {
    let status = st.inner.lock().unwrap().orders[&id].status.clone();
    with_nonce(
        &st,
        StatusCode::OK,
        json!({
            "status": status,
            "authorizations": [format!("{}/authz/{id}", st.base_url)],
            "finalize": format!("{}/finalize/{id}", st.base_url),
            "certificate": format!("{}/cert/{id}", st.base_url),
        }),
        None,
    )
}

struct CsrPublicKey {
    raw_ec_point: Vec<u8>,
}

impl PublicKeyData for CsrPublicKey {
    fn der_bytes(&self) -> &[u8] {
        &self.raw_ec_point
    }

    fn algorithm(&self) -> &'static SignatureAlgorithm {
        &PKCS_ECDSA_P256_SHA256
    }
}

fn read_der_tlv(input: &[u8]) -> (u8, &[u8], &[u8]) {
    let tag = input[0];
    let first = input[1];
    let (len, hdr) = if first & 0x80 == 0 {
        (usize::from(first), 2usize)
    } else {
        let n = usize::from(first & 0x7F);
        let mut v = 0usize;
        for &b in &input[2..2 + n] {
            v = (v << 8) | usize::from(b);
        }
        (v, 2 + n)
    };
    (tag, &input[hdr..hdr + len], &input[hdr + len..])
}

fn extract_p256_pubkey_from_csr_der(csr_der: &[u8]) -> CsrPublicKey {
    // CertificationRequest ::= SEQUENCE { certificationRequestInfo, signatureAlgorithm, signature }
    let (_, req_body, _) = read_der_tlv(csr_der);
    // CertificationRequestInfo ::= SEQUENCE { version, subject, subjectPKInfo, attributes }
    let (_, info, _) = read_der_tlv(req_body);
    let (_, _, rest) = read_der_tlv(info); // skip version
    let (_, subject, rest) = read_der_tlv(rest);
    assert!(subject.is_empty(), "Boulder requires an empty CSR subject");
    let (_, spki, _) = read_der_tlv(rest); // SubjectPublicKeyInfo SEQUENCE
    let (_, _, rest_spki) = read_der_tlv(spki); // skip algorithm
    let (bit_tag, bit_body, _) = read_der_tlv(rest_spki);
    assert_eq!(bit_tag, 0x03, "expected BIT STRING for CSR public key");
    assert_eq!(bit_body[0], 0x00, "expected 0 unused bits");
    CsrPublicKey {
        raw_ec_point: bit_body[1..].to_vec(),
    }
}

async fn mock_ca_finalize(
    State(st): State<MockCaState>,
    axum::extract::Path(id): axum::extract::Path<String>,
    body: Bytes,
) -> Response {
    let (_prot, payload) = decode_jws_parts(&body);
    let csr_der = URL_SAFE_NO_PAD
        .decode(payload["csr"].as_str().unwrap())
        .unwrap();
    // Enforce Let's Encrypt Boulder CSR invariant: must NOT carry rcgen's default CN,
    // and must carry the requested domain in SAN!
    assert!(
        !csr_der
            .windows(b"rcgen self signed cert".len())
            .any(|w| w == b"rcgen self signed cert"),
        "ACME CSR must have an empty DistinguishedName (Boulder rejects default rcgen CN)"
    );
    let domain = st.inner.lock().unwrap().orders[&id].domain.clone();
    assert!(
        csr_der
            .windows(domain.len())
            .any(|w| w == domain.as_bytes()),
        "ACME CSR must contain requested domain {domain:?} in SAN"
    );
    let pubkey = extract_p256_pubkey_from_csr_der(&csr_der);

    let ca_key = KeyPair::from_pem(&st.ca_key_pem).unwrap();
    let mut ca_params = CertificateParams::new(vec!["mock-acme-ca.local".to_string()]).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let issuer = Issuer::new(ca_params, ca_key);

    let mut leaf_params = CertificateParams::new(vec![domain]).unwrap();
    leaf_params.not_after = rcgen::date_time_ymd(2030, 6, 15);
    let signed = leaf_params
        .signed_by(&pubkey, &issuer)
        .expect("sign leaf cert from CSR pubkey");
    let chain = format!("{}\n{}", signed.pem(), st.ca_cert_pem);

    {
        let mut g = st.inner.lock().unwrap();
        let o = g.orders.get_mut(&id).unwrap();
        o.status = "valid".to_string();
        o.cert_pem = Some(chain);
    }
    with_nonce(
        &st,
        StatusCode::OK,
        json!({
            "status": "valid",
            "authorizations": [format!("{}/authz/{id}", st.base_url)],
            "finalize": format!("{}/finalize/{id}", st.base_url),
            "certificate": format!("{}/cert/{id}", st.base_url),
        }),
        None,
    )
}

async fn mock_ca_cert(
    State(st): State<MockCaState>,
    axum::extract::Path(id): axum::extract::Path<String>,
) -> Response {
    let pem = st.inner.lock().unwrap().orders[&id]
        .cert_pem
        .clone()
        .unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        "replay-nonce",
        HeaderValue::from_str(&next_nonce(&st)).unwrap(),
    );
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/pem-certificate-chain"),
    );
    (StatusCode::OK, headers, pem).into_response()
}

fn test_https_settings(dir: &Path, static_dir: Option<std::path::PathBuf>) -> ServerSettings {
    let mut nodes = BTreeMap::new();
    nodes.insert(
        "main".to_string(),
        NodeSettings {
            note: None,
            access: None,
            name: "Main".to_string(),
            host: "vpn.example.com".to_string(),
            ip: "127.0.0.1".to_string(),
            ssh_target: None,
            provider: None,
            billing_day: None,
            plan_total_bytes: None,
            privileged_reserve: None,
            protection_source: None,
            billing_multiplier: 1.0,
            trojan_port: 18443,
            hysteria2_port: 443,
            hysteria2_port_range: None,
            naive_port: 18445,
            snell_port: None,
            connection_api_listen: "127.0.0.1:19090".to_string(),
            tls: TlsSettings {
                enabled: true,
                server_name: Some("vpn.example.com".to_string()),
                key_path: None,
                certificate_path: None,
            },
            hysteria2: Hysteria2Settings::default(),
        },
    );
    let mut s = ServerSettings {
        sing_box_version: "1.14.3".to_string(),
        minimum_sbc_version: "0.7.0".to_string(),
        default_protocol: Protocol::Trojan,
        default_node: Some("main".to_string()),
        config_root: dir.join("config"),
        releases_root: dir.join("releases"),
        upstream_cache_root: dir.join("upstream"),
        portal: PortalSettings {
            contact: None,
            node: "main".to_string(),
            host: "vpn.example.com".to_string(),
            allowed_hosts: vec!["localhost".to_string(), "127.0.0.1".to_string()],
            https: HttpsSettings {
                mode: HttpsMode::Acme,
                email: Some("ops@example.com".to_string()),
                challenge: AcmeChallengeMode::Alpn,
                staging: false,
                http_port: 80,
                https_port: 443,
                cert_path: None,
                key_path: None,
            },
            static_dir,
            health_host: "127.0.0.1".to_string(),
            health_port: 0,
        },
        routing: RoutingSettings::default(),
        notifications: Default::default(),
        quota_sync: Default::default(),
        traffic_stats: TrafficStatsSettings::default(),
        nodes,
        database_path: dir.join("sbm.db"),
        sync_trigger_path: dir.join("node-sync.trigger"),
        server_config_path: dir.join("server.json"),
        reconcile_status_path: dir.join("receipt/status.json"),
        sing_box_binary: Path::new("/usr/local/bin/sing-box").to_path_buf(),
        sing_box_service: "sing-box.service".to_string(),
        config_path: None,
    };
    s.validate().unwrap();
    s
}

async fn https_h2_get(
    port: u16,
    ca_cert_der: CertificateDer<'static>,
    path: &str,
) -> (u16, HashMap<String, String>, Vec<u8>, Vec<u8>) {
    let mut roots = RootCertStore::empty();
    roots.add(ca_cert_der).unwrap();
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    let connector = TlsConnector::from(Arc::new(cfg));
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let tls = connector
        .connect(
            ServerName::try_from("vpn.example.com".to_string()).unwrap(),
            tcp,
        )
        .await
        .expect("TLS handshake with live cert");
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
    let leaf_der = tls.get_ref().1.peer_certificates().unwrap()[0]
        .as_ref()
        .to_vec();

    let (mut sender, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
            .await
            .expect("HTTP/2 handshake");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .method("GET")
        .uri(format!("https://vpn.example.com{path}"))
        .body(Empty::<bytes::Bytes>::new())
        .unwrap();
    let resp = sender.send_request(req).await.expect("HTTP/2 request");
    let status = resp.status().as_u16();
    let mut headers = HashMap::new();
    for (k, v) in resp.headers() {
        if let Ok(s) = v.to_str() {
            headers.insert(k.as_str().to_ascii_lowercase(), s.to_string());
        }
    }
    let body = resp
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    (status, headers, body, leaf_der)
}

async fn http1_get(port: u16, host: &str, path: &str) -> (u16, HashMap<String, String>, String) {
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .method("GET")
        .uri(path)
        .header("host", host)
        .body(Empty::<bytes::Bytes>::new())
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    let status = resp.status().as_u16();
    let mut headers = HashMap::new();
    for (k, v) in resp.headers() {
        if let Ok(s) = v.to_str() {
            headers.insert(k.as_str().to_ascii_lowercase(), s.to_string());
        }
    }
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (status, headers, String::from_utf8_lossy(&body).into_owned())
}

fn mock_ca_router(ca_state: MockCaState) -> Router {
    Router::new()
        .route("/directory", get(mock_ca_directory))
        .route("/new-nonce", head(mock_ca_new_nonce))
        .route("/new-account", post(mock_ca_new_account))
        .route("/new-order", post(mock_ca_new_order))
        .route("/authz/{id}", post(mock_ca_authz))
        .route("/chall/alpn/{id}", post(mock_ca_trigger_alpn))
        .route("/chall/http/{id}", post(mock_ca_trigger_http))
        .route("/order/{id}", post(mock_ca_order))
        .route("/finalize/{id}", post(mock_ca_finalize))
        .route("/cert/{id}", post(mock_ca_cert))
        .with_state(ca_state)
}

// Use the production HTTPS server so the ACME transport negotiates real TLS and HTTP/2.
#[tokio::test]
async fn https_directory_requires_custom_ca_roots() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("https://{}", listener.local_addr().unwrap());
    let ca_key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(vec!["mock-acme-ca.local".into()]).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let root = params.self_signed(&ca_key).unwrap();
    let key = KeyPair::generate().unwrap();
    let cert = CertificateParams::new(vec!["127.0.0.1".into()])
        .unwrap()
        .signed_by(&key, &Issuer::new(params, &ca_key))
        .unwrap();
    let loaded =
        load_certified_key_from_pem(cert.pem().as_bytes(), key.serialize_pem().as_bytes()).unwrap();
    let resolver = Arc::new(LiveCertResolver::new());
    resolver.set_live_cert(loaded.key);

    let http = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let runtime = TlsRuntime::new(HttpsMode::Acme);
    let state = MockCaState {
        base_url: base_url.clone(),
        target_https_port: 0,
        target_http_port: http.local_addr().unwrap().port(),
        ca_cert_pem: root.pem(),
        ca_key_pem: ca_key.serialize_pem(),
        inner: Default::default(),
    };
    let (shutdown, rx) = watch::channel(false);
    let ca = tokio::spawn(serve_https(
        listener,
        resolver,
        mock_ca_router(state.clone()),
        rx.clone(),
    ));
    let responder = tokio::spawn(serve_http_redirect(
        http,
        runtime.http_challenges.clone(),
        "https://vpn.example.com".into(),
        rx,
    ));
    let dir = env::temp_dir().join(format!("sbm-https-ca-{}", std::process::id()));
    let mut cfg = AcmeOrderConfig {
        directory_url: format!("{base_url}/directory?token=secret"),
        domain: "vpn.example.com".into(),
        email: None,
        challenge_mode: AcmeChallengeMode::Http,
        alpn_available: false,
        http_available: true,
        account_file: dir.join("acme-account.json"),
        custom_ca_roots: vec![],
    };
    let error = issue_certificate(&cfg, &runtime).await.unwrap_err();
    assert!(
        error.contains("request to") && !error.contains("secret"),
        "{error}"
    );
    assert_eq!(state.inner.lock().unwrap().nonce_counter, 0);

    cfg.custom_ca_roots.push(root.der().clone());
    let issued = issue_certificate(&cfg, &runtime).await.unwrap();
    load_certified_key_from_pem(
        issued.fullchain_pem.as_bytes(),
        issued.privkey_pem.as_bytes(),
    )
    .unwrap();
    assert_eq!(state.inner.lock().unwrap().http_verified, 1);
    assert!(runtime.http_challenges.read().unwrap().is_empty());

    shutdown.send(true).unwrap();
    ca.await.unwrap().unwrap();
    responder.await.unwrap().unwrap();
    fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn end_to_end_acme_alpn_and_http01_h2_serving_static_dir_and_hot_reload() {
    let dir = env::temp_dir().join(format!("sbm-https-acme-e2e-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let static_dir = dir.join("public");
    fs::create_dir_all(&static_dir).unwrap();
    fs::write(static_dir.join("index.html"), "<h1>Welcome</h1>").unwrap();
    fs::write(dir.join("outside.txt"), "SECRET").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(dir.join("outside.txt"), static_dir.join("escape.txt")).unwrap();

    // 1. Ephemeral CA for our offline mock ACMEv2 server.
    let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut ca_params = CertificateParams::new(vec!["mock-acme-ca.local".to_string()]).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_cert_der = ca_cert.der().clone();

    // 2. Bind ephemeral HTTPS, HTTP-01, loopback /health/, and mock ACME CA listeners.
    let https_listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let https_port = https_listener.local_addr().unwrap().port();
    let http_listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let http_port = http_listener.local_addr().unwrap().port();
    let health_listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let health_port = health_listener.local_addr().unwrap().port();
    let ca_listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let ca_port = ca_listener.local_addr().unwrap().port();

    let mut settings = test_https_settings(&dir, Some(static_dir.clone()));
    settings.portal.https.https_port = https_port;
    settings.portal.https.http_port = http_port;
    let settings = Arc::new(settings);

    let mut store = Store::open(&settings.database_path).unwrap();
    store.ensure_all_nodes_secrets(&settings).unwrap();
    let alice = store.create_account("alice", &[Protocol::Trojan]).unwrap();
    let token = alice.subscription_token.expose_secret().clone();

    let tls_runtime = TlsRuntime::new(HttpsMode::Acme);
    let state = AppState {
        client_observer: None,
        settings: Arc::clone(&settings),
        readers: sbm::server::ReadOnlyStorePool::open(&settings.database_path, 2).unwrap(),
        telemetry: sbm::server::ReadOnlyTelemetryPool::open_telemetry(&settings.database_path, 2)
            .unwrap(),
        tls: Some(tls_runtime.clone()),
    };

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let https_srv = tokio::spawn(serve_https(
        https_listener,
        Arc::clone(&tls_runtime.resolver),
        build_public_router(state.clone()),
        shutdown_rx.clone(),
    ));
    let http_srv = tokio::spawn(serve_http_redirect(
        http_listener,
        Arc::clone(&tls_runtime.http_challenges),
        settings.canonical_public_origin(),
        shutdown_rx.clone(),
    ));
    let health_app = build_health_router(state);
    let health_srv = tokio::spawn(async move {
        let _ = axum::serve(health_listener, health_app).await;
    });

    let ca_state = MockCaState {
        base_url: format!("http://127.0.0.1:{ca_port}"),
        target_https_port: https_port,
        target_http_port: http_port,
        ca_cert_pem: ca_cert.pem(),
        ca_key_pem: ca_key.serialize_pem(),
        inner: Default::default(),
    };
    let ca_router = mock_ca_router(ca_state.clone());
    let ca_srv = tokio::spawn(async move {
        let _ = axum::serve(ca_listener, ca_router).await;
    });

    // Before issuance, loopback /health/ reports db=true and tls_ready=false.
    let (code, _, health_before) = http1_get(health_port, "127.0.0.1", "/health/").await;
    assert_eq!(code, 200);
    assert!(health_before.contains(r#""tls_ready":false"#));

    // 3. Issue first certificate via TLS-ALPN-01 (`acme-tls/1`).
    let (cert_path, key_path) = settings.portal_tls_paths();
    let target = TlsDomainTarget {
        domain: "vpn.example.com".to_string(),
        cert_path: cert_path.clone(),
        key_path: key_path.clone(),
        is_portal_primary: true,
    };
    let account_file = settings.tls_storage_dir().join("acme-account.json");
    let dir_url = format!("http://127.0.0.1:{ca_port}/directory");
    // A v0.19 account must be replaced on first use, then reused on renewal.
    fs::create_dir_all(account_file.parent().unwrap()).unwrap();
    let legacy = json!({"accounts": { &dir_url: {"pkcs8_b64": "old", "kid": "old"} }});
    fs::write(&account_file, legacy.to_string()).unwrap();
    #[cfg(unix)]
    let old_metadata = fs::metadata(&account_file).unwrap();
    let renewed = ensure_target_certificate(
        &target,
        &AcmeEnsureOptions {
            directory_url: &dir_url,
            email: Some("ops@example.com"),
            challenge_mode: AcmeChallengeMode::Alpn,
            alpn_available: true,
            http_available: true,
            account_file: &account_file,
            custom_ca_roots: &[],
            force: false,
        },
        &tls_runtime,
    )
    .await
    .expect("TLS-ALPN-01 issuance must succeed");
    assert!(renewed);
    tls_runtime.set_all_targets_ready(true);
    assert_eq!(ca_state.inner.lock().unwrap().alpn_verified, 1);
    assert!(cert_path.is_file());
    assert!(key_path.is_file());
    assert_eq!(ca_state.inner.lock().unwrap().registrations, 1);
    let stored: Value = serde_json::from_slice(&fs::read(&account_file).unwrap()).unwrap();
    let _: instant_acme::AccountCredentials =
        serde_json::from_value(stored["accounts"][&dir_url].clone()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let metadata = fs::metadata(&account_file).unwrap();
        assert_ne!(
            old_metadata.ino(),
            metadata.ino(),
            "must replace, not truncate"
        );
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
    }

    // After issuance, loopback /health/ reports tls_ready=true + cert_not_after.
    let (code, _, health_after) = http1_get(health_port, "127.0.0.1", "/health/").await;
    assert_eq!(code, 200);
    assert!(health_after.contains(r#""tls_ready":true"#));
    assert!(health_after.contains(r#""cert_not_after":""#));

    // 4. Verify TLS 1.3 + HTTP/2 (`h2`) serving on public HTTPS listener:
    //    - `/sub/<token>?format=sbc` succeeds with zero `Server` header
    //    - `/health/` returns 404 publicly
    //    - `/` serves `static_dir/index.html` while traversal & escaping symlinks return 404
    let (code_sub, hdrs_sub, body_sub, cert_der_1) = https_h2_get(
        https_port,
        ca_cert_der.clone(),
        &format!("/sub/{token}?format=sbc"),
    )
    .await;
    assert_eq!(code_sub, 200);
    assert!(
        !hdrs_sub.contains_key("server"),
        "public HTTPS response must never leak a Server header"
    );
    let env: Envelope = serde_json::from_slice(&body_sub).unwrap();
    assert_eq!(env.account.username, "alice");

    let (code_pub_health, _, _, _) =
        https_h2_get(https_port, ca_cert_der.clone(), "/health/").await;
    assert_eq!(
        code_pub_health, 404,
        "public HTTPS router must NEVER expose /health/"
    );

    let (code_root, _, body_root, _) = https_h2_get(https_port, ca_cert_der.clone(), "/").await;
    assert_eq!(code_root, 200);
    assert_eq!(String::from_utf8_lossy(&body_root), "<h1>Welcome</h1>");

    let (code_esc, _, _, _) = https_h2_get(https_port, ca_cert_der.clone(), "/escape.txt").await;
    assert_eq!(
        code_esc, 404,
        "symlinks escaping static_dir must return 404"
    );
    let (code_trav, _, _, _) =
        https_h2_get(https_port, ca_cert_der.clone(), "/../outside.txt").await;
    assert_eq!(code_trav, 404);

    // 5. Verify HTTP-01 port 80 308 canonical redirect (never reflects untrusted Host header).
    let (code_redir, hdrs_redir, _) =
        http1_get(http_port, "evil.attacker.test", "/hello?x=1").await;
    assert_eq!(code_redir, 308);
    assert_eq!(
        hdrs_redir.get("location").map(String::as_str),
        Some(format!("https://vpn.example.com:{https_port}/hello?x=1").as_str())
    );

    // 6. Simulate TLS-ALPN-01 failure in Alpn mode -> verify automatic fallback to HTTP-01
    //    AND live `ResolvesServerCert` hot-reload swaps to a new cert!
    ca_state.inner.lock().unwrap().fail_alpn = true;
    let renewed_2 = ensure_target_certificate(
        &target,
        &AcmeEnsureOptions {
            directory_url: &dir_url,
            email: Some("ops@example.com"),
            challenge_mode: AcmeChallengeMode::Alpn,
            alpn_available: true,
            http_available: true,
            account_file: &account_file,
            custom_ca_roots: &[],
            force: true,
        },
        &tls_runtime,
    )
    .await
    .expect("HTTP-01 fallback renewal after TLS-ALPN-01 failure must succeed");
    assert!(renewed_2);
    assert_eq!(ca_state.inner.lock().unwrap().registrations, 1);
    assert_eq!(ca_state.inner.lock().unwrap().order_counter, 3);
    assert_eq!(ca_state.inner.lock().unwrap().http_verified, 1);

    let (code_sub_2, _, _, cert_der_2) =
        https_h2_get(https_port, ca_cert_der, &format!("/sub/{token}?format=sbc")).await;
    assert_eq!(code_sub_2, 200);
    assert_ne!(
        cert_der_1, cert_der_2,
        "live ResolvesServerCert must hot-swap to the newly renewed certificate without restarting"
    );

    let _ = shutdown_tx.send(true);
    let _ = https_srv.await;
    let _ = http_srv.await;
    health_srv.abort();
    ca_srv.abort();
    let _ = fs::remove_dir_all(&dir);
}
