//! A TLS mock device for the P4 read tests: answers by path, records requests.
#![allow(clippy::unwrap_used, dead_code)]

use rustopnsmcp_core::client::OpnsenseClient;
use rustopnsmcp_core::inventory::Device;
use rustopnsmcp_core::tools::read::ListArgs;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::io::Write as _;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// One canned answer.
pub enum Reply {
    /// HTTP 200 with this JSON body.
    Json(Value),
    /// HTTP 200 with this text body.
    Text(String),
    /// This status with a JSON error body.
    Status(u16),
    /// HTTP 200 with each body in turn; the last repeats.
    Sequence(Mutex<Vec<Value>>),
}

/// Every request seen, as `(method, path with query, body)`.
pub type Seen = Arc<Mutex<Vec<(String, String, String)>>>;

/// A running mock device and a client that trusts it.
pub struct Mock {
    pub client: OpnsenseClient,
    pub seen: Seen,
    _files: Vec<tempfile::NamedTempFile>,
}

/// A `search_*` envelope around `rows`.
pub fn envelope(rows: Value) -> Reply {
    let count = rows.as_array().unwrap().len();
    Reply::Json(json!({"rows": rows, "rowCount": count, "total": count, "current": 1}))
}

/// Default list arguments for the mock device.
pub fn list_args() -> ListArgs {
    serde_json::from_value(json!({"device": "fw-1"})).unwrap()
}

/// Start a mock that answers `routes` and 404s everything else.
pub async fn mock(routes: Vec<(&str, Reply)>) -> Mock {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    });
    let key_pair = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
        .unwrap()
        .self_signed(&key_pair)
        .unwrap();
    let key_der = rustls::pki_types::PrivatePkcs8KeyDer::from(key_pair.serialize_der()).into();
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert.der().clone()], key_der)
    .unwrap();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen: Seen = Arc::default();
    let routes: Arc<HashMap<String, Reply>> = Arc::new(
        routes
            .into_iter()
            .map(|(path, reply)| (path.to_owned(), reply))
            .collect(),
    );
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let log = Arc::clone(&seen);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let (acceptor, routes, log) = (acceptor.clone(), Arc::clone(&routes), Arc::clone(&log));
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(stream).await else {
                    return;
                };
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") && tls.read_exact(&mut byte).await.is_ok() {
                    head.push(byte[0]);
                }
                let head = String::from_utf8_lossy(&head).into_owned();
                let length = head
                    .lines()
                    .filter_map(|line| line.split_once(':'))
                    .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                    .and_then(|(_, value)| value.trim().parse::<usize>().ok())
                    .unwrap_or(0);
                let mut body = vec![0u8; length];
                let _ = tls.read_exact(&mut body).await;
                let mut words = head.split_whitespace();
                let method = words.next().unwrap_or_default().to_owned();
                let path = words.next().unwrap_or_default().to_owned();
                let (status, text) = match routes.get(&path) {
                    Some(Reply::Json(value)) => (200, value.to_string()),
                    Some(Reply::Text(text)) => (200, text.clone()),
                    Some(Reply::Sequence(bodies)) => {
                        let mut bodies = bodies.lock().unwrap();
                        let next = if bodies.len() > 1 {
                            bodies.remove(0)
                        } else {
                            bodies[0].clone()
                        };
                        (200, next.to_string())
                    }
                    Some(Reply::Status(status)) => (*status, r#"{"errorMessage":"x"}"#.to_owned()),
                    None => (404, r#"{"errorMessage":"Endpoint not found"}"#.to_owned()),
                };
                log.lock().unwrap().push((
                    method,
                    path,
                    String::from_utf8_lossy(&body).into_owned(),
                ));
                let reply = format!(
                    "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
                    text.len()
                );
                let _ = tls.write_all(reply.as_bytes()).await;
                let _ = tls.flush().await;
            });
        }
    });

    let file = |contents: &str| {
        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(contents.as_bytes()).unwrap();
        file
    };
    let (ca, key, secret) = (file(&cert.pem()), file("test-key"), file("test-secret"));
    let device: Device = serde_json::from_value(json!({
        "endpoint": format!("https://localhost:{port}"),
        "api_key_file": key.path(),
        "api_secret_file": secret.path(),
        "ca_pem_path": ca.path(),
    }))
    .unwrap();
    Mock {
        client: OpnsenseClient::new(device).unwrap(),
        seen,
        _files: vec![ca, key, secret],
    }
}
