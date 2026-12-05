//! A loopback TLS server for tests: it completes the handshake on the
//! provider it is given, records what was negotiated, and answers an
//! HTTP/1.1 request with a fixed body.
//!
//! Compiled into tests only. The `wirken-cli` tests include this file
//! by path.
#![allow(dead_code)]

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{HandshakeKind, NamedGroup};

/// One completed handshake, as the server saw it.
#[derive(Debug, Clone, PartialEq)]
pub struct Seen {
    pub group: Option<NamedGroup>,
    pub kind: HandshakeKind,
    pub alpn: Option<Vec<u8>>,
}

pub struct Server {
    pub port: u16,
    /// The server's certificate, for a client to trust.
    pub root: CertificateDer<'static>,
    seen: Arc<Mutex<Vec<Seen>>>,
}

/// `base` limited to the key exchange groups in `names`.
pub fn limited_to(base: &CryptoProvider, names: &[NamedGroup]) -> CryptoProvider {
    CryptoProvider {
        kx_groups: base
            .kx_groups
            .iter()
            .copied()
            .filter(|g| names.contains(&g.name()))
            .collect(),
        ..base.clone()
    }
}

/// A certificate and key for `san`, an OpenSSL `subjectAltName` value.
/// An end-entity certificate, trusted directly.
pub fn certificate(san: &str) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let dir = tempfile::tempdir().unwrap();
    let (cert, key) = (dir.path().join("cert.pem"), dir.path().join("key.pem"));
    let made = std::process::Command::new("openssl")
        .args(["req", "-x509", "-newkey", "ec"])
        .args(["-pkeyopt", "ec_paramgen_curve:P-256"])
        .args(["-nodes", "-days", "2", "-subj", "/CN=localhost"])
        .args(["-addext", &format!("subjectAltName={san}")])
        .args(["-addext", "basicConstraints=critical,CA:FALSE"])
        .arg("-keyout")
        .arg(&key)
        .arg("-out")
        .arg(&cert)
        .output()
        .expect("openssl is needed to make a test certificate");
    assert!(
        made.status.success(),
        "{}",
        String::from_utf8_lossy(&made.stderr)
    );
    (
        CertificateDer::from_pem_file(&cert).unwrap(),
        PrivateKeyDer::from_pem_file(&key).unwrap(),
    )
}

impl Server {
    /// Serve on a loopback port with a certificate for `localhost`,
    /// offering `alpn`, answering each request with `body`.
    pub fn start(provider: CryptoProvider, alpn: &[&[u8]], body: &'static str) -> Self {
        Self::start_named("DNS:localhost", provider, alpn, body)
    }

    /// [`Self::start`] with a certificate for `san`.
    pub fn start_named(
        san: &str,
        provider: CryptoProvider,
        alpn: &[&[u8]],
        body: &'static str,
    ) -> Self {
        let (cert, key) = certificate(san);
        let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.clone()], key)
            .unwrap();
        config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
        let config = Arc::new(config);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let record = seen.clone();
        std::thread::spawn(move || {
            for sock in listener.incoming().flatten() {
                let (config, record) = (config.clone(), record.clone());
                std::thread::spawn(move || serve(sock, config, record, body));
            }
        });
        Self {
            port,
            root: cert,
            seen,
        }
    }

    pub fn url(&self, path: &str) -> String {
        format!("https://localhost:{}{path}", self.port)
    }

    /// The handshakes completed so far.
    pub fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }

    /// The one handshake completed so far.
    pub fn only(&self) -> Seen {
        let seen = self.seen();
        assert_eq!(seen.len(), 1, "{seen:?}");
        seen[0].clone()
    }
}

fn serve(
    mut sock: std::net::TcpStream,
    config: Arc<rustls::ServerConfig>,
    record: Arc<Mutex<Vec<Seen>>>,
    body: &str,
) {
    let _ = sock.set_read_timeout(Some(std::time::Duration::from_secs(10)));
    let Ok(mut conn) = rustls::ServerConnection::new(config) else {
        return;
    };
    while conn.is_handshaking() {
        if conn.complete_io(&mut sock).is_err() {
            return;
        }
    }
    let alpn = conn.alpn_protocol().map(<[u8]>::to_vec);
    record.lock().unwrap().push(Seen {
        group: conn.negotiated_key_exchange_group().map(|g| g.name()),
        kind: conn.handshake_kind().expect("handshake is complete"),
        alpn: alpn.clone(),
    });
    if alpn.as_deref() == Some(b"h2") {
        // No HTTP/2 here: the handshake is what a test of it reads.
        return;
    }
    let mut tls = rustls::Stream::new(&mut conn, &mut sock);
    let mut request = Vec::new();
    let mut buf = [0u8; 4096];
    let head_end = loop {
        match tls.read(&mut buf) {
            Ok(0) | Err(_) => return,
            Ok(n) => request.extend_from_slice(&buf[..n]),
        }
        if let Some(at) = request.windows(4).position(|w| w == b"\r\n\r\n") {
            break at + 4;
        }
    };
    let head = String::from_utf8_lossy(&request[..head_end]).to_ascii_lowercase();
    let length = head
        .lines()
        .find_map(|l| l.strip_prefix("content-length:"))
        .and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or(0);
    while request.len() < head_end + length {
        match tls.read(&mut buf) {
            Ok(0) | Err(_) => return,
            Ok(n) => request.extend_from_slice(&buf[..n]),
        }
    }
    let _ = write!(
        tls,
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = tls.flush();
    conn.send_close_notify();
    let _ = conn.complete_io(&mut sock);
}
