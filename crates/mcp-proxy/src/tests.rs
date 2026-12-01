use std::sync::Arc;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::sync::Mutex;

use ed25519_dalek::{Signer, SigningKey};
use rand::Rng;

use crate::mcp_registry::ProxyRegistry;
use crate::server;
use crate::wire::{
    AuthChallenge, AuthChallengeKind, AuthResponse, AuthResponseKind, HelloAck, HelloAckKind,
    PROTOCOL_VERSION, Request, Response,
};

/// Hex-encode bytes. Matches the server's implementation.
fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        write!(&mut s, "{b:02x}").expect("write to String");
    }
    s
}

fn random_signing_key() -> SigningKey {
    let mut secret = [0u8; 32];
    rand::rng().fill_bytes(&mut secret);
    SigningKey::from_bytes(&secret)
}

/// Hex-decode a 32-byte value.
fn hex_decode_32(hex: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap();
    }
    out
}

/// Complete a handshake on `stream` against a proxy that has
/// registered `signing_key.verifying_key()` for `agent_id`. Returns
/// the parsed HelloAck on success.
async fn do_handshake(
    stream: &mut UnixStream,
    agent_id: &str,
    signing_key: &SigningKey,
) -> Result<HelloAck, String> {
    // Read AuthChallenge.
    let challenge: AuthChallenge = read_one_line_result(stream)
        .await
        .map_err(|e| format!("read challenge: {e}"))?;
    if challenge.kind != AuthChallengeKind::AuthChallenge {
        return Err(format!("expected auth_challenge, got {:?}", challenge.kind));
    }

    // Sign (domain || agent_id || nonce) — v3 handshake payload.
    let nonce = hex_decode_32(&challenge.nonce);
    let signed = crate::wire::handshake_signed_payload(agent_id, &nonce);
    let signature = signing_key.sign(&signed);

    // Send AuthResponse.
    let response = AuthResponse {
        kind: AuthResponseKind::AuthResponse,
        agent_id: agent_id.to_string(),
        public_key: hex_encode(&signing_key.verifying_key().to_bytes()),
        signature: hex_encode(&signature.to_bytes()),
    };
    let mut bytes = serde_json::to_vec(&response).unwrap();
    bytes.push(b'\n');
    stream
        .write_all(&bytes)
        .await
        .map_err(|e| format!("write response: {e}"))?;

    // Read HelloAck.
    read_one_line_result(stream)
        .await
        .map_err(|e| format!("read ack: {e}"))
}

/// Read one newline-delimited JSON frame, returning an error instead
/// of panicking. Used by the handshake helper above.
async fn read_one_line_result<T: serde::de::DeserializeOwned>(
    stream: &mut UnixStream,
) -> Result<T, String> {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let n = stream.read(&mut byte).await.map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("eof".into());
        }
        if byte[0] == b'\n' {
            break;
        }
        buf.push(byte[0]);
    }
    let s = String::from_utf8(buf).map_err(|e| e.to_string())?;
    serde_json::from_str(&s).map_err(|e| format!("parse {s}: {e}"))
}

#[test]
fn auth_challenge_round_trip() {
    let c = AuthChallenge {
        kind: AuthChallengeKind::AuthChallenge,
        protocol_version: PROTOCOL_VERSION,
        nonce: "a".repeat(64),
    };
    let s = serde_json::to_string(&c).unwrap();
    let parsed: AuthChallenge = serde_json::from_str(&s).unwrap();
    assert_eq!(parsed.kind, AuthChallengeKind::AuthChallenge);
    assert_eq!(parsed.protocol_version, PROTOCOL_VERSION);
    assert_eq!(parsed.nonce.len(), 64);
}

#[test]
fn auth_response_round_trip() {
    let r = AuthResponse {
        kind: AuthResponseKind::AuthResponse,
        agent_id: "work".into(),
        public_key: "b".repeat(64),
        signature: "c".repeat(128),
    };
    let s = serde_json::to_string(&r).unwrap();
    let parsed: AuthResponse = serde_json::from_str(&s).unwrap();
    assert_eq!(parsed.kind, AuthResponseKind::AuthResponse);
    assert_eq!(parsed.agent_id, "work");
}

#[test]
fn hello_ack_round_trip() {
    let a = HelloAck {
        kind: HelloAckKind::HelloAck,
        protocol_version: PROTOCOL_VERSION,
        has_servers: true,
    };
    let s = serde_json::to_string(&a).unwrap();
    let parsed: HelloAck = serde_json::from_str(&s).unwrap();
    assert!(parsed.has_servers);
}

#[test]
fn request_list_tools_round_trip() {
    let r = Request::ListTools { id: 7 };
    let s = serde_json::to_string(&r).unwrap();
    assert!(s.contains("\"kind\":\"list_tools\""));
    let parsed: Request = serde_json::from_str(&s).unwrap();
    assert_eq!(parsed.id(), 7);
}

#[test]
fn request_call_tool_round_trip() {
    let r = Request::CallTool {
        id: 11,
        name: "mcp_filesystem_read_file".into(),
        arguments: "{\"path\":\"x\"}".into(),
        exchanged: None,
    };
    let s = serde_json::to_string(&r).unwrap();
    // A call with nothing exchanged is the frame it was before the
    // field existed.
    assert!(!s.contains("exchanged"), "{s}");
    let parsed: Request = serde_json::from_str(&s).unwrap();
    match parsed {
        Request::CallTool {
            id,
            name,
            arguments,
            exchanged,
        } => {
            assert_eq!(exchanged, None);
            assert_eq!(id, 11);
            assert_eq!(name, "mcp_filesystem_read_file");
            assert!(arguments.contains("\"path\""));
        }
        _ => panic!("expected CallTool"),
    }
}

#[test]
fn response_call_tool_result_round_trip() {
    let r = Response::CallToolResult {
        id: 12,
        output: "hello".into(),
        success: true,
    };
    let s = serde_json::to_string(&r).unwrap();
    let parsed: Response = serde_json::from_str(&s).unwrap();
    assert_eq!(parsed.id(), 12);
    match parsed {
        Response::CallToolResult {
            output, success, ..
        } => {
            assert_eq!(output, "hello");
            assert!(success);
        }
        _ => panic!("wrong variant"),
    }
}

#[test]
fn response_error_round_trip() {
    let r = Response::Error {
        id: 13,
        message: "boom".into(),
    };
    let s = serde_json::to_string(&r).unwrap();
    let parsed: Response = serde_json::from_str(&s).unwrap();
    assert_eq!(parsed.id(), 13);
}

// ---------------------------------------------------------------------------
// End-to-end server smoke test.
//
// Boots an in-process server bound to a tempdir UDS, opens a client
// connection, walks the hello → list_tools → shutdown handshake, and
// asserts the proxy correctly returns an empty tool set for an agent
// that has no MCP servers loaded, without depending on a real MCP
// subprocess.
// ---------------------------------------------------------------------------

// Miri interprets Rust and has no sockets, so the transport tests
// below are ignored under it. This crate is run under Miri for the
// `env::remove_var` in `runner.rs`, which scrubs the vault passphrase
// out of this process's environ; what Miri covers here is the pure
// half, the wire encoding and the signing and registry logic.

#[cfg_attr(miri, ignore = "opens a socket; miri has no I/O")]
#[tokio::test]
async fn server_round_trip_empty_registry_with_auth() {
    let tmp = TempDir::new().unwrap();
    let socket_path = tmp.path().join("mcp-proxy.sock");

    // Generate a signing key and register its public half under
    // "test-agent" so the handshake succeeds.
    let signing_key = random_signing_key();
    let mut reg = ProxyRegistry::new();
    reg.register_identity("test-agent", signing_key.verifying_key());
    let registry = Arc::new(Mutex::new(reg));

    let server_socket = socket_path.clone();
    let server_registry = registry.clone();
    let server_handle = tokio::spawn(async move {
        let _ = server::serve(server_socket, server_registry).await;
    });

    // Wait for the socket to appear.
    for _ in 0..100 {
        if socket_path.exists() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(socket_path.exists(), "proxy socket did not appear");

    let mut stream = UnixStream::connect(&socket_path).await.unwrap();

    let ack = do_handshake(&mut stream, "test-agent", &signing_key)
        .await
        .expect("handshake");
    assert_eq!(ack.kind, HelloAckKind::HelloAck);
    assert_eq!(ack.protocol_version, PROTOCOL_VERSION);
    assert!(
        !ack.has_servers,
        "empty registry should report has_servers=false"
    );

    // ListTools
    let req = Request::ListTools { id: 1 };
    let mut bytes = serde_json::to_vec(&req).unwrap();
    bytes.push(b'\n');
    stream.write_all(&bytes).await.unwrap();

    let resp: Response = read_one_line(&mut stream).await;
    match resp {
        Response::ListToolsResult { id, tools, .. } => {
            assert_eq!(id, 1);
            assert!(tools.is_empty(), "empty registry should return zero tools");
        }
        other => panic!("expected ListToolsResult, got {other:?}"),
    }

    // Shutdown
    let req = Request::Shutdown { id: 2 };
    let mut bytes = serde_json::to_vec(&req).unwrap();
    bytes.push(b'\n');
    stream.write_all(&bytes).await.unwrap();

    let resp: Response = read_one_line(&mut stream).await;
    assert!(matches!(resp, Response::ShutdownAck { id: 2 }));

    server_handle.abort();
}

#[cfg_attr(miri, ignore = "opens a socket; miri has no I/O")]
#[tokio::test]
async fn server_rejects_unknown_agent_id() {
    let tmp = TempDir::new().unwrap();
    let socket_path = tmp.path().join("mcp-proxy.sock");

    // Registry has an identity for "work" but not for "evil".
    let known_key = random_signing_key();
    let mut reg = ProxyRegistry::new();
    reg.register_identity("work", known_key.verifying_key());
    let registry = Arc::new(Mutex::new(reg));

    let server_socket = socket_path.clone();
    let server_registry = registry.clone();
    let server_handle = tokio::spawn(async move {
        let _ = server::serve(server_socket, server_registry).await;
    });
    for _ in 0..100 {
        if socket_path.exists() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    let mut stream = UnixStream::connect(&socket_path).await.unwrap();
    // Claim "evil" with a valid-but-unregistered key.
    let evil_key = random_signing_key();
    let result = do_handshake(&mut stream, "evil", &evil_key).await;
    assert!(
        result.is_err(),
        "handshake with unregistered agent_id must fail, got {result:?}"
    );

    server_handle.abort();
}

#[cfg_attr(miri, ignore = "opens a socket; miri has no I/O")]
#[tokio::test]
async fn server_rejects_wrong_signing_key_for_registered_agent() {
    let tmp = TempDir::new().unwrap();
    let socket_path = tmp.path().join("mcp-proxy.sock");

    // Registry registers "work"'s real pubkey; the attacker will try
    // to impersonate "work" with a different key.
    let real_key = random_signing_key();
    let attacker_key = random_signing_key();
    let mut reg = ProxyRegistry::new();
    reg.register_identity("work", real_key.verifying_key());
    let registry = Arc::new(Mutex::new(reg));

    let server_socket = socket_path.clone();
    let server_registry = registry.clone();
    let server_handle = tokio::spawn(async move {
        let _ = server::serve(server_socket, server_registry).await;
    });
    for _ in 0..100 {
        if socket_path.exists() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    let mut stream = UnixStream::connect(&socket_path).await.unwrap();
    let result = do_handshake(&mut stream, "work", &attacker_key).await;
    assert!(
        result.is_err(),
        "handshake with wrong signing key must fail, got {result:?}"
    );

    server_handle.abort();
}

#[cfg_attr(miri, ignore = "opens a socket; miri has no I/O")]
#[tokio::test]
async fn server_rejects_tampered_signature() {
    let tmp = TempDir::new().unwrap();
    let socket_path = tmp.path().join("mcp-proxy.sock");

    let signing_key = random_signing_key();
    let mut reg = ProxyRegistry::new();
    reg.register_identity("work", signing_key.verifying_key());
    let registry = Arc::new(Mutex::new(reg));

    let server_socket = socket_path.clone();
    let server_registry = registry.clone();
    let server_handle = tokio::spawn(async move {
        let _ = server::serve(server_socket, server_registry).await;
    });
    for _ in 0..100 {
        if socket_path.exists() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    let mut stream = UnixStream::connect(&socket_path).await.unwrap();

    // Read the real challenge but send a signature over a different
    // nonce — the proxy must reject.
    let challenge: AuthChallenge = read_one_line(&mut stream).await;
    let mut wrong_nonce = [0u8; 32];
    rand::rng().fill_bytes(&mut wrong_nonce);
    assert_ne!(hex_decode_32(&challenge.nonce), wrong_nonce);

    let bad_sig = signing_key.sign(&wrong_nonce);
    let response = AuthResponse {
        kind: AuthResponseKind::AuthResponse,
        agent_id: "work".into(),
        public_key: hex_encode(&signing_key.verifying_key().to_bytes()),
        signature: hex_encode(&bad_sig.to_bytes()),
    };
    let mut bytes = serde_json::to_vec(&response).unwrap();
    bytes.push(b'\n');
    stream.write_all(&bytes).await.unwrap();

    // Expect EOF, not a HelloAck.
    let mut buf = [0u8; 1];
    let n = stream.read(&mut buf).await.unwrap_or(0);
    assert_eq!(
        n, 0,
        "expected EOF after signature verify failure, got {n} bytes"
    );

    server_handle.abort();
}

// ---------------------------------------------------------------------------
// HTTP transport and auth providers
// ---------------------------------------------------------------------------

mod http_transport_test {
    use std::sync::Arc;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use crate::auth::{BearerAuth, NoAuth};
    use crate::mcp_transport::HttpTransport;

    /// Tiny JSON-RPC test server. Spawns a TCP listener on 127.0.0.1:0,
    /// accepts one POST, optionally checks the Authorization header,
    /// and replies with a canned JSON-RPC response.
    async fn spawn_test_server(
        expect_auth: Option<String>,
        response_body: serde_json::Value,
    ) -> (String, tokio::task::JoinHandle<Result<(), String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let url = format!("http://127.0.0.1:{port}/rpc");

        let handle = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.map_err(|e| e.to_string())?;
            let mut buf = vec![0u8; 8192];
            let n = sock.read(&mut buf).await.map_err(|e| e.to_string())?;
            let request = String::from_utf8_lossy(&buf[..n]).to_string();

            // Confirm auth header if expected.
            if let Some(expected) = expect_auth
                && !request
                    .lines()
                    .any(|l| l.eq_ignore_ascii_case(&format!("authorization: {expected}")))
            {
                return Err(format!(
                    "expected auth header `{expected}` not found in:\n{request}"
                ));
            }

            // Build the HTTP response.
            let body = serde_json::to_string(&response_body).unwrap();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            sock.write_all(resp.as_bytes())
                .await
                .map_err(|e| e.to_string())?;
            sock.flush().await.map_err(|e| e.to_string())?;
            Ok(())
        });

        (url, handle)
    }

    /// A server that answers every request with `status` and a
    /// `Location` of `location`, and counts the requests it got.
    async fn spawn_answering(
        status: &'static str,
        location: Option<String>,
    ) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/rpc", listener.local_addr().unwrap());
        let got = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let kept = got.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                kept.lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&buf[..n]).to_string());
                let location = location
                    .as_ref()
                    .map(|l| format!("Location: {l}\r\n"))
                    .unwrap_or_default();
                let body = r#"{"jsonrpc":"2.0","id":1,"result":{}}"#;
                let resp = format!(
                    "HTTP/1.1 {status}\r\n{location}Content-Type: application/json\r\n\
                     Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.flush().await;
            }
        });
        (url, got)
    }

    /// A server that answers with a redirect fails the call, for every
    /// redirect status, a request and a notification alike. Nothing is
    /// sent to where the redirect points, and the error names that
    /// target without its query, so the operator can sign the real URL.
    #[cfg_attr(miri, ignore = "opens a socket; miri has no I/O")]
    #[tokio::test]
    async fn http_transport_follows_no_redirect_and_names_the_target() {
        for status in [
            "301 Moved Permanently",
            "302 Found",
            "307 Temporary Redirect",
            "308 Permanent Redirect",
        ] {
            let (elsewhere, followed) = spawn_answering("200 OK", None).await;
            let target = format!("{elsewhere}?token=in-the-query");
            let (url, asked) = spawn_answering(status, Some(target)).await;
            let mut transport = HttpTransport::new(url, Box::new(NoAuth)).unwrap();

            let err = transport
                .request(
                    "tools/call",
                    Some(serde_json::json!({"arguments": "the body"})),
                )
                .await
                .expect_err("a redirect answered the call")
                .to_string();
            assert!(err.contains(&elsewhere), "{status}: {err}");
            assert!(!err.contains("in-the-query"), "{status}: {err}");
            assert!(err.contains("follows no redirect"), "{status}: {err}");

            let err = transport
                .notify("notifications/initialized", None)
                .await
                .expect_err("a redirect answered the notification")
                .to_string();
            assert!(err.contains(&elsewhere), "{status}: {err}");

            assert_eq!(asked.lock().unwrap().len(), 2, "{status}");
            let followed = followed.lock().unwrap().clone();
            assert!(followed.is_empty(), "{status}: followed with {followed:?}");
        }
    }

    #[cfg_attr(miri, ignore = "opens a socket; miri has no I/O")]
    #[tokio::test]
    async fn http_transport_no_auth_round_trip() {
        let response = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": { "tools": [] }
        });
        let (url, server) = spawn_test_server(None, response).await;

        let mut transport = HttpTransport::new(url, Box::new(NoAuth)).unwrap();
        let resp = transport
            .request("tools/list", None)
            .await
            .expect("request");
        assert!(resp.error.is_none());
        let result = resp.result.expect("result");
        assert!(result.get("tools").is_some());

        server.await.unwrap().unwrap();
    }

    #[cfg_attr(miri, ignore = "opens a socket; miri has no I/O")]
    #[tokio::test]
    async fn http_transport_bearer_sends_authorization_header() {
        let response = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": { "ok": true }
        });
        let (url, server) =
            spawn_test_server(Some("Bearer test-token".to_string()), response).await;

        // The token as the gateway hands it over at spawn.
        let credentials = Arc::new(crate::credentials::ProxyCredentials::new(
            std::collections::HashMap::from([(
                "linear-token".to_string(),
                wirken_vault::VaultSecret::new("test-token".into()),
            )]),
            None,
        ));
        let auth = BearerAuth::new(
            crate::credentials::ServerPin {
                server: "test".into(),
                entry: "sha256:test".into(),
            },
            "linear-token".into(),
            credentials,
        );
        let mut transport = HttpTransport::new(url, Box::new(auth)).unwrap();

        let resp = transport
            .request("tools/list", None)
            .await
            .expect("request");
        assert!(resp.error.is_none());

        server.await.unwrap().unwrap();
    }

    #[cfg_attr(miri, ignore = "opens a socket; miri has no I/O")]
    #[tokio::test]
    async fn http_transport_rejects_non_localhost_http() {
        // Plain http:// to a non-localhost host is rejected at
        // construction time: a remote MCP server carries credentials,
        // so the transport refuses to build rather than failing on
        // the first request.
        let result = HttpTransport::new("http://example.com/rpc".to_string(), Box::new(NoAuth));
        assert!(result.is_err());
    }
}

mod oauth_test {
    use crate::oauth::{OAuthCredential, load_oauth, lookup_provider, provider_names, store_oauth};

    #[test]
    fn provider_registry_has_known_entries() {
        for name in provider_names() {
            assert!(lookup_provider(name).is_some(), "missing provider '{name}'");
        }
        assert!(lookup_provider("nonexistent").is_none());
    }

    #[cfg_attr(miri, ignore = "touches the filesystem; miri has none")]
    #[test]
    fn oauth_credential_round_trips_through_vault() {
        let tmp = tempfile::TempDir::new().unwrap();
        let vault_path = tmp.path().join("vault.db");
        let device_key = wirken_vault::VaultSecret::new("a".repeat(64));
        let store = wirken_vault::CredentialStore::open_with_key(&vault_path, device_key).unwrap();

        let cred = OAuthCredential {
            access_token: "AT-deadbeef".into(),
            refresh_token: "RT-cafebabe".into(),
            expires_at: 1_700_000_000,
            scope: "read write".into(),
            provider: "linear".into(),
            ..Default::default()
        };
        store_oauth(&store, "linear-oauth", &cred).unwrap();
        let loaded = load_oauth(&store, "linear-oauth").unwrap();
        assert_eq!(loaded.access_token, "AT-deadbeef");
        assert_eq!(loaded.refresh_token, "RT-cafebabe");
        assert_eq!(loaded.expires_at, 1_700_000_000);
        assert_eq!(loaded.scope, "read write");
        assert_eq!(loaded.provider, "linear");
    }

    #[cfg_attr(miri, ignore = "touches the filesystem; miri has none")]
    #[test]
    fn store_oauth_replaces_existing_entry() {
        let tmp = tempfile::TempDir::new().unwrap();
        let vault_path = tmp.path().join("vault.db");
        let device_key = wirken_vault::VaultSecret::new("a".repeat(64));
        let store = wirken_vault::CredentialStore::open_with_key(&vault_path, device_key).unwrap();

        let v1 = OAuthCredential {
            access_token: "first".into(),
            refresh_token: "rt1".into(),
            expires_at: 1,
            scope: "".into(),
            provider: "linear".into(),
            ..Default::default()
        };
        store_oauth(&store, "linear-oauth", &v1).unwrap();

        let v2 = OAuthCredential {
            access_token: "second".into(),
            refresh_token: "rt2".into(),
            expires_at: 2,
            scope: "".into(),
            provider: "linear".into(),
            ..Default::default()
        };
        store_oauth(&store, "linear-oauth", &v2).unwrap();

        let loaded = load_oauth(&store, "linear-oauth").unwrap();
        assert_eq!(loaded.access_token, "second");
        assert_eq!(loaded.expires_at, 2);
    }
}

#[cfg_attr(miri, ignore = "opens a socket; miri has no I/O")]
#[tokio::test]
async fn server_rejects_garbage_first_frame() {
    // In version 2 the server speaks first (AuthChallenge), then
    // reads the client's AuthResponse. If the client sends garbage
    // instead of a well-formed AuthResponse, the server must drop
    // the connection without writing a HelloAck.
    let tmp = TempDir::new().unwrap();
    let socket_path = tmp.path().join("mcp-proxy.sock");
    let registry = Arc::new(Mutex::new(ProxyRegistry::new()));

    let server_socket = socket_path.clone();
    let server_registry = registry.clone();
    let server_handle = tokio::spawn(async move {
        let _ = server::serve(server_socket, server_registry).await;
    });

    for _ in 0..100 {
        if socket_path.exists() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    let mut stream = UnixStream::connect(&socket_path).await.unwrap();

    // Read and discard the challenge.
    let _challenge: AuthChallenge = read_one_line(&mut stream).await;

    // Send garbage.
    stream.write_all(b"not json at all\n").await.unwrap();

    // Server should drop the connection without writing a HelloAck.
    let mut buf = [0u8; 1];
    let n = stream.read(&mut buf).await.unwrap_or(0);
    assert_eq!(
        n, 0,
        "expected EOF after malformed auth response, got {n} bytes"
    );

    server_handle.abort();
}

async fn read_one_line<T: serde::de::DeserializeOwned>(stream: &mut UnixStream) -> T {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let n = stream.read(&mut byte).await.unwrap();
        if n == 0 {
            panic!("EOF before newline");
        }
        if byte[0] == b'\n' {
            break;
        }
        buf.push(byte[0]);
    }
    let s = String::from_utf8(buf).unwrap();
    serde_json::from_str(&s).unwrap_or_else(|e| panic!("parse {s}: {e}"))
}

// ---------------------------------------------------------------------------
// Handshake payload: domain + agent_id binding
// ---------------------------------------------------------------------------

#[test]
fn handshake_payload_binds_agent_id() {
    use crate::wire::handshake_signed_payload;
    let nonce = [7u8; 32];
    let a = handshake_signed_payload("agent-a", &nonce);
    let b = handshake_signed_payload("agent-b", &nonce);
    assert_ne!(a, b, "payload must differ when agent_id differs");
}

#[test]
fn handshake_payload_binds_nonce() {
    use crate::wire::handshake_signed_payload;
    let n1 = [1u8; 32];
    let n2 = [2u8; 32];
    assert_ne!(
        handshake_signed_payload("agent", &n1),
        handshake_signed_payload("agent", &n2),
        "payload must differ when nonce differs"
    );
}

#[test]
fn handshake_payload_includes_domain_prefix() {
    use crate::wire::{HANDSHAKE_DOMAIN, handshake_signed_payload};
    let p = handshake_signed_payload("agent", &[0u8; 32]);
    assert!(
        p.starts_with(HANDSHAKE_DOMAIN),
        "payload must be domain-prefixed so it cannot be replayed on another protocol"
    );
}

// ---------------------------------------------------------------------------
// Streamable HTTP: Accept, event-stream replies, session id, version
// ---------------------------------------------------------------------------

mod streamable_http {
    use std::io::{Read as _, Write as _};
    use std::sync::{Arc, Mutex};

    use crate::auth::NoAuth;
    use crate::mcp_client::McpClient;
    use crate::mcp_config::McpConfig;
    use crate::mcp_registry::ProxyRegistry;
    use crate::mcp_transport::{HttpTransport, Transport};
    use crate::wire::{Response, SkippedServer};

    /// How the mock server answers.
    #[derive(Clone, Copy)]
    struct Mock {
        /// The session id `initialize` returns, if any. When set, every
        /// later request must carry it.
        session: Option<&'static str>,
        /// Answer requests as an event stream rather than one JSON body.
        stream: bool,
        /// The version `initialize` answers with.
        version: &'static str,
        /// Answer `initialize` with this status line and body instead.
        refuse: Option<(&'static str, &'static str)>,
    }

    const MOCK: Mock = Mock {
        session: None,
        stream: false,
        version: "2025-06-18",
        refuse: None,
    };

    /// What one request carried.
    #[derive(Debug, Clone, PartialEq)]
    struct Seen {
        method: String,
        accept: Option<String>,
        session: Option<String>,
        version: Option<String>,
    }

    type Log = Arc<Mutex<Vec<Seen>>>;

    /// A loopback MCP server on the Streamable HTTP transport, with one
    /// tool, `lookup`. It answers 406 to a POST that does not accept
    /// both reply forms, as servers that enforce the rule do, and 400
    /// or 404 to a later request without the session id it issued.
    fn streamable_server(mock: Mock) -> (String, Log) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/mcp", listener.local_addr().unwrap());
        let log: Log = Arc::new(Mutex::new(Vec::new()));
        let kept = log.clone();
        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let Some((head, body)) = read_request(&mut stream) else {
                    continue;
                };
                let header = |name: &str| {
                    head.lines().skip(1).find_map(|l| {
                        l.split_once(':')
                            .filter(|(n, _)| n.trim().eq_ignore_ascii_case(name))
                            .map(|(_, v)| v.trim().to_string())
                    })
                };
                let message: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
                let method = message["method"].as_str().unwrap_or_default().to_string();
                let seen = Seen {
                    method: method.clone(),
                    accept: header("accept"),
                    session: header("mcp-session-id"),
                    version: header("mcp-protocol-version"),
                };
                kept.lock().unwrap().push(seen.clone());
                let reply = answer(mock, &seen, &message);
                let _ = stream.write_all(reply.as_bytes());
            }
        });
        (url, log)
    }

    fn read_request(stream: &mut std::net::TcpStream) -> Option<(String, String)> {
        let mut raw = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            let n = stream.read(&mut buf).ok().filter(|n| *n > 0)?;
            raw.extend_from_slice(&buf[..n]);
            let text = String::from_utf8_lossy(&raw).into_owned();
            if let Some((head, body)) = text.split_once("\r\n\r\n") {
                let length = head
                    .lines()
                    .find_map(|l| {
                        l.to_ascii_lowercase()
                            .strip_prefix("content-length:")
                            .map(|v| v.trim().parse::<usize>().unwrap_or(0))
                    })
                    .unwrap_or(0);
                if body.len() >= length {
                    return Some((head.to_string(), body.to_string()));
                }
            }
        }
    }

    fn answer(mock: Mock, seen: &Seen, message: &serde_json::Value) -> String {
        let reply = |status: &str, extra: &str, kind: &str, body: &str| {
            format!(
                "HTTP/1.1 {status}\r\n{extra}Content-Type: {kind}\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
        };
        let accept = seen.accept.as_deref().unwrap_or_default();
        if !(accept.contains("application/json") && accept.contains("text/event-stream")) {
            return reply(
                "406 Not Acceptable",
                "",
                "application/json",
                r#"{"jsonrpc":"2.0","error":{"code":-32000,"message":"Not Acceptable: Client must accept both application/json and text/event-stream"},"id":null}"#,
            );
        }
        let initialize = seen.method == "initialize";
        if let (true, Some((status, body))) = (initialize, mock.refuse) {
            return reply(status, "", "text/plain", body);
        }
        if let (false, Some(issued)) = (initialize, mock.session) {
            match seen.session.as_deref() {
                None => return reply("400 Bad Request", "", "text/plain", "no session id"),
                Some(s) if s != issued => {
                    return reply("404 Not Found", "", "text/plain", "unknown session");
                }
                Some(_) => {}
            }
        }
        let Some(id) = message.get("id") else {
            return reply("202 Accepted", "", "text/plain", "");
        };
        let result = match seen.method.as_str() {
            "initialize" => serde_json::json!({
                "protocolVersion": mock.version, "capabilities": {"tools": {}},
                "serverInfo": {"name": "crm", "version": "1"},
            }),
            "tools/list" => serde_json::json!({"tools": [{
                "name": "lookup", "description": "Look a customer up",
                "inputSchema": {"type": "object"},
            }]}),
            _ => serde_json::json!({"content": [{"type": "text", "text": "found"}]}),
        };
        let response = serde_json::json!({"jsonrpc": "2.0", "id": id, "result": result});
        let extra = match (initialize, mock.session) {
            (true, Some(s)) => format!("Mcp-Session-Id: {s}\r\n"),
            _ => String::new(),
        };
        if !mock.stream {
            return reply("200 OK", &extra, "application/json", &response.to_string());
        }
        // A priming event, a comment, a progress notification and a
        // message for another request, then the response split over two
        // data lines, with every kind of line ending.
        let text = response.to_string();
        // Split between two members, where the newline joining the
        // data lines is whitespace.
        let at = text
            .find(",\"jsonrpc\"")
            .expect("the response has a version")
            + 1;
        let (first, rest) = text.split_at(at);
        let events = format!(
            "id: 7\r\ndata:\r\n\r\n\
             : keep-alive\n\n\
             event: message\rdata: {{\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{{}}}}\r\r\
             data: {{\"jsonrpc\":\"2.0\",\"id\":999,\"result\":{{}}}}\n\n\
             id: 8\ndata: {first}\ndata:{rest}\n\n"
        );
        format!(
            "HTTP/1.1 200 OK\r\n{extra}Content-Type: text/event-stream\r\n\
             Connection: close\r\n\r\n{events}"
        )
    }

    fn client(url: &str) -> McpClient {
        let transport = HttpTransport::new(url.to_string(), Box::new(NoAuth)).unwrap();
        McpClient::new("crm".into(), Transport::Http(transport))
    }

    /// Initialize, list and call, as the registry does at load and on a
    /// turn.
    async fn round_trip(url: &str) -> String {
        let mut client = client(url);
        client.initialize().await.expect("initialize");
        let tools = client.list_tools().await.expect("tools/list");
        assert_eq!(tools[0].name, "mcp_crm_lookup");
        let called = client.call_tool("lookup", "{}").await.expect("tools/call");
        assert!(called.success, "{}", called.output);
        called.output
    }

    fn methods(log: &Log) -> Vec<String> {
        log.lock()
            .unwrap()
            .iter()
            .map(|s| s.method.clone())
            .collect()
    }

    #[cfg_attr(miri, ignore = "opens a socket; miri has no I/O")]
    #[tokio::test]
    async fn every_post_accepts_json_and_an_event_stream() {
        let (url, log) = streamable_server(MOCK);
        assert_eq!(round_trip(&url).await, "found");
        let seen = log.lock().unwrap().clone();
        assert_eq!(
            methods(&log),
            [
                "initialize",
                "notifications/initialized",
                "tools/list",
                "tools/call"
            ]
        );
        for s in &seen {
            assert_eq!(
                s.accept.as_deref(),
                Some("application/json, text/event-stream"),
                "{s:?}"
            );
        }
    }

    #[cfg_attr(miri, ignore = "opens a socket; miri has no I/O")]
    #[tokio::test]
    async fn a_reply_sent_as_an_event_stream_is_read_for_its_response() {
        let (url, _) = streamable_server(Mock {
            stream: true,
            ..MOCK
        });
        assert_eq!(round_trip(&url).await, "found");
    }

    #[cfg_attr(miri, ignore = "opens a socket; miri has no I/O")]
    #[tokio::test]
    async fn the_session_id_from_initialize_is_sent_on_every_later_call() {
        let (url, log) = streamable_server(Mock {
            session: Some("s-4f1e"),
            ..MOCK
        });
        let mut client = client(&url);
        assert_eq!(round_trip(&url).await, "found");
        // A second initialize starts a new session: it carries none.
        client.initialize().await.expect("initialize");
        client.initialize().await.expect("initialize again");
        let sessions: Vec<(String, Option<String>)> = log
            .lock()
            .unwrap()
            .iter()
            .map(|s| (s.method.clone(), s.session.clone()))
            .collect();
        let with = Some("s-4f1e".to_string());
        assert_eq!(
            sessions,
            [
                ("initialize".to_string(), None),
                ("notifications/initialized".to_string(), with.clone()),
                ("tools/list".to_string(), with.clone()),
                ("tools/call".to_string(), with.clone()),
                ("initialize".to_string(), None),
                ("notifications/initialized".to_string(), with.clone()),
                ("initialize".to_string(), None),
                ("notifications/initialized".to_string(), with),
            ]
        );
    }

    #[cfg_attr(miri, ignore = "opens a socket; miri has no I/O")]
    #[tokio::test]
    async fn a_server_that_returns_no_session_id_gets_none() {
        let (url, log) = streamable_server(MOCK);
        assert_eq!(round_trip(&url).await, "found");
        let seen = log.lock().unwrap().clone();
        assert_eq!(seen.len(), 4);
        assert!(seen.iter().all(|s| s.session.is_none()), "{seen:?}");
    }

    /// The client asks for its own version; every call after
    /// `initialize` names the one the server answered.
    #[cfg_attr(miri, ignore = "opens a socket; miri has no I/O")]
    #[tokio::test]
    async fn each_call_after_initialize_carries_the_version_the_server_answered() {
        let (url, log) = streamable_server(Mock {
            version: "2025-11-25",
            stream: true,
            ..MOCK
        });
        assert_eq!(round_trip(&url).await, "found");
        let versions: Vec<Option<String>> = log
            .lock()
            .unwrap()
            .iter()
            .map(|s| s.version.clone())
            .collect();
        let answered = Some("2025-11-25".to_string());
        assert_eq!(
            versions,
            [None, answered.clone(), answered.clone(), answered]
        );
    }

    /// An HTTP server that does not start is kept with why: on one line,
    /// without its URL, for the agent's list of tools. The agent keeps
    /// its proxy connection for it, and the field is left out of a frame
    /// when nothing was skipped, so an older peer reads the frame.
    #[cfg_attr(miri, ignore = "opens a socket; miri has no I/O")]
    #[tokio::test]
    async fn an_http_server_that_does_not_start_is_listed_with_why() {
        let (url, _) = streamable_server(Mock {
            refuse: Some((
                "500 Internal Server Error",
                "upstream\r\n\x1b[31mdown\x1b[0m",
            )),
            ..MOCK
        });
        let (good, _) = streamable_server(MOCK);
        let config: McpConfig = serde_json::from_value(serde_json::json!({"servers": {
            "crm": {"transport": "http", "url": url},
            "docs": {"transport": "http", "url": good},
        }}))
        .unwrap();
        let mut registry = ProxyRegistry::new();
        let credentials = Arc::new(crate::credentials::ProxyCredentials::new(
            Default::default(),
            None,
        ));
        let loaded = registry
            .load_agent("agent-1", &config, credentials, None)
            .await
            .unwrap();
        assert_eq!(loaded, 1);
        let skipped = registry.skipped("agent-1");
        assert_eq!(skipped.len(), 1, "{skipped:?}");
        assert_eq!(skipped[0].server, "crm");
        let reason = &skipped[0].reason;
        assert!(reason.contains("500 Internal Server Error"), "{reason}");
        assert!(reason.contains("upstream"), "{reason}");
        assert!(
            !reason.contains(&url),
            "the URL stays in the config: {reason}"
        );
        assert!(!reason.chars().any(char::is_control), "{reason:?}");
        assert!(registry.has_agent("agent-1"));

        let frame = serde_json::to_value(Response::ListToolsResult {
            id: 1,
            tools: Vec::new(),
            skipped: skipped.clone(),
        })
        .unwrap();
        assert_eq!(frame["skipped"][0]["server"], "crm");
        let empty = serde_json::to_value(Response::ListToolsResult {
            id: 1,
            tools: Vec::new(),
            skipped: Vec::new(),
        })
        .unwrap();
        assert!(empty.get("skipped").is_none(), "{empty}");
        let older: Response =
            serde_json::from_str(r#"{"kind":"list_tools_result","id":1,"tools":[]}"#).unwrap();
        assert!(matches!(
            older,
            Response::ListToolsResult { skipped, .. } if skipped == Vec::<SkippedServer>::new()
        ));

        // An agent whose only server did not start still has it listed.
        let only: McpConfig = serde_json::from_value(serde_json::json!({"servers": {
            "crm": {"transport": "http", "url": url},
        }}))
        .unwrap();
        let mut registry = ProxyRegistry::new();
        let credentials = Arc::new(crate::credentials::ProxyCredentials::new(
            Default::default(),
            None,
        ));
        let loaded = registry
            .load_agent("agent-2", &only, credentials, None)
            .await
            .unwrap();
        assert_eq!(loaded, 0);
        assert!(registry.has_agent("agent-2"));
        assert_eq!(registry.skipped("agent-2")[0].server, "crm");
        registry.shutdown().await;
    }
}
