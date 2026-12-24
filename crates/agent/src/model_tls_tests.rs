//! The model-traffic clients against a loopback TLS server that
//! records what each handshake negotiated.

use rustls::{HandshakeKind, NamedGroup};

use crate::conversation::{Message, Role};
use crate::llm::{LlmClient, LlmConfig, LlmResponse};
use crate::model_tls::{self, KX_GROUPS};
use crate::model_tls_test_server::{Server, limited_to};

const CHAT_REPLY: &str =
    r#"{"choices":[{"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}]}"#;
const HTTP1: &[&[u8]] = &[b"http/1.1"];

fn hello() -> Vec<Message> {
    vec![Message {
        role: Role::User,
        content: "hello".into(),
        tool_call_id: None,
        tool_name: None,
        tool_calls: None,
        trimmed: false,
    }]
}

/// A server on the model-traffic provider, limited to `groups` when
/// any are named.
fn server(groups: &[NamedGroup]) -> Server {
    let base = model_tls::provider();
    let provider = if groups.is_empty() {
        (*base).clone()
    } else {
        limited_to(&base, groups)
    };
    Server::start(provider, HTTP1, CHAT_REPLY)
}

fn llm(server: &Server) -> LlmClient {
    LlmClient::new_trusting(
        LlmConfig::custom(&server.url("/v1"), "m"),
        vec![server.root.clone()],
    )
    .unwrap()
}

async fn get(server: &Server) -> Result<reqwest::Response, reqwest::Error> {
    model_tls::client_builder_trusting(vec![server.root.clone()])
        .unwrap()
        .build()
        .unwrap()
        .get(server.url("/"))
        .send()
        .await
}

#[test]
fn the_group_list_is_the_hybrid_then_the_three_classical_groups() {
    let names: Vec<NamedGroup> = KX_GROUPS.iter().map(|g| g.name()).collect();
    assert_eq!(
        names,
        [
            NamedGroup::X25519MLKEM768,
            NamedGroup::X25519,
            NamedGroup::secp256r1,
            NamedGroup::secp384r1,
        ]
    );
    let provider = model_tls::provider();
    let provided: Vec<NamedGroup> = provider.kx_groups.iter().map(|g| g.name()).collect();
    assert_eq!(provided, names);
}

#[test]
fn the_client_config_offers_http1_with_the_hybrid_first() {
    let config = model_tls::client_config(Vec::new()).unwrap();
    assert_eq!(config.alpn_protocols, [b"http/1.1".to_vec()]);
    let groups: Vec<NamedGroup> = config
        .crypto_provider()
        .kx_groups
        .iter()
        .map(|g| g.name())
        .collect();
    assert_eq!(groups[0], NamedGroup::X25519MLKEM768);
}

#[tokio::test]
async fn a_chat_call_negotiates_the_hybrid_with_a_peer_that_has_it() {
    let server = server(&[]);
    let (reply, _) = llm(&server)
        .complete(&hello(), &[], None)
        .await
        .expect("the call completes");
    assert!(matches!(reply, LlmResponse::Text(text) if text == "ok"));
    let seen = server.only();
    assert_eq!(seen.group, Some(NamedGroup::X25519MLKEM768));
    assert_eq!(seen.kind, HandshakeKind::Full);
}

#[tokio::test]
async fn a_forwarded_call_negotiates_the_hybrid() {
    let server = server(&[]);
    let response = llm(&server)
        .forward(
            wirken_audit::ProxyShape::OpenaiChat,
            br#"{"model":"m","messages":[]}"#.to_vec(),
            &[],
            None,
        )
        .await
        .expect("the call is forwarded");
    assert_eq!(response.status(), 200);
    assert_eq!(server.only().group, Some(NamedGroup::X25519MLKEM768));
}

/// Changing the idle timeout rebuilds the forwarding client on the
/// same TLS configuration.
#[tokio::test]
async fn a_forwarding_client_rebuilt_for_a_timeout_still_negotiates_the_hybrid() {
    let server = server(&[]);
    let mut client = llm(&server);
    client
        .set_forward_idle_timeout(std::time::Duration::from_secs(5))
        .unwrap();
    client
        .forward(
            wirken_audit::ProxyShape::OpenaiChat,
            br#"{"model":"m","messages":[]}"#.to_vec(),
            &[],
            None,
        )
        .await
        .expect("the call is forwarded");
    assert_eq!(server.only().group, Some(NamedGroup::X25519MLKEM768));
}

#[tokio::test]
async fn the_plan_sign_in_client_negotiates_the_hybrid() {
    let server = server(&[]);
    let endpoints = crate::plan_auth::Endpoints::stub(&server.url(""));
    let http =
        crate::plan_auth::http_client_trusting(&endpoints, vec![server.root.clone()]).unwrap();
    let response = http.get(server.url("/oauth/token")).send().await.unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(server.only().group, Some(NamedGroup::X25519MLKEM768));
}

/// A peer with X25519 and not the hybrid: the share for X25519 was in
/// the first hello, so the handshake completes without a retry.
#[tokio::test]
async fn a_peer_with_x25519_only_is_reached_without_a_retry() {
    let server = server(&[NamedGroup::X25519]);
    llm(&server)
        .complete(&hello(), &[], None)
        .await
        .expect("the call completes");
    let seen = server.only();
    assert_eq!(seen.group, Some(NamedGroup::X25519));
    assert_eq!(seen.kind, HandshakeKind::Full);
}

/// A peer with only a NIST curve asks for a retry and is reached.
#[tokio::test]
async fn a_peer_with_a_nist_curve_only_is_reached_after_a_retry() {
    for group in [NamedGroup::secp256r1, NamedGroup::secp384r1] {
        let server = server(&[group]);
        llm(&server)
            .complete(&hello(), &[], None)
            .await
            .expect("the call completes");
        let seen = server.only();
        assert_eq!(seen.group, Some(group));
        assert_eq!(seen.kind, HandshakeKind::FullWithHelloRetryRequest);
    }
}

/// A peer with every classical group and no hybrid, as a classical-only
/// server is. Since rustls 0.23.49 ranks secp384r1 ahead of X25519 and
/// secp256r1 on the server side, the server picks secp384r1.
#[tokio::test]
async fn a_classical_only_peer_is_reached() {
    let classical = [
        NamedGroup::X25519,
        NamedGroup::secp256r1,
        NamedGroup::secp384r1,
    ];
    let server = Server::start(
        limited_to(&model_tls::provider(), &classical),
        HTTP1,
        CHAT_REPLY,
    );
    assert_eq!(get(&server).await.unwrap().status(), 200);
    assert_eq!(server.only().group, Some(NamedGroup::secp384r1));
}

#[tokio::test]
async fn a_certificate_from_an_unknown_root_is_refused() {
    let server = server(&[]);
    let untrusting = model_tls::client_builder().unwrap().build().unwrap();
    assert!(untrusting.get(server.url("/")).send().await.is_err());

    let other = crate::model_tls_test_server::certificate("DNS:localhost").0;
    let wrong_root = model_tls::client_builder_trusting(vec![other])
        .unwrap()
        .build()
        .unwrap();
    assert!(wrong_root.get(server.url("/")).send().await.is_err());

    let client =
        LlmClient::new(LlmConfig::custom(&server.url("/v1"), "m")).expect("the client builds");
    assert!(client.complete(&hello(), &[], None).await.is_err());
    assert!(server.seen().is_empty(), "{:?}", server.seen());
}

#[tokio::test]
async fn a_certificate_for_another_name_is_refused() {
    let server = Server::start_named(
        "DNS:other.example",
        (*model_tls::provider()).clone(),
        HTTP1,
        CHAT_REPLY,
    );
    assert!(get(&server).await.is_err());
    // By address, with a certificate that names no address.
    let by_address = model_tls::client_builder_trusting(vec![server.root.clone()])
        .unwrap()
        .build()
        .unwrap()
        .get(format!("https://127.0.0.1:{}/", server.port))
        .send()
        .await;
    assert!(by_address.is_err());
    assert!(server.seen().is_empty(), "{:?}", server.seen());
}

/// The HTTP client has no HTTP/2, so a peer that prefers it is
/// offered HTTP/1.1 alone and the call completes on it.
#[tokio::test]
async fn http1_is_negotiated_with_a_peer_that_prefers_http2() {
    let server = Server::start(
        (*model_tls::provider()).clone(),
        &[b"h2", b"http/1.1"],
        CHAT_REPLY,
    );
    assert_eq!(get(&server).await.unwrap().status(), 200);
    llm(&server)
        .complete(&hello(), &[], None)
        .await
        .expect("the call completes");
    for seen in server.seen() {
        assert_eq!(seen.alpn.as_deref(), Some(&b"http/1.1"[..]));
        assert_eq!(seen.group, Some(NamedGroup::X25519MLKEM768));
    }
    assert_eq!(server.seen().len(), 2);
}

/// The endpoint rules sit outside the TLS configuration and hold on
/// the clients built with it.
#[tokio::test]
async fn plain_http_off_loopback_is_still_refused() {
    let http = model_tls::client_builder()
        .unwrap()
        .https_only(true)
        .build()
        .unwrap();
    let err = http.get("http://127.0.0.1:9/").send().await.unwrap_err();
    assert!(err.is_builder() || err.is_request(), "{err:?}");
    assert!(LlmClient::new(LlmConfig::custom("http://llm.example.com/v1", "m")).is_err());
}
