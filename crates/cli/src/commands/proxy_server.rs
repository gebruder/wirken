//! The inference proxy listener.
//!
//! A client Wirken does not run sets its model base URL to this
//! listener and sends what it would send its provider: an OpenAI chat
//! completion (`POST /v1/chat/completions`), an OpenAI completion
//! (`POST /v1/completions`, a prompt for a base model) or an Anthropic
//! message (`POST /v1/messages`), streamed or not. It authenticates
//! with a token issued by `wirken proxy token issue`.
//!
//! A request that passes the token's checks is forwarded as it is, in
//! its own shape, to one of the upstreams in `proxy.json`, through the
//! provider client agent calls use ([`LlmClient::forward`]). The
//! provider's key is read from the vault for that call and put on the
//! outgoing request; the client never has it. The provider's response
//! goes back byte for byte.
//!
//! Every forwarded call is two rows on the token's lane: a
//! `ProxyRequest` before it is sent and a `ProxyResponse` once it has
//! been answered, each with the hash of the body as exchanged. Every
//! refusal is a `ProxyRefused` row.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use bytes::Bytes;
use futures_util::StreamExt;
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Full, Limited, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::header::{self, HeaderMap, HeaderValue};
use hyper::{Method, Request, Response, StatusCode};
use sha2::{Digest, Sha256};
use wirken_agent::llm::{LlmClient, LlmConfig, ProviderKeySource, provider_speaks};
use wirken_audit::{
    HashHex, PROXY_SESSION, ProxyRefusal, ProxyShape, SessionEvent, SessionId, SessionLog,
    TrustLevel, proxy_session,
};
use wirken_gateway::budget::{BudgetStore, now_unix_secs};
use wirken_gateway::leak::LeakMatcher;
use wirken_gateway::proxy::{ProxyToken, ProxyTokenStore, TokenCheck, Upstream, is_name};

/// The header a client may send to name the session its calls belong
/// to. Calls with the same token and label share a lane.
pub const SESSION_HEADER: &str = "x-wirken-session";

/// The lane a token's completions go on when the client names none: a
/// completion has no conversation to tell one lane from another by.
pub const COMPLETIONS_LANE: &str = "completions";

/// The most of a non-streamed response kept to read its token counts.
const USAGE_BODY_BYTES: usize = 8 * 1024 * 1024;

/// Response headers that describe one connection and are not passed on.
const HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// Which body of an exchange an archived object holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyKind {
    Request,
    Response,
    /// A piece of a recorded `wirken proxy run`.
    Recording,
}

impl BodyKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Request => "request",
            Self::Response => "response",
            Self::Recording => "recording",
        }
    }
}

/// Where full bodies are written, when the operator configured it.
#[async_trait::async_trait]
pub trait BodySink: Send + Sync {
    /// Keep `body`, whose SHA-256 is `sha256`, so the row carrying that
    /// hash finds it. Returns whether a readable copy is kept: `false`
    /// for a body that was redacted, which is not kept again.
    async fn put(&self, kind: BodyKind, sha256: &str, body: &[u8]) -> Result<bool, String>;
}

/// One configured upstream, ready to forward to.
pub struct UpstreamClient {
    pub upstream: Upstream,
    pub client: LlmClient,
    /// Where the provider's key is read from on each call. `None` for
    /// an upstream that takes no key.
    pub key: Option<Arc<dyn ProviderKeySource>>,
}

impl UpstreamClient {
    /// The client for `upstream`, or why its endpoint cannot be used.
    pub fn new(
        upstream: Upstream,
        key: Option<Arc<dyn ProviderKeySource>>,
        leak: Arc<LeakMatcher>,
        idle: std::time::Duration,
    ) -> anyhow::Result<Self> {
        let mut client = LlmClient::new(LlmConfig::from_provider(
            &upstream.provider,
            &upstream.base_url,
            "",
        ))
        .map_err(|e| anyhow::anyhow!("{e}"))?;
        client.set_leak_matcher(leak);
        client
            .set_forward_idle_timeout(idle)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        if let Some(key) = &key {
            client.set_key_source(key.clone());
        }
        Ok(Self {
            upstream,
            client,
            key,
        })
    }
}

/// Everything the listener works with.
pub struct ProxyState {
    pub max_body_bytes: u64,
    pub upstreams: BTreeMap<String, UpstreamClient>,
    pub tokens: ProxyTokenStore,
    pub log: Arc<dyn SessionLog>,
    /// The spend ledger. A token with a spend ceiling is refused when
    /// there is none.
    pub budget: Option<Arc<std::sync::Mutex<BudgetStore>>>,
    pub leak: Arc<LeakMatcher>,
    pub archive: Option<Arc<dyn BodySink>>,
    /// When the last refusal of an unknown token was recorded: at most
    /// one such row a second, so a stranger cannot fill the chain.
    pub last_unknown_row: std::sync::Mutex<Option<Instant>>,
    /// The MCP endpoint, when the gateway can run an agent's tools.
    pub mcp: Option<super::proxy_mcp::McpEndpoint>,
    /// What verifies a JWT of the configured identity provider. `None`
    /// when `proxy.json` has no `oidc` block: a JWT is then an unknown
    /// token like any other.
    pub identity: Option<super::proxy_oidc::IdentityVerifier>,
}

/// Who a request came from.
pub(super) enum Caller {
    /// A live token issued here, or the grant set a verified JWT was
    /// mapped to.
    Valid(Box<ProxyToken>),
    Revoked(Box<ProxyToken>),
    StoreUnreadable,
    /// A JWT that was not accepted.
    JwtRefused {
        reason: ProxyRefusal,
        status: StatusCode,
        message: String,
        identity: Option<wirken_audit::ProxyIdentity>,
    },
    /// Nothing presented, or nothing this gateway knows.
    Unknown,
}

pub(super) type ReplyBody = UnsyncBoxBody<Bytes, std::io::Error>;

pub(super) fn sha256_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// An error answer in the shape the client speaks.
fn error_reply(
    status: StatusCode,
    shape: Option<ProxyShape>,
    kind: &str,
    message: &str,
) -> Response<ReplyBody> {
    let body = match shape {
        Some(ProxyShape::AnthropicMessages) => serde_json::json!({
            "type": "error",
            "error": { "type": kind, "message": message },
        }),
        _ => serde_json::json!({
            "error": { "message": message, "type": kind, "code": kind },
        }),
    };
    let mut reply = Response::new(
        Full::new(Bytes::from(body.to_string()))
            .map_err(|never| match never {})
            .boxed_unsync(),
    );
    *reply.status_mut() = status;
    reply.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    reply
}

/// The token a client presented, from the header its SDK uses.
/// What in `body` asks the provider to act for the client, if
/// anything does: a tool the provider runs, a remote MCP server it
/// calls, or a search option.
///
/// The tools a request may name are the ones the client runs: those
/// with no `type`, a `custom` or `function` one, and, in the Anthropic
/// shape, the tools the client executes from a definition the provider
/// publishes (`bash_*`, `text_editor_*`, `computer_*`, `memory_*`).
/// Any other type is refused, one the proxy has not heard of included,
/// since a new server tool is how a provider would add one.
/// Parse JSON bytes into [`serde_json::Value`], rejecting any object
/// with a duplicate key at any nesting depth. Used by the proxy so a
/// first-key-wins upstream can never see a different `model`, `tools`,
/// or `mcp_servers` value than the last-key-wins `Value` the proxy
/// inspected while forwarding raw bytes.
fn parse_no_duplicate_keys(bytes: &[u8]) -> Result<serde_json::Value, String> {
    struct NoDupValue(serde_json::Value);

    impl<'de> serde::Deserialize<'de> for NoDupValue {
        fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
        where
            D: serde::Deserializer<'de>,
        {
            struct NoDupVisitor;

            impl<'de> serde::de::Visitor<'de> for NoDupVisitor {
                type Value = serde_json::Value;

                fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str("any valid JSON value without duplicate object keys")
                }

                fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
                    Ok(serde_json::Value::Bool(v))
                }

                fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
                    Ok(serde_json::Value::Number(v.into()))
                }

                fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
                    Ok(serde_json::Value::Number(v.into()))
                }

                fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E>
                where
                    E: serde::de::Error,
                {
                    serde_json::Number::from_f64(v)
                        .map(serde_json::Value::Number)
                        .ok_or_else(|| serde::de::Error::custom("non-finite JSON number"))
                }

                fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                    Ok(serde_json::Value::String(v.to_string()))
                }

                fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
                    Ok(serde_json::Value::String(v))
                }

                fn visit_none<E>(self) -> Result<Self::Value, E> {
                    Ok(serde_json::Value::Null)
                }

                fn visit_unit<E>(self) -> Result<Self::Value, E> {
                    Ok(serde_json::Value::Null)
                }

                fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
                where
                    A: serde::de::SeqAccess<'de>,
                {
                    let mut values = Vec::new();
                    while let Some(NoDupValue(v)) = seq.next_element()? {
                        values.push(v);
                    }
                    Ok(serde_json::Value::Array(values))
                }

                fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
                where
                    A: serde::de::MapAccess<'de>,
                {
                    let mut out = serde_json::Map::new();
                    while let Some((key, NoDupValue(value))) = map.next_entry::<String, _>()? {
                        if out.contains_key(&key) {
                            return Err(serde::de::Error::custom(format!(
                                "duplicate JSON key `{key}`"
                            )));
                        }
                        out.insert(key, value);
                    }
                    Ok(serde_json::Value::Object(out))
                }
            }

            deserializer.deserialize_any(NoDupVisitor).map(NoDupValue)
        }
    }

    let mut de = serde_json::Deserializer::from_slice(bytes);
    let value: NoDupValue = serde::Deserialize::deserialize(&mut de).map_err(|e| e.to_string())?;
    de.end().map_err(|e| e.to_string())?;
    Ok(value.0)
}

fn is_http_url(url: &str) -> bool {
    let trimmed = url.trim_start();
    trimmed
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
        || trimmed
            .get(..8)
            .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
}

fn url_field(value: &serde_json::Value) -> Option<&str> {
    match value {
        serde_json::Value::String(s) => Some(s.as_str()),
        serde_json::Value::Object(map) => map.get("url").and_then(serde_json::Value::as_str),
        _ => None,
    }
}

/// Inspect message/system content recursively (including `tool_result`
/// content arrays) for media sources the provider would fetch over the
/// network itself. Inline base64 and `data:` URLs pass.
fn provider_fetched_media(body: &serde_json::Value) -> Option<String> {
    fn walk(value: &serde_json::Value) -> Option<String> {
        match value {
            serde_json::Value::Array(items) => items.iter().find_map(walk),
            serde_json::Value::Object(map) => {
                if let Some(kind) = map.get("type").and_then(serde_json::Value::as_str)
                    && matches!(kind, "image" | "document")
                    && let Some(source) = map.get("source").and_then(serde_json::Value::as_object)
                {
                    let is_url_type = source
                        .get("type")
                        .and_then(serde_json::Value::as_str)
                        .is_some_and(|t| t.eq_ignore_ascii_case("url"));
                    let has_http_url = source
                        .get("url")
                        .and_then(serde_json::Value::as_str)
                        .is_some_and(is_http_url);
                    if is_url_type || has_http_url {
                        return Some(format!("a `{kind}` block with a url source"));
                    }
                }
                for key in ["image_url", "file_url"] {
                    if let Some(val) = map.get(key)
                        && url_field(val).is_some_and(is_http_url)
                    {
                        return Some(format!("`{key}` with an http(s) URL"));
                    }
                }
                if let Some(file) = map.get("file").and_then(serde_json::Value::as_object) {
                    for key in ["file_url", "url"] {
                        if let Some(val) = file.get(key)
                            && url_field(val).is_some_and(is_http_url)
                        {
                            return Some(format!("`file.{key}` with an http(s) URL"));
                        }
                    }
                }
                if let Some(content) = map.get("content")
                    && let Some(found) = walk(content)
                {
                    return Some(found);
                }
                None
            }
            _ => None,
        }
    }

    if let Some(system) = body.get("system")
        && let Some(found) = walk(system)
    {
        return Some(found);
    }
    if let Some(messages) = body.get("messages").and_then(serde_json::Value::as_array) {
        for message in messages {
            if let Some(content) = message.get("content")
                && let Some(found) = walk(content)
            {
                return Some(found);
            }
        }
    }
    None
}

fn provider_acts(shape: ProxyShape, body: &serde_json::Value) -> Option<String> {
    if let Some(media) = provider_fetched_media(body) {
        return Some(media);
    }
    // An empty list names nothing. Any other value is a request: an
    // empty `web_search_options` turns search on with its defaults.
    let present = |field: &str| match &body[field] {
        serde_json::Value::Null => false,
        serde_json::Value::Array(a) => !a.is_empty(),
        _ => true,
    };
    let fields: &[&str] = match shape {
        // The MCP connector: the provider calls the servers named.
        ProxyShape::AnthropicMessages => &["mcp_servers"],
        // A search model's option, and a router's web plugin.
        ProxyShape::OpenaiChat | ProxyShape::OpenaiCompletions => {
            &["web_search_options", "plugins"]
        }
    };
    if let Some(field) = fields.iter().find(|f| present(f)) {
        return Some(format!("`{field}`"));
    }
    let client_runs = |kind: &str| match shape {
        ProxyShape::AnthropicMessages => {
            kind == "custom"
                || ["bash_", "text_editor_", "computer_", "memory_"]
                    .iter()
                    .any(|p| kind.starts_with(p))
        }
        ProxyShape::OpenaiChat | ProxyShape::OpenaiCompletions => {
            matches!(kind, "function" | "custom")
        }
    };
    let tools = body["tools"].as_array()?;
    tools.iter().find_map(|tool| match &tool["type"] {
        serde_json::Value::Null => None,
        serde_json::Value::String(kind) if client_runs(kind) => None,
        other => Some(format!("a tool of type {other}")),
    })
}

pub(super) fn presented_token(headers: &HeaderMap) -> Option<String> {
    if let Some(value) = headers.get("x-api-key").and_then(|v| v.to_str().ok()) {
        return Some(value.trim().to_string());
    }
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| {
            v.strip_prefix("Bearer ")
                .or_else(|| v.strip_prefix("bearer "))
        })
        .map(|v| v.trim().to_string())
}

/// The token counts a provider reported.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Counts {
    input: Option<u32>,
    output: Option<u32>,
    cache_read: Option<u32>,
    cache_creation: Option<u32>,
}

fn as_u32(value: &serde_json::Value) -> Option<u32> {
    value.as_u64().and_then(|n| u32::try_from(n).ok())
}

impl Counts {
    /// Take what a `usage` object says, in either provider's naming.
    /// A count already known is kept when this object has none.
    fn read(&mut self, usage: &serde_json::Value) {
        if !usage.is_object() {
            return;
        }
        let pick = |names: &[&str]| names.iter().find_map(|n| as_u32(&usage[*n]));
        if let Some(n) = pick(&["input_tokens", "prompt_tokens"]) {
            self.input = Some(n);
        }
        if let Some(n) = pick(&["output_tokens", "completion_tokens"]) {
            self.output = Some(n);
        }
        if let Some(n) = pick(&["cache_read_input_tokens"])
            .or_else(|| as_u32(&usage["prompt_tokens_details"]["cached_tokens"]))
        {
            self.cache_read = Some(n);
        }
        if let Some(n) = pick(&["cache_creation_input_tokens"]) {
            self.cache_creation = Some(n);
        }
    }

    /// Read one JSON value of a response: a whole non-streamed body, or
    /// the data of one stream event.
    fn read_value(&mut self, value: &serde_json::Value) {
        self.read(&value["usage"]);
        // Anthropic's first stream event carries the message.
        self.read(&value["message"]["usage"]);
    }
}

/// Reads token counts out of a response as it passes.
enum UsageReader {
    /// A JSON body, kept until it ends.
    Json(Vec<u8>),
    /// A server-sent event stream, read a line at a time.
    Sse { partial: Vec<u8>, counts: Counts },
}

impl UsageReader {
    fn for_content_type(content_type: Option<&str>) -> Self {
        if content_type.is_some_and(|c| c.starts_with("text/event-stream")) {
            Self::Sse {
                partial: Vec::new(),
                counts: Counts::default(),
            }
        } else {
            Self::Json(Vec::new())
        }
    }

    fn feed(&mut self, chunk: &[u8]) {
        match self {
            Self::Json(body) => {
                if body.len() + chunk.len() <= USAGE_BODY_BYTES {
                    body.extend_from_slice(chunk);
                }
            }
            Self::Sse { partial, counts } => {
                partial.extend_from_slice(chunk);
                while let Some(end) = partial.iter().position(|b| *b == b'\n') {
                    let line: Vec<u8> = partial.drain(..=end).collect();
                    let line = String::from_utf8_lossy(&line);
                    if let Some(data) = line.trim_end().strip_prefix("data:")
                        && let Ok(value) = serde_json::from_str::<serde_json::Value>(data.trim())
                    {
                        counts.read_value(&value);
                    }
                }
                // A line that never ends is not kept forever.
                if partial.len() > USAGE_BODY_BYTES {
                    partial.clear();
                }
            }
        }
    }

    fn finish(self) -> Counts {
        match self {
            Self::Json(body) => {
                let mut counts = Counts::default();
                if let Ok(value) = serde_json::from_slice::<serde_json::Value>(&body) {
                    counts.read_value(&value);
                }
                counts
            }
            Self::Sse { counts, .. } => counts,
        }
    }
}

/// What a call cost in USD micros, where the pricing table has the
/// model and its currency can be had in USD, and as billed where the
/// provider prices in another currency. The two shapes count cached
/// input differently: one inside the prompt count, one beside it.
fn cost_micros(
    provider: &str,
    model: &str,
    shape: ProxyShape,
    counts: Counts,
) -> (Option<u64>, Option<wirken_audit::BilledCost>) {
    let Some(input) = counts.input else {
        return (None, None);
    };
    let output = counts.output.unwrap_or(0);
    let cache_read = counts.cache_read.unwrap_or(0);
    let input = match shape {
        ProxyShape::OpenaiChat | ProxyShape::OpenaiCompletions => input.saturating_sub(cache_read),
        ProxyShape::AnthropicMessages => input,
    };
    let Some(price) = wirken_audit::pricing::price_call(
        provider,
        model,
        input,
        output,
        counts.cache_creation.unwrap_or(0),
        cache_read,
    ) else {
        return (None, None);
    };
    (
        price.usd.map(|(_, _, total)| total),
        price
            .billed
            .map(|b| wirken_audit::BilledCost::from_price(&b)),
    )
}

/// One forwarded call, from the request row to the response row.
struct Exchange {
    state: Arc<ProxyState>,
    session: String,
    request_id: String,
    token: ProxyToken,
    provider: String,
    model: String,
    shape: ProxyShape,
    started: Instant,
    status: u16,
    hasher: Sha256,
    bytes: u64,
    usage: UsageReader,
    /// The whole body, kept only when it is archived.
    body: Option<Vec<u8>>,
    /// The length the provider declared for its answer, when it did.
    expected: Option<u64>,
}

impl Exchange {
    fn feed(&mut self, chunk: &[u8]) {
        self.hasher.update(chunk);
        self.bytes += chunk.len() as u64;
        self.usage.feed(chunk);
        if let Some(body) = &mut self.body {
            body.extend_from_slice(chunk);
        }
    }

    /// Record the answer: archive it, charge the token, write the row.
    async fn finish(self, complete: bool) {
        let sha256 = hex(&self.hasher.finalize());
        let counts = self.usage.finish();
        let (cost, billed) = cost_micros(&self.provider, &self.model, self.shape, counts);
        let mut archived = false;
        if let (Some(archive), Some(body)) = (&self.state.archive, &self.body) {
            match archive.put(BodyKind::Response, &sha256, body).await {
                Ok(kept) => archived = kept,
                Err(e) => tracing::error!(
                    token = %self.token.id,
                    request_id = %self.request_id,
                    "proxy: the {} body was not archived: {e}",
                    BodyKind::Response.as_str()
                ),
            }
        }
        if let (Some(micros), Some(budget)) = (cost, &self.state.budget)
            && micros > 0
        {
            let window = self.token.window.window_start(now_unix_secs());
            let charged = budget
                .lock()
                .map_err(|_| "ledger mutex poisoned".to_string())
                .and_then(|b| {
                    b.add_spend(&self.token.budget_key(), window, micros)
                        .map_err(|e| e.to_string())
                });
            if let Err(e) = charged {
                tracing::error!(token = %self.token.id, "proxy: spend not recorded: {e}");
            }
        }
        let row = SessionEvent::ProxyResponse {
            request_id: self.request_id.clone(),
            token_id: self.token.id.clone(),
            status: self.status,
            latency_ms: self.started.elapsed().as_millis() as u64,
            input_tokens: counts.input,
            output_tokens: counts.output,
            cache_read_input_tokens: counts.cache_read,
            cache_creation_input_tokens: counts.cache_creation,
            total_cost_usd_micros: cost,
            billed,
            response_sha256: HashHex(sha256),
            response_bytes: self.bytes,
            complete,
            archived,
            identity: self.token.identity.clone(),
        };
        if let Err(e) = self.state.record(&self.session, row) {
            tracing::error!(
                token = %self.token.id,
                request_id = %self.request_id,
                "proxy: the response row was not written: {e}"
            );
        }
    }
}

/// Holds an [`Exchange`] while its response is streamed. If the stream
/// is dropped before it ends, because the client went away, what was
/// exchanged up to then is still recorded.
struct Open(Option<Exchange>);

impl Drop for Open {
    fn drop(&mut self) {
        if let Some(exchange) = self.0.take() {
            tokio::spawn(exchange.finish(false));
        }
    }
}

impl ProxyState {
    pub(super) fn record(&self, session: &str, event: SessionEvent) -> Result<(), String> {
        let handle = self.log.handle_for(SessionId::new(session.to_string()));
        self.log
            .append(&handle, TrustLevel::System, event)
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    /// Record a refusal and build the answer. The message says what
    /// was refused and why; nothing was forwarded.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn refuse(
        &self,
        session: &str,
        token: Option<&ProxyToken>,
        shape: Option<ProxyShape>,
        model: Option<&str>,
        reason: ProxyRefusal,
        status: StatusCode,
        message: &str,
    ) -> Response<ReplyBody> {
        tracing::warn!(
            token = token.map(|t| t.id.as_str()).unwrap_or("none"),
            reason = reason.as_str(),
            "proxy: request refused: {message}"
        );
        // A stranger's requests are rows too, but not one each.
        let record = token.is_some() || self.stranger_row_due();
        if record
            && let Err(e) = self.record(
                session,
                SessionEvent::ProxyRefused {
                    token_id: token.map(|t| t.id.clone()),
                    shape,
                    model: model.map(str::to_string),
                    reason,
                    identity: token.and_then(|t| t.identity.clone()),
                },
            )
        {
            tracing::error!("proxy: refusal not recorded: {e}");
        }
        error_reply(status, shape, reason.as_str(), message)
    }

    /// Whether a refusal of a caller with no grants is recorded now:
    /// at most one such row a second, whatever was presented.
    fn stranger_row_due(&self) -> bool {
        let mut last = self
            .last_unknown_row
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let due = last.is_none_or(|at| at.elapsed().as_secs() >= 1);
        if due {
            *last = Some(Instant::now());
        }
        due
    }

    /// What a caller with nothing usable is told to send.
    pub(super) fn no_credential(&self) -> &'static str {
        if self.identity.is_some() {
            "no valid Wirken proxy token or JWT of the configured issuer: send one as a \
             bearer token or as x-api-key"
        } else {
            "no valid Wirken proxy token: send one as a bearer token or as x-api-key"
        }
    }

    /// Refuse a caller that has no grants here: nothing presented, an
    /// unknown token, or a JWT that was not accepted. The row is on the
    /// `gateway-proxy` lane and is rate-limited; `identity` says whose
    /// JWT it was, where it was verified and given nothing.
    pub(super) fn refuse_stranger(
        &self,
        shape: Option<ProxyShape>,
        reason: ProxyRefusal,
        status: StatusCode,
        message: &str,
        identity: Option<wirken_audit::ProxyIdentity>,
    ) -> Response<ReplyBody> {
        tracing::warn!(
            reason = reason.as_str(),
            "proxy: request refused: {message}"
        );
        if self.stranger_row_due()
            && let Err(e) = self.record(
                PROXY_SESSION,
                SessionEvent::ProxyRefused {
                    token_id: None,
                    shape,
                    model: None,
                    reason,
                    identity,
                },
            )
        {
            tracing::error!("proxy: refusal not recorded: {e}");
        }
        error_reply(status, shape, reason.as_str(), message)
    }

    /// Who sent a request with these headers. A token issued here is
    /// looked up; anything else that has the outline of a JWT is
    /// verified, where an identity provider is configured.
    pub(super) async fn caller(&self, headers: &HeaderMap) -> Caller {
        let Some(presented) = presented_token(headers) else {
            return Caller::Unknown;
        };
        if let Some(identity) = &self.identity
            && !presented.starts_with(wirken_gateway::proxy::TOKEN_PREFIX)
            && wirken_gateway::proxy_identity::looks_like_jwt(&presented)
        {
            return match identity.check(&presented, &self.tokens).await {
                super::proxy_oidc::Presented::Caller(token) => Caller::Valid(token),
                super::proxy_oidc::Presented::Refused {
                    reason,
                    status,
                    message,
                    identity,
                } => Caller::JwtRefused {
                    reason,
                    status,
                    message,
                    identity,
                },
            };
        }
        match self.tokens.check(&presented) {
            Ok(TokenCheck::Valid(token)) => Caller::Valid(Box::new(token)),
            Ok(TokenCheck::Revoked(token)) => Caller::Revoked(Box::new(token)),
            Ok(TokenCheck::Unknown) => Caller::Unknown,
            Err(e) => {
                tracing::error!("proxy: token store: {e}");
                Caller::StoreUnreadable
            }
        }
    }

    /// The first of the token's upstreams that takes `shape`.
    fn upstream_for(
        &self,
        token: &ProxyToken,
        shape: ProxyShape,
    ) -> Option<(&str, &UpstreamClient)> {
        token.upstreams.iter().find_map(|name| {
            let (name, upstream) = self.upstreams.get_key_value(name)?;
            provider_speaks(&upstream.upstream.provider, shape).then_some((name.as_str(), upstream))
        })
    }

    /// Why the token may not make another call in this window, if it
    /// may not. A ledger that cannot be read refuses the call.
    fn over_budget(&self, token: &ProxyToken, provider: &str, model: &str) -> Option<String> {
        let window = token.window.window_start(now_unix_secs());
        if let Some(ceiling) = token.ceiling_calls {
            match self.tokens.window_calls(&token.id, window) {
                Ok(calls) if calls < ceiling => {}
                Ok(calls) => {
                    return Some(format!(
                        "{} has made {calls} of its {ceiling} calls this {}",
                        token.held_by(),
                        token.window.label()
                    ));
                }
                Err(e) => return Some(format!("the call count could not be read: {e}")),
            }
        }
        if let Some(ceiling) = token.ceiling_usd_micros {
            if let Some(reason) = wirken_audit::pricing::unpriced_reason(provider, model) {
                return Some(format!(
                    "{} has a spend ceiling and {reason}, so its calls cannot be counted \
                     against it",
                    token.held_by()
                ));
            }
            let spent = self
                .budget
                .as_ref()
                .ok_or_else(|| "there is no spend ledger".to_string())
                .and_then(|b| {
                    b.lock()
                        .map_err(|_| "ledger mutex poisoned".to_string())?
                        .window_spend(&token.budget_key(), window)
                        .map_err(|e| e.to_string())
                });
            match spent {
                Ok(spent) if spent < ceiling => {}
                Ok(spent) => {
                    return Some(format!(
                        "{} has spent ${:.2} of its ${:.2} this {}",
                        token.held_by(),
                        spent as f64 / 1e6,
                        ceiling as f64 / 1e6,
                        token.window.label()
                    ));
                }
                Err(e) => return Some(format!("the spend ledger could not be read: {e}")),
            }
        }
        None
    }

    /// Answer one request.
    async fn handle(self: &Arc<Self>, req: Request<Incoming>) -> Response<ReplyBody> {
        if req.uri().path() == super::proxy_mcp::MCP_PATH {
            return self.handle_mcp(req).await;
        }
        let shape = match (req.method(), req.uri().path()) {
            (&Method::POST, "/v1/chat/completions") => ProxyShape::OpenaiChat,
            (&Method::POST, "/v1/completions") => ProxyShape::OpenaiCompletions,
            (&Method::POST, "/v1/messages") => ProxyShape::AnthropicMessages,
            _ => {
                return error_reply(
                    StatusCode::NOT_FOUND,
                    None,
                    "not_found",
                    "this listener serves POST /v1/chat/completions, POST /v1/completions and \
                     POST /v1/messages",
                );
            }
        };

        let token = match self.caller(req.headers()).await {
            Caller::Valid(token) => *token,
            Caller::Revoked(token) => {
                return self.refuse(
                    &proxy_session(&token.id, None),
                    Some(&token),
                    Some(shape),
                    None,
                    ProxyRefusal::RevokedToken,
                    StatusCode::UNAUTHORIZED,
                    "this token was revoked",
                );
            }
            Caller::StoreUnreadable => {
                return error_reply(
                    StatusCode::SERVICE_UNAVAILABLE,
                    Some(shape),
                    "unavailable",
                    "the token store could not be read",
                );
            }
            Caller::JwtRefused {
                reason,
                status,
                message,
                identity,
            } => {
                return self.refuse_stranger(Some(shape), reason, status, &message, identity);
            }
            Caller::Unknown => {
                return self.refuse_stranger(
                    Some(shape),
                    ProxyRefusal::UnknownToken,
                    StatusCode::UNAUTHORIZED,
                    self.no_credential(),
                    None,
                );
            }
        };

        let label = req
            .headers()
            .get(SESSION_HEADER)
            .and_then(|v| v.to_str().ok())
            .filter(|label| is_name(label))
            .map(str::to_string);
        // Refusals belong to no conversation: they go on the token's
        // own lane.
        let session = proxy_session(&token.id, None);
        let headers: Vec<(String, String)> = req
            .headers()
            .iter()
            .filter_map(|(name, value)| {
                Some((name.as_str().to_string(), value.to_str().ok()?.to_string()))
            })
            .collect();

        let limit = usize::try_from(self.max_body_bytes).unwrap_or(usize::MAX);
        let body = match Limited::new(req.into_body(), limit).collect().await {
            Ok(body) => body.to_bytes(),
            Err(_) => {
                return self.refuse(
                    &session,
                    Some(&token),
                    Some(shape),
                    None,
                    ProxyRefusal::Malformed,
                    StatusCode::PAYLOAD_TOO_LARGE,
                    &format!(
                        "the request body is over {} bytes or could not be read",
                        self.max_body_bytes
                    ),
                );
            }
        };
        let parsed = match parse_no_duplicate_keys(&body) {
            Ok(value) => Some(value),
            Err(why) if why.starts_with("duplicate JSON key") => {
                return self.refuse(
                    &session,
                    Some(&token),
                    Some(shape),
                    None,
                    ProxyRefusal::Malformed,
                    StatusCode::BAD_REQUEST,
                    &format!("the request body is malformed: {why}"),
                );
            }
            Err(_) => None,
        };
        let Some(model) = parsed
            .as_ref()
            .and_then(|v| v["model"].as_str())
            .filter(|m| !m.is_empty())
            .map(str::to_string)
        else {
            return self.refuse(
                &session,
                Some(&token),
                Some(shape),
                None,
                ProxyRefusal::Malformed,
                StatusCode::BAD_REQUEST,
                "the request body is not a JSON object with a model",
            );
        };
        let stream = parsed
            .as_ref()
            .and_then(|v| v["stream"].as_bool())
            .unwrap_or(false);

        let Some((upstream_name, upstream)) = self.upstream_for(&token, shape) else {
            let providers: Vec<String> = token
                .upstreams
                .iter()
                .filter_map(|name| {
                    let u = self.upstreams.get(name)?;
                    Some(format!("{name} ({})", u.upstream.provider))
                })
                .collect();
            return self.refuse(
                &session,
                Some(&token),
                Some(shape),
                Some(&model),
                ProxyRefusal::ShapeNotSpoken,
                StatusCode::BAD_REQUEST,
                &format!(
                    "no upstream of {} takes {} requests: {}. A request is forwarded in \
                     the shape it arrives in and is not translated",
                    token.held_by(),
                    shape.as_str(),
                    if providers.is_empty() {
                        "none of its upstreams is configured".to_string()
                    } else {
                        providers.join(", ")
                    }
                ),
            );
        };
        let provider = upstream.upstream.provider.clone();

        if !token.allows_model(&model) {
            return self.refuse(
                &session,
                Some(&token),
                Some(shape),
                Some(&model),
                ProxyRefusal::ModelNotAllowed,
                StatusCode::FORBIDDEN,
                &format!("{} may not ask for model {model}", token.held_by()),
            );
        }
        if let Some(what) = parsed.as_ref().and_then(|v| provider_acts(shape, v)) {
            return self.refuse(
                &session,
                Some(&token),
                Some(shape),
                Some(&model),
                ProxyRefusal::ProviderTool,
                StatusCode::FORBIDDEN,
                &format!(
                    "the request asks the provider to act for the client ({what}), which would \
                     reach the network past the proxy's gates. Tools reach the client's side \
                     only: call them at the MCP endpoint, or run them in the client"
                ),
            );
        }
        if let Some(why) = self.over_budget(&token, &provider, &model) {
            return self.refuse(
                &session,
                Some(&token),
                Some(shape),
                Some(&model),
                ProxyRefusal::BudgetExceeded,
                StatusCode::TOO_MANY_REQUESTS,
                &why,
            );
        }
        if let Some(credential) = self.leak.find(&String::from_utf8_lossy(&body)) {
            return self.refuse(
                &session,
                Some(&token),
                Some(shape),
                Some(&model),
                ProxyRefusal::LeakRefused,
                StatusCode::BAD_REQUEST,
                &format!("the request carries the stored credential {credential}"),
            );
        }
        let key = match upstream.key.as_ref().map(|source| source.key()) {
            Some(Ok(key)) => Some(key),
            Some(Err(why)) => {
                return self.refuse(
                    &session,
                    Some(&token),
                    Some(shape),
                    Some(&model),
                    ProxyRefusal::CredentialRefused,
                    StatusCode::BAD_GATEWAY,
                    &format!("the key for upstream {upstream_name} is not usable: {why}"),
                );
            }
            None => None,
        };

        // The conversation the call belongs to, which is the lane it is
        // recorded on. A label the client sent names it. Without one
        // it is the conversation this request continues, by its
        // messages, or a new one; a completion, which has none, goes on
        // the token's completions lane.
        let lane = match &label {
            Some(label) => proxy_session(&token.id, Some(label)),
            None if shape == ProxyShape::OpenaiCompletions => {
                proxy_session(&token.id, Some(COMPLETIONS_LANE))
            }
            None => {
                let chain = parsed
                    .as_ref()
                    .map(wirken_audit::atif::conversation_chain)
                    .unwrap_or_default();
                match self.tokens.conversation(&token.id, &chain) {
                    Ok(conversation) => proxy_session(&token.id, Some(&conversation)),
                    Err(e) => {
                        tracing::error!(
                            token = %token.id,
                            "proxy: the conversation could not be looked up, so the call is \
                             recorded on the token's own lane: {e}"
                        );
                        session.clone()
                    }
                }
            }
        };

        let request_sha256 = sha256_hex(&body);
        let mut archived = false;
        if let Some(archive) = &self.archive {
            match archive.put(BodyKind::Request, &request_sha256, &body).await {
                Ok(kept) => archived = kept,
                Err(e) => {
                    return self.refuse(
                        &session,
                        Some(&token),
                        Some(shape),
                        Some(&model),
                        ProxyRefusal::ArchiveFailed,
                        StatusCode::BAD_GATEWAY,
                        &format!("the request could not be archived, so it was not sent: {e}"),
                    );
                }
            }
        }

        let request_id = uuid::Uuid::new_v4().to_string();
        // The row first: nothing is forwarded that the chain does not
        // show.
        if let Err(e) = self.record(
            &lane,
            SessionEvent::ProxyRequest {
                request_id: request_id.clone(),
                token_id: token.id.clone(),
                token_name: token.name.clone(),
                upstream: upstream_name.to_string(),
                provider: provider.clone(),
                model: model.clone(),
                shape,
                stream,
                request_sha256: HashHex(request_sha256),
                request_bytes: body.len() as u64,
                credential_id: upstream.key.as_ref().map(|k| k.credential().to_string()),
                archived,
                identity: token.identity.clone(),
            },
        ) {
            return self.refuse(
                &session,
                Some(&token),
                Some(shape),
                Some(&model),
                ProxyRefusal::RecordFailed,
                StatusCode::BAD_GATEWAY,
                &format!("the request could not be recorded, so it was not sent: {e}"),
            );
        }
        let window = token.window.window_start(now_unix_secs());
        if let Err(e) = self.tokens.add_call(&token.id, window) {
            tracing::error!(token = %token.id, "proxy: call not counted: {e}");
        }

        let mut exchange = Exchange {
            state: self.clone(),
            session: lane,
            request_id,
            token,
            provider,
            model,
            shape,
            started: Instant::now(),
            status: StatusCode::BAD_GATEWAY.as_u16(),
            hasher: Sha256::new(),
            bytes: 0,
            usage: UsageReader::Json(Vec::new()),
            body: self.archive.as_ref().map(|_| Vec::new()),
            expected: None,
        };
        let response = match upstream
            .client
            .forward(shape, body.to_vec(), &headers, key.as_deref())
            .await
        {
            Ok(response) => response,
            Err(e) => {
                let message = format!("the request to upstream {upstream_name} failed: {e}");
                exchange.finish(false).await;
                return error_reply(StatusCode::BAD_GATEWAY, Some(shape), "upstream", &message);
            }
        };

        exchange.status = response.status().as_u16();
        exchange.expected = response.content_length();
        exchange.usage = UsageReader::for_content_type(
            response
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
        );
        let status = response.status();
        let mut reply_headers = HeaderMap::new();
        for (name, value) in response.headers() {
            if !HOP_BY_HOP.contains(&name.as_str()) {
                reply_headers.append(name.clone(), value.clone());
            }
        }
        let mut open = Open(Some(exchange));
        if open.0.as_ref().is_some_and(|e| e.expected == Some(0))
            && let Some(exchange) = open.0.take()
        {
            exchange.finish(true).await;
        }
        let stream = futures_util::stream::unfold(
            (response.bytes_stream(), open),
            |(mut upstream, mut open)| async move {
                open.0.as_ref()?;
                match upstream.next().await {
                    Some(Ok(chunk)) => {
                        if let Some(exchange) = &mut open.0 {
                            exchange.feed(&chunk);
                        }
                        // An answer of declared length ends here: the
                        // body is not polled again once it is all sent.
                        if open
                            .0
                            .as_ref()
                            .is_some_and(|e| e.expected.is_some_and(|n| e.bytes >= n))
                            && let Some(exchange) = open.0.take()
                        {
                            exchange.finish(true).await;
                        }
                        Some((Ok(Frame::data(chunk)), (upstream, open)))
                    }
                    Some(Err(e)) => {
                        if let Some(exchange) = open.0.take() {
                            exchange.finish(false).await;
                        }
                        Some((Err(std::io::Error::other(e)), (upstream, open)))
                    }
                    None => {
                        if let Some(exchange) = open.0.take() {
                            exchange.finish(true).await;
                        }
                        None
                    }
                }
            },
        );
        let mut reply = Response::new(BodyExt::boxed_unsync(StreamBody::new(stream)));
        *reply.status_mut() = status;
        *reply.headers_mut() = reply_headers;
        reply
    }
}

/// How long a client has to finish a TLS handshake.
const HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

/// The acceptor for the certificate and key `tls` names: TLS 1.2 and
/// 1.3, no client certificate asked for. The files are read once,
/// here; a renewed certificate is picked up at the next start.
pub fn tls_acceptor(
    tls: &wirken_gateway::proxy::TlsConfig,
) -> anyhow::Result<tokio_rustls::TlsAcceptor> {
    use anyhow::Context as _;
    use rustls::pki_types::pem::PemObject as _;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};

    let certificates: Vec<CertificateDer<'static>> =
        CertificateDer::pem_file_iter(&tls.certificate)
            .with_context(|| format!("proxy.json: tls.certificate {}", tls.certificate))?
            .collect::<Result<_, _>>()
            .with_context(|| format!("proxy.json: tls.certificate {}", tls.certificate))?;
    if certificates.is_empty() {
        anyhow::bail!(
            "proxy.json: tls.certificate {} holds no certificate",
            tls.certificate
        );
    }
    let key = PrivateKeyDer::from_pem_file(&tls.private_key)
        .with_context(|| format!("proxy.json: tls.private_key {}", tls.private_key))?;
    let config = rustls::ServerConfig::builder_with_provider(wirken_agent::model_tls::provider())
        .with_safe_default_protocol_versions()
        .context("proxy.json: tls")?
        .with_no_client_auth()
        .with_single_cert(certificates, key)
        .context("proxy.json: tls: the certificate and the private key do not go together")?;
    Ok(tokio_rustls::TlsAcceptor::from(Arc::new(config)))
}

async fn serve_connection<S>(stream: S, state: Arc<ProxyState>)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let service = hyper::service::service_fn(|req| {
        let state = state.clone();
        async move { Ok::<_, std::convert::Infallible>(state.handle(req).await) }
    });
    if let Err(e) = hyper::server::conn::http1::Builder::new()
        .timer(hyper_util::rt::TokioTimer::new())
        .header_read_timeout(std::time::Duration::from_secs(30))
        .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
        .await
    {
        tracing::debug!("proxy connection ended: {e}");
    }
}

/// Serve the listener until the task is dropped. With `tls`, every
/// connection is a TLS handshake first, and one that is not, or does
/// not finish in time, is closed.
pub async fn serve(
    listener: tokio::net::TcpListener,
    tls: Option<tokio_rustls::TlsAcceptor>,
    state: Arc<ProxyState>,
) {
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            continue;
        };
        let (state, tls) = (state.clone(), tls.clone());
        tokio::spawn(async move {
            match tls {
                Some(acceptor) => {
                    match tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await {
                        Ok(Ok(stream)) => serve_connection(stream, state).await,
                        Ok(Err(e)) => tracing::debug!("proxy TLS handshake failed: {e}"),
                        Err(_) => tracing::debug!("proxy TLS handshake timed out"),
                    }
                }
                None => serve_connection(stream, state).await,
            }
        });
    }
}

/// Bind `addr` for the listener.
pub async fn bind(addr: SocketAddr) -> std::io::Result<tokio::net::TcpListener> {
    tokio::net::TcpListener::bind(addr).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::proxy_oidc::IdentityVerifier;
    use crate::commands::proxy_oidc::tests::{ISSUER, TestIssuer, claims, jti, subject_id};
    use std::sync::Mutex;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use wirken_audit::SqliteSessionLog;
    use wirken_gateway::budget::BudgetWindow;
    use wirken_gateway::proxy::MappingKind;
    use wirken_gateway::proxy::{PROXY_TOKENS_FILE, TokenGrant};

    const PROVIDER_KEY: &str = "sk-provider-key-0123456789";

    /// How long a test listener waits for a provider's next bytes.
    const TEST_IDLE: std::time::Duration = std::time::Duration::from_millis(600);

    /// A provider's key, or the reason there is none.
    #[derive(Debug)]
    struct FixedKey(Result<String, String>);

    impl ProviderKeySource for FixedKey {
        fn credential(&self) -> &str {
            "provider-api-key"
        }
        fn key(&self) -> Result<String, String> {
            self.0.clone()
        }
    }

    /// A loopback provider: keeps each whole request and answers every
    /// one with `reply`, written in the pieces given.
    async fn provider(reply: Vec<String>) -> (String, Arc<Mutex<Vec<String>>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}/v1", listener.local_addr().unwrap());
        let got = Arc::new(Mutex::new(Vec::new()));
        let kept = got.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                let (kept, reply) = (kept.clone(), reply.clone());
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 8192];
                    loop {
                        match stream.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        }
                        let text = String::from_utf8_lossy(&buf).into_owned();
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
                                break;
                            }
                        }
                    }
                    kept.lock()
                        .unwrap()
                        .push(String::from_utf8_lossy(&buf).into_owned());
                    for piece in reply {
                        if stream.write_all(piece.as_bytes()).await.is_err() {
                            return;
                        }
                        let _ = stream.flush().await;
                        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                    }
                    let _ = stream.shutdown().await;
                });
            }
        });
        (base, got)
    }

    fn json_reply(body: &str) -> Vec<String> {
        vec![format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Request-Id: req-1\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )]
    }

    /// One upstream of a test listener: its name, provider, base URL
    /// and what reading its key gives.
    type TestUpstream<'a> = (&'a str, &'a str, String, Option<Result<String, String>>);

    struct Rig {
        base: String,
        state: Arc<ProxyState>,
        log: Arc<SqliteSessionLog>,
        _tmp: tempfile::TempDir,
    }

    /// A listener over the given upstreams, `(name, provider, base_url,
    /// key)`.
    async fn rig(upstreams: Vec<TestUpstream<'_>>) -> Rig {
        rig_with(upstreams, None, None).await
    }

    async fn rig_with(
        upstreams: Vec<TestUpstream<'_>>,
        log: Option<Arc<dyn SessionLog>>,
        archive: Option<Arc<dyn BodySink>>,
    ) -> Rig {
        rig_full(upstreams, log, archive, None).await
    }

    /// What makes a rig's verifier, given the rig's directory.
    type MakeVerifier<'a> = Box<dyn FnOnce(&std::path::Path) -> IdentityVerifier + 'a>;

    /// A listener over one upstream, `local`, that verifies `issuer`'s
    /// JWTs with its keys pinned, configured as `change` leaves it.
    async fn rig_identity(
        upstream: String,
        issuer: &TestIssuer,
        change: impl FnOnce(&mut wirken_gateway::proxy::OidcConfig),
    ) -> Rig {
        rig_full(
            vec![("local", "custom", upstream, None)],
            None,
            None,
            Some(Box::new(|dir| issuer.verifier(dir, change))),
        )
        .await
    }

    async fn rig_full(
        upstreams: Vec<TestUpstream<'_>>,
        log: Option<Arc<dyn SessionLog>>,
        archive: Option<Arc<dyn BodySink>>,
        identity: Option<MakeVerifier<'_>>,
    ) -> Rig {
        let tmp = tempfile::tempdir().unwrap();
        let identity = identity.map(|make| make(tmp.path()));
        let sqlite = Arc::new(SqliteSessionLog::open(&tmp.path().join("audit.db")).unwrap());
        let leak = Arc::new(LeakMatcher::new());
        leak.learn(
            "stored-secret",
            "sk-stored-secret-0123456789",
            wirken_vault::CredentialKind::Secret,
        );
        let mut clients = BTreeMap::new();
        for (name, provider, base_url, key) in upstreams {
            let key = key.map(|k| Arc::new(FixedKey(k)) as Arc<dyn ProviderKeySource>);
            clients.insert(
                name.to_string(),
                UpstreamClient::new(
                    Upstream {
                        provider: provider.to_string(),
                        base_url,
                        credential: key.as_ref().map(|_| "provider-api-key".to_string()),
                    },
                    key,
                    leak.clone(),
                    TEST_IDLE,
                )
                .unwrap(),
            );
        }
        let state = Arc::new(ProxyState {
            max_body_bytes: 64 * 1024,
            upstreams: clients,
            tokens: ProxyTokenStore::open(&tmp.path().join(PROXY_TOKENS_FILE)).unwrap(),
            log: log.unwrap_or_else(|| sqlite.clone() as Arc<dyn SessionLog>),
            budget: Some(Arc::new(std::sync::Mutex::new(
                BudgetStore::open_in_memory().unwrap(),
            ))),
            leak,
            archive,
            last_unknown_row: std::sync::Mutex::new(None),
            mcp: None,
            identity,
        });
        let listener = bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(serve(listener, None, state.clone()));
        Rig {
            base,
            state,
            log: sqlite,
            _tmp: tmp,
        }
    }

    impl Rig {
        fn issue(&self, name: &str, upstreams: &[&str]) -> (ProxyToken, String) {
            self.issue_with(TokenGrant {
                name: name.into(),
                upstreams: upstreams.iter().map(|s| s.to_string()).collect(),
                ..Default::default()
            })
        }

        fn issue_with(&self, grant: TokenGrant) -> (ProxyToken, String) {
            self.state.tokens.issue(&grant).unwrap()
        }

        fn rows(&self, session: &str) -> Vec<SessionEvent> {
            let handle = self.log.handle_for(SessionId::new(session.to_string()));
            self.log
                .get_since(&handle, 0)
                .unwrap()
                .into_iter()
                .map(|r| r.event)
                .collect()
        }

        /// The lanes of the token's conversations, in the order each
        /// was opened.
        fn lanes(&self, token: &ProxyToken) -> Vec<String> {
            let prefix = format!("{}-", proxy_session(&token.id, None));
            let mut lanes: Vec<(i64, String)> = self
                .log
                .list_session_ids()
                .unwrap()
                .into_iter()
                .filter(|id| id.starts_with(&prefix))
                .map(|id| {
                    let handle = self.log.handle_for(SessionId::new(id.clone()));
                    let first = self.log.get_since(&handle, 0).unwrap()[0].id;
                    (first, id)
                })
                .collect();
            lanes.sort();
            lanes.into_iter().map(|(_, id)| id).collect()
        }

        /// The forwarded calls of the token's only conversation.
        fn calls(&self, token: &ProxyToken) -> Vec<SessionEvent> {
            let lanes = self.lanes(token);
            assert_eq!(lanes.len(), 1, "{lanes:?}");
            self.rows(&lanes[0])
        }

        fn refusals(&self, session: &str) -> Vec<ProxyRefusal> {
            self.rows(session)
                .into_iter()
                .filter_map(|e| match e {
                    SessionEvent::ProxyRefused { reason, .. } => Some(reason),
                    _ => None,
                })
                .collect()
        }

        async fn post(&self, path: &str, token: &str, body: &str) -> reqwest::Response {
            reqwest::Client::new()
                .post(format!("{}{path}", self.base))
                .header("Authorization", format!("Bearer {token}"))
                .header("Content-Type", "application/json")
                .body(body.to_string())
                .send()
                .await
                .unwrap()
        }
    }

    const CHAT: &str = "/v1/chat/completions";
    const MESSAGES: &str = "/v1/messages";
    const COMPLETIONS: &str = "/v1/completions";

    impl Rig {
        /// Write a grant set over the upstream `local` and map the
        /// claim value `group` to it.
        fn grant_set(&self, name: &str, group: &str, change: impl FnOnce(&mut TokenGrant)) {
            let mut grant = TokenGrant {
                name: name.into(),
                upstreams: vec!["local".into()],
                ..Default::default()
            };
            change(&mut grant);
            self.state.tokens.set_grant_set(&grant).unwrap();
            self.state
                .tokens
                .map_identity(ISSUER, MappingKind::Claim, group, name)
                .unwrap();
        }

        /// Let the next refusal of a stranger be recorded: the rows
        /// are limited to one a second.
        fn let_a_stranger_row_through(&self) {
            *self.state.last_unknown_row.lock().unwrap() = None;
        }

        /// The refusals on the `gateway-proxy` lane, each with the
        /// identity on its row.
        fn stranger_refusals(&self) -> Vec<(ProxyRefusal, Option<wirken_audit::ProxyIdentity>)> {
            self.rows(PROXY_SESSION)
                .into_iter()
                .filter_map(|e| match e {
                    SessionEvent::ProxyRefused {
                        reason,
                        identity,
                        token_id: None,
                        ..
                    } => Some((reason, identity)),
                    _ => None,
                })
                .collect()
        }
    }

    const BODY: &str = "{\"model\":\"m\",\"messages\":[{\"role\":\"user\",\"content\":\"hi\"}]}";

    /// A JWT of the configured issuer is given the grant set its claim
    /// is mapped to. Its call is forwarded, and both rows say who made
    /// it: the issuer, the grant set, the `jti` and a keyed hash of
    /// the subject, on a lane named by that hash. Neither the JWT nor
    /// the subject as issued is on any row. A token issued here works
    /// beside it as before.
    #[tokio::test]
    async fn a_jwt_is_given_its_grant_set_and_its_rows_say_who_called() {
        let (upstream, got) = provider(json_reply("{\"usage\":{}}")).await;
        let issuer = TestIssuer::new();
        let rig = rig_identity(upstream, &issuer, |_| {}).await;
        rig.grant_set("engineers", "eng", |_| {});
        let jwt = issuer.jwt_for("alice@example.com", &["visitors", "eng"]);

        assert_eq!(rig.post(CHAT, &jwt, BODY).await.status(), 200);
        // As an API key, where a client's SDK sends it there.
        let as_key = reqwest::Client::new()
            .post(format!("{}{CHAT}", rig.base))
            .header("x-api-key", &jwt)
            .body(BODY)
            .send()
            .await
            .unwrap();
        assert_eq!(as_key.status(), 200);
        // The JWT is the client's credential here, and is not sent on.
        assert!(got.lock().unwrap().iter().all(|r| !r.contains(&jwt)));

        let id = subject_id("alice@example.com");
        let lanes: Vec<String> = rig
            .log
            .list_session_ids()
            .unwrap()
            .into_iter()
            .filter(|l| l.starts_with(&format!("proxy-{id}-")))
            .collect();
        assert_eq!(lanes.len(), 1, "{lanes:?}");
        let rows = rig.rows(&lanes[0]);
        assert_eq!(rows.len(), 4, "{rows:?}");
        let expected = wirken_audit::ProxyIdentity {
            issuer: ISSUER.into(),
            grant_set: Some("engineers".into()),
            jti: Some(jti("alice@example.com")),
            subject_hash: Some(wirken_gateway::proxy_identity::subject_hash(
                &[7; 32],
                ISSUER,
                "alice@example.com",
            )),
            subject: None,
        };
        let SessionEvent::ProxyRequest {
            token_id,
            token_name,
            identity,
            ..
        } = &rows[0]
        else {
            panic!("{:?}", rows[0]);
        };
        assert_eq!((token_id, token_name.as_str()), (&id, "engineers"));
        assert_eq!(identity.as_ref(), Some(&expected));
        let SessionEvent::ProxyResponse {
            token_id, identity, ..
        } = &rows[1]
        else {
            panic!("{:?}", rows[1]);
        };
        assert_eq!(token_id, &id);
        assert_eq!(identity.as_ref(), Some(&expected));

        // Nothing written anywhere holds the JWT, any part of it, or
        // the subject as issued.
        let signature = jwt.rsplit('.').next().unwrap();
        for lane in rig.log.list_session_ids().unwrap() {
            for row in rig.rows(&lane) {
                let text = serde_json::to_string(&row).unwrap();
                assert!(!text.contains(signature), "{text}");
                assert!(!text.contains("alice"), "{text}");
            }
        }

        // A token issued here is checked as it was.
        let (token, value) = rig.issue("laptop", &["local"]);
        assert_eq!(rig.post(CHAT, &value, BODY).await.status(), 200);
        let SessionEvent::ProxyRequest { identity, .. } = &rig.calls(&token)[0] else {
            panic!("a request row");
        };
        assert!(identity.is_none());
    }

    /// With `record_subject` the rows carry the subject as the issuer
    /// gave it, and no hash. The lane is still named by the hash.
    #[tokio::test]
    async fn the_subject_is_recorded_as_issued_only_where_the_operator_set_it() {
        let (upstream, _) = provider(json_reply("{}")).await;
        let issuer = TestIssuer::new();
        let rig = rig_identity(upstream, &issuer, |c| c.record_subject = true).await;
        rig.grant_set("engineers", "eng", |_| {});
        let jwt = issuer.jwt_for("alice@example.com", &["eng"]);
        assert_eq!(rig.post(CHAT, &jwt, BODY).await.status(), 200);
        let lane = rig
            .log
            .list_session_ids()
            .unwrap()
            .into_iter()
            .find(|l| l.starts_with(&format!("proxy-{}-", subject_id("alice@example.com"))))
            .unwrap();
        let SessionEvent::ProxyRequest { identity, .. } = &rig.rows(&lane)[0] else {
            panic!("a request row");
        };
        let identity = identity.as_ref().unwrap();
        assert_eq!(identity.subject.as_deref(), Some("alice@example.com"));
        assert!(identity.subject_hash.is_none());
    }

    /// A request may name the tools the client runs. One that asks the
    /// provider to act (a server tool, the MCP connector, a search
    /// option or plugin, a tool type nobody has heard of) is refused.
    #[test]
    fn only_tools_the_client_runs_may_be_named() {
        use ProxyShape::{AnthropicMessages as A, OpenaiChat as O};
        let acts = |shape, body: serde_json::Value| provider_acts(shape, &body);
        let tools = |list: serde_json::Value| serde_json::json!({"model": "m", "tools": list});
        for (shape, body) in [
            (A, serde_json::json!({"model": "m", "messages": []})),
            (
                A,
                tools(serde_json::json!([{"name": "f", "input_schema": {}}])),
            ),
            (
                A,
                tools(serde_json::json!([{"type": "custom", "name": "f"}])),
            ),
            (
                A,
                tools(serde_json::json!([{"type": "bash_20250124", "name": "bash"}])),
            ),
            (
                A,
                tools(serde_json::json!([{"type": "text_editor_20250728"}])),
            ),
            (A, tools(serde_json::json!([{"type": "computer_20250124"}]))),
            (A, serde_json::json!({"model": "m", "mcp_servers": []})),
            (
                O,
                tools(serde_json::json!([{"type": "function", "function": {"name": "f"}}])),
            ),
            (O, serde_json::json!({"model": "m", "plugins": []})),
        ] {
            assert_eq!(acts(shape, body.clone()), None, "{body}");
        }
        for (shape, body, names) in [
            (
                A,
                tools(serde_json::json!([{"name": "f"}, {"type": "web_search_20250305"}])),
                "web_search_20250305",
            ),
            (
                A,
                tools(serde_json::json!([{"type": "web_fetch_20250910"}])),
                "web_fetch",
            ),
            (
                A,
                tools(serde_json::json!([{"type": "code_execution_20250825"}])),
                "code_execution",
            ),
            (
                A,
                tools(serde_json::json!([{"type": "a_tool_from_next_year"}])),
                "next_year",
            ),
            (A, tools(serde_json::json!([{"type": 7}])), "7"),
            (
                A,
                serde_json::json!({"model": "m", "mcp_servers": [{"url": "https://x"}]}),
                "mcp_servers",
            ),
            (
                O,
                serde_json::json!({"model": "m", "web_search_options": {}}),
                "web_search_options",
            ),
            (
                O,
                serde_json::json!({"model": "m", "plugins": [{"id": "web"}]}),
                "plugins",
            ),
            (
                O,
                tools(serde_json::json!([{"type": "web_search_preview"}])),
                "web_search",
            ),
            // The two shapes do not lend each other their exceptions.
            (
                O,
                tools(serde_json::json!([{"type": "bash_20250124"}])),
                "bash",
            ),
        ] {
            let what = acts(shape, body.clone()).unwrap_or_else(|| panic!("{body}"));
            assert!(what.contains(names), "{what}");
        }
    }

    /// Refused before anything is sent, on the token's lane, with its
    /// reason: the provider never sees the request.
    #[tokio::test]
    async fn a_request_that_asks_the_provider_to_act_is_not_sent() {
        let (upstream, got) = provider(json_reply("{}")).await;
        let rig = rig(vec![("messages", "anthropic", upstream, None)]).await;
        let (token, value) = rig.issue_with(TokenGrant {
            name: "laptop".into(),
            upstreams: vec!["messages".into()],
            ..Default::default()
        });
        let body = r#"{"model":"m","max_tokens":8,"messages":[{"role":"user","content":"hi"}],
            "tools":[{"type":"web_search_20250305","name":"web_search","max_uses":5}]}"#;
        let refused = rig.post(MESSAGES, &value, body).await;
        assert_eq!(refused.status(), 403);
        let text = refused.text().await.unwrap();
        assert!(text.contains("provider_tool"), "{text}");
        assert!(text.contains("web_search_20250305"), "{text}");
        assert!(got.lock().unwrap().is_empty());
        assert_eq!(
            rig.refusals(&proxy_session(&token.id, None)),
            [ProxyRefusal::ProviderTool]
        );
    }

    /// A grant set's ceiling is each subject's own: one subject at its
    /// ceiling is refused, on its own lane and with its identity, and
    /// another under the same grant set is not.
    #[tokio::test]
    async fn a_grant_sets_ceiling_is_counted_per_subject() {
        let (upstream, got) = provider(json_reply("{}")).await;
        let issuer = TestIssuer::new();
        let rig = rig_identity(upstream, &issuer, |_| {}).await;
        rig.grant_set("engineers", "eng", |g| g.ceiling_calls = Some(1));
        let alice = issuer.jwt_for("alice", &["eng"]);
        let bob = issuer.jwt_for("bob", &["eng"]);

        assert_eq!(rig.post(CHAT, &alice, BODY).await.status(), 200);
        let refused = rig.post(CHAT, &alice, BODY).await;
        assert_eq!(refused.status(), 429);
        let message = refused.text().await.unwrap();
        assert!(
            message.contains("grant set engineers has made 1 of its 1 calls"),
            "{message}"
        );
        assert_eq!(rig.post(CHAT, &bob, BODY).await.status(), 200);
        assert_eq!(got.lock().unwrap().len(), 2);

        let lane = proxy_session(&subject_id("alice"), None);
        let rows = rig.rows(&lane);
        let [
            SessionEvent::ProxyRefused {
                token_id,
                reason,
                identity,
                ..
            },
        ] = rows.as_slice()
        else {
            panic!("{rows:?}");
        };
        assert_eq!(token_id.as_deref(), Some(subject_id("alice").as_str()));
        assert_eq!(*reason, ProxyRefusal::BudgetExceeded);
        assert_eq!(
            identity.as_ref().unwrap().grant_set.as_deref(),
            Some("engineers")
        );
        assert!(
            rig.rows(&proxy_session(&subject_id("bob"), None))
                .is_empty()
        );
    }

    /// A JWT that is not valid, is for another audience or issuer, has
    /// expired, or is signed by another key is refused with its own
    /// reason and no identity: nothing of it was verified. One that is
    /// valid and mapped to nothing, or to two grant sets, is refused
    /// with whose it was. Nothing is forwarded for any of them.
    #[tokio::test]
    async fn a_jwt_that_fails_or_selects_no_one_grant_set_is_refused_with_its_own_reason() {
        let (upstream, got) = provider(json_reply("{}")).await;
        let issuer = TestIssuer::new();
        let stranger = TestIssuer::new();
        let rig = rig_identity(upstream, &issuer, |_| {}).await;
        rig.grant_set("engineers", "eng", |_| {});
        rig.grant_set("oncall", "sre", |_| {});

        let with = |name: &str, value: serde_json::Value| {
            let mut c = claims("alice", &["eng"]);
            c[name] = value;
            issuer.jwt(&c)
        };
        let now = wirken_time::now().as_second();
        let cases = [
            (
                with("exp", (now - 120).into()),
                401,
                ProxyRefusal::JwtExpired,
            ),
            (
                with("iat", (now - 700).into()),
                401,
                ProxyRefusal::JwtExpired,
            ),
            (
                with("aud", "another-service".into()),
                401,
                ProxyRefusal::JwtWrongAudience,
            ),
            (
                with("iss", "https://other.example".into()),
                401,
                ProxyRefusal::JwtWrongIssuer,
            ),
            (
                stranger.jwt_for("alice", &["eng"]),
                401,
                ProxyRefusal::JwtInvalid,
            ),
        ];
        for (jwt, status, reason) in &cases {
            rig.let_a_stranger_row_through();
            let response = rig.post(CHAT, jwt, BODY).await;
            assert_eq!(response.status().as_u16(), *status, "{reason:?}");
            let body: serde_json::Value = response.json().await.unwrap();
            assert_eq!(body["error"]["code"], reason.as_str());
            assert_eq!(rig.stranger_refusals().last().unwrap(), &(*reason, None));
        }

        for (groups, reason) in [
            (vec!["visitors"], ProxyRefusal::JwtNoGrant),
            (vec![], ProxyRefusal::JwtNoGrant),
            (vec!["eng", "sre"], ProxyRefusal::JwtAmbiguousGrant),
        ] {
            rig.let_a_stranger_row_through();
            let response = rig
                .post(CHAT, &issuer.jwt_for("carol", &groups), BODY)
                .await;
            assert_eq!(response.status(), 403, "{groups:?}");
            let (recorded, identity) = rig.stranger_refusals().pop().unwrap();
            assert_eq!(recorded, reason);
            let identity = identity.unwrap();
            assert_eq!(identity.issuer, ISSUER);
            assert_eq!(identity.grant_set, None);
            assert_eq!(identity.jti, Some(jti("carol")));
            assert_eq!(identity.subject_hash.as_ref().map(String::len), Some(64));
        }
        assert!(got.lock().unwrap().is_empty());
        // A subject given nothing has no lane of its own.
        assert!(
            rig.log
                .list_session_ids()
                .unwrap()
                .iter()
                .all(|l| !l.starts_with("proxy-u"))
        );
    }

    /// JWTs that fail are rows as an unknown token's requests are: at
    /// most one a second, whoever sends them.
    #[tokio::test]
    async fn refused_jwts_are_rate_limited_as_unknown_tokens_are() {
        let (upstream, _) = provider(json_reply("{}")).await;
        let issuer = TestIssuer::new();
        let stranger = TestIssuer::new();
        let rig = rig_identity(upstream, &issuer, |_| {}).await;
        for i in 0..6 {
            let jwt = stranger.jwt_for(&format!("s{i}"), &[]);
            assert_eq!(rig.post(CHAT, &jwt, BODY).await.status(), 401);
            assert_eq!(rig.post(CHAT, "wkp_00000000_ff", BODY).await.status(), 401);
            assert_eq!(
                rig.post(CHAT, &issuer.jwt_for("nobody", &[]), BODY)
                    .await
                    .status(),
                403
            );
        }
        let rows = rig.stranger_refusals();
        assert!(!rows.is_empty() && rows.len() <= 3, "{rows:?}");
    }

    /// With no `oidc` block a JWT is no credential here: it is an
    /// unknown token, and no key is looked for.
    #[tokio::test]
    async fn without_an_oidc_block_a_jwt_is_an_unknown_token() {
        let (upstream, got) = provider(json_reply("{}")).await;
        let rig = rig(vec![("local", "custom", upstream, None)]).await;
        let jwt = TestIssuer::new().jwt_for("alice", &["eng"]);
        let response = rig.post(CHAT, &jwt, BODY).await;
        assert_eq!(response.status(), 401);
        assert_eq!(rig.refusals(PROXY_SESSION), [ProxyRefusal::UnknownToken]);
        assert!(got.lock().unwrap().is_empty());
    }

    /// An OpenAI-shaped call is forwarded byte for byte with the
    /// provider's key, the answer comes back byte for byte, and the two
    /// rows carry the hashes of exactly those bodies, the token's id
    /// and the provider's token counts. The client's token is not sent
    /// on, and the provider's key is not sent back.
    #[tokio::test]
    async fn a_chat_completion_is_forwarded_and_recorded_with_both_hashes() {
        let answer = "{ \"id\":\"c1\", \"choices\":[], \"usage\": {\"prompt_tokens\": 11, \"completion_tokens\": 7} }";
        let (upstream, got) = provider(json_reply(answer)).await;
        let rig = rig(vec![(
            "local",
            "custom",
            upstream,
            Some(Ok(PROVIDER_KEY.into())),
        )])
        .await;
        let (token, value) = rig.issue("laptop", &["local"]);

        let body = "{ \"model\": \"m1\",  \"messages\":[{\"role\":\"user\",\"content\":\"hi\"}] }";
        let response = rig.post(CHAT, &value, body).await;
        assert_eq!(response.status(), 200);
        assert_eq!(response.headers()["x-request-id"], "req-1");
        let received = response.text().await.unwrap();
        assert_eq!(received, answer);
        assert!(!received.contains(PROVIDER_KEY));

        let got = got.lock().unwrap().clone();
        assert_eq!(got.len(), 1);
        let (head, sent) = got[0].split_once("\r\n\r\n").unwrap();
        assert_eq!(sent, body);
        assert!(head.starts_with("POST /v1/chat/completions "), "{head}");
        assert!(
            head.to_ascii_lowercase()
                .contains(&format!("authorization: bearer {PROVIDER_KEY}")),
            "{head}"
        );
        assert!(!got[0].contains(&value), "the client's token was forwarded");

        let rows = rig.calls(&token);
        let [
            SessionEvent::ProxyRequest {
                request_id,
                token_id,
                token_name,
                upstream,
                provider,
                model,
                shape,
                stream,
                request_sha256,
                request_bytes,
                credential_id,
                archived,
                identity: None,
            },
            SessionEvent::ProxyResponse {
                request_id: answered,
                status,
                input_tokens,
                output_tokens,
                response_sha256,
                response_bytes,
                complete,
                ..
            },
        ] = rows.as_slice()
        else {
            panic!("{rows:?}");
        };
        assert_eq!(request_id, answered);
        assert_eq!((token_id, token_name), (&token.id, &"laptop".to_string()));
        assert_eq!((upstream.as_str(), provider.as_str()), ("local", "custom"));
        assert_eq!(
            (model.as_str(), *shape, *stream),
            ("m1", ProxyShape::OpenaiChat, false)
        );
        assert_eq!(request_sha256.0, sha256_hex(body.as_bytes()));
        assert_eq!(*request_bytes, body.len() as u64);
        assert_eq!(credential_id.as_deref(), Some("provider-api-key"));
        assert!(!archived);
        assert_eq!(*status, 200);
        assert_eq!((*input_tokens, *output_tokens), (Some(11), Some(7)));
        assert_eq!(response_sha256.0, sha256_hex(answer.as_bytes()));
        assert_eq!(*response_bytes, answer.len() as u64);
        assert!(complete);
        let rows = serde_json::to_string(&rows).unwrap();
        assert!(
            !rows.contains(PROVIDER_KEY) && !rows.contains(&value),
            "{rows}"
        );
    }

    /// A completion for a base model goes as it came to the provider's
    /// completions endpoint with the vault's key, is answered byte for
    /// byte, and is recorded on the token's completions lane, which a
    /// second completion joins and which verifies. A label the client
    /// sends names a lane of its own.
    #[tokio::test]
    async fn a_completion_is_forwarded_and_recorded_on_the_tokens_completions_lane() {
        let answer = "{\"id\":\"cmpl-1\",\"object\":\"text_completion\",\"choices\":[{\"index\":0,\"text\":\" there\"}],\"usage\":{\"prompt_tokens\":3,\"completion_tokens\":2}}";
        let (upstream, got) = provider(json_reply(answer)).await;
        let rig = rig(vec![(
            "local",
            "custom",
            upstream,
            Some(Ok(PROVIDER_KEY.into())),
        )])
        .await;
        let (token, value) = rig.issue("bench", &["local"]);

        let body = "{\"model\": \"prelude-base\", \"prompt\": \"Hello\", \"max_tokens\": 2}";
        for _ in 0..2 {
            let response = rig.post(COMPLETIONS, &value, body).await;
            assert_eq!(response.status(), 200);
            assert_eq!(response.text().await.unwrap(), answer);
        }
        let got = got.lock().unwrap().clone();
        assert_eq!(got.len(), 2);
        let (head, sent) = got[0].split_once("\r\n\r\n").unwrap();
        assert_eq!(sent, body);
        assert!(head.starts_with("POST /v1/completions "), "{head}");
        assert!(
            head.to_ascii_lowercase()
                .contains(&format!("authorization: bearer {PROVIDER_KEY}")),
            "{head}"
        );
        assert!(!got[0].contains(&value), "the client's token was forwarded");

        let lane = proxy_session(&token.id, Some(COMPLETIONS_LANE));
        assert_eq!(rig.lanes(&token), std::slice::from_ref(&lane));
        let rows = rig.rows(&lane);
        assert_eq!(rows.len(), 4, "{rows:?}");
        let SessionEvent::ProxyRequest {
            shape,
            stream,
            request_sha256,
            ..
        } = &rows[0]
        else {
            panic!("{rows:?}");
        };
        assert_eq!((*shape, *stream), (ProxyShape::OpenaiCompletions, false));
        assert_eq!(request_sha256.0, sha256_hex(body.as_bytes()));
        let SessionEvent::ProxyResponse {
            status,
            input_tokens,
            output_tokens,
            response_sha256,
            complete,
            ..
        } = &rows[1]
        else {
            panic!("{rows:?}");
        };
        assert_eq!(
            (*status, *input_tokens, *output_tokens),
            (200, Some(3), Some(2))
        );
        assert_eq!(response_sha256.0, sha256_hex(answer.as_bytes()));
        assert!(complete);
        let handle = rig.log.handle_for(SessionId::new(lane.clone()));
        assert!(
            matches!(
                rig.log.verify(&handle).unwrap(),
                wirken_audit::SessionVerifyResult::Ok { rows_verified: 4 }
            ),
            "the completions lane verifies"
        );

        let labelled = reqwest::Client::new()
            .post(format!("{}{COMPLETIONS}", rig.base))
            .bearer_auth(&value)
            .header(SESSION_HEADER, "eval-1")
            .body(body)
            .send()
            .await
            .unwrap();
        assert_eq!(labelled.status(), 200);
        labelled.text().await.unwrap();
        assert_eq!(rig.rows(&proxy_session(&token.id, Some("eval-1"))).len(), 2);
    }

    /// A streamed completion reaches the client event for event, and
    /// its counts are read from the usage event that ends it.
    #[tokio::test]
    async fn a_streamed_completion_is_passed_through_and_its_usage_read() {
        let events = [
            "data: {\"id\":\"cmpl-2\",\"object\":\"text_completion\",\"choices\":[{\"index\":0,\"text\":\"Hel\"}]}\n\n",
            "data: {\"id\":\"cmpl-2\",\"object\":\"text_completion\",\"choices\":[{\"index\":0,\"text\":\"lo\"}]}\n\n",
            "data: {\"id\":\"cmpl-2\",\"object\":\"text_completion\",\"choices\":[],\"usage\":{\"prompt_tokens\":5,\"completion_tokens\":4}}\n\n",
            "data: [DONE]\n\n",
        ];
        let whole: String = events.concat();
        let mut reply = vec![
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n"
                .to_string(),
        ];
        let (first, second) = whole.split_at(whole.len() / 2 + 7);
        reply.push(first.to_string());
        reply.push(second.to_string());
        let (upstream, got) = provider(reply).await;
        let rig = rig(vec![(
            "local",
            "custom",
            upstream,
            Some(Ok(PROVIDER_KEY.into())),
        )])
        .await;
        let (token, value) = rig.issue("bench", &["local"]);

        let body = "{\"model\":\"prelude-base\",\"prompt\":\"Hel\",\"stream\":true,\"stream_options\":{\"include_usage\":true}}";
        let response = rig.post(COMPLETIONS, &value, body).await;
        assert_eq!(response.status(), 200);
        assert_eq!(response.headers()["content-type"], "text/event-stream");
        assert_eq!(response.text().await.unwrap(), whole);
        assert!(got.lock().unwrap()[0].starts_with("POST /v1/completions "));

        let rows = rig.rows(&proxy_session(&token.id, Some(COMPLETIONS_LANE)));
        let [
            SessionEvent::ProxyRequest { stream, shape, .. },
            SessionEvent::ProxyResponse {
                input_tokens,
                output_tokens,
                response_sha256,
                response_bytes,
                complete,
                ..
            },
        ] = rows.as_slice()
        else {
            panic!("{rows:?}");
        };
        assert_eq!((*shape, *stream), (ProxyShape::OpenaiCompletions, true));
        assert_eq!((*input_tokens, *output_tokens), (Some(5), Some(4)));
        assert_eq!(response_sha256.0, sha256_hex(whole.as_bytes()));
        assert_eq!(*response_bytes, whole.len() as u64);
        assert!(complete);
    }

    /// What a completion costs is read from the usage it answers with
    /// and charged to the token, and the spend ceiling that charge
    /// reaches refuses the next completion before it is sent.
    #[tokio::test]
    async fn a_completions_usage_is_charged_and_its_ceiling_holds() {
        let model = "gpt-4o-mini";
        let (input, output) = (1_000_000u32, 1_000u32);
        let cost = wirken_audit::pricing::price_call("openai", model, input, output, 0, 0)
            .and_then(|p| p.usd)
            .map(|(_, _, total)| total)
            .expect("a priced model");
        let answer = format!(
            "{{\"choices\":[{{\"index\":0,\"text\":\"x\"}}],\"usage\":{{\"prompt_tokens\":{input},\"completion_tokens\":{output}}}}}"
        );
        let (upstream, got) = provider(json_reply(&answer)).await;
        let rig = rig(vec![(
            "vendor",
            "openai",
            upstream,
            Some(Ok(PROVIDER_KEY.into())),
        )])
        .await;
        let (token, value) = rig.issue_with(TokenGrant {
            name: "metered".into(),
            upstreams: vec!["vendor".into()],
            ceiling_usd_micros: Some(cost),
            ..Default::default()
        });
        let body = format!("{{\"model\":\"{model}\",\"prompt\":\"count\"}}");

        let first = rig.post(COMPLETIONS, &value, &body).await;
        assert_eq!(first.status(), 200);
        first.text().await.unwrap();
        let window = token.window.window_start(now_unix_secs());
        let spent = rig
            .state
            .budget
            .as_ref()
            .unwrap()
            .lock()
            .unwrap()
            .window_spend(&token.budget_key(), window)
            .unwrap();
        assert_eq!(spent, cost);

        let refused = rig.post(COMPLETIONS, &value, &body).await;
        assert_eq!(refused.status(), 429);
        assert_eq!(
            rig.refusals(&proxy_session(&token.id, None)),
            [ProxyRefusal::BudgetExceeded]
        );
        assert_eq!(got.lock().unwrap().len(), 1);
    }

    /// A completion for a model the token does not list is refused
    /// before it is sent, with a row naming the shape and the model.
    #[tokio::test]
    async fn a_completion_for_a_model_off_the_tokens_list_is_refused_with_a_row() {
        let (upstream, got) = provider(json_reply("{}")).await;
        let rig = rig(vec![("local", "custom", upstream, None)]).await;
        let (token, value) = rig.issue_with(TokenGrant {
            name: "listed".into(),
            upstreams: vec!["local".into()],
            models: vec!["prelude-base".into()],
            ..Default::default()
        });
        let refused = rig
            .post(
                COMPLETIONS,
                &value,
                "{\"model\":\"other\",\"prompt\":\"x\"}",
            )
            .await;
        assert_eq!(refused.status(), 403);
        let rows = rig.rows(&proxy_session(&token.id, None));
        assert!(
            matches!(
                rows.as_slice(),
                [SessionEvent::ProxyRefused {
                    reason: ProxyRefusal::ModelNotAllowed,
                    shape: Some(ProxyShape::OpenaiCompletions),
                    model: Some(model),
                    ..
                }] if model == "other"
            ),
            "{rows:?}"
        );
        assert!(got.lock().unwrap().is_empty());
        assert!(rig.lanes(&token).is_empty());
    }

    /// An Anthropic-shaped stream reaches the client event for event,
    /// the token arrives as `x-api-key` as that provider's SDK sends
    /// it, and the response row has the hash of every byte in order
    /// and the counts read out of the stream.
    #[tokio::test]
    async fn an_anthropic_stream_is_passed_through_and_its_usage_read() {
        let events = [
            "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":25,\"cache_read_input_tokens\":4,\"output_tokens\":1}}}\n\n",
            "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"Hel\"}}\n\n",
            "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"lo\"}}\n\n",
            "event: message_delta\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":9}}\n\n",
            "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
        ];
        let whole: String = events.concat();
        let mut reply = vec![
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n"
                .to_string(),
        ];
        // Split mid-event, so a line arrives in two pieces.
        let (first, second) = whole.split_at(whole.len() / 2 + 7);
        reply.push(first.to_string());
        reply.push(second.to_string());
        let (upstream, got) = provider(reply).await;
        let rig = rig(vec![(
            "messages",
            "anthropic",
            upstream,
            Some(Ok(PROVIDER_KEY.into())),
        )])
        .await;
        let (token, value) = rig.issue("ide", &["messages"]);

        let body = "{\"model\":\"m-large\",\"stream\":true,\"max_tokens\":64,\"messages\":[]}";
        let response = reqwest::Client::new()
            .post(format!("{}{MESSAGES}", rig.base))
            .header("x-api-key", &value)
            .header("anthropic-version", "2023-06-01")
            .header(SESSION_HEADER, "run-7")
            .body(body)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(response.headers()["content-type"], "text/event-stream");
        assert_eq!(response.text().await.unwrap(), whole);

        let head = got.lock().unwrap()[0].to_ascii_lowercase();
        assert!(
            head.contains(&format!("x-api-key: {PROVIDER_KEY}")),
            "{head}"
        );
        assert!(head.contains("anthropic-version: 2023-06-01"), "{head}");
        assert!(head.starts_with("post /v1/messages "), "{head}");

        // The session label the client sent names the lane.
        let rows = rig.rows(&proxy_session(&token.id, Some("run-7")));
        assert!(rig.rows(&proxy_session(&token.id, None)).is_empty());
        let Some(SessionEvent::ProxyRequest { stream, shape, .. }) = rows.first() else {
            panic!("{rows:?}");
        };
        assert!(*stream);
        assert_eq!(*shape, ProxyShape::AnthropicMessages);
        let Some(SessionEvent::ProxyResponse {
            input_tokens,
            output_tokens,
            cache_read_input_tokens,
            response_sha256,
            response_bytes,
            complete,
            ..
        }) = rows.get(1)
        else {
            panic!("{rows:?}");
        };
        assert_eq!((*input_tokens, *output_tokens), (Some(25), Some(9)));
        assert_eq!(*cache_read_input_tokens, Some(4));
        assert_eq!(response_sha256.0, sha256_hex(whole.as_bytes()));
        assert_eq!(*response_bytes, whole.len() as u64);
        assert!(complete);
    }

    /// One token, no session label, three calls: a conversation, an
    /// unrelated one, and the next turn of the first. The first and
    /// third share a lane and the second has its own, so each lane is
    /// one conversation. A refusal is on neither.
    #[tokio::test]
    async fn each_conversation_of_a_token_is_its_own_lane() {
        let (upstream, _) = provider(json_reply("{\"choices\":[]}")).await;
        let rig = rig(vec![("local", "custom", upstream, None)]).await;
        let (token, value) = rig.issue_with(TokenGrant {
            name: "laptop".into(),
            upstreams: vec!["local".into()],
            models: vec!["m".into()],
            ..Default::default()
        });
        let other = r#"{"model":"m","messages":[{"role":"user","content":"another topic"}]}"#;
        // The cache marker a client moves onto an earlier message does
        // not make it another conversation.
        let turn_two = r#"{"model":"m","messages":[
            {"role":"user","content":[{"type":"text","text":"first topic","cache_control":{"type":"ephemeral"}}]},
            {"role":"assistant","content":"an answer"},
            {"role":"user","content":"and then?"}]}"#;
        let turn_one_blocks = r#"{"model":"m","messages":[{"role":"user","content":[{"type":"text","text":"first topic"}]}]}"#;
        for body in [turn_one_blocks, other, turn_two] {
            assert_eq!(rig.post(CHAT, &value, body).await.status(), 200);
        }
        assert_eq!(
            rig.post(CHAT, &value, r#"{"model":"not-allowed","messages":[]}"#)
                .await
                .status(),
            403
        );

        let lanes = rig.lanes(&token);
        assert_eq!(lanes.len(), 2, "{lanes:?}");
        let hashes = |lane: &str| -> Vec<String> {
            rig.rows(lane)
                .into_iter()
                .filter_map(|e| match e {
                    SessionEvent::ProxyRequest { request_sha256, .. } => Some(request_sha256.0),
                    _ => None,
                })
                .collect()
        };
        assert_eq!(
            hashes(&lanes[0]),
            [
                sha256_hex(turn_one_blocks.as_bytes()),
                sha256_hex(turn_two.as_bytes())
            ]
        );
        assert_eq!(hashes(&lanes[1]), [sha256_hex(other.as_bytes())]);
        assert_eq!(
            rig.refusals(&proxy_session(&token.id, None)),
            [ProxyRefusal::ModelNotAllowed]
        );
    }

    /// The provider's own error is the client's answer, recorded with
    /// its status.
    #[tokio::test]
    async fn a_provider_error_is_passed_back_and_recorded() {
        let (upstream, _) = provider(vec![
            "HTTP/1.1 429 Too Many Requests\r\nContent-Type: application/json\r\n\
             Content-Length: 16\r\nConnection: close\r\n\r\n{\"error\":\"slow\"}"
                .to_string(),
        ])
        .await;
        let rig = rig(vec![("local", "custom", upstream, None)]).await;
        let (token, value) = rig.issue("laptop", &["local"]);
        let response = rig.post(CHAT, &value, "{\"model\":\"m\"}").await;
        assert_eq!(response.status(), 429);
        assert_eq!(response.text().await.unwrap(), "{\"error\":\"slow\"}");
        let rows = rig.calls(&token);
        assert!(
            matches!(
                rows.get(1),
                Some(SessionEvent::ProxyResponse {
                    status: 429,
                    complete: true,
                    ..
                })
            ),
            "{rows:?}"
        );
    }

    /// A request with no token, a token nobody issued, or a revoked
    /// one is refused with a row and reaches no provider. A stranger's
    /// refusals are at most one row a second.
    #[tokio::test]
    async fn an_unknown_or_revoked_token_is_refused_with_a_row() {
        let (upstream, got) = provider(json_reply("{}")).await;
        let rig = rig(vec![("local", "custom", upstream, None)]).await;
        let (token, value) = rig.issue("laptop", &["local"]);

        for stranger in ["", "sk-not-ours", "wkp_deadbeef_00"] {
            let response = rig.post(CHAT, stranger, "{\"model\":\"m\"}").await;
            assert_eq!(response.status(), 401, "{stranger}");
        }
        let none = reqwest::Client::new()
            .post(format!("{}{CHAT}", rig.base))
            .body("{\"model\":\"m\"}")
            .send()
            .await
            .unwrap();
        assert_eq!(none.status(), 401);
        assert_eq!(rig.refusals(PROXY_SESSION), [ProxyRefusal::UnknownToken]);

        rig.state.tokens.revoke("laptop").unwrap();
        let response = rig.post(CHAT, &value, "{\"model\":\"m\"}").await;
        assert_eq!(response.status(), 401);
        assert_eq!(
            rig.refusals(&proxy_session(&token.id, None)),
            [ProxyRefusal::RevokedToken]
        );
        assert!(got.lock().unwrap().is_empty());
    }

    /// A shape none of the token's upstreams takes is refused, and the
    /// answer names the shape and the providers. A token with an
    /// upstream for each shape reaches the right one for each.
    #[tokio::test]
    async fn a_shape_the_upstream_does_not_take_is_refused_by_name() {
        let (openai_like, got_openai) = provider(json_reply("{\"from\":\"openai\"}")).await;
        let (anthropic_like, got_anthropic) =
            provider(json_reply("{\"from\":\"anthropic\"}")).await;
        let (gemini_like, got_gemini) = provider(json_reply("{}")).await;
        let rig = rig(vec![
            ("chat", "custom", openai_like, None),
            ("messages", "anthropic", anthropic_like, None),
            ("google", "gemini", gemini_like, None),
        ])
        .await;

        let (only_chat, chat_token) = rig.issue("chat-only", &["chat"]);
        let response = rig.post(MESSAGES, &chat_token, "{\"model\":\"m\"}").await;
        assert_eq!(response.status(), 400);
        let body: serde_json::Value = response.json().await.unwrap();
        // Refused in the shape the client speaks.
        assert_eq!(body["type"], "error");
        let message = body["error"]["message"].as_str().unwrap();
        assert!(message.contains("anthropic_messages"), "{message}");
        assert!(message.contains("chat (custom)"), "{message}");
        assert!(message.contains("not translated"), "{message}");
        assert_eq!(
            rig.refusals(&proxy_session(&only_chat.id, None)),
            [ProxyRefusal::ShapeNotSpoken]
        );

        let (_, google_token) = rig.issue("google-only", &["google"]);
        for path in [CHAT, MESSAGES] {
            let response = rig.post(path, &google_token, "{\"model\":\"m\"}").await;
            assert_eq!(response.status(), 400, "{path}");
        }
        assert!(got_gemini.lock().unwrap().is_empty());

        let (_, both) = rig.issue("both", &["chat", "messages"]);
        let chat = rig.post(CHAT, &both, "{\"model\":\"m\"}").await;
        assert_eq!(chat.text().await.unwrap(), "{\"from\":\"openai\"}");
        let messages = rig.post(MESSAGES, &both, "{\"model\":\"m\"}").await;
        assert_eq!(messages.text().await.unwrap(), "{\"from\":\"anthropic\"}");
        assert_eq!(got_openai.lock().unwrap().len(), 1);
        assert_eq!(got_anthropic.lock().unwrap().len(), 1);
    }

    /// The token's model list, its call ceiling and its spend ceiling
    /// each refuse a call, with a row, before anything is sent.
    #[tokio::test]
    async fn a_tokens_model_list_and_ceilings_are_enforced() {
        let (upstream, got) = provider(json_reply("{}")).await;
        let rig = rig(vec![("local", "custom", upstream, None)]).await;

        let (listed, value) = rig.issue_with(TokenGrant {
            name: "listed".into(),
            upstreams: vec!["local".into()],
            models: vec!["m1".into()],
            ceiling_calls: Some(2),
            window: BudgetWindow::Hour,
            ..Default::default()
        });
        assert_eq!(
            rig.post(CHAT, &value, "{\"model\":\"m2\"}").await.status(),
            403
        );
        assert_eq!(
            rig.post(CHAT, &value, "{\"model\":\"m1\"}").await.status(),
            200
        );
        assert_eq!(
            rig.post(CHAT, &value, "{\"model\":\"m1\"}").await.status(),
            200
        );
        let third = rig.post(CHAT, &value, "{\"model\":\"m1\"}").await;
        assert_eq!(third.status(), 429);
        let message = third.text().await.unwrap();
        assert!(message.contains("2 of its 2 calls this hour"), "{message}");
        assert_eq!(
            rig.refusals(&proxy_session(&listed.id, None)),
            [ProxyRefusal::ModelNotAllowed, ProxyRefusal::BudgetExceeded]
        );
        assert_eq!(got.lock().unwrap().len(), 2);

        // A spend ceiling cannot count a model with no price.
        let (capped, value) = rig.issue_with(TokenGrant {
            name: "capped".into(),
            upstreams: vec!["local".into()],
            ceiling_usd_micros: Some(1_000_000),
            ..Default::default()
        });
        let refused = rig
            .post(CHAT, &value, "{\"model\":\"no-such-model\"}")
            .await;
        assert_eq!(refused.status(), 429);
        assert!(refused.text().await.unwrap().contains("has no price"));
        assert_eq!(
            rig.refusals(&proxy_session(&capped.id, None)),
            [ProxyRefusal::BudgetExceeded]
        );
        assert_eq!(got.lock().unwrap().len(), 2);
    }

    /// A spend ceiling that is reached refuses the next call.
    #[tokio::test]
    async fn a_reached_spend_ceiling_refuses_the_call() {
        let (upstream, got) = provider(json_reply("{}")).await;
        let rig = rig(vec![("local", "custom", upstream, None)]).await;
        let (token, _) = rig.issue_with(TokenGrant {
            name: "capped".into(),
            upstreams: vec!["local".into()],
            ceiling_usd_micros: Some(1_000_000),
            ..Default::default()
        });
        let window = token.window.window_start(now_unix_secs());
        rig.state
            .budget
            .as_ref()
            .unwrap()
            .lock()
            .unwrap()
            .add_spend(&token.budget_key(), window, 1_000_000)
            .unwrap();
        // Checked with a model the ledger can price, so only the spend
        // decides.
        let priced = wirken_audit::pricing::is_priced("custom", "m");
        let why = rig.state.over_budget(&token, "custom", "m").unwrap();
        if priced {
            assert!(why.contains("has spent $1.00 of its $1.00"), "{why}");
        } else {
            assert!(why.contains("has no price"), "{why}");
        }
        assert!(got.lock().unwrap().is_empty());
    }

    /// A body that is not a JSON object with a model, one over the
    /// size limit, and one carrying a stored secret are refused.
    #[tokio::test]
    async fn a_malformed_oversized_or_leaking_body_is_refused() {
        let (upstream, got) = provider(json_reply("{}")).await;
        let rig = rig(vec![("local", "custom", upstream, None)]).await;
        let (token, value) = rig.issue("laptop", &["local"]);

        for body in ["not json", "{}", "{\"model\":\"\"}", "[1]"] {
            assert_eq!(rig.post(CHAT, &value, body).await.status(), 400, "{body}");
        }
        let big = format!("{{\"model\":\"m\",\"pad\":\"{}\"}}", "a".repeat(80 * 1024));
        assert_eq!(rig.post(CHAT, &value, &big).await.status(), 413);
        let leaking =
            "{\"model\":\"m\",\"messages\":[{\"content\":\"sk-stored-secret-0123456789\"}]}";
        let response = rig.post(CHAT, &value, leaking).await;
        assert_eq!(response.status(), 400);
        let message = response.text().await.unwrap();
        assert!(message.contains("stored-secret"), "{message}");
        assert!(
            !message.contains("sk-stored-secret-0123456789"),
            "{message}"
        );

        let refusals = rig.refusals(&proxy_session(&token.id, None));
        assert_eq!(refusals.len(), 6, "{refusals:?}");
        assert_eq!(refusals[5], ProxyRefusal::LeakRefused);
        assert!(refusals[..5].iter().all(|r| *r == ProxyRefusal::Malformed));
        assert!(got.lock().unwrap().is_empty());
    }

    /// A provider key the vault will not give for this upstream stops
    /// the call: nothing is sent without it.
    #[tokio::test]
    async fn a_key_that_may_not_be_sent_refuses_the_call() {
        let (upstream, got) = provider(json_reply("{}")).await;
        let rig = rig(vec![(
            "cloud",
            "custom",
            upstream,
            Some(Err("it may no longer be sent to custom at https://x".into())),
        )])
        .await;
        let (token, value) = rig.issue("laptop", &["cloud"]);
        let response = rig.post(CHAT, &value, "{\"model\":\"m\"}").await;
        assert_eq!(response.status(), 502);
        assert!(
            response
                .text()
                .await
                .unwrap()
                .contains("may no longer be sent")
        );
        assert_eq!(
            rig.refusals(&proxy_session(&token.id, None)),
            [ProxyRefusal::CredentialRefused]
        );
        assert!(got.lock().unwrap().is_empty());
    }

    /// A log that takes refusals and no request row.
    struct NoRequestRows(Arc<dyn SessionLog>);

    impl SessionLog for NoRequestRows {
        fn handle_for(
            &self,
            id: SessionId,
        ) -> wirken_audit::SessionHandle<wirken_audit::OwnSession> {
            self.0.handle_for(id)
        }
        fn append(
            &self,
            handle: &wirken_audit::SessionHandle<wirken_audit::OwnSession>,
            trust: TrustLevel,
            event: SessionEvent,
        ) -> Result<u64, wirken_audit::AuditError> {
            if matches!(event, SessionEvent::ProxyRequest { .. }) {
                return Err(wirken_audit::AuditError::ChannelClosed);
            }
            self.0.append(handle, trust, event)
        }
        fn get_range(
            &self,
            handle: &wirken_audit::SessionHandle<wirken_audit::OwnSession>,
            range: std::ops::Range<u64>,
        ) -> Result<Vec<wirken_audit::StoredSessionEvent>, wirken_audit::AuditError> {
            self.0.get_range(handle, range)
        }
        fn get_since(
            &self,
            handle: &wirken_audit::SessionHandle<wirken_audit::OwnSession>,
            start: u64,
        ) -> Result<Vec<wirken_audit::StoredSessionEvent>, wirken_audit::AuditError> {
            self.0.get_since(handle, start)
        }
        fn last_index(
            &self,
            handle: &wirken_audit::SessionHandle<wirken_audit::OwnSession>,
        ) -> Result<Option<u64>, wirken_audit::AuditError> {
            self.0.last_index(handle)
        }
        fn rewind(
            &self,
            handle: &wirken_audit::SessionHandle<wirken_audit::OwnSession>,
            n_before: u64,
            reason: &str,
        ) -> Result<u64, wirken_audit::AuditError> {
            self.0.rewind(handle, n_before, reason)
        }
        fn verify(
            &self,
            handle: &wirken_audit::SessionHandle<wirken_audit::OwnSession>,
        ) -> Result<wirken_audit::SessionVerifyResult, wirken_audit::AuditError> {
            self.0.verify(handle)
        }
        fn verify_to_recorded_head(
            &self,
            handle: &wirken_audit::SessionHandle<wirken_audit::OwnSession>,
        ) -> Result<wirken_audit::SessionVerifyResult, wirken_audit::AuditError> {
            self.0.verify_to_recorded_head(handle)
        }
    }

    /// A call whose request row cannot be written is not forwarded.
    #[tokio::test]
    async fn a_call_that_cannot_be_recorded_is_not_forwarded() {
        let (upstream, got) = provider(json_reply("{}")).await;
        let inner: Arc<dyn SessionLog> = Arc::new(SqliteSessionLog::open_in_memory().unwrap());
        let rig = rig_with(
            vec![("local", "custom", upstream, None)],
            Some(Arc::new(NoRequestRows(inner.clone()))),
            None,
        )
        .await;
        let (token, value) = rig.issue("laptop", &["local"]);
        let response = rig.post(CHAT, &value, "{\"model\":\"m\"}").await;
        assert_eq!(response.status(), 502);
        assert!(got.lock().unwrap().is_empty());
        let handle = inner.handle_for(SessionId::new(proxy_session(&token.id, None)));
        let rows = inner.get_since(&handle, 0).unwrap();
        assert!(
            matches!(
                rows.as_slice(),
                [r] if matches!(r.event, SessionEvent::ProxyRefused { reason: ProxyRefusal::RecordFailed, .. })
            ),
            "{rows:?}"
        );
    }

    /// Keeps what it is given, or fails for one kind of body.
    #[derive(Default)]
    struct TestSink {
        fails: Option<BodyKind>,
        kept: Mutex<Vec<(BodyKind, String, Vec<u8>)>>,
        /// Hashes of bodies whose key was destroyed.
        redacted: Mutex<std::collections::HashSet<String>>,
    }

    #[async_trait::async_trait]
    impl BodySink for TestSink {
        async fn put(&self, kind: BodyKind, sha256: &str, body: &[u8]) -> Result<bool, String> {
            if self.fails == Some(kind) {
                return Err("the bucket is unreachable".into());
            }
            if self.redacted.lock().unwrap().contains(sha256) {
                return Ok(false);
            }
            self.kept
                .lock()
                .unwrap()
                .push((kind, sha256.to_string(), body.to_vec()));
            Ok(true)
        }
    }

    /// With an archive, each body is written under the hash its row
    /// carries, the request before the call is sent, and both rows say
    /// so.
    #[tokio::test]
    async fn both_bodies_are_archived_under_the_hashes_on_their_rows() {
        let answer = "{\"choices\":[]}";
        let (upstream, _) = provider(json_reply(answer)).await;
        let sink = Arc::new(TestSink::default());
        let rig = rig_with(
            vec![("local", "custom", upstream, None)],
            None,
            Some(sink.clone()),
        )
        .await;
        let (token, value) = rig.issue("laptop", &["local"]);
        let body = "{\"model\":\"m\"}";
        assert_eq!(
            rig.post(CHAT, &value, body).await.text().await.unwrap(),
            answer
        );

        let kept = sink.kept.lock().unwrap().clone();
        assert_eq!(
            kept,
            [
                (
                    BodyKind::Request,
                    sha256_hex(body.as_bytes()),
                    body.as_bytes().to_vec()
                ),
                (
                    BodyKind::Response,
                    sha256_hex(answer.as_bytes()),
                    answer.as_bytes().to_vec()
                ),
            ]
        );
        let rows = rig.calls(&token);
        assert!(
            matches!(
                rows.as_slice(),
                [
                    SessionEvent::ProxyRequest { archived: true, .. },
                    SessionEvent::ProxyResponse { archived: true, .. }
                ]
            ),
            "{rows:?}"
        );
    }

    /// A request that cannot be archived is not sent. A response that
    /// cannot be archived has been answered already: the client gets
    /// it, and the row says it was not archived.
    #[tokio::test]
    async fn an_archive_failure_stops_the_request_and_is_recorded_for_the_response() {
        let (upstream, got) = provider(json_reply("{}")).await;
        let rig = rig_with(
            vec![("local", "custom", upstream, None)],
            None,
            Some(Arc::new(TestSink {
                fails: Some(BodyKind::Request),
                ..Default::default()
            })),
        )
        .await;
        let (token, value) = rig.issue("laptop", &["local"]);
        let response = rig.post(CHAT, &value, "{\"model\":\"m\"}").await;
        assert_eq!(response.status(), 502);
        assert!(response.text().await.unwrap().contains("archive_failed"));
        assert!(got.lock().unwrap().is_empty());
        assert_eq!(
            rig.refusals(&proxy_session(&token.id, None)),
            [ProxyRefusal::ArchiveFailed]
        );

        let (upstream, _) = provider(json_reply("{}")).await;
        let rig = rig_with(
            vec![("local", "custom", upstream, None)],
            None,
            Some(Arc::new(TestSink {
                fails: Some(BodyKind::Response),
                ..Default::default()
            })),
        )
        .await;
        let (token, value) = rig.issue("laptop", &["local"]);
        let response = rig.post(CHAT, &value, "{\"model\":\"m\"}").await;
        assert_eq!(response.status(), 200);
        assert_eq!(response.text().await.unwrap(), "{}");
        let rows = rig.calls(&token);
        assert!(
            matches!(
                rows.as_slice(),
                [
                    SessionEvent::ProxyRequest { archived: true, .. },
                    SessionEvent::ProxyResponse {
                        archived: false,
                        complete: true,
                        ..
                    }
                ]
            ),
            "{rows:?}"
        );
    }

    /// A body that was redacted and is sent again is forwarded, and its
    /// row says it is not archived: nothing readable is kept of it.
    #[tokio::test]
    async fn a_redacted_body_sent_again_is_recorded_as_not_archived() {
        const BODY: &str = "{\"model\":\"m\"}";
        let (upstream, got) = provider(json_reply("{}")).await;
        let sink = Arc::new(TestSink::default());
        sink.redacted
            .lock()
            .unwrap()
            .insert(sha256_hex(BODY.as_bytes()));
        let rig = rig_with(
            vec![("local", "custom", upstream, None)],
            None,
            Some(sink.clone()),
        )
        .await;
        let (token, value) = rig.issue("laptop", &["local"]);
        let response = rig.post(CHAT, &value, BODY).await;
        assert_eq!(response.status(), 200);
        assert_eq!(got.lock().unwrap().len(), 1);
        let rows = rig.calls(&token);
        assert!(
            matches!(
                rows.as_slice(),
                [
                    SessionEvent::ProxyRequest {
                        archived: false,
                        ..
                    },
                    SessionEvent::ProxyResponse { archived: true, .. }
                ]
            ),
            "{rows:?}"
        );
        let kept = sink.kept.lock().unwrap();
        assert!(kept.iter().all(|(kind, _, _)| *kind == BodyKind::Response));
    }

    /// A provider that sends the start of a stream and then nothing:
    /// the stream ends at the idle timeout, and the row has the hash
    /// of what was exchanged and says the exchange did not complete.
    #[tokio::test]
    async fn a_stream_that_goes_idle_is_ended_and_recorded_as_incomplete() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream = format!("http://{}/v1", listener.local_addr().unwrap());
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = stream.read(&mut buf).await;
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n\
                              data: {\"partial\":1}\n\n",
                        )
                        .await;
                    let _ = stream.flush().await;
                    tokio::time::sleep(std::time::Duration::from_secs(20)).await;
                });
            }
        });
        let rig = rig(vec![("local", "custom", upstream, None)]).await;
        let (token, value) = rig.issue("laptop", &["local"]);
        let started = Instant::now();
        let response = rig
            .post(CHAT, &value, "{\"model\":\"m\",\"stream\":true}")
            .await;
        assert_eq!(response.status(), 200);
        // The client's read ends when the proxy ends the stream.
        let _ = response.bytes().await;
        assert!(started.elapsed() < std::time::Duration::from_secs(10));

        let sent = "data: {\"partial\":1}\n\n";
        let deadline = Instant::now() + std::time::Duration::from_secs(5);
        loop {
            let rows = rig
                .lanes(&token)
                .first()
                .map(|l| rig.rows(l))
                .unwrap_or_default();
            if let Some(SessionEvent::ProxyResponse {
                complete,
                response_sha256,
                response_bytes,
                ..
            }) = rows.get(1)
            {
                assert!(!complete);
                assert_eq!(*response_bytes, sent.len() as u64);
                assert_eq!(response_sha256.0, sha256_hex(sent.as_bytes()));
                break;
            }
            assert!(Instant::now() < deadline, "no response row: {rows:?}");
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    }

    /// A certificate for `localhost` and its key, made with `openssl`
    /// in `dir`.
    fn certificate(dir: &std::path::Path, name: &str) -> wirken_gateway::proxy::TlsConfig {
        let (certificate, private_key) = (
            dir.join(format!("{name}.pem")),
            dir.join(format!("{name}.key")),
        );
        let made = std::process::Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
            ])
            .args(["-nodes", "-days", "2", "-subj", "/CN=localhost"])
            .args(["-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1"])
            // An end-entity certificate, trusted directly: the client
            // refuses a CA certificate presented as the server's own.
            .args(["-addext", "basicConstraints=critical,CA:FALSE"])
            .arg("-keyout")
            .arg(&private_key)
            .arg("-out")
            .arg(&certificate)
            .output()
            .expect("openssl is needed to make a test certificate");
        assert!(
            made.status.success(),
            "{}",
            String::from_utf8_lossy(&made.stderr)
        );
        wirken_gateway::proxy::TlsConfig {
            certificate: certificate.to_string_lossy().into_owned(),
            private_key: private_key.to_string_lossy().into_owned(),
        }
    }

    /// One handshake through the listener's acceptor from a client on
    /// `client_provider`: the key exchange group the listener's side of
    /// the connection reports.
    async fn group_through_the_listener(
        client_provider: rustls::crypto::CryptoProvider,
    ) -> Option<rustls::NamedGroup> {
        use rustls::pki_types::pem::PemObject as _;
        let dir = tempfile::tempdir().unwrap();
        let tls = certificate(dir.path(), "listener");
        let acceptor = tls_acceptor(&tls).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepted = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let stream = acceptor.accept(stream).await.unwrap();
            let (_, connection) = stream.get_ref();
            connection.negotiated_key_exchange_group().map(|g| g.name())
        });

        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(rustls::pki_types::CertificateDer::from_pem_file(&tls.certificate).unwrap())
            .unwrap();
        let config = rustls::ClientConfig::builder_with_provider(Arc::new(client_provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let client = tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect(name, stream)
            .await
            .expect("the client connects");
        let server_side = accepted.await.unwrap();
        let (_, connection) = client.get_ref();
        assert_eq!(
            connection.negotiated_key_exchange_group().map(|g| g.name()),
            server_side
        );
        server_side
    }

    /// The listener takes X25519MLKEM768 from a client that offers it
    /// first, and a classical group from one that does not offer it.
    #[tokio::test]
    async fn the_listener_negotiates_the_hybrid_with_a_client_that_offers_it() {
        use crate::commands::model_tls_test_server::limited_to;
        use rustls::NamedGroup;
        let model = wirken_agent::model_tls::provider();

        assert_eq!(
            group_through_the_listener((*model).clone()).await,
            Some(NamedGroup::X25519MLKEM768)
        );
        let classical = [
            NamedGroup::X25519,
            NamedGroup::secp256r1,
            NamedGroup::secp384r1,
        ];
        // Since rustls 0.23.49 ranks secp384r1 ahead of X25519 and
        // secp256r1 on the server side, the listener picks secp384r1.
        assert_eq!(
            group_through_the_listener(limited_to(&model, &classical)).await,
            Some(NamedGroup::secp384r1)
        );
        for group in classical {
            assert_eq!(
                group_through_the_listener(limited_to(&model, &[group])).await,
                Some(group)
            );
        }
    }

    /// A call through the served listener from a client built as the
    /// model-traffic clients are.
    #[tokio::test]
    async fn a_client_offering_the_hybrid_is_served() {
        use rustls::pki_types::pem::PemObject as _;
        let _ = crate::commands::process_tls::default_provider(false).install_default();
        let (upstream, got) = provider(json_reply("{\"ok\":true}")).await;
        let rig = rig(vec![("local", "custom", upstream, None)]).await;
        let (_, value) = rig.issue("laptop", &["local"]);
        let dir = tempfile::tempdir().unwrap();
        let tls = certificate(dir.path(), "listener");
        let listener = bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(serve(
            listener,
            Some(tls_acceptor(&tls).unwrap()),
            rig.state.clone(),
        ));

        let root = rustls::pki_types::CertificateDer::from_pem_file(&tls.certificate).unwrap();
        let client = wirken_agent::model_tls::client_builder_trusting(vec![root])
            .unwrap()
            .build()
            .unwrap();
        let response = client
            .post(format!("https://localhost:{port}{CHAT}"))
            .bearer_auth(&value)
            .body("{\"model\":\"m\"}")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(got.lock().unwrap().len(), 1);
    }

    /// With a certificate configured the listener speaks TLS and only
    /// TLS: a client that trusts the certificate gets its call
    /// forwarded, one that does not trust it sends nothing, and a
    /// plain-HTTP request to the same port gets no answer.
    #[tokio::test]
    async fn a_listener_with_a_certificate_serves_tls_and_nothing_else() {
        let _ = crate::commands::process_tls::default_provider(false).install_default();
        let (upstream, got) = provider(json_reply("{\"ok\":true}")).await;
        let rig = rig(vec![("local", "custom", upstream, None)]).await;
        let (token, value) = rig.issue("laptop", &["local"]);
        let dir = tempfile::tempdir().unwrap();
        let tls = certificate(dir.path(), "listener");
        let listener = bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(serve(
            listener,
            Some(tls_acceptor(&tls).unwrap()),
            rig.state.clone(),
        ));

        let trusting = reqwest::Client::builder()
            .tls_certs_only([reqwest::Certificate::from_pem(
                &std::fs::read(&tls.certificate).unwrap(),
            )
            .unwrap()])
            .build()
            .unwrap();
        let url = format!("https://localhost:{port}{CHAT}");
        let response = trusting
            .post(&url)
            .bearer_auth(&value)
            .body("{\"model\":\"m\"}")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(response.text().await.unwrap(), "{\"ok\":true}");
        assert_eq!(got.lock().unwrap().len(), 1);
        assert_eq!(rig.calls(&token).len(), 2);

        // A client that does not trust the certificate stops at the
        // handshake: its token is never sent.
        let other = certificate(dir.path(), "other");
        let distrusting = reqwest::Client::builder()
            .tls_certs_only([reqwest::Certificate::from_pem(
                &std::fs::read(&other.certificate).unwrap(),
            )
            .unwrap()])
            .build()
            .unwrap();
        assert!(
            distrusting
                .post(&url)
                .bearer_auth(&value)
                .body("{\"model\":\"m\"}")
                .send()
                .await
                .is_err()
        );

        // Plain HTTP to the TLS port is not answered.
        let plain = reqwest::Client::new()
            .post(format!("http://127.0.0.1:{port}{CHAT}"))
            .bearer_auth(&value)
            .body("{\"model\":\"m\"}")
            .send()
            .await;
        assert!(plain.is_err(), "{plain:?}");
        assert_eq!(got.lock().unwrap().len(), 1);
    }

    /// A certificate or key that is missing, empty, or that do not go
    /// together stops the listener from starting, naming the file.
    #[test]
    fn a_tls_block_that_cannot_be_served_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let good = certificate(dir.path(), "good");
        let other = certificate(dir.path(), "other");
        let empty = dir.path().join("empty.pem");
        std::fs::write(&empty, "").unwrap();
        let tls = |certificate: &str, private_key: &str| wirken_gateway::proxy::TlsConfig {
            certificate: certificate.to_string(),
            private_key: private_key.to_string(),
        };
        assert!(tls_acceptor(&good).is_ok());
        for (config, says) in [
            (
                tls("/nonexistent/c.pem", &good.private_key),
                "tls.certificate /nonexistent/c.pem",
            ),
            (
                tls(&empty.to_string_lossy(), &good.private_key),
                "holds no certificate",
            ),
            (
                tls(&good.certificate, "/nonexistent/k.pem"),
                "tls.private_key /nonexistent/k.pem",
            ),
            (
                tls(&good.certificate, &other.private_key),
                "do not go together",
            ),
        ] {
            let err = format!("{:#}", tls_acceptor(&config).err().unwrap());
            assert!(err.contains(says), "{err} does not say {says}");
        }
    }

    /// A provider that cannot be reached answers 502, and the response
    /// row says the exchange did not complete.
    #[tokio::test]
    async fn an_unreachable_provider_is_recorded_as_incomplete() {
        let rig = rig(vec![(
            "down",
            "custom",
            "http://127.0.0.1:9/v1".into(),
            None,
        )])
        .await;
        let (token, value) = rig.issue("laptop", &["down"]);
        let response = rig.post(CHAT, &value, "{\"model\":\"m\"}").await;
        assert_eq!(response.status(), 502);
        let rows = rig.calls(&token);
        assert!(
            matches!(
                rows.as_slice(),
                [
                    SessionEvent::ProxyRequest { .. },
                    SessionEvent::ProxyResponse {
                        status: 502,
                        complete: false,
                        response_bytes: 0,
                        ..
                    }
                ]
            ),
            "{rows:?}"
        );
    }

    #[tokio::test]
    async fn another_path_or_method_is_not_served() {
        let rig = rig(vec![(
            "local",
            "custom",
            "http://127.0.0.1:9/v1".into(),
            None,
        )])
        .await;
        for request in [
            reqwest::Client::new().get(format!("{}{CHAT}", rig.base)),
            reqwest::Client::new().get(format!("{}{COMPLETIONS}", rig.base)),
            reqwest::Client::new().post(format!("{}/v1/embeddings", rig.base)),
            reqwest::Client::new().get(format!("{}/", rig.base)),
        ] {
            assert_eq!(request.send().await.unwrap().status(), 404);
        }
        assert!(rig.rows(PROXY_SESSION).is_empty());
    }

    #[test]
    fn counts_are_read_in_either_providers_naming() {
        let mut openai = Counts::default();
        openai.read_value(&serde_json::json!({"usage": {
            "prompt_tokens": 10, "completion_tokens": 3,
            "prompt_tokens_details": {"cached_tokens": 4}
        }}));
        assert_eq!(
            openai,
            Counts {
                input: Some(10),
                output: Some(3),
                cache_read: Some(4),
                cache_creation: None
            }
        );
        let mut none = Counts::default();
        none.read_value(&serde_json::json!({"usage": null, "choices": []}));
        assert_eq!(none, Counts::default());
    }

    #[test]
    fn hostile_corpus_proxy_request_lines_match() {
        const CORPUS: &str = include_str!("../../../../tests/hostile/corpus.jsonl");
        let mut seen = 0usize;
        for (idx, line) in CORPUS.lines().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            let entry: serde_json::Value = serde_json::from_str(line)
                .unwrap_or_else(|e| panic!("corpus line {}: {e}", idx + 1));
            let Some(req) = entry.get("proxy_request") else {
                continue;
            };
            seen += 1;
            let id = entry["id"].as_str().unwrap();
            let shape = match req["shape"].as_str().unwrap() {
                "anthropic_messages" => ProxyShape::AnthropicMessages,
                "openai_chat" => ProxyShape::OpenaiChat,
                "openai_completions" => ProxyShape::OpenaiCompletions,
                other => panic!("{id}: unknown shape {other}"),
            };
            let body = req["body"].as_str().unwrap();
            let expect = entry["expect"].as_str().unwrap();
            let got = match parse_no_duplicate_keys(body.as_bytes()) {
                Err(_) => "refused:malformed",
                Ok(parsed) => match provider_acts(shape, &parsed) {
                    Some(_) => "refused:provider_tool",
                    None => "allowed",
                },
            };
            assert_eq!(got, expect, "corpus id={id}: body={body}");
        }
        assert!(seen >= 8, "expected proxy_request lines in corpus");
    }

    #[tokio::test]
    async fn duplicate_keys_and_url_media_are_refused_before_forwarding() {
        let (upstream, got) = provider(json_reply(r#"{"choices":[]}"#)).await;
        let rig = rig(vec![
            ("chat", "openai", upstream.clone(), None),
            ("messages", "anthropic", upstream, None),
        ])
        .await;
        let (token, value) = rig.issue_with(TokenGrant {
            name: "laptop".into(),
            upstreams: vec!["chat".into(), "messages".into()],
            ..Default::default()
        });

        // Duplicate key at top level and nested depth -> 400 malformed.
        for (path, body) in [
            (
                CHAT,
                r#"{"model":"m","model":"other","messages":[{"role":"user","content":"hi"}]}"#,
            ),
            (
                MESSAGES,
                r#"{"model":"m","messages":[{"role":"user","content":"hi","role":"system"}]}"#,
            ),
        ] {
            let resp = rig.post(path, &value, body).await;
            assert_eq!(resp.status(), 400, "{body}");
            let text = resp.text().await.unwrap();
            assert!(text.contains("duplicate JSON key"), "{text}");
        }

        // Cross-shape URL media in messages, system, and tool_result -> 403 provider_tool.
        for (path, body) in [
            (
                MESSAGES,
                r#"{"model":"m","messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"https://x.example/a.png"}}]}]}"#,
            ),
            (
                CHAT,
                r#"{"model":"m","messages":[{"role":"user","content":[{"type":"document","source":{"type":"url","url":"https://x.example/a.pdf"}}]}]}"#,
            ),
            (
                MESSAGES,
                r#"{"model":"m","system":[{"type":"image","source":{"type":"url","url":"https://x.example/s.png"}}],"messages":[{"role":"user","content":"hi"}]}"#,
            ),
            (
                MESSAGES,
                r#"{"model":"m","messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":[{"type":"image","source":{"type":"url","url":"http://x.example/t.png"}}]}]}]}"#,
            ),
            (
                CHAT,
                r#"{"model":"m","messages":[{"role":"user","content":[{"type":"file_url","file_url":{"url":"https://x.example/f.bin"}}]}]}"#,
            ),
        ] {
            let resp = rig.post(path, &value, body).await;
            assert_eq!(resp.status(), 403, "{body}");
            let text = resp.text().await.unwrap();
            assert!(text.contains("provider_tool"), "{text}");
        }
        assert!(got.lock().unwrap().is_empty());

        let refusals = rig.refusals(&proxy_session(&token.id, None));
        assert_eq!(refusals.len(), 7, "{refusals:?}");

        // Inline data: URL and base64 pass through unchanged.
        let inline_openai = r#"{"model":"m","messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"data:image/png;base64,AA=="}}]}]}"#;
        let resp = rig.post(CHAT, &value, inline_openai).await;
        assert_eq!(resp.status(), 200);
        assert_eq!(got.lock().unwrap().len(), 1);
    }
}
