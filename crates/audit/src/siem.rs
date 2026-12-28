//! SIEM log forwarding — sends audit events to external systems via HTTP.
//!
//! Supports Datadog, Splunk HEC, Microsoft Sentinel (Logs Ingestion API
//! over a Data Collection Rule), and generic webhook endpoints. Events
//! are serialized as structured JSON and POSTed in batches.

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use wirken_time::TimestampExt;

use crate::event::{ActorKind, AuditEvent};

fn actor_kind_label(kind: ActorKind) -> &'static str {
    match kind {
        ActorKind::User => "user",
        ActorKind::Agent => "agent",
        ActorKind::Service => "service",
    }
}

type HmacSha256 = Hmac<Sha256>;

/// SIEM forwarder configuration.
#[derive(Debug, Clone)]
pub struct SiemConfig {
    /// Target type determines the request format and headers.
    pub target: SiemTarget,
    /// HTTP endpoint URL.
    pub endpoint: String,
    /// API key or token for authentication.
    pub api_key: String,
    /// Service name tag (default: "wirken").
    pub service: String,
    /// Environment tag (e.g., "production", "staging").
    pub environment: String,
    /// Shared secret for webhook payload authentication. When set, the
    /// webhook target adds `X-Wirken-Signature: sha256=<hex>` whose hex
    /// is HMAC-SHA-256 over the exact serialized request body. Unset
    /// means no header. Other targets ignore this field.
    pub hmac_secret: Option<String>,
    /// Sentinel-only: typed-event stream endpoint and bearer token.
    /// Required when the operator opts into typed forwarding on the
    /// Sentinel target because the DCR for the legacy stream
    /// (`Custom-WirkenAudit`) is column-pinned and cannot carry
    /// typed-event payloads. Other targets carry typed events on
    /// the same endpoint as the legacy events and leave this field
    /// `None`.
    pub sentinel_typed: Option<SentinelTypedEndpoint>,
    /// Operator-provided allowlist of variant names to forward
    /// typed events for. `None` means "use the default
    /// forwardable-variant set" (see
    /// [`crate::siem_typed::default_forward_variant`]). Matched
    /// against each event's `kind` tag. Include wins over exclude.
    pub typed_include_variants: Option<Vec<String>>,
    /// Operator-provided denylist of variant names to suppress.
    /// Honored only when [`Self::typed_include_variants`] is `None`.
    pub typed_exclude_variants: Option<Vec<String>>,
    /// Explicit opt-in/opt-out for the typed-event SIEM pipe.
    ///
    /// - `Some(true)`: spawn the worker with the default
    ///   forwardable-variant set, even when no include/exclude or
    ///   `sentinel_typed` override is set. Use this to subscribe
    ///   to the default set without writing the full variant
    ///   list in `siem.json`.
    /// - `Some(false)`: explicit off switch. Overrides the other
    ///   typed fields; the worker is not spawned even if
    ///   `typed_include_variants`, `typed_exclude_variants`, or
    ///   `sentinel_typed` are present. Use this to test the
    ///   legacy-only path against a config that already has the
    ///   typed fields populated.
    /// - `None` (default): opt-in is inferred from the other
    ///   three typed fields. Any of them set = spawn; all
    ///   unset = no typed pipe (back-compatible with 1.3.0
    ///   `siem.json` shapes).
    pub typed_forwarding_enabled: Option<bool>,
    /// Poll interval, in milliseconds, for the typed-event forwarder
    /// worker. `None` uses the default [`crate::TYPED_POLL_INTERVAL`]
    /// (50ms), which matches the legacy writer flush cadence so a SOC
    /// team sees consistent latency across both pipes. A configured
    /// value is clamped up to a small floor to avoid a busy-spin; see
    /// [`crate::siem_typed::resolve_poll_interval`].
    pub typed_poll_interval_ms: Option<u64>,
}

impl SiemConfig {
    /// Whether the operator has opted into the typed-event SIEM
    /// pipe. Returns `false` when `typed_forwarding_enabled ==
    /// Some(false)` (explicit off, overrides every other typed
    /// field). Otherwise returns `true` when any of
    /// `typed_forwarding_enabled == Some(true)`,
    /// `typed_include_variants`, `typed_exclude_variants`, or
    /// `sentinel_typed` is set. All-null returns `false` (the 1.3.0
    /// default; back-compat with operators who never wrote any of
    /// these fields).
    ///
    /// Single source of truth for the spawn-guard so the gateway
    /// and the audit-crate tests cannot drift.
    pub fn typed_forwarding_opted_in(&self) -> bool {
        if self.typed_forwarding_enabled == Some(false) {
            return false;
        }
        self.typed_forwarding_enabled == Some(true)
            || self.typed_include_variants.is_some()
            || self.typed_exclude_variants.is_some()
            || self.sentinel_typed.is_some()
    }
}

/// Sentinel-only second endpoint for typed-event forwarding.
/// Required because the Sentinel target's legacy DCR is column-
/// pinned to the `Custom-WirkenAudit` schema and rejects rows that
/// do not match it. The typed-event stream points at a separate
/// DCR (typically `Custom-WirkenSession`) with its own column set.
#[derive(Debug, Clone)]
pub struct SentinelTypedEndpoint {
    /// Full DCR stream URL for typed events. Same shape as the
    /// legacy `endpoint`, but pointing at a different stream
    /// segment.
    pub endpoint: String,
    /// Azure AD bearer token for the typed-event DCR. When `None`,
    /// the legacy `api_key` is reused (the operator's app
    /// registration usually has Monitoring Metrics Publisher on
    /// both DCRs).
    pub api_key: Option<String>,
}

/// Supported SIEM targets.
#[derive(Debug, Clone)]
pub enum SiemTarget {
    /// Datadog Log Intake API (https://http-intake.logs.datadoghq.com/api/v2/logs)
    Datadog,
    /// Splunk HTTP Event Collector (https://<host>:8088/services/collector/event)
    Splunk,
    /// Microsoft Sentinel via the Logs Ingestion API. The operator
    /// provides the full Data Collection Endpoint URL — including the
    /// stream segment that selects the custom table — as `endpoint`,
    /// e.g. `https://<dce>.<region>.ingest.monitor.azure.com\
    /// /dataCollectionRules/<dcr-immutable-id>/streams/Custom-WirkenAudit\
    /// ?api-version=2023-01-01`. Authentication is an Azure AD bearer
    /// token in `api_key`. Wirken does not refresh the token; the
    /// operator's responsibility (typically a sidecar that rewrites
    /// `~/.wirken/siem.json` before expiry).
    Sentinel,
    /// Generic webhook — POSTs JSON array of events.
    Webhook,
}

/// Forwards audit events to a SIEM via HTTP.
pub struct SiemForwarder {
    config: SiemConfig,
    http: reqwest::Client,
}

/// Whether `url` is plain HTTP to this host, the one case reached
/// without TLS. The host is parsed out and compared whole, so a name
/// that only starts like a loopback one is not one.
pub(crate) fn plain_http_to_loopback(url: &str) -> bool {
    reqwest::Url::parse(url).is_ok_and(|u| {
        u.scheme() == "http" && matches!(u.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"))
    })
}

impl SiemForwarder {
    /// Create a new SIEM forwarder.
    /// Returns an error if the endpoint uses plaintext HTTP (credential leakage risk).
    /// Localhost endpoints are exempt for development use.
    pub fn new(config: SiemConfig) -> Result<Self, String> {
        let is_localhost = plain_http_to_loopback(&config.endpoint);

        if !config.endpoint.starts_with("https://") && !is_localhost {
            return Err(format!(
                "SIEM endpoint must use HTTPS (got {}). \
                 API keys would be sent in plaintext over HTTP.",
                config.endpoint
            ));
        }

        Ok(Self {
            config,
            http: reqwest::Client::new(),
        })
    }

    /// Forward a batch of audit events. Errors are logged, not propagated —
    /// SIEM forwarding must not block or fail the audit pipeline.
    pub async fn forward(&self, events: &[AuditEvent]) {
        if events.is_empty() {
            return;
        }

        let result = match self.config.target {
            SiemTarget::Datadog => self.forward_datadog(events).await,
            SiemTarget::Splunk => self.forward_splunk(events).await,
            SiemTarget::Sentinel => self.forward_sentinel(events).await,
            SiemTarget::Webhook => self.forward_webhook(events).await,
        };

        if let Err(e) = result {
            tracing::warn!("SIEM forward failed: {e}");
        }
    }

    /// [`Self::forward`] for rows whose level is already decided. On
    /// Datadog each row goes out with its own level as `status`; every
    /// other target has no level field and gets the rows as `forward`
    /// sends them.
    pub(crate) async fn forward_at_levels(&self, events: &[(AuditEvent, &'static str)]) {
        if events.is_empty() {
            return;
        }
        let result = match self.config.target {
            SiemTarget::Datadog => {
                self.post_datadog(&build_datadog_payload_at(events, &self.config))
                    .await
            }
            _ => {
                let rows: Vec<AuditEvent> = events.iter().map(|(e, _)| e.clone()).collect();
                return self.forward(&rows).await;
            }
        };
        if let Err(e) = result {
            tracing::warn!("SIEM forward failed: {e}");
        }
    }

    async fn forward_datadog(&self, events: &[AuditEvent]) -> Result<(), String> {
        self.post_datadog(&build_datadog_payload(events, &self.config))
            .await
    }

    async fn post_datadog(&self, logs: &[serde_json::Value]) -> Result<(), String> {
        delivered(
            self.http
                .post(&self.config.endpoint)
                .header("DD-API-KEY", &self.config.api_key)
                .header("Content-Type", "application/json")
                .json(logs),
            "Datadog",
        )
        .await
    }

    async fn forward_splunk(&self, events: &[AuditEvent]) -> Result<(), String> {
        let body = build_splunk_body(events);
        delivered(
            self.http
                .post(&self.config.endpoint)
                .header("Authorization", format!("Splunk {}", self.config.api_key))
                .header("Content-Type", "application/json")
                .body(body),
            "Splunk",
        )
        .await
    }

    async fn forward_sentinel(&self, events: &[AuditEvent]) -> Result<(), String> {
        if self.config.api_key.is_empty() {
            return Err(
                "Sentinel: api_key (Azure AD bearer token) is required, not optional".into(),
            );
        }
        let payload = build_sentinel_payload(events, &self.config);
        delivered(
            self.http
                .post(&self.config.endpoint)
                .header("Authorization", format!("Bearer {}", self.config.api_key))
                .header("Content-Type", "application/json")
                .json(&payload),
            "Sentinel",
        )
        .await
    }

    async fn forward_webhook(&self, events: &[AuditEvent]) -> Result<(), String> {
        let (body, signature) = build_webhook_request(events, &self.config)?;

        let mut request = self
            .http
            .post(&self.config.endpoint)
            .header("Content-Type", "application/json");

        if !self.config.api_key.is_empty() {
            request = request.header("Authorization", format!("Bearer {}", self.config.api_key));
        }
        if let Some(sig) = signature {
            request = request.header("X-Wirken-Signature", format!("sha256={sig}"));
        }

        delivered(request.body(body), "Webhook").await
    }
}

/// Send `request` and take the batch as delivered only on a success
/// status. An endpoint that answers 401, 429 or 503 has not taken the
/// batch, and the error names the status.
pub(crate) async fn delivered(request: reqwest::RequestBuilder, what: &str) -> Result<(), String> {
    let response = request.send().await.map_err(|e| format!("{what}: {e}"))?;
    let status = response.status();
    if status.is_success() {
        Ok(())
    } else {
        Err(format!("{what}: the endpoint answered {status}"))
    }
}

/// Build the Datadog Log-Intake payload (one entry per event).
/// Pure; no HTTP. Extracted so the wire snapshot tests can assert
/// the envelope shape without running an HTTP server.
pub fn build_datadog_payload(events: &[AuditEvent], config: &SiemConfig) -> Vec<serde_json::Value> {
    events
        .iter()
        .map(|e| datadog_entry(e, severity(&e.action, &e.detail), config))
        .collect()
}

/// [`build_datadog_payload`] for rows whose level is already decided,
/// each sent with that level as `status`.
pub(crate) fn build_datadog_payload_at(
    events: &[(AuditEvent, &'static str)],
    config: &SiemConfig,
) -> Vec<serde_json::Value> {
    events
        .iter()
        .map(|(e, status)| datadog_entry(e, status, config))
        .collect()
}

fn datadog_entry(e: &AuditEvent, status: &str, config: &SiemConfig) -> serde_json::Value {
    let channel_tag = e.channel.as_deref().unwrap_or("");
    serde_json::json!({
        "message": format!("{} {} {}", e.action, e.target, e.actor_id),
        "ddsource": "wirken",
        "ddtags": format!(
            "service:{},env:{},action:{},channel:{}",
            config.service, config.environment, e.action, channel_tag
        ),
        "hostname": hostname(),
        "service": config.service,
        "status": status,
        "timestamp": e.ts.as_millisecond(),
        "wirken": {
            "actor_kind": actor_kind_label(e.actor_kind),
            "actor_id": e.actor_id,
            "action": e.action,
            "target": e.target,
            "channel": e.channel,
            "session": e.session,
            "detail": e.detail,
        }
    })
}

/// Build the Splunk HEC body (one newline-delimited JSON object per
/// event). Pure; no HTTP.
pub fn build_splunk_body(events: &[AuditEvent]) -> String {
    let mut body = String::new();
    for event in events {
        let hec_event = serde_json::json!({
            "event": {
                "actor_kind": actor_kind_label(event.actor_kind),
                "actor_id": event.actor_id,
                "action": event.action,
                "target": event.target,
                "channel": event.channel,
                "session": event.session,
                "detail": event.detail,
            },
            "time": event.ts.as_second(),
            "sourcetype": "wirken:audit",
            "source": "wirken",
            "host": hostname(),
        });
        body.push_str(&hec_event.to_string());
        body.push('\n');
    }
    body
}

/// Build the Microsoft Sentinel Logs-Ingestion payload. Same flat
/// shape as the webhook path so a single DCR transform covers both.
/// Pure; no HTTP.
pub fn build_sentinel_payload(
    events: &[AuditEvent],
    config: &SiemConfig,
) -> Vec<serde_json::Value> {
    events
        .iter()
        .map(|e| {
            serde_json::json!({
                "TimeGenerated": e.ts.to_rfc3339(),
                "ActorKind": actor_kind_label(e.actor_kind),
                "ActorId": e.actor_id,
                "Action": e.action,
                "Target": e.target,
                "Channel": e.channel,
                "Session": e.session,
                "Detail": e.detail,
                "Service": config.service,
                "Environment": config.environment,
                "Hostname": hostname(),
            })
        })
        .collect()
}

/// Build the exact body bytes the webhook target sends and the
/// `X-Wirken-Signature` value paired with them. Extracted from
/// [`SiemForwarder::forward_webhook`] so tests can assert the
/// signature is computed over the *same* bytes that go on the wire,
/// not over a re-serialized envelope (any field-ordering drift would
/// produce a different signature than the receiver computes).
///
/// Returns `(body, signature)`. `signature` is `Some` only when
/// `config.hmac_secret` is set to a non-empty string; otherwise
/// `None` and the caller omits the header.
pub fn build_webhook_request(
    events: &[AuditEvent],
    config: &SiemConfig,
) -> Result<(Vec<u8>, Option<String>), String> {
    let payload: Vec<serde_json::Value> = events
        .iter()
        .map(|e| {
            serde_json::json!({
                "timestamp": e.ts.to_rfc3339(),
                "actor_kind": actor_kind_label(e.actor_kind),
                "actor_id": e.actor_id,
                "action": e.action,
                "target": e.target,
                "channel": e.channel,
                "session": e.session,
                "detail": e.detail,
                "service": config.service,
                "environment": config.environment,
                "hostname": hostname(),
            })
        })
        .collect();

    let body = serde_json::to_vec(&payload).map_err(|e| format!("Webhook serialize: {e}"))?;

    let signature = config
        .hmac_secret
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(|secret| compute_webhook_signature(secret.as_bytes(), &body));

    Ok((body, signature))
}

// ---------------------------------------------------------------------------
// Typed-event builders
// ---------------------------------------------------------------------------

/// Datadog Log-Intake entry for one typed [`StoredSessionEvent`].
/// Surfaces the variant kind tag, the row metadata (`session_id`,
/// `seq`, `ts`, `trust`), and the variant payload under a `wirken`
/// sub-object whose shape is the SessionEvent serde JSON form
/// (kind-tagged, snake_case fields).
///
/// `message` is a short human-readable summary so the Datadog log
/// stream is greppable without expanding the structured payload.
pub fn build_datadog_typed_entry(
    event: &crate::session_log::StoredSessionEvent,
    config: &SiemConfig,
) -> serde_json::Value {
    let kind = crate::siem_typed::variant_kind_for(&event.event);
    let summary = typed_summary(&event.event);
    serde_json::json!({
        "message": format!("{} session={} seq={}", summary, event.session_id.as_str(), event.seq),
        "ddsource": "wirken",
        "ddtags": format!(
            "service:{},env:{},kind:{}",
            config.service, config.environment, kind
        ),
        "hostname": hostname(),
        "service": config.service,
        "status": typed_level(&event.event),
        "timestamp": event.ts.as_millisecond(),
        "wirken": {
            "kind": kind,
            "session_id": event.session_id.as_str(),
            "seq": event.seq,
            "trust": trust_label(event.trust),
            "event": event.event,
        }
    })
}

/// Datadog payload for a batch of typed events.
pub fn build_datadog_typed_payload(
    events: &[&crate::session_log::StoredSessionEvent],
    config: &SiemConfig,
) -> Vec<serde_json::Value> {
    events
        .iter()
        .map(|e| build_datadog_typed_entry(e, config))
        .collect()
}

/// Splunk HEC body (newline-delimited JSON) for typed events.
/// `sourcetype: "wirken:session"` distinguishes from the legacy
/// `"wirken:audit"` stream so Splunk operators route the two
/// independently in `props.conf`.
pub fn build_splunk_typed_body(events: &[&crate::session_log::StoredSessionEvent]) -> String {
    let mut body = String::new();
    for stored in events {
        let kind = crate::siem_typed::variant_kind_for(&stored.event);
        let hec = serde_json::json!({
            "event": {
                "kind": kind,
                "level": typed_level(&stored.event),
                "session_id": stored.session_id.as_str(),
                "seq": stored.seq,
                "trust": trust_label(stored.trust),
                "event": stored.event,
            },
            "time": stored.ts.as_second(),
            "sourcetype": "wirken:session",
            "source": "wirken",
            "host": hostname(),
        });
        body.push_str(&hec.to_string());
        body.push('\n');
    }
    body
}

/// Sentinel DCR payload for typed events. PascalCase column names
/// matching a `Custom-WirkenSession` schema (sibling to the legacy
/// `Custom-WirkenAudit` stream).
pub fn build_sentinel_typed_payload(
    events: &[&crate::session_log::StoredSessionEvent],
) -> Vec<serde_json::Value> {
    events
        .iter()
        .map(|stored| {
            let kind = crate::siem_typed::variant_kind_for(&stored.event);
            let (adapter_id, sender_id, agent_id) = extract_identity_for_sentinel(&stored.event);
            serde_json::json!({
                "TimeGenerated": stored.ts.to_rfc3339(),
                "SessionId": stored.session_id.as_str(),
                "Seq": stored.seq,
                "Kind": kind,
                "Level": typed_level(&stored.event),
                "Trust": trust_label(stored.trust),
                "AgentId": agent_id,
                "AdapterId": adapter_id,
                "SenderId": sender_id,
                "DecidedBy": extract_decider(&stored.event),
                "Event": stored.event,
                "Hostname": hostname(),
            })
        })
        .collect()
}

/// Build the webhook request body for typed events, paired with an
/// optional HMAC over the exact serialized bytes. Same factoring as
/// [`build_webhook_request`]: one [`serde_json::to_vec`] call drives
/// both the wire body and the signature so the receiver's recompute
/// over the request body always matches.
pub fn build_webhook_typed_request(
    events: &[&crate::session_log::StoredSessionEvent],
    config: &SiemConfig,
) -> Result<(Vec<u8>, Option<String>), String> {
    let payload: Vec<serde_json::Value> = events
        .iter()
        .map(|stored| {
            let kind = crate::siem_typed::variant_kind_for(&stored.event);
            serde_json::json!({
                "timestamp": stored.ts.to_rfc3339(),
                "session_id": stored.session_id.as_str(),
                "seq": stored.seq,
                "kind": kind,
                "level": typed_level(&stored.event),
                "trust": trust_label(stored.trust),
                "event": stored.event,
                "service": config.service,
                "environment": config.environment,
                "hostname": hostname(),
            })
        })
        .collect();

    let body = serde_json::to_vec(&payload).map_err(|e| format!("Webhook typed serialize: {e}"))?;

    let signature = config
        .hmac_secret
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(|secret| compute_webhook_signature(secret.as_bytes(), &body));

    Ok((body, signature))
}

/// The verified decider of an approval (`approved_by`) or denial
/// (`denied_by`). Display labels stay in the payload.
fn extract_decider(event: &crate::session_log::SessionEvent) -> Option<String> {
    use crate::session_log::SessionEvent;
    match event {
        SessionEvent::PermissionApproved { approved_by, .. } => Some(approved_by.clone()),
        SessionEvent::PermissionDenied { denied_by, .. } => denied_by.clone(),
        _ => None,
    }
}

/// How a proxy token is named as the principal of a row: by its id,
/// which is not the token.
fn proxy_token_actor(token_id: &str) -> String {
    format!("proxy-token:{token_id}")
}

/// Pull adapter_id / sender_id / agent_id out of any variant that
/// carries them. Returns `(adapter_id, sender_id, agent_id)`.
///
/// Each column holds the field it is named after and nothing else.
/// `sender_id` in particular is a platform sender id (a Telegram user
/// id, a Slack uid, the literal `webchat-user`) or `None`; an
/// operator label like an import's `actor`, a refused approval's
/// `caller`, or a revocation's `revoked_by` never goes there, because
/// a column that sometimes holds a platform id and sometimes a
/// human-readable role name cannot be joined on either.
///
/// Those labels are not lost: the Sentinel and webhook envelopes
/// carry the typed payload beside these columns, so every field stays
/// on the row. The decider is [`extract_decider`].
fn extract_identity_for_sentinel(
    event: &crate::session_log::SessionEvent,
) -> (Option<String>, Option<String>, Option<String>) {
    use crate::session_log::SessionEvent;
    match event {
        SessionEvent::UserMessage {
            adapter_id,
            sender_id,
            ..
        } => (adapter_id.clone(), sender_id.clone(), None),
        SessionEvent::AssistantToolCalls {
            agent_id,
            adapter_id,
            sender_id,
            ..
        } => (
            adapter_id.clone(),
            sender_id.clone(),
            Some(agent_id.clone()),
        ),
        SessionEvent::ToolResult {
            agent_id,
            adapter_id,
            sender_id,
            ..
        } => (
            adapter_id.clone(),
            sender_id.clone(),
            Some(agent_id.clone()),
        ),
        SessionEvent::HttpFetch { agent_id, .. } => (None, None, agent_id.clone()),
        SessionEvent::MemoryEntryWritten {
            agent_id,
            adapter_id,
            sender_id,
            ..
        } => (
            Some(adapter_id.clone()),
            Some(sender_id.clone()),
            Some(agent_id.clone()),
        ),
        SessionEvent::CrossChannelMemoryRead {
            agent_id,
            adapter_id,
            sender_id,
            ..
        } => (
            adapter_id.clone(),
            sender_id.clone(),
            Some(agent_id.clone()),
        ),
        SessionEvent::SandboxEgressUnsupported {
            agent_id,
            adapter_id,
            sender_id,
            ..
        } => (
            adapter_id.clone(),
            sender_id.clone(),
            Some(agent_id.clone()),
        ),
        SessionEvent::ExecRuntimeUnavailable {
            agent_id,
            adapter_id,
            sender_id,
            ..
        } => (
            adapter_id.clone(),
            sender_id.clone(),
            Some(agent_id.clone()),
        ),
        // The gateway's own finding at start: no agent, no sender.
        SessionEvent::ExecRuntimeAtStart { .. } => (None, None, None),
        SessionEvent::SandboxEgressVerdict {
            agent_id,
            adapter_id,
            sender_id,
            ..
        } => (
            adapter_id.clone(),
            sender_id.clone(),
            Some(agent_id.clone()),
        ),
        SessionEvent::LlmRequest {
            agent_id,
            sender_id,
            ..
        }
        | SessionEvent::LlmResponse {
            agent_id,
            sender_id,
            ..
        }
        | SessionEvent::LlmRequestFailed {
            agent_id,
            sender_id,
            ..
        } => (None, sender_id.clone(), Some(agent_id.clone())),
        // An agent ran this one, unlike an import, so it attributes
        // like every other agent event rather than to an operator.
        SessionEvent::ImportedChatRead {
            agent_id,
            adapter_id,
            sender_id,
            ..
        }
        | SessionEvent::ImportedChatSearched {
            agent_id,
            adapter_id,
            sender_id,
            ..
        } => (
            adapter_id.clone(),
            sender_id.clone(),
            Some(agent_id.clone()),
        ),
        SessionEvent::PermissionDenied {
            agent_id,
            adapter_id,
            sender_id,
            ..
        } => (
            adapter_id.clone(),
            sender_id.clone(),
            Some(agent_id.clone()),
        ),
        SessionEvent::SkillPermissionDenied { agent_id, .. }
        | SessionEvent::AssistantMessage { agent_id, .. }
        | SessionEvent::SystemPromptSet { agent_id, .. }
        | SessionEvent::ChildOpened { agent_id, .. }
        | SessionEvent::Compaction { agent_id, .. }
        | SessionEvent::BudgetExceeded { agent_id, .. }
        | SessionEvent::ExternalToolOutput { agent_id, .. } => (None, None, Some(agent_id.clone())),
        // The built-in tool's row names the agent that made the call
        // and nothing about the inbound channel.
        SessionEvent::HttpRequest { agent_id, .. } => (None, None, Some(agent_id.clone())),
        SessionEvent::PermissionApproved {
            agent_id,
            adapter_id,
            sender_id,
            ..
        } => (
            adapter_id.clone(),
            sender_id.clone(),
            Some(agent_id.clone()),
        ),
        // The channel the decision came in on. `caller` stays off the
        // sender column: it is an actor label like "webchat", not the
        // platform sender id every other row puts there.
        SessionEvent::PermissionApprovalRefused { adapter_id, .. } => {
            (adapter_id.clone(), None, None)
        }
        // `revoked_by` is an operator label, off the sender column for
        // the same reason as the refusal's caller above.
        SessionEvent::PermissionRevoked { agent_id, .. } => (None, None, Some(agent_id.clone())),
        // An operator's command outside any conversation: no adapter,
        // sender or agent.
        SessionEvent::BinaryInstalled { .. } => (None, None, None),
        SessionEvent::UpdateRefused { .. } => (None, None, None),
        // The approval's own attribution, carried over from its row.
        SessionEvent::ExecLocationDisagreement {
            agent_id,
            adapter_id,
            sender_id,
            ..
        } => (
            adapter_id.clone(),
            sender_id.clone(),
            Some(agent_id.clone()),
        ),
        SessionEvent::PermissionRenewed {
            agent_id,
            adapter_id,
            sender_id,
            ..
        } => (
            adapter_id.clone(),
            sender_id.clone(),
            Some(agent_id.clone()),
        ),
        SessionEvent::PermissionGrantExpired {
            agent_id,
            adapter_id,
            sender_id,
            ..
        } => (
            adapter_id.clone(),
            sender_id.clone(),
            Some(agent_id.clone()),
        ),
        // Swept at store open, with no inbound channel behind it.
        SessionEvent::PermissionGrantPruned { agent_id, .. } => {
            (None, None, Some(agent_id.clone()))
        }
        // The child's own agent id. Its parent is named by
        // `parent_session_id` on the row, not by these columns.
        SessionEvent::SubagentSessionBound { agent_id, .. } => (None, None, Some(agent_id.clone())),
        // The adapter that carried the message out. `target` is the
        // destination, not the sender that drove the turn.
        SessionEvent::DeliveryConfirmed { adapter_id, .. }
        | SessionEvent::DeliveryFailed { adapter_id, .. } => (adapter_id.clone(), None, None),
        SessionEvent::HookDispatched {
            agent_id,
            adapter_id,
            sender_id,
            ..
        } => (
            adapter_id.clone(),
            sender_id.clone(),
            Some(agent_id.clone()),
        ),
        SessionEvent::EgressHookDispatched {
            agent_id,
            adapter_id,
            sender_id,
            ..
        }
        | SessionEvent::ToolOutputRedacted {
            agent_id,
            adapter_id,
            sender_id,
            ..
        } => (
            adapter_id.clone(),
            sender_id.clone(),
            Some(agent_id.clone()),
        ),
        // No column is filled: none of the rows below carries any of
        // the three. What each one carries instead is named so the
        // absence reads as a fact about the row.
        // An operator CLI action, so `actor` is an operator label and
        // not one of the three. It stays on the row in `Event`.
        SessionEvent::ImportStarted { .. } | SessionEvent::ImportCompleted { .. } => {
            (None, None, None)
        }
        // A session id, a count and a reason; none of the three.
        SessionEvent::SessionScopedApprovalsCleared { .. } => (None, None, None),
        // A skill and a phase name; none of the three.
        SessionEvent::PhaseEntered { .. } => (None, None, None),
        // A skill and a phase name; none of the three.
        SessionEvent::PhaseExited { .. } => (None, None, None),
        // A Zirkel run id and a topic; none of the three.
        SessionEvent::PerspectiveSkipped { .. } => (None, None, None),
        // A Zirkel run id and its perspectives; none of the three.
        SessionEvent::PerspectiveExpansion { .. } => (None, None, None),
        // A Zirkel run id and a candidate; none of the three.
        SessionEvent::CandidateScored { .. } => (None, None, None),
        // A Zirkel run id and a candidate; none of the three.
        SessionEvent::CandidateLlmScored { .. } => (None, None, None),
        // A Zirkel run id and a candidate; none of the three.
        SessionEvent::CandidateKept { .. } => (None, None, None),
        // A Zirkel run id and a url hash; none of the three.
        SessionEvent::CandidateSkipped { .. } => (None, None, None),
        // A Zirkel run id and a theme; none of the three.
        SessionEvent::ThemeNamed { .. } => (None, None, None),
        // Two hashes; none of the three.
        SessionEvent::InterestsEdited { .. } => (None, None, None),
        // A chain head and a signature; none of the three.
        SessionEvent::Attestation { .. } => (None, None, None),
        // A sequence range and a signature; none of the three.
        SessionEvent::ChainHead { .. } => (None, None, None),
        SessionEvent::LaneHeadRecorded { .. } => (None, None, None),
        SessionEvent::ExecInjectRefused { agent_id, .. } => (None, None, Some(agent_id.clone())),
        SessionEvent::ExecCredentialInjected { agent_id, .. } => {
            (None, None, Some(agent_id.clone()))
        }
        SessionEvent::ProxyRunRecordingArchived { token_id, .. } => {
            (None, Some(proxy_token_actor(token_id)), None)
        }
        SessionEvent::SandboxEgressUnasked {
            adapter_id,
            sender_id,
            agent_id,
            ..
        } => (
            adapter_id.clone(),
            sender_id.clone(),
            Some(agent_id.clone()),
        ),
        SessionEvent::ObservationSources { .. } => (None, None, None),
        // A sequence and a count; none of the three.
        SessionEvent::Rewind { .. } => (None, None, None),
        // The child's id and grants; the parent's identity is on its own
        // rows.
        SessionEvent::SubagentSpawned { .. } => (None, None, None),
        // The refused child's id and the limit; the parent's identity
        // is on its own rows.
        SessionEvent::SubagentSpawnRefused { .. } => (None, None, None),
        SessionEvent::SessionGrantRevoked { .. } => (None, None, None),
        // The child's id and status; the same.
        SessionEvent::SubagentResult { .. } => (None, None, None),
        SessionEvent::ReadSensitivityObserved { .. } => (None, None, None),
        SessionEvent::ReadSensitivityExempted { .. } => (None, None, None),
        // An actor and a channel in the legacy shape, not the three,
        // except on an adapter's lifecycle rows, whose target is the
        // adapter id.
        SessionEvent::AuditLegacy { action, target, .. } => match action.as_str() {
            "adapter.connect"
            | "adapter.disconnect"
            | "adapter.restart"
            | "adapter.restart_abandoned" => (Some(target.clone()), None, None),
            _ => (None, None, None),
        },
        // A hook id and its signature status; none of the three.
        SessionEvent::HookRegistered { .. } => (None, None, None),
        // An adapter's own lifecycle names the adapter.
        SessionEvent::AdapterConnect { adapter_id, .. }
        | SessionEvent::AdapterDisconnect { adapter_id, .. }
        | SessionEvent::AdapterRestart { adapter_id, .. }
        | SessionEvent::AdapterRestartAbandoned { adapter_id, .. }
        | SessionEvent::AdapterUnconfined { adapter_id, .. } => {
            (Some(adapter_id.clone()), None, None)
        }
        // Adapter and sender; no agent, dropped before routing.
        SessionEvent::InboundSenderRefused {
            adapter_id,
            sender_id,
            ..
        } => (Some(adapter_id.clone()), Some(sender_id.clone()), None),
        // Operator command; `added_by` / `removed_by` stay off the
        // sender column.
        SessionEvent::InboundSenderAdded { .. } => (None, None, None),
        SessionEvent::InboundSenderRemoved { .. } => (None, None, None),
        // Operator command; no sender.
        SessionEvent::ApproverAdded { .. } => (None, None, None),
        SessionEvent::ApproverRemoved { .. } => (None, None, None),
        SessionEvent::ApprovalChatSet { .. } => (None, None, None),
        SessionEvent::OperatorCommand { .. } => (None, None, None),
        SessionEvent::AuthorityReloaded { .. } => (None, None, None),
        SessionEvent::OperatorCommandRefused { .. } => (None, None, None),
        SessionEvent::SessionLivenessUnavailable { .. } => (None, None, None),
        // An operator command about one agent.
        SessionEvent::AgentStopped { agent_id, .. } => (None, None, Some(agent_id.clone())),
        SessionEvent::WorkspaceRestored { agent_id, .. }
        | SessionEvent::WorkspaceChanged { agent_id, .. }
        | SessionEvent::WorkspaceUnobserved { agent_id, .. } => {
            (None, None, Some(agent_id.clone()))
        }
        SessionEvent::AgentResumed { agent_id, .. } => (None, None, Some(agent_id.clone())),
        // The cancelling actor and a count; the chat's identity is on
        // its own rows.
        SessionEvent::TurnCancelled { .. } => (None, None, None),
        SessionEvent::TurnInterrupted { agent_id, .. } => (None, None, Some(agent_id.clone())),
        // A hook id and an error; none of the three.
        SessionEvent::HookCrashed { .. } => (None, None, None),
        // A server name and a signer; none of the three.
        SessionEvent::McpEntryVerified { .. } => (None, None, None),
        // A server name and a reason; none of the three.
        SessionEvent::McpEntryRefused { .. } => (None, None, None),
        // A server started for one agent; no adapter or sender.
        SessionEvent::McpServerSandboxed { agent_id, .. }
        | SessionEvent::McpServerUnsandboxed { agent_id, .. }
        | SessionEvent::McpServerExited { agent_id, .. }
        | SessionEvent::McpServerRestart { agent_id, .. }
        | SessionEvent::McpServerRestartAbandoned { agent_id, .. }
        | SessionEvent::McpCredentialInjected { agent_id, .. }
        | SessionEvent::McpInjectRefused { agent_id, .. }
        | SessionEvent::McpCallRefused { agent_id, .. } => (None, None, Some(agent_id.clone())),
        // The principal behind a proxied call is the token it came
        // with. There is no adapter and no agent.
        SessionEvent::ProxyRequest { token_id, .. }
        | SessionEvent::ProxyResponse { token_id, .. } => {
            (None, Some(proxy_token_actor(token_id)), None)
        }
        SessionEvent::ProxyRefused { token_id, .. } => {
            (None, token_id.as_deref().map(proxy_token_actor), None)
        }
        // A client's tool call: the token is the sender, and the agent
        // is the one whose servers and gate the token was granted.
        SessionEvent::ProxyToolsListed {
            token_id, agent_id, ..
        }
        | SessionEvent::ProxyToolCall {
            token_id, agent_id, ..
        }
        | SessionEvent::ProxyToolRepeated {
            token_id, agent_id, ..
        } => (
            None,
            Some(proxy_token_actor(token_id)),
            Some(agent_id.clone()),
        ),
        SessionEvent::ProxyToolRefused {
            token_id, agent_id, ..
        } => (None, Some(proxy_token_actor(token_id)), agent_id.clone()),
        SessionEvent::ProxyTokenExchanged {
            token_id, agent_id, ..
        } => (
            None,
            Some(proxy_token_actor(token_id)),
            Some(agent_id.clone()),
        ),
        // A run's container: its token is the principal, and no agent
        // of Wirken's runs it.
        SessionEvent::ProxyRunStarted { token_id, .. }
        | SessionEvent::ProxyRunTerminalChunk { token_id, .. }
        | SessionEvent::ProxyRunEnded { token_id, .. } => {
            (None, Some(proxy_token_actor(token_id)), None)
        }
        // A body hash and an operator; none of the three.
        SessionEvent::ProxyArchiveRedacted { .. } => (None, None, None),
        // A credential name; none of the three.
        SessionEvent::McpCredentialRefetched { .. } => (None, None, None),
        SessionEvent::McpCredentialRefreshDiscarded { .. } => (None, None, None),
        SessionEvent::CredentialDestinationRefused { .. }
        | SessionEvent::CredentialDestinationGranted { .. }
        | SessionEvent::CredentialDestinationRevoked { .. }
        | SessionEvent::CredentialHandedOut { .. }
        | SessionEvent::VaultMigrated { .. } => (None, None, None),
        // Refused content in one agent's session, from a channel when
        // a sender's message drove it.
        SessionEvent::LeakRefused {
            agent_id,
            adapter_id,
            sender_id,
            ..
        } => (
            adapter_id.clone(),
            sender_id.clone(),
            Some(agent_id.clone()),
        ),
    }
}

/// The fallback summary: the row's own debug form, cut to 80
/// characters. What every kind with no hand-written line gets.
fn debug_summary(event: &crate::session_log::SessionEvent) -> String {
    format!("{:?}", event).chars().take(80).collect()
}

/// ` call_id=... session_id=...` for a row written for a tool call, the
/// parts present; empty for one written with no call under way.
fn call_suffix(call_id: Option<&str>, session_id: Option<&str>) -> String {
    let mut out = String::new();
    if let Some(call) = call_id {
        out.push_str(&format!(" call_id={call}"));
    }
    if let Some(session) = session_id {
        out.push_str(&format!(" session_id={session}"));
    }
    out
}

fn typed_summary(event: &crate::session_log::SessionEvent) -> String {
    use crate::session_log::SessionEvent;
    match event {
        SessionEvent::AssistantToolCalls {
            calls, agent_id, ..
        } => {
            let names: Vec<&str> = calls.iter().map(|c| c.name.as_str()).collect();
            format!("tool_calls={} agent={agent_id}", names.join(","))
        }
        SessionEvent::ToolResult {
            tool_name,
            success,
            agent_id,
            sandbox,
            ..
        } => {
            let mut line =
                format!("tool_result name={tool_name} success={success} agent={agent_id}");
            // Where it ran, for the rows that say. A detection that
            // cares whether a command reached the host should not
            // have to parse the payload to find out.
            if let Some(p) = sandbox {
                line.push_str(&format!(
                    " sandbox_mode={:?} runtime={:?}",
                    p.mode, p.runtime
                ));
                if let Some(id) = &p.container_id {
                    line.push_str(&format!(" container={}", id.get(..12).unwrap_or(id)));
                }
            }
            line
        }
        SessionEvent::HttpFetch { host, outcome, .. } => {
            format!("http_fetch host={host} outcome={outcome:?}")
        }
        SessionEvent::CrossChannelMemoryRead {
            from_channel,
            to_channel,
            entry_count,
            ..
        } => format!(
            "cross_channel_memory_read from={from_channel} to={to_channel} entries={entry_count}"
        ),
        SessionEvent::MemoryEntryWritten { channel, .. } => {
            format!("memory_entry_written channel={channel}")
        }
        SessionEvent::SandboxEgressVerdict {
            host,
            port,
            allowed,
            reason,
            escalated,
            mcp_server,
            call_id,
            session_id,
            ..
        } => {
            let mut line = format!(
                "sandbox_egress_verdict host={host} port={port} allowed={allowed} \
                 escalated={escalated} reason={reason:?}"
            );
            if let Some(server) = mcp_server {
                line.push_str(&format!(" mcp_server={server}"));
            }
            line.push_str(&call_suffix(call_id.as_deref(), session_id.as_deref()));
            line
        }
        SessionEvent::SandboxEgressUnsupported { mode, .. } => {
            format!("sandbox_egress_unsupported mode={mode:?}")
        }
        SessionEvent::ExecRuntimeAtStart {
            mode,
            runtime,
            available,
            ..
        } => format!(
            "exec_runtime_at_start mode={mode:?} runtime={} available={available}",
            runtime.as_deref().unwrap_or("none")
        ),
        SessionEvent::ExecRuntimeUnavailable { mode, runtime, .. } => format!(
            "exec_runtime_unavailable mode={mode:?} runtime={}",
            runtime.as_deref().unwrap_or("none")
        ),
        SessionEvent::PermissionDenied {
            tool,
            denial_source,
            ..
        } => format!("permission_denied tool={tool} source={denial_source:?}"),
        SessionEvent::BudgetExceeded {
            action,
            model_time: Some(time),
            ..
        } => format!(
            "budget_exceeded action={action:?} model_seconds={} ceiling_model_seconds={}",
            time.window_model_seconds, time.ceiling_model_seconds
        ),
        SessionEvent::BudgetExceeded {
            action,
            window_spend_usd_micros,
            ceiling_usd_micros,
            ..
        } => format!(
            "budget_exceeded action={action:?} spend={window_spend_usd_micros} ceiling={ceiling_usd_micros}"
        ),
        SessionEvent::SubagentSpawned { child_agent_id, .. } => {
            format!("subagent_spawned child={child_agent_id}")
        }
        SessionEvent::SubagentSpawnRefused {
            child_agent_id,
            limit,
            requested,
        } => format!(
            "subagent_spawn_refused child={child_agent_id} limit={limit} requested={requested}"
        ),
        SessionEvent::SessionGrantRevoked {
            session_id,
            action_key,
            revoked_by,
        } => format!("session_grant_revoked session={session_id} key={action_key} by={revoked_by}"),
        SessionEvent::SubagentResult { status, .. } => format!("subagent_result status={status:?}"),
        SessionEvent::ReadSensitivityObserved { sensitivity, tool } => {
            format!("read_sensitivity_observed sensitivity={sensitivity} tool={tool}")
        }
        SessionEvent::ReadSensitivityExempted {
            exempted,
            still_escalated,
        } => format!(
            "read_sensitivity_exempted exempted={} still_escalated={still_escalated}",
            exempted.join(",")
        ),
        SessionEvent::ChainHead { reason, .. } => format!("chain_head reason={reason:?}"),
        SessionEvent::ObservationSources { sources } => format!(
            "observation_sources live={} not_live={}",
            sources
                .iter()
                .filter(|s| s.live)
                .map(|s| s.name.as_str())
                .collect::<Vec<_>>()
                .join(","),
            sources
                .iter()
                .filter(|s| !s.live)
                .map(|s| s.name.as_str())
                .collect::<Vec<_>>()
                .join(",")
        ),
        SessionEvent::SandboxEgressUnasked {
            refused, agent_id, ..
        } => format!(
            "sandbox_egress_unasked agent={agent_id} refused={}",
            refused.values().sum::<u64>()
        ),
        SessionEvent::ProxyRunRecordingArchived {
            token_id,
            archived,
            failed,
        } => format!(
            "proxy_run_recording_archived token={token_id} archived={} failed={failed}",
            archived.len()
        ),
        SessionEvent::ExecCredentialInjected {
            credential,
            host,
            method,
            ..
        } => {
            format!("exec_credential_injected credential={credential} host={host} method={method}")
        }
        SessionEvent::ExecInjectRefused {
            credential,
            host,
            reason,
            ..
        } => format!(
            "exec_inject_refused credential={credential} host={host} reason={}",
            reason.as_str()
        ),
        SessionEvent::LaneHeadRecorded { lane, head_seq, .. } => {
            format!("lane_head_recorded lane={lane} seq={head_seq}")
        }
        SessionEvent::ExternalToolOutput {
            tool,
            item_count,
            run_id,
            ..
        } => format!("external_tool_output tool={tool} items={item_count} run={run_id}"),
        // No hand-written line: the row's own debug form is the
        // summary. What each row holds is named so the choice can be
        // revisited per kind.
        // Reaches this line only when an operator opted the variant in; the
        // debug form then carries up to 80 characters of the message.
        SessionEvent::UserMessage { .. } => debug_summary(event),
        // The same, for the agent's reply.
        SessionEvent::AssistantMessage { .. } => debug_summary(event),
        // Method, host and status are already the whole row.
        SessionEvent::HttpRequest { .. } => debug_summary(event),
        // Provider, model and hashes; the debug form is the summary.
        SessionEvent::LlmRequest { .. } => debug_summary(event),
        // Token and cost accounting; the debug form is the summary.
        SessionEvent::LlmResponse { .. } => debug_summary(event),
        // The request id, the error and the latency; the debug form is
        // the summary.
        SessionEvent::LlmRequestFailed { .. } => debug_summary(event),
        // An action key and who approved it.
        SessionEvent::PermissionApproved { .. } => debug_summary(event),
        // A request id and why it was refused.
        SessionEvent::PermissionApprovalRefused { .. } => debug_summary(event),
        // An action key and who revoked it.
        SessionEvent::PermissionRevoked { .. } => debug_summary(event),
        // What the prompt said and where the exec ran.
        SessionEvent::ExecLocationDisagreement { .. } => debug_summary(event),
        SessionEvent::BinaryInstalled {
            from_version,
            to_version,
            rollback,
            ..
        } => {
            let verb = if *rollback {
                "rolled back"
            } else {
                "installed"
            };
            format!("{verb} {from_version} -> {to_version}")
        }
        SessionEvent::UpdateRefused { invocation, reason } => {
            format!("update {invocation} refused: {reason}")
        }
        // An action key and the two expiries.
        SessionEvent::PermissionRenewed { .. } => debug_summary(event),
        // An action key and when it lapsed.
        SessionEvent::PermissionGrantExpired { .. } => debug_summary(event),
        // An action key and the expiry it was pruned for.
        SessionEvent::PermissionGrantPruned { .. } => debug_summary(event),
        // A parent id, a depth and the grants.
        SessionEvent::SubagentSessionBound { .. } => debug_summary(event),
        // A session id and a count.
        SessionEvent::SessionScopedApprovalsCleared { .. } => debug_summary(event),
        // A skill and a phase name.
        SessionEvent::PhaseEntered { .. } => debug_summary(event),
        // A skill, a phase name and why it ended.
        SessionEvent::PhaseExited { .. } => debug_summary(event),
        // An axis and what was asked for.
        SessionEvent::SkillPermissionDenied { .. } => debug_summary(event),
        // A Zirkel run id and a topic.
        SessionEvent::PerspectiveSkipped { .. } => debug_summary(event),
        // A Zirkel run id and its perspectives.
        SessionEvent::PerspectiveExpansion { .. } => debug_summary(event),
        // A Zirkel candidate and its keyword score.
        SessionEvent::CandidateScored { .. } => debug_summary(event),
        // A Zirkel candidate and its model score.
        SessionEvent::CandidateLlmScored { .. } => debug_summary(event),
        // A Zirkel candidate and how it was kept.
        SessionEvent::CandidateKept { .. } => debug_summary(event),
        // A Zirkel url hash and why it was skipped.
        SessionEvent::CandidateSkipped { .. } => debug_summary(event),
        // A Zirkel theme and its member count.
        SessionEvent::ThemeNamed { .. } => debug_summary(event),
        // Two hashes.
        SessionEvent::InterestsEdited { .. } => debug_summary(event),
        // Spans and extract counts.
        SessionEvent::Compaction { .. } => debug_summary(event),
        // A chain head sequence and a signature.
        SessionEvent::Attestation { .. } => debug_summary(event),
        // Opt-in only; the debug form then carries up to 80 characters of
        // the prompt.
        SessionEvent::SystemPromptSet { .. } => debug_summary(event),
        SessionEvent::ChildOpened { .. } => debug_summary(event),
        // A sequence, a count and a reason.
        SessionEvent::Rewind { .. } => debug_summary(event),
        // A target and a message id.
        SessionEvent::DeliveryConfirmed { .. } => debug_summary(event),
        // A target and an error.
        SessionEvent::DeliveryFailed { .. } => debug_summary(event),
        // The legacy row's own actor, action and target.
        SessionEvent::AuditLegacy { .. } => debug_summary(event),
        // A hook id and its signature status.
        SessionEvent::HookRegistered { .. } => debug_summary(event),
        SessionEvent::AdapterConnect {
            adapter_id,
            channel,
            ..
        } => format!("adapter_connect adapter={adapter_id} channel={channel}"),
        SessionEvent::AdapterDisconnect {
            adapter_id,
            channel,
            reason,
            ..
        } => format!("adapter_disconnect adapter={adapter_id} channel={channel} reason={reason:?}"),
        SessionEvent::AdapterRestart {
            adapter_id,
            attempt,
            cause,
            delay_ms,
            ..
        } => format!(
            "adapter_restart adapter={adapter_id} cause={cause:?} attempt={attempt} delay_ms={delay_ms}"
        ),
        SessionEvent::AdapterRestartAbandoned {
            adapter_id,
            attempts,
            last_cause,
            ..
        } => format!(
            "adapter_restart_abandoned adapter={adapter_id} attempts={attempts} last_cause={last_cause:?}"
        ),
        SessionEvent::AdapterUnconfined {
            adapter_id,
            platform,
            reason,
            ..
        } => format!("adapter_unconfined adapter={adapter_id} platform={platform} reason={reason}"),
        SessionEvent::InboundSenderRefused {
            channel,
            sender_id,
            conversation_id,
            reason,
            suppressed,
            ..
        } => format!(
            "inbound_sender_refused channel={channel} sender={sender_id} \
             conversation={conversation_id} reason={reason:?} suppressed={suppressed}"
        ),
        SessionEvent::InboundSenderAdded {
            channel, id, group, ..
        } => format!("inbound_sender_added channel={channel} id={id} group={group}"),
        SessionEvent::InboundSenderRemoved {
            channel, id, group, ..
        } => format!("inbound_sender_removed channel={channel} id={id} group={group}"),
        SessionEvent::ApproverAdded {
            adapter_id,
            user_id,
            ..
        } => format!("approver_added adapter={adapter_id} user={user_id}"),
        SessionEvent::ApproverRemoved {
            adapter_id,
            user_id,
            ..
        } => format!("approver_removed adapter={adapter_id} user={user_id}"),
        SessionEvent::ApprovalChatSet {
            adapter_id,
            previous_conversation_id,
            conversation_id,
            account_uuid,
            ..
        } => match account_uuid {
            Some(uuid) => format!(
                "approval_chat_set adapter={adapter_id} from={} to={conversation_id} uuid={uuid}",
                previous_conversation_id.as_deref().unwrap_or("none")
            ),
            None => format!(
                "approval_chat_set adapter={adapter_id} from={} to={conversation_id}",
                previous_conversation_id.as_deref().unwrap_or("none")
            ),
        },
        SessionEvent::OperatorCommand {
            command,
            target,
            detail,
            run_by,
        } => {
            if detail.is_empty() {
                format!("{command} {target} by={run_by}")
            } else {
                format!("{command} {target} ({detail}) by={run_by}")
            }
        }
        SessionEvent::OperatorCommandRefused {
            command,
            invocation,
            reason,
        } => format!("{command} {invocation} refused: {reason}"),
        SessionEvent::SessionLivenessUnavailable { error } => {
            format!("session liveness unavailable, no session-scoped grant served: {error}")
        }
        SessionEvent::AgentStopped {
            agent_id,
            stopped_by,
            grants_revoked,
            session_grants_cleared,
        } => format!(
            "agent {agent_id} stopped by={stopped_by} grants_revoked={grants_revoked} \
             session_grants_cleared={session_grants_cleared}"
        ),
        SessionEvent::WorkspaceChanged {
            tool,
            changes,
            unobserved,
            ..
        } => format!(
            "workspace changed by {tool}: {} file(s), {} unobserved",
            changes.len(),
            unobserved.len()
        ),
        SessionEvent::WorkspaceUnobserved { tool, reason, .. } => {
            format!("workspace changes of {tool} not recorded: {reason}")
        }
        SessionEvent::WorkspaceRestored {
            agent_id,
            restored,
            conflicts,
            unavailable,
            forced,
            run_by,
            ..
        } => format!(
            "agent {agent_id} rolled back by={run_by} restored={} conflicts={} unavailable={} \
             forced={forced}",
            restored.len(),
            conflicts.len(),
            unavailable.len()
        ),
        SessionEvent::TurnCancelled {
            cancelled_by,
            approvals_denied,
        } => format!("turn_cancelled by={cancelled_by} approvals_denied={approvals_denied}"),
        SessionEvent::TurnInterrupted {
            agent_id,
            message_seq,
        } => format!("turn_interrupted agent={agent_id} message_seq={message_seq}"),
        SessionEvent::AgentResumed {
            agent_id,
            resumed_by,
        } => format!("agent {agent_id} resumed by={resumed_by}"),
        SessionEvent::AuthorityReloaded {
            subject_kind,
            subject,
            change,
            reloaded,
        } => format!(
            "authority_reloaded {subject_kind}={subject} change={change} reloaded={}",
            reloaded.join(",")
        ),
        // A hook id, a tool and a decision.
        SessionEvent::HookDispatched { .. } => debug_summary(event),
        // A hook id and an error.
        SessionEvent::HookCrashed { .. } => debug_summary(event),
        // A server name and a signer.
        SessionEvent::McpEntryVerified { .. } => debug_summary(event),
        // A server name and a reason.
        SessionEvent::McpEntryRefused { .. } => debug_summary(event),
        SessionEvent::McpServerSandboxed {
            server_name,
            image,
            egress_hosts,
            secrets_in_env,
            secrets_injected,
            ..
        } => format!(
            "mcp_server_sandboxed server={server_name} image={image} egress_hosts={egress_hosts:?} \
             secrets_in_env={secrets_in_env:?} secrets_injected={secrets_injected:?}"
        ),
        SessionEvent::McpServerUnsandboxed { server_name, .. } => {
            format!("mcp_server_unsandboxed server={server_name}")
        }
        SessionEvent::McpServerExited {
            server_name,
            exit_code,
            stopped_by_proxy,
            ..
        } => format!(
            "mcp_server_exited server={server_name} exit_code={exit_code:?} \
             stopped_by_proxy={stopped_by_proxy}"
        ),
        SessionEvent::McpServerRestart {
            server_name,
            attempt,
            cause,
            delay_ms,
            ..
        } => format!(
            "mcp_server_restart server={server_name} attempt={attempt} cause={} delay_ms={delay_ms}",
            cause.as_str()
        ),
        SessionEvent::McpServerRestartAbandoned {
            server_name,
            attempts,
            last_cause,
            ..
        } => format!(
            "mcp_server_restart_abandoned server={server_name} attempts={attempts} last_cause={}",
            last_cause.as_str()
        ),
        SessionEvent::McpCredentialRefetched { credential } => {
            format!("mcp_credential_refetched credential={credential}")
        }
        SessionEvent::McpCredentialInjected {
            server_name,
            credential,
            host,
            method,
            path,
            call_id,
            session_id,
            ..
        } => format!(
            "mcp_credential_injected server={server_name} credential={credential} host={host} \
             method={method} path={path}{}",
            call_suffix(call_id.as_deref(), session_id.as_deref())
        ),
        SessionEvent::McpCallRefused {
            server_name,
            tool,
            reason,
            waited_ms,
            call_id,
            session_id,
            ..
        } => format!(
            "mcp_call_refused server={server_name} tool={tool} reason={} waited_ms={waited_ms}{}",
            reason.as_str(),
            call_suffix(call_id.as_deref(), session_id.as_deref())
        ),
        SessionEvent::McpInjectRefused {
            server_name,
            host,
            method,
            path,
            reason,
            call_id,
            session_id,
            ..
        } => format!(
            "mcp_inject_refused server={server_name} host={host} method={method} path={path} \
             reason={}{}",
            reason.as_str(),
            call_suffix(call_id.as_deref(), session_id.as_deref())
        ),
        SessionEvent::ProxyRequest {
            token_id,
            upstream,
            provider,
            model,
            shape,
            stream,
            ..
        } => format!(
            "proxy_request token={token_id} upstream={upstream} provider={provider} \
             model={model} shape={} stream={stream}",
            shape.as_str()
        ),
        SessionEvent::ProxyResponse {
            token_id,
            status,
            latency_ms,
            complete,
            ..
        } => format!(
            "proxy_response token={token_id} status={status} latency_ms={latency_ms} \
             complete={complete}"
        ),
        SessionEvent::ProxyRefused {
            token_id, reason, ..
        } => format!(
            "proxy_refused token={} reason={}",
            token_id.as_deref().unwrap_or("none"),
            reason.as_str()
        ),
        SessionEvent::ProxyToolsListed {
            token_id,
            agent_id,
            mcp_session,
            tools,
            ..
        } => format!(
            "proxy_tools_listed token={token_id} agent={agent_id} mcp_session={mcp_session} \
             tools={}",
            tools.len()
        ),
        SessionEvent::ProxyToolCall {
            token_id,
            agent_id,
            tool,
            success,
            latency_ms,
            ..
        } => format!(
            "proxy_tool_call token={token_id} agent={agent_id} tool={tool} success={success} \
             latency_ms={latency_ms}"
        ),
        SessionEvent::ProxyToolRepeated {
            token_id,
            agent_id,
            tool,
            call_id,
            answered,
            ..
        } => format!(
            "proxy_tool_repeated token={token_id} agent={agent_id} tool={tool} \
             first_call={call_id} answered={answered}"
        ),
        SessionEvent::ProxyToolRefused {
            token_id,
            tool,
            reason,
            ..
        } => format!(
            "proxy_tool_refused token={token_id} tool={} reason={}",
            tool.as_deref().unwrap_or("none"),
            reason.as_str()
        ),
        SessionEvent::ProxyTokenExchanged {
            token_id,
            server,
            audience,
            expires_at,
            ..
        } => format!(
            "proxy_token_exchanged token={token_id} server={server} audience={audience} \
             expires_at={}",
            expires_at.to_rfc3339()
        ),
        SessionEvent::ProxyRunStarted {
            token_id,
            image,
            egress_hosts,
            ..
        } => format!(
            "proxy_run_started token={token_id} image={image} egress_hosts={}",
            egress_hosts.len()
        ),
        SessionEvent::ProxyRunTerminalChunk {
            token_id,
            index,
            bytes,
            redactions,
            ..
        } => format!(
            "proxy_run_terminal_chunk token={token_id} index={index} bytes={bytes} \
             redactions={redactions}"
        ),
        SessionEvent::ProxyRunEnded {
            token_id,
            exit_code,
            stopped,
            ..
        } => format!(
            "proxy_run_ended token={token_id} exit_code={} stopped={stopped}",
            exit_code.map_or("none".to_string(), |c| c.to_string())
        ),
        SessionEvent::ProxyArchiveRedacted {
            sha256, operator, ..
        } => format!(
            "proxy_archive_redacted sha256={} operator={operator}",
            sha256.0
        ),
        SessionEvent::McpCredentialRefreshDiscarded { credential, reason } => {
            format!("mcp_credential_refresh_discarded credential={credential} reason={reason}")
        }
        SessionEvent::CredentialDestinationRefused {
            credential,
            destination_kind,
            destination,
            named_by,
        } => format!(
            "credential_destination_refused credential={credential} \
             {destination_kind}={destination} named_by={named_by}"
        ),
        SessionEvent::CredentialDestinationGranted {
            credential,
            destination_kind,
            destination,
            granted_by,
        } => format!(
            "credential_destination_granted credential={credential} \
             {destination_kind}={destination} by={granted_by}"
        ),
        SessionEvent::CredentialDestinationRevoked {
            credential,
            destination_kind,
            destination,
            revoked_by,
        } => format!(
            "credential_destination_revoked credential={credential} \
             {destination_kind}={destination} by={revoked_by}"
        ),
        SessionEvent::CredentialHandedOut {
            credential,
            destination_kind,
            destination,
        } => format!(
            "credential_handed_out credential={credential} {destination_kind}={destination}"
        ),
        SessionEvent::VaultMigrated {
            rows,
            from_format,
            to_format,
            ..
        } => format!("vault_migrated rows={rows} from={from_format} to={to_format}"),
        SessionEvent::LeakRefused {
            credential,
            surface,
            tool_name,
            ..
        } => format!(
            "leak_refused credential={credential} surface={} tool={}",
            surface.as_str(),
            tool_name.as_deref().unwrap_or("-")
        ),
        // A hook id, a tool and an egress decision.
        SessionEvent::EgressHookDispatched { .. } => debug_summary(event),
        // A call id, a hook id and the two sizes.
        SessionEvent::ToolOutputRedacted { .. } => debug_summary(event),
        // A source, a conversation and a message count.
        SessionEvent::ImportedChatRead { .. } => debug_summary(event),
        // A source, an outcome and a match count.
        SessionEvent::ImportedChatSearched { .. } => debug_summary(event),
        // A source, a provider and an archive hash.
        SessionEvent::ImportStarted { .. } => debug_summary(event),
        // The same, with what the import did to the store.
        SessionEvent::ImportCompleted { .. } => debug_summary(event),
    }
}

fn trust_label(t: crate::session_log::TrustLevel) -> &'static str {
    use crate::session_log::TrustLevel;
    match t {
        TrustLevel::System => "system",
        TrustLevel::User => "user",
        TrustLevel::Tool => "tool",
        TrustLevel::ExternalTool => "external_tool",
        TrustLevel::Compaction => "compaction",
    }
}

/// HMAC-SHA-256 over `body` keyed by `secret`, hex-encoded.
/// Used by [`SiemForwarder::forward_webhook`] when
/// [`SiemConfig::hmac_secret`] is set; receivers verify by recomputing
/// over the raw request body bytes.
pub fn compute_webhook_signature(secret: &[u8], body: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC accepts any key length");
    mac.update(body);
    let bytes = mac.finalize().into_bytes();
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        write!(&mut s, "{b:02x}").expect("write to String");
    }
    s
}

/// Datadog severity for a legacy audit row: `error` for a connection
/// panic, otherwise taken from the action. An adapter's connection and
/// restarts are typed events with levels of their own ([`typed_level`]).
fn severity(action: &str, _detail: &serde_json::Value) -> &'static str {
    match action {
        "connection.panic" | crate::writer::WRITER_HALTED_ACTION => "error",
        _ => action_to_severity(action),
    }
}

/// The level a typed event forwards at, on every target: Datadog's
/// `status`, `level` on Splunk and webhook entries, `Level` on
/// Sentinel rows. An adapter's lifecycle events take it from the
/// variant and its reason or cause. A legacy row an include list brings
/// onto the typed pipe keeps the level the legacy pipe gives it. Every
/// other typed event is `info`.
pub(crate) fn typed_level(event: &crate::session_log::SessionEvent) -> &'static str {
    use crate::session_log::{
        AdapterDisconnectReason as Reason, AdapterRestartCause as Cause,
        McpServerRestartCause as McpCause, SessionEvent,
    };
    match event {
        SessionEvent::AdapterConnect { .. } => "info",
        SessionEvent::AdapterDisconnect { reason, .. } => match reason {
            Reason::Ended => "info",
            Reason::Panic => "error",
        },
        SessionEvent::AdapterRestart { cause, .. } => match cause {
            Cause::ConnectionEnded | Cause::CredentialChanged => "info",
            Cause::ProcessExited => "warn",
            Cause::ConnectionPanicked | Cause::SpawnFailed => "error",
        },
        SessionEvent::AdapterRestartAbandoned { .. } => "error",
        SessionEvent::AdapterUnconfined { .. } => "warn",
        SessionEvent::InboundSenderRefused { .. } => "warn",
        SessionEvent::McpCredentialRefreshDiscarded { .. } => "warn",
        SessionEvent::CredentialDestinationRefused { .. } => "error",
        SessionEvent::OperatorCommandRefused { .. } => "warn",
        SessionEvent::SessionLivenessUnavailable { .. } => "warn",
        SessionEvent::AgentStopped { .. } => "warn",
        SessionEvent::TurnInterrupted { .. } => "warn",
        SessionEvent::WorkspaceRestored { .. } => "warn",
        SessionEvent::WorkspaceUnobserved { .. } => "warn",
        SessionEvent::McpServerExited {
            stopped_by_proxy, ..
        } => {
            if *stopped_by_proxy {
                "info"
            } else {
                "warn"
            }
        }
        SessionEvent::McpServerRestart { cause, .. } => match cause {
            McpCause::CredentialChanged => "info",
            McpCause::Exited => "warn",
            McpCause::StartFailed | McpCause::InitializeFailed => "error",
        },
        SessionEvent::McpServerRestartAbandoned { .. } => "error",
        SessionEvent::LeakRefused { .. } => "error",
        SessionEvent::LlmRequestFailed { .. } => "warn",
        SessionEvent::AuditLegacy { action, detail, .. } => severity(action, detail),
        _ => "info",
    }
}

/// Map audit action to syslog-compatible severity for Datadog.
fn action_to_severity(action: &str) -> &'static str {
    if action.contains("error") || action.contains("fail") {
        "error"
    } else if action.contains("permission.denied")
        || action.contains("threat_flagged")
        || action.contains("auth")
        || action.contains("credential")
    {
        "warn"
    } else {
        "info"
    }
}

fn hostname() -> String {
    std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("HOST"))
        .unwrap_or_else(|_| "wirken".into())
}

#[cfg(test)]
mod adapter_lifecycle_tests {
    use super::*;
    use crate::session_log::{
        AdapterDisconnectReason as Reason, AdapterRestartCause as Cause, HashHex, SessionEvent,
        SessionId, StoredSessionEvent, TrustLevel,
    };

    fn config(target: SiemTarget) -> SiemConfig {
        SiemConfig {
            target,
            endpoint: "http://127.0.0.1:0/x".into(),
            api_key: String::new(),
            service: "wirken".into(),
            environment: "test".into(),
            hmac_secret: None,
            sentinel_typed: None,
            typed_include_variants: None,
            typed_exclude_variants: None,
            typed_forwarding_enabled: None,
            typed_poll_interval_ms: None,
        }
    }

    /// Plain HTTP reaches this host and no other: a name that only
    /// starts like a loopback one is some other host.
    #[test]
    fn plain_http_is_for_a_loopback_host_and_no_name_that_starts_like_one() {
        let accepted = |endpoint: &str| {
            SiemForwarder::new(SiemConfig {
                endpoint: endpoint.into(),
                ..config(SiemTarget::Webhook)
            })
            .is_ok()
        };
        for url in [
            "http://localhost:8088/x",
            "http://127.0.0.1:8088/x",
            "http://[::1]:8088/x",
            "https://siem.example.com/x",
        ] {
            assert!(accepted(url), "{url}");
        }
        for url in [
            "http://localhost.example.com/x",
            "http://127.0.0.1.example.com/x",
            "http://localhost@example.com/x",
            "http://example.com/x",
        ] {
            assert!(!accepted(url), "{url}");
        }
    }

    fn restart(cause: Cause) -> SessionEvent {
        SessionEvent::AdapterRestart {
            adapter_id: "telegram".into(),
            channel: "telegram".into(),
            attempt: 2,
            cause,
            exit: "exit status: 3".into(),
            delay_ms: 2000,
            connected_for_ms: Some(1500),
        }
    }

    /// Every variant, with each reason or cause, and the level it must
    /// forward at.
    fn cases() -> Vec<(SessionEvent, &'static str)> {
        let disconnect = |reason| SessionEvent::AdapterDisconnect {
            adapter_id: "telegram".into(),
            channel: "telegram".into(),
            pubkey_fingerprint: "fp".into(),
            reason,
        };
        vec![
            (
                SessionEvent::AdapterConnect {
                    adapter_id: "telegram".into(),
                    channel: "telegram".into(),
                    pubkey_fingerprint: "fp".into(),
                },
                "info",
            ),
            (disconnect(Reason::Ended), "info"),
            (disconnect(Reason::Panic), "error"),
            (restart(Cause::ConnectionEnded), "info"),
            (restart(Cause::ProcessExited), "warn"),
            (restart(Cause::SpawnFailed), "error"),
            (restart(Cause::ConnectionPanicked), "error"),
            (
                SessionEvent::AdapterRestartAbandoned {
                    adapter_id: "telegram".into(),
                    channel: "telegram".into(),
                    attempts: 8,
                    last_cause: Cause::ProcessExited,
                    last_exit: "exit status: 3".into(),
                },
                "error",
            ),
        ]
    }

    fn stored(event: SessionEvent) -> StoredSessionEvent {
        StoredSessionEvent {
            id: 1,
            session_id: SessionId::new(crate::session_log::ADAPTER_LIFECYCLE_SESSION),
            seq: 0,
            ts: wirken_time::now(),
            trust: TrustLevel::System,
            event,
            leaf_hash: HashHex(String::new()),
            prev_hash: HashHex(String::new()),
            hash: HashHex(String::new()),
        }
    }

    fn back(value: &serde_json::Value) -> SessionEvent {
        serde_json::from_value(value.clone()).expect("the event deserializes")
    }

    #[test]
    fn each_lifecycle_event_is_forwarded_by_default() {
        for (event, _) in cases() {
            assert!(
                crate::siem_typed::should_forward(&event, &config(SiemTarget::Webhook)),
                "{event:?}"
            );
        }
    }

    #[test]
    fn datadog_carries_the_level_and_the_event() {
        for (event, level) in cases() {
            let entry =
                build_datadog_typed_entry(&stored(event.clone()), &config(SiemTarget::Datadog));
            assert_eq!(entry["status"], level, "{event:?}");
            assert_eq!(back(&entry["wirken"]["event"]), event);
        }
    }

    #[test]
    fn splunk_carries_the_level_and_the_event() {
        for (event, level) in cases() {
            let row = stored(event.clone());
            let body = build_splunk_typed_body(&[&row]);
            let hec: serde_json::Value = serde_json::from_str(body.trim_end()).unwrap();
            assert_eq!(hec["event"]["level"], level, "{event:?}");
            assert_eq!(back(&hec["event"]["event"]), event);
        }
    }

    #[test]
    fn sentinel_carries_the_level_the_adapter_and_the_event() {
        for (event, level) in cases() {
            let row = stored(event.clone());
            let payload = build_sentinel_typed_payload(&[&row]);
            assert_eq!(payload[0]["Level"], level, "{event:?}");
            assert_eq!(payload[0]["AdapterId"], "telegram", "{event:?}");
            assert_eq!(back(&payload[0]["Event"]), event);
        }
    }

    #[test]
    fn webhook_carries_the_level_and_the_event() {
        for (event, level) in cases() {
            let row = stored(event.clone());
            let (body, _) =
                build_webhook_typed_request(&[&row], &config(SiemTarget::Webhook)).unwrap();
            let entries: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(entries[0]["level"], level, "{event:?}");
            assert_eq!(back(&entries[0]["event"]), event);
        }
    }
}

#[cfg(test)]
mod leak_refused_tests {
    use super::*;
    use crate::session_log::{
        HashHex, LeakSurface, SessionEvent, SessionId, StoredSessionEvent, TrustLevel,
    };

    fn config(target: SiemTarget) -> SiemConfig {
        SiemConfig {
            target,
            endpoint: "http://127.0.0.1:0/x".into(),
            api_key: String::new(),
            service: "wirken".into(),
            environment: "test".into(),
            hmac_secret: None,
            sentinel_typed: None,
            typed_include_variants: None,
            typed_exclude_variants: None,
            typed_forwarding_enabled: None,
            typed_poll_interval_ms: None,
        }
    }

    /// One refusal per surface, the tool-borne ones naming their tool.
    fn cases() -> Vec<SessionEvent> {
        [
            LeakSurface::ToolOutput,
            LeakSurface::ToolArguments,
            LeakSurface::ProviderRequest,
            LeakSurface::Reply,
            LeakSurface::UserMessage,
            LeakSurface::SkillLoad,
        ]
        .into_iter()
        .map(|surface| SessionEvent::LeakRefused {
            credential: "telegram-token".into(),
            surface,
            agent_id: "work".into(),
            channel: Some("telegram".into()),
            adapter_id: Some("telegram".into()),
            sender_id: Some("U1".into()),
            tool_name: matches!(
                surface,
                LeakSurface::ToolOutput | LeakSurface::ToolArguments
            )
            .then(|| "mcp_github_search".into()),
            server_name: matches!(
                surface,
                LeakSurface::ToolOutput | LeakSurface::ToolArguments
            )
            .then(|| "github".into()),
            skill_name: (surface == LeakSurface::SkillLoad).then(|| "notes".into()),
        })
        .collect()
    }

    fn stored(event: SessionEvent) -> StoredSessionEvent {
        StoredSessionEvent {
            id: 1,
            session_id: SessionId::new("work/telegram/c1"),
            seq: 0,
            ts: wirken_time::now(),
            trust: TrustLevel::System,
            event,
            leaf_hash: HashHex(String::new()),
            prev_hash: HashHex(String::new()),
            hash: HashHex(String::new()),
        }
    }

    fn back(value: &serde_json::Value) -> SessionEvent {
        serde_json::from_value(value.clone()).expect("the event deserializes")
    }

    #[test]
    fn a_refusal_is_forwarded_by_default_at_error_and_names_no_value() {
        for event in cases() {
            assert!(
                crate::siem_typed::should_forward(&event, &config(SiemTarget::Webhook)),
                "{event:?}"
            );
            assert_eq!(typed_level(&event), "error");
            let json = serde_json::to_string(&event).unwrap();
            assert!(json.contains("\"kind\":\"leak_refused\""), "{json}");
            assert_eq!(back(&serde_json::from_str(&json).unwrap()), event);
        }
    }

    #[test]
    fn every_target_carries_the_refusal_at_error() {
        for event in cases() {
            let entry =
                build_datadog_typed_entry(&stored(event.clone()), &config(SiemTarget::Datadog));
            assert_eq!(entry["status"], "error", "{event:?}");
            assert_eq!(back(&entry["wirken"]["event"]), event);

            let row = stored(event.clone());
            let body = build_splunk_typed_body(&[&row]);
            let hec: serde_json::Value = serde_json::from_str(body.trim_end()).unwrap();
            assert_eq!(hec["event"]["level"], "error", "{event:?}");
            assert_eq!(back(&hec["event"]["event"]), event);

            let payload = build_sentinel_typed_payload(&[&row]);
            assert_eq!(payload[0]["Level"], "error", "{event:?}");
            assert_eq!(payload[0]["AdapterId"], "telegram", "{event:?}");
            assert_eq!(payload[0]["SenderId"], "U1", "{event:?}");
            assert_eq!(payload[0]["AgentId"], "work", "{event:?}");
            assert_eq!(back(&payload[0]["Event"]), event);

            let (body, _) =
                build_webhook_typed_request(&[&row], &config(SiemTarget::Webhook)).unwrap();
            let entries: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(entries[0]["level"], "error", "{event:?}");
            assert_eq!(back(&entries[0]["event"]), event);
        }
    }
}

#[cfg(test)]
mod severity_tests {
    use super::*;
    use crate::event::ActorKind;
    use crate::session_log::{HashHex, SessionEvent, SessionId, StoredSessionEvent, TrustLevel};

    fn datadog() -> SiemConfig {
        SiemConfig {
            target: SiemTarget::Datadog,
            endpoint: "http://127.0.0.1:0/x".into(),
            api_key: String::new(),
            service: "wirken".into(),
            environment: "test".into(),
            hmac_secret: None,
            sentinel_typed: None,
            typed_include_variants: None,
            typed_exclude_variants: None,
            typed_forwarding_enabled: None,
            typed_poll_interval_ms: None,
        }
    }

    /// Legacy rows, each with the Datadog status it must forward at. An
    /// adapter's lifecycle rows in an older log no longer get a level
    /// from their cause; the typed events carry it now.
    fn cases() -> Vec<(&'static str, serde_json::Value, &'static str)> {
        vec![
            (
                "connection.panic",
                serde_json::json!({"kind": "webchat"}),
                "error",
            ),
            (
                "adapter.restart",
                serde_json::json!({"cause": "connection_panicked"}),
                "info",
            ),
            ("permission.denied", serde_json::json!({}), "warn"),
            ("exec.failed", serde_json::json!({}), "error"),
        ]
    }

    #[test]
    fn the_legacy_pipe_takes_the_level_from_the_cause() {
        for (action, detail, want) in cases() {
            let event = AuditEvent::new(ActorKind::Service, "gateway", action, "telegram")
                .with_detail(detail.clone());
            let payload = build_datadog_payload(&[event], &datadog());
            assert_eq!(
                payload[0]["status"].as_str(),
                Some(want),
                "{action} {detail}"
            );
        }
    }

    #[test]
    fn the_typed_pipe_gives_a_legacy_row_the_same_level() {
        for (action, detail, want) in cases() {
            let stored = StoredSessionEvent {
                id: 1,
                session_id: SessionId::new("gateway"),
                seq: 0,
                ts: wirken_time::now(),
                trust: TrustLevel::System,
                event: SessionEvent::AuditLegacy {
                    actor_kind: ActorKind::Service,
                    actor_id: "gateway".into(),
                    action: action.into(),
                    target: "telegram".into(),
                    channel: None,
                    detail: detail.clone(),
                },
                leaf_hash: HashHex(String::new()),
                prev_hash: HashHex(String::new()),
                hash: HashHex(String::new()),
            };
            let entry = build_datadog_typed_entry(&stored, &datadog());
            assert_eq!(entry["status"].as_str(), Some(want), "{action} {detail}");
        }
    }
}

#[cfg(test)]
mod identity_tests {
    use super::*;
    use crate::session_log::SessionEvent;

    /// The extractor is exhaustive, so a new variant is a compile
    /// error here rather than a row with no attribution. What it
    /// takes from each variant that carries one of the three columns
    /// is asserted below.
    /// An import is an operator CLI action, so its `actor` is a role
    /// name and not a platform sender. It leaves the identity columns
    /// empty and stays on the row in the typed payload.
    #[test]
    fn an_import_fills_no_identity_column() {
        let started = SessionEvent::ImportStarted {
            source_id: "src-1".into(),
            provider: "anthropic".into(),
            source_account: "acct-1".into(),
            archive_sha256: "abc".into(),
            actor: "an-operator".into(),
        };
        let completed = SessionEvent::ImportCompleted {
            source_id: "src-1".into(),
            provider: "anthropic".into(),
            source_account: "acct-1".into(),
            archive_sha256: "abc".into(),
            actor: "an-operator".into(),
            added: 1,
            updated: 0,
            unchanged: 0,
            unorderable: 0,
            skipped: 0,
        };
        for event in [started, completed] {
            let (channel, sender, agent) = extract_identity_for_sentinel(&event);
            assert_eq!(channel, None);
            assert_eq!(sender, None, "an actor label is not a platform sender");
            assert_eq!(agent, None, "no agent ran an import");
            // The actor is still on the row: the envelope carries the
            // typed payload beside the columns.
            let payload = serde_json::to_value(&event).expect("the row serializes");
            assert_eq!(payload["actor"], "an-operator");
        }
    }

    #[test]
    fn decided_by_is_the_verified_decider_only() {
        use crate::session_log::{
            ApprovalScopeKind, DenialSource, HashHex, SessionId, StoredSessionEvent, TrustLevel,
        };
        let denial = |denied_by: Option<&str>| SessionEvent::PermissionDenied {
            tool: "exec".into(),
            action_key: "shell:rm".into(),
            denial_source: DenialSource::Tier,
            tier: None,
            agent_id: "worker".into(),
            trigger: None,
            denied_via: None,
            denial_reason: None,
            adapter_id: Some("signal".into()),
            sender_id: Some("U9".into()),
            exec_location: None,
            denied_by: denied_by.map(str::to_string),
            denier_display: Some("davi".into()),
            call_id: None,
        };
        let approved = SessionEvent::PermissionApproved {
            action_key: "shell:ls".into(),
            agent_id: "worker".into(),
            approved_by: "U1".into(),
            approver_display: Some("Alice (security lead)".into()),
            scope: ApprovalScopeKind::OneShot,
            session_id: None,
            approved_via: None,
            adapter_id: Some("signal".into()),
            sender_id: Some("U9".into()),
            tier: None,
            expires_at: None,
            exec_location: None,
            channel: None,
            call_id: None,
            grant_id: None,
        };
        let refused = SessionEvent::PermissionApprovalRefused {
            request_id: "req-1".into(),
            action_key: None,
            caller: "U7".into(),
            reason: crate::ApprovalRefusalReason::UnauthorizedActor,
            adapter_id: Some("signal".into()),
            actor_id: Some("U7".into()),
            channel: Some("signal".into()),
        };
        assert_eq!(extract_decider(&approved).as_deref(), Some("U1"));
        assert_eq!(
            extract_decider(&denial(Some("operator:abc123"))).as_deref(),
            Some("operator:abc123")
        );
        assert_eq!(extract_decider(&denial(None)), None);
        assert_eq!(extract_decider(&refused), None);
        let row = build_sentinel_typed_payload(&[&StoredSessionEvent {
            id: 1,
            session_id: SessionId::new("default/signal/dm-1"),
            seq: 0,
            ts: wirken_time::now(),
            trust: TrustLevel::System,
            event: approved,
            leaf_hash: HashHex(String::new()),
            prev_hash: HashHex(String::new()),
            hash: HashHex(String::new()),
        }]);
        assert_eq!(row[0]["DecidedBy"], "U1");
        assert_eq!(row[0]["SenderId"], "U9");
    }

    /// The identity columns hold the field they are named after. An
    /// operator or role label is a different kind of name, and a
    /// column that sometimes holds a platform id and sometimes a role
    /// cannot be joined on either. Each row below carries a label in
    /// a field that is not one of the three; none of it may come back
    /// in a column.
    #[test]
    fn no_row_puts_an_actor_label_in_an_identity_column() {
        use crate::session_log::{ApprovalScopeKind, DenialSource};
        const LABEL: &str = "an-operator";
        let stamp = |s: &str| s.parse::<wirken_time::Timestamp>().expect("a timestamp");
        let rows = vec![
            // `actor` on the two import rows.
            SessionEvent::ImportStarted {
                source_id: "src-1".into(),
                provider: "anthropic".into(),
                source_account: "acct-1".into(),
                archive_sha256: "abc".into(),
                actor: LABEL.into(),
            },
            SessionEvent::ImportCompleted {
                source_id: "src-1".into(),
                provider: "anthropic".into(),
                source_account: "acct-1".into(),
                archive_sha256: "abc".into(),
                actor: LABEL.into(),
                added: 1,
                updated: 0,
                unchanged: 0,
                unorderable: 0,
                skipped: 0,
            },
            // `caller` on a refused approval.
            SessionEvent::PermissionApprovalRefused {
                request_id: "req-1".into(),
                action_key: None,
                caller: LABEL.into(),
                reason: crate::ApprovalRefusalReason::WrongChannel,
                adapter_id: Some("slack".into()),
                actor_id: None,
                channel: Some("slack".into()),
            },
            // `revoked_by` on a revocation.
            SessionEvent::PermissionRevoked {
                action_key: "shell:ls".into(),
                agent_id: "worker".into(),
                revoked_by: LABEL.into(),
                tier: None,
                expires_at: None,
                channel: None,
            },
            // `approved_by` on a grant and on its renewal.
            SessionEvent::PermissionApproved {
                action_key: "shell:ls".into(),
                agent_id: "worker".into(),
                approved_by: LABEL.into(),
                scope: ApprovalScopeKind::Persisted,
                session_id: None,
                approved_via: None,
                adapter_id: Some("slack".into()),
                sender_id: Some("U123".into()),
                tier: None,
                expires_at: None,
                exec_location: None,
                approver_display: None,
                channel: None,
                call_id: None,
                grant_id: None,
            },
            SessionEvent::PermissionRenewed {
                action_key: "shell:ls".into(),
                agent_id: "worker".into(),
                approved_by: LABEL.into(),
                previous_expires_at: stamp("2026-09-20T00:00:00Z"),
                expires_at: stamp("2026-10-20T00:00:00Z"),
                approved_via: None,
                adapter_id: Some("slack".into()),
                sender_id: Some("U123".into()),
                channel: None,
                grant_id: None,
            },
            // `denied_via` and `trigger` on a denial, neither of them
            // an identity either.
            SessionEvent::PermissionDenied {
                tool: "exec".into(),
                action_key: "shell:rm".into(),
                denial_source: DenialSource::Tier,
                tier: None,
                agent_id: "worker".into(),
                trigger: Some(LABEL.into()),
                denied_via: None,
                denial_reason: Some(LABEL.into()),
                adapter_id: Some("slack".into()),
                sender_id: Some("U123".into()),
                exec_location: None,
                denied_by: None,
                denier_display: None,
                call_id: None,
            },
            // `actor_id` on a bridged legacy row.
            SessionEvent::AuditLegacy {
                actor_kind: crate::event::ActorKind::User,
                actor_id: LABEL.into(),
                action: "config.changed".into(),
                target: "provider.json".into(),
                channel: Some("cli".into()),
                detail: serde_json::json!({}),
            },
        ];
        for event in rows {
            let kind = crate::siem_typed::variant_kind(&event);
            let (adapter_id, sender_id, agent_id) = extract_identity_for_sentinel(&event);
            for (column, value) in [
                ("adapter_id", adapter_id),
                ("sender_id", sender_id),
                ("agent_id", agent_id),
            ] {
                assert_ne!(
                    value.as_deref(),
                    Some(LABEL),
                    "{kind} put a role label in {column}"
                );
            }
            // And the label is still on the row.
            let payload = serde_json::to_string(&event).expect("the row serializes");
            assert!(payload.contains(LABEL), "{kind} lost the label entirely");
        }
    }

    /// One row and the three columns it should come back with:
    /// adapter, sender, agent.
    type IdentityCase = (
        SessionEvent,
        Option<&'static str>,
        Option<&'static str>,
        Option<&'static str>,
    );

    /// One row per variant that carries an `adapter_id`, a
    /// `sender_id` or an `agent_id`, asserting the columns come back
    /// as the row holds them. A variant here with a field the
    /// extractor drops is a Sentinel column that reads empty for rows
    /// that could have filled it.
    #[test]
    fn every_row_that_carries_an_identity_hands_it_over() {
        use crate::session_log::{
            ApprovalScopeKind, BudgetAction, DenialSource, EgressDecision, GrantExpiryDetection,
            HashHex, HookDecision, HttpFetchOutcome, PhaseDenyContent, PhaseExitReason,
            SkillDeniedReason, ToolCallRecord, ToolsHashVersion,
        };
        let adapter = || Some("slack".to_string());
        let sender = || Some("U123".to_string());
        let agent = || "worker".to_string();
        let stamp = |s: &str| s.parse::<wirken_time::Timestamp>().expect("a timestamp");

        let cases: Vec<IdentityCase> = vec![
            (
                SessionEvent::UserMessage {
                    content: "hi".into(),
                    inbound_id: None,
                    adapter_id: adapter(),
                    sender_id: sender(),
                },
                Some("slack"),
                Some("U123"),
                None,
            ),
            (
                SessionEvent::AssistantMessage {
                    content: "hello".into(),
                    agent_id: agent(),
                },
                None,
                None,
                Some("worker"),
            ),
            (
                SessionEvent::AssistantToolCalls {
                    calls: vec![ToolCallRecord {
                        id: "c1".into(),
                        name: "exec".into(),
                        arguments: "{}".into(),
                    }],
                    agent_id: agent(),
                    adapter_id: adapter(),
                    sender_id: sender(),
                    text: None,
                    reasoning: None,
                    step: None,
                },
                Some("slack"),
                Some("U123"),
                Some("worker"),
            ),
            (
                SessionEvent::ToolResult {
                    call_id: "c1".into(),
                    tool_name: "exec".into(),
                    output: "ok".into(),
                    success: true,
                    agent_id: agent(),
                    adapter_id: adapter(),
                    sender_id: sender(),
                    sandbox: None,
                    allowed_by: None,
                },
                Some("slack"),
                Some("U123"),
                Some("worker"),
            ),
            (
                SessionEvent::HttpRequest {
                    method: "GET".into(),
                    host: "api.example.com".into(),
                    path: "/v1".into(),
                    status: 200,
                    credential: None,
                    truncated: false,
                    agent_id: agent(),
                },
                None,
                None,
                Some("worker"),
            ),
            (
                SessionEvent::LlmRequest {
                    provider: "ollama".into(),
                    model: "local".into(),
                    request_id: "r1".into(),
                    tools_hash: HashHex::from_bytes(&[1u8; 32]),
                    tools_hash_version: ToolsHashVersion::V2,
                    messages_hash: HashHex::from_bytes(&[2u8; 32]),
                    agent_id: agent(),
                    credential_id: None,
                    sender_id: sender(),
                    request_bytes: None,
                    purpose: Default::default(),
                    step: None,
                },
                None,
                Some("U123"),
                Some("worker"),
            ),
            (
                SessionEvent::LlmResponse {
                    request_id: "r1".into(),
                    finish_reason: "stop".into(),
                    stop_reason: None,
                    stop_reason_raw: None,
                    input_tokens: 1,
                    output_tokens: 1,
                    cache_creation_input_tokens: 0,
                    cache_read_input_tokens: 0,
                    latency_ms: 5,
                    agent_id: agent(),
                    credential_id: None,
                    input_cost_usd_micros: None,
                    output_cost_usd_micros: None,
                    total_cost_usd_micros: None,
                    sender_id: sender(),
                    step: None,
                    reported: None,
                    estimated_cost_usd_micros: None,
                    billed: None,
                },
                None,
                Some("U123"),
                Some("worker"),
            ),
            (
                SessionEvent::BudgetExceeded {
                    agent_id: agent(),
                    credential_id: None,
                    window_spend_usd_micros: 2,
                    ceiling_usd_micros: 1,
                    window: "day".into(),
                    action: BudgetAction::Blocked,
                    tool: None,
                    model_time: None,
                    tokens: None,
                    uncounted: None,
                },
                None,
                None,
                Some("worker"),
            ),
            (
                SessionEvent::PermissionDenied {
                    tool: "exec".into(),
                    action_key: "shell:rm".into(),
                    denial_source: DenialSource::Tier,
                    tier: None,
                    agent_id: agent(),
                    trigger: None,
                    denied_via: None,
                    denial_reason: None,
                    adapter_id: adapter(),
                    sender_id: sender(),
                    exec_location: None,
                    denied_by: None,
                    denier_display: None,
                    call_id: None,
                },
                Some("slack"),
                Some("U123"),
                Some("worker"),
            ),
            (
                SessionEvent::PermissionApproved {
                    action_key: "shell:ls".into(),
                    agent_id: agent(),
                    approved_by: "operator".into(),
                    scope: ApprovalScopeKind::Persisted,
                    session_id: None,
                    approved_via: None,
                    adapter_id: adapter(),
                    sender_id: sender(),
                    tier: None,
                    expires_at: None,
                    exec_location: None,
                    approver_display: None,
                    channel: None,
                    call_id: None,
                    grant_id: None,
                },
                Some("slack"),
                Some("U123"),
                Some("worker"),
            ),
            (
                SessionEvent::PermissionApprovalRefused {
                    request_id: "req-1".into(),
                    action_key: None,
                    caller: "webchat".into(),
                    reason: crate::ApprovalRefusalReason::WrongChannel,
                    adapter_id: adapter(),
                    actor_id: None,
                    channel: None,
                },
                Some("slack"),
                None,
                None,
            ),
            (
                SessionEvent::PermissionRevoked {
                    action_key: "shell:ls".into(),
                    agent_id: agent(),
                    revoked_by: "operator".into(),
                    tier: None,
                    expires_at: None,
                    channel: None,
                },
                None,
                None,
                Some("worker"),
            ),
            (
                SessionEvent::PermissionRenewed {
                    action_key: "shell:ls".into(),
                    agent_id: agent(),
                    approved_by: "operator".into(),
                    previous_expires_at: stamp("2026-09-20T00:00:00Z"),
                    expires_at: stamp("2026-10-20T00:00:00Z"),
                    approved_via: None,
                    adapter_id: adapter(),
                    sender_id: sender(),
                    channel: None,
                    grant_id: None,
                },
                Some("slack"),
                Some("U123"),
                Some("worker"),
            ),
            (
                SessionEvent::PermissionGrantExpired {
                    action_key: "shell:ls".into(),
                    agent_id: agent(),
                    tool: None,
                    tier: None,
                    expired_at: stamp("2026-09-19T00:00:00Z"),
                    detected_by: GrantExpiryDetection::ToolCall,
                    adapter_id: adapter(),
                    sender_id: sender(),
                    channel: None,
                },
                Some("slack"),
                Some("U123"),
                Some("worker"),
            ),
            (
                SessionEvent::PermissionGrantPruned {
                    action_key: "shell:ls".into(),
                    agent_id: agent(),
                    expires_at: stamp("2026-09-19T00:00:00Z"),
                    channel: None,
                },
                None,
                None,
                Some("worker"),
            ),
            (
                SessionEvent::SubagentSessionBound {
                    agent_id: agent(),
                    parent_session_id: "default/slack/C1".into(),
                    depth: 1,
                    max_permission_tier: "tier1".into(),
                    tools_granted: vec![],
                    offered_tools: vec![],
                },
                None,
                None,
                Some("worker"),
            ),
            (
                SessionEvent::SkillPermissionDenied {
                    axis: "egress".into(),
                    requested: "api.example.com".into(),
                    agent_id: agent(),
                    trigger: None,
                    denied_reason: SkillDeniedReason::Profile,
                    method: None,
                    host: None,
                    call_id: None,
                },
                None,
                None,
                Some("worker"),
            ),
            (
                SessionEvent::HttpFetch {
                    source: "skill".into(),
                    host: "api.example.com".into(),
                    url: "https://api.example.com/v1".into(),
                    outcome: HttpFetchOutcome::Success,
                    http_status_code: Some(200),
                    bytes: 10,
                    run_id: None,
                    expansion_id: None,
                    agent_id: Some(agent()),
                    skill_name: None,
                },
                None,
                None,
                Some("worker"),
            ),
            (
                SessionEvent::Compaction {
                    spans: vec![],
                    extracts: serde_json::json!({}),
                    via_model: false,
                    agent_id: agent(),
                    provider: None,
                    model: None,
                },
                None,
                None,
                Some("worker"),
            ),
            (
                SessionEvent::ExternalToolOutput {
                    tool: "semgrep".into(),
                    run_id: "run-1".into(),
                    item_count: 0,
                    items: serde_json::json!([]),
                    ruleset_sha: None,
                    agent_id: agent(),
                },
                None,
                None,
                Some("worker"),
            ),
            (
                SessionEvent::SystemPromptSet {
                    content: "PROMPT".into(),
                    agent_id: agent(),
                },
                None,
                None,
                Some("worker"),
            ),
            (
                SessionEvent::DeliveryConfirmed {
                    target: "C1".into(),
                    message_id: "m1".into(),
                    adapter_id: adapter(),
                },
                Some("slack"),
                None,
                None,
            ),
            (
                SessionEvent::DeliveryFailed {
                    target: "C1".into(),
                    error: "boom".into(),
                    adapter_id: adapter(),
                },
                Some("slack"),
                None,
                None,
            ),
            (
                SessionEvent::HookDispatched {
                    hook_id: "h1".into(),
                    tool_name: "exec".into(),
                    agent_id: agent(),
                    decision: HookDecision::Allow,
                    adapter_id: adapter(),
                    sender_id: sender(),
                    call_id: None,
                },
                Some("slack"),
                Some("U123"),
                Some("worker"),
            ),
            (
                SessionEvent::EgressHookDispatched {
                    hook_id: "h1".into(),
                    tool_name: "exec".into(),
                    agent_id: agent(),
                    decision: EgressDecision::Allow,
                    adapter_id: adapter(),
                    sender_id: sender(),
                    call_id: None,
                },
                Some("slack"),
                Some("U123"),
                Some("worker"),
            ),
            (
                SessionEvent::ToolOutputRedacted {
                    call_id: "c1".into(),
                    hook_id: "h1".into(),
                    reason: "secret".into(),
                    original_sha256: HashHex::from_bytes(&[1u8; 32]),
                    original_size: 10,
                    redacted_sha256: HashHex::from_bytes(&[2u8; 32]),
                    redacted_size: 4,
                    agent_id: agent(),
                    adapter_id: adapter(),
                    sender_id: sender(),
                },
                Some("slack"),
                Some("U123"),
                Some("worker"),
            ),
            (
                SessionEvent::MemoryEntryWritten {
                    entry_id: "e1".into(),
                    channel: "slack".into(),
                    adapter_id: "slack".into(),
                    sender_id: "U123".into(),
                    agent_id: agent(),
                    origin_session_id: "default/slack/C1".into(),
                },
                Some("slack"),
                Some("U123"),
                Some("worker"),
            ),
            (
                SessionEvent::CrossChannelMemoryRead {
                    from_channel: "telegram".into(),
                    to_channel: "slack".into(),
                    entry_count: 1,
                    agent_id: agent(),
                    adapter_id: adapter(),
                    sender_id: sender(),
                },
                Some("slack"),
                Some("U123"),
                Some("worker"),
            ),
            (
                SessionEvent::ImportedChatRead {
                    source_id: "src-1".into(),
                    source_account: None,
                    conversation_uuid: "u1".into(),
                    message_count: 1,
                    agent_id: agent(),
                    adapter_id: adapter(),
                    sender_id: sender(),
                },
                Some("slack"),
                Some("U123"),
                Some("worker"),
            ),
            (
                SessionEvent::ImportedChatSearched {
                    source_id: None,
                    outcome: crate::ImportedSearchOutcome::Hits,
                    match_count: 1,
                    query_digest: None,
                    agent_id: agent(),
                    adapter_id: adapter(),
                    sender_id: sender(),
                },
                Some("slack"),
                Some("U123"),
                Some("worker"),
            ),
            (
                SessionEvent::SandboxEgressVerdict {
                    host: "api.example.com".into(),
                    port: 443,
                    method: Some("CONNECT".into()),
                    allowed: true,
                    reason: None,
                    mode: crate::SandboxEgressModeLabel::Allowlist,
                    sensitivity_basis: vec![],
                    escalated: false,
                    agent_id: agent(),
                    channel: None,
                    adapter_id: adapter(),
                    sender_id: sender(),
                    mcp_server: None,
                    call_id: None,
                    session_id: None,
                },
                Some("slack"),
                Some("U123"),
                Some("worker"),
            ),
            (
                SessionEvent::McpServerSandboxed {
                    server_name: "github".into(),
                    agent_id: agent(),
                    image: "ghcr.io/github/github-mcp-server".into(),
                    image_id: None,
                    image_digest: None,
                    runtime: crate::SandboxRuntimeLabel::Docker,
                    container_id: "c".into(),
                    egress_hosts: vec!["api.github.com".into()],
                    mounts: vec![],
                    memory_bytes: 1,
                    pids: 1,
                    nano_cpus: 1,
                    secrets_as_files: vec![],
                    secrets_in_env: vec!["GITHUB_PERSONAL_ACCESS_TOKEN".into()],
                    secrets_injected: vec![],
                    inject_host: None,
                },
                None,
                None,
                Some("worker"),
            ),
            (
                SessionEvent::McpServerUnsandboxed {
                    server_name: "github".into(),
                    agent_id: agent(),
                    floor: None,
                },
                None,
                None,
                Some("worker"),
            ),
            (
                SessionEvent::McpServerExited {
                    server_name: "github".into(),
                    agent_id: agent(),
                    container_id: "c".into(),
                    exit_code: Some(1),
                    stopped_by_proxy: false,
                },
                None,
                None,
                Some("worker"),
            ),
            (
                SessionEvent::McpServerRestart {
                    server_name: "github".into(),
                    agent_id: agent(),
                    attempt: 1,
                    cause: crate::McpServerRestartCause::Exited,
                    detail: "exit code 1".into(),
                    delay_ms: 1000,
                    ran_for_ms: Some(5),
                },
                None,
                None,
                Some("worker"),
            ),
            (
                SessionEvent::McpServerRestartAbandoned {
                    server_name: "github".into(),
                    agent_id: agent(),
                    attempts: 8,
                    last_cause: crate::McpServerRestartCause::StartFailed,
                    last_detail: "image gone".into(),
                },
                None,
                None,
                Some("worker"),
            ),
            (
                SessionEvent::McpCredentialRefetched {
                    credential: "linear-token".into(),
                },
                None,
                None,
                None,
            ),
            (
                SessionEvent::McpCredentialInjected {
                    server_name: "github".into(),
                    agent_id: agent(),
                    credential: "github-token".into(),
                    host: "api.github.com".into(),
                    method: "GET".into(),
                    path: "/user".into(),
                    exchanged_for: None,
                    call_id: None,
                    session_id: None,
                },
                None,
                None,
                Some("worker"),
            ),
            (
                SessionEvent::McpInjectRefused {
                    server_name: "github".into(),
                    agent_id: agent(),
                    host: "api.github.com".into(),
                    method: "GET".into(),
                    path: "/raw/o/r".into(),
                    reason: crate::McpInjectRefusal::UnmappedPath,
                    call_id: None,
                    session_id: None,
                },
                None,
                None,
                Some("worker"),
            ),
            (
                SessionEvent::ProxyRequest {
                    request_id: "r1".into(),
                    token_id: "tok1".into(),
                    token_name: "laptop".into(),
                    upstream: "local".into(),
                    provider: "ollama".into(),
                    model: "m".into(),
                    shape: crate::ProxyShape::OpenaiChat,
                    stream: false,
                    request_sha256: crate::HashHex("00".repeat(32)),
                    request_bytes: 2,
                    credential_id: None,
                    archived: false,
                    identity: None,
                },
                None,
                Some("proxy-token:tok1"),
                None,
            ),
            (
                SessionEvent::ProxyResponse {
                    request_id: "r1".into(),
                    token_id: "tok1".into(),
                    status: 200,
                    latency_ms: 1,
                    input_tokens: Some(1),
                    output_tokens: Some(1),
                    cache_read_input_tokens: None,
                    cache_creation_input_tokens: None,
                    total_cost_usd_micros: None,
                    billed: None,
                    response_sha256: crate::HashHex("00".repeat(32)),
                    response_bytes: 2,
                    complete: true,
                    archived: false,
                    identity: None,
                },
                None,
                Some("proxy-token:tok1"),
                None,
            ),
            (
                SessionEvent::ProxyRefused {
                    token_id: None,
                    shape: None,
                    model: None,
                    reason: crate::ProxyRefusal::UnknownToken,
                    identity: None,
                },
                None,
                None,
                None,
            ),
            (
                SessionEvent::ProxyToolCall {
                    call_id: "c1".into(),
                    token_id: "tok1".into(),
                    agent_id: "default".into(),
                    mcp_session: "m1".into(),
                    tool: "mcp_files_read".into(),
                    success: true,
                    latency_ms: 1,
                    request_sha256: crate::HashHex("00".repeat(32)),
                    request_bytes: 2,
                    response_sha256: crate::HashHex("00".repeat(32)),
                    response_bytes: 2,
                    archived: false,
                    identity: None,
                },
                None,
                Some("proxy-token:tok1"),
                Some("default"),
            ),
            (
                SessionEvent::ProxyToolRepeated {
                    call_id: "c1".into(),
                    token_id: "tok1".into(),
                    agent_id: "default".into(),
                    mcp_session: "m1".into(),
                    tool: "mcp_files_read".into(),
                    answered: true,
                    request_sha256: crate::HashHex("00".repeat(32)),
                    request_bytes: 2,
                    identity: None,
                },
                None,
                Some("proxy-token:tok1"),
                Some("default"),
            ),
            (
                SessionEvent::ProxyToolRefused {
                    token_id: "tok1".into(),
                    agent_id: None,
                    mcp_session: None,
                    tool: None,
                    reason: crate::ProxyToolRefusal::NoMcpGrant,
                    identity: None,
                },
                None,
                Some("proxy-token:tok1"),
                None,
            ),
            (
                SessionEvent::ProxyTokenExchanged {
                    token_id: "usubject".into(),
                    agent_id: "default".into(),
                    mcp_session: "m1".into(),
                    server: "crm".into(),
                    audience: "crm-api".into(),
                    expires_at: wirken_time::Timestamp::UNIX_EPOCH,
                    identity: crate::ProxyIdentity {
                        issuer: "https://idp.example.com".into(),
                        grant_set: Some("engineers".into()),
                        jti: None,
                        subject_hash: Some("00".repeat(32)),
                        subject: None,
                    },
                },
                None,
                Some("proxy-token:usubject"),
                Some("default"),
            ),
            (
                SessionEvent::ProxyArchiveRedacted {
                    sha256: crate::HashHex("00".repeat(32)),
                    operator: "uid:1000 (op)".into(),
                    reason: "request".into(),
                    session: None,
                },
                None,
                None,
                None,
            ),
            (
                SessionEvent::SandboxEgressUnsupported {
                    mode: crate::SandboxEgressModeLabel::Allowlist,
                    agent_id: agent(),
                    channel: None,
                    adapter_id: adapter(),
                    sender_id: sender(),
                },
                Some("slack"),
                Some("U123"),
                Some("worker"),
            ),
            (
                SessionEvent::PhaseEntered {
                    skill_id: "demo".into(),
                    phase_name: "review".into(),
                    denied: PhaseDenyContent::default(),
                },
                None,
                None,
                None,
            ),
            (
                SessionEvent::PhaseExited {
                    skill_id: "demo".into(),
                    phase_name: "review".into(),
                    reason: PhaseExitReason::TurnEnd,
                },
                None,
                None,
                None,
            ),
            // An adapter's lifecycle row names the adapter as its target.
            (
                SessionEvent::AuditLegacy {
                    actor_kind: crate::event::ActorKind::Service,
                    actor_id: "gateway".into(),
                    action: "adapter.restart_abandoned".into(),
                    target: "slack".into(),
                    channel: Some("slack".into()),
                    detail: serde_json::json!({"attempts": 8}),
                },
                Some("slack"),
                None,
                None,
            ),
            // Any other legacy row's target is not an adapter.
            (
                SessionEvent::AuditLegacy {
                    actor_kind: crate::event::ActorKind::User,
                    actor_id: "an-operator".into(),
                    action: "config.changed".into(),
                    target: "provider.json".into(),
                    channel: Some("cli".into()),
                    detail: serde_json::json!({}),
                },
                None,
                None,
                None,
            ),
        ];

        for (event, want_adapter, want_sender, want_agent) in cases {
            let kind = crate::siem_typed::variant_kind(&event);
            let (adapter_id, sender_id, agent_id) = extract_identity_for_sentinel(&event);
            assert_eq!(adapter_id.as_deref(), want_adapter, "{kind} adapter_id");
            assert_eq!(sender_id.as_deref(), want_sender, "{kind} sender_id");
            assert_eq!(agent_id.as_deref(), want_agent, "{kind} agent_id");
        }
    }

    /// The summary line says where the command ran, for each of the
    /// three runtimes, so a detection on "a command reached the host"
    /// does not have to parse the payload to find out.
    #[test]
    fn the_summary_says_which_runtime_ran_the_command() {
        use crate::session_log::{SandboxModeLabel, SandboxProvenance, SandboxRuntimeLabel};

        let row = |sandbox| SessionEvent::ToolResult {
            call_id: "c1".into(),
            tool_name: "exec".into(),
            output: "ok".into(),
            success: true,
            agent_id: "worker".into(),
            adapter_id: None,
            sender_id: None,
            sandbox,
            allowed_by: None,
        };

        let docker = typed_summary(&row(Some(SandboxProvenance {
            mode: SandboxModeLabel::ExecOnly,
            runtime: SandboxRuntimeLabel::Docker,
            container_id: Some("70f792320e59b7c016b16ff2ebba57669af17efb".into()),
            limits: None,
            timed_out: false,
            reached: false,
            asserted: false,
            sanitizer_report: None,
        })));
        assert!(docker.contains("sandbox_mode=ExecOnly"), "{docker}");
        assert!(docker.contains("runtime=Docker"), "{docker}");
        assert!(
            docker.contains("container=70f792320e59"),
            "the id, cut to the prefix an operator pastes: {docker}"
        );

        let gvisor = typed_summary(&row(Some(SandboxProvenance {
            mode: SandboxModeLabel::Gvisor,
            runtime: SandboxRuntimeLabel::Gvisor,
            container_id: Some("abc123abc123abc123".into()),
            limits: None,
            timed_out: false,
            reached: false,
            asserted: false,
            sanitizer_report: None,
        })));
        assert!(gvisor.contains("sandbox_mode=Gvisor"), "{gvisor}");
        assert!(gvisor.contains("runtime=Gvisor"), "{gvisor}");

        let host = typed_summary(&row(Some(SandboxProvenance {
            mode: SandboxModeLabel::Off,
            runtime: SandboxRuntimeLabel::Host,
            container_id: None,
            limits: None,
            timed_out: false,
            reached: false,
            asserted: false,
            sanitizer_report: None,
        })));
        assert!(host.contains("sandbox_mode=Off"), "{host}");
        assert!(host.contains("runtime=Host"), "{host}");
        assert!(
            !host.contains("container="),
            "there is no container to name: {host}"
        );

        // Byte 12 falls inside the two-byte character at 11..13: the
        // id is named whole rather than cut mid-character.
        let split = typed_summary(&row(Some(SandboxProvenance {
            mode: SandboxModeLabel::ExecOnly,
            runtime: SandboxRuntimeLabel::Docker,
            container_id: Some("aaaaaaaaaaa\u{e9}b".into()),
            limits: None,
            timed_out: false,
            reached: false,
            asserted: false,
            sanitizer_report: None,
        })));
        assert!(split.contains("container=aaaaaaaaaaa\u{e9}b"), "{split}");

        // A tool that ran in this process says nothing, rather than
        // saying host.
        let in_process = typed_summary(&row(None));
        assert!(!in_process.contains("runtime="), "{in_process}");
        assert!(in_process.contains("tool_result name=exec"), "{in_process}");
    }

    /// The field is additive: a row written before it existed reads
    /// back with no provenance rather than failing to parse, and a
    /// row that has one round-trips.
    #[test]
    fn a_row_without_the_field_reads_as_no_provenance() {
        use crate::session_log::{SandboxModeLabel, SandboxProvenance, SandboxRuntimeLabel};

        let old = r#"{"kind":"tool_result","call_id":"c1","tool_name":"exec",
                      "output":"ok","success":true,"agent_id":"worker"}"#;
        match serde_json::from_str::<SessionEvent>(old).expect("an older row still parses") {
            SessionEvent::ToolResult { sandbox, .. } => assert_eq!(sandbox, None),
            other => panic!("expected ToolResult, got {other:?}"),
        }

        let row = SessionEvent::ToolResult {
            call_id: "c1".into(),
            tool_name: "exec".into(),
            output: "ok".into(),
            success: true,
            agent_id: "worker".into(),
            adapter_id: None,
            sender_id: None,
            sandbox: Some(SandboxProvenance {
                mode: SandboxModeLabel::ExecOnly,
                runtime: SandboxRuntimeLabel::Docker,
                container_id: Some("70f792320e59".into()),
                limits: None,
                timed_out: false,
                reached: false,
                asserted: false,
                sanitizer_report: None,
            }),
            allowed_by: None,
        };
        let wire = serde_json::to_string(&row).expect("serializes");
        assert!(wire.contains(r#""mode":"exec_only""#), "{wire}");
        assert!(wire.contains(r#""runtime":"docker""#), "{wire}");
        assert_eq!(
            serde_json::from_str::<SessionEvent>(&wire).expect("round-trips"),
            row
        );

        // The host shape omits the container rather than sending null.
        let host = SessionEvent::ToolResult {
            call_id: "c1".into(),
            tool_name: "exec".into(),
            output: "ok".into(),
            success: true,
            agent_id: "worker".into(),
            adapter_id: None,
            sender_id: None,
            sandbox: Some(SandboxProvenance {
                mode: SandboxModeLabel::Off,
                runtime: SandboxRuntimeLabel::Host,
                container_id: None,
                limits: None,
                timed_out: false,
                reached: false,
                asserted: false,
                sanitizer_report: None,
            }),
            allowed_by: None,
        };
        let wire = serde_json::to_string(&host).expect("serializes");
        assert!(!wire.contains("container_id"), "{wire}");
    }
}

/// A loopback HTTP endpoint that answers every request with one status.
#[cfg(test)]
pub(crate) async fn endpoint_answering(status: u16) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/in", listener.local_addr().unwrap());
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            let mut request = Vec::new();
            let mut buf = [0u8; 8192];
            while let Ok(n) = socket.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                request.extend_from_slice(&buf[..n]);
                let Some(end) = request.windows(4).position(|w| w == b"\r\n\r\n") else {
                    continue;
                };
                let headers = String::from_utf8_lossy(&request[..end]).to_lowercase();
                let length: usize = headers
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length:"))
                    .and_then(|v| v.trim().parse().ok())
                    .unwrap_or(0);
                if request.len() >= end + 4 + length {
                    break;
                }
            }
            let reply =
                format!("HTTP/1.1 {status} X\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            let _ = socket.write_all(reply.as_bytes()).await;
        }
    });
    endpoint
}

#[cfg(test)]
mod delivery_status_tests {
    use super::*;
    use crate::event::ActorKind;

    fn forwarder(target: SiemTarget, endpoint: String) -> SiemForwarder {
        SiemForwarder::new(SiemConfig {
            target,
            endpoint,
            api_key: "k".into(),
            service: "wirken".into(),
            environment: "test".into(),
            hmac_secret: None,
            sentinel_typed: None,
            typed_include_variants: None,
            typed_exclude_variants: None,
            typed_forwarding_enabled: None,
            typed_poll_interval_ms: None,
        })
        .unwrap()
    }

    async fn deliver(target: &SiemTarget, status: u16) -> Result<(), String> {
        let f = forwarder(target.clone(), endpoint_answering(status).await);
        let events = [AuditEvent::new(ActorKind::User, "u", "exec", "ls")];
        match target {
            SiemTarget::Datadog => f.forward_datadog(&events).await,
            SiemTarget::Splunk => f.forward_splunk(&events).await,
            SiemTarget::Sentinel => f.forward_sentinel(&events).await,
            SiemTarget::Webhook => f.forward_webhook(&events).await,
        }
    }

    /// A batch the endpoint answered with anything but a success
    /// status was not delivered, on every target.
    #[tokio::test]
    async fn a_batch_the_endpoint_refused_is_not_delivered() {
        for target in [
            SiemTarget::Datadog,
            SiemTarget::Splunk,
            SiemTarget::Sentinel,
            SiemTarget::Webhook,
        ] {
            for status in [200, 202, 204] {
                assert!(
                    deliver(&target, status).await.is_ok(),
                    "{target:?} {status}"
                );
            }
            for status in [400, 401, 403, 413, 429, 500, 503] {
                let err = deliver(&target, status)
                    .await
                    .expect_err(&format!("{target:?} {status}"));
                assert!(err.contains(&status.to_string()), "{err}");
            }
        }
    }
}

#[cfg(test)]
mod model_summary_row_tests {
    use super::*;
    use crate::session_log::SessionEvent;

    /// A model's compaction summary is a `Compaction` row, the variant
    /// a trim round writes, not a new one: it is named, kept off the
    /// default forward and attributed to its agent as every compaction
    /// row is, and an operator's include list can still send it.
    #[test]
    fn a_model_summary_row_is_a_compaction_row_to_the_siem() {
        let summary = SessionEvent::Compaction {
            spans: Vec::new(),
            extracts: serde_json::json!({ "summary": "the earlier turns listed the files" }),
            via_model: true,
            agent_id: "default".into(),
            provider: Some("ollama".into()),
            model: Some("scripted".into()),
        };
        assert_eq!(crate::siem_typed::variant_kind(&summary), "compaction");

        let mut config = SiemConfig {
            target: SiemTarget::Datadog,
            endpoint: "http://127.0.0.1:0/x".into(),
            api_key: String::new(),
            service: "wirken".into(),
            environment: "test".into(),
            hmac_secret: None,
            sentinel_typed: None,
            typed_include_variants: None,
            typed_exclude_variants: None,
            typed_forwarding_enabled: None,
            typed_poll_interval_ms: None,
        };
        assert!(!crate::siem_typed::should_forward(&summary, &config));
        config.typed_include_variants = Some(vec!["compaction".into()]);
        assert!(crate::siem_typed::should_forward(&summary, &config));

        assert_eq!(
            extract_identity_for_sentinel(&summary),
            (None, None, Some("default".into()))
        );
    }
}

#[cfg(test)]
mod mcp_call_summary_tests {
    use super::*;

    /// A `gateway-mcp` row written for a call names it in its summary
    /// line; one written with no call under way reads as before.
    #[test]
    fn an_mcp_row_s_summary_names_its_call() {
        let row = |call: Option<&str>| crate::session_log::SessionEvent::McpInjectRefused {
            server_name: "github".into(),
            agent_id: "agent-1".into(),
            host: "api.github.com".into(),
            method: "DELETE".into(),
            path: "/user".into(),
            reason: crate::session_log::McpInjectRefusal::MethodNotAllowed,
            call_id: call.map(str::to_string),
            session_id: call.map(|_| "telegram:42".to_string()),
        };
        assert_eq!(
            typed_summary(&row(Some("call-7"))),
            "mcp_inject_refused server=github host=api.github.com method=DELETE path=/user \
             reason=method_not_allowed call_id=call-7 session_id=telegram:42"
        );
        assert_eq!(
            typed_summary(&row(None)),
            "mcp_inject_refused server=github host=api.github.com method=DELETE path=/user \
             reason=method_not_allowed"
        );
        let refused = crate::session_log::SessionEvent::McpCallRefused {
            server_name: "github".into(),
            agent_id: "agent-1".into(),
            tool: "mcp_github_get_me".into(),
            reason: crate::session_log::McpCallRefusal::ServerBusy,
            waited_ms: 20_000,
            call_id: Some("call-8".into()),
            session_id: Some("telegram:42".into()),
        };
        assert_eq!(
            typed_summary(&refused),
            "mcp_call_refused server=github tool=mcp_github_get_me reason=server_busy \
             waited_ms=20000 call_id=call-8 session_id=telegram:42"
        );
        assert_eq!(
            extract_identity_for_sentinel(&refused),
            (None, None, Some("agent-1".to_string()))
        );
        assert_eq!(
            crate::siem_typed::variant_kind_for(&refused),
            "mcp_call_refused"
        );
    }
}
