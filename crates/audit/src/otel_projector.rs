//! Projects `SessionEvent` rows into OpenTelemetry GenAI spans for
//! the OTel exporter (`crate::otel_exporter`).
//!
//! ## Model
//!
//! The projector buffers spans per (session, run) until the run
//! terminates, then emits all spans for the run as a single batch.
//! "Root closes last" is a hard projector invariant: the
//! `invoke_agent` root span holds the run's input and output
//! messages, the run's duration, and the per-run identity
//! attributes, so it cannot emit until the terminating
//! `AssistantMessage` arrives. Children buffer alongside it and
//! emit in the same batch.
//!
//! Wirken processes each session sequentially (one inbound message
//! wakes the agent, runs to a final assistant message, terminates),
//! so a session has at most one in-flight run buffer at a time.
//!
//! ## What projects
//!
//! The `invoke_agent` root, `chat`, `execute_tool`, and
//! `output_messages` spans, plus the agent-to-agent caller block on the
//! `invoke_agent` root of a spawned subagent. The root carries
//! its full mandatory all-span attribute set
//! (`gen_ai.operation.name`, input and output message bodies,
//! `client.address`, `server.address`, `server.port`,
//! `microsoft.channel.name` with an `internal` fallback for
//! adapter-less runs, `gen_ai.conversation.id`,
//! `microsoft.session.id` as a per-wake UUIDv4, `user.id` via the
//! [`crate::UserResolver`], plus whatever the active
//! [`crate::FederatedIdentity::span_attributes`] returns). `chat`
//! children pair `LlmRequest` and `LlmResponse` rows by
//! `request_id`. `execute_tool` children pair `AssistantToolCalls`
//! and `ToolResult` rows by `call_id`, with `gen_ai.tool.type`
//! resolved through the gateway's name-prefix dispatch contract
//! (see [`Self::tool_type_for`]). The rows the MCP proxy writes on
//! `gateway-mcp` for a call (an injected or refused request, an egress
//! verdict) are events on that call's `execute_tool` span, found by
//! the rows' `call_id` and `session_id`. The `output_messages` child
//! carries `gen_ai.output.messages` from the closing
//! `AssistantMessage` additively to the root's own copy. A
//! spawned subagent's `invoke_agent` root carries the
//! `microsoft.a365.caller.agent.*` block plus
//! `gen_ai.execution.type = "Agent2Agent"`, populated from a
//! cross-session snapshot taken when the parent's
//! `SubagentSpawned` event is projected (see
//! [`Self::snapshot_subagent_caller`]). A row the projector has no
//! arm for projects nothing rather than an untyped span, so an
//! unmapped variant is absent from the trace instead of arriving
//! mislabelled.

use std::collections::HashMap;
use std::sync::Arc;

use rand::TryRng;
use wirken_time::Timestamp;

use crate::otel_exporter::OtelConfig;
use crate::session_log::{SessionEvent, SessionId, ToolCallRecord};
use crate::user_resolver::{UserResolver, format_uuid_v4_shape};

/// 16-byte OTLP trace identifier, serialized as 32 lowercase hex
/// characters. The Agent 365 ingestion endpoint expects hex-encoded
/// trace ids on the wire; generic OTLP collectors accept the same
/// shape.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TraceId(String);

impl TraceId {
    /// Generate a fresh random trace id.
    pub fn random() -> Self {
        let mut bytes = [0u8; 16];
        rand::rng()
            .try_fill_bytes(&mut bytes)
            .expect("OS RNG must not fail when filling a 16-byte OTel trace id");
        Self(hex_encode(&bytes))
    }

    pub fn as_hex(&self) -> &str {
        &self.0
    }
}

/// 8-byte OTLP span identifier, serialized as 16 lowercase hex
/// characters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpanId(String);

impl SpanId {
    /// Generate a fresh random span id.
    pub fn random() -> Self {
        let mut bytes = [0u8; 8];
        rand::rng()
            .try_fill_bytes(&mut bytes)
            .expect("OS RNG must not fail when filling an 8-byte OTel span id");
        Self(hex_encode(&bytes))
    }

    pub fn as_hex(&self) -> &str {
        &self.0
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Generate a fresh random UUIDv4-shape string, used for the
/// `microsoft.session.id` attribute the projector stamps on every
/// span emitted in one run.
fn random_uuid_v4() -> String {
    let mut bytes = [0u8; 16];
    rand::rng()
        .try_fill_bytes(&mut bytes)
        .expect("OS RNG must not fail when filling 16 bytes for a UUIDv4 microsoft.session.id");
    format_uuid_v4_shape(bytes)
}

/// OTLP span status code. Carried as the documented integer value
/// because the Agent 365 ingestion endpoint expects integer
/// `status.code` on the wire even though OTLP/HTTP+JSON would also
/// accept the symbolic form.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpanStatus {
    Unset = 0,
    Ok = 1,
    Error = 2,
}

/// OTLP span kind. Same integer-on-wire convention as
/// [`SpanStatus`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpanKind {
    Internal = 1,
    Server = 2,
    Client = 3,
    Producer = 4,
    Consumer = 5,
}

/// One OTLP span, projected from one or more `SessionEvent` rows.
///
/// Attribute values are kept as `String` pairs because the Agent 365
/// ingestion endpoint requires every attribute value emitted as
/// `stringValue`, including numeric fields like token counts. A
/// naive OTLP SDK that emits `intValue`/`doubleValue` for numeric
/// attributes produces spans Agent 365 rejects at ingestion, which
/// is the reason this projector hand-builds the OTLP/HTTP+JSON
/// envelope rather than depending on the OpenTelemetry SDK.
///
/// `status_message` carries the OTel `Status.Message` string. Per
/// the reference's picking-values guidance, the pipeline only
/// consults this field when [`Self::status`] is
/// [`SpanStatus::Error`]; populating it on an `Ok` span is wasted
/// bytes the consumer never reads. The projector sets the two
/// fields as a coupled pair (Error plus `Some(message)` on failed
/// spans; Ok plus `None` on every other span) so the success path
/// keeps the message slot empty and the error path always
/// carries a readable reason.
#[derive(Clone, Debug)]
pub struct Span {
    pub trace_id: TraceId,
    pub span_id: SpanId,
    pub parent_span_id: Option<SpanId>,
    pub name: String,
    pub kind: SpanKind,
    pub start_time_unix_nano: u128,
    pub end_time_unix_nano: u128,
    pub status: SpanStatus,
    pub status_message: Option<String>,
    pub attributes: Vec<(String, String)>,
    /// Timed events on the span: on an `execute_tool` span, each row the
    /// MCP proxy wrote for the call while it was under way. Empty on
    /// every other span.
    pub events: Vec<SpanEvent>,
}

/// One OTLP span event: a moment inside a span, with string attributes
/// as the span's are.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpanEvent {
    pub time_unix_nano: u128,
    pub name: String,
    pub attributes: Vec<(String, String)>,
}

/// Per-session in-flight run state held by the projector between
/// the opening `UserMessage` and the closing `AssistantMessage`.
struct RunBuffer {
    trace_id: TraceId,
    root_span_id: SpanId,
    started_at_nanos: u128,
    user_message: String,
    adapter_id: Option<String>,
    sender_id: Option<String>,
    /// `microsoft.session.id` value for every span in this run.
    /// One UUIDv4 allocated when the run opens; stamped identically
    /// on the root and every child so cross-span correlation in
    /// Defender pivots cleanly at run granularity.
    session_id_uuid: String,
    /// Completed `LlmRequest` and `LlmResponse` pairs, in arrival
    /// order. One entry produces one `chat` span at `close_run`
    /// time once identity attributes are available.
    chat_calls: Vec<ChatCall>,
    /// `LlmRequest` rows whose paired `LlmResponse` has not yet
    /// arrived, keyed by the `request_id` the pair shares. A
    /// `LlmResponse` arriving with no matching entry is logged
    /// and dropped (orphan response); pending entries still in
    /// this map at `close_run` are also logged and dropped
    /// (unpaired request).
    pending_chat_requests: HashMap<String, PendingChat>,
    /// Completed `AssistantToolCalls` and `ToolResult` pairs, in
    /// arrival order. One entry produces one `execute_tool` span
    /// at `close_run` time.
    execute_tool_calls: Vec<ExecuteToolCall>,
    /// `ToolCallRecord` entries from `AssistantToolCalls` whose
    /// paired `ToolResult` has not yet arrived, keyed by the
    /// `call_id` the pair shares. Same orphan and unpaired
    /// semantics as `pending_chat_requests`.
    pending_execute_tools: HashMap<String, PendingExecuteTool>,
    /// Most recent `agent_id` seen on an event in this run. Used
    /// when this run spawns a subagent: the subagent's caller
    /// block needs the spawning wirken-agent's per-agent name
    /// (e.g. `default`, `researcher`) rather than the
    /// installation-wide name from `identity_attributes`. Updated
    /// on every `agent_id`-bearing event the projector handles.
    recent_agent_id: Option<String>,
    /// If this run was opened as a spawned subagent (a matching
    /// `SubagentSpawned` snapshot existed in
    /// `pending_subagent_callers` when the `UserMessage` opened
    /// the run), the snapshot lives here. The
    /// `build_root_span` adds the `microsoft.a365.caller.agent.*`
    /// block plus `gen_ai.execution.type = "Agent2Agent"` to the
    /// `invoke_agent` root when this is `Some`. `None` for normal
    /// user-triggered runs and for subagent runs that opened
    /// without a snapshot (the snapshot-miss degradation path:
    /// emit a normal single-agent root rather than block or
    /// stamp a partial caller block).
    caller_context: Option<SubagentCallerContext>,
}

/// `LlmRequest` row buffered while waiting for its paired
/// `LlmResponse`. Carries the projector-allocated `SpanId` and
/// start timestamp so a fresh `SpanId` is not minted on the
/// response side; the pair shares one span on the wire.
struct PendingChat {
    span_id: SpanId,
    started_at_nanos: u128,
    provider: String,
    model: String,
}

/// One completed `LlmRequest` and `LlmResponse` pair, ready to
/// project into a `chat` span at `close_run` time.
struct ChatCall {
    span_id: SpanId,
    started_at_nanos: u128,
    ended_at_nanos: u128,
    provider: String,
    model: String,
    input_tokens: u32,
    output_tokens: u32,
}

/// `ToolCallRecord` from an `AssistantToolCalls` row buffered
/// while waiting for its paired `ToolResult`. Carries the
/// projector-allocated `SpanId` and start timestamp so the pair
/// shares one span on the wire.
struct PendingExecuteTool {
    span_id: SpanId,
    started_at_nanos: u128,
    tool_name: String,
    tool_arguments: String,
    /// Rows the MCP proxy wrote for the call so far.
    events: Vec<SpanEvent>,
}

/// One completed `AssistantToolCalls` and `ToolResult` pair,
/// ready to project into an `execute_tool` span at `close_run`
/// time.
struct ExecuteToolCall {
    span_id: SpanId,
    started_at_nanos: u128,
    ended_at_nanos: u128,
    tool_name: String,
    tool_arguments: String,
    tool_call_id: String,
    tool_result: String,
    success: bool,
    events: Vec<SpanEvent>,
}

/// Snapshot of the spawning agent's identity at the moment of a
/// `SubagentSpawned` event. The projector keys these by the
/// child's session id and consumes the entry when the child's
/// own `UserMessage` opens its run, so the child's
/// `invoke_agent` root can carry the caller block naming the
/// parent.
///
/// The five values map to the M*² caller block in the canonical
/// observability-attribute-reference: caller agent id, name,
/// blueprint id, user id. The reference also lists caller user
/// email as M*², but wirken has no email model so the snapshot
/// does not carry one; the projector omits the attribute. The
/// reference's two N/A entries (`microsoft.a365.caller.agent.platform.id`,
/// `gen_ai.caller.agent.type`) are auto-classified by Agent 365
/// and intentionally not represented here.
#[derive(Clone, Debug, PartialEq, Eq)]
struct SubagentCallerContext {
    /// Calling agent's Entra appId. Sourced from the spawning
    /// agent's `gen_ai.agent.id` in
    /// [`crate::FederatedIdentity::span_attributes`] at snapshot
    /// time.
    caller_agent_id: String,
    /// Calling agent's display name. Threaded from the parent's
    /// most recent agent-id-bearing event so the value is the
    /// spawning wirken-agent's name (e.g. `default`, `researcher`),
    /// not the installation-wide identity name. Falls back to the
    /// identity's `gen_ai.agent.name` if no agent-id-bearing event
    /// has been seen in the parent run yet.
    caller_agent_name: String,
    /// Calling agent's blueprint appId. The reference's no-blueprint
    /// rule applies: reuses the caller appId when no separate
    /// blueprint identity exists. The snapshot stores whatever the
    /// parent's identity supplied for `microsoft.a365.agent.blueprint.id`.
    caller_blueprint_id: String,
    /// Resolved Entra-object-id-shape value for the spawning
    /// caller's `user.id`. Comes from the [`crate::UserResolver`]
    /// applied to the parent's `(adapter_id, sender_id)` at
    /// snapshot time.
    caller_user_id: String,
}

/// Projects `SessionEvent` rows into OTel GenAI spans.
///
/// Holds in-memory run buffers keyed by [`SessionId`]. State is not
/// persisted: an exporter restart drops in-flight runs and resumes
/// at the cursor the operator chose (typically the chain head). The
/// SQLite session log is the source of truth; the projector is a
/// pure derivation.
pub struct OtelProjector {
    config: OtelConfig,
    user_resolver: Arc<dyn UserResolver>,
    runs: HashMap<SessionId, RunBuffer>,
    /// Cross-session snapshots of agent-to-agent caller context.
    /// Keyed by the child session id the parent's
    /// `SubagentSpawned` event named. Consumed when the child's
    /// `UserMessage` opens its run, populating the new
    /// `RunBuffer.caller_context`.
    ///
    /// Single-projector-instance assumption: this map relies on
    /// the same projector instance seeing both the parent's
    /// `SubagentSpawned` event and the child's `UserMessage`. In
    /// wirken's current deployment one `OtelExporter` runs one
    /// `OtelProjector` over the unified session-event stream, so
    /// the assumption holds. A future per-session-instance
    /// deployment would need a different mechanism (the dispatch
    /// contract is named at `runtime.rs:2511`; a similar
    /// cross-session signal would need its own contract). When
    /// the assumption fails and the child opens without a
    /// snapshot, [`Self::open_run`] degrades to a normal
    /// single-agent root rather than blocking or stamping a
    /// partial caller block.
    pending_subagent_callers: HashMap<SessionId, SubagentCallerContext>,
}

impl OtelProjector {
    /// Construct a projector against a config and a user resolver.
    ///
    /// The user resolver fills the `user.id` attribute on each
    /// `invoke_agent` root from the run's `(adapter_id, sender_id)`
    /// pair. Wirken's chat-platform callers have no real Microsoft
    /// Entra identity by construction, so the resolver synthesizes
    /// a stable per-caller value; see [`crate::UserResolver`] for
    /// the contract and [`crate::DeterministicUserResolver`] for the
    /// development default.
    pub fn new(config: OtelConfig, user_resolver: Arc<dyn UserResolver>) -> Self {
        Self {
            config,
            user_resolver,
            runs: HashMap::new(),
            pending_subagent_callers: HashMap::new(),
        }
    }

    /// Project one `SessionEvent` for a given session and timestamp.
    ///
    /// Returns spans only when a run terminates (an
    /// `AssistantMessage` closes the buffer); otherwise returns an
    /// empty `Vec`. The caller hands the returned spans to the OTel
    /// exporter's batcher.
    ///
    /// `identity_attributes` are the run-wide attribute pairs
    /// returned by the active [`crate::FederatedIdentity::span_attributes`].
    /// They are stamped on every span emitted in the run.
    pub fn project(
        &mut self,
        event: &SessionEvent,
        session_id: &SessionId,
        timestamp: Timestamp,
        identity_attributes: &[(String, String)],
    ) -> Vec<Span> {
        match event {
            SessionEvent::UserMessage {
                content,
                adapter_id,
                sender_id,
                ..
            } => {
                self.open_run(
                    session_id,
                    timestamp,
                    content.clone(),
                    adapter_id.clone(),
                    sender_id.clone(),
                );
                Vec::new()
            }
            SessionEvent::AssistantMessage { content, .. } => {
                self.close_run(session_id, timestamp, content, identity_attributes)
            }
            SessionEvent::LlmRequest {
                request_id,
                provider,
                model,
                agent_id,
                ..
            } => {
                self.record_recent_agent_id(session_id, agent_id);
                self.start_chat(session_id, timestamp, request_id, provider, model);
                Vec::new()
            }
            SessionEvent::LlmResponse {
                request_id,
                input_tokens,
                output_tokens,
                agent_id,
                ..
            } => {
                self.record_recent_agent_id(session_id, agent_id);
                self.finish_chat(
                    session_id,
                    timestamp,
                    request_id,
                    *input_tokens,
                    *output_tokens,
                );
                Vec::new()
            }
            SessionEvent::AssistantToolCalls {
                calls, agent_id, ..
            } => {
                self.record_recent_agent_id(session_id, agent_id);
                self.start_execute_tools(session_id, timestamp, calls);
                Vec::new()
            }
            SessionEvent::SubagentSpawned {
                child_session_id, ..
            } => {
                self.snapshot_subagent_caller(session_id, child_session_id, identity_attributes);
                Vec::new()
            }
            SessionEvent::ToolResult {
                call_id,
                tool_name,
                output,
                success,
                ..
            } => {
                self.finish_execute_tool(
                    session_id, timestamp, call_id, tool_name, output, *success,
                );
                Vec::new()
            }
            // No span. The run/chat/tool tree above is opened by chat
            // turns and tool calls; every kind below either sits
            // outside a run or is already covered by a span one of
            // those opened.
            // The built-in tool's own row. The tool span its call opened is
            // what times it.
            SessionEvent::HttpRequest { .. } => Vec::new(),
            // A gate outcome before the call, so no span was opened to
            // attribute it to.
            SessionEvent::BudgetExceeded { .. } => Vec::new(),
            // A gate decision, not a timed operation.
            SessionEvent::PermissionDenied { .. } => Vec::new(),
            // A grant, not a timed operation.
            SessionEvent::PermissionApproved { .. } => Vec::new(),
            // A refused decision, not a timed operation.
            SessionEvent::PermissionApprovalRefused { .. } => Vec::new(),
            SessionEvent::ExecLocationDisagreement { .. } => Vec::new(),
            // An operator's install, outside any run.
            SessionEvent::BinaryInstalled { .. } => Vec::new(),
            SessionEvent::UpdateRefused { .. } => Vec::new(),
            // Grant bookkeeping outside any run.
            SessionEvent::PermissionRevoked { .. } => Vec::new(),
            // Grant bookkeeping outside any run.
            SessionEvent::PermissionRenewed { .. } => Vec::new(),
            // A lapse noticed outside any run.
            SessionEvent::PermissionGrantExpired { .. } => Vec::new(),
            // A lapsed grant removed at store open, outside any run.
            SessionEvent::PermissionGrantPruned { .. } => Vec::new(),
            // The child's own run opens the child's own spans.
            SessionEvent::SubagentSessionBound { .. } => Vec::new(),
            // Teardown bookkeeping after the run closed.
            SessionEvent::SessionScopedApprovalsCleared { .. } => Vec::new(),
            // Skill phases have no span shape here.
            SessionEvent::PhaseEntered { .. } => Vec::new(),
            // The other half of that pair.
            SessionEvent::PhaseExited { .. } => Vec::new(),
            // A refusal, not a timed operation.
            SessionEvent::SkillPermissionDenied { .. } => Vec::new(),
            // A Zirkel run. This projector opens runs from chat turns.
            SessionEvent::PerspectiveSkipped { .. } => Vec::new(),
            // The same.
            SessionEvent::PerspectiveExpansion { .. } => Vec::new(),
            // A skill's own fetch, outside the chat and tool span tree.
            SessionEvent::HttpFetch { .. } => Vec::new(),
            // A Zirkel pipeline row.
            SessionEvent::CandidateScored { .. } => Vec::new(),
            // A Zirkel pipeline row.
            SessionEvent::CandidateLlmScored { .. } => Vec::new(),
            // A Zirkel pipeline row.
            SessionEvent::CandidateKept { .. } => Vec::new(),
            // A Zirkel pipeline row.
            SessionEvent::CandidateSkipped { .. } => Vec::new(),
            // A Zirkel pipeline row.
            SessionEvent::ThemeNamed { .. } => Vec::new(),
            // A Zirkel pipeline row.
            SessionEvent::InterestsEdited { .. } => Vec::new(),
            // Context trimmed between turns, inside no span.
            SessionEvent::Compaction { .. } => Vec::new(),
            // Findings entering context, inside no span.
            SessionEvent::ExternalToolOutput { .. } => Vec::new(),
            // A signature over a chain head.
            SessionEvent::Attestation { .. } => Vec::new(),
            // A signed chain head.
            SessionEvent::ChainHead { .. } => Vec::new(),
            SessionEvent::LaneHeadRecorded { .. } => Vec::new(),
            SessionEvent::ExecInjectRefused { .. } => Vec::new(),
            SessionEvent::ExecCredentialInjected { .. } => Vec::new(),
            SessionEvent::ProxyRunRecordingArchived { .. } => Vec::new(),
            SessionEvent::SandboxEgressUnasked { .. } => Vec::new(),
            SessionEvent::ObservationSources { .. } => Vec::new(),
            // Set before the run opens.
            SessionEvent::SystemPromptSet { .. } => Vec::new(),
            SessionEvent::ChildOpened { .. } => Vec::new(),
            // Rows removed. The spans they produced are already exported.
            SessionEvent::Rewind { .. } => Vec::new(),
            // The child's own run closes the child's own span.
            SessionEvent::SubagentResult { .. } => Vec::new(),
            // No child run was opened for a refused spawn.
            SessionEvent::SubagentSpawnRefused { .. } => Vec::new(),
            SessionEvent::SessionGrantRevoked { .. } => Vec::new(),
            SessionEvent::ReadSensitivityObserved { .. } => Vec::new(),
            SessionEvent::ReadSensitivityExempted { .. } => Vec::new(),
            // Adapter delivery, after the run closed.
            SessionEvent::DeliveryConfirmed { .. } => Vec::new(),
            // The same, failing.
            SessionEvent::DeliveryFailed { .. } => Vec::new(),
            // A bridged gateway row with no run of its own.
            SessionEvent::AuditLegacy { .. } => Vec::new(),
            // Startup lifecycle.
            SessionEvent::HookRegistered { .. } => Vec::new(),
            // Adapter process lifecycle, outside any agent run.
            SessionEvent::AdapterConnect { .. } => Vec::new(),
            SessionEvent::AdapterDisconnect { .. } => Vec::new(),
            SessionEvent::AdapterRestart { .. } => Vec::new(),
            SessionEvent::AdapterRestartAbandoned { .. } => Vec::new(),
            SessionEvent::AdapterUnconfined { .. } => Vec::new(),
            // A message dropped before any run, and the operator's edits
            // to the allowlist that decides it.
            SessionEvent::InboundSenderRefused { .. } => Vec::new(),
            SessionEvent::InboundSenderAdded { .. } => Vec::new(),
            SessionEvent::InboundSenderRemoved { .. } => Vec::new(),
            // Approver allowlist edits, outside any run.
            SessionEvent::ApproverAdded { .. } => Vec::new(),
            SessionEvent::ApproverRemoved { .. } => Vec::new(),
            SessionEvent::ApprovalChatSet { .. } => Vec::new(),
            // An operator's command, refused outside any run.
            SessionEvent::OperatorCommand { .. } => Vec::new(),
            SessionEvent::AuthorityReloaded { .. } => Vec::new(),
            SessionEvent::OperatorCommandRefused { .. } => Vec::new(),
            SessionEvent::SessionLivenessUnavailable { .. } => Vec::new(),
            SessionEvent::AgentStopped { .. } => Vec::new(),
            SessionEvent::WorkspaceChanged { .. }
            | SessionEvent::WorkspaceUnobserved { .. }
            | SessionEvent::WorkspaceRestored { .. } => Vec::new(),
            // The run's span closes with the run.
            SessionEvent::TurnCancelled { .. } => Vec::new(),
            SessionEvent::TurnInterrupted { .. } => Vec::new(),
            SessionEvent::AgentResumed { .. } => Vec::new(),
            // The verdict lands on the tool result the tool span already
            // times.
            SessionEvent::HookDispatched { .. } => Vec::new(),
            // Hook lifecycle.
            SessionEvent::HookCrashed { .. } => Vec::new(),
            // A load-time registry check.
            SessionEvent::McpEntryVerified { .. } => Vec::new(),
            // A load-time registry check.
            SessionEvent::McpEntryRefused { .. } => Vec::new(),
            // What a server started with; no span to attach it to.
            SessionEvent::McpServerSandboxed { .. } => Vec::new(),
            SessionEvent::McpServerUnsandboxed { .. } => Vec::new(),
            // Server lifecycle in the proxy; no span to attach it to.
            SessionEvent::McpServerExited { .. } => Vec::new(),
            SessionEvent::McpServerRestart { .. } => Vec::new(),
            SessionEvent::McpServerRestartAbandoned { .. } => Vec::new(),
            // A credential handed to the proxy; no span to attach it to.
            SessionEvent::McpCredentialRefetched { .. } => Vec::new(),
            // One request on a server's injected route, an event on
            // the span of the call it was made for. One made with no
            // call under way has no span to attach it to.
            SessionEvent::McpCredentialInjected {
                call_id: Some(call_id),
                session_id: Some(lane),
                ..
            }
            | SessionEvent::McpInjectRefused {
                call_id: Some(call_id),
                session_id: Some(lane),
                ..
            }
            | SessionEvent::McpCallRefused {
                call_id: Some(call_id),
                session_id: Some(lane),
                ..
            } => {
                self.attach_to_call(lane, call_id, timestamp, event);
                Vec::new()
            }
            SessionEvent::McpCredentialInjected { .. } => Vec::new(),
            SessionEvent::McpInjectRefused { .. } => Vec::new(),
            SessionEvent::McpCallRefused { .. } => Vec::new(),
            // A client's own inference through the proxy; no agent
            // run to attach a span to.
            SessionEvent::ProxyRequest { .. } => Vec::new(),
            SessionEvent::ProxyResponse { .. } => Vec::new(),
            SessionEvent::ProxyRefused { .. } => Vec::new(),
            SessionEvent::ProxyToolsListed { .. } => Vec::new(),
            SessionEvent::ProxyToolCall { .. } => Vec::new(),
            SessionEvent::ProxyToolRepeated { .. } => Vec::new(),
            SessionEvent::ProxyToolRefused { .. } => Vec::new(),
            SessionEvent::ProxyTokenExchanged { .. } => Vec::new(),
            SessionEvent::ProxyRunStarted { .. } => Vec::new(),
            SessionEvent::ProxyRunTerminalChunk { .. } => Vec::new(),
            SessionEvent::ProxyRunEnded { .. } => Vec::new(),
            SessionEvent::ProxyArchiveRedacted { .. } => Vec::new(),
            SessionEvent::McpCredentialRefreshDiscarded { .. } => Vec::new(),
            SessionEvent::CredentialDestinationRefused { .. }
            | SessionEvent::CredentialDestinationGranted { .. }
            | SessionEvent::CredentialDestinationRevoked { .. }
            | SessionEvent::CredentialHandedOut { .. }
            | SessionEvent::VaultMigrated { .. } => Vec::new(),
            // A refusal; the row it replaced carries the refusal text.
            SessionEvent::LeakRefused { .. } => Vec::new(),
            // A failed model call produces no chat span; the request
            // it pairs with stays pending, as an unanswered one did.
            SessionEvent::LlmRequestFailed { .. } => Vec::new(),
            // Rides the tool result the tool span times.
            SessionEvent::EgressHookDispatched { .. } => Vec::new(),
            // Rides the tool result the tool span times.
            SessionEvent::ToolOutputRedacted { .. } => Vec::new(),
            // Memory I/O inside the tool call that wrote it.
            SessionEvent::MemoryEntryWritten { .. } => Vec::new(),
            // An archive read inside the tool call that made it.
            SessionEvent::ImportedChatRead { .. } => Vec::new(),
            // An archive search inside the tool call that made it.
            SessionEvent::ImportedChatSearched { .. } => Vec::new(),
            // The import command, which opens no run.
            SessionEvent::ImportStarted { .. } => Vec::new(),
            // The import command, which opens no run.
            SessionEvent::ImportCompleted { .. } => Vec::new(),
            // A trust-zone crossing inside the tool call that read.
            SessionEvent::CrossChannelMemoryRead { .. } => Vec::new(),
            // An MCP server's egress decision taken while a call was
            // under way at it: an event on that call's span.
            SessionEvent::SandboxEgressVerdict {
                call_id: Some(call_id),
                session_id: Some(lane),
                ..
            } => {
                self.attach_to_call(lane, call_id, timestamp, event);
                Vec::new()
            }
            // An egress decision inside the tool call it gated.
            SessionEvent::SandboxEgressVerdict { .. } => Vec::new(),
            // A mode note, with no call to time.
            SessionEvent::SandboxEgressUnsupported { .. } => Vec::new(),
            // What the gateway found at start, and a refusal on it:
            // neither is a call that ran.
            SessionEvent::ExecRuntimeAtStart { .. }
            | SessionEvent::ExecRuntimeUnavailable { .. } => Vec::new(),
        }
    }

    /// Number of in-flight run buffers. Test seam.
    pub fn in_flight_run_count(&self) -> usize {
        self.runs.len()
    }

    /// Number of subagent caller snapshots waiting for the matching
    /// child session to open its run. Test seam.
    pub fn pending_subagent_caller_count(&self) -> usize {
        self.pending_subagent_callers.len()
    }

    fn record_recent_agent_id(&mut self, session_id: &SessionId, agent_id: &str) {
        if agent_id.is_empty() {
            return;
        }
        if let Some(buf) = self.runs.get_mut(session_id) {
            buf.recent_agent_id = Some(agent_id.to_string());
        }
    }

    fn snapshot_subagent_caller(
        &mut self,
        parent_session_id: &SessionId,
        child_session_id: &str,
        identity_attributes: &[(String, String)],
    ) {
        let Some(parent_buf) = self.runs.get(parent_session_id) else {
            tracing::warn!(
                session_id = %parent_session_id,
                child_session_id,
                "OtelProjector saw a SubagentSpawned with no open parent run buffer; caller context for the child cannot be snapshotted",
            );
            return;
        };

        let caller_agent_id = identity_attributes
            .iter()
            .find(|(k, _)| k == "gen_ai.agent.id")
            .map(|(_, v)| v.clone())
            .unwrap_or_default();
        // The per-wirken-agent name (e.g. `default`, `researcher`)
        // comes from the parent's most recent agent-id-bearing
        // event so the caller block names the spawning agent,
        // not the installation-wide identity. Falls back to the
        // identity's gen_ai.agent.name when no event has carried
        // an agent_id yet (rare: the parent must at least have
        // run one LlmRequest or AssistantToolCalls before
        // SubagentSpawned can fire, but defended for safety).
        let caller_agent_name = parent_buf.recent_agent_id.clone().unwrap_or_else(|| {
            identity_attributes
                .iter()
                .find(|(k, _)| k == "gen_ai.agent.name")
                .map(|(_, v)| v.clone())
                .unwrap_or_default()
        });
        // The reference's no-blueprint rule: reuse the caller
        // appId when no separate blueprint identity exists. The
        // active identity supplies this; for a standard Entra
        // app with no blueprint, the FederatedIdentity impl
        // sources both gen_ai.agent.id and
        // microsoft.a365.agent.blueprint.id to the same appId,
        // and the snapshot stores whatever it provided.
        let caller_blueprint_id = identity_attributes
            .iter()
            .find(|(k, _)| k == "microsoft.a365.agent.blueprint.id")
            .map(|(_, v)| v.clone())
            .unwrap_or_else(|| caller_agent_id.clone());
        let caller_user_id = self
            .user_resolver
            .resolve_user(
                parent_buf.adapter_id.as_deref(),
                parent_buf.sender_id.as_deref(),
            )
            .as_str()
            .to_string();

        let snapshot = SubagentCallerContext {
            caller_agent_id,
            caller_agent_name,
            caller_blueprint_id,
            caller_user_id,
        };
        if self
            .pending_subagent_callers
            .insert(SessionId::new(child_session_id), snapshot)
            .is_some()
        {
            tracing::warn!(
                child_session_id,
                "OtelProjector replaced an existing subagent caller snapshot for the same child_session_id; the prior parent's snapshot is lost",
            );
        }
    }

    fn open_run(
        &mut self,
        session_id: &SessionId,
        timestamp: Timestamp,
        user_message: String,
        adapter_id: Option<String>,
        sender_id: Option<String>,
    ) {
        // Consume any subagent caller snapshot the parent's
        // SubagentSpawned event registered for this session id.
        // Snapshot-miss degradation: if no entry exists, this is
        // a normal single-agent run (or a subagent run whose
        // parent's SubagentSpawned was projected by a different
        // projector instance; per the single-instance assumption
        // documented on `pending_subagent_callers`, that case
        // degrades to a normal root rather than blocking).
        let caller_context = self.pending_subagent_callers.remove(session_id);

        let buf = RunBuffer {
            trace_id: TraceId::random(),
            root_span_id: SpanId::random(),
            started_at_nanos: datetime_to_unix_nanos(timestamp),
            user_message,
            adapter_id,
            sender_id,
            session_id_uuid: random_uuid_v4(),
            chat_calls: Vec::new(),
            pending_chat_requests: HashMap::new(),
            execute_tool_calls: Vec::new(),
            pending_execute_tools: HashMap::new(),
            recent_agent_id: None,
            caller_context,
        };
        if self.runs.insert(session_id.clone(), buf).is_some() {
            tracing::warn!(
                session_id = %session_id,
                "OtelProjector dropped an in-flight run buffer because a fresh UserMessage opened a new run before the prior AssistantMessage closed it",
            );
        }
    }

    fn start_chat(
        &mut self,
        session_id: &SessionId,
        timestamp: Timestamp,
        request_id: &str,
        provider: &str,
        model: &str,
    ) {
        let Some(buf) = self.runs.get_mut(session_id) else {
            tracing::warn!(
                session_id = %session_id,
                request_id,
                "OtelProjector saw an LlmRequest with no open run buffer; chat span will not be produced",
            );
            return;
        };
        let pending = PendingChat {
            span_id: SpanId::random(),
            started_at_nanos: datetime_to_unix_nanos(timestamp),
            provider: provider.to_string(),
            model: model.to_string(),
        };
        if buf
            .pending_chat_requests
            .insert(request_id.to_string(), pending)
            .is_some()
        {
            tracing::warn!(
                session_id = %session_id,
                request_id,
                "OtelProjector saw a duplicate LlmRequest for the same request_id; previous pending entry replaced",
            );
        }
    }

    fn finish_chat(
        &mut self,
        session_id: &SessionId,
        timestamp: Timestamp,
        request_id: &str,
        input_tokens: u32,
        output_tokens: u32,
    ) {
        let Some(buf) = self.runs.get_mut(session_id) else {
            tracing::warn!(
                session_id = %session_id,
                request_id,
                "OtelProjector saw an LlmResponse with no open run buffer; chat span will not be produced",
            );
            return;
        };
        let Some(pending) = buf.pending_chat_requests.remove(request_id) else {
            tracing::warn!(
                session_id = %session_id,
                request_id,
                "OtelProjector saw an LlmResponse with no matching LlmRequest; orphan response is dropped",
            );
            return;
        };
        buf.chat_calls.push(ChatCall {
            span_id: pending.span_id,
            started_at_nanos: pending.started_at_nanos,
            ended_at_nanos: datetime_to_unix_nanos(timestamp),
            provider: pending.provider,
            model: pending.model,
            input_tokens,
            output_tokens,
        });
    }

    fn start_execute_tools(
        &mut self,
        session_id: &SessionId,
        timestamp: Timestamp,
        calls: &[ToolCallRecord],
    ) {
        let Some(buf) = self.runs.get_mut(session_id) else {
            tracing::warn!(
                session_id = %session_id,
                tool_call_count = calls.len(),
                "OtelProjector saw an AssistantToolCalls with no open run buffer; execute_tool spans will not be produced",
            );
            return;
        };
        let started_at_nanos = datetime_to_unix_nanos(timestamp);
        for call in calls {
            let pending = PendingExecuteTool {
                span_id: SpanId::random(),
                started_at_nanos,
                tool_name: call.name.clone(),
                tool_arguments: call.arguments.clone(),
                events: Vec::new(),
            };
            if buf
                .pending_execute_tools
                .insert(call.id.clone(), pending)
                .is_some()
            {
                tracing::warn!(
                    session_id = %session_id,
                    call_id = %call.id,
                    "OtelProjector saw a duplicate tool call_id in AssistantToolCalls; previous pending entry replaced",
                );
            }
        }
    }

    /// Put a row the MCP proxy wrote for a call on the call's
    /// `execute_tool` span: the call `call_id` of the run open on
    /// session `lane`, while it waits for its result or after. A row
    /// whose call is in no open run is dropped with a warning.
    fn attach_to_call(
        &mut self,
        lane: &str,
        call_id: &str,
        timestamp: Timestamp,
        row: &SessionEvent,
    ) {
        let Some(event) = mcp_span_event(row, datetime_to_unix_nanos(timestamp)) else {
            return;
        };
        let Some(buf) = self.runs.get_mut(&SessionId::new(lane.to_string())) else {
            tracing::warn!(
                session_id = lane,
                call_id,
                "OtelProjector saw an MCP proxy row for a call in no open run; dropped",
            );
            return;
        };
        if let Some(pending) = buf.pending_execute_tools.get_mut(call_id) {
            pending.events.push(event);
        } else if let Some(done) = buf
            .execute_tool_calls
            .iter_mut()
            .find(|c| c.tool_call_id == call_id)
        {
            done.events.push(event);
        } else {
            tracing::warn!(
                session_id = lane,
                call_id,
                "OtelProjector saw an MCP proxy row for a call its run does not hold; dropped",
            );
        }
    }

    fn finish_execute_tool(
        &mut self,
        session_id: &SessionId,
        timestamp: Timestamp,
        call_id: &str,
        tool_name: &str,
        output: &str,
        success: bool,
    ) {
        let Some(buf) = self.runs.get_mut(session_id) else {
            tracing::warn!(
                session_id = %session_id,
                call_id,
                "OtelProjector saw a ToolResult with no open run buffer; execute_tool span will not be produced",
            );
            return;
        };
        let Some(pending) = buf.pending_execute_tools.remove(call_id) else {
            tracing::warn!(
                session_id = %session_id,
                call_id,
                tool_name,
                "OtelProjector saw a ToolResult with no matching AssistantToolCalls.call_id; orphan result dropped",
            );
            return;
        };
        buf.execute_tool_calls.push(ExecuteToolCall {
            span_id: pending.span_id,
            started_at_nanos: pending.started_at_nanos,
            ended_at_nanos: datetime_to_unix_nanos(timestamp),
            tool_name: pending.tool_name,
            tool_arguments: pending.tool_arguments,
            tool_call_id: call_id.to_string(),
            tool_result: output.to_string(),
            success,
            events: pending.events,
        });
    }

    fn close_run(
        &mut self,
        session_id: &SessionId,
        timestamp: Timestamp,
        assistant_message: &str,
        identity_attributes: &[(String, String)],
    ) -> Vec<Span> {
        let Some(buf) = self.runs.remove(session_id) else {
            tracing::warn!(
                session_id = %session_id,
                "OtelProjector saw an AssistantMessage with no open run buffer; the span is dropped because the projector has no input/output pairing to root against",
            );
            return Vec::new();
        };

        // Warn on unpaired LlmRequest entries: pending entries
        // still in the map at run close had no matching
        // LlmResponse arrive. Drop them rather than emit an
        // incomplete chat span.
        for request_id in buf.pending_chat_requests.keys() {
            tracing::warn!(
                session_id = %session_id,
                request_id = %request_id,
                "OtelProjector run closed with an unpaired LlmRequest; chat span dropped",
            );
        }
        // Same posture for unpaired AssistantToolCalls entries.
        for call_id in buf.pending_execute_tools.keys() {
            tracing::warn!(
                session_id = %session_id,
                call_id = %call_id,
                "OtelProjector run closed with an unpaired tool call; execute_tool span dropped",
            );
        }

        let ended_at_nanos = datetime_to_unix_nanos(timestamp);

        // Build children first; root closes last.
        let mut emit: Vec<Span> = buf
            .chat_calls
            .iter()
            .map(|call| self.build_chat_span(&buf, call, session_id, identity_attributes))
            .collect();
        emit.extend(
            buf.execute_tool_calls.iter().map(|call| {
                self.build_execute_tool_span(&buf, call, session_id, identity_attributes)
            }),
        );

        emit.push(self.build_output_messages_span(
            &buf,
            session_id,
            ended_at_nanos,
            assistant_message,
            identity_attributes,
        ));

        let root = self.build_root_span(
            &buf,
            session_id,
            ended_at_nanos,
            assistant_message,
            identity_attributes,
        );
        emit.push(root);
        emit
    }

    /// Map a tool name to the `tool.type` enum value Microsoft's
    /// closed enumeration expects. Mirrors the gateway's actual
    /// dispatch contract at
    /// `crates/agent/src/runtime.rs::execute_tool`: tool names
    /// prefixed `mcp_` are routed to the MCP proxy client at
    /// execution time, so the same prefix identifies them as
    /// `MCP Server` for Defender's `ExecuteToolByMCPServer`
    /// ActionType. Everything else (built-in tools, `exec`,
    /// `web_search`, `generate_image`) is dispatched by the gateway
    /// and is reported as `function` for Defender's
    /// `ExecuteToolByGateway` ActionType; `function` is the
    /// documented catch-all for runtime-executed tools.
    fn tool_type_for(tool_name: &str) -> &'static str {
        if tool_name.starts_with("mcp_") {
            "MCP Server"
        } else {
            "function"
        }
    }

    /// Run-correlation attributes carried by every span class
    /// (root, `chat`, `execute_tool`, `output_messages`, and the
    /// upcoming error and agent-to-agent branches). Returned in a
    /// fresh `Vec` the caller extends with class-specific
    /// attributes.
    ///
    /// The mandatory-on-every-span set: `microsoft.channel.name`
    /// with the per-adapter override map applied,
    /// `gen_ai.conversation.id` from the wirken session id,
    /// `microsoft.session.id` as the per-wake UUIDv4 the run
    /// allocated, plus the `FederatedIdentity`-supplied attrs
    /// (`microsoft.tenant.id`, `gen_ai.agent.id`,
    /// `gen_ai.agent.name`, `microsoft.a365.agent.blueprint.id`
    /// when the active identity provides them).
    fn run_wide_attrs(
        &self,
        buf: &RunBuffer,
        session_id: &SessionId,
        identity_attributes: &[(String, String)],
    ) -> Vec<(String, String)> {
        let mut attrs: Vec<(String, String)> = vec![
            (
                "microsoft.channel.name".to_string(),
                self.channel_name_for(buf.adapter_id.as_deref()),
            ),
            (
                "gen_ai.conversation.id".to_string(),
                session_id.as_str().to_string(),
            ),
            (
                "microsoft.session.id".to_string(),
                buf.session_id_uuid.clone(),
            ),
        ];
        attrs.extend(identity_attributes.iter().cloned());
        attrs
    }

    /// Run-wide attributes plus the IA/ET/CH-specific addressing
    /// trio (`client.address`, `server.address`, `server.port`).
    /// `invoke_agent`, `execute_tool`, and `chat` are the three
    /// span classes the verified reference marks as requiring
    /// these; `output_messages` does not.
    fn ia_et_ch_base_attrs(
        &self,
        buf: &RunBuffer,
        session_id: &SessionId,
        identity_attributes: &[(String, String)],
    ) -> Vec<(String, String)> {
        let mut attrs = self.run_wide_attrs(buf, session_id, identity_attributes);
        attrs.extend([
            ("client.address".to_string(), "0.0.0.0".to_string()),
            (
                "server.address".to_string(),
                self.config.server_address.clone(),
            ),
            (
                "server.port".to_string(),
                self.config.server_port.to_string(),
            ),
        ]);
        attrs
    }

    fn build_root_span(
        &self,
        buf: &RunBuffer,
        session_id: &SessionId,
        ended_at_nanos: u128,
        assistant_message: &str,
        identity_attributes: &[(String, String)],
    ) -> Span {
        let mut attributes = self.ia_et_ch_base_attrs(buf, session_id, identity_attributes);
        attributes.extend([
            (
                "gen_ai.operation.name".to_string(),
                "invoke_agent".to_string(),
            ),
            (
                "gen_ai.input.messages".to_string(),
                buf.user_message.clone(),
            ),
            (
                "gen_ai.output.messages".to_string(),
                assistant_message.to_string(),
            ),
            (
                "user.id".to_string(),
                self.user_resolver
                    .resolve_user(buf.adapter_id.as_deref(), buf.sender_id.as_deref())
                    .as_str()
                    .to_string(),
            ),
        ]);

        // Agent-to-agent caller block plus execution.type if this
        // run opened with a SubagentSpawned snapshot present. The
        // reference's two N/A entries
        // (microsoft.a365.caller.agent.platform.id,
        // gen_ai.caller.agent.type) are intentionally not
        // stamped; Agent 365 auto-classifies them. caller user
        // email is also omitted because wirken has no email
        // model (M*² mandatory in the reference but the projector
        // has no value to supply; absence is honest).
        if let Some(caller) = &buf.caller_context {
            attributes.extend([
                (
                    "microsoft.a365.caller.agent.id".to_string(),
                    caller.caller_agent_id.clone(),
                ),
                (
                    "microsoft.a365.caller.agent.name".to_string(),
                    caller.caller_agent_name.clone(),
                ),
                (
                    "microsoft.a365.caller.agent.blueprint.id".to_string(),
                    caller.caller_blueprint_id.clone(),
                ),
                (
                    "microsoft.a365.caller.agent.user.id".to_string(),
                    caller.caller_user_id.clone(),
                ),
                (
                    "gen_ai.execution.type".to_string(),
                    "Agent2Agent".to_string(),
                ),
            ]);
        }

        Span {
            trace_id: buf.trace_id.clone(),
            span_id: buf.root_span_id.clone(),
            parent_span_id: None,
            name: "invoke_agent".to_string(),
            kind: SpanKind::Internal,
            start_time_unix_nano: buf.started_at_nanos,
            end_time_unix_nano: ended_at_nanos,
            status: SpanStatus::Ok,
            status_message: None,
            attributes,
            events: Vec::new(),
        }
    }

    fn build_output_messages_span(
        &self,
        buf: &RunBuffer,
        session_id: &SessionId,
        ended_at_nanos: u128,
        assistant_message: &str,
        identity_attributes: &[(String, String)],
    ) -> Span {
        // output_messages is not in the IA/ET/CH set; the
        // addressing trio is omitted. The verified reference puts
        // `gen_ai.output.messages` both here AND on the
        // `invoke_agent` root; the dedicated child is additive,
        // not a relocation.
        let mut attributes = self.run_wide_attrs(buf, session_id, identity_attributes);
        attributes.extend([
            (
                "gen_ai.operation.name".to_string(),
                "output_messages".to_string(),
            ),
            (
                "gen_ai.output.messages".to_string(),
                assistant_message.to_string(),
            ),
        ]);

        Span {
            trace_id: buf.trace_id.clone(),
            span_id: SpanId::random(),
            parent_span_id: Some(buf.root_span_id.clone()),
            name: "output_messages".to_string(),
            // Instantaneous span: the moment the agent emitted its
            // final output. Wirken's chain marks this as a single
            // `AssistantMessage` row; start and end coincide.
            kind: SpanKind::Internal,
            start_time_unix_nano: ended_at_nanos,
            end_time_unix_nano: ended_at_nanos,
            status: SpanStatus::Ok,
            status_message: None,
            attributes,
            events: Vec::new(),
        }
    }

    fn build_execute_tool_span(
        &self,
        buf: &RunBuffer,
        call: &ExecuteToolCall,
        session_id: &SessionId,
        identity_attributes: &[(String, String)],
    ) -> Span {
        let mut attributes = self.ia_et_ch_base_attrs(buf, session_id, identity_attributes);
        attributes.extend([
            (
                "gen_ai.operation.name".to_string(),
                "execute_tool".to_string(),
            ),
            ("gen_ai.tool.name".to_string(), call.tool_name.clone()),
            (
                "gen_ai.tool.type".to_string(),
                Self::tool_type_for(&call.tool_name).to_string(),
            ),
            ("gen_ai.tool.call.id".to_string(), call.tool_call_id.clone()),
            (
                "gen_ai.tool.call.arguments".to_string(),
                call.tool_arguments.clone(),
            ),
            (
                "gen_ai.tool.call.result".to_string(),
                call.tool_result.clone(),
            ),
        ]);

        // Status code and message are coupled: the reference's
        // picking-values rule says the pipeline reads
        // status_message only when status is Error, and that a
        // successful span sets OK / 1 and omits the message.
        // Setting both in lockstep here prevents an Error
        // without a message (Defender's ErrorMessage field
        // empty) and a message without Error (a string the
        // consumer never reads).
        let (status, status_message) = if call.success {
            (SpanStatus::Ok, None)
        } else {
            (SpanStatus::Error, Some(call.tool_result.clone()))
        };

        Span {
            trace_id: buf.trace_id.clone(),
            span_id: call.span_id.clone(),
            parent_span_id: Some(buf.root_span_id.clone()),
            name: "execute_tool".to_string(),
            // `Internal` for execute_tool: from the agent's
            // perspective the call is in-process (built-in tool or
            // local MCP proxy), not a direct
            // outbound HTTPS call. Defender's ActionType split
            // between gateway and MCP server dispatch is carried
            // by `gen_ai.tool.type`, not span.kind.
            kind: SpanKind::Internal,
            start_time_unix_nano: call.started_at_nanos,
            end_time_unix_nano: call.ended_at_nanos,
            status,
            status_message,
            attributes,
            events: call.events.clone(),
        }
    }

    fn build_chat_span(
        &self,
        buf: &RunBuffer,
        call: &ChatCall,
        session_id: &SessionId,
        identity_attributes: &[(String, String)],
    ) -> Span {
        let mut attributes = self.ia_et_ch_base_attrs(buf, session_id, identity_attributes);
        attributes.extend([
            ("gen_ai.operation.name".to_string(), "chat".to_string()),
            ("gen_ai.request.model".to_string(), call.model.clone()),
            ("gen_ai.provider.name".to_string(), call.provider.clone()),
            (
                "gen_ai.usage.input_tokens".to_string(),
                call.input_tokens.to_string(),
            ),
            (
                "gen_ai.usage.output_tokens".to_string(),
                call.output_tokens.to_string(),
            ),
        ]);

        Span {
            trace_id: buf.trace_id.clone(),
            span_id: call.span_id.clone(),
            parent_span_id: Some(buf.root_span_id.clone()),
            // Chat spans represent an outbound LLM call; OTel
            // GenAI semconv uses `Client` kind for these.
            name: "chat".to_string(),
            kind: SpanKind::Client,
            start_time_unix_nano: call.started_at_nanos,
            end_time_unix_nano: call.ended_at_nanos,
            status: SpanStatus::Ok,
            status_message: None,
            attributes,
            events: Vec::new(),
        }
    }

    /// Resolve the `microsoft.channel.name` value for a given
    /// adapter id. The default override map renames `teams` to
    /// `msteams` so the Microsoft Teams adapter lands in Defender's
    /// built-in channel pivot; other adapters pass through their
    /// own name. Adapter-less runs (subagent recursion, CLI, cron)
    /// stamp the literal `internal` because the attribute is
    /// mandatory on every span and the value must be deterministic.
    fn channel_name_for(&self, adapter_id: Option<&str>) -> String {
        match adapter_id {
            Some(adapter) => self
                .config
                .channel_name_overrides
                .get(adapter)
                .cloned()
                .unwrap_or_else(|| adapter.to_string()),
            None => "internal".to_string(),
        }
    }
}

/// The span event for a row the MCP proxy wrote for a call: what was
/// requested of whom, and what came of it. Names and values, never a
/// credential's value.
fn mcp_span_event(row: &SessionEvent, time_unix_nano: u128) -> Option<SpanEvent> {
    let pair = |k: &str, v: &str| (k.to_string(), v.to_string());
    let (name, attributes) = match row {
        SessionEvent::McpCredentialInjected {
            server_name,
            credential,
            host,
            method,
            path,
            exchanged_for,
            ..
        } => {
            let mut attributes = vec![
                pair("wirken.mcp.server", server_name),
                pair("wirken.mcp.credential", credential),
                pair("server.address", host),
                pair("http.request.method", method),
                pair("url.path", path),
            ];
            if let Some(audience) = exchanged_for {
                attributes.push(pair("wirken.mcp.exchanged_for", audience));
            }
            ("wirken.mcp.credential_injected", attributes)
        }
        SessionEvent::McpInjectRefused {
            server_name,
            host,
            method,
            path,
            reason,
            ..
        } => (
            "wirken.mcp.inject_refused",
            vec![
                pair("wirken.mcp.server", server_name),
                pair("server.address", host),
                pair("http.request.method", method),
                pair("url.path", path),
                pair("wirken.mcp.refusal", reason.as_str()),
            ],
        ),
        SessionEvent::McpCallRefused {
            server_name,
            tool,
            reason,
            waited_ms,
            ..
        } => (
            "wirken.mcp.call_refused",
            vec![
                pair("wirken.mcp.server", server_name),
                pair("gen_ai.tool.name", tool),
                pair("wirken.mcp.refusal", reason.as_str()),
                pair("wirken.mcp.waited_ms", &waited_ms.to_string()),
            ],
        ),
        SessionEvent::SandboxEgressVerdict {
            host,
            port,
            method,
            allowed,
            reason,
            mcp_server,
            ..
        } => {
            let mut attributes = vec![
                pair("server.address", host),
                pair("server.port", &port.to_string()),
                pair("wirken.egress.allowed", &allowed.to_string()),
            ];
            if let Some(server) = mcp_server {
                attributes.insert(0, pair("wirken.mcp.server", server));
            }
            if let Some(method) = method {
                attributes.push(pair("http.request.method", method));
            }
            if let Some(reason) = reason {
                attributes.push(pair("wirken.egress.reason", &wire_label(reason)));
            }
            ("wirken.sandbox.egress_verdict", attributes)
        }
        _ => return None,
    };
    Some(SpanEvent {
        time_unix_nano,
        name: name.to_string(),
        attributes,
    })
}

/// A closed label's wire name, as its rows carry it.
fn wire_label<T: serde::Serialize>(label: &T) -> String {
    serde_json::to_value(label)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_default()
}

fn datetime_to_unix_nanos(ts: Timestamp) -> u128 {
    ts.as_nanosecond() as u128
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;
    use crate::user_resolver::{DeterministicUserResolver, UserId};

    /// A `UserResolver` that records its inputs so the projector
    /// can be asserted to forward the exact `(adapter_id, sender_id)`
    /// pair from the `SessionEvent::UserMessage` rather than
    /// placeholder values.
    struct RecordingUserResolver {
        captured: Mutex<Vec<(Option<String>, Option<String>)>>,
    }

    impl RecordingUserResolver {
        fn new() -> Self {
            Self {
                captured: Mutex::new(Vec::new()),
            }
        }
    }

    impl UserResolver for RecordingUserResolver {
        fn resolve_user(&self, adapter_id: Option<&str>, sender_id: Option<&str>) -> UserId {
            self.captured
                .lock()
                .expect("captured Mutex must not be poisoned")
                .push((adapter_id.map(String::from), sender_id.map(String::from)));
            UserId::new("00000000-0000-4000-8000-000000000000")
        }
    }

    fn at(seconds_since_epoch: i64) -> Timestamp {
        Timestamp::from_second(seconds_since_epoch).unwrap()
    }

    fn user_message(content: &str, adapter: Option<&str>) -> SessionEvent {
        SessionEvent::UserMessage {
            content: content.to_string(),
            inbound_id: None,
            adapter_id: adapter.map(str::to_string),
            sender_id: None,
        }
    }

    fn user_message_with_sender(
        content: &str,
        adapter: Option<&str>,
        sender: Option<&str>,
    ) -> SessionEvent {
        SessionEvent::UserMessage {
            content: content.to_string(),
            inbound_id: None,
            adapter_id: adapter.map(str::to_string),
            sender_id: sender.map(str::to_string),
        }
    }

    fn assistant_message(content: &str) -> SessionEvent {
        SessionEvent::AssistantMessage {
            content: content.to_string(),
            agent_id: "default".to_string(),
        }
    }

    fn llm_request(request_id: &str, provider: &str, model: &str) -> SessionEvent {
        SessionEvent::LlmRequest {
            provider: provider.to_string(),
            model: model.to_string(),
            request_id: request_id.to_string(),
            tools_hash_version: crate::session_log::ToolsHashVersion::V2,
            tools_hash: crate::session_log::HashHex::from_bytes(&[0u8; 32]),
            messages_hash: crate::session_log::HashHex::from_bytes(&[0u8; 32]),
            agent_id: "default".to_string(),
            credential_id: None,
            sender_id: None,
            request_bytes: None,
            purpose: Default::default(),
            step: None,
        }
    }

    fn llm_response(request_id: &str, input_tokens: u32, output_tokens: u32) -> SessionEvent {
        SessionEvent::LlmResponse {
            request_id: request_id.to_string(),
            finish_reason: "stop".to_string(),
            stop_reason: None,
            stop_reason_raw: None,
            input_tokens,
            output_tokens,
            cache_creation_input_tokens: 0,
            cache_read_input_tokens: 0,
            latency_ms: 1000,
            agent_id: "default".to_string(),
            credential_id: None,
            input_cost_usd_micros: None,
            output_cost_usd_micros: None,
            total_cost_usd_micros: None,
            sender_id: None,
            step: None,
            reported: None,
            estimated_cost_usd_micros: None,
            billed: None,
        }
    }

    fn assistant_tool_calls(calls: &[(&str, &str, &str)]) -> SessionEvent {
        SessionEvent::AssistantToolCalls {
            calls: calls
                .iter()
                .map(|(id, name, args)| ToolCallRecord {
                    id: (*id).to_string(),
                    name: (*name).to_string(),
                    arguments: (*args).to_string(),
                })
                .collect(),
            agent_id: "default".to_string(),
            adapter_id: None,
            sender_id: None,
            text: None,
            reasoning: None,
            step: None,
        }
    }

    fn tool_result(call_id: &str, tool_name: &str, output: &str, success: bool) -> SessionEvent {
        SessionEvent::ToolResult {
            call_id: call_id.to_string(),
            tool_name: tool_name.to_string(),
            output: output.to_string(),
            success,
            agent_id: "default".to_string(),
            adapter_id: None,
            sender_id: None,
            sandbox: None,
            allowed_by: None,
        }
    }

    fn chat_spans(spans: &[Span]) -> Vec<&Span> {
        spans.iter().filter(|s| s.name == "chat").collect()
    }

    fn execute_tool_spans(spans: &[Span]) -> Vec<&Span> {
        spans.iter().filter(|s| s.name == "execute_tool").collect()
    }

    fn output_messages_spans(spans: &[Span]) -> Vec<&Span> {
        spans
            .iter()
            .filter(|s| s.name == "output_messages")
            .collect()
    }

    fn subagent_spawned(child_session_id: &str, child_agent_id: &str) -> SessionEvent {
        SessionEvent::SubagentSpawned {
            child_session_id: child_session_id.to_string(),
            child_agent_id: child_agent_id.to_string(),
            tools_granted: Vec::new(),
            max_permission_tier: None,
        }
    }

    fn ms_identity() -> Vec<(String, String)> {
        vec![
            ("gen_ai.agent.id".to_string(), "agent-app-id".to_string()),
            (
                "gen_ai.agent.name".to_string(),
                "wirken-installation".to_string(),
            ),
            ("microsoft.tenant.id".to_string(), "tenant-uuid".to_string()),
            (
                "microsoft.a365.agent.blueprint.id".to_string(),
                "agent-app-id".to_string(),
            ),
        ]
    }

    fn root_span(spans: &[Span]) -> &Span {
        spans
            .iter()
            .find(|s| s.name == "invoke_agent")
            .expect("invoke_agent root must be present in emitted spans")
    }

    fn projector() -> OtelProjector {
        OtelProjector::new(OtelConfig::default(), Arc::new(DeterministicUserResolver))
    }

    fn projector_with_server(addr: &str, port: u16) -> OtelProjector {
        let config = OtelConfig {
            server_address: addr.to_string(),
            server_port: port,
            ..OtelConfig::default()
        };
        OtelProjector::new(config, Arc::new(DeterministicUserResolver))
    }

    fn attrs(span: &Span) -> HashMap<String, String> {
        span.attributes.iter().cloned().collect()
    }

    #[test]
    fn user_message_opens_run_and_emits_nothing() {
        let mut p = projector();
        let session = SessionId::new("sess-1");
        let spans = p.project(
            &user_message("hello", Some("telegram")),
            &session,
            at(1_700_000_000),
            &[],
        );
        assert!(spans.is_empty());
        assert_eq!(p.in_flight_run_count(), 1);
    }

    #[test]
    fn assistant_message_closes_run_and_emits_invoke_agent_root() {
        let mut p = projector();
        let session = SessionId::new("sess-1");
        p.project(
            &user_message("what is the weather", Some("slack")),
            &session,
            at(1_700_000_000),
            &[],
        );
        let spans = p.project(
            &assistant_message("sunny"),
            &session,
            at(1_700_000_010),
            &[],
        );
        // Run close emits the canonical pair: output_messages
        // child plus invoke_agent root.
        assert_eq!(spans.len(), 2);
        let span = root_span(&spans);
        assert_eq!(span.name, "invoke_agent");
        assert_eq!(span.kind, SpanKind::Internal);
        assert_eq!(span.status, SpanStatus::Ok);
        assert!(span.parent_span_id.is_none());
        assert_eq!(span.start_time_unix_nano, 1_700_000_000 * 1_000_000_000);
        assert_eq!(span.end_time_unix_nano, 1_700_000_010 * 1_000_000_000);
        assert_eq!(p.in_flight_run_count(), 0);
    }

    #[test]
    fn root_span_carries_invoke_agent_operation_name_attribute() {
        let mut p = projector();
        let session = SessionId::new("sess-1");
        p.project(&user_message("q", None), &session, at(100), &[]);
        let spans = p.project(&assistant_message("a"), &session, at(101), &[]);
        assert_eq!(
            attrs(root_span(&spans)).get("gen_ai.operation.name"),
            Some(&"invoke_agent".to_string())
        );
    }

    #[test]
    fn root_span_carries_input_and_output_message_attributes() {
        let mut p = projector();
        let session = SessionId::new("sess-1");
        p.project(&user_message("question text", None), &session, at(100), &[]);
        let spans = p.project(&assistant_message("answer text"), &session, at(101), &[]);
        let a = attrs(root_span(&spans));
        assert_eq!(
            a.get("gen_ai.input.messages"),
            Some(&"question text".to_string())
        );
        assert_eq!(
            a.get("gen_ai.output.messages"),
            Some(&"answer text".to_string())
        );
    }

    #[test]
    fn root_span_carries_client_address_placeholder_for_chat_callers() {
        let mut p = projector();
        let session = SessionId::new("sess-1");
        p.project(&user_message("q", Some("telegram")), &session, at(0), &[]);
        let spans = p.project(&assistant_message("a"), &session, at(1), &[]);
        assert_eq!(
            attrs(root_span(&spans)).get("client.address"),
            Some(&"0.0.0.0".to_string())
        );
    }

    #[test]
    fn root_span_carries_server_address_and_port_from_config_as_strings() {
        let mut p = projector_with_server("gateway.example.internal", 18790);
        let session = SessionId::new("sess-1");
        p.project(&user_message("q", None), &session, at(0), &[]);
        let spans = p.project(&assistant_message("a"), &session, at(1), &[]);
        let a = attrs(root_span(&spans));
        assert_eq!(
            a.get("server.address"),
            Some(&"gateway.example.internal".to_string())
        );
        // server.port is stamped as a string because every OTel
        // attribute value must be stringValue for Agent 365.
        assert_eq!(a.get("server.port"), Some(&"18790".to_string()));
    }

    #[test]
    fn root_span_carries_gen_ai_conversation_id_matching_session_id() {
        let mut p = projector();
        let session = SessionId::new("sess-thread-42");
        p.project(&user_message("q", None), &session, at(0), &[]);
        let spans = p.project(&assistant_message("a"), &session, at(1), &[]);
        assert_eq!(
            attrs(&spans[0]).get("gen_ai.conversation.id"),
            Some(&"sess-thread-42".to_string())
        );
    }

    #[test]
    fn root_span_carries_microsoft_session_id_in_uuid_shape() {
        let mut p = projector();
        let session = SessionId::new("sess-1");
        p.project(&user_message("q", None), &session, at(0), &[]);
        let spans = p.project(&assistant_message("a"), &session, at(1), &[]);
        let ms_session = attrs(&spans[0])
            .get("microsoft.session.id")
            .cloned()
            .expect("root must carry microsoft.session.id");
        // 8-4-4-4-12 layout, 36 chars with dashes.
        assert_eq!(ms_session.len(), 36);
        assert_eq!(&ms_session[14..15], "4", "version nibble must be 4");
    }

    #[test]
    fn microsoft_session_id_differs_across_runs_in_same_session() {
        let mut p = projector();
        let session = SessionId::new("sess-1");
        p.project(&user_message("q1", None), &session, at(0), &[]);
        let spans_a = p.project(&assistant_message("a1"), &session, at(1), &[]);
        p.project(&user_message("q2", None), &session, at(2), &[]);
        let spans_b = p.project(&assistant_message("a2"), &session, at(3), &[]);
        let id_a = attrs(&spans_a[0]).get("microsoft.session.id").cloned();
        let id_b = attrs(&spans_b[0]).get("microsoft.session.id").cloned();
        assert!(id_a.is_some());
        assert!(id_b.is_some());
        assert_ne!(
            id_a, id_b,
            "each agent wake must allocate its own microsoft.session.id"
        );
    }

    #[test]
    fn root_span_carries_user_id_via_resolver_for_chat_caller() {
        let mut p = projector();
        let session = SessionId::new("sess-1");
        p.project(
            &user_message_with_sender("q", Some("telegram"), Some("user-42")),
            &session,
            at(0),
            &[],
        );
        let spans = p.project(&assistant_message("a"), &session, at(1), &[]);
        let root = root_span(&spans);
        let user_id = attrs(root)
            .get("user.id")
            .cloned()
            .expect("root must carry user.id");
        // Deterministic resolver produces a UUIDv4-shape string.
        assert_eq!(user_id.len(), 36);
        // No wirken-namespaced fallback should remain on the root.
        assert!(
            !attrs(root).contains_key("wirken.sender.id"),
            "wirken.sender.id placeholder should not appear once user.id is wired",
        );
    }

    #[test]
    fn user_id_is_stable_per_caller_across_runs() {
        let mut p = projector();
        let session = SessionId::new("sess-1");
        p.project(
            &user_message_with_sender("q1", Some("telegram"), Some("user-42")),
            &session,
            at(0),
            &[],
        );
        let spans_a = p.project(&assistant_message("a1"), &session, at(1), &[]);
        p.project(
            &user_message_with_sender("q2", Some("telegram"), Some("user-42")),
            &session,
            at(2),
            &[],
        );
        let spans_b = p.project(&assistant_message("a2"), &session, at(3), &[]);
        let id_a = attrs(&spans_a[0]).get("user.id").cloned();
        let id_b = attrs(&spans_b[0]).get("user.id").cloned();
        assert_eq!(
            id_a, id_b,
            "same (adapter, sender) must resolve to the same user.id across runs",
        );
    }

    #[test]
    fn teams_adapter_renames_channel_to_msteams_via_default_override() {
        let mut p = projector();
        let session = SessionId::new("sess-1");
        p.project(&user_message("q", Some("teams")), &session, at(0), &[]);
        let spans = p.project(&assistant_message("a"), &session, at(1), &[]);
        assert_eq!(
            attrs(&spans[0]).get("microsoft.channel.name"),
            Some(&"msteams".to_string())
        );
    }

    #[test]
    fn non_teams_adapter_emits_literal_adapter_id_as_channel_name() {
        let mut p = projector();
        let session = SessionId::new("sess-1");
        p.project(&user_message("q", Some("discord")), &session, at(0), &[]);
        let spans = p.project(&assistant_message("a"), &session, at(1), &[]);
        assert_eq!(
            attrs(&spans[0]).get("microsoft.channel.name"),
            Some(&"discord".to_string())
        );
    }

    #[test]
    fn adapter_less_run_stamps_internal_channel_name_default() {
        let mut p = projector();
        let session = SessionId::new("sess-1");
        p.project(&user_message("q", None), &session, at(0), &[]);
        let spans = p.project(&assistant_message("a"), &session, at(1), &[]);
        assert_eq!(
            attrs(&spans[0]).get("microsoft.channel.name"),
            Some(&"internal".to_string()),
            "adapter-less runs (subagent, CLI) must carry the internal default for the mandatory channel.name attribute",
        );
    }

    #[test]
    fn identity_attributes_append_to_root_span() {
        let mut p = projector();
        let session = SessionId::new("sess-1");
        p.project(&user_message("q", None), &session, at(0), &[]);
        let identity = vec![
            ("gen_ai.agent.id".to_string(), "agent-uuid".to_string()),
            ("gen_ai.agent.name".to_string(), "wirken".to_string()),
            ("microsoft.tenant.id".to_string(), "tenant-uuid".to_string()),
            (
                "microsoft.a365.agent.blueprint.id".to_string(),
                "agent-uuid".to_string(),
            ),
        ];
        let spans = p.project(&assistant_message("a"), &session, at(1), &identity);
        let a = attrs(&spans[0]);
        assert_eq!(a.get("gen_ai.agent.id"), Some(&"agent-uuid".to_string()));
        assert_eq!(a.get("gen_ai.agent.name"), Some(&"wirken".to_string()));
        assert_eq!(
            a.get("microsoft.tenant.id"),
            Some(&"tenant-uuid".to_string())
        );
        assert_eq!(
            a.get("microsoft.a365.agent.blueprint.id"),
            Some(&"agent-uuid".to_string())
        );
    }

    #[test]
    fn assistant_message_with_no_open_run_returns_empty() {
        let mut p = projector();
        let session = SessionId::new("sess-orphan");
        let spans = p.project(&assistant_message("a"), &session, at(1), &[]);
        assert!(spans.is_empty());
        assert_eq!(p.in_flight_run_count(), 0);
    }

    #[test]
    fn user_message_overwrites_in_flight_run_for_same_session() {
        let mut p = projector();
        let session = SessionId::new("sess-1");
        p.project(&user_message("first", None), &session, at(0), &[]);
        p.project(&user_message("second", None), &session, at(1), &[]);
        assert_eq!(p.in_flight_run_count(), 1);
        let spans = p.project(&assistant_message("a"), &session, at(2), &[]);
        assert_eq!(
            attrs(root_span(&spans)).get("gen_ai.input.messages"),
            Some(&"second".to_string())
        );
    }

    #[test]
    fn trace_id_is_thirty_two_lowercase_hex_chars() {
        let id = TraceId::random();
        let hex = id.as_hex();
        assert_eq!(hex.len(), 32);
        assert!(
            hex.chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        );
    }

    #[test]
    fn span_id_is_sixteen_lowercase_hex_chars() {
        let id = SpanId::random();
        let hex = id.as_hex();
        assert_eq!(hex.len(), 16);
        assert!(
            hex.chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        );
    }

    #[test]
    fn trace_and_span_ids_are_random_across_calls() {
        let trace_a = TraceId::random();
        let trace_b = TraceId::random();
        let span_a = SpanId::random();
        let span_b = SpanId::random();
        // 16 bytes and 8 bytes are plenty of entropy to make
        // collisions astronomically unlikely.
        assert_ne!(trace_a, trace_b);
        assert_ne!(span_a, span_b);
    }

    #[test]
    fn datetime_to_unix_nanos_combines_seconds_and_subsecond_nanos() {
        let ts = Timestamp::new(1_700_000_000, 250_000_000).unwrap();
        let nanos = datetime_to_unix_nanos(ts);
        assert_eq!(nanos, 1_700_000_000 * 1_000_000_000 + 250_000_000);
    }

    #[test]
    fn root_span_omits_microsoft_identity_attrs_when_identity_returns_empty() {
        // The three Microsoft-namespaced identity attributes
        // Agent 365 enforces (`microsoft.tenant.id`, `gen_ai.agent.id`,
        // `gen_ai.agent.name`, `microsoft.a365.agent.blueprint.id`)
        // ride in via `FederatedIdentity::span_attributes`. The
        // projector must not synthesize them; against a Jaeger or
        // Keycloak target where the identity returns no Microsoft
        // attrs, the root span legitimately omits them.
        let mut p = projector();
        let session = SessionId::new("sess-1");
        p.project(&user_message("q", Some("telegram")), &session, at(0), &[]);
        let spans = p.project(&assistant_message("a"), &session, at(1), &[]);
        let a = attrs(&spans[0]);
        assert!(!a.contains_key("microsoft.tenant.id"));
        assert!(!a.contains_key("gen_ai.agent.id"));
        assert!(!a.contains_key("gen_ai.agent.name"));
        assert!(!a.contains_key("microsoft.a365.agent.blueprint.id"));
    }

    #[test]
    fn resolver_receives_exact_adapter_and_sender_from_user_message_event() {
        let recorder = Arc::new(RecordingUserResolver::new());
        let mut p = OtelProjector::new(OtelConfig::default(), recorder.clone());
        let session = SessionId::new("sess-1");
        p.project(
            &user_message_with_sender("q", Some("telegram"), Some("user-42")),
            &session,
            at(0),
            &[],
        );
        p.project(&assistant_message("a"), &session, at(1), &[]);
        let captured = recorder
            .captured
            .lock()
            .expect("captured Mutex must not be poisoned");
        assert_eq!(captured.len(), 1, "resolver must be called once per run");
        assert_eq!(
            captured[0],
            (Some("telegram".to_string()), Some("user-42".to_string())),
            "resolver must be called with the exact (adapter_id, sender_id) the SessionEvent::UserMessage carried, not placeholders",
        );
    }

    #[test]
    fn paired_llm_request_and_response_produce_one_chat_span_parented_to_root() {
        let mut p = projector();
        let session = SessionId::new("sess-1");
        p.project(&user_message("q", Some("slack")), &session, at(0), &[]);
        p.project(
            &llm_request("req-1", "anthropic", "sonnet"),
            &session,
            at(1),
            &[],
        );
        p.project(&llm_response("req-1", 100, 50), &session, at(2), &[]);
        let spans = p.project(&assistant_message("a"), &session, at(3), &[]);

        // chat child + output_messages child + invoke_agent root.
        assert_eq!(spans.len(), 3);
        let chats = chat_spans(&spans);
        assert_eq!(chats.len(), 1);
        let chat = chats[0];
        let root = root_span(&spans);

        assert_eq!(chat.kind, SpanKind::Client);
        assert_eq!(chat.parent_span_id.as_ref(), Some(&root.span_id));
        assert_eq!(chat.trace_id, root.trace_id);
        assert_eq!(chat.start_time_unix_nano, 1_000_000_000);
        assert_eq!(chat.end_time_unix_nano, 2_000_000_000);
    }

    #[test]
    fn chat_span_carries_gen_ai_operation_name_chat() {
        let mut p = projector();
        let session = SessionId::new("sess-1");
        p.project(&user_message("q", None), &session, at(0), &[]);
        p.project(
            &llm_request("req-1", "ollama", "llama3.2"),
            &session,
            at(1),
            &[],
        );
        p.project(&llm_response("req-1", 0, 0), &session, at(2), &[]);
        let spans = p.project(&assistant_message("a"), &session, at(3), &[]);
        assert_eq!(
            attrs(chat_spans(&spans)[0]).get("gen_ai.operation.name"),
            Some(&"chat".to_string())
        );
    }

    #[test]
    fn chat_span_carries_model_and_provider_from_llm_request() {
        let mut p = projector();
        let session = SessionId::new("sess-1");
        p.project(&user_message("q", None), &session, at(0), &[]);
        p.project(
            &llm_request("req-1", "anthropic", "model-a"),
            &session,
            at(1),
            &[],
        );
        p.project(&llm_response("req-1", 0, 0), &session, at(2), &[]);
        let spans = p.project(&assistant_message("a"), &session, at(3), &[]);
        let a = attrs(chat_spans(&spans)[0]);
        assert_eq!(a.get("gen_ai.request.model"), Some(&"model-a".to_string()));
        assert_eq!(
            a.get("gen_ai.provider.name"),
            Some(&"anthropic".to_string())
        );
    }

    #[test]
    fn chat_span_emits_token_counts_as_stringified_integers() {
        let mut p = projector();
        let session = SessionId::new("sess-1");
        p.project(&user_message("q", None), &session, at(0), &[]);
        p.project(
            &llm_request("req-1", "anthropic", "sonnet"),
            &session,
            at(1),
            &[],
        );
        p.project(&llm_response("req-1", 1234, 567), &session, at(2), &[]);
        let spans = p.project(&assistant_message("a"), &session, at(3), &[]);
        let a = attrs(chat_spans(&spans)[0]);
        // Token counts are integers in SessionEvent but must
        // serialize as stringValue for Agent 365.
        assert_eq!(
            a.get("gen_ai.usage.input_tokens"),
            Some(&"1234".to_string())
        );
        assert_eq!(
            a.get("gen_ai.usage.output_tokens"),
            Some(&"567".to_string())
        );
    }

    #[test]
    fn chat_span_inherits_run_wide_attrs_from_root() {
        let mut p = projector_with_server("gateway.example.internal", 18790);
        let session = SessionId::new("sess-thread-42");
        p.project(&user_message("q", Some("teams")), &session, at(0), &[]);
        p.project(
            &llm_request("req-1", "anthropic", "sonnet"),
            &session,
            at(1),
            &[],
        );
        p.project(&llm_response("req-1", 1, 1), &session, at(2), &[]);
        let spans = p.project(&assistant_message("a"), &session, at(3), &[]);
        let chat_attrs = attrs(chat_spans(&spans)[0]);

        assert_eq!(
            chat_attrs.get("client.address"),
            Some(&"0.0.0.0".to_string())
        );
        assert_eq!(
            chat_attrs.get("server.address"),
            Some(&"gateway.example.internal".to_string())
        );
        assert_eq!(chat_attrs.get("server.port"), Some(&"18790".to_string()));
        assert_eq!(
            chat_attrs.get("microsoft.channel.name"),
            Some(&"msteams".to_string())
        );
        assert_eq!(
            chat_attrs.get("gen_ai.conversation.id"),
            Some(&"sess-thread-42".to_string())
        );
        let root_attrs = attrs(root_span(&spans));
        assert_eq!(
            chat_attrs.get("microsoft.session.id"),
            root_attrs.get("microsoft.session.id"),
            "chat must share the run's microsoft.session.id with the root",
        );
    }

    #[test]
    fn chat_span_omits_root_only_attributes() {
        // Root-only attributes (gen_ai.input.messages,
        // gen_ai.output.messages, user.id) must not appear on chat
        // child spans. user.id specifically is mandatory on root
        // only; placing it on every span would multiply Defender
        // pivot results and confuse cross-span correlation.
        let mut p = projector();
        let session = SessionId::new("sess-1");
        p.project(
            &user_message_with_sender("q", Some("telegram"), Some("user-42")),
            &session,
            at(0),
            &[],
        );
        p.project(
            &llm_request("req-1", "anthropic", "sonnet"),
            &session,
            at(1),
            &[],
        );
        p.project(&llm_response("req-1", 1, 1), &session, at(2), &[]);
        let spans = p.project(&assistant_message("a"), &session, at(3), &[]);
        let chat_attrs = attrs(chat_spans(&spans)[0]);
        assert!(!chat_attrs.contains_key("gen_ai.input.messages"));
        assert!(!chat_attrs.contains_key("gen_ai.output.messages"));
        assert!(!chat_attrs.contains_key("user.id"));
    }

    #[test]
    fn multiple_paired_llm_calls_produce_distinct_chat_spans_under_one_root() {
        let mut p = projector();
        let session = SessionId::new("sess-1");
        p.project(&user_message("q", None), &session, at(0), &[]);
        p.project(
            &llm_request("req-1", "anthropic", "sonnet"),
            &session,
            at(1),
            &[],
        );
        p.project(&llm_response("req-1", 10, 5), &session, at(2), &[]);
        p.project(
            &llm_request("req-2", "anthropic", "sonnet"),
            &session,
            at(3),
            &[],
        );
        p.project(&llm_response("req-2", 20, 10), &session, at(4), &[]);
        let spans = p.project(&assistant_message("a"), &session, at(5), &[]);

        let chats = chat_spans(&spans);
        assert_eq!(chats.len(), 2);
        assert_ne!(
            chats[0].span_id, chats[1].span_id,
            "each chat call mints a distinct span_id",
        );
        let root = root_span(&spans);
        assert_eq!(chats[0].trace_id, root.trace_id);
        assert_eq!(chats[1].trace_id, root.trace_id);
        assert_eq!(chats[0].parent_span_id.as_ref(), Some(&root.span_id));
        assert_eq!(chats[1].parent_span_id.as_ref(), Some(&root.span_id));
    }

    #[test]
    fn orphan_llm_response_with_no_matching_request_is_dropped() {
        let mut p = projector();
        let session = SessionId::new("sess-1");
        p.project(&user_message("q", None), &session, at(0), &[]);
        p.project(&llm_response("req-unknown", 1, 1), &session, at(1), &[]);
        let spans = p.project(&assistant_message("a"), &session, at(2), &[]);
        assert!(chat_spans(&spans).is_empty());
    }

    #[test]
    fn unpaired_llm_request_at_run_close_is_dropped() {
        let mut p = projector();
        let session = SessionId::new("sess-1");
        p.project(&user_message("q", None), &session, at(0), &[]);
        p.project(
            &llm_request("req-orphan", "anthropic", "sonnet"),
            &session,
            at(1),
            &[],
        );
        let spans = p.project(&assistant_message("a"), &session, at(2), &[]);
        // No chat span is produced for a request that never
        // paired with a response. The output_messages child and
        // the invoke_agent root still emit unconditionally.
        assert!(chat_spans(&spans).is_empty());
        assert_eq!(spans.len(), 2);
    }

    fn mcp_injected(call: Option<(&str, &str)>, path: &str) -> SessionEvent {
        SessionEvent::McpCredentialInjected {
            server_name: "github".into(),
            agent_id: "default".into(),
            credential: "github-token".into(),
            host: "api.github.com".into(),
            method: "GET".into(),
            path: path.into(),
            exchanged_for: None,
            call_id: call.map(|c| c.0.to_string()),
            session_id: call.map(|c| c.1.to_string()),
        }
    }

    /// The rows the MCP proxy writes on its own lane for a call are
    /// events on that call's `execute_tool` span, found by the call's
    /// id and lane: each lane's span gets its own call's rows and none
    /// of the other's, a row written after the result still lands, and
    /// a row with no call under way lands nowhere.
    #[test]
    fn mcp_proxy_rows_are_events_on_the_execute_tool_span_of_their_call() {
        let mut p = projector();
        let mcp = SessionId::new("gateway-mcp");
        let (a, b) = (
            SessionId::new("telegram:alice"),
            SessionId::new("proxy-client:bob"),
        );
        for (lane, call) in [(&a, "call-1"), (&b, "call-1")] {
            p.project(&user_message("q", None), lane, at(0), &[]);
            p.project(
                &assistant_tool_calls(&[(call, "mcp_github_get_me", "{}")]),
                lane,
                at(1),
                &[],
            );
        }
        // Both lanes' calls share an id; the lane tells them apart.
        p.project(
            &mcp_injected(Some(("call-1", "telegram:alice")), "/a"),
            &mcp,
            at(2),
            &[],
        );
        p.project(
            &mcp_injected(Some(("call-1", "proxy-client:bob")), "/b"),
            &mcp,
            at(2),
            &[],
        );
        p.project(
            &SessionEvent::McpInjectRefused {
                server_name: "github".into(),
                agent_id: "default".into(),
                host: "api.github.com".into(),
                method: "DELETE".into(),
                path: "/a".into(),
                reason: crate::McpInjectRefusal::MethodNotAllowed,
                call_id: Some("call-1".into()),
                session_id: Some("telegram:alice".into()),
            },
            &mcp,
            at(3),
            &[],
        );
        p.project(&mcp_injected(None, "/between-calls"), &mcp, at(3), &[]);
        p.project(
            &tool_result("call-1", "mcp_github_get_me", "ok", true),
            &a,
            at(4),
            &[],
        );
        p.project(
            &SessionEvent::SandboxEgressVerdict {
                host: "api.github.com".into(),
                port: 443,
                method: Some("CONNECT".into()),
                allowed: false,
                reason: Some(crate::SandboxEgressDenyReason::NotAllowed),
                mode: crate::SandboxEgressModeLabel::Allowlist,
                sensitivity_basis: Vec::new(),
                escalated: false,
                agent_id: "default".into(),
                channel: None,
                adapter_id: None,
                sender_id: None,
                mcp_server: Some("github".into()),
                call_id: Some("call-1".into()),
                session_id: Some("telegram:alice".into()),
            },
            &mcp,
            at(5),
            &[],
        );
        // A call in no open run: dropped, not put on another run.
        p.project(
            &mcp_injected(Some(("call-9", "nowhere")), "/x"),
            &mcp,
            at(5),
            &[],
        );
        let spans_a = p.project(&assistant_message("done"), &a, at(6), &[]);
        p.project(
            &tool_result("call-1", "mcp_github_get_me", "ok", true),
            &b,
            at(4),
            &[],
        );
        let spans_b = p.project(&assistant_message("done"), &b, at(6), &[]);

        let events = |spans: &[Span]| -> Vec<(String, String)> {
            let tool = execute_tool_spans(spans);
            assert_eq!(tool.len(), 1);
            tool[0]
                .events
                .iter()
                .map(|e| {
                    let path = e
                        .attributes
                        .iter()
                        .find(|(k, _)| k == "url.path" || k == "wirken.egress.reason")
                        .map(|(_, v)| v.clone())
                        .unwrap_or_default();
                    (e.name.clone(), path)
                })
                .collect()
        };
        assert_eq!(
            events(&spans_a),
            [
                ("wirken.mcp.credential_injected".into(), "/a".into()),
                ("wirken.mcp.inject_refused".into(), "/a".into()),
                ("wirken.sandbox.egress_verdict".into(), "not_allowed".into()),
            ]
        );
        assert_eq!(
            events(&spans_b),
            [(
                "wirken.mcp.credential_injected".to_string(),
                "/b".to_string()
            )]
        );
        let tool_a = execute_tool_spans(&spans_a)[0];
        assert_eq!(
            tool_a.events[0].time_unix_nano,
            datetime_to_unix_nanos(at(2))
        );
        // No other span carries an event.
        assert!(
            spans_a
                .iter()
                .chain(&spans_b)
                .filter(|s| s.name != "execute_tool")
                .all(|s| s.events.is_empty())
        );
    }

    #[test]
    fn paired_tool_call_and_result_produce_one_execute_tool_span_parented_to_root() {
        let mut p = projector();
        let session = SessionId::new("sess-1");
        p.project(&user_message("q", Some("slack")), &session, at(0), &[]);
        p.project(
            &assistant_tool_calls(&[("call-1", "web_search", "{\"q\":\"hi\"}")]),
            &session,
            at(1),
            &[],
        );
        p.project(
            &tool_result("call-1", "web_search", "result body", true),
            &session,
            at(2),
            &[],
        );
        let spans = p.project(&assistant_message("a"), &session, at(3), &[]);
        let tools = execute_tool_spans(&spans);
        assert_eq!(tools.len(), 1);
        let tool = tools[0];
        let root = root_span(&spans);
        assert_eq!(tool.kind, SpanKind::Internal);
        assert_eq!(tool.parent_span_id.as_ref(), Some(&root.span_id));
        assert_eq!(tool.trace_id, root.trace_id);
        assert_eq!(tool.start_time_unix_nano, 1_000_000_000);
        assert_eq!(tool.end_time_unix_nano, 2_000_000_000);
    }

    #[test]
    fn execute_tool_span_carries_tool_name_call_id_arguments_and_result() {
        let mut p = projector();
        let session = SessionId::new("sess-1");
        p.project(&user_message("q", None), &session, at(0), &[]);
        p.project(
            &assistant_tool_calls(&[("call-xyz", "web_search", "{\"q\":\"hi\"}")]),
            &session,
            at(1),
            &[],
        );
        p.project(
            &tool_result("call-xyz", "web_search", "ok body", true),
            &session,
            at(2),
            &[],
        );
        let spans = p.project(&assistant_message("a"), &session, at(3), &[]);
        let a = attrs(execute_tool_spans(&spans)[0]);
        assert_eq!(a.get("gen_ai.tool.name"), Some(&"web_search".to_string()));
        assert_eq!(a.get("gen_ai.tool.call.id"), Some(&"call-xyz".to_string()));
        assert_eq!(
            a.get("gen_ai.tool.call.arguments"),
            Some(&"{\"q\":\"hi\"}".to_string())
        );
        assert_eq!(
            a.get("gen_ai.tool.call.result"),
            Some(&"ok body".to_string())
        );
    }

    #[test]
    fn execute_tool_span_carries_gen_ai_operation_name_execute_tool() {
        let mut p = projector();
        let session = SessionId::new("sess-1");
        p.project(&user_message("q", None), &session, at(0), &[]);
        p.project(
            &assistant_tool_calls(&[("call-1", "web_search", "{}")]),
            &session,
            at(1),
            &[],
        );
        p.project(
            &tool_result("call-1", "web_search", "ok", true),
            &session,
            at(2),
            &[],
        );
        let spans = p.project(&assistant_message("a"), &session, at(3), &[]);
        assert_eq!(
            attrs(execute_tool_spans(&spans)[0]).get("gen_ai.operation.name"),
            Some(&"execute_tool".to_string())
        );
    }

    #[test]
    fn execute_tool_span_marks_function_tool_type_for_non_mcp_prefix() {
        let mut p = projector();
        let session = SessionId::new("sess-1");
        p.project(&user_message("q", None), &session, at(0), &[]);
        p.project(
            &assistant_tool_calls(&[("call-1", "web_search", "{}")]),
            &session,
            at(1),
            &[],
        );
        p.project(
            &tool_result("call-1", "web_search", "ok", true),
            &session,
            at(2),
            &[],
        );
        let spans = p.project(&assistant_message("a"), &session, at(3), &[]);
        assert_eq!(
            attrs(execute_tool_spans(&spans)[0]).get("gen_ai.tool.type"),
            Some(&"function".to_string()),
            "non-mcp_ prefixed names dispatch in-process at the gateway; Defender derives ExecuteToolByGateway from tool.type=function",
        );
    }

    #[test]
    fn execute_tool_span_marks_mcp_server_tool_type_for_mcp_prefix() {
        let mut p = projector();
        let session = SessionId::new("sess-1");
        p.project(&user_message("q", None), &session, at(0), &[]);
        p.project(
            &assistant_tool_calls(&[("call-1", "mcp_github_create_issue", "{}")]),
            &session,
            at(1),
            &[],
        );
        p.project(
            &tool_result("call-1", "mcp_github_create_issue", "ok", true),
            &session,
            at(2),
            &[],
        );
        let spans = p.project(&assistant_message("a"), &session, at(3), &[]);
        assert_eq!(
            attrs(execute_tool_spans(&spans)[0]).get("gen_ai.tool.type"),
            Some(&"MCP Server".to_string()),
            "mcp_ prefixed names are routed to the MCP proxy at agent/src/runtime.rs::execute_tool; Defender derives ExecuteToolByMCPServer from tool.type=MCP Server",
        );
    }

    #[test]
    fn execute_tool_span_couples_error_status_with_failure_output_as_status_message() {
        let mut p = projector();
        let session = SessionId::new("sess-1");
        p.project(&user_message("q", None), &session, at(0), &[]);
        p.project(
            &assistant_tool_calls(&[("call-1", "web_search", "{}")]),
            &session,
            at(1),
            &[],
        );
        p.project(
            &tool_result("call-1", "web_search", "boom: rate limited", false),
            &session,
            at(2),
            &[],
        );
        let spans = p.project(&assistant_message("a"), &session, at(3), &[]);
        let failed = execute_tool_spans(&spans)[0];
        assert_eq!(failed.status, SpanStatus::Error);
        // The reference pairs span.Status.Code with span.Status.Message,
        // and Agent 365 only reads the message when status is Error.
        // Setting both in lockstep keeps Defender's ErrorMessage field
        // populated for every failed run.
        assert_eq!(failed.status_message.as_deref(), Some("boom: rate limited"));
    }

    #[test]
    fn execute_tool_span_couples_ok_status_with_no_status_message() {
        let mut p = projector();
        let session = SessionId::new("sess-1");
        p.project(&user_message("q", None), &session, at(0), &[]);
        p.project(
            &assistant_tool_calls(&[("call-1", "web_search", "{}")]),
            &session,
            at(1),
            &[],
        );
        p.project(
            &tool_result("call-1", "web_search", "ok body", true),
            &session,
            at(2),
            &[],
        );
        let spans = p.project(&assistant_message("a"), &session, at(3), &[]);
        let succeeded = execute_tool_spans(&spans)[0];
        assert_eq!(succeeded.status, SpanStatus::Ok);
        // Per the picking-values rule, a non-error span omits the
        // message; populating it would be bytes Agent 365 never
        // reads.
        assert_eq!(succeeded.status_message, None);
    }

    #[test]
    fn permission_denied_via_synthetic_tool_result_lands_as_execute_tool_error() {
        // wirken's denial paths in agent/src/runtime.rs::execute_tool
        // synthesize Ok(ToolResult { success: false, output: <reason> })
        // and the caller writes SessionEvent::ToolResult with
        // success=false to the chain. From the projector's view a
        // denied call is identical in shape to an executed-and-failed
        // call: the execute_tool span carries the denial reason in
        // status_message.
        let mut p = projector();
        let session = SessionId::new("sess-1");
        p.project(&user_message("q", None), &session, at(0), &[]);
        p.project(
            &assistant_tool_calls(&[("call-1", "exec", "{\"cmd\":\"rm -rf /\"}")]),
            &session,
            at(1),
            &[],
        );
        p.project(
            &tool_result(
                "call-1",
                "exec",
                "denied by tier gate: action requires Tier 3 approval",
                false,
            ),
            &session,
            at(2),
            &[],
        );
        let spans = p.project(&assistant_message("a"), &session, at(3), &[]);
        let denied = execute_tool_spans(&spans)[0];
        assert_eq!(denied.status, SpanStatus::Error);
        assert_eq!(
            denied.status_message.as_deref(),
            Some("denied by tier gate: action requires Tier 3 approval"),
        );
    }

    #[test]
    fn non_execute_tool_spans_carry_ok_status_and_no_status_message() {
        let mut p = projector();
        let session = SessionId::new("sess-1");
        p.project(&user_message("q", None), &session, at(0), &[]);
        p.project(
            &llm_request("req-1", "anthropic", "sonnet"),
            &session,
            at(1),
            &[],
        );
        p.project(&llm_response("req-1", 1, 1), &session, at(2), &[]);
        let spans = p.project(&assistant_message("a"), &session, at(3), &[]);
        // Root, chat, and output_messages spans must all be Ok with
        // no message; only execute_tool ever carries an error state
        // in the current projector.
        let root = root_span(&spans);
        assert_eq!(root.status, SpanStatus::Ok);
        assert_eq!(root.status_message, None);
        let chat = chat_spans(&spans)[0];
        assert_eq!(chat.status, SpanStatus::Ok);
        assert_eq!(chat.status_message, None);
        let om = output_messages_spans(&spans)[0];
        assert_eq!(om.status, SpanStatus::Ok);
        assert_eq!(om.status_message, None);
    }

    #[test]
    fn multiple_tool_calls_in_one_assistant_batch_produce_distinct_execute_tool_spans() {
        let mut p = projector();
        let session = SessionId::new("sess-1");
        p.project(&user_message("q", None), &session, at(0), &[]);
        p.project(
            &assistant_tool_calls(&[
                ("call-1", "web_search", "{\"q\":\"a\"}"),
                ("call-2", "workspace_files", "{\"path\":\"x\"}"),
            ]),
            &session,
            at(1),
            &[],
        );
        p.project(
            &tool_result("call-1", "web_search", "r1", true),
            &session,
            at(2),
            &[],
        );
        p.project(
            &tool_result("call-2", "workspace_files", "r2", true),
            &session,
            at(3),
            &[],
        );
        let spans = p.project(&assistant_message("a"), &session, at(4), &[]);
        let tools = execute_tool_spans(&spans);
        assert_eq!(tools.len(), 2);
        assert_ne!(tools[0].span_id, tools[1].span_id);
        let root = root_span(&spans);
        assert_eq!(tools[0].parent_span_id.as_ref(), Some(&root.span_id));
        assert_eq!(tools[1].parent_span_id.as_ref(), Some(&root.span_id));
        // tool.name comes from the AssistantToolCalls record, not
        // from the ToolResult, so each tool span carries the
        // distinct call's name.
        let a0 = attrs(tools[0]);
        let a1 = attrs(tools[1]);
        let names: Vec<&str> = [a0.get("gen_ai.tool.name"), a1.get("gen_ai.tool.name")]
            .iter()
            .filter_map(|o| o.map(String::as_str))
            .collect();
        assert!(names.contains(&"web_search"));
        assert!(names.contains(&"workspace_files"));
    }

    #[test]
    fn orphan_tool_result_with_no_matching_assistant_call_is_dropped() {
        let mut p = projector();
        let session = SessionId::new("sess-1");
        p.project(&user_message("q", None), &session, at(0), &[]);
        p.project(
            &tool_result("call-unknown", "web_search", "result", true),
            &session,
            at(1),
            &[],
        );
        let spans = p.project(&assistant_message("a"), &session, at(2), &[]);
        assert!(execute_tool_spans(&spans).is_empty());
    }

    #[test]
    fn unpaired_tool_call_at_run_close_is_dropped() {
        let mut p = projector();
        let session = SessionId::new("sess-1");
        p.project(&user_message("q", None), &session, at(0), &[]);
        p.project(
            &assistant_tool_calls(&[("call-orphan", "web_search", "{}")]),
            &session,
            at(1),
            &[],
        );
        let spans = p.project(&assistant_message("a"), &session, at(2), &[]);
        assert!(execute_tool_spans(&spans).is_empty());
        // No execute_tool span emitted for the unpaired call; the
        // output_messages child and invoke_agent root still emit.
        assert_eq!(spans.len(), 2);
    }

    #[test]
    fn execute_tool_span_inherits_run_wide_attrs_from_root() {
        let mut p = projector_with_server("gateway.internal", 18790);
        let session = SessionId::new("sess-thread-7");
        p.project(&user_message("q", Some("teams")), &session, at(0), &[]);
        p.project(
            &assistant_tool_calls(&[("call-1", "web_search", "{}")]),
            &session,
            at(1),
            &[],
        );
        p.project(
            &tool_result("call-1", "web_search", "ok", true),
            &session,
            at(2),
            &[],
        );
        let spans = p.project(&assistant_message("a"), &session, at(3), &[]);
        let tool_attrs = attrs(execute_tool_spans(&spans)[0]);
        let root_attrs = attrs(root_span(&spans));
        assert_eq!(
            tool_attrs.get("microsoft.channel.name"),
            Some(&"msteams".to_string())
        );
        assert_eq!(
            tool_attrs.get("server.address"),
            Some(&"gateway.internal".to_string())
        );
        assert_eq!(tool_attrs.get("server.port"), Some(&"18790".to_string()));
        assert_eq!(
            tool_attrs.get("gen_ai.conversation.id"),
            Some(&"sess-thread-7".to_string())
        );
        assert_eq!(
            tool_attrs.get("microsoft.session.id"),
            root_attrs.get("microsoft.session.id"),
        );
    }

    #[test]
    fn run_close_emits_output_messages_child_parented_to_root() {
        let mut p = projector();
        let session = SessionId::new("sess-1");
        p.project(&user_message("q", None), &session, at(0), &[]);
        let spans = p.project(&assistant_message("final answer"), &session, at(1), &[]);
        let oms = output_messages_spans(&spans);
        assert_eq!(oms.len(), 1);
        let om = oms[0];
        let root = root_span(&spans);
        assert_eq!(om.parent_span_id.as_ref(), Some(&root.span_id));
        assert_eq!(om.trace_id, root.trace_id);
        assert_eq!(om.kind, SpanKind::Internal);
        assert_eq!(om.status, SpanStatus::Ok);
        // Instantaneous span: start equals end at the
        // AssistantMessage moment.
        assert_eq!(om.start_time_unix_nano, 1_000_000_000);
        assert_eq!(om.end_time_unix_nano, 1_000_000_000);
    }

    #[test]
    fn output_messages_span_carries_gen_ai_operation_name_output_messages() {
        let mut p = projector();
        let session = SessionId::new("sess-1");
        p.project(&user_message("q", None), &session, at(0), &[]);
        let spans = p.project(&assistant_message("a"), &session, at(1), &[]);
        assert_eq!(
            attrs(output_messages_spans(&spans)[0]).get("gen_ai.operation.name"),
            Some(&"output_messages".to_string())
        );
    }

    #[test]
    fn output_messages_span_carries_gen_ai_output_messages_attribute() {
        let mut p = projector();
        let session = SessionId::new("sess-1");
        p.project(&user_message("q", None), &session, at(0), &[]);
        let spans = p.project(
            &assistant_message("final answer body"),
            &session,
            at(1),
            &[],
        );
        assert_eq!(
            attrs(output_messages_spans(&spans)[0]).get("gen_ai.output.messages"),
            Some(&"final answer body".to_string())
        );
    }

    #[test]
    fn output_messages_span_inherits_run_wide_attrs() {
        let mut p = projector_with_server("gateway.example.internal", 18790);
        let session = SessionId::new("sess-thread-99");
        let identity = vec![
            ("gen_ai.agent.id".to_string(), "agent-uuid".to_string()),
            ("microsoft.tenant.id".to_string(), "tenant-uuid".to_string()),
        ];
        p.project(
            &user_message("q", Some("teams")),
            &session,
            at(0),
            &identity,
        );
        let spans = p.project(&assistant_message("a"), &session, at(1), &identity);
        let om_attrs = attrs(output_messages_spans(&spans)[0]);
        assert_eq!(
            om_attrs.get("microsoft.channel.name"),
            Some(&"msteams".to_string())
        );
        assert_eq!(
            om_attrs.get("gen_ai.conversation.id"),
            Some(&"sess-thread-99".to_string())
        );
        assert!(om_attrs.contains_key("microsoft.session.id"));
        assert_eq!(
            om_attrs.get("gen_ai.agent.id"),
            Some(&"agent-uuid".to_string())
        );
        assert_eq!(
            om_attrs.get("microsoft.tenant.id"),
            Some(&"tenant-uuid".to_string())
        );
    }

    #[test]
    fn output_messages_span_omits_ia_et_ch_addressing_trio() {
        // output_messages is not in the IA/ET/CH set per the
        // verified reference; the addressing trio
        // (client.address, server.address, server.port) belongs
        // on the root, chat, and execute_tool spans only.
        let mut p = projector_with_server("gateway.example", 18790);
        let session = SessionId::new("sess-1");
        p.project(&user_message("q", Some("telegram")), &session, at(0), &[]);
        let spans = p.project(&assistant_message("a"), &session, at(1), &[]);
        let om_attrs = attrs(output_messages_spans(&spans)[0]);
        assert!(
            !om_attrs.contains_key("client.address"),
            "output_messages is outside the IA/ET/CH set; client.address must not be stamped",
        );
        assert!(!om_attrs.contains_key("server.address"));
        assert!(!om_attrs.contains_key("server.port"));
    }

    #[test]
    fn output_messages_span_omits_root_only_attributes() {
        // user.id is mandatory on invoke_agent only; the
        // input.messages attribute is also root-only (the output
        // message lives on both root and output_messages per the
        // verified reference, but the input lives only on root).
        let mut p = projector();
        let session = SessionId::new("sess-1");
        p.project(
            &user_message_with_sender("q", Some("telegram"), Some("user-42")),
            &session,
            at(0),
            &[],
        );
        let spans = p.project(&assistant_message("a"), &session, at(1), &[]);
        let om_attrs = attrs(output_messages_spans(&spans)[0]);
        assert!(!om_attrs.contains_key("user.id"));
        assert!(!om_attrs.contains_key("gen_ai.input.messages"));
    }

    #[test]
    fn root_keeps_gen_ai_output_messages_alongside_output_messages_child() {
        // The verified OTel GenAI semconv reference treats
        // gen_ai.output.messages as mandatory on invoke_agent and
        // present on output_messages. The dedicated child is
        // additive to the root attribute, not a relocation.
        let mut p = projector();
        let session = SessionId::new("sess-1");
        p.project(&user_message("q", None), &session, at(0), &[]);
        let spans = p.project(&assistant_message("final answer"), &session, at(1), &[]);
        let root_attrs = attrs(root_span(&spans));
        assert_eq!(
            root_attrs.get("gen_ai.output.messages"),
            Some(&"final answer".to_string()),
            "the invoke_agent root must keep gen_ai.output.messages even after the output_messages child is emitted",
        );
        let om_attrs = attrs(output_messages_spans(&spans)[0]);
        assert_eq!(
            om_attrs.get("gen_ai.output.messages"),
            Some(&"final answer".to_string()),
            "the output_messages child carries the same value",
        );
    }

    #[test]
    fn output_messages_span_emits_before_root_in_emit_order() {
        let mut p = projector();
        let session = SessionId::new("sess-1");
        p.project(&user_message("q", None), &session, at(0), &[]);
        let spans = p.project(&assistant_message("a"), &session, at(1), &[]);
        let om_pos = spans
            .iter()
            .position(|s| s.name == "output_messages")
            .unwrap();
        let root_pos = spans.iter().position(|s| s.name == "invoke_agent").unwrap();
        assert!(
            om_pos < root_pos,
            "output_messages must precede the invoke_agent root in emit order; root closes last",
        );
    }

    #[test]
    fn full_canonical_tree_emits_root_chat_execute_tool_and_output_messages() {
        let mut p = projector();
        let session = SessionId::new("sess-1");
        p.project(&user_message("q", None), &session, at(0), &[]);
        p.project(
            &llm_request("req-1", "anthropic", "sonnet"),
            &session,
            at(1),
            &[],
        );
        p.project(&llm_response("req-1", 10, 5), &session, at(2), &[]);
        p.project(
            &assistant_tool_calls(&[("call-1", "web_search", "{}")]),
            &session,
            at(3),
            &[],
        );
        p.project(
            &tool_result("call-1", "web_search", "ok", true),
            &session,
            at(4),
            &[],
        );
        let spans = p.project(&assistant_message("final"), &session, at(5), &[]);

        assert_eq!(spans.iter().filter(|s| s.name == "invoke_agent").count(), 1);
        assert_eq!(spans.iter().filter(|s| s.name == "chat").count(), 1);
        assert_eq!(spans.iter().filter(|s| s.name == "execute_tool").count(), 1);
        assert_eq!(
            spans.iter().filter(|s| s.name == "output_messages").count(),
            1
        );

        let root = root_span(&spans);
        assert!(root.parent_span_id.is_none());
        for span in spans.iter().filter(|s| s.name != "invoke_agent") {
            assert_eq!(
                span.parent_span_id.as_ref(),
                Some(&root.span_id),
                "every non-root span must parent to the invoke_agent root: span name {}",
                span.name,
            );
            assert_eq!(span.trace_id, root.trace_id);
        }
    }

    #[test]
    fn tool_type_for_classifies_prefix_correctly() {
        assert_eq!(OtelProjector::tool_type_for("web_search"), "function");
        assert_eq!(OtelProjector::tool_type_for("workspace_files"), "function");
        assert_eq!(OtelProjector::tool_type_for("exec"), "function");
        assert_eq!(
            OtelProjector::tool_type_for("mcp_github_issue"),
            "MCP Server"
        );
        assert_eq!(OtelProjector::tool_type_for("mcp_x_y_z"), "MCP Server");
    }

    #[test]
    fn root_emits_last_after_all_chat_children() {
        let mut p = projector();
        let session = SessionId::new("sess-1");
        p.project(&user_message("q", None), &session, at(0), &[]);
        p.project(
            &llm_request("req-1", "anthropic", "sonnet"),
            &session,
            at(1),
            &[],
        );
        p.project(&llm_response("req-1", 1, 1), &session, at(2), &[]);
        let spans = p.project(&assistant_message("a"), &session, at(3), &[]);
        assert_eq!(
            spans.last().map(|s| s.name.as_str()),
            Some("invoke_agent"),
            "root must be the last span in the emit Vec so consumers reading sequentially see children before the closing root",
        );
    }

    #[test]
    fn resolver_receives_none_for_adapter_less_run() {
        let recorder = Arc::new(RecordingUserResolver::new());
        let mut p = OtelProjector::new(OtelConfig::default(), recorder.clone());
        let session = SessionId::new("sess-1");
        p.project(&user_message("q", None), &session, at(0), &[]);
        p.project(&assistant_message("a"), &session, at(1), &[]);
        let captured = recorder
            .captured
            .lock()
            .expect("captured Mutex must not be poisoned");
        assert_eq!(captured.len(), 1);
        assert_eq!(
            captured[0],
            (None, None),
            "subagent and CLI runs have no adapter or sender; the resolver must receive None not a synthesized placeholder",
        );
    }

    #[test]
    fn subagent_spawned_snapshots_caller_context_keyed_by_child_session_id() {
        let mut p = projector();
        let parent = SessionId::new("sess-parent");
        let identity = ms_identity();
        p.project(&user_message("q", Some("teams")), &parent, at(0), &identity);
        // Cause recent_agent_id to be populated with the parent's
        // wirken-agent name via an LlmRequest before the spawn.
        p.project(
            &SessionEvent::LlmRequest {
                provider: "anthropic".to_string(),
                model: "sonnet".to_string(),
                request_id: "req-1".to_string(),
                tools_hash_version: crate::session_log::ToolsHashVersion::V2,
                tools_hash: crate::session_log::HashHex::from_bytes(&[0u8; 32]),
                messages_hash: crate::session_log::HashHex::from_bytes(&[0u8; 32]),
                agent_id: "researcher".to_string(),
                credential_id: None,
                sender_id: None,
                request_bytes: None,
                purpose: Default::default(),
                step: None,
            },
            &parent,
            at(1),
            &identity,
        );
        assert_eq!(p.pending_subagent_caller_count(), 0);
        p.project(
            &subagent_spawned("sess-parent#sub-0", "codebot"),
            &parent,
            at(2),
            &identity,
        );
        assert_eq!(
            p.pending_subagent_caller_count(),
            1,
            "SubagentSpawned must register one snapshot keyed by the child_session_id",
        );
    }

    #[test]
    fn child_run_opening_consumes_snapshot_into_run_buffer() {
        let mut p = projector();
        let parent = SessionId::new("sess-parent");
        let identity = ms_identity();
        p.project(&user_message("q", None), &parent, at(0), &identity);
        p.project(
            &SessionEvent::LlmRequest {
                provider: "anthropic".to_string(),
                model: "sonnet".to_string(),
                request_id: "req-1".to_string(),
                tools_hash_version: crate::session_log::ToolsHashVersion::V2,
                tools_hash: crate::session_log::HashHex::from_bytes(&[0u8; 32]),
                messages_hash: crate::session_log::HashHex::from_bytes(&[0u8; 32]),
                agent_id: "researcher".to_string(),
                credential_id: None,
                sender_id: None,
                request_bytes: None,
                purpose: Default::default(),
                step: None,
            },
            &parent,
            at(1),
            &identity,
        );
        p.project(
            &subagent_spawned("sess-parent#sub-0", "codebot"),
            &parent,
            at(2),
            &identity,
        );
        assert_eq!(p.pending_subagent_caller_count(), 1);

        let child = SessionId::new("sess-parent#sub-0");
        p.project(&user_message("child q", None), &child, at(3), &identity);
        assert_eq!(
            p.pending_subagent_caller_count(),
            0,
            "child UserMessage must consume the snapshot",
        );
    }

    #[test]
    fn spawned_child_root_carries_caller_block_and_agent2agent_execution_type() {
        let mut p = projector();
        let parent = SessionId::new("sess-parent");
        let identity = ms_identity();
        p.project(
            &user_message_with_sender("q", Some("teams"), Some("user-42")),
            &parent,
            at(0),
            &identity,
        );
        p.project(
            &SessionEvent::LlmRequest {
                provider: "anthropic".to_string(),
                model: "sonnet".to_string(),
                request_id: "req-1".to_string(),
                tools_hash_version: crate::session_log::ToolsHashVersion::V2,
                tools_hash: crate::session_log::HashHex::from_bytes(&[0u8; 32]),
                messages_hash: crate::session_log::HashHex::from_bytes(&[0u8; 32]),
                agent_id: "researcher".to_string(),
                credential_id: None,
                sender_id: None,
                request_bytes: None,
                purpose: Default::default(),
                step: None,
            },
            &parent,
            at(1),
            &identity,
        );
        p.project(
            &subagent_spawned("sess-parent#sub-0", "codebot"),
            &parent,
            at(2),
            &identity,
        );

        let child = SessionId::new("sess-parent#sub-0");
        p.project(&user_message("do work", None), &child, at(3), &identity);
        let spans = p.project(&assistant_message("done"), &child, at(4), &identity);
        let child_root_attrs = attrs(root_span(&spans));

        assert_eq!(
            child_root_attrs.get("microsoft.a365.caller.agent.id"),
            Some(&"agent-app-id".to_string()),
            "caller.agent.id must come from the spawning identity's gen_ai.agent.id",
        );
        assert_eq!(
            child_root_attrs.get("microsoft.a365.caller.agent.name"),
            Some(&"researcher".to_string()),
            "caller.agent.name must be the parent's per-wirken-agent name from the most recent agent-id event, not the installation-wide name from identity_attributes",
        );
        assert_eq!(
            child_root_attrs.get("microsoft.a365.caller.agent.blueprint.id"),
            Some(&"agent-app-id".to_string()),
            "caller.blueprint.id reuses caller appId in the no-blueprint case per the reference",
        );
        assert!(
            child_root_attrs.contains_key("microsoft.a365.caller.agent.user.id"),
            "caller.user.id must be present and resolved from the parent's (adapter, sender)",
        );
        assert_eq!(
            child_root_attrs.get("gen_ai.execution.type"),
            Some(&"Agent2Agent".to_string()),
            "spawned child root must carry execution.type Agent2Agent",
        );
    }

    #[test]
    fn spawned_child_caller_block_omits_email_and_n_a_fields() {
        let mut p = projector();
        let parent = SessionId::new("sess-parent");
        let identity = ms_identity();
        p.project(&user_message("q", None), &parent, at(0), &identity);
        p.project(
            &SessionEvent::LlmRequest {
                provider: "anthropic".to_string(),
                model: "sonnet".to_string(),
                request_id: "req-1".to_string(),
                tools_hash_version: crate::session_log::ToolsHashVersion::V2,
                tools_hash: crate::session_log::HashHex::from_bytes(&[0u8; 32]),
                messages_hash: crate::session_log::HashHex::from_bytes(&[0u8; 32]),
                agent_id: "researcher".to_string(),
                credential_id: None,
                sender_id: None,
                request_bytes: None,
                purpose: Default::default(),
                step: None,
            },
            &parent,
            at(1),
            &identity,
        );
        p.project(
            &subagent_spawned("sess-parent#sub-0", "codebot"),
            &parent,
            at(2),
            &identity,
        );

        let child = SessionId::new("sess-parent#sub-0");
        p.project(&user_message("do work", None), &child, at(3), &identity);
        let spans = p.project(&assistant_message("done"), &child, at(4), &identity);
        let child_root_attrs = attrs(root_span(&spans));

        // wirken has no email model; the M*² caller.agent.user.email
        // is honestly omitted rather than stamped with a placeholder.
        assert!(!child_root_attrs.contains_key("microsoft.a365.caller.agent.user.email"));
        // The reference marks these two as N/A (auto-classified by
        // Agent 365); the projector must not emit them.
        assert!(!child_root_attrs.contains_key("microsoft.a365.caller.agent.platform.id"));
        assert!(!child_root_attrs.contains_key("gen_ai.caller.agent.type"));
    }

    #[test]
    fn non_a2a_run_root_omits_caller_block_and_execution_type() {
        let mut p = projector();
        let session = SessionId::new("sess-1");
        let identity = ms_identity();
        p.project(&user_message("q", None), &session, at(0), &identity);
        let spans = p.project(&assistant_message("a"), &session, at(1), &identity);
        let root_attrs = attrs(root_span(&spans));
        assert!(!root_attrs.contains_key("microsoft.a365.caller.agent.id"));
        assert!(!root_attrs.contains_key("microsoft.a365.caller.agent.name"));
        assert!(!root_attrs.contains_key("microsoft.a365.caller.agent.blueprint.id"));
        assert!(!root_attrs.contains_key("microsoft.a365.caller.agent.user.id"));
        assert!(!root_attrs.contains_key("gen_ai.execution.type"));
    }

    #[test]
    fn snapshot_miss_degrades_child_root_to_normal_single_agent() {
        // A child session that opens without a prior
        // SubagentSpawned snapshot in pending_subagent_callers
        // (the separate-projector-instance or replayed-cursor
        // case) must emit a normal single-agent root rather than
        // a partial caller block or a blocking error.
        let mut p = projector();
        let child = SessionId::new("sess-parent#sub-0");
        let identity = ms_identity();
        // No SubagentSpawned was projected; the child opens its
        // run directly.
        p.project(
            &user_message("orphan child q", None),
            &child,
            at(0),
            &identity,
        );
        let spans = p.project(&assistant_message("done"), &child, at(1), &identity);
        let root_attrs = attrs(root_span(&spans));
        assert!(
            !root_attrs.contains_key("gen_ai.execution.type"),
            "without a snapshot the child root degrades to a normal single-agent root; no Agent2Agent stamp",
        );
        assert!(!root_attrs.contains_key("microsoft.a365.caller.agent.id"));
        assert!(!root_attrs.contains_key("microsoft.a365.caller.agent.name"));
    }

    #[test]
    fn subagent_spawned_with_no_open_parent_buffer_drops_snapshot() {
        let mut p = projector();
        let parent = SessionId::new("sess-parent");
        // No UserMessage opened the parent run; SubagentSpawned
        // arriving on a non-open session must not register a
        // snapshot (parent context is unknowable).
        p.project(
            &subagent_spawned("sess-parent#sub-0", "codebot"),
            &parent,
            at(0),
            &ms_identity(),
        );
        assert_eq!(p.pending_subagent_caller_count(), 0);
    }

    #[test]
    fn caller_user_id_resolved_from_parent_adapter_and_sender() {
        let recorder = Arc::new(RecordingUserResolver::new());
        let mut p = OtelProjector::new(OtelConfig::default(), recorder.clone());
        let parent = SessionId::new("sess-parent");
        let identity = ms_identity();
        p.project(
            &user_message_with_sender("q", Some("teams"), Some("user-42")),
            &parent,
            at(0),
            &identity,
        );
        p.project(
            &SessionEvent::LlmRequest {
                provider: "anthropic".to_string(),
                model: "sonnet".to_string(),
                request_id: "req-1".to_string(),
                tools_hash_version: crate::session_log::ToolsHashVersion::V2,
                tools_hash: crate::session_log::HashHex::from_bytes(&[0u8; 32]),
                messages_hash: crate::session_log::HashHex::from_bytes(&[0u8; 32]),
                agent_id: "researcher".to_string(),
                credential_id: None,
                sender_id: None,
                request_bytes: None,
                purpose: Default::default(),
                step: None,
            },
            &parent,
            at(1),
            &identity,
        );
        // Clear the recorder so we only see the snapshot-time
        // resolver call.
        recorder
            .captured
            .lock()
            .expect("captured Mutex must not be poisoned")
            .clear();
        p.project(
            &subagent_spawned("sess-parent#sub-0", "codebot"),
            &parent,
            at(2),
            &identity,
        );
        let captured = recorder
            .captured
            .lock()
            .expect("captured Mutex must not be poisoned");
        assert!(
            captured
                .iter()
                .any(|(a, s)| a.as_deref() == Some("teams") && s.as_deref() == Some("user-42")),
            "caller.user.id resolution must use the parent's adapter_id and sender_id verbatim",
        );
    }
}
