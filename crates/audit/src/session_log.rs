//! Per-session, type-scoped event log with a Merkle-frontier hash chain.
//!
//! The session log records every interaction in a typed transcript
//! that can be:
//!
//! - sliced by position via [`SessionLog::get_range`] and
//!   [`SessionLog::get_since`],
//! - rewound to N events before a given index via [`SessionLog::rewind`],
//! - verified for tamper detection via [`SessionLog::verify`], and
//! - extended with Merkle inclusion proofs without a schema
//!   migration, because every leaf hash is stored alongside the chain
//!   hash.
//!
//! ## Type-scoped reads
//!
//! [`SessionHandle`] is parameterized by a sealed [`SessionScope`]
//! marker. [`OwnSession`] is the only one defined, and the handle's
//! `id` field is the only session it can address through any method
//! on this trait.
//!
//! The phantom type catches accidental cross-session bugs in trusted
//! code at compile time. It does **not** defend against a malicious
//! tool that already holds a [`SessionLog`] reference — the real
//! defense for that is keeping `SessionLog` operations out of the
//! LLM tool dispatch surface.
//!
//! ## Sync API
//!
//! Methods are blocking (rusqlite is sync). Async callers must wrap
//! invocations in `tokio::task::spawn_blocking` if they sit on the
//! main reactor.
//!
//! [`AuditWriter`]: crate::AuditWriter

use std::collections::{BTreeMap, HashMap};
use std::marker::PhantomData;
use std::ops::Range;
use std::path::Path;
use std::sync::{Arc, Mutex};

use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use wirken_time::{Timestamp, TimestampExt};

use crate::error::AuditError;
use crate::signing::{AuditSigningKey, CHAIN_HEAD_SCHEMA_VERSION};

// ---------------------------------------------------------------------------
// Sealed scope marker
// ---------------------------------------------------------------------------

mod private {
    /// Sealing supertrait. Cannot be implemented outside this crate.
    pub trait Sealed {}
    impl Sealed for super::OwnSession {}
}

/// Marker trait for session handle scopes. Sealed at compile time —
/// new scopes can only be added inside this crate. The sealing is
/// real (private supertrait), not a documentation comment.
pub trait SessionScope: private::Sealed + Send + Sync + 'static {}

/// The harness's own session — minted by the harness for the
/// `session_id` of the agent loop currently running. Read-write.
///
/// The only scope defined. A wider one, say for cross-session
/// debugging tooling, would be a new type rather than a flag on this
/// one, so nothing can widen its reach by passing an argument.
#[derive(Debug, Clone, Copy)]
pub struct OwnSession;
impl SessionScope for OwnSession {}

// ---------------------------------------------------------------------------
// Session id and handle
// ---------------------------------------------------------------------------

/// Opaque session identifier. The harness picks the format; nothing
/// here assumes more than non-empty UTF-8.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SessionId(pub String);

impl SessionId {
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for SessionId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Capability handle to a single session, parameterized by scope.
///
/// `SessionHandle::new` is `pub(crate)`. Callers in other crates
/// mint handles via [`SessionLog::handle_for`]. The phantom type
/// makes accidental cross-session reads in trusted code a compile
/// error.
pub struct SessionHandle<S: SessionScope> {
    id: SessionId,
    _scope: PhantomData<S>,
}

impl<S: SessionScope> SessionHandle<S> {
    /// Crate-private constructor. External callers go through
    /// [`SessionLog::handle_for`].
    pub(crate) fn new(id: SessionId) -> Self {
        Self {
            id,
            _scope: PhantomData,
        }
    }

    /// The session id this handle is bound to. The handle cannot
    /// address any other session.
    pub fn id(&self) -> &SessionId {
        &self.id
    }
}

impl<S: SessionScope> std::fmt::Debug for SessionHandle<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionHandle")
            .field("id", &self.id)
            .field("scope", &std::any::type_name::<S>())
            .finish()
    }
}

impl<S: SessionScope> Clone for SessionHandle<S> {
    fn clone(&self) -> Self {
        Self {
            id: self.id.clone(),
            _scope: PhantomData,
        }
    }
}

// ---------------------------------------------------------------------------
// Trust level
// ---------------------------------------------------------------------------

/// Trust label for a session event. Drives the context engine:
/// `Compaction` events are treated as untrusted and scanned through
/// the injection detector before replay.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TrustLevel {
    /// Harness-controlled. System prompts, attestations, internal
    /// markers.
    System,
    /// User-supplied. Inbound messages and replies.
    User,
    /// Output from a verified internal tool.
    Tool,
    /// Output produced by an external tool the operator installs on
    /// their own machine, the Lyrik Semgrep-seed pass being the one
    /// producer today. Distinct from `Tool`, which is verified-
    /// internal: an external analyzer's output is operator-controlled
    /// but attacker-influenceable (a poisoned ruleset can emit
    /// injection text in a finding message), so the elevation into
    /// model context is recorded explicitly rather than labeled
    /// `Tool`. No ordering is implied relative to the other variants;
    /// nothing reads a `TrustLevel` ordering today. The model later
    /// reads the individual external-tool artifacts via `read_file`,
    /// logged at `Tool`, which labels by the tool that read them
    /// rather than by where the bytes came from.
    ExternalTool,
    /// Output that originated from a model call (compaction
    /// summaries, free-text fallbacks). Treat as untrusted — must
    /// be scanned before replay into a prompt.
    Compaction,
}

// ---------------------------------------------------------------------------
// Event payload
// ---------------------------------------------------------------------------

/// Why a [`SessionEvent::ChainHead`] was emitted. The verifier treats
/// every reason uniformly; the field exists so a reviewer can tell
/// the boundary kind apart from a checkpoint without re-deriving it
/// from sequence cadence.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ChainHeadReason {
    /// First event in a fresh session.
    SessionStart,
    /// Explicit session-close head, also emitted on graceful gateway
    /// shutdown.
    SessionEnd,
    /// Every 1000 appends or 5 minutes of wall-clock since the last
    /// head, whichever comes first, and over each row that
    /// [`SessionEvent::restricts_the_agent`].
    Checkpoint,
    /// Audit-log file rotation. Emitted before the rotate so the
    /// pre-rotate file ends with a signed head.
    Rotation,
    /// A row was rewritten and the chain re-hashed from it forward.
    /// The head carries the superseded head's hash and signature, so
    /// the rewrite is attributable rather than silent. See
    /// [`SqliteSessionLog::redact`].
    Redaction,
}

/// Why [`SessionEvent::PermissionDenied`] fired: the tier gate
/// (operator-approval model) or an org-policy block (centrally
/// configured allow/deny list). The pre-1.2.0 shape conflated these
/// by overloading the `tier` string with the sentinel `"org_policy"`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum DenialSource {
    /// Tier gate: a Tier 2/3 action was attempted without standing
    /// approval. `tier` on the same event carries the requested tier
    /// label (`"tier2"` / `"tier3"`). Default so pre-1.2.0 rows whose
    /// payload lacks the field deserialize as Tier-source (the only
    /// kind the pre-1.2.0 emit path produced).
    #[default]
    Tier,
    /// Org-policy block: the tool name was on the org's denylist or
    /// outside its allowlist. `tier` is `None` for this source.
    OrgPolicy,
    /// An `exec` command rule in `sandbox.json` denied the command.
    /// `tier` is `None` for this source.
    CommandRule,
}

/// Outcome recorded on a [`SessionEvent::BudgetExceeded`] row: whether
/// the breach only alerted (the call proceeded) or blocked (the call
/// was refused before it went out). SIEM consumers group on this to
/// separate a soft signal from an enforced stop.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BudgetAction {
    /// Alert mode: the window ceiling was crossed and this event was
    /// emitted, but the LLM call still went out.
    Alerted,
    /// Block mode: the window ceiling was reached and the LLM call was
    /// refused before any `LlmRequest` was written.
    Blocked,
}

/// The model-time figures on a [`SessionEvent::BudgetExceeded`] row
/// that reports the model-time ceiling: the wall-clock seconds the
/// agent's model calls had taken in the window at gate time, and the
/// configured limit. The runtime measures these itself, so they do not
/// depend on the provider reporting usage or having a price.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct BudgetModelTime {
    pub window_model_seconds: u64,
    pub ceiling_model_seconds: u64,
}

/// The cumulative token figures on a [`SessionEvent::BudgetExceeded`]
/// row that reports the token ceiling: tokens accumulated in the window
/// at gate time, and the configured limit.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct BudgetTokens {
    pub window_tokens: u64,
    pub ceiling_tokens: u64,
}

/// Why an approval attempt was refused on authority grounds.
///
/// Distinct failures that a single "unauthorized" label would flatten.
/// The first is a caller who is not an approver at all; the next two
/// are approvers reaching outside what they may decide, and a run of
/// those means something different from a run of the first. The last
/// is a decision asking for more than the request allows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalRefusalReason {
    /// The caller is not on the channel's approver list.
    UnauthorizedActor,
    /// The request was raised on a different channel, so it is
    /// decided there.
    WrongChannel,
    /// The request was raised in a different conversation on this
    /// channel.
    WrongConversation,
    /// The decision asked for a scope the request does not allow: a
    /// grant for the chat on anything but a shell command on the
    /// inspection allowlist running in the sandbox.
    ScopeNotAllowed,
}

/// Which surface mediated an operator's approve / deny decision.
/// `ApprovalScopeKind` answers "how long does this grant last"
/// (Persisted vs Session); [`ApprovalSource`] answers "which UI did
/// the operator click through". Both are useful for SIEM detections;
/// they answer different questions.
///
/// `tag = "kind"` so a surface added later, a channel adapter
/// carrying its own `channel: String` for instance, slots in without
/// breaking the wire for existing consumers.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ApprovalSource {
    /// `wirken ask` reading a y/n prompt from stdin under a TTY.
    Stdin,
    /// Webchat SSE approval surface (next slice).
    Sse,
    /// `wirken permissions approve` CLI subcommand (next slice).
    Cli,
    /// Channel adapter approval (Telegram, Slack, etc.).
    /// `channel` carries the adapter id exactly as the registry
    /// stores it, so a SIEM detection can pivot per-channel.
    ChannelAdapter { channel: String },
    /// No surface asked: a grant the operator gave earlier in the
    /// session covered the call. `grant` is the action key of the
    /// `PermissionApproved` row that recorded the grant, so the
    /// decision can be followed back to where it was made.
    Grant { grant: String },
}

/// Which tool-def builder a recorded `tools_hash` was computed over,
/// on [`SessionEvent::LlmRequest`].
///
/// The hash attests "these are the tools the model was offered", and
/// what that sentence covers has changed. Recording the version keeps
/// an old session verifiable under the rules it was written by
/// instead of being re-judged against rules that did not exist yet.
///
/// - `V1`: the emit and verify sides assembled the list separately
///   and did not agree. The recomputation covered the base tools, MCP
///   defs, wasm skill defs and the phase tools, filtered by the
///   per-skill profile. It did **not** cover `spawn_subagent`, so a
///   parent's configured sub-agent ceiling was outside what the hash
///   attested, and it did not cover the sub-agent `restrict_tools`
///   clamp, so a child's narrowed set was outside it too.
/// - `V2`: one builder serves the model call and the recomputation,
///   so the hash covers exactly what was offered: base tools, MCP,
///   wasm, `spawn_subagent` when a ceiling is configured, the phase
///   tools, the `restrict_tools` clamp, and the per-skill profile
///   filter.
/// - `V3`: what `V2` covers, with `read_file` taking `offset` and
///   `limit`. `V1` and `V2` rows were offered the path-only `read_file`
///   and are recomputed over it.
///
/// `Default` is `V1` so a row written before this field existed reads
/// back as the rules it was actually written under. Nothing upgrades
/// a stored row.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum ToolsHashVersion {
    /// Emit and verify disagreed; ceilings and clamps uncovered.
    #[default]
    V1,
    /// One builder, covering exactly the offered set.
    V2,
    /// `V2` with the paged `read_file`.
    V3,
}

impl ToolsHashVersion {
    /// Whether the session was offered the path-only `read_file`, the
    /// one that returned a whole file cut at 64,000 bytes.
    pub fn read_file_path_only(self) -> bool {
        matches!(self, Self::V1 | Self::V2)
    }
}

/// A tool server a child process said it has, on
/// [`SessionEvent::ChildOpened`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChildToolServer {
    pub name: String,
    /// The child's word for the connection: `connected` when it
    /// reached the server.
    pub status: String,
}

/// A model call a child process made and reported, on
/// [`SessionEvent::LlmResponse::reported`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReportedCall {
    /// What reported it. `child` is a child process Wirken started
    /// and served its tools to.
    pub by: String,
    /// The model the child said answered.
    pub model: String,
    /// What the child said it authenticates with, when it said:
    /// `none` or `oauth` for its own sign-in. A child that names an
    /// API key is refused before it makes a call.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_source: Option<String>,
    /// The call's cache-write tokens by the lifetime the child wrote
    /// them at, when the child said. The row's
    /// `cache_creation_input_tokens` is their sum. `None` when it did
    /// not say, and then the estimate prices the writes at five
    /// minutes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_write: Option<ReportedCacheWrite>,
}

/// Cache-write tokens by lifetime, on [`ReportedCall::cache_write`],
/// under the names the provider gives them.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReportedCacheWrite {
    pub ephemeral_5m_input_tokens: u32,
    pub ephemeral_1h_input_tokens: u32,
}

/// What a model call on [`SessionEvent::LlmRequest`] was for.
///
/// `Turn` is a turn of the conversation the session records, the
/// call the verifier replays. The others are calls made alongside the
/// conversation, recorded so every call a session makes is on its
/// chain, and not replayed. `Default` is `Turn`, which is what every
/// row written before this field existed was.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum LlmCallPurpose {
    #[default]
    Turn,
    /// Summarising messages the context engine trimmed.
    CompactionSummary,
    /// A one-tool probe that the model emits structured tool calls,
    /// made before a run touches its target.
    ToolCallProbe,
}

impl LlmCallPurpose {
    pub fn is_turn(&self) -> bool {
        matches!(self, LlmCallPurpose::Turn)
    }
}

/// What noticed that a stored grant had lapsed, on
/// [`SessionEvent::PermissionGrantExpired`].
///
/// `Default` is `ToolCall` so a row written before this field
/// existed reads back as the case that existed then: the runtime's
/// tier gate was the only thing that reported a lapse.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum GrantExpiryDetection {
    /// A tool call consulted the grant and the gate found it lapsed.
    #[default]
    ToolCall,
    /// The store's open-time sweep found it with no call involved.
    StoreOpen,
}

/// Storage lifetime of a recorded permission approval. Defined here
/// rather than in `wirken-gateway::permissions` because audit cannot
/// depend on gateway (the dependency direction is `gateway →
/// audit`); the gateway-side `ApprovalScope` enum maps onto this on
/// emit. `serde` snake_case wire shape mirrors gateway's so a SIEM
/// consumer querying audit events sees the same labels as
/// `wirken permissions list`.
///
/// `Default` returns `Persisted`, matching gateway's
/// `ApprovalScope::Persisted` so a row written by the pre-slice-1
/// emit path (none exist yet, but the variant lands defaulted for
/// future forward-compat) reads cleanly.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalScopeKind {
    /// SQLite-backed, default expiry. The pre-slice-1 default.
    #[default]
    Persisted,
    /// In-memory only, cleared on session end. `session_id` on the
    /// same event names the session.
    Session,
    /// Good for the one call that prompted it. The runtime arms a
    /// bypass, the retry consumes it, and nothing is written to the
    /// permission store, so the next call of the same action prompts
    /// again and `wirken permissions list` never shows it.
    ///
    /// No `ApprovalScope` counterpart on the gateway side: that enum
    /// models the scopes a grant can be *stored* under, and this one
    /// is never stored.
    OneShot,
}

/// Wire-stable content of a phase deny overlay as recorded on
/// [`SessionEvent::PhaseEntered`]. Lives in audit rather than
/// `wirken-agent::skill_perms` because audit cannot depend on agent
/// (gateway → audit is the only direction); the agent-side
/// `PhaseDenyOverlay` maps onto this on emit. Paths are recorded as
/// `String` rather than `PathBuf` so the wire shape is portable
/// across platforms; the agent-side reconstructor parses them back
/// into `PathBuf` at replay time.
///
/// Every axis is defaulted to empty on deserialize and skipped on
/// serialize when empty, so a future axis addition (e.g. credential
/// names) stays forward-compatible.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct PhaseDenyContent {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tools: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub egress_hosts: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths_read: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths_write: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inference_providers: Vec<String>,
}

/// Why a phase overlay was exited. Carried on
/// [`SessionEvent::PhaseExited`] so a SIEM consumer or replay path
/// can distinguish a clean skill-driven exit from a host-driven one
/// (turn end, skill unload) without inferring from surrounding
/// context. `Default` is `PhaseChange` (the skill-initiated case)
/// for forward-compat with rows written before this field existed.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum PhaseExitReason {
    /// Skill explicitly called `wirken_exit_phase`, typically to
    /// enter the next phase.
    #[default]
    PhaseChange,
    /// Agent turn ended; the host auto-exited any still-active phase
    /// before clearing the turn-scoped overlay slot.
    TurnEnd,
    /// Skill was unloaded mid-phase; the host auto-exited so the
    /// dangling overlay does not survive the skill's lifetime.
    SkillUnloaded,
}

/// Why a [`SessionEvent::SkillPermissionDenied`] event fired:
/// the agent's base permission profile refused the call
/// (`Profile`), or an active phase deny overlay refused it
/// (`Phase { phase_name }`). SIEM consumers correlate the
/// `Phase` variant with the triggering `PhaseEntered` row by
/// `phase_name`; the `Profile` variant is the pre-slice-2 default
/// and the only shape any row written before this field existed
/// carries.
///
/// Serde tag = "kind" so the wire shape stays extensible (a future
/// org-policy variant could land without renaming the existing
/// two). Defaulted to `Profile` on deserialize so pre-upgrade audit
/// rows read cleanly without a migration.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SkillDeniedReason {
    /// The agent's effective per-skill permission profile refused
    /// the call. Pre-slice-2 default; carries no extra data.
    #[default]
    Profile,
    /// An active phase deny overlay refused the call. `phase_name`
    /// names which phase fired so SIEM consumers can correlate with
    /// the triggering `PhaseEntered` row for the same agent.
    Phase { phase_name: String },
    /// The host is allowed by name and resolves to no global unicast
    /// address, so the request was not sent. `address` is the first
    /// address the name resolved to.
    NonGlobalAddress { address: String },
}

/// Outcome of one HTTP fetch as recorded on
/// [`SessionEvent::HttpFetch`]. The pre-1.2.0 shape was a free-form
/// string (`"ok"`, `"http_error_404"`, `"network_error"`, ...); the
/// 1.2.0 form splits the success/failure category from the HTTP
/// status code so SIEM consumers can group on a stable label and
/// filter on the code without parsing.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HttpFetchOutcome {
    /// Server returned a 2xx response.
    Success,
    /// Egress allowlist refused the host before the connection.
    EgressDenied,
    /// Per-source rate-limit budget exhausted.
    RateLimited,
    /// Server returned a non-2xx response. `http_status_code` carries
    /// the code on the same event.
    HttpError,
    /// Transport-level failure (DNS, TCP, TLS, body parse).
    NetworkError,
}

/// Terminal status of a sub-agent run, recorded on
/// [`SessionEvent::SubagentResult`]. Replaces the pre-1.2.0 free-form
/// status string with a closed set so SIEM consumers can group on
/// stable labels.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SubagentStatus {
    /// Child returned a normal response.
    Ok,
    /// Child raised an error that the parent envelope captured.
    Error,
    /// Child exceeded the parent's `max_rounds` ceiling.
    RoundsExceeded,
    /// Subagent nesting depth cap reached before the child could spawn.
    DepthExceeded,
    /// Child ran past the parent's runtime ceiling and was cut.
    Timeout,
}

/// Default `actor_kind` for `SessionEvent::AuditLegacy` rows that
/// were written by a pre-1.2.0 path and therefore have no
/// `actor_kind` field on the wire. See the variant's doc for the
/// trade-off.
fn default_legacy_actor_kind() -> crate::event::ActorKind {
    crate::event::ActorKind::Service
}

/// The configured sandbox mode an `exec` ran under, as recorded on
/// [`SessionEvent::ToolResult`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxModeLabel {
    /// `exec` runs in a container. The default.
    ExecOnly,
    /// `exec` runs in a gVisor container.
    Gvisor,
    /// `exec` runs on the host. Opt-in only.
    Off,
    /// `exec` runs on the host under Landlock and a seccomp filter that
    /// refuses network sockets, with no container runtime.
    Landlock,
    /// `exec` runs in a container in a virtual machine of its own, on
    /// Kata Containers.
    Kata,
}

/// What actually ran an `exec`, reported by the code that dispatched
/// the command.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxRuntimeLabel {
    /// A container on Docker's default runtime (runc).
    Docker,
    /// A container on Docker's `runsc` runtime.
    Gvisor,
    /// The gateway's own process tree. No container.
    Host,
    /// A container in a virtual machine, on Docker's `kata` runtime.
    Kata,
}

/// One recorder a lane is watched by, and whether it is live for it:
/// what the chain can show of the lane, and what it cannot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservationSource {
    /// `rollback`, `landlock`, `terminal_capture`, `exec_sandbox`,
    /// `container_syscalls`, `egress_broker`, `instruction_files`, or
    /// `container_commands`.
    pub name: String,
    pub live: bool,
    /// What it covers when live, or why it is not.
    pub detail: String,
}

/// A model call a USD ceiling could not count, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetUncounted {
    pub reason: UncountedReason,
    pub provider: String,
    pub model: String,
    /// The currency the model is priced in, for `no_usd_rate`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub currency: Option<String>,
}

impl BudgetUncounted {
    /// Why, in words, with the key that would let it be counted where
    /// there is one.
    pub fn describe(&self) -> String {
        let (provider, model) = (&self.provider, &self.model);
        match (self.reason, &self.currency) {
            (UncountedReason::NoUsdRate, Some(currency)) => format!(
                "{provider}/{model} is priced in {currency} and no USD rate for {currency} is set \
                 (`usd_per_unit.{currency}` in budget.json)"
            ),
            _ => format!("{provider}/{model} has no price entry"),
        }
    }
}

/// Why a model call could not be counted against a USD ceiling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UncountedReason {
    /// The price table has no row for the model.
    NoPrice,
    /// The model is priced in a currency with no USD rate set.
    NoUsdRate,
}

/// A call's cost in a currency other than USD, as the provider
/// publishes its prices, floor-rounded to micros of that currency (one
/// unit is 1,000,000 micros).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BilledCost {
    /// ISO 4217 code, such as `EUR`.
    pub currency: String,
    pub input_micros: u64,
    pub output_micros: u64,
    pub total_micros: u64,
    /// The rate the USD cost fields were converted at: USD micros per
    /// one unit of `currency`, as the operator set it. Absent when no
    /// rate was set, and the USD cost fields are then absent too.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usd_micros_per_unit: Option<u64>,
}

impl BilledCost {
    /// The row field for a [`crate::pricing::Billed`] cost.
    pub fn from_price(billed: &crate::pricing::Billed<'_>) -> Self {
        Self {
            currency: billed.currency.to_string(),
            input_micros: billed.input_micros,
            output_micros: billed.output_micros,
            total_micros: billed.input_micros.saturating_add(billed.output_micros),
            usd_micros_per_unit: billed.usd_micros_per_unit,
        }
    }
}

/// An instruction file a `proxy run` client reads, as the run found it
/// at start: its path from the workspace root, the SHA-256 of its
/// content, and, when its signature was checked, the signer's key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstructionFile {
    pub path: String,
    pub sha256: HashHex,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<String>,
}

/// One file of an agent's workspace that a tool changed, or that a
/// rollback put back: its path from the workspace root, and the SHA-256
/// of its content before and after. `None` is no file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceChange {
    pub path: String,
    pub before: Option<HashHex>,
    pub after: Option<HashHex>,
}

/// Where an `exec` tool call ran.
///
/// Written by the code that dispatched the command rather than read
/// back from configuration when the row is emitted: `runtime` and
/// `container_id` come from the container Docker actually created,
/// and `Host` is recorded only by the branch that spawns a host
/// process. A configured mode and a real runtime can disagree, and
/// when they do this says so: `mode: exec_only` with
/// `runtime: host` would be the sandbox silently failing open, which
/// is the thing worth being able to see afterwards.
///
/// `mode` is the mode of the sandbox that dispatched the call, which
/// is fixed for the life of that sandbox; a later edit to
/// `sandbox.json` does not change what this row says.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxProvenance {
    pub mode: SandboxModeLabel,
    pub runtime: SandboxRuntimeLabel,
    /// The container the command ran in, absent on the host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_id: Option<String>,
    /// The limits the command ran under, when the operator's
    /// `sandbox.json` set any away from the defaults. Absent under the
    /// defaults, so a row written under them is byte for byte the row
    /// an earlier build wrote.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limits: Option<SandboxLimits>,
    /// The command was stopped at its time limit, so it ran but did
    /// not finish. Set by the branch that stopped it, never read from
    /// what the command printed. Absent when false, so a row for a
    /// command that finished is byte for byte the row an earlier build
    /// wrote.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub timed_out: bool,
    /// The command printed, on a line of its own on stdout, the value
    /// this `exec` was given in its environment under `LYRIK_REACHED`.
    /// The value is drawn fresh for each `exec` and kept nowhere a
    /// file or a model can read before the command runs, so the flag
    /// says the command itself echoed it: the reach line of a
    /// defect-showing harness. The line is taken out of `output`, so
    /// the value is on no row. Absent when false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub reached: bool,
    /// The command printed, on a line of its own on stdout, the value
    /// this `exec` was given under `LYRIK_ASSERTED`: a defect-showing
    /// harness's line immediately before it exits with its assertion's
    /// verdict, apart from `reached`, which marks its arrival at the
    /// attack. Taken out of `output` like the reach line. Absent when
    /// false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub asserted: bool,
    /// The sanitizer reports the command printed (AddressSanitizer,
    /// LeakSanitizer, UndefinedBehaviorSanitizer and the like), taken from
    /// its whole output before `output` is cut to size, so a report printed
    /// late is never lost. Absent when there was none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sanitizer_report: Option<String>,
}

/// Non-default limits an `exec` ran under.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxLimits {
    pub memory_mb: u64,
    pub pids: u64,
    pub timeout_secs: u64,
}

/// Where an approved `exec` would run, as the approval prompt told the
/// operator before they decided.
///
/// `mode` is the sandbox mode the text was built from, so the claim
/// can be checked against the [`SandboxProvenance`] the command later
/// ran under. `text` is the line the operator read, verbatim.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecLocation {
    pub mode: SandboxModeLabel,
    pub text: String,
}

/// What a redaction cut, by whom, and why.
///
/// Carried on the [`ChainHeadReason::Redaction`] head so a reader knows
/// what was removed without the payload that was removed.
///
/// The head's signature covers these fields, through
/// [`crate::signing::redaction_digest`] in the signed message at
/// chain-head schema version 3. The chain alone is not enough for
/// them: a redaction head is the last row in its session, so someone
/// who rewrites it can recompute its own leaf and chain hash and no
/// later row disagrees. The signature is what stands between the
/// operator's stated reason and any other reason someone prefers.
/// The build of the binary that wrote a row: its version, the commit it
/// was built from, and whether the tree had uncommitted changes.
///
/// Carried on each session's opening `SessionStart` chain head, so every
/// chain segment can be attributed to the build that wrote it whatever
/// way that build was installed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildIdentity {
    pub version: String,
    /// Short commit hash, or `unknown`.
    pub commit: String,
    /// `clean`, `dirty`, or `unknown`.
    pub dirty: String,
}

static BUILD_IDENTITY: std::sync::OnceLock<BuildIdentity> = std::sync::OnceLock::new();

/// Name the build this process is, once, at startup. Every
/// `SessionStart` head it writes afterwards carries it. A second call is
/// ignored: the binary does not change while it runs.
pub fn set_build_identity(build: BuildIdentity) {
    let _ = BUILD_IDENTITY.set(build);
}

fn build_identity() -> Option<BuildIdentity> {
    BUILD_IDENTITY.get().cloned()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactionRecord {
    /// The row that was rewritten.
    pub seq: u64,
    /// The leaf hash the row had before the rewrite. The payload is
    /// gone; this is what is left of it, and it is enough to confirm
    /// a copy held elsewhere is the row that was cut.
    pub original_leaf_hash: HashHex,
    /// The leaf hash it has now, so the replacement is nailed down
    /// too and cannot be swapped for another after the fact.
    pub redacted_leaf_hash: HashHex,
    /// Who ordered it. An operator label, not a platform sender id.
    pub operator: String,
    /// Why, in the operator's words.
    pub reason: String,
}

/// What let a tool call run: the kind of grant, and its id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllowedBy {
    pub kind: GrantKind,
    /// The `grant_id` of the row that made the grant. Absent for
    /// [`GrantKind::Tier1`], which no row makes, and for a grant whose
    /// row could not be written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantKind {
    /// The action needs no grant.
    Tier1,
    /// A grant in the permission store.
    Stored,
    /// A grant that lasts as long as its session.
    Session,
    /// An operator's approval of this one call.
    OneShot,
}

/// One event in a session transcript.
///
/// New variants may be added without breaking older readers when the
/// reader is forward-compatible (serde `tag = "kind"` representation).
/// Removing or renaming variants is a breaking change.
///
/// # Wildcards
///
/// A match that decides what leaves the box has no wildcard arm. A
/// match that asks whether a row is the one kind it is looking for
/// has one, and the wildcard is the meaning.
///
/// Concretely: a match that **routes, forwards, projects, renders or
/// counts by kind** is exhaustive, so a variant added here is a
/// compile error at every surface that would otherwise drop it in
/// silence. Each withheld kind gets its own arm and a line saying
/// why. The surfaces holding that shape today are
/// `siem_typed::variant_kind`, `siem_typed::should_forward`,
/// `siem::extract_identity_for_sentinel`, `siem::typed_summary`,
/// `otel_projector::OtelProjector::project`, and the webchat
/// projection in `wirken-cli`.
///
/// A match that **looks for one variant** (the last
/// `SystemPromptSet`, the `SubagentSpawned` naming a given child)
/// keeps its wildcard: a new variant is not the row it is looking
/// for, and listing every other kind there says nothing.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SessionEvent {
    /// Inbound user message that triggered an agent turn.
    ///
    /// `inbound_id` carries the platform-supplied message identifier
    /// (Telegram `message_id`, Slack `ts`, Discord `id`, etc.) when
    /// the source has one, or a UUID synthesized at the gateway
    /// boundary for sources that don't (`webchat`, `cron`,
    /// `wirken ask`). The harness uses this for crash-recovery
    /// dedup: if the most recent UserMessage in the session has the
    /// same inbound_id as a fresh delivery, it's a re-delivery and
    /// process_message returns the prior assistant response without
    /// re-running the LLM. `Option` is for wire-format flexibility —
    /// production callers always supply Some.
    UserMessage {
        content: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        inbound_id: Option<String>,
        /// Adapter that delivered this message (e.g. `slack`, `signal`,
        /// `webchat`, `cli`). Source-of-record for which channel was
        /// the trigger of the agent turn. `None` for callers that do
        /// not have a platform adapter (subagent recursion).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        adapter_id: Option<String>,
        /// Platform-side sender identity (Telegram user id, Slack uid,
        /// the literal `webchat-user`, ...). `None` for subagent
        /// recursion.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sender_id: Option<String>,
    },
    /// Final assistant text response for a turn.
    AssistantMessage {
        content: String,
        /// Agent id whose runtime emitted the response. Required so a
        /// multi-agent session log can be split by agent without
        /// re-traversing the chain.
        #[serde(default)]
        agent_id: String,
    },
    /// Assistant requested one or more tool calls.
    AssistantToolCalls {
        calls: Vec<ToolCallRecord>,
        /// What the model said in the same message as the calls.
        ///
        /// Providers send the assistant's own text beside its tool
        /// calls, and every parse path used to discard it, so the
        /// sentence explaining the calls was absent from the chain
        /// while the calls themselves were on it. Additive and
        /// defaulted: a row written before this field reads back with
        /// `None`, which is also what a message carrying calls and no
        /// text records.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        text: Option<String>,
        /// The reasoning the provider returned with the same message,
        /// where it returns any: a reasoning or thinking field beside
        /// the calls, as distinct from `text`, the reply the model
        /// addressed to the user. Kept so a turn whose reasoning says
        /// one thing while its calls do another can be read back.
        /// Nothing decides on it.
        ///
        /// Additive and defaulted, as `text` is: a row written before
        /// this field reads back with `None`, and a row with no
        /// reasoning serializes without the key, so it is byte for byte
        /// the row an earlier build wrote.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reasoning: Option<String>,
        /// The step of a run the calls were made for, when the caller
        /// names one: the same value as on the [`Self::LlmRequest`]
        /// whose reply carried them. Absent on rows written before the
        /// field existed and for a caller that names no step.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        step: Option<String>,
        #[serde(default)]
        agent_id: String,
        /// Adapter that delivered the inbound message that drove
        /// this tool round. Carried so a SIEM detection on
        /// `AssistantToolCalls` can pivot to the channel without
        /// joining back to the sibling `UserMessage` row by
        /// `session_id`. `None` for CLI / cron / subagent paths.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        adapter_id: Option<String>,
        /// Platform sender that drove this tool round. Same source
        /// and `None` semantics as `adapter_id`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sender_id: Option<String>,
    },
    /// Result of a single tool call.
    ToolResult {
        call_id: String,
        tool_name: String,
        output: String,
        success: bool,
        /// Where the command ran, for `exec`. `None` for a tool that
        /// runs in the gateway's own process, and for an `exec` row
        /// written before this field existed; defaulted on
        /// deserialize and omitted from the wire when absent, so both
        /// read cleanly either way.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sandbox: Option<SandboxProvenance>,
        #[serde(default)]
        agent_id: String,
        /// See [`Self::AssistantToolCalls::adapter_id`]. Mirrored
        /// onto the result so a SIEM rule observing only the result
        /// row still gets the inbound channel without a join.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        adapter_id: Option<String>,
        /// See [`Self::AssistantToolCalls::sender_id`].
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sender_id: Option<String>,
        /// What the permission gate allowed the call on. Absent on a
        /// call the gate refused or withheld, on one no permission
        /// applies to, such as a phase signal, and on rows written
        /// before the field existed.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        allowed_by: Option<AllowedBy>,
    },
    /// A completed `http_request` built-in tool call. Records the
    /// request line and the credential SLOT NAME only, never the secret
    /// value; the resolved `Authorization` header is redacted from every
    /// serialization path (`credential` follows the `LlmRequest`
    /// `credential_id` convention). `status` is the HTTP response code.
    /// A request refused before send is recorded by
    /// `SkillPermissionDenied` instead, so this row means "the request
    /// went out".
    HttpRequest {
        method: String,
        host: String,
        path: String,
        status: u16,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        credential: Option<String>,
        #[serde(default)]
        truncated: bool,
        #[serde(default)]
        agent_id: String,
    },
    /// LLM request metadata. Full request body is reconstructible
    /// from prior session events; this carries hashes for the
    /// reproducible-replay verifier.
    ///
    /// `credential_id` is the vault entry NAME (the slot the operator
    /// configured in `provider.json` or `channel_overrides`) under
    /// which the api key was stored. Never the raw secret. Populated
    /// when the gateway resolved the api key from a named vault slot;
    /// `None` for paths that pass an api key directly (raw value in
    /// `provider.json`, env-var override, tests with a hardcoded
    /// key). Defaulted on deserialize so pre-credential_id rows read
    /// cleanly. The field is omitted from the serialized form when
    /// `None` so the wire shape stays back-compatible with consumers
    /// that pin column names.
    LlmRequest {
        provider: String,
        model: String,
        request_id: String,
        tools_hash: HashHex,
        /// Which builder `tools_hash` was computed over. Defaulted on
        /// deserialize, so a row written before the field existed
        /// reads as [`ToolsHashVersion::V1`], which is what it was.
        #[serde(default)]
        tools_hash_version: ToolsHashVersion,
        messages_hash: HashHex,
        #[serde(default)]
        agent_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        credential_id: Option<String>,
        /// Platform-side human sender the call is made on behalf of,
        /// when the turn was driven by a channel-originated message.
        /// Threaded from the same inbound identity the sibling
        /// `UserMessage` and `ToolResult` rows carry, so the human
        /// principal stays attributable across the LLM call boundary.
        /// `None` for operator-originated sessions (CLI, cron, subagent
        /// recursion); an `Option`, never an empty string. Defaulted on
        /// deserialize so pre-1.12.0 rows read cleanly.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sender_id: Option<String>,
        /// Bytes of the JSON-serialized messages plus tool definitions
        /// the call sends: exactly what `messages_hash` and
        /// `tools_hash` cover. The provider's wire body wraps them in
        /// its own envelope. `None` on rows written before the field
        /// existed.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        request_bytes: Option<u64>,
        /// What the call was for. Omitted for a turn.
        #[serde(default, skip_serializing_if = "LlmCallPurpose::is_turn")]
        purpose: LlmCallPurpose,
        /// The step of a run the call was made for, when the caller
        /// names one. A Lyrik run names the walk on a walk's calls
        /// (`sink-walk`), `replay` on a replay's and `probe` on the
        /// preflight probe's. Absent on rows written before the field
        /// existed and for a caller that names no step.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        step: Option<String>,
    },
    /// LLM response metadata.
    ///
    /// `tokens_in` and `tokens_out` come from the provider's usage
    /// block. `cache_creation_input_tokens` and
    /// `cache_read_input_tokens` are anthropic-specific (prompt
    /// caching) and stay zero for other providers; both are
    /// defaulted on deserialize so logs written before these fields
    /// existed continue to read cleanly. Endpoints that do not
    /// populate a usage block (some custom OpenAI-compatible servers,
    /// including ollama) record zeros across the board.
    ///
    /// The three `*_cost_usd_micros` fields carry per-call cost
    /// derived from the baked pricing table (`crates/audit/src/pricing.toml`,
    /// `include_str!`'d at compile time). `None` when the
    /// (provider, model) pair is absent from the table; a warning is
    /// logged at the emit site so a stale binary against a new model
    /// is visible without blocking the call. All three default on
    /// deserialize so pre-cost rows read cleanly.
    LlmResponse {
        request_id: String,
        finish_reason: String,
        /// Why the provider says the reply ended, when it says:
        /// `end_turn`, `tool_use`, `max_tokens` (the reply was cut off
        /// at the output token limit), `refusal`, `stop_sequence` or
        /// `other`. `finish_reason` is what the runtime made of the
        /// reply; this is the provider's own account. Absent on rows
        /// written before the field existed and for a provider that
        /// reports none.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        stop_reason: Option<String>,
        /// The provider's own word `stop_reason` was mapped from, cut
        /// to 64 characters: `refusal`, `length`, `MAX_TOKENS`,
        /// `content_filter` and so on. Present whenever `stop_reason`
        /// is, so a mapped value can be checked against its source.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        stop_reason_raw: Option<String>,
        /// Defaulted so a pre-1.2.0 row carrying `tokens_in` (the
        /// pre-1.2.0 name, intentionally not aliased; see C4) reads
        /// as `input_tokens: 0` rather than failing. The legacy value
        /// is silently dropped; the snapshot tests assert this is the
        /// documented behaviour so a future revert can't pass tests
        /// accidentally.
        #[serde(default)]
        input_tokens: u32,
        /// See [`Self::LlmResponse::input_tokens`] for the legacy
        /// drop note.
        #[serde(default)]
        output_tokens: u32,
        #[serde(default, skip_serializing_if = "is_zero_u32")]
        cache_creation_input_tokens: u32,
        #[serde(default, skip_serializing_if = "is_zero_u32")]
        cache_read_input_tokens: u32,
        latency_ms: u64,
        #[serde(default)]
        agent_id: String,
        /// See the corresponding field on
        /// [`Self::LlmRequest::credential_id`]. Populated on emit
        /// from the same Agent state so a `LlmRequest` and its
        /// paired `LlmResponse` always agree.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        credential_id: Option<String>,
        /// Cost of input tokens in USD micros (1 USD = 1_000_000
        /// micros), floor-rounded. `None` if the (provider, model)
        /// pair is missing from the baked pricing table.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        input_cost_usd_micros: Option<u64>,
        /// Cost of output tokens in USD micros, floor-rounded. Same
        /// `None` semantics as [`Self::LlmResponse::input_cost_usd_micros`].
        #[serde(default, skip_serializing_if = "Option::is_none")]
        output_cost_usd_micros: Option<u64>,
        /// `input_cost_usd_micros + output_cost_usd_micros`, computed
        /// once at emit time so SIEM consumers do not have to redo the
        /// arithmetic. `None` if either operand is `None`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        total_cost_usd_micros: Option<u64>,
        /// What the call would have cost at the pricing table's API
        /// rates, for a call that is not billed by the token: one made
        /// on a plan. It is an estimate from the row's token counts.
        /// Nothing was billed, and the three `*_cost_usd_micros`
        /// fields above stay `None`. `None` on a call that was billed,
        /// on a plan call whose model has no price entry, and on rows
        /// written before the field.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        estimated_cost_usd_micros: Option<u64>,
        /// The call's cost in the currency its provider publishes its
        /// prices in, for a provider that does not price in USD, and
        /// the rate it was converted to USD at. The three
        /// `*_cost_usd_micros` fields are that conversion, and `None`
        /// when no rate was set. Absent for a USD price, and on rows
        /// written before the field.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        billed: Option<BilledCost>,
        /// See [`Self::LlmRequest::sender_id`]. Populated on emit from
        /// the same inbound identity so a `LlmRequest` and its paired
        /// `LlmResponse` always agree on the human principal.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sender_id: Option<String>,
        /// See [`Self::LlmRequest::step`]: the same value as on the
        /// request this row answers.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        step: Option<String>,
        /// Set when Wirken did not make this call and did not see it: a
        /// child process made it and reported it. The row then has no
        /// [`Self::LlmRequest`], its `request_id` is the id the child
        /// gave the reply, and its token counts and `latency_ms` are
        /// what the child's output stream showed. Absent on every call
        /// Wirken made itself, and on rows written before the field.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reported: Option<ReportedCall>,
    },
    /// A child process that runs a turn sent its opening message: the
    /// tools it has, the tool servers it reached and what it
    /// authenticates with, as it said them, before any model call of
    /// the turn. Written for every child that opens, the ones refused
    /// on this message included, so what a child had is on the chain
    /// whether or not it went on.
    ChildOpened {
        #[serde(default)]
        agent_id: String,
        /// The step of a run the child was started for.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        step: Option<String>,
        /// Every tool the child listed, by the name it gave.
        tools: Vec<String>,
        /// Every tool server it listed, with its status. `None` when
        /// the message named none.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        servers: Option<Vec<ChildToolServer>>,
        /// See [`ReportedCall::key_source`].
        #[serde(default, skip_serializing_if = "Option::is_none")]
        key_source: Option<String>,
        /// The model the child said it would use.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        model: Option<String>,
        /// Why the turn was refused on this message, when it was.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        refused: Option<String>,
    },
    /// The model call an [`Self::LlmRequest`] started failed: the
    /// request was refused before it was sent, the provider answered
    /// with an error status, or the request could not be sent or its
    /// answer read. Written in place of the paired [`Self::LlmResponse`],
    /// with the same `request_id`, and the turn ends with the error.
    ///
    /// `error` is the error as the runtime saw it, cut to a bounded
    /// length; one that carries a stored secret is replaced by a
    /// notice naming the credential.
    LlmRequestFailed {
        request_id: String,
        error: String,
        latency_ms: u64,
        #[serde(default)]
        agent_id: String,
        /// See [`Self::LlmRequest::credential_id`].
        #[serde(default, skip_serializing_if = "Option::is_none")]
        credential_id: Option<String>,
        /// See [`Self::LlmRequest::sender_id`].
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sender_id: Option<String>,
    },
    /// A per-agent spend ceiling was reached for the current budget
    /// window. Emitted by the runtime's pre-LLM-call budget gate,
    /// before any `LlmRequest` for the gated call, so the pairing
    /// invariant holds: every `LlmRequest` has a paired `LlmResponse`
    /// or a call error, never a budget block between them. `action`
    /// distinguishes an alert (the call proceeded) from a block (the
    /// call was refused). `window_spend_usd_micros` is the agent's
    /// accumulated spend in the window at gate time;
    /// `ceiling_usd_micros` is the configured limit; `window` is the
    /// window unit label (`hour` / `day` / `week`). Cost is in USD
    /// micros (1 USD = 1_000_000), the same unit as the
    /// `*_cost_usd_micros` fields on `LlmResponse`.
    BudgetExceeded {
        #[serde(default)]
        agent_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        credential_id: Option<String>,
        window_spend_usd_micros: u64,
        ceiling_usd_micros: u64,
        window: String,
        action: BudgetAction,
        /// The MCP tool whose call the budget gate turned away, when
        /// the gate fired on a tool call rather than on inference.
        ///
        /// `None` for an inference block, which is where this gate
        /// started and remains the common case. Spend is not a
        /// permission tier and this row is not a denial: it says the
        /// window's ceiling was reached, and names what reached it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tool: Option<String>,
        /// Present when the ceiling this row reports is the model-time
        /// one. The USD fields then carry the window's USD spend and
        /// the USD ceiling beside it, `0` where the budget sets none,
        /// and are not what was reached. Absent on a USD row, which
        /// reads and serializes as it did before this field existed.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        model_time: Option<BudgetModelTime>,
        /// Present when the ceiling this row reports is the cumulative
        /// token one. The USD fields carry the window's USD spend and
        /// ceiling beside it (`0` where none is set).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tokens: Option<BudgetTokens>,
        /// Present when the row reports a model call that could not be
        /// counted against the USD ceiling, not a ceiling reached: its
        /// model has no price, or is priced in a currency with no USD
        /// rate set. `action` is `blocked` under a block budget, which
        /// refused the call, and `alerted` under an alert budget, which
        /// let it run uncounted. The USD fields carry the window's spend
        /// and the ceiling, and are not what was reached.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        uncounted: Option<BudgetUncounted>,
    },
    /// Permission denial recorded by the harness. `action_key` is
    /// the canonical key under which an operator can grant approval
    /// (e.g., `shell:curl`); kept alongside `tool` so reviewers can
    /// map the denial back to a permissions.db entry without having
    /// to reparse tool arguments. `denial_source` distinguishes a
    /// tier gate from an org-policy block; `tier` is populated only
    /// when `denial_source == Tier` (the prior shape conflated the
    /// two by overloading the tier string with the sentinel
    /// `"org_policy"`).
    PermissionDenied {
        tool: String,
        /// Defaulted for rows written before this field existed; old
        /// audit events deserialize with an empty key so a pre-upgrade
        /// session log stays readable.
        #[serde(default)]
        action_key: String,
        /// Default `Tier` so pre-1.2.0 rows (which only carried a
        /// `tier: String` field) deserialize cleanly.
        #[serde(default)]
        denial_source: DenialSource,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tier: Option<String>,
        agent_id: String,
        trigger: Option<String>,
        /// Which surface mediated the operator decision, when one
        /// did. `None` for tier-gate or org-policy denials that
        /// short-circuited without operator interaction (the
        /// pre-slice default and the `approval_gate == None`
        /// agent path); `Some` when an [`ApprovalGate`] returned
        /// `Denied` or timed out. SIEM detections separate
        /// "denied because of policy" (`denied_via == None`) from
        /// "operator explicitly refused" (`denied_via == Some(_)`)
        /// using this field alone.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        denied_via: Option<ApprovalSource>,
        /// Operator-supplied reason on a `Denied` outcome, or a
        /// synthetic reason like `"approval timeout"` on a
        /// `Timeout` outcome. `None` when the denial path is
        /// non-operator (tier-gate / org-policy). The free-form
        /// content surfaces directly to the LLM as the failed
        /// tool result's output, so anything operator-typed lands
        /// in the conversation.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        denial_reason: Option<String>,
        /// Adapter that delivered the inbound message that drove
        /// the denied tool call. Matches the field on the sibling
        /// `AssistantToolCalls` and `ToolResult` rows so a SIEM
        /// detection pivots on one row instead of joining back to
        /// the inbound message by session_id. `None` for paths
        /// without an inbound adapter (CLI, cron, subagent
        /// recursion).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        adapter_id: Option<String>,
        /// Platform sender that drove the denied tool call. Same
        /// source and `None` semantics as `adapter_id`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sender_id: Option<String>,
        /// What the approval prompt told the operator about where the
        /// `exec` would run, when an operator was asked about one.
        /// `None` for other tools and for denials no operator saw.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exec_location: Option<ExecLocation>,
        /// Verified identity of who declined, as for `approved_by`.
        /// Absent on a policy, tier or timeout denial.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        denied_by: Option<String>,
        /// Unverified display name of who declined.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        denier_display: Option<String>,
        /// The id of the tool call this row is about, the one on its
        /// `AssistantToolCalls` and `ToolResult` rows. Absent on a row
        /// about no call, and on rows written before the field existed.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        call_id: Option<String>,
    },
    /// Operator approved a Tier 2 action. `scope` distinguishes
    /// SQLite-persisted approvals (the default) from session-scoped
    /// approvals which live only in-memory; session-scoped grants
    /// survive a crash only when this event is replayed from the
    /// session log on agent re-wake, which is the only audit-side
    /// trace of their existence.
    ///
    /// `session_id` is populated iff `scope == Session`; the field
    /// is omitted from the wire shape otherwise so SIEM consumers
    /// pivoting on it do not match persisted approvals by accident.
    /// `approved_by` is the verified identity of who approved: a channel
    /// approver's platform user id, `operator:<key id>`, `webchat:<label>`,
    /// a surface label, or the local OS user for a CLI grant. Rows written
    /// before 3.0.0 hold the display name here.
    PermissionApproved {
        action_key: String,
        agent_id: String,
        /// Channel the grant is keyed on. `None` for a one-shot approval
        /// and for rows written before 3.0.0.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        channel: Option<String>,
        approved_by: String,
        /// Unverified display name of who approved.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        approver_display: Option<String>,
        #[serde(default)]
        scope: ApprovalScopeKind,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session_id: Option<String>,
        /// Which surface mediated the operator's approval. `None`
        /// for pre-slice rows and for non-operator approval paths
        /// (none ship today, but the field is `Option` so any
        /// future automation path stays representable). `Some` for
        /// every `ApprovalGate`-driven approval starting with the
        /// stdin gate slice. Distinct from `approved_by` which
        /// carries the actor label (operator's name when known);
        /// `approved_via` carries the mediation surface so a SIEM
        /// detection can pivot per-surface without parsing
        /// free-form actor strings.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        approved_via: Option<ApprovalSource>,
        /// Adapter that delivered the inbound message that drove
        /// the approved tool call. See
        /// [`SessionEvent::PermissionDenied::adapter_id`] for the
        /// same-row attribution rationale.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        adapter_id: Option<String>,
        /// Platform sender that drove the approved tool call.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sender_id: Option<String>,
        /// Tier the approved action resolves to, matching
        /// [`Self::PermissionDenied::tier`]. Only Tier 2 keys are
        /// storable, so a persisted grant naming anything else is a
        /// row the gate will never read; recording the tier is what
        /// lets a reviewer see that from the chain rather than by
        /// re-deriving it from the key.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tier: Option<String>,
        /// Window the grant carries. `None` for a session-scoped
        /// grant, whose expiry is the `wirken_time::FOREVER`
        /// sentinel rather than a date anything reads.
        #[serde(
            with = "wirken_time::serde_z::option",
            default,
            skip_serializing_if = "Option::is_none"
        )]
        expires_at: Option<Timestamp>,
        /// What the approval prompt told the operator about where the
        /// `exec` would run. The chain records what the operator was
        /// told as well as what ran; `sessions verify` compares this
        /// with the next `exec` result's [`SandboxProvenance`] and
        /// reports a disagreement. `None` for other tools.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exec_location: Option<ExecLocation>,
        /// The id of the tool call this row is about, the one on its
        /// `AssistantToolCalls` and `ToolResult` rows. Absent on a row
        /// about no call, and on rows written before the field existed.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        call_id: Option<String>,
        /// The id of the grant this row made, which `allowed_by` on a
        /// [`Self::ToolResult`] names. Absent on rows written before the
        /// field existed.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        grant_id: Option<String>,
    },
    /// An approval attempt was refused because the caller had no
    /// authority to make it.
    ///
    /// Not a denial of the underlying action, which
    /// [`Self::PermissionDenied`] covers, and not a refusal of the
    /// key, which the store answers with an error to its caller.
    /// This is somebody trying to decide an approval that was not
    /// theirs to decide: an actor who is not on the channel's
    /// approver list, or a page deciding a request that belongs to
    /// another channel or another conversation.
    ///
    /// Before this the three refusals left a warn-level log and
    /// nothing on the chain, so a detection could not count attempts.
    /// Attempts are the interesting number: one is a misconfigured
    /// client, a run of them from one caller is not.
    PermissionApprovalRefused {
        /// The request the caller tried to decide.
        request_id: String,
        /// Action the request was raised for, when the queue still
        /// holds it. `None` when the request id matched nothing,
        /// which is itself worth seeing: a caller naming ids that do
        /// not exist is enumerating.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        action_key: Option<String>,
        /// Who tried. A platform principal for a channel adapter, or
        /// the webchat browser session.
        caller: String,
        /// Why the caller had no authority.
        reason: ApprovalRefusalReason,
        /// Adapter the attempt arrived through, when there is one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        adapter_id: Option<String>,
        /// The presser's platform user id, when a channel adapter
        /// relayed the attempt: the audit log's actor column. `None`
        /// for a surface whose caller is a label, and on rows written
        /// before the field was.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        actor_id: Option<String>,
        /// Channel the attempt arrived on: the audit log's channel
        /// column. `None` on rows written before the field was.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        channel: Option<String>,
    },
    /// `wirken update` replaced the running binary with a release, or
    /// `wirken update --rollback` restored the binary an update had
    /// replaced.
    ///
    /// Written to the `gateway-install` lane, outside any session,
    /// right after the file is swapped, and sealed with a chain head.
    /// It records that this install's operator ran the command and what
    /// was checked; it does not prove the bytes on disk were never
    /// changed by other means, which anyone who can write the install
    /// directory can do.
    BinaryInstalled {
        from_version: String,
        to_version: String,
        /// sha256 of the binary now installed.
        binary_sha256: String,
        /// `wirken-<target>`'s target triple.
        target: String,
        /// Fingerprint (`SHA256:...`) of the release key that signed the
        /// manifest the binary's sha256 was checked against. On a
        /// rollback, the key recorded when the restored binary was set
        /// aside; absent when none was.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        verifying_key: Option<String>,
        rollback: bool,
    },
    /// `wirken update` was invoked inside a Wirken `exec` (the
    /// `WIRKEN_EXEC` marker was set) and refused before it fetched,
    /// read or wrote anything, whichever of its forms was asked for.
    ///
    /// Written to the `gateway-install` lane like [`Self::BinaryInstalled`]
    /// and sealed the same way, so an operator can see that a model
    /// tried to check for, install or roll back a release through a
    /// command they approved for something else. Forwarded to a SIEM
    /// by default.
    UpdateRefused {
        /// What was asked for: `check`, `install` or `rollback`.
        invocation: String,
        /// Why it was refused: `inside_exec`.
        reason: String,
    },
    /// `wirken sessions verify` found an approval whose prompt said one
    /// place for an `exec` while the command ran in another.
    ///
    /// Written by verify to the `gateway-verify` lane, not to the
    /// session it verified, which stays as it was recorded. The pair it
    /// names is the approval row's [`ExecLocation`] and the next `exec`
    /// result's [`SandboxProvenance`] on that session. Forwarded to a
    /// SIEM by default, so the finding reaches a SOC without the
    /// approval rows, which are not.
    ExecLocationDisagreement {
        /// The session the approval and the exec are on.
        verified_session_id: String,
        /// The approval row, by its sequence number on that session.
        approval_seq: u64,
        /// The `exec` result row it was paired with.
        result_seq: u64,
        /// What the approval prompt told the operator.
        told: ExecLocation,
        /// Where the command ran.
        ran: SandboxProvenance,
        /// The agent the approval was for.
        agent_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        adapter_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sender_id: Option<String>,
    },
    /// An operator removed a stored grant.
    ///
    /// Distinct from [`Self::PermissionGrantExpired`], which is a
    /// window running out, and from the sweep, which removes rows the
    /// gate could never read. Nothing here ran out and nothing was
    /// inert: somebody decided the grant should stop, and the row is
    /// the only record that the decision was taken, because the
    /// store's DELETE leaves nothing behind.
    ///
    /// `expires_at` is the window the removed row carried, so a
    /// reviewer can see how much of a grant was cut short. `None`
    /// when no row was there to remove, which is recorded rather
    /// than skipped: a revoke naming a key that was never granted is
    /// worth seeing, and it is indistinguishable afterwards from one
    /// that never ran.
    PermissionRevoked {
        action_key: String,
        agent_id: String,
        /// Channel the grant is keyed on. `None` for a one-shot approval
        /// and for rows written before 3.0.0.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        channel: Option<String>,
        /// Who asked. The local operator for a CLI revoke.
        revoked_by: String,
        /// Tier the revoked action resolves to.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tier: Option<String>,
        /// Window the removed row carried, or `None` when there was
        /// no row.
        #[serde(
            with = "wirken_time::serde_z::option",
            default,
            skip_serializing_if = "Option::is_none"
        )]
        expires_at: Option<Timestamp>,
    },
    /// A persisted grant was written over a row that already
    /// existed for the same `(action_key, agent_id)`. Distinct from
    /// [`Self::PermissionApproved`], which means no row was there
    /// before.
    ///
    /// The distinction is the point. Both write the same table with
    /// the same `INSERT OR REPLACE`, so the store keeps only the
    /// current window and the previous one is gone the moment the
    /// replacement lands. Recording `previous_expires_at` next to
    /// `expires_at` puts the window that was discarded in the chain,
    /// which is the only place it survives. A reviewer asking "how
    /// long has this key been continuously granted" reads a run of
    /// these rows; without them a key granted once and renewed
    /// twenty times is indistinguishable from one granted
    /// yesterday.
    ///
    /// Session-scoped grants never emit this. Their expiry is the
    /// `wirken_time::FOREVER` sentinel and re-granting one is
    /// idempotent, so there is no window to have discarded.
    PermissionRenewed {
        action_key: String,
        agent_id: String,
        /// Channel the grant is keyed on. `None` for a one-shot approval
        /// and for rows written before 3.0.0.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        channel: Option<String>,
        approved_by: String,
        /// Expiry the replaced row carried. Serializes RFC3339.
        #[serde(with = "wirken_time::serde_z")]
        previous_expires_at: Timestamp,
        /// Expiry the replacement row carries.
        #[serde(with = "wirken_time::serde_z")]
        expires_at: Timestamp,
        /// Which surface mediated the renewal. See
        /// [`Self::PermissionApproved::approved_via`].
        #[serde(default, skip_serializing_if = "Option::is_none")]
        approved_via: Option<ApprovalSource>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        adapter_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sender_id: Option<String>,
        /// The id of the grant this row made, which `allowed_by` on a
        /// [`Self::ToolResult`] names. Absent on rows written before the
        /// field existed.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        grant_id: Option<String>,
    },
    /// A stored grant was consulted, found lapsed, and dropped. The
    /// tool call that triggered the lookup falls back to prompting.
    ///
    /// Emitted by the runtime's tier gate, not by the store: the
    /// store is shared across sessions and holds no session handle,
    /// while the lapse is only interesting attached to the call that
    /// hit it.
    ///
    /// This is the row that separates "the operator never granted
    /// this" from "the operator granted this and the window ran
    /// out". Both surface to the agent as the same prompt, and
    /// before this variant existed both left the same trace in the
    /// chain, which was none: the store deleted the row and said
    /// nothing. A grant lapsing mid-task and a grant never made are
    /// different operator situations and the second one is not
    /// worth investigating.
    PermissionGrantExpired {
        action_key: String,
        agent_id: String,
        /// Channel the grant is keyed on. `None` for a one-shot approval
        /// and for rows written before 3.0.0.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        channel: Option<String>,
        /// Tool whose call consulted the lapsed grant. `None` when
        /// the sweep found it, because no call was involved.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tool: Option<String>,
        /// Tier label the action resolved to, matching
        /// [`Self::PermissionDenied::tier`]. `None` from the sweep,
        /// which sees a stored key rather than a typed action and
        /// cannot recover the tier from it without guessing.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tier: Option<String>,
        /// Expiry the dropped row carried. Always in the past
        /// relative to the row's own `ts`.
        #[serde(with = "wirken_time::serde_z")]
        expired_at: Timestamp,
        /// What noticed. A lapse found at a call is a grant that ran
        /// out under an agent doing work; one found by the sweep sat
        /// idle past its window and nothing asked. Same row removed,
        /// different thing happened, and a reviewer chasing an
        /// interrupted task wants only the first.
        #[serde(default)]
        detected_by: GrantExpiryDetection,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        adapter_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sender_id: Option<String>,
    },
    /// A stored grant was dropped because its action key is not one
    /// the gate can ever read.
    ///
    /// Distinct from [`Self::PermissionGrantExpired`]: nothing about
    /// this row ran out. It names an action that is Tier 1, allowed
    /// with no lookup, or Tier 3, which prompts without consulting
    /// storage, so it was inert from the moment it was written and
    /// would have stayed inert.
    ///
    /// Emitted only by the store's open-time sweep. The write path
    /// refuses these keys outright, so the rows that exist were
    /// written by an older build, or by a build whose tier model
    /// placed the key differently. That is why the sweep exists: an
    /// operator who upgraded still has the rows, and
    /// `wirken permissions list` was still showing them as grants.
    PermissionGrantPruned {
        action_key: String,
        agent_id: String,
        /// Channel the grant is keyed on. `None` for a one-shot approval
        /// and for rows written before 3.0.0.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        channel: Option<String>,
        /// Expiry the dropped row carried, past or future. Recorded
        /// because it is what the operator would have seen listed.
        #[serde(with = "wirken_time::serde_z")]
        expires_at: Timestamp,
    },
    /// A sub-agent session was bound to its runtime constraints,
    /// written on the child's own chain at wake, before its first
    /// `LlmRequest`.
    ///
    /// The child's session id is `{parent_session}#sub-N` and carries
    /// nothing else about what made the child different: the agent it
    /// was woken as, and the tool set its parent's ceiling narrowed it
    /// to, were runtime values held only in memory. Anything rebuilding
    /// the child from its session alone therefore rebuilt the wrong
    /// agent with the wrong tools, which is why `wirken sessions
    /// verify` reported a `tools_hash` divergence on every sub-agent
    /// session.
    ///
    /// This row makes a child session self-contained. `parent_session_id`
    /// is recorded for correlation, not for lookup: nothing reads the
    /// parent's chain to interpret this row, and the parent's
    /// [`Self::SubagentSpawned`] row is unchanged and independent.
    /// Comparing the two is a separate question from being able to
    /// read either.
    SubagentSessionBound {
        /// The logical agent this session was woken as. Not derivable
        /// from the session id, whose prefix names the parent.
        agent_id: String,
        /// The parent session that spawned this one. Correlation only.
        parent_session_id: String,
        /// Nesting depth, 1 for a direct child.
        depth: usize,
        /// The ceiling's permission-tier cap, as a tier label.
        max_permission_tier: String,
        /// Tool names the parent's ceiling narrowed the child to: the
        /// `restrict_tools` clamp.
        tools_granted: Vec<String>,
        /// Names of the tools actually offered to the model after the
        /// clamp and the per-skill profile filter. A subset of
        /// `tools_granted` whenever the profile removes more.
        offered_tools: Vec<String>,
    },
    /// Session-scoped approvals were cleared for `session_id`.
    /// Emitted once per session end (clean shutdown or crash
    /// recovery) so a replay path sees the boundary and does not
    /// re-establish entries that were intentionally let go.
    /// `count` is the number of in-memory rows that were dropped;
    /// `reason` is a stable snake_case label (`"session_end"`,
    /// `"session_replaced"`, `"operator_revoke"`).
    SessionScopedApprovalsCleared {
        session_id: String,
        count: u32,
        reason: String,
    },
    /// A skill entered a phase with a deny overlay active. The
    /// overlay denies the listed tools / egress hosts / filesystem
    /// paths / inference providers for the remainder of the turn or
    /// until the skill calls `wirken_exit_phase`. `skill_id`
    /// attributes the overlay; `phase_name` is the skill-supplied
    /// label (e.g. `"recon"`, `"scoring"`) for operator-readable
    /// audit. `denied` is defaulted on deserialize so a row written
    /// before this variant existed (none today, but future-compat)
    /// reads cleanly.
    PhaseEntered {
        skill_id: String,
        phase_name: String,
        #[serde(default)]
        denied: PhaseDenyContent,
    },
    /// The active phase deny overlay was cleared. Emitted by the
    /// host on every overlay clear: skill-initiated
    /// (`PhaseChange`), turn-end auto-exit (`TurnEnd`), or
    /// skill-unload (`SkillUnloaded`). `phase_name` matches the
    /// phase named by the most recent `PhaseEntered` event for the
    /// same `skill_id`; replay walks `PhaseEntered`/`PhaseExited`
    /// pairs last-event-wins to reconstruct the active overlay.
    PhaseExited {
        skill_id: String,
        phase_name: String,
        #[serde(default)]
        reason: PhaseExitReason,
    },
    /// Skill-permission-block denial recorded by the harness. Distinct
    /// from `PermissionDenied` (which is tier-based, operator-approval
    /// shaped). This event fires when an agent's effective per-skill
    /// `permissions:` profile rejects a request: a tool not in
    /// `tools.allow`, a host not in `egress.domains`, a path not in
    /// `filesystem.{read,write}_paths`, or a provider not in
    /// `inference.allow`. `axis` names which axis fired; `requested`
    /// is the bare resource string (tool name, hostname, path,
    /// provider name); the agent's identity and the surrounding
    /// trigger message are kept for post-hoc audit.
    SkillPermissionDenied {
        axis: String,
        requested: String,
        agent_id: String,
        trigger: Option<String>,
        /// Why the call was denied: by the base permission profile
        /// (`Profile`, the pre-slice-2 default) or by an active
        /// phase deny overlay (`Phase { phase_name }`). Defaulted on
        /// deserialize so a row written before this field existed
        /// reads back as `Profile`, matching the only deny path the
        /// pre-upgrade emit produced.
        #[serde(default)]
        denied_reason: SkillDeniedReason,
        /// The request method, upper-cased, when the refused call was
        /// an `http_request`. Absent on every other axis and on rows
        /// written before the field existed.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        method: Option<String>,
        /// The request host when the refused call was an
        /// `http_request`, on every axis it can be refused on, so a
        /// rule reading `host` sees the method refusals as well as
        /// the `egress` ones. Absent otherwise.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        host: Option<String>,
        /// The id of the tool call this row is about, the one on its
        /// `AssistantToolCalls` and `ToolResult` rows. Absent on a row
        /// about no call, and on rows written before the field existed.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        call_id: Option<String>,
    },
    /// Zirkel: the librarian ran a perspective-expansion turn for
    /// `topic`. `perspectives` carries the ephemeral noun-phrase
    /// labels produced by the LLM from concatenated Wikipedia
    /// section headings; the labels are not persisted in the
    /// candidates table or anywhere else outside the audit chain.
    /// `expansion_id` is a fresh UUID minted once per turn and
    /// threaded through every subsequent `HttpFetch` and
    /// `CandidateScored` event the turn caused, so a downstream
    /// auditor can reconstruct what the expansion actually fetched.
    /// Zirkel: a perspective-expansion turn was attempted for
    /// `topic` but cut by the orchestrator before any retriever
    /// fetch. Distinct from a successful `PerspectiveExpansion`
    /// emission so a downstream auditor can count "expansion
    /// rejected" events directly. `reason` is a stable snake_case
    /// label (today: `"over_budget"`) so consumers can group by
    /// rejection cause without re-parsing free text.
    PerspectiveSkipped {
        run_id: String,
        topic: String,
        reason: String,
    },
    PerspectiveExpansion {
        run_id: String,
        topic: String,
        perspectives: Vec<String>,
        expansion_id: String,
        /// Labels the LLM emitted that slug-collided with an earlier
        /// label and were therefore not dispatched. The orchestrator
        /// folds labels to slugs to derive synthetic
        /// `SourceConfig.name` values; two slug-identical labels
        /// would name the same fetch and overstate the turn's
        /// coverage. Recorded here so a downstream auditor sees the
        /// LLM emitted them and the orchestrator dropped them.
        /// Empty when no collisions occurred. Defaulted on
        /// deserialize for forward-compat with rows written before
        /// the field existed.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        dropped_for_collision: Vec<String>,
    },
    /// Zirkel orchestrator: an HTTP fetch went out through the policed
    /// transport. `source` is the source's name in `sources.toml`;
    /// `host` is the URL host. `bytes` is the response payload size on
    /// success, `0` on transport-layer denial. `outcome` distinguishes
    /// success / `egress_denied` / `rate_limited` / `http_error_<code>`
    /// / `network_error`.
    HttpFetch {
        source: String,
        host: String,
        url: String,
        /// Closed-set outcome label. SIEM consumers group on this
        /// without parsing the prior free-form string.
        outcome: HttpFetchOutcome,
        /// Server-side HTTP status when `outcome == HttpError`.
        /// `None` for transport-layer outcomes (success counted via
        /// `Success`, but no code is recorded; egress denial, rate
        /// limit, and network errors have no status code).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        http_status_code: Option<u16>,
        /// Response payload size on success. Zero on any non-success
        /// outcome (egress denial, rate limit, HTTP error, network
        /// error). The overload is preserved from the pre-1.2.0 shape
        /// so the existing `bytes_total` aggregations stay accurate
        /// against new and old rows alike.
        bytes: u64,
        run_id: Option<String>,
        /// Correlates this fetch with a perspective-expansion turn.
        /// `Some` when the fetch was driven by a synthetic
        /// per-perspective `SourceConfig`; `None` for the default
        /// manifest-only loop. Defaulted on deserialize so audit rows
        /// written before the field existed read cleanly.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expansion_id: Option<String>,
        /// Agent that drove the fetch. `None` when the fetcher ran
        /// outside an agent turn (cron orchestrator, ad-hoc run).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        agent_id: Option<String>,
        /// Skill that owns the fetcher (e.g. `zirkel`). `None` when
        /// the fetcher is not skill-attributable.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        skill_name: Option<String>,
    },
    /// Zirkel: a fetched item passed exclusion + keyword screening and
    /// landed in the candidates table with its keyword-match score.
    /// `keyword_match_score` is the count of distinct keyword matches.
    /// The LLM-relevance pass emits a separate `CandidateLlmScored`
    /// event after this one — the two-event split keeps each pass
    /// independently auditable, so a failed LLM pass leaves the
    /// keyword event in the chain rather than orphaning the candidate.
    /// `matched_keywords` is the list of matched keyword strings, kept
    /// verbatim so the chain-verifier can replay the screening
    /// decision. Serialized as a JSON array of strings (1.2.0+); the
    /// pre-1.2.0 shape was a JSON-encoded string (a stringified
    /// array).
    CandidateScored {
        run_id: String,
        candidate_id: i64,
        keyword_match_score: u32,
        matched_keywords: Vec<String>,
        /// Correlates this candidate with a perspective-expansion
        /// turn. Same semantics as on `HttpFetch`: `Some` only for
        /// candidates landed under a synthetic per-perspective
        /// `SourceConfig`. Defaulted on deserialize.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expansion_id: Option<String>,
    },
    /// Zirkel: the LLM relevance pass scored a candidate.
    /// `llm_relevance_score` is 0–100. `matched_keyword` is the single
    /// user keyword the LLM identified as the strongest signal (one of
    /// the keywords in the matched-keywords list from the keyword
    /// pass). `why_surfaced` is the LLM's one-line rationale.
    CandidateLlmScored {
        run_id: String,
        candidate_id: i64,
        llm_relevance_score: u32,
        matched_keyword: String,
        why_surfaced: String,
    },
    /// Zirkel: the user marked a candidate as kept from the digest.
    /// Emitted by C-Signal when the keep button (or numbered reply) is
    /// processed.
    CandidateKept {
        run_id: String,
        candidate_id: i64,
        via: String,
    },
    /// Zirkel: the user marked a candidate as skipped, or the
    /// orchestrator dropped it pre-scoring (exclusion match, score 0,
    /// dedup hit). `reason` distinguishes user-skipped /
    /// exclusion_match / score_zero / duplicate_url.
    CandidateSkipped {
        run_id: String,
        url_hash: HashHex,
        source: String,
        reason: String,
    },
    /// Zirkel: a per-run cluster was named by the LLM (C-LLM scope).
    ThemeNamed {
        run_id: String,
        theme_id: i64,
        name: String,
        member_count: u32,
    },
    /// Zirkel: the interests file changed between runs. `before_hash`
    /// is the hash recorded on the previous run's snapshot;
    /// `after_hash` is the current hash. Emitted at the start of every
    /// run that detects a delta.
    InterestsEdited {
        before_hash: HashHex,
        after_hash: HashHex,
    },
    /// Compaction event from the context engine. On a trim round
    /// (`via_model: false`) the `extracts` are structured counts of
    /// what was trimmed. On `via_model: true` the row records a model's
    /// summary of the trimmed messages, placed in the model's context
    /// after the trim round's aggregate: `extracts.summary` is its
    /// text as the model returned it, `spans` is empty, and the
    /// aggregate does not count the row as a trim round.
    Compaction {
        spans: Vec<u64>,
        extracts: serde_json::Value,
        via_model: bool,
        /// Agent whose context engine produced this compaction.
        #[serde(default)]
        agent_id: String,
        /// LLM provider used to summarise when `via_model: true`.
        /// `None` for the deterministic structured-extract path
        /// (`via_model: false`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        provider: Option<String>,
        /// LLM model used to summarise when `via_model: true`. Same
        /// `None` semantics as `provider`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        model: Option<String>,
    },
    /// External-tool output ingested into a run as model-visible
    /// context, recorded at `TrustLevel::ExternalTool`. First and only
    /// producer today: the Lyrik Semgrep-seed pass, whose parsed
    /// seed set enters the assessment turns. `items` carries the
    /// ingested content verbatim (parallel to `Compaction::extracts`)
    /// so the evidence row is self-contained proof of exactly what
    /// external bytes entered, not merely a hash. The model later reads
    /// the individual seed files via `read_file`, logged at `Tool`;
    /// that read-side dual-labeling is deliberately partial: the read
    /// path labels by tool, not by the provenance of what it read.
    ExternalToolOutput {
        /// External tool that produced the output (e.g. `semgrep`).
        tool: String,
        /// Run that ingested it (the Lyrik run id).
        run_id: String,
        /// Count of ingested items (seed count). Redundant with
        /// `items` length but cheap for SIEM consumers that do not
        /// parse the payload.
        item_count: u32,
        /// The ingested items as structured JSON (the parsed seed set).
        /// Self-contained content, parallel to `Compaction::extracts`.
        items: serde_json::Value,
        /// Provenance of the producer when it has one: the bundled
        /// ruleset sha for Semgrep. `None` for producers without a
        /// pinned ruleset.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ruleset_sha: Option<String>,
        /// Agent (run) that ingested the output.
        #[serde(default)]
        agent_id: String,
    },
    /// Periodic chain-head signature by the agent's identity: proof
    /// that the chain up to `chain_head_seq` is intact.
    ///
    /// `signature` is Ed25519 and `signer_pubkey` the 32-byte key that
    /// made it. A version 2 row also carries `pq_signature`, by the
    /// algorithm `pq_alg` names, and `pq_signer_key_id`, the SHA-256 of
    /// that algorithm's public key; both signatures are over the same
    /// message. A version 1 row carries neither and serializes without
    /// the four fields below.
    Attestation {
        chain_head_seq: u64,
        chain_head_hash: HashHex,
        signature: HexBytes,
        signer_pubkey: HashHex,
        /// Layout of the signed message. Absent on a row means 1.
        #[serde(
            default = "attestation_version_1",
            skip_serializing_if = "is_attestation_version_1"
        )]
        version: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pq_alg: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pq_signature: Option<HexBytes>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pq_signer_key_id: Option<HashHex>,
    },
    /// Gateway-keyed signature over a contiguous range of this
    /// session's chain. Emitted at session boundaries and on a
    /// checkpoint cadence so an offline verifier with the gateway's
    /// audit public key can prove the recorded hashes are this
    /// gateway's record. Distinct from `Attestation`, which uses a
    /// per-agent identity key.
    ///
    /// `sequence_range` covers `[start, end]` inclusive: the seqs of
    /// the events the head anchors. `prev_chain_hash` is the chain
    /// hash at `start - 1`, or the empty string when this head
    /// covers from seq 0. `current_chain_hash` is the chain hash at
    /// `end`. The signature is over the canonical message defined in
    /// [`crate::signing::build_signed_message`] and binds in
    /// [`crate::signing::CHAIN_HEAD_SCHEMA_VERSION`] so a future
    /// payload-layout bump does not silently invalidate old heads.
    /// `signing_pubkey` is the hex-encoded 32-byte Ed25519 public
    /// key that produced the signature; the verifier reads it from
    /// the event itself for offline replay.
    ChainHead {
        reason: ChainHeadReason,
        sequence_range_start: u64,
        sequence_range_end: u64,
        prev_chain_hash: HashHex,
        current_chain_hash: HashHex,
        signature: HexBytes,
        signing_pubkey: HashHex,
        schema_version: u32,
        /// The chain hash this head's range used to end on, when the
        /// range was rewritten under a head that had already signed
        /// it.
        ///
        /// Present only on a [`ChainHeadReason::Redaction`] head.
        /// Together with `superseded_signature` it is the evidence
        /// that a rewrite happened: an auditor holding the old head
        /// can see the range it signed and the hash it signed it to,
        /// and see that neither matches what is on disk now. Additive
        /// and defaulted, so heads written before this field read
        /// back with `None`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        superseded_chain_hash: Option<HashHex>,
        /// The signature the superseded head carried, kept beside its
        /// hash so the old head verifies on its own terms without the
        /// old row.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        superseded_signature: Option<HexBytes>,
        /// What the redaction cut, by whom and why. Present only on a
        /// [`ChainHeadReason::Redaction`] head. The two hashes on it
        /// are the rewritten row's, not this head's: they say which
        /// row changed and what it changed to, where the superseded
        /// pair above says which head stopped covering it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        redaction: Option<RedactionRecord>,
        /// The build that opened the session, on a `SessionStart` head
        /// written by a binary that named its build. Not part of the
        /// signed message; it is covered like any other row content, by
        /// the row hash and the next head over it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        build: Option<BuildIdentity>,
    },
    /// A signed [`SessionEvent::ChainHead`] written on another lane,
    /// recorded on [`GATEWAY_HEADS_SESSION`] in the same transaction
    /// as the head. `head_seq` is the head row's number on `lane` and
    /// `head_hash` its chain hash. `wirken audit verify` holds each
    /// lane to the newest of these naming it, so rows cut from the end
    /// of a lane, heads included, are a break.
    LaneHeadRecorded {
        lane: String,
        head_seq: u64,
        head_hash: HashHex,
    },
    /// The harness records its current effective system prompt as a
    /// session event before the first
    /// `LlmRequest` of every session, and again whenever the prompt
    /// drifts (e.g., a skill is installed or the default prompt
    /// changes between binary versions). The verifier uses the most
    /// recent `SystemPromptSet` at or before each `LlmRequest` to
    /// reconstruct the exact conversation prefix that was hashed,
    /// so a future system-prompt update does not silently invalidate
    /// every historical session's verification. Sessions whose
    /// `LlmRequest` events have no preceding `SystemPromptSet`
    /// (legacy sessions written before this variant existed) are
    /// reported as `events_unverifiable` rather than divergent.
    SystemPromptSet {
        content: String,
        #[serde(default)]
        agent_id: String,
    },
    /// Record of a [`SessionLog::rewind`] call. Written in the same
    /// transaction as the DELETE so the chain picks up cleanly from
    /// whatever row survived the cut, and numbered `old_last_seq + 1`
    /// so no sequence number is issued twice: the deleted rows'
    /// numbers stay unused. The event is the new chain head, which
    /// means an attestation written after the rewind cryptographically
    /// covers it. An attacker with raw SQLite access can still DELETE
    /// rows without inserting this marker — but an *honest* caller
    /// going through the trait can no longer silently rewrite
    /// history.
    ///
    /// - `old_last_seq` is the sequence number that was at the head
    ///   of the session immediately before the rewind, the highest
    ///   the session had issued.
    /// - `deleted_count` is how many rows the DELETE actually removed.
    /// - `reason` is the caller-supplied justification, stored
    ///   verbatim so a reviewer can search for e.g. "crash recovery".
    Rewind {
        old_last_seq: u64,
        deleted_count: u64,
        reason: String,
    },
    /// Sub-agent spawned by the harness.
    SubagentSpawned {
        child_session_id: String,
        child_agent_id: String,
        tools_granted: Vec<String>,
        /// The ceiling's permission-tier cap, as a tier label.
        ///
        /// The child records the same cap on its own
        /// [`Self::SubagentSessionBound`] row. Recording it here too
        /// is what lets the two be compared: a tier on one side only
        /// is a claim nothing can check.
        ///
        /// `None` on rows written before this field existed. The
        /// cross-check reports the tier as not comparable for those
        /// rather than treating absence as agreement.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_permission_tier: Option<String>,
    },
    /// One session-scoped grant turned off: `action_key` no longer
    /// passes without asking in `session_id`. Written on that session's
    /// lane. Replay drops that key and keeps the session's others.
    SessionGrantRevoked {
        session_id: String,
        action_key: String,
        revoked_by: String,
    },
    /// A `spawn_subagent` call was refused because its round already
    /// held `limit` spawns. Nothing was spawned for it. Written on the
    /// parent's session before the model reads the error result.
    /// `requested` is the number of `spawn_subagent` calls in the
    /// round.
    SubagentSpawnRefused {
        child_agent_id: String,
        limit: u32,
        requested: u32,
    },
    /// Sub-agent result. The parent harness writes this to its own
    /// session AFTER the child completes.
    SubagentResult {
        child_session_id: String,
        output: String,
        status: SubagentStatus,
    },
    /// The session read something of this confidentiality label for
    /// the first time: `sensitivity` is the label, `tool` the call that
    /// read it, or `spawn_subagent` for a child's labels. A woken
    /// session takes its labels back from these rows, so an
    /// `http_request` after a restart is escalated as before it.
    ReadSensitivityObserved { sensitivity: String, tool: String },
    /// The agent's `exempt_exec_mcp_output` setting left `exempted`
    /// labels out of an `http_request` escalation decision. Once per
    /// turn where it does. `still_escalated` is whether other labels
    /// sent the call to the operator anyway.
    ReadSensitivityExempted {
        exempted: Vec<String>,
        still_escalated: bool,
    },
    /// An adapter reported that it delivered an outbound message,
    /// carrying the id the platform assigned to it.
    ///
    /// Appended beside the `message.outbound` row rather than
    /// changing it. That row's `target` is minted before the adapter
    /// has sent anything, so it is a gateway handle and never the
    /// platform's id; `target` here repeats it so the two rows join,
    /// and `message_id` carries what the platform actually called the
    /// message. Without this the platform id existed only in a debug
    /// log line and nothing tied an audit row to the message a reader
    /// can open.
    DeliveryConfirmed {
        /// The `message.outbound` row's target, echoed back by the
        /// adapter through `OutboundMessage.correlationId`. Empty
        /// when the adapter did not echo one, which leaves the
        /// delivery recorded but unjoined rather than guessed.
        target: String,
        /// The platform's own id for the delivered message. For
        /// Slack this is the `ts`, which is also the permalink
        /// component and the thread root.
        message_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        adapter_id: Option<String>,
    },
    /// An adapter reported that it could not deliver an outbound
    /// message. Counterpart to [`SessionEvent::DeliveryConfirmed`];
    /// see there for why the original row is left alone.
    ///
    /// Before this existed a failed send left a `message.outbound`
    /// row indistinguishable from a delivered one, and the error text
    /// the adapter returned was dropped.
    DeliveryFailed {
        /// As [`SessionEvent::DeliveryConfirmed::target`].
        target: String,
        /// The adapter's error text, verbatim.
        error: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        adapter_id: Option<String>,
    },
    /// Backward-compatibility wrapper for the pre-slice-2 audit
    /// log. The 1.2.0 schema splits `actor` into
    /// `actor_kind` + `actor_id` and makes `channel` an
    /// `Option<String>`; pre-1.2.0 rows persisted as plain `actor` +
    /// empty-string `channel`. The `audit_events` SQL view COALESCEs
    /// both wire shapes so existing SIEM consumers see every row.
    ///
    /// Pre-1.2.0 payloads that landed in `session_events` (e.g., from
    /// a 1.1.x writer) are missing `actor_kind` entirely. Reading
    /// them must not break chain verification, which is what 1.5.1
    /// regressed: the variant declared `actor_kind: ActorKind`
    /// without a default, so `serde_json::from_str::<SessionEvent>`
    /// failed with `missing field actor_kind` and halted the audit
    /// writer after three consecutive verify-pass errors.
    ///
    /// The fields below tolerate the pre-1.2.0 shape:
    ///   - `actor_kind` defaults to `Service`. Conservative because
    ///     the rows that lack the field tend to be internal events
    ///     (gateway lifecycle, alarm-log writes). User messages
    ///     written by the pre-1.2.0 path get classified Service
    ///     instead of User; the variant comment treats that
    ///     misclassification as acceptable because the row hashes
    ///     are already sealed and the precise classify-from-actor
    ///     heuristic requires a custom Deserialize (deferred until
    ///     a future schema migration justifies it).
    ///   - `actor_id` aliases `actor` so a pre-split row with
    ///     `{"actor":"alice",...}` populates `actor_id` with the
    ///     original identifier.
    AuditLegacy {
        #[serde(default = "default_legacy_actor_kind")]
        actor_kind: crate::event::ActorKind,
        #[serde(default, alias = "actor")]
        actor_id: String,
        action: String,
        target: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        channel: Option<String>,
        detail: serde_json::Value,
    },
    /// A hook completed its inbound handshake and is now connected.
    /// `signature_status` distinguishes the production path (a
    /// registered pubkey matched in `hook_registry`) from the dev
    /// escape hatch (`WIRKEN_ALLOW_UNREGISTERED_HOOKS=1` accepted an
    /// unregistered peer). The dev path always emits a warning at
    /// the gateway too; this audit row is the durable record.
    HookRegistered {
        hook_id: String,
        hook_type: HookKind,
        #[serde(default)]
        signature_status: HookSignatureStatus,
    },
    /// An adapter process completed its handshake on the gateway's
    /// adapter socket and is connected. Written on the
    /// [`ADAPTER_LIFECYCLE_SESSION`] lane.
    AdapterConnect {
        adapter_id: String,
        channel: String,
        /// Fingerprint of the Ed25519 key the adapter authenticated
        /// with.
        pubkey_fingerprint: String,
    },
    /// An adapter's gateway connection ended. `reason` says whether
    /// the connection's message loop panicked or the connection simply
    /// ended.
    AdapterDisconnect {
        adapter_id: String,
        channel: String,
        pubkey_fingerprint: String,
        reason: AdapterDisconnectReason,
    },
    /// The gateway is restarting an adapter process after `cause`, and
    /// will spawn it again in `delay_ms`. `attempt` counts restarts
    /// since the adapter last stayed connected long enough to reset
    /// the backoff. `connected_for_ms` is how long the run that just
    /// ended was connected, absent when it never connected.
    AdapterRestart {
        adapter_id: String,
        channel: String,
        attempt: u64,
        cause: AdapterRestartCause,
        /// The process's exit status, or why it could not be spawned.
        exit: String,
        delay_ms: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        connected_for_ms: Option<u64>,
    },
    /// The gateway stopped restarting an adapter after `attempts` runs
    /// in a row that ended without connecting. Only a restart of
    /// `wirken run` starts it again.
    AdapterRestartAbandoned {
        adapter_id: String,
        channel: String,
        attempts: u32,
        last_cause: AdapterRestartCause,
        last_exit: String,
    },
    /// An adapter process was started without OS confinement (on a
    /// non-Linux host where Landlock is unavailable), recorded on
    /// [`ADAPTER_LIFECYCLE_SESSION`]. On Linux, a missing Landlock ABI
    /// refuses to start the adapter instead of writing this row.
    AdapterUnconfined {
        adapter_id: String,
        channel: String,
        platform: String,
        reason: String,
    },
    /// An inbound message dropped at the sender allowlist, on the
    /// [`INBOUND_SENDERS_SESSION`] lane. Rate-limited; `suppressed` and
    /// `suppressed_on_lane` count drops since the previous row for this
    /// sender and for the lane.
    InboundSenderRefused {
        channel: String,
        adapter_id: String,
        sender_id: String,
        conversation_id: String,
        reason: InboundRefusalReason,
        suppressed: u64,
        suppressed_on_lane: u64,
    },
    /// `wirken senders add`, on the [`OPERATOR_SENDERS_SESSION`] lane.
    InboundSenderAdded {
        channel: String,
        id: String,
        group: bool,
        label: String,
        /// The local operator, as `wirken permissions` records it.
        added_by: String,
    },
    /// `wirken senders remove`, on the same lane.
    InboundSenderRemoved {
        channel: String,
        id: String,
        group: bool,
        removed_by: String,
    },
    /// `wirken approvers add`, on the [`OPERATOR_APPROVERS_SESSION`] lane.
    ApproverAdded {
        adapter_id: String,
        user_id: String,
        display_name: String,
        /// The local operator, as `wirken permissions` records it.
        added_by: String,
    },
    /// `wirken approvers remove`, on the same lane.
    ApproverRemoved {
        adapter_id: String,
        user_id: String,
        removed_by: String,
    },
    /// `wirken approvers set-chat`, on the same lane.
    ApprovalChatSet {
        adapter_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        previous_conversation_id: Option<String>,
        conversation_id: String,
        set_by: String,
        /// The account UUID set beside a Signal approval chat named by
        /// its number, which the gateway takes as the same
        /// conversation. `None` when none is set.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        account_uuid: Option<String>,
        /// The UUID set before this change, when there was one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        previous_account_uuid: Option<String>,
    },
    /// A `wirken` command that changes what the gateway trusts or runs
    /// completed, on the [`OPERATOR_COMMANDS_SESSION`] lane. Never a
    /// secret value.
    OperatorCommand {
        /// The command, such as `credentials rotate`.
        command: String,
        /// What it changed: a credential, channel, hook, agent, MCP
        /// server, registry root or cron job.
        target: String,
        /// What about it changed, when the command says more than its
        /// name.
        #[serde(default, skip_serializing_if = "String::is_empty")]
        detail: String,
        /// The OS account that ran it, from the process's own uid.
        run_by: String,
    },
    /// An operator command refused inside a Wirken `exec`, on that
    /// command's lane.
    OperatorCommandRefused {
        /// `senders`, `approvers`, or an authority-changing command on
        /// the operator lane, such as `permissions`.
        command: String,
        /// The subcommand.
        invocation: String,
        /// Why it was refused: `inside_exec`.
        reason: String,
    },
    /// `wirken run` could not open the session store it asks whether a
    /// session is live, so no session-scoped grant is served until it
    /// restarts. On the permissions lane, sealed by a chain head.
    SessionLivenessUnavailable {
        /// The open error.
        error: String,
    },
    /// The recorders watching this lane, live or not. Written before a
    /// lane's first turn and again when the set changes, and at the
    /// start of a `wirken proxy run`, so a quiet lane can be told from
    /// one the chain could not see.
    ObservationSources { sources: Vec<ObservationSource> },
    /// One request an `exec` sent to the host a credential granted to
    /// the agent's `exec` is bound to, made by the gateway with the
    /// credential set. Written before the request is made, on the
    /// session's lane. Never the value.
    ExecCredentialInjected {
        agent_id: String,
        credential: String,
        host: String,
        method: String,
        path: String,
    },
    /// One request on an `exec`'s injected route turned away, with why.
    ExecInjectRefused {
        agent_id: String,
        credential: String,
        host: String,
        method: String,
        path: String,
        reason: McpInjectRefusal,
    },
    /// What a `write_file` or an `exec` changed in the agent's
    /// workspace, on the session's lane after the call. The content
    /// each change replaced is kept, encrypted under a key of its own,
    /// for `wirken agents rollback`.
    ///
    /// - `agent_id` is the agent whose workspace it is. A sub-agent's
    ///   lane names its parent; this names the child.
    /// - `tool` is `write_file` or `exec`.
    /// - `excluded` names the directories the walk around an `exec`
    ///   left out, at any depth. Empty for `write_file`.
    /// - `unobserved` names files the call changed whose content was
    ///   not kept: over the size a file is kept at.
    WorkspaceChanged {
        agent_id: String,
        tool: String,
        changes: Vec<WorkspaceChange>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        excluded: Vec<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        unobserved: Vec<String>,
    },
    /// A call whose changes to the workspace were not recorded, and
    /// why: the walk around an `exec` went over its file or byte limit,
    /// or the workspace could not be read.
    WorkspaceUnobserved {
        agent_id: String,
        tool: String,
        reason: String,
    },
    /// `wirken agents rollback`, on the operator lane, sealed by a
    /// chain head.
    ///
    /// - `scope` is the session the rows were taken from, or the agent
    ///   id when every session of the agent was.
    /// - `to_seq` is the row the rollback went back to on that session.
    /// - `restored` holds each file put back, `before` being what was
    ///   there and `after` what was written, `None` for a file removed.
    /// - `conflicts` names files changed since the call that wrote them,
    ///   left as they are; `unavailable` names files whose earlier
    ///   content is not kept, removed by a redaction or never kept.
    /// - `forced` is `--force`: conflicts were overwritten.
    WorkspaceRestored {
        agent_id: String,
        scope: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        to_seq: Option<u64>,
        restored: Vec<WorkspaceChange>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        conflicts: Vec<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        unavailable: Vec<String>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        forced: bool,
        run_by: String,
    },
    /// `wirken agents stop`, on the operator lane, sealed by a chain
    /// head. Nothing runs under `agent_id` until it is resumed.
    AgentStopped {
        agent_id: String,
        /// The OS account that ran it.
        stopped_by: String,
        /// Persisted grants removed by `--revoke-all`.
        grants_revoked: u32,
        /// Session-scoped grants dropped from the agent's sessions.
        session_grants_cleared: u32,
    },
    /// A chat's turn was ended from the surface that holds the chat. On
    /// the chat's own session lane, after the results that close the
    /// calls the turn left open. The agent is not stopped and its
    /// session grants stay.
    TurnCancelled {
        /// Who cancelled, as the surface names its actor.
        cancelled_by: String,
        /// Approvals of this chat that were pending and were denied by
        /// the cancel.
        approvals_denied: u32,
    },
    /// The gateway started and found this session's last message with no
    /// reply after it. On the session's own lane, once per message. The
    /// turn is not run again.
    TurnInterrupted {
        agent_id: String,
        /// The `seq` of the `UserMessage` that has no reply.
        message_seq: u64,
    },
    /// `wirken agents resume`, on the operator lane, sealed by a chain
    /// head.
    AgentResumed {
        agent_id: String,
        /// The OS account that ran it.
        resumed_by: String,
    },
    /// One veto-hook invocation completed. Emitted per hook per tool
    /// call (in series, in `hook_registry` insertion order). The
    /// invocation runs after Wirken's tier and per-skill permission
    /// gates already accepted the call, so a `Deny` here represents
    /// an external policy refusing what the built-in gates already
    /// allowed.
    HookDispatched {
        hook_id: String,
        /// The tool name whose call triggered the invocation.
        tool_name: String,
        /// Agent that drove the tool call.
        agent_id: String,
        decision: HookDecision,
        /// Adapter that delivered the inbound message that drove
        /// the tool call. See
        /// [`SessionEvent::PermissionDenied::adapter_id`] for the
        /// same-row attribution rationale.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        adapter_id: Option<String>,
        /// Platform sender that drove the tool call.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sender_id: Option<String>,
        /// The id of the tool call this row is about, the one on its
        /// `AssistantToolCalls` and `ToolResult` rows. Absent on a row
        /// about no call, and on rows written before the field existed.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        call_id: Option<String>,
    },
    /// A hook's connection dropped or its veto invocation hit the
    /// timeout / failed cleanly. `error` is a short snake_case label
    /// (`"connection_dropped"`, `"veto_timeout"`,
    /// `"veto_response_malformed"`, `"observe_send_failed"`) so SIEM
    /// consumers can group on a stable string. The longer error
    /// detail goes to gateway logs, not the audit chain.
    HookCrashed { hook_id: String, error: String },
    /// An MCP entry in `mcp.json` passed signature verification at
    /// proxy load. Emitted once per accepted entry on the
    /// `gateway-mcp` sentinel session. `signer` is the hex-encoded
    /// Ed25519 public key that verified, or the literal
    /// `"<unsigned-bypass>"` when the load proceeded under
    /// `WIRKEN_ALLOW_UNSIGNED_MCP=1` against an anchored build, or
    /// the literal `"<no-anchor>"` when no compile-time anchor is
    /// configured and the entry carried no signature. The string
    /// form keeps SIEM consumers free of an extra enum to model;
    /// reviewers reading the chain can distinguish the bypass paths
    /// at a glance.
    McpEntryVerified { server_name: String, signer: String },
    /// An MCP entry was refused at proxy load. `reason` is a stable
    /// snake_case label so SIEM detections pivot on a closed set of
    /// strings. From the signature check: `"signature_invalid"`,
    /// `"unsigned"`, `"signer_key_missing"`,
    /// `"signer_key_decode_failed"`, `"delegation_required"`. From the
    /// stdio sandbox, after the signature verified:
    /// `"sandbox_config_invalid"`, `"sandbox_unavailable"`,
    /// `"image_unavailable"`, `"egress_unsupported_runtime"`. The
    /// entry's spawn never happened; the MCP client is not in the
    /// proxy's registry.
    McpEntryRefused { server_name: String, reason: String },
    /// A stdio MCP server started in its container. Written at every
    /// start, restarts included, on the `gateway-mcp` sentinel session.
    ///
    /// Records what the server was given, never a secret's value:
    /// `secrets_as_files` and `secrets_in_env` are variable names.
    /// `secrets_in_env` names each value the operator chose to deliver
    /// through the container's environment, where `docker inspect` and
    /// the container's own processes can read it.
    McpServerSandboxed {
        server_name: String,
        agent_id: String,
        image: String,
        /// The local image id, a digest of its configuration.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        image_id: Option<String>,
        /// The image's registry digest, absent for an image that never
        /// came from a registry.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        image_digest: Option<String>,
        runtime: SandboxRuntimeLabel,
        container_id: String,
        /// Domain patterns the server may reach through its sidecar.
        /// Empty means it has no network.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        egress_hosts: Vec<String>,
        /// `source:target:ro` or `source:target:rw`, install directory,
        /// declared mounts and scratch included.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        mounts: Vec<String>,
        memory_bytes: i64,
        pids: i64,
        nano_cpus: i64,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        secrets_as_files: Vec<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        secrets_in_env: Vec<String>,
        /// Variables that hold a placeholder: the proxy sets the real
        /// value on requests to `inject_host` and the container never
        /// has it.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        secrets_injected: Vec<String>,
        /// The host an injected credential is bound to.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        inject_host: Option<String>,
    },
    /// The MCP proxy set `credential` on one request a contained
    /// server sent to its injected route. Written before the request
    /// is made, one row per request, a followed redirect included.
    /// `path` is the upstream path without its query. Names the
    /// credential, never its value. On the `gateway-mcp` sentinel
    /// session.
    McpCredentialInjected {
        server_name: String,
        agent_id: String,
        credential: String,
        host: String,
        method: String,
        path: String,
        /// The audience of the token exchanged for the caller of the
        /// call under way, set in place of `credential`. Absent when
        /// `credential` itself was set.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exchanged_for: Option<String>,
        /// The id of the tool call the row was written for, as the
        /// agent's `assistant_tool_calls` and `tool_result` rows carry
        /// it. Absent for a row written with no call under way, and on
        /// rows written before the field existed.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        call_id: Option<String>,
        /// The session the call came from: the lane of the agent's own
        /// `assistant_tool_calls` row. Absent where `call_id` is.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session_id: Option<String>,
    },
    /// A request a contained server sent to its injected route was
    /// refused, and no credential was set on it. `path` is the path
    /// the server asked for, without its query. On the `gateway-mcp`
    /// sentinel session.
    McpInjectRefused {
        server_name: String,
        agent_id: String,
        host: String,
        method: String,
        path: String,
        reason: McpInjectRefusal,
        /// The id of the tool call the row was written for, as the
        /// agent's `assistant_tool_calls` and `tool_result` rows carry
        /// it. Absent for a row written with no call under way, and on
        /// rows written before the field existed.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        call_id: Option<String>,
        /// The session the call came from: the lane of the agent's own
        /// `assistant_tool_calls` row. Absent where `call_id` is.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session_id: Option<String>,
    },
    /// A tool call at an MCP server was not made, and no request reached
    /// the server: it waited `waited_ms` for the server, which another
    /// call held, and gave up. On the `gateway-mcp` sentinel session.
    /// `tool` is the name the agent called, `mcp_{server}_{tool}`.
    McpCallRefused {
        server_name: String,
        agent_id: String,
        tool: String,
        reason: McpCallRefusal,
        waited_ms: u64,
        /// The id of the tool call refused, as the agent's
        /// `assistant_tool_calls` and `tool_result` rows carry it.
        /// Absent when the gateway sent none.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        call_id: Option<String>,
        /// The session the call came from.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session_id: Option<String>,
    },
    /// A client's request arrived on the proxy listener, passed every
    /// check, and is about to be forwarded to `provider`. Written
    /// before the request is sent, on the token's own lane. `token_id`
    /// names the token, never its value. `request_sha256` is the hash
    /// of the request body exactly as the client sent it, which is
    /// what is forwarded.
    ProxyRequest {
        request_id: String,
        token_id: String,
        token_name: String,
        /// The upstream's name in `proxy.json`.
        upstream: String,
        provider: String,
        model: String,
        shape: ProxyShape,
        stream: bool,
        request_sha256: HashHex,
        request_bytes: u64,
        /// The vault entry the provider key was read from.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        credential_id: Option<String>,
        /// The body was written to the archive under its hash.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        archived: bool,
        /// Who the call was made as, when the client presented a JWT
        /// from the identity provider in place of a token.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        identity: Option<ProxyIdentity>,
    },
    /// The answer to a [`SessionEvent::ProxyRequest`], after its last
    /// byte went to the client. `response_sha256` is the hash of the
    /// response body exactly as the provider sent it and the client
    /// received it; for a stream, of every byte in order. Token counts
    /// are the provider's own, absent where its answer carried none.
    ProxyResponse {
        request_id: String,
        token_id: String,
        /// The provider's HTTP status.
        status: u16,
        latency_ms: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        input_tokens: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        output_tokens: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cache_read_input_tokens: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cache_creation_input_tokens: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        total_cost_usd_micros: Option<u64>,
        /// As on [`Self::LlmResponse::billed`]: the cost in the
        /// currency the provider prices in, where that is not USD, and
        /// the rate `total_cost_usd_micros` was converted at.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        billed: Option<BilledCost>,
        response_sha256: HashHex,
        response_bytes: u64,
        /// False when the exchange ended before the provider's answer
        /// did: the client went away or the connection broke. The
        /// hash and count then cover what was exchanged.
        complete: bool,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        archived: bool,
        /// Who the call was made as, when the client presented a JWT
        /// from the identity provider in place of a token.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        identity: Option<ProxyIdentity>,
    },
    /// A request on the proxy listener was refused and nothing was
    /// forwarded. `token_id` is absent when no known token came with
    /// it; such rows are on the `gateway-proxy` lane.
    /// A JWT that was refused has no `token_id` either: where it was
    /// verified, `identity` says whose it was.
    ProxyRefused {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        token_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        shape: Option<ProxyShape>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        model: Option<String>,
        reason: ProxyRefusal,
        /// Who the call was made as, when the client presented a JWT
        /// from the identity provider in place of a token.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        identity: Option<ProxyIdentity>,
    },
    /// The tools a client was shown at the proxy's MCP endpoint, written
    /// when its MCP session opens. `tools` are their names;
    /// `tools_sha256` is the SHA-256 of the definitions as the client
    /// gets them, the body [`ProxyToolsListed::archived`] names. A
    /// session's tools are these for as long as it lasts.
    ///
    /// [`ProxyToolsListed::archived`]: SessionEvent::ProxyToolsListed
    ProxyToolsListed {
        token_id: String,
        /// The agent whose MCP servers and permission gate the token
        /// was granted.
        agent_id: String,
        mcp_session: String,
        servers: Vec<String>,
        tools: Vec<String>,
        tools_sha256: HashHex,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        archived: bool,
        /// Who the call was made as, when the client presented a JWT
        /// from the identity provider in place of a token.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        identity: Option<ProxyIdentity>,
    },
    /// One `tools/call` a client made at the proxy's MCP endpoint, after
    /// it ran or the gate refused it. `call_id` is the id on the
    /// `assistant_tool_calls` and `tool_result` rows of the same call,
    /// which carry the arguments and the output. The hashes are of the
    /// request and the answer as exchanged with the client.
    ProxyToolCall {
        call_id: String,
        token_id: String,
        agent_id: String,
        mcp_session: String,
        tool: String,
        success: bool,
        latency_ms: u64,
        request_sha256: HashHex,
        request_bytes: u64,
        response_sha256: HashHex,
        response_bytes: u64,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        archived: bool,
        /// Who the call was made as, when the client presented a JWT
        /// from the identity provider in place of a token.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        identity: Option<ProxyIdentity>,
    },
    /// A `tools/call` a client sent again in the same session at the
    /// proxy's MCP endpoint. Nothing ran. `call_id` is the first call's,
    /// the id on its rows; `answered` is whether the client was given
    /// that call's result, and is false where the result was not known
    /// or not held any more. The hash is of this request.
    ProxyToolRepeated {
        call_id: String,
        token_id: String,
        agent_id: String,
        mcp_session: String,
        tool: String,
        answered: bool,
        request_sha256: HashHex,
        request_bytes: u64,
        /// Who the call was made as, when the client presented a JWT
        /// from the identity provider in place of a token.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        identity: Option<ProxyIdentity>,
    },
    /// A request at the proxy's MCP endpoint was refused before the
    /// permission gate, and no tool ran. A refusal by the gate is a
    /// `permission_denied` row.
    ProxyToolRefused {
        token_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        agent_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mcp_session: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tool: Option<String>,
        reason: ProxyToolRefusal,
        /// Who the call was made as, when the client presented a JWT
        /// from the identity provider in place of a token.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        identity: Option<ProxyIdentity>,
    },
    /// The proxy exchanged the JWT a client presented at the MCP
    /// endpoint for a token of `audience` at the identity provider's
    /// token endpoint (RFC 8693), for a call to `server`. One row per
    /// exchange: a call made with a token still held writes none.
    /// Neither token is on the row. On the subject's lane, before the
    /// call is handed to the gate.
    ProxyTokenExchanged {
        token_id: String,
        agent_id: String,
        mcp_session: String,
        server: String,
        audience: String,
        /// When the exchanged token expires, as the provider said.
        #[serde(with = "wirken_time::serde_z")]
        expires_at: Timestamp,
        /// Whose JWT was exchanged: the issuer and the subject, as on
        /// every row of the call.
        identity: ProxyIdentity,
    },
    /// `wirken proxy run` started a proxy client in a container, with a
    /// token minted for the run. The container reaches the proxy
    /// listener on its own loopback and `egress_hosts` through its
    /// sidecar, and nothing else. On the run token's lane,
    /// `proxy-<token id>`. Never the token.
    ProxyRunStarted {
        token_id: String,
        image: String,
        /// The local image id, a digest of its configuration.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        image_id: Option<String>,
        /// The image's registry digest, absent for an image that never
        /// came from a registry.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        image_digest: Option<String>,
        runtime: SandboxRuntimeLabel,
        container_id: String,
        /// The command the container runs, as the operator gave it.
        command: Vec<String>,
        /// `source:target:ro` or `source:target:rw`: the workspace, the
        /// read-only folders and the client's home.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        mounts: Vec<String>,
        /// Domain patterns the client may reach through its sidecar.
        /// Empty means the listener only.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        egress_hosts: Vec<String>,
        /// `--egress-ask`: a host `egress_hosts` does not name is put to
        /// the operator.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        egress_ask: bool,
        /// The instruction files in the workspace at start. With
        /// `instructions_signed`, each was verified against the skill
        /// registry root and is mounted read-only as verified.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        instructions: Vec<InstructionFile>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        instructions_signed: bool,
        /// `--record`: what the client showed and was told is kept, one
        /// `ProxyRunTerminalChunk` row per piece.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        recorded: bool,
        memory_bytes: i64,
        pids: i64,
        nano_cpus: i64,
    },
    /// One piece of a recorded `wirken proxy run`: the client's output
    /// and the operator's input, as asciicast v2 lines, with every stored
    /// secret and the run token replaced by `[redacted:<name>]`. The
    /// piece is kept encrypted under a key of its own, named by
    /// `sha256`. On the run token's lane, in `index` order from 0.
    ProxyRunTerminalChunk {
        token_id: String,
        index: u64,
        sha256: HashHex,
        bytes: u64,
        /// Stored secrets replaced in this piece.
        redactions: u64,
    },
    /// The pieces of a recorded `wirken proxy run` written to the
    /// archive bucket when the run ended, each encrypted under a key of
    /// its own, by hash, and how many could not be.
    ProxyRunRecordingArchived {
        token_id: String,
        archived: Vec<HashHex>,
        failed: u64,
    },
    /// The container of a `wirken proxy run` exited, or was stopped
    /// because the run was. Its token is revoked after this row. On
    /// the run token's lane.
    ProxyRunEnded {
        token_id: String,
        container_id: String,
        /// The container's exit code, absent when the runtime gave none.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exit_code: Option<i64>,
        /// True when the run stopped the container: a signal to the
        /// run, or a terminal that went away.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        stopped: bool,
        duration_ms: u64,
    },
    /// The key an archived body was encrypted under was destroyed. The
    /// object stays in the bucket for its retention period and can no
    /// longer be read. `sha256` is the body's hash, as on the
    /// [`SessionEvent::ProxyRequest`] or [`SessionEvent::ProxyResponse`]
    /// row that names it. On the `gateway-proxy` lane.
    ProxyArchiveRedacted {
        sha256: HashHex,
        operator: String,
        reason: String,
        /// The proxy session whose bodies were redacted together, when
        /// the body was redacted as one of them.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session: Option<String>,
    },
    /// A stdio MCP server started on the host, outside any container,
    /// because its entry says `"sandbox": "off"`. Written at every
    /// start, on the `gateway-mcp` sentinel session.
    McpServerUnsandboxed {
        server_name: String,
        agent_id: String,
        /// The confinement it runs under on the host: the Landlock ABI
        /// and the socket filter. Absent where there is none.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        floor: Option<String>,
    },
    /// A contained stdio MCP server's container exited: on its own,
    /// after it had started and answered `initialize`, which the proxy
    /// follows with a restart (see [`SessionEvent::McpServerRestart`]);
    /// or because the proxy stopped it at shutdown.
    McpServerExited {
        server_name: String,
        agent_id: String,
        container_id: String,
        /// The container's exit code, absent when the runtime gave none.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exit_code: Option<i64>,
        /// True when the proxy stopped the container at shutdown.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        stopped_by_proxy: bool,
    },
    /// The proxy is starting a contained stdio MCP server again after
    /// `cause`, in `delay_ms`. `attempt` counts restarts since the
    /// server last stayed up long enough to reset the backoff.
    /// `ran_for_ms` is how long the run that ended was up after
    /// `initialize`, absent when it never got that far.
    McpServerRestart {
        server_name: String,
        agent_id: String,
        attempt: u64,
        cause: McpServerRestartCause,
        /// The exit code, or why the start failed.
        detail: String,
        delay_ms: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ran_for_ms: Option<u64>,
    },
    /// The proxy stopped restarting a contained stdio MCP server after
    /// `attempts` runs in a row that never completed `initialize`. Only
    /// a restart of the gateway starts it again.
    McpServerRestartAbandoned {
        server_name: String,
        agent_id: String,
        attempts: u32,
        last_cause: McpServerRestartCause,
        last_detail: String,
    },
    /// The gateway gave the MCP proxy the vault's current value of
    /// `credential`, which the proxy asked for after an MCP server
    /// refused it. Names the credential, never its value. Written on
    /// the [`MCP_CREDENTIAL_SESSION`] lane.
    McpCredentialRefetched { credential: String },
    /// A refreshed MCP OAuth credential not written because the entry
    /// changed during the refresh. `reason`: `removed`, `reauthorized` or
    /// `unreadable`. On the [`MCP_CREDENTIAL_SESSION`] lane.
    McpCredentialRefreshDiscarded { credential: String, reason: String },
    /// A credential not handed to a destination its binding does not
    /// allow. `named_by` is the configuration that named it. On the
    /// [`CREDENTIALS_SESSION`] lane.
    CredentialDestinationRefused {
        credential: String,
        destination_kind: String,
        destination: String,
        named_by: String,
    },
    /// The operator allowed `credential` a destination. On the
    /// [`CREDENTIALS_SESSION`] lane.
    CredentialDestinationGranted {
        credential: String,
        destination_kind: String,
        destination: String,
        granted_by: String,
    },
    /// The operator removed a destination from `credential`. On the
    /// [`CREDENTIALS_SESSION`] lane.
    CredentialDestinationRevoked {
        credential: String,
        destination_kind: String,
        destination: String,
        revoked_by: String,
    },
    /// `credential` was handed to a destination, at gateway start or a
    /// respawn. Never the value. On the [`CREDENTIALS_SESSION`] lane.
    CredentialHandedOut {
        credential: String,
        destination_kind: String,
        destination: String,
    },
    /// A change another process made took effect in the running gateway
    /// without a restart. `subject_kind` is `credential`, `adapter` or
    /// `hook`; `change` is `rotated`, `rebound`, `removed`, `added` or
    /// `rekeyed`;
    /// `reloaded` names what took it up, one entry each. On the
    /// [`LIVE_RELOAD_SESSION`] lane.
    AuthorityReloaded {
        subject_kind: String,
        subject: String,
        change: String,
        reloaded: Vec<String>,
    },
    /// The vault was re-sealed with destination binding. `backup` is
    /// the backup's file name. On the [`CREDENTIALS_SESSION`] lane.
    VaultMigrated {
        rows: u64,
        from_format: u32,
        to_format: u32,
        backup: String,
    },
    /// Content contained a stored secret and was refused before it
    /// went further: a tool's output before it entered the
    /// conversation, a tool call's arguments as the model wrote them,
    /// the request to the model, the agent's reply, a user's message,
    /// or a skill as it loaded. Names the credential, never the value.
    /// Written on the session the content belonged to.
    LeakRefused {
        credential: String,
        surface: LeakSurface,
        agent_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        channel: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        adapter_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sender_id: Option<String>,
        /// The tool whose output or arguments carried it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tool_name: Option<String>,
        /// The MCP server behind that tool.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        server_name: Option<String>,
        /// The skill that carried it, on `skill_load`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        skill_name: Option<String>,
    },
    /// One egress-hook invocation completed. Emitted per hook per
    /// tool result in registration order (parallel to
    /// `HookDispatched` on the veto path). The invocation runs
    /// after the tool produced output and before that output
    /// enters the LLM conversation; a `Replace` here mutates the
    /// working bytes that the next hook sees and that eventually
    /// land on the `ToolResult` row.
    EgressHookDispatched {
        hook_id: String,
        tool_name: String,
        agent_id: String,
        decision: EgressDecision,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        adapter_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sender_id: Option<String>,
        /// The id of the tool call this row is about, the one on its
        /// `AssistantToolCalls` and `ToolResult` rows. Absent on a row
        /// about no call, and on rows written before the field existed.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        call_id: Option<String>,
    },
    /// A tool's output was redacted before it entered the LLM
    /// conversation. Emitted by the runtime after an egress hook
    /// returned `Replace` or `Refuse` and the working copy of the
    /// output bytes diverged from what the tool produced.
    ///
    /// `reason` is a short label (`"<hook-id> replaced"`,
    /// `"refused: <text>"`, `"egress hook timeout"`) so SIEM
    /// detections pivot on a stable string.
    /// `original_sha256` is the hash of the bytes the tool
    /// produced; this is the only on-chain reference to those
    /// bytes. The bytes themselves are not on the chain by design.
    /// `redacted_sha256` is the hash of the bytes that actually
    /// reached the conversation and landed on the next-hop
    /// `ToolResult` row.
    ToolOutputRedacted {
        call_id: String,
        hook_id: String,
        reason: String,
        original_sha256: HashHex,
        original_size: u64,
        redacted_sha256: HashHex,
        redacted_size: u64,
        agent_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        adapter_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sender_id: Option<String>,
    },
    /// A memory entry was written, carrying the origin labels it was
    /// stamped with at insert. Every entry has all of them; an entry
    /// missing any label is refused at the store, so this row is a
    /// complete provenance record rather than a best-effort one.
    MemoryEntryWritten {
        entry_id: String,
        /// Routing channel the entry originated on.
        channel: String,
        /// Adapter identity that delivered the turn.
        adapter_id: String,
        /// Platform-scoped principal. A Slack uid and a Signal number
        /// are different values for the same human; wirken has no
        /// identity linking to join them, so this is not a person.
        sender_id: String,
        agent_id: String,
        /// Full session id the entry was written under, so an auditor
        /// can pin the entry to the hash chain that recorded it. The
        /// other labels do not carry the conversation segment.
        origin_session_id: String,
    },
    /// An agent read a conversation out of an imported archive.
    ///
    /// Emitted after the Tier 3 gate admits the call, once per read,
    /// whether or not the conversation was found. A read that found
    /// nothing still records that the corpus was reached into.
    ///
    /// Identifiers and counts only. No title, no message text, and no
    /// excerpt of either: the row says which conversation was read and
    /// how much came back, and a reader who needs the content goes
    /// through the gate like the agent did.
    ImportedChatRead {
        source_id: String,
        /// The account the source belongs to. Absent when no source
        /// carries the requested id, which is reachable: the tier
        /// gate keys on the id the agent asked for, so an operator
        /// can approve a read of a source that does not exist.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source_account: Option<String>,
        conversation_uuid: String,
        /// Messages returned. Zero is a legitimate outcome and still
        /// records the read.
        message_count: u64,
        agent_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        adapter_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sender_id: Option<String>,
    },
    /// An agent searched imported archives.
    ///
    /// Emitted for every attempt that reaches the tool, whether it
    /// found matches, found none, or was refused. A trail that
    /// recorded only searches that returned something would answer
    /// "what was looked for" with a filtered version of the truth.
    ///
    /// `outcome` is on the row because counts alone cannot carry it:
    /// a refused search and an empty one both have no matches, and
    /// collapsing them would say a term is absent from the corpus when
    /// in fact nothing was searched.
    ///
    /// The query is never here. `query_digest` is a keyed digest of
    /// it, over the bytes exactly as issued, which preserves
    /// repetition and correlation without carrying content. It is
    /// absent when no key could be obtained, because falling back to
    /// an unkeyed digest would put a recoverable form of the query on
    /// the row.
    ImportedChatSearched {
        /// The source searched, or `None` for a search across every
        /// archive on the instance.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source_id: Option<String>,
        outcome: ImportedSearchOutcome,
        /// Matches returned. Zero for an empty result and for a
        /// refusal alike, which is why `outcome` exists.
        match_count: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        query_digest: Option<String>,
        agent_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        adapter_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sender_id: Option<String>,
    },
    /// An import of an assistant data-export archive began.
    ///
    /// Emitted by the operator's CLI, not by an agent turn, so there
    /// is no agent id to carry and none is invented. `actor` carries
    /// the operator label on the existing actor-vs-surface convention:
    /// the OS account the CLI ran as, `uid:1000 (name)` or
    /// `sid:S-1-...`, as every CLI row records it.
    ///
    /// It is a required field rather than an option on purpose. An
    /// import row always has an actor, so a row that reaches a SIEM
    /// without one can only mean the extractor was never taught this
    /// variant, and that stays distinguishable from an event that
    /// genuinely had nobody to name.
    ///
    /// The hash is this run's archive, which is not always the hash
    /// the source row carries: the source keeps the most recent, and
    /// each run's own hash lives here.
    ImportStarted {
        source_id: String,
        provider: String,
        source_account: String,
        archive_sha256: String,
        actor: String,
    },
    /// An import finished, with what it did to the store.
    ///
    /// The counts are the whole outcome. `unorderable` is deliberately
    /// apart from `unchanged`: both wrote nothing, but unchanged is a
    /// comparison that happened and came out not-newer, while
    /// unorderable is a comparison that could not happen because a
    /// timestamp would not parse. A whole archive landing in
    /// `unorderable` is an upstream format break, which folding the
    /// two together would have hidden as a quiet no-op.
    ///
    /// No title, no message text, and no excerpt of either appears
    /// here. Counts and stable identifiers only.
    ImportCompleted {
        source_id: String,
        provider: String,
        source_account: String,
        archive_sha256: String,
        actor: String,
        added: u64,
        updated: u64,
        unchanged: u64,
        unorderable: u64,
        skipped: u64,
    },
    /// An agent read memory entries written on a different channel.
    /// Emitted after the Tier 3 gate admits the call, once per read,
    /// carrying both ends of the crossing.
    CrossChannelMemoryRead {
        /// Channel whose entries were read.
        from_channel: String,
        /// Channel the reading turn is running on.
        to_channel: String,
        /// How many entries were returned. Zero is a legitimate
        /// outcome and still records the crossing was attempted.
        entry_count: u64,
        agent_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        adapter_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sender_id: Option<String>,
    },
    /// One sandbox egress request verdict, allow or deny, carrying the
    /// confidentiality basis it was decided on.
    ///
    /// Emitted for every request that reaches the policy stage, not
    /// only refusals. An allow row is the point: it lets the chain
    /// assert "this connection was permitted after these reads"
    /// rather than recording only what was turned away.
    ///
    /// `agent_id` and the adapter/sender pair are structural: they
    /// come from the per-sandbox listener the request arrived on,
    /// which is bound to one `exec` for one agent on one channel.
    /// Nothing here is derived from request content, so a sandboxed
    /// process cannot forge its own attribution.
    ///
    /// `host` is the CONNECT target or absolute-form request host as
    /// the proxy parsed it. It is attacker-influenced text; treat it
    /// as data, not as a trusted identifier.
    ///
    /// A contained MCP server's requests carry `mcp_server` instead of
    /// a channel: its sidecar and broker are bound to one agent and
    /// one server, and the row lands on the `gateway-mcp` session.
    SandboxEgressVerdict {
        host: String,
        port: u16,
        /// The method the proxy decided on: `CONNECT` for a tunnel,
        /// whose requests inside it the proxy does not see, or the
        /// verb of a plain HTTP request. Absent on rows written before
        /// the field existed.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        method: Option<String>,
        /// Whether the request was permitted.
        allowed: bool,
        /// Set when `allowed` is false.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<SandboxEgressDenyReason>,
        /// Egress mode in force for this sandbox.
        mode: SandboxEgressModeLabel,
        /// Confidentiality labels this session had observed when the
        /// verdict was taken, sorted for stable rows. A set, not a
        /// ranking: no order is implied.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        sensitivity_basis: Vec<String>,
        /// True when a restricting label changed the verdict, either
        /// by sending it to the operator or by refusing outright.
        escalated: bool,
        agent_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        channel: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        adapter_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sender_id: Option<String>,
        /// The MCP server whose sidecar forwarded the request. Absent
        /// for `exec`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mcp_server: Option<String>,
        /// For a contained MCP server's request, the id of the tool call
        /// under way at that server, as the
        /// agent's `assistant_tool_calls` and `tool_result` rows carry
        /// it. Absent for a row written with no call under way, and on
        /// rows written before the field existed.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        call_id: Option<String>,
        /// The session the call came from: the lane of the agent's own
        /// `assistant_tool_calls` row. Absent where `call_id` is.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session_id: Option<String>,
    },
    /// The requests a sandbox's sidecar turned away before asking the
    /// broker, which write no `SandboxEgressVerdict`, counted by reason
    /// (`malformed`, `head_timeout`, ...) and written once when the
    /// broker goes away. Absent when there were none. Attributed as the
    /// verdicts of the same sandbox are.
    SandboxEgressUnasked {
        refused: std::collections::BTreeMap<String, u64>,
        agent_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        channel: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        adapter_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sender_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mcp_server: Option<String>,
    },
    /// Sandbox egress was configured for a channel on a platform with
    /// no transport for the decision broker, so the `exec` was
    /// refused. Not a request verdict: nothing reached a proxy.
    SandboxEgressUnsupported {
        mode: SandboxEgressModeLabel,
        agent_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        channel: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        adapter_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sender_id: Option<String>,
    },
    /// What `exec` containers will run under, as the gateway found it
    /// when it started. One row per start, on
    /// [`SANDBOX_RUNTIME_SESSION`].
    ExecRuntimeAtStart {
        /// The mode `sandbox.json` set.
        mode: SandboxModeLabel,
        /// The OCI runtime an `exec` container is started with: `runsc`
        /// under `gvisor`, and under `exec-only` the daemon's default
        /// runtime as the daemon names it. Absent under `off`, where
        /// there is no container, and where the daemon could not be
        /// asked.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        runtime: Option<String>,
        /// Whether that runtime can run a container now. `false` means
        /// every `exec` is refused until it can.
        available: bool,
        /// Why not, when it cannot.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
        /// The runtime egress sidecars run under: the daemon's default,
        /// whatever the mode.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sidecar_runtime: Option<String>,
    },
    /// An `exec` was refused because the runtime its mode names could
    /// not run it. The command did not run, under that runtime or any
    /// other.
    ExecRuntimeUnavailable {
        mode: SandboxModeLabel,
        /// The runtime the mode names; absent where the daemon could
        /// not be asked which is its default.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        runtime: Option<String>,
        reason: String,
        agent_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        adapter_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sender_id: Option<String>,
    },
}

impl SessionEvent {
    /// Whether a later wake takes a limit on the agent from this row: a
    /// sub-agent's binding, an active phase, a label from a sensitive
    /// read, or the end of a session-scoped grant. A signed log writes
    /// a head over each, so a row cut from the end of its session is
    /// noticed. A new row that a wake reads a limit from belongs here.
    pub fn restricts_the_agent(&self) -> bool {
        matches!(
            self,
            Self::SubagentSessionBound { .. }
                | Self::PhaseEntered { .. }
                | Self::ReadSensitivityObserved { .. }
                | Self::SessionScopedApprovalsCleared { .. }
                | Self::SessionGrantRevoked { .. }
        )
    }
}

/// What a search of imported archives came to.
///
/// Three outcomes, each meaning only itself. `Hits` says the term is
/// in the corpus, `Empty` says it is not, and `Refused` says the query
/// never ran. Collapsing the last two would report an absence the
/// search never established.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ImportedSearchOutcome {
    Hits,
    Empty,
    Refused,
}

/// Why the sandbox egress proxy refused a request. A closed set so
/// SIEM consumers group on it without parsing free-form text.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SandboxEgressDenyReason {
    /// Egress mode is `none`: the sandbox has no allowlist at all.
    ModeNone,
    /// Host is well-formed but not on the channel's allowlist.
    NotAllowed,
    /// Request target was an IP literal. Sandbox egress is
    /// domain-match only, so an IP literal can never be allowlisted.
    IpLiteral,
    /// Port is not 443 for CONNECT or 80 for plain HTTP.
    PortNotAllowed,
    /// Method is neither CONNECT nor a plain-HTTP verb with an
    /// absolute-form request target.
    MethodNotAllowed,
    /// Request head was unparseable, oversized, or truncated.
    Malformed,
    /// Host is on the allowlist but did not resolve.
    ResolutionFailed,
    /// The session had observed a confidentiality label that restricts
    /// egress, and the crossing was not authorized: either the mode
    /// has no operator-authored allowlist to fall back on, or no
    /// approval surface was reachable, or the operator declined.
    SensitivityRefused,
    /// The request was allowed by policy but its verdict could not be
    /// written to the session log, so it was refused: nothing reaches
    /// the network without a row saying it did.
    RecordFailed,
    /// The host is the one a contained MCP server's injected
    /// credential is bound to. The server reaches it only through the
    /// injected route.
    InjectedHost,
    /// The host is a configured model-provider endpoint. Sandboxed
    /// `exec` and contained MCP servers may not reach provider hosts
    /// directly through egress, even under a `*` allowlist.
    ProviderHost,
}

/// Why a request on a contained MCP server's injected route was
/// refused. A closed set, as [`SandboxEgressDenyReason`] is.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum McpInjectRefusal {
    /// No rule in the entry's path map matches the path.
    UnmappedPath,
    /// The path has a dot segment, an encoded slash or an encoded dot.
    PathShape,
    /// Not a plain HTTP/1.1 request in origin form: an absolute or
    /// authority target, `CONNECT`, an upgrade, both a length and a
    /// transfer coding, or a head that does not parse or is too long.
    Malformed,
    /// The bound host resolved to no global-unicast address.
    ResolutionFailed,
    /// The proxy holds no value for the credential for this entry.
    CredentialUnavailable,
    /// The response head carried the credential's exact bytes.
    CredentialInResponse,
    /// The injection row could not be written, so the request was not
    /// made.
    RecordFailed,
    /// The path's rule lists methods, and this is not one of them.
    MethodNotAllowed,
    /// The route's rate was spent.
    RateLimited,
    /// A request to be signed with SigV4 had a body over the size the
    /// proxy reads to sign.
    BodyTooLarge,
    /// An `exec` asked for the route of a credential not granted to
    /// it: no route has the name.
    UnknownRoute,
    /// The credential is bound to a model provider, which an `exec`
    /// route is never given.
    ProviderCredential,
}

/// Why a tool call at an MCP server was not made. A closed set, as
/// [`McpInjectRefusal`] is.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum McpCallRefusal {
    /// The server was taken by another call for longer than the call
    /// may wait for it.
    ServerBusy,
}

impl McpCallRefusal {
    /// The value the row carries.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ServerBusy => "server_busy",
        }
    }
}

impl McpInjectRefusal {
    /// The value the row carries.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::UnmappedPath => "unmapped_path",
            Self::PathShape => "path_shape",
            Self::Malformed => "malformed",
            Self::ResolutionFailed => "resolution_failed",
            Self::CredentialUnavailable => "credential_unavailable",
            Self::CredentialInResponse => "credential_in_response",
            Self::RecordFailed => "record_failed",
            Self::MethodNotAllowed => "method_not_allowed",
            Self::RateLimited => "rate_limited",
            Self::BodyTooLarge => "body_too_large",
            Self::UnknownRoute => "unknown_route",
            Self::ProviderCredential => "provider_credential",
        }
    }
}

/// The request shape a proxied call arrived in, which is the shape it
/// is forwarded in.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ProxyShape {
    /// `POST /v1/chat/completions`.
    OpenaiChat,
    /// `POST /v1/messages`.
    AnthropicMessages,
    /// `POST /v1/completions`: a prompt and its continuation, with no
    /// conversation.
    OpenaiCompletions,
}

impl ProxyShape {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OpenaiChat => "openai_chat",
            Self::AnthropicMessages => "anthropic_messages",
            Self::OpenaiCompletions => "openai_completions",
        }
    }
}

/// Why the proxy listener refused a request. A closed set.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ProxyRefusal {
    /// No token, or one this gateway never issued.
    UnknownToken,
    /// A token that was revoked.
    RevokedToken,
    /// Not a JSON body with a model, or over the size limit.
    Malformed,
    /// None of the token's upstreams speaks the request's shape.
    ShapeNotSpoken,
    /// The model is not one the token allows.
    ModelNotAllowed,
    /// The token's spend ceiling for the window is reached, or its
    /// ledger could not be read.
    BudgetExceeded,
    /// The body carries a stored secret.
    LeakRefused,
    /// The provider key may not be sent to the upstream, or is gone.
    CredentialRefused,
    /// The request row could not be written, so nothing was sent.
    RecordFailed,
    /// The body could not be written to the archive, so nothing was
    /// sent.
    ArchiveFailed,
    /// A JWT that is not one: malformed, an algorithm that is not
    /// accepted, a signature no key of the issuer made, a claim
    /// missing or not yet valid.
    JwtInvalid,
    /// A JWT past its `exp`, or older than the configured maximum
    /// lifetime.
    JwtExpired,
    /// A JWT whose `iss` is not the configured issuer.
    JwtWrongIssuer,
    /// A JWT whose `aud` does not name the configured audience.
    JwtWrongAudience,
    /// The issuer's keys could not be had, so no JWT can be verified.
    JwtKeysUnavailable,
    /// A verified JWT that no mapping gives a grant set.
    JwtNoGrant,
    /// A verified JWT that mappings give more than one grant set.
    JwtAmbiguousGrant,
    /// The request asks the provider to act on the client's behalf:
    /// a tool the provider runs (a web search, a fetch, code
    /// execution), a remote MCP server it calls, or a search option.
    /// Such an action reaches the network from the provider, past
    /// every gate the proxy keeps.
    ProviderTool,
}

impl ProxyRefusal {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::UnknownToken => "unknown_token",
            Self::RevokedToken => "revoked_token",
            Self::Malformed => "malformed",
            Self::ShapeNotSpoken => "shape_not_spoken",
            Self::ModelNotAllowed => "model_not_allowed",
            Self::BudgetExceeded => "budget_exceeded",
            Self::LeakRefused => "leak_refused",
            Self::CredentialRefused => "credential_refused",
            Self::RecordFailed => "record_failed",
            Self::ArchiveFailed => "archive_failed",
            Self::JwtInvalid => "jwt_invalid",
            Self::JwtExpired => "jwt_expired",
            Self::JwtWrongIssuer => "jwt_wrong_issuer",
            Self::JwtWrongAudience => "jwt_wrong_audience",
            Self::JwtKeysUnavailable => "jwt_keys_unavailable",
            Self::JwtNoGrant => "jwt_no_grant",
            Self::JwtAmbiguousGrant => "jwt_ambiguous_grant",
            Self::ProviderTool => "provider_tool",
        }
    }
}

/// Who a call on the proxy listener was made as, when the client
/// presented a JWT from the organization's identity provider in place of
/// a token Wirken issued. Wirken verified the JWT; it issued nothing.
/// The JWT itself is on no row.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProxyIdentity {
    /// The `iss` the JWT was verified against, as in `proxy.json`.
    pub issuer: String,
    /// The grant set the operator's mapping selected. Absent on a
    /// refusal of a JWT that selected none, or more than one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_set: Option<String>,
    /// The JWT's `jti`, when it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jti: Option<String>,
    /// HMAC-SHA256 of the issuer and the subject under a key held in
    /// the vault, in hex. Absent when the operator set the subject to
    /// be recorded as issued.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject_hash: Option<String>,
    /// The JWT's `sub` as issued. Present only when the operator set
    /// it to be recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
}

/// Why the proxy's MCP endpoint refused a request before the
/// permission gate. A closed set.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ProxyToolRefusal {
    /// The token was granted no MCP server.
    NoMcpGrant,
    /// The tool is not one the session was shown.
    NotGranted,
    /// The tool's definition is not the one the session was shown.
    DefinitionChanged,
    /// Not a JSON-RPC request this endpoint serves, or over the size
    /// limit.
    Malformed,
    /// The agent's tools could not be reached.
    Unavailable,
    /// A row could not be written, so nothing ran.
    RecordFailed,
    /// A body could not be written to the archive, so nothing ran.
    ArchiveFailed,
    /// The tool's server takes a token exchanged for the caller, and
    /// the caller presented a token Wirken issued, which has no person
    /// to exchange for.
    ExchangeRequired,
    /// The exchange at the identity provider's token endpoint did not
    /// give a token, so the call was not made.
    ExchangeFailed,
}

impl ProxyToolRefusal {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NoMcpGrant => "no_mcp_grant",
            Self::NotGranted => "not_granted",
            Self::DefinitionChanged => "definition_changed",
            Self::Malformed => "malformed",
            Self::Unavailable => "unavailable",
            Self::RecordFailed => "record_failed",
            Self::ArchiveFailed => "archive_failed",
            Self::ExchangeRequired => "exchange_required",
            Self::ExchangeFailed => "exchange_failed",
        }
    }
}

/// The lane for proxy rows that belong to no one token: refusals of
/// requests that carried no known token, and archive redactions. A
/// token's own calls are on its lane, [`proxy_session`].
pub const PROXY_SESSION: &str = "gateway-proxy";

/// A lane of a token's proxied calls. One conversation is one lane:
/// `proxy-<id>-<label>`, where the label is the one the client sent or
/// the one the proxy gave the conversation. Refusals, which belong to
/// no conversation, are on `proxy-<id>`.
pub fn proxy_session(token_id: &str, label: Option<&str>) -> String {
    match label {
        Some(label) => format!("proxy-{token_id}-{label}"),
        None => format!("proxy-{token_id}"),
    }
}

/// Egress mode recorded on a [`SessionEvent::SandboxEgressVerdict`]
/// row. Mirrors the agent-side mode enum so audit consumers do not
/// depend on the agent crate to deserialize.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum SandboxEgressModeLabel {
    /// No egress. The default.
    #[default]
    None,
    /// Operator-configured domain allowlist.
    Allowlist,
    /// Any host reachable, subject only to the port and IP-literal
    /// rules. Explicit operator configuration only.
    Open,
}

/// The session lane the gateway writes adapter lifecycle events on:
/// [`SessionEvent::AdapterConnect`], [`SessionEvent::AdapterDisconnect`],
/// [`SessionEvent::AdapterRestart`] and
/// [`SessionEvent::AdapterRestartAbandoned`].
pub const ADAPTER_LIFECYCLE_SESSION: &str = "gateway-adapters";

/// The session lane the gateway writes the MCP proxy's credential
/// requests on: [`SessionEvent::McpCredentialRefetched`]. The proxy
/// writes its own rows on `gateway-mcp`; each lane has one writer.
pub const MCP_CREDENTIAL_SESSION: &str = "gateway-mcp-credentials";

/// Lane for credential destination grants, revocations, refusals and
/// handoffs, and the vault migration.
pub const CREDENTIALS_SESSION: &str = "gateway-credentials";

/// Lane for [`SessionEvent::InboundSenderRefused`].
pub const INBOUND_SENDERS_SESSION: &str = "gateway-inbound";

/// Lane for `wirken senders` changes.
pub const OPERATOR_SENDERS_SESSION: &str = "gateway-senders";

/// Lane for [`SessionEvent::AuthorityReloaded`].
pub const LIVE_RELOAD_SESSION: &str = "gateway-reloads";

/// Lane for [`SessionEvent::ExecRuntimeAtStart`].
pub const SANDBOX_RUNTIME_SESSION: &str = "gateway-sandbox";

/// Lane for [`SessionEvent::OperatorCommand`]: the other `wirken`
/// commands that change what the gateway trusts or runs.
pub const OPERATOR_COMMANDS_SESSION: &str = "gateway-operator";

/// Lane for `wirken approvers` changes.
pub const OPERATOR_APPROVERS_SESSION: &str = "gateway-approvers";

/// Every hash of kept content a row names: the before and after of each
/// change on a `WorkspaceChanged` row, and a recorded run's piece. Empty
/// for any other row. What is kept under these hashes goes when the
/// rows naming them are redacted or pruned.
pub fn kept_hashes(event: &SessionEvent) -> Vec<String> {
    match event {
        SessionEvent::ProxyRunTerminalChunk { sha256, .. } => vec![sha256.0.clone()],
        SessionEvent::WorkspaceChanged { changes, .. } => changes
            .iter()
            .flat_map(|c| [&c.before, &c.after])
            .flatten()
            .map(|h| h.0.clone())
            .collect(),
        _ => Vec::new(),
    }
}

/// Lane for [`SessionEvent::LaneHeadRecorded`]: one row for each signed
/// chain head written on any other lane.
pub const GATEWAY_HEADS_SESSION: &str = "gateway-heads";

/// Why an inbound message was dropped at the sender allowlist.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum InboundRefusalReason {
    /// No entry matches.
    NotAllowed,
    /// The allowlist could not be read.
    AllowlistUnreadable,
}

/// Why an adapter's gateway connection ended.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AdapterDisconnectReason {
    /// The connection ended: end of stream, a read error, or the
    /// message loop returning.
    Ended,
    /// The connection's message loop panicked.
    Panic,
}

/// Where leak detection found a stored secret.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LeakSurface {
    /// A tool's output, before it entered the conversation.
    ToolOutput,
    /// A tool call's arguments, as the model wrote them.
    ToolArguments,
    /// The request about to be sent to the model.
    ProviderRequest,
    /// The agent's reply, before it was sent.
    Reply,
    /// A user's message, before it reached the model.
    UserMessage,
    /// A skill, as it loaded.
    SkillLoad,
}

impl LeakSurface {
    /// The wire name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ToolOutput => "tool_output",
            Self::ToolArguments => "tool_arguments",
            Self::ProviderRequest => "provider_request",
            Self::Reply => "reply",
            Self::UserMessage => "user_message",
            Self::SkillLoad => "skill_load",
        }
    }
}

/// Why the MCP proxy restarted a contained stdio server.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum McpServerRestartCause {
    /// The container exited after the server had answered `initialize`.
    Exited,
    /// The container could not be started.
    StartFailed,
    /// The container started and the server did not answer
    /// `initialize` and `tools/list`.
    InitializeFailed,
    /// A vault value the server is started with was rotated or removed;
    /// the proxy stopped it to start it with the vault's current value.
    CredentialChanged,
}

impl McpServerRestartCause {
    /// The wire name, as the proxy's log lines print it.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Exited => "exited",
            Self::StartFailed => "start_failed",
            Self::InitializeFailed => "initialize_failed",
            Self::CredentialChanged => "credential_changed",
        }
    }
}

/// Why the gateway restarted an adapter process.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AdapterRestartCause {
    /// The process exited on its own.
    ProcessExited,
    /// Its gateway connection ended; the process was killed.
    ConnectionEnded,
    /// Its connection's message loop panicked; the process was killed.
    ConnectionPanicked,
    /// A credential handed to it was rotated or removed in the vault;
    /// the process was killed to start it with the vault's current
    /// values.
    CredentialChanged,
    /// The process could not be spawned.
    SpawnFailed,
}

impl AdapterRestartCause {
    /// The wire name, as the gateway's log lines print it.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ProcessExited => "process_exited",
            Self::ConnectionEnded => "connection_ended",
            Self::ConnectionPanicked => "connection_panicked",
            Self::SpawnFailed => "spawn_failed",
            Self::CredentialChanged => "credential_changed",
        }
    }
}

/// What kind of hook a [`SessionEvent::HookRegistered`] row
/// describes. Mirrors `wirken_ipc::HookType` on the wire so audit
/// consumers don't have to depend on the IPC crate to deserialize.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HookKind {
    Observe,
    Veto,
    Egress,
}

/// Whether a [`SessionEvent::HookRegistered`] row represents an
/// authenticated registered pubkey or an unregistered peer accepted
/// under the dev escape hatch. `Default` is `Registered` so a row
/// written by a future code path that forgets the field still
/// classifies under the conservative production posture.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum HookSignatureStatus {
    /// Pubkey looked up in `hook_registry` and matched. Production
    /// path.
    #[default]
    Registered,
    /// `WIRKEN_ALLOW_UNREGISTERED_HOOKS=1` accepted an unregistered
    /// peer. Dev mode only.
    Unregistered,
}

/// The decision a veto hook returned for one invocation. `Deny`
/// carries the operator-readable reason the hook returned on the
/// wire; this text is also surfaced to the LLM as the tool call's
/// failure message.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum HookDecision {
    Allow,
    Deny {
        reason: String,
    },
    /// The hook did not respond within the configured timeout.
    /// Production posture: fail-closed (the tool call is refused).
    /// Dev posture (`WIRKEN_ALLOW_UNREGISTERED_HOOKS=1`):
    /// fail-open with a warning. Either way this variant lands on
    /// the chain so a reviewer can distinguish a timeout from an
    /// explicit deny.
    Timeout,
    /// The hook is registered but not connected. The tool call is
    /// refused.
    Unavailable,
}

/// The decision an egress hook returned for one invocation. `Replace`
/// and `Refuse` are the post-execution analogues of veto's `Deny`;
/// `Allow` passes the working bytes through. Plaintext does not
/// appear here: `Replace` carries the replacement's sha256 and size,
/// not its bytes; the replacement itself lands on the next-hop
/// `ToolResult` row. `original_sha256` is the hash of the bytes the
/// hook received as input, which is what an auditor uses to
/// reconstruct what was redacted given a candidate plaintext.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EgressDecision {
    Allow,
    Replace {
        original_sha256: HashHex,
        original_size: u64,
        replacement_sha256: HashHex,
        replacement_size: u64,
    },
    Refuse {
        reason: String,
    },
    /// The hook did not respond within the configured timeout.
    /// Same fail-closed posture as veto.
    Timeout,
    /// The hook is registered but not connected. The output is
    /// withheld.
    Unavailable,
}

/// A single tool call request from the assistant.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ToolCallRecord {
    pub id: String,
    pub name: String,
    pub arguments: String,
}

/// Hex-encoded SHA-256 hash. 64 ASCII chars.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct HashHex(pub String);

impl HashHex {
    pub fn from_bytes(bytes: &[u8; 32]) -> Self {
        Self(hex_encode(bytes))
    }
}

/// Hex-encoded arbitrary-length byte string.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct HexBytes(pub String);

impl HexBytes {
    pub fn from_bytes(bytes: &[u8]) -> Self {
        Self(hex_encode(bytes))
    }
}

// ---------------------------------------------------------------------------
// Stored row
// ---------------------------------------------------------------------------

/// A row from `session_events` returned by query methods.
#[derive(Debug, Clone)]
pub struct StoredSessionEvent {
    pub id: i64,
    pub session_id: SessionId,
    pub seq: u64,
    pub ts: Timestamp,
    pub trust: TrustLevel,
    pub event: SessionEvent,
    pub leaf_hash: HashHex,
    pub prev_hash: HashHex,
    pub hash: HashHex,
}

// ---------------------------------------------------------------------------
// Verify result
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionVerifyResult {
    Ok {
        rows_verified: usize,
    },
    Empty,
    /// The chain broke at `seq`. `expected_hash` and `actual_hash`
    /// are the two values that disagreed (which two specifically
    /// depends on the kind of break — prev_hash, leaf_hash, or chain
    /// hash mismatch — but consumers receive them as opaque strings).
    /// `verified_count` is the number of events in this session that
    /// verified before the break.
    Broken {
        seq: u64,
        expected_hash: String,
        actual_hash: String,
        verified_count: u64,
    },
}

/// Per-session signature-verification result. Pulled out from the
/// chain-only [`SessionVerifyResult`] so the chain check stays
/// composable with the existing verifier shape and a signature pass
/// is a separate, additive method on [`SqliteSessionLog`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SessionSignatureVerifyResult {
    /// Number of `ChainHead` rows in this session whose Ed25519
    /// signature verified against the embedded `signing_key_id`.
    pub signed_heads_count: usize,
    /// Number of `ChainHead` rows whose claimed
    /// `current_chain_hash` matched the actual stored chain hash at
    /// `sequence_range_end`. Always equal to `signed_heads_count`
    /// in the success case; tracked separately so a future audit
    /// can distinguish a signature-only break from a hash-claim
    /// break.
    pub matched_heads_count: usize,
    /// Hex-encoded distinct signing keys observed in this session,
    /// sorted ascending. Used to surface key rotation in the
    /// aggregate verifier output.
    pub signing_key_ids_seen: Vec<String>,
    /// Last `sequence_range_end` covered by a signed head, or
    /// `None` when this session has no `ChainHead` rows.
    pub last_head_end_seq: Option<u64>,
    /// Sequence number of the last `ChainHead` row itself, or
    /// `None` when this session has no `ChainHead` rows.
    pub last_head_seq: Option<u64>,
    /// Number of rows after the last signed head. Zero when the
    /// last row in the session is a `ChainHead`.
    pub unsigned_tail_len: usize,
    /// Total rows in the session.
    pub session_total_events: usize,
    /// First invalid signature observed, if any. The session-level
    /// caller treats any invalid signature as a hard fail.
    pub first_invalid: Option<InvalidSignatureDetail>,
    /// Rows in this session whose payload could not be deserialized.
    /// Schema-class, not tamper-class: the writer's continuous-verify
    /// loop logs and emits an in-chain `audit.row_unverifiable` event
    /// per record but does not halt.
    pub schema_drift_records: Vec<SchemaDriftRecord>,
}

/// A row whose stored payload could not be deserialized into a
/// [`SessionEvent`]. Surfaced separately from tamper-class failures:
/// the chain hash is computed over raw payload bytes and verifies
/// even when serde rejects the structure, so an unparseable row is
/// evidence of a schema mismatch (a variant that gained a field
/// without a default, an unknown variant tag from an older binary,
/// etc.), not of tampering. Carried back from the signature pass so
/// the writer's continuous-verify loop can warn-and-continue without
/// charging the integrity-halt counter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemaDriftRecord {
    pub session_id: String,
    pub seq: u64,
    /// The serde error string. Aggregating callers categorise by the
    /// leading token of this string (e.g. `missing field`,
    /// `unknown variant`) so 10k similar failures collapse to one
    /// summary line.
    pub reason: String,
}

/// One session's rows as the reader sees them: the events that
/// parsed, a record per row whose payload this binary could not
/// deserialize, and every row's stored chain hash keyed by seq
/// (including the drift rows, which carry a hash regardless).
type SessionRows = (
    Vec<StoredSessionEvent>,
    Vec<SchemaDriftRecord>,
    BTreeMap<u64, String>,
);

/// Details of the first invalid `ChainHead` signature in a session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidSignatureDetail {
    /// `seq` of the offending `ChainHead` row.
    pub seq: u64,
    /// Hex-encoded `signing_key_id` from the row.
    pub signing_key_id: String,
    /// Short reason: bad signature, mismatched current_chain_hash,
    /// mismatched prev_chain_hash, malformed key, schema mismatch.
    pub reason: String,
}

// ---------------------------------------------------------------------------
// Trait
// ---------------------------------------------------------------------------

/// Read/write API for the session log.
///
/// Every method takes `SessionHandle<OwnSession>`, so a caller can
/// only reach the session it was handed. A wider scope would arrive
/// as its own handle type rather than as an argument to these, which
/// is what keeps the reach of a handle readable from its type.
pub trait SessionLog: Send + Sync {
    /// Mint a handle for `id`. Anyone with a `SessionLog` reference
    /// can mint a handle for any id — the security claim is that
    /// `SessionLog` references are not handed to untrusted code, not
    /// that the constructor is locked.
    fn handle_for(&self, id: SessionId) -> SessionHandle<OwnSession>;

    /// Append an event. Returns the new sequence number for this
    /// session, starting from 0.
    fn append(
        &self,
        handle: &SessionHandle<OwnSession>,
        trust: TrustLevel,
        event: SessionEvent,
    ) -> Result<u64, AuditError>;

    /// Read a half-open range of events `[start, end)` by sequence.
    /// Returns rows ordered ascending by `seq`.
    fn get_range(
        &self,
        handle: &SessionHandle<OwnSession>,
        range: Range<u64>,
    ) -> Result<Vec<StoredSessionEvent>, AuditError>;

    /// Read all events from `start` (inclusive) to the end of the
    /// session.
    fn get_since(
        &self,
        handle: &SessionHandle<OwnSession>,
        start: u64,
    ) -> Result<Vec<StoredSessionEvent>, AuditError>;

    /// The highest sequence number in this session, or `None` if
    /// the session has no events.
    fn last_index(&self, handle: &SessionHandle<OwnSession>) -> Result<Option<u64>, AuditError>;

    /// Delete the most recent `n_before` events from this session
    /// and append a [`SessionEvent::Rewind`] audit marker so the
    /// operation is not a silent delete. Returns the count of rows
    /// actually deleted by the DELETE — the Rewind marker itself is
    /// appended afterwards and is not included in the count.
    ///
    /// Sequence numbers are never reused: the marker takes the number
    /// after the highest one the session issued and later rows carry
    /// on from it, so `(session_id, seq)` names one row for the life of
    /// the session and the deleted rows leave a gap. `n_before` counts
    /// rows, not numbers.
    ///
    /// `reason` is stored verbatim in the Rewind event payload.
    /// Callers should use a short, stable string ("crash_recovery",
    /// "user_undo", etc.) rather than free-form text so reviewers can
    /// filter the log.
    ///
    /// No Rewind event is appended when the call is a no-op
    /// (`n_before == 0`, or the session has no events). In that case
    /// the session log is untouched.
    fn rewind(
        &self,
        handle: &SessionHandle<OwnSession>,
        n_before: u64,
        reason: &str,
    ) -> Result<u64, AuditError>;

    /// Walk the per-session hash chain and verify every row's
    /// `leaf_hash` matches its payload and every row's chain `hash`
    /// matches `SHA-256(prev_hash || leaf_hash)`. Returns
    /// [`SessionVerifyResult::Ok`] for an intact chain,
    /// [`SessionVerifyResult::Broken`] at the first mismatch, or
    /// [`SessionVerifyResult::Empty`] for a session with no events.
    fn verify(&self, handle: &SessionHandle<OwnSession>)
    -> Result<SessionVerifyResult, AuditError>;

    /// [`Self::verify`], and hold the session to the newest signed head
    /// recorded for it: rows cut from its end leave a shorter chain
    /// that is whole. A session that no longer has that head is
    /// [`SessionVerifyResult::Broken`] at it, with an empty
    /// `actual_hash` when the row is gone. A session with no recorded
    /// head is held to its chain alone.
    fn verify_to_recorded_head(
        &self,
        handle: &SessionHandle<OwnSession>,
    ) -> Result<SessionVerifyResult, AuditError>;
}

/// A flattened `PermissionDenied` event, tagged with its session
/// and sequence so operators can correlate against the session log.
#[derive(Debug, Clone)]
pub struct PermissionDenialRecord {
    pub session_id: String,
    pub seq: u64,
    pub ts: String,
    pub tool: String,
    pub action_key: String,
    pub denial_source: DenialSource,
    pub tier: Option<String>,
    pub trigger: Option<String>,
}

// ---------------------------------------------------------------------------
// SQLite implementation
// ---------------------------------------------------------------------------

/// Per-session counters that drive the chain-head checkpoint cadence.
/// One entry per session id this log has appended to since open.
#[derive(Debug, Clone, Copy)]
struct SessionCheckpointState {
    /// Wall clock when the most recent ChainHead for this session was
    /// emitted. Set at session-start so the 5-minute window starts on
    /// the first append, not on `Timestamp::now()` of `open`.
    last_head_ts: Timestamp,
    /// Count of ordinary appends (any variant other than ChainHead)
    /// since the most recent ChainHead. Reset to zero each time a
    /// ChainHead lands.
    appends_since_head: u64,
    /// Sequence at which the most recent ChainHead landed, or
    /// [`SeqRangeStart::Pending`] when no head has been written yet.
    last_head_seq: SeqRangeStart,
}

/// Sequence range start tracking. Distinguishes the initial state
/// (no ChainHead emitted yet, the next head covers from seq 0) from
/// the post-emission state (next head covers from `seq + 1`).
#[derive(Debug, Clone, Copy)]
enum SeqRangeStart {
    /// No ChainHead has been written for this session in this
    /// process lifetime. The next head's sequence range starts at 0.
    Pending,
    /// A ChainHead has been written. The next head covers from
    /// `seq + 1`.
    AtSeq(u64),
}

/// Default checkpoint cadence: emit a ChainHead after this many
/// ordinary appends since the last head, even when wall-clock has
/// not elapsed.
const CHECKPOINT_APPENDS: u64 = 1000;

/// Default checkpoint cadence: emit a ChainHead after this much
/// wall-clock has elapsed since the last head, even on a quiet
/// session.
const CHECKPOINT_WALL_CLOCK_SECS: i64 = 5 * 60;

/// SQLite-backed [`SessionLog`]. Uses WAL mode and an interior
/// `Mutex<Connection>` to allow `&self` access from multiple threads.
pub struct SqliteSessionLog {
    conn: Mutex<Connection>,
    /// Optional gateway-keyed audit signer. When `Some`, ChainHead
    /// records are emitted automatically at session boundaries and
    /// on the cadence defined by [`CHECKPOINT_APPENDS`] /
    /// [`CHECKPOINT_WALL_CLOCK_SECS`]. When `None`, ChainHead
    /// emission is opt-in via [`SqliteSessionLog::emit_chain_head`].
    signer: Option<Arc<AuditSigningKey>>,
    /// Per-session checkpoint state. Holds the cadence counters that
    /// decide whether the post-append path emits a ChainHead.
    checkpoint_state: Mutex<HashMap<String, SessionCheckpointState>>,
}

impl SqliteSessionLog {
    /// Open or create a session log at `db_path`. Creates the
    /// `session_events` table if it does not exist. On unix, when the
    /// file is created here, it is created with mode 0o600 — SQLite's
    /// `Connection::open` does not honor a custom umask/mode, so the
    /// file is pre-created with `OpenOptions::mode(0o600)` first.
    pub fn open(db_path: &Path) -> Result<Self, AuditError> {
        Self::open_inner(db_path, None)
    }

    /// Open or create a session log at `db_path` with an audit
    /// signing key. ChainHead records are emitted at session
    /// boundaries (first append in a fresh session, explicit
    /// [`SqliteSessionLog::emit_chain_head`] calls) and on the
    /// checkpoint cadence (every 1000 appends or 5 minutes of
    /// wall-clock since the last head, whichever comes first).
    pub fn open_with_signer(
        db_path: &Path,
        signer: Arc<AuditSigningKey>,
    ) -> Result<Self, AuditError> {
        Self::open_inner(db_path, Some(signer))
    }

    /// Open an existing session log for reading. The connection cannot
    /// write: no schema, index or view is made, and a missing file is an
    /// error.
    pub(crate) fn open_read_only(db_path: &Path) -> Result<Self, AuditError> {
        let conn =
            Connection::open_with_flags(db_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        Ok(Self {
            conn: Mutex::new(conn),
            signer: None,
            checkpoint_state: Mutex::new(HashMap::new()),
        })
    }

    fn open_inner(
        db_path: &Path,
        signer: Option<Arc<AuditSigningKey>>,
    ) -> Result<Self, AuditError> {
        precreate_owner_only(db_path)?;
        // SQLite WAL mode also creates `-wal` and `-shm` sidecar files
        // alongside the database. They contain pages in flight and must
        // share the database's confidentiality posture; pre-create them
        // at 0o600 so SQLite reuses our handle rather than creating its
        // own with default umask permissions.
        precreate_owner_only(&with_suffix(db_path, "-wal"))?;
        precreate_owner_only(&with_suffix(db_path, "-shm"))?;
        let conn = Connection::open(db_path)?;
        Self::init_schema(&conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
            signer,
            checkpoint_state: Mutex::new(HashMap::new()),
        })
    }

    /// Open an in-memory session log (test helper).
    pub fn open_in_memory() -> Result<Self, AuditError> {
        let conn = Connection::open_in_memory()?;
        Self::init_schema(&conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
            signer: None,
            checkpoint_state: Mutex::new(HashMap::new()),
        })
    }

    /// In-memory session log with an audit signing key (test helper).
    pub fn open_in_memory_with_signer(signer: Arc<AuditSigningKey>) -> Result<Self, AuditError> {
        let conn = Connection::open_in_memory()?;
        Self::init_schema(&conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
            signer: Some(signer),
            checkpoint_state: Mutex::new(HashMap::new()),
        })
    }

    /// Emit a `ChainHead` event for `handle` with the given reason.
    /// Returns the sequence number of the appended ChainHead, or
    /// `None` when this log has no signer configured (callers that
    /// expect signed heads should hold an `Arc<AuditSigningKey>`
    /// already, so observing `None` here is a configuration bug
    /// rather than a runtime condition).
    ///
    /// Idempotent only with respect to its own row: calling twice
    /// in a row writes two ChainHead rows. Callers that want
    /// "emit-if-not-just-emitted" semantics should track that
    /// state themselves.
    /// Rewrite one row and re-seal the chain over it.
    ///
    /// A sanctioned rewrite. The chain is over payloads, so replacing
    /// a row's content moves every hash from that row onward and the
    /// head signed before it stops covering what is on disk; left
    /// there, the log reads as tampered and every row after the
    /// rewrite is unusable. This does the rewrite and puts the chain
    /// back in a verifiable state, then mints a
    /// [`ChainHeadReason::Redaction`] head carrying the superseded
    /// head's hash and signature.
    ///
    /// What this does **not** do is make the rewrite invisible. That
    /// is the point of carrying the old head: the redaction head says
    /// a range was resealed, names the hash that range used to end
    /// on, and carries the signature that was made over it. An
    /// auditor comparing the two sees exactly one range rewritten and
    /// by whose key it was resealed. Anyone able to call this can
    /// rewrite history; what they cannot do is rewrite it quietly.
    ///
    /// Refuses on an unsigned log: without a signer there is no head
    /// to mint and the rewrite would be indistinguishable from
    /// tampering.
    pub fn redact(
        &self,
        handle: &SessionHandle<OwnSession>,
        seq: u64,
        replacement: &SessionEvent,
        operator: &str,
        reason: &str,
    ) -> Result<u64, AuditError> {
        let signer = self
            .signer
            .as_ref()
            .cloned()
            .ok_or_else(|| AuditError::RedactionRefused("the log has no signing key".into()))?;
        let conn = self.conn.lock().expect("session log mutex");
        // The rewrite, its head and the row recording that head are one
        // transaction, so no reader sees the rewritten rows under a
        // recorded head that no longer matches them.
        let heads_fresh = self.heads_lane_fresh(&conn, handle)?;
        let tx =
            rusqlite::Transaction::new_unchecked(&conn, rusqlite::TransactionBehavior::Immediate)?;

        // The head that currently covers this row, captured before
        // anything moves. Its hash and signature are what make the
        // rewrite visible afterwards.
        let superseded = self.head_covering(&tx, handle.id.as_str(), seq)?;

        // The leaf hash of the row as it stands, read before it is
        // overwritten. The payload is about to be gone; this is what
        // is left of it, and it is what lets a copy held elsewhere be
        // confirmed as the row that was cut.
        let original_leaf_hash: String = tx
            .query_row(
                "SELECT leaf_hash FROM session_events WHERE session_id = ?1 AND seq = ?2",
                params![handle.id.as_str(), seq as i64],
                |row| row.get(0),
            )
            .map_err(|_| {
                AuditError::RedactionRefused(format!(
                    "no row at seq {seq} in session {}",
                    handle.id.as_str()
                ))
            })?;

        let payload_bytes = canonicalize_payload(replacement)?;
        let redacted_leaf_hash = sha256_hex(&payload_bytes);
        let payload_str =
            String::from_utf8(payload_bytes.clone()).expect("serde_json output is valid utf-8");
        let changed = tx.execute(
            "UPDATE session_events SET payload = ?1
              WHERE session_id = ?2 AND seq = ?3",
            params![payload_str, handle.id.as_str(), seq as i64],
        )?;
        if changed != 1 {
            return Err(AuditError::RedactionRefused(format!(
                "no row at seq {seq} in session {}",
                handle.id.as_str()
            )));
        }

        // Re-hash from the rewritten row to the end of the session.
        // `prev_hash` for the rewritten row is whatever the row
        // before it ended on, which the rewrite did not touch.
        let mut prev_hash: String = tx
            .query_row(
                "SELECT hash FROM session_events WHERE session_id = ?1 AND seq = ?2",
                params![handle.id.as_str(), (seq as i64) - 1],
                |row| row.get::<_, String>(0),
            )
            .unwrap_or_default();

        let tail: Vec<(u64, String)> = {
            let mut stmt = tx.prepare(
                "SELECT seq, payload FROM session_events
                  WHERE session_id = ?1 AND seq >= ?2
                  ORDER BY seq ASC",
            )?;
            let rows = stmt.query_map(params![handle.id.as_str(), seq as i64], |row| {
                Ok((row.get::<_, i64>(0)? as u64, row.get::<_, String>(1)?))
            })?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            out
        };
        for (row_seq, payload) in tail {
            let leaf_hash = sha256_hex(payload.as_bytes());
            let row_hash = chain_hex(&prev_hash, &leaf_hash);
            tx.execute(
                "UPDATE session_events SET leaf_hash = ?1, prev_hash = ?2, hash = ?3
                  WHERE session_id = ?4 AND seq = ?5",
                params![
                    leaf_hash,
                    prev_hash,
                    row_hash,
                    handle.id.as_str(),
                    row_seq as i64
                ],
            )?;
            prev_hash = row_hash;
        }

        // A head over the rewritten range, carrying what it replaced.
        // The range starts at the head before the rewrite so the new
        // head covers every row whose hash moved.
        self.reset_checkpoint_before(handle.id.as_str(), seq);
        let head = self.insert_chain_head(
            &tx,
            handle,
            ChainHeadReason::Redaction,
            &signer,
            superseded,
            Some(RedactionRecord {
                seq,
                original_leaf_hash: HashHex(original_leaf_hash),
                redacted_leaf_hash: HashHex(redacted_leaf_hash),
                operator: operator.to_string(),
                reason: reason.to_string(),
            }),
        )?;
        tx.commit()?;
        self.after_chain_head(&conn, handle, head, heads_fresh)?;
        Ok(head)
    }

    /// The most recent signed head whose range covers `seq`, as
    /// (chain hash, signature).
    fn head_covering(
        &self,
        conn: &Connection,
        session_id: &str,
        seq: u64,
    ) -> Result<Option<(HashHex, HexBytes)>, AuditError> {
        let mut stmt = conn.prepare(
            "SELECT payload FROM session_events
              WHERE session_id = ?1 AND seq > ?2
              ORDER BY seq ASC",
        )?;
        let rows = stmt.query_map(params![session_id, seq as i64], |row| {
            row.get::<_, String>(0)
        })?;
        for row in rows {
            let payload = row?;
            if let Ok(SessionEvent::ChainHead {
                sequence_range_start,
                sequence_range_end,
                current_chain_hash,
                signature,
                ..
            }) = serde_json::from_str::<SessionEvent>(&payload)
                && sequence_range_start <= seq
                && seq <= sequence_range_end
            {
                return Ok(Some((current_chain_hash, signature)));
            }
        }
        Ok(None)
    }

    /// Point the next head's range start at the row before `seq`, so
    /// a redaction head covers everything the rewrite moved rather
    /// than only the rows appended since the last head.
    fn reset_checkpoint_before(&self, session_id: &str, seq: u64) {
        let mut map = self
            .checkpoint_state
            .lock()
            .expect("checkpoint state mutex");
        let entry = map
            .entry(session_id.to_string())
            .or_insert(SessionCheckpointState {
                last_head_ts: Timestamp::now(),
                appends_since_head: 0,
                last_head_seq: SeqRangeStart::Pending,
            });
        entry.last_head_seq = match seq.checked_sub(1) {
            Some(before) => SeqRangeStart::AtSeq(before),
            None => SeqRangeStart::Pending,
        };
    }

    pub fn emit_chain_head(
        &self,
        handle: &SessionHandle<OwnSession>,
        reason: ChainHeadReason,
    ) -> Result<Option<u64>, AuditError> {
        let signer = match self.signer.as_ref() {
            Some(s) => s.clone(),
            None => return Ok(None),
        };
        let conn = self.conn.lock().expect("session log mutex");
        let seq = self.append_chain_head_locked(&conn, handle, reason, &signer)?;
        Ok(Some(seq))
    }

    /// Internal: compose and insert a ChainHead row inside the
    /// caller's connection lock. Updates the checkpoint state on
    /// success.
    fn append_chain_head_locked(
        &self,
        conn: &Connection,
        handle: &SessionHandle<OwnSession>,
        reason: ChainHeadReason,
        signer: &AuditSigningKey,
    ) -> Result<u64, AuditError> {
        self.append_chain_head_superseding(conn, handle, reason, signer, None, None)
    }

    /// The head builder, with the head this one replaces when the
    /// range was rewritten. `superseded` is `None` for every ordinary
    /// head. The head and its [`SessionEvent::LaneHeadRecorded`] row
    /// are one transaction.
    fn append_chain_head_superseding(
        &self,
        conn: &Connection,
        handle: &SessionHandle<OwnSession>,
        reason: ChainHeadReason,
        signer: &AuditSigningKey,
        superseded: Option<(HashHex, HexBytes)>,
        redaction: Option<RedactionRecord>,
    ) -> Result<u64, AuditError> {
        let heads_fresh = self.heads_lane_fresh(conn, handle)?;
        let tx =
            rusqlite::Transaction::new_unchecked(conn, rusqlite::TransactionBehavior::Immediate)?;
        let seq = self.insert_chain_head(&tx, handle, reason, signer, superseded, redaction)?;
        tx.commit()?;
        self.after_chain_head(conn, handle, seq, heads_fresh)?;
        Ok(seq)
    }

    /// Whether the next head on `handle` opens [`GATEWAY_HEADS_SESSION`].
    /// Read before the transaction that writes its first row.
    fn heads_lane_fresh(
        &self,
        conn: &Connection,
        handle: &SessionHandle<OwnSession>,
    ) -> Result<bool, AuditError> {
        Ok(handle.id.as_str() != GATEWAY_HEADS_SESSION
            && self.signer.is_some()
            && self.is_session_start(conn, GATEWAY_HEADS_SESSION)?)
    }

    /// What follows a committed head: the checkpoint state of its lane,
    /// and the cadence of [`GATEWAY_HEADS_SESSION`], which the head
    /// added a row to. A head on that lane records nothing, so this
    /// does not recurse.
    fn after_chain_head(
        &self,
        conn: &Connection,
        handle: &SessionHandle<OwnSession>,
        head_seq: u64,
        heads_fresh: bool,
    ) -> Result<(), AuditError> {
        self.update_checkpoint_state(handle.id.as_str(), head_seq, Timestamp::now())?;
        if handle.id.as_str() != GATEWAY_HEADS_SESSION {
            let heads = SessionHandle::new(SessionId::new(GATEWAY_HEADS_SESSION.to_string()));
            self.cadence_after_append(conn, &heads, heads_fresh)?;
        }
        Ok(())
    }

    /// Build, sign and insert a head inside the caller's transaction,
    /// and, for any lane but [`GATEWAY_HEADS_SESSION`], the row there
    /// that records it. Leaves the checkpoint state to the caller.
    fn insert_chain_head(
        &self,
        conn: &Connection,
        handle: &SessionHandle<OwnSession>,
        reason: ChainHeadReason,
        signer: &AuditSigningKey,
        superseded: Option<(HashHex, HexBytes)>,
        redaction: Option<RedactionRecord>,
    ) -> Result<u64, AuditError> {
        // Snapshot the current chain state. The ChainHead covers the
        // range from `last_head_seq + 1` (or 0) up to the current
        // session head. `current_chain_hash` is the chain hash at
        // that head; `prev_chain_hash` is the chain hash at the row
        // immediately before the range start, or empty for the very
        // first head.
        let last_seq: Option<i64> = conn
            .query_row(
                "SELECT MAX(seq) FROM session_events WHERE session_id = ?1",
                params![handle.id.as_str()],
                |row| row.get(0),
            )
            .ok()
            .flatten();
        let last_seq = last_seq.map(|n| n as u64);

        let state = self.read_checkpoint_state(handle.id.as_str())?;
        let range_start = match state.last_head_seq {
            SeqRangeStart::Pending => 0u64,
            SeqRangeStart::AtSeq(s) => s + 1,
        };

        let (range_end, current_chain_hash) = match last_seq {
            Some(s) => {
                let h: String = conn.query_row(
                    "SELECT hash FROM session_events
                     WHERE session_id = ?1 AND seq = ?2",
                    params![handle.id.as_str(), s as i64],
                    |row| row.get(0),
                )?;
                (s, h)
            }
            None => {
                // The session has no rows yet. Emit a ChainHead at
                // seq 0 covering the empty range. `current_chain_hash`
                // is the empty string; signature still binds the
                // schema_version + reason context.
                (0u64, String::new())
            }
        };

        let prev_chain_hash = if range_start == 0 {
            String::new()
        } else {
            // chain hash at the row immediately before the new head's
            // covered range. This is the chain hash recorded on the
            // previous ChainHead row, by construction.
            conn.query_row(
                "SELECT hash FROM session_events
                 WHERE session_id = ?1 AND seq = ?2",
                params![handle.id.as_str(), (range_start - 1) as i64],
                |row| row.get::<_, String>(0),
            )
            .unwrap_or_default()
        };

        // Signed before the row is built, over the record the row
        // is about to carry, so the two cannot disagree.
        let digest = redaction.as_ref().map(crate::signing::redaction_digest);
        let sig = signer.sign_chain_head(
            (range_start, range_end),
            &prev_chain_hash,
            &current_chain_hash,
            digest.as_ref(),
        );

        let event = SessionEvent::ChainHead {
            reason,
            sequence_range_start: range_start,
            sequence_range_end: range_end,
            prev_chain_hash: HashHex(prev_chain_hash),
            current_chain_hash: HashHex(current_chain_hash),
            signature: HexBytes::from_bytes(&sig.to_bytes()),
            signing_pubkey: HashHex(signer.key_id_hex()),
            schema_version: CHAIN_HEAD_SCHEMA_VERSION,
            superseded_chain_hash: superseded.as_ref().map(|(h, _)| h.clone()),
            superseded_signature: superseded.map(|(_, sig)| sig),
            redaction,
            build: matches!(reason, ChainHeadReason::SessionStart)
                .then(build_identity)
                .flatten(),
        };

        let head_seq = insert_row(conn, handle, TrustLevel::System, event, None, None)?;
        if handle.id.as_str() != GATEWAY_HEADS_SESSION {
            let head_hash: String = conn.query_row(
                "SELECT hash FROM session_events WHERE session_id = ?1 AND seq = ?2",
                params![handle.id.as_str(), head_seq as i64],
                |row| row.get(0),
            )?;
            let heads = SessionHandle::new(SessionId::new(GATEWAY_HEADS_SESSION.to_string()));
            insert_row(
                conn,
                &heads,
                TrustLevel::System,
                SessionEvent::LaneHeadRecorded {
                    lane: handle.id.as_str().to_string(),
                    head_seq,
                    head_hash: HashHex(head_hash),
                },
                None,
                None,
            )?;
        }
        Ok(head_seq)
    }

    fn read_checkpoint_state(
        &self,
        session_id: &str,
    ) -> Result<SessionCheckpointState, AuditError> {
        let map = self
            .checkpoint_state
            .lock()
            .map_err(|_| AuditError::LockPoisoned)?;
        Ok(map
            .get(session_id)
            .copied()
            .unwrap_or(SessionCheckpointState {
                last_head_ts: Timestamp::now(),
                appends_since_head: 0,
                last_head_seq: SeqRangeStart::Pending,
            }))
    }

    fn update_checkpoint_state(
        &self,
        session_id: &str,
        head_seq: u64,
        ts: Timestamp,
    ) -> Result<(), AuditError> {
        let mut map = self
            .checkpoint_state
            .lock()
            .map_err(|_| AuditError::LockPoisoned)?;
        map.insert(
            session_id.to_string(),
            SessionCheckpointState {
                last_head_ts: ts,
                appends_since_head: 0,
                last_head_seq: SeqRangeStart::AtSeq(head_seq),
            },
        );
        Ok(())
    }

    fn bump_appends_since_head(&self, session_id: &str) -> Result<(), AuditError> {
        let mut map = self
            .checkpoint_state
            .lock()
            .map_err(|_| AuditError::LockPoisoned)?;
        let entry = map
            .entry(session_id.to_string())
            .or_insert(SessionCheckpointState {
                last_head_ts: Timestamp::now(),
                appends_since_head: 0,
                last_head_seq: SeqRangeStart::Pending,
            });
        entry.appends_since_head = entry.appends_since_head.saturating_add(1);
        Ok(())
    }

    /// Decide whether the post-append cadence has tripped and
    /// returns a reason if it has. Pure read of state plus a clock
    /// check; the caller mutates state via the emission path.
    fn checkpoint_due(
        &self,
        session_id: &str,
        now: Timestamp,
    ) -> Result<Option<ChainHeadReason>, AuditError> {
        let state = self.read_checkpoint_state(session_id)?;
        let elapsed = now.duration_since(state.last_head_ts).as_secs();
        if state.appends_since_head >= CHECKPOINT_APPENDS || elapsed >= CHECKPOINT_WALL_CLOCK_SECS {
            return Ok(Some(ChainHeadReason::Checkpoint));
        }
        Ok(None)
    }

    /// Detect a fresh session at append time. A session is fresh when
    /// the in-memory checkpoint state has no entry for it AND the
    /// underlying table has no rows. Both conditions are required:
    /// in-memory absence alone fires on every gateway restart, which
    /// would emit duplicate SessionStart heads.
    fn is_session_start(&self, conn: &Connection, session_id: &str) -> Result<bool, AuditError> {
        let map = self
            .checkpoint_state
            .lock()
            .map_err(|_| AuditError::LockPoisoned)?;
        if map.contains_key(session_id) {
            return Ok(false);
        }
        drop(map);
        let exists: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM session_events WHERE session_id = ?1 LIMIT 1",
                params![session_id],
                |row| row.get(0),
            )
            .ok()
            .flatten();
        Ok(exists.is_none())
    }

    /// Test-only access to the inner connection. Used by tampering
    /// tests that need to corrupt rows without going through the
    /// public API.
    #[cfg(test)]
    pub(crate) fn raw_conn_for_test(&self) -> &Mutex<Connection> {
        &self.conn
    }

    /// Test-only: poison the connection's lock, or the checkpoint
    /// state's, as a panic while holding it does.
    #[cfg(test)]
    pub(crate) fn poison_for_test(&self, checkpoint_state: bool) {
        let poisoned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _conn = (!checkpoint_state).then(|| self.conn.lock());
            let _state = checkpoint_state.then(|| self.checkpoint_state.lock());
            panic!("poison the lock");
        }));
        assert!(poisoned.is_err());
    }

    /// Test-only: backdate a session's last_head_ts so the
    /// wall-clock checkpoint trigger fires on the next append even
    /// when the per-append counter is well below 1000. Used by the
    /// regression test that exercises the elapsed-time path of the
    /// cadence independently of the append-count path.
    #[cfg(test)]
    pub(crate) fn backdate_checkpoint_for_test(&self, session_id: &str, secs_ago: i64) {
        let mut map = self
            .checkpoint_state
            .lock()
            .expect("checkpoint state mutex");
        if let Some(state) = map.get_mut(session_id) {
            state.last_head_ts =
                Timestamp::now() - wirken_time::SignedDuration::from_secs(secs_ago);
        }
    }

    /// Walk this session and verify every `ChainHead` signature.
    /// Builds the canonical signed message from each `ChainHead`'s
    /// claimed sequence range and chain hashes, then checks the
    /// embedded signature with the embedded `signing_key_id`. Also
    /// confirms the `current_chain_hash` claim matches the stored
    /// chain hash at the row at `sequence_range_end`, and the
    /// `prev_chain_hash` claim matches the stored hash at
    /// `sequence_range_start - 1` (or empty when start is 0).
    ///
    /// Returns aggregated counts, the set of distinct signing key
    /// ids observed, and the unsigned-tail length. The first
    /// invalid signature short-circuits the walk and is reported in
    /// `first_invalid` with a verdict reason.
    pub fn verify_signatures(
        &self,
        handle: &SessionHandle<OwnSession>,
    ) -> Result<SessionSignatureVerifyResult, AuditError> {
        use ed25519_dalek::{Signature, VerifyingKey};
        let (rows, schema_drift_records, stored_hashes) = self.session_rows(handle)?;
        // `session_total_events` counts parsed rows; unparseable rows
        // are surfaced separately in `schema_drift_records` so the
        // signed-tail accounting is not skewed by rows the verifier
        // could not classify.
        let total = rows.len();
        let mut result = SessionSignatureVerifyResult {
            session_total_events: total,
            schema_drift_records,
            ..Default::default()
        };
        if rows.is_empty() {
            return Ok(result);
        }

        let mut last_head_idx: Option<usize> = None;
        let mut keys: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();

        // Heads a later redaction says it replaced, by the hash they
        // signed their range to. A superseded head's claim cannot
        // match the stored hash any more: the rows under it were
        // rewritten, which is the whole point of the redaction head
        // naming it. Treating that as an invalid signature would make
        // every redacted log read as tampered, so the claim check
        // below skips a head whose hash a redaction accounts for. The
        // head's own signature is still verified; what is waived is
        // only the requirement that the range still hash to what it
        // hashed to then.
        let superseded: std::collections::BTreeSet<String> = rows
            .iter()
            .filter_map(|r| match &r.event {
                SessionEvent::ChainHead {
                    reason: ChainHeadReason::Redaction,
                    superseded_chain_hash: Some(h),
                    ..
                } => Some(h.0.clone()),
                _ => None,
            })
            .collect();

        // Every redaction, as (the seq of its head, the seq of the row
        // it rewrote). A rewrite moves the hash of its row and of every
        // row after it, so a head written before that redaction's head
        // made its claims over hashes that are no longer the stored
        // ones wherever they concern the rewritten row or a later one.
        // Such a claim is waived on the same ground as the superseded
        // head's above: a signed redaction head accounts for the move.
        // A claim over rows before every rewrite is still held to the
        // stored hash.
        let rewrites: Vec<(u64, u64)> = rows
            .iter()
            .filter_map(|r| match &r.event {
                SessionEvent::ChainHead {
                    reason: ChainHeadReason::Redaction,
                    redaction: Some(record),
                    ..
                } => Some((r.seq, record.seq)),
                _ => None,
            })
            .collect();
        let moved_since = |head_seq: u64, at: u64| {
            rewrites
                .iter()
                .any(|(redaction_head, rewritten)| *redaction_head > head_seq && *rewritten <= at)
        };

        for (idx, row) in rows.iter().enumerate() {
            let SessionEvent::ChainHead {
                sequence_range_start,
                sequence_range_end,
                prev_chain_hash,
                current_chain_hash,
                signature,
                signing_pubkey: signing_key_id,
                schema_version,
                redaction,
                ..
            } = &row.event
            else {
                continue;
            };

            // Each head is verified under the layout it was signed
            // with. Version 3 binds the redaction record into the
            // message; version 2 predates the record and ends before
            // it, so a head written then still verifies byte for byte
            // rather than failing on a rule that did not exist when
            // it was signed. A version this build does not know is a
            // head it cannot check, which is a failure and not a
            // waiver.
            if !crate::signing::CHAIN_HEAD_SCHEMA_VERSIONS_VERIFIED.contains(schema_version) {
                result.first_invalid = Some(InvalidSignatureDetail {
                    seq: row.seq,
                    signing_key_id: signing_key_id.0.clone(),
                    reason: format!(
                        "chain head schema_version {} is not one this verifier knows ({:?})",
                        schema_version,
                        crate::signing::CHAIN_HEAD_SCHEMA_VERSIONS_VERIFIED
                    ),
                });
                return Ok(result);
            }
            // A record on a version 2 head is a record the signature
            // never covered. Refuse rather than read it: the whole
            // point of binding it in version 3 is that an unbound one
            // means nothing.
            if *schema_version < 3 && redaction.is_some() {
                result.first_invalid = Some(InvalidSignatureDetail {
                    seq: row.seq,
                    signing_key_id: signing_key_id.0.clone(),
                    reason: format!(
                        "chain head schema_version {schema_version} carries a redaction \
                         record, which its signature does not cover"
                    ),
                });
                return Ok(result);
            }

            // current_chain_hash must match stored hash at sequence_range_end
            // (or be empty when the session was empty at head time).
            let actual_current = stored_hashes
                .get(sequence_range_end)
                .cloned()
                .unwrap_or_default();
            if !current_chain_hash.0.is_empty()
                && current_chain_hash.0 != actual_current
                && !superseded.contains(&current_chain_hash.0)
                && !moved_since(row.seq, *sequence_range_end)
            {
                result.first_invalid = Some(InvalidSignatureDetail {
                    seq: row.seq,
                    signing_key_id: signing_key_id.0.clone(),
                    reason: format!(
                        "current_chain_hash claim {} does not match stored hash {} at seq {}",
                        current_chain_hash.0, actual_current, sequence_range_end
                    ),
                });
                return Ok(result);
            }

            // prev_chain_hash must match stored hash at start - 1, or be
            // empty when the head covers from seq 0.
            if *sequence_range_start == 0 {
                if !prev_chain_hash.0.is_empty() {
                    result.first_invalid = Some(InvalidSignatureDetail {
                        seq: row.seq,
                        signing_key_id: signing_key_id.0.clone(),
                        reason: "prev_chain_hash must be empty when sequence_range_start is 0"
                            .into(),
                    });
                    return Ok(result);
                }
            } else {
                let prev_seq = sequence_range_start - 1;
                let actual_prev = stored_hashes.get(&prev_seq).cloned().unwrap_or_default();
                if prev_chain_hash.0 != actual_prev && !moved_since(row.seq, prev_seq) {
                    result.first_invalid = Some(InvalidSignatureDetail {
                        seq: row.seq,
                        signing_key_id: signing_key_id.0.clone(),
                        reason: format!(
                            "prev_chain_hash claim {} does not match stored hash {} at seq {}",
                            prev_chain_hash.0, actual_prev, prev_seq
                        ),
                    });
                    return Ok(result);
                }
            }

            // Decode the signing key and signature.
            let pk_bytes = match crate::hex::decode(&signing_key_id.0) {
                Ok(b) if b.len() == 32 => b,
                _ => {
                    result.first_invalid = Some(InvalidSignatureDetail {
                        seq: row.seq,
                        signing_key_id: signing_key_id.0.clone(),
                        reason: "signing_key_id is not 32 bytes of hex".into(),
                    });
                    return Ok(result);
                }
            };
            let mut pk_arr = [0u8; 32];
            pk_arr.copy_from_slice(&pk_bytes);
            let verifying_key = match VerifyingKey::from_bytes(&pk_arr) {
                Ok(k) => k,
                Err(e) => {
                    result.first_invalid = Some(InvalidSignatureDetail {
                        seq: row.seq,
                        signing_key_id: signing_key_id.0.clone(),
                        reason: format!("signing_key_id decode: {e}"),
                    });
                    return Ok(result);
                }
            };

            let sig_bytes = match crate::hex::decode(&signature.0) {
                Ok(b) if b.len() == 64 => b,
                _ => {
                    result.first_invalid = Some(InvalidSignatureDetail {
                        seq: row.seq,
                        signing_key_id: signing_key_id.0.clone(),
                        reason: "signature is not 64 bytes of hex".into(),
                    });
                    return Ok(result);
                }
            };
            let mut sig_arr = [0u8; 64];
            sig_arr.copy_from_slice(&sig_bytes);
            let sig = Signature::from_bytes(&sig_arr);

            // Recomputed from the record on the row. A head that
            // carries one and a forged record are the same bytes to
            // the chain walk and different bytes here.
            let digest = redaction.as_ref().map(crate::signing::redaction_digest);
            let payload = crate::signing::build_signed_message(
                (*sequence_range_start, *sequence_range_end),
                &prev_chain_hash.0,
                &current_chain_hash.0,
                *schema_version,
                digest.as_ref(),
            );
            // verify_strict (not the legacy verify) rejects non-canonical
            // scalars and small-order / mixed-order R points so a malleable
            // signature variant cannot be substituted for a valid one. This
            // matches every other Ed25519 verification in the workspace.
            if verifying_key.verify_strict(&payload, &sig).is_err() {
                result.first_invalid = Some(InvalidSignatureDetail {
                    seq: row.seq,
                    signing_key_id: signing_key_id.0.clone(),
                    reason: "ed25519 chain head signature did not verify".into(),
                });
                return Ok(result);
            }

            result.signed_heads_count += 1;
            result.matched_heads_count += 1;
            keys.insert(signing_key_id.0.clone());
            last_head_idx = Some(idx);
            result.last_head_seq = Some(row.seq);
            result.last_head_end_seq = Some(*sequence_range_end);
        }

        result.signing_key_ids_seen = keys.into_iter().collect();
        result.unsigned_tail_len = match last_head_idx {
            Some(i) => total.saturating_sub(i + 1),
            None => total,
        };
        Ok(result)
    }

    /// Parse every row for `handle`, returning successfully parsed
    /// events alongside per-row schema-drift records for rows whose
    /// payload could not be deserialized. Schema-drift skips do not
    /// abort the parse: chain hashes ride on raw payload bytes and
    /// verify independently in [`Self::verify`], so an unparseable
    /// row is not chain-breaking. Database errors still propagate.
    ///
    /// The third return is every row's stored chain hash keyed by seq,
    /// built from the raw rows before parsing and therefore covering
    /// drift rows too. [`Self::verify_signatures`] resolves a chain
    /// head's claimed hashes through this map rather than through the
    /// parsed list: a head covering a row this binary cannot
    /// deserialize must report drift, and a lookup that missed the row
    /// would instead compare against an empty string and read as a bad
    /// signature.
    fn session_rows(&self, handle: &SessionHandle<OwnSession>) -> Result<SessionRows, AuditError> {
        let conn = self.conn.lock().expect("session log mutex");
        let raw = collect_rows(
            &conn,
            "SELECT id, session_id, seq, ts, trust, payload, leaf_hash, prev_hash, hash
             FROM session_events
             WHERE session_id = ?1
             ORDER BY seq ASC",
            params![handle.id.as_str()],
        )?;
        let mut parsed = Vec::with_capacity(raw.len());
        let mut drift = Vec::new();
        let mut hashes: BTreeMap<u64, String> = BTreeMap::new();
        for row in raw {
            // Record the stored hash before parsing, so the map covers
            // every row the query returned and not only the ones this
            // binary understands.
            hashes.insert(row.2 as u64, row.8.clone());
            match parse_row(row) {
                Ok(event) => parsed.push(event),
                Err(AuditError::SchemaDrift {
                    session_id,
                    seq,
                    reason,
                }) => drift.push(SchemaDriftRecord {
                    session_id,
                    seq,
                    reason,
                }),
                Err(e) => return Err(e),
            }
        }
        Ok((parsed, drift, hashes))
    }

    /// Scan every session for `PermissionDenied` events belonging to
    /// `agent_id`. Returns one row per stored event, most recent
    /// first. Used by `wirken permissions list-pending` to build its
    /// view of denials that may want an approval. Scans are linear
    /// in the size of the log; the caller is expected to run this
    /// interactively, not on a hot path.
    pub fn find_permission_denials(&self, agent_id: &str) -> Vec<PermissionDenialRecord> {
        let conn = self.conn.lock().expect("session log mutex");
        let mut stmt = match conn.prepare(
            // The tag is the serde wire form, not the Rust variant
            // name: `SessionEvent` carries `rename_all = "snake_case"`
            // on its `tag = "kind"` repr, so a stored row reads
            // `{"kind":"permission_denied",...}`. This predicate is a
            // prefilter only, and the match below is what decides;
            // getting it wrong made the prefilter reject every row and
            // the function return empty always.
            // `permission_denied_tag_matches_the_wire_form` pins it.
            "SELECT session_id, seq, ts, payload FROM session_events
             WHERE payload LIKE '%\"permission_denied\"%'
             ORDER BY ts DESC",
        ) {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };
        let rows: Vec<(String, u64, String, String)> = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)? as u64,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                ))
            })
            .map(|iter| iter.filter_map(|r| r.ok()).collect())
            .unwrap_or_default();

        rows.into_iter()
            .filter_map(|(session_id, seq, ts, payload)| {
                let event: SessionEvent = serde_json::from_str(&payload).ok()?;
                match event {
                    SessionEvent::PermissionDenied {
                        tool,
                        action_key,
                        denial_source,
                        tier,
                        agent_id: ev_agent,
                        trigger,
                        ..
                    } if ev_agent == agent_id => Some(PermissionDenialRecord {
                        session_id,
                        seq,
                        ts,
                        tool,
                        action_key,
                        denial_source,
                        tier,
                        trigger,
                    }),
                    _ => None,
                }
            })
            .collect()
    }

    /// The newest event for each value of the payload field `field`,
    /// among the events whose kind is one of `kinds`, oldest first. An
    /// adapter's connection state is read this way: the newest
    /// lifecycle event per `adapter_id`. A row that does not parse is
    /// left out.
    pub fn latest_events_per_field(
        &self,
        kinds: &[&str],
        field: &str,
    ) -> Result<Vec<StoredSessionEvent>, AuditError> {
        if kinds.is_empty() {
            return Ok(Vec::new());
        }
        let path = format!("$.{field}");
        let placeholders = (2..kinds.len() + 2)
            .map(|i| format!("?{i}"))
            .collect::<Vec<_>>()
            .join(", ");
        let sql = format!(
            "SELECT id, session_id, seq, ts, trust, payload, leaf_hash, prev_hash, hash
             FROM session_events
             WHERE id IN (
                 SELECT MAX(id) FROM session_events
                 WHERE json_extract(payload, '$.kind') IN ({placeholders})
                 GROUP BY json_extract(payload, ?1)
             )
             ORDER BY id ASC"
        );
        let mut params: Vec<&dyn rusqlite::ToSql> = vec![&path];
        params.extend(kinds.iter().map(|k| k as &dyn rusqlite::ToSql));
        let conn = self.conn.lock().expect("session log mutex");
        let rows = collect_rows(&conn, &sql, &params)?;
        Ok(rows.into_iter().filter_map(|r| parse_row(r).ok()).collect())
    }

    /// The session's last user message when no reply, cancel or
    /// recorded interruption follows it, or one that is recorded and
    /// not yet told to the channel. `None` when the turn ended.
    ///
    /// A turn that ended in an error writes no `AssistantMessage`; its
    /// error went out as the agent's `message.outbound` row on the
    /// `conversation` lane, which is read here for that reason.
    pub fn unfinished_turn(
        &self,
        session_id: &str,
        agent_id: &str,
        channel: &str,
        conversation: &str,
    ) -> Result<Option<UnfinishedTurn>, AuditError> {
        let conn = self.conn.lock().map_err(|_| AuditError::LockPoisoned)?;
        let mut stmt = conn.prepare_cached(
            "SELECT id, seq, json_extract(payload, '$.kind') FROM session_events
             WHERE session_id = ?1 ORDER BY seq DESC",
        )?;
        let mut rows = stmt.query(params![session_id])?;
        let mut recorded = false;
        let (id, message_seq) = loop {
            let Some(row) = rows.next()? else {
                return Ok(None);
            };
            match row.get::<_, Option<String>>(2)?.as_deref() {
                Some("user_message") => break (row.get::<_, i64>(0)?, row.get::<_, i64>(1)?),
                Some("assistant_message" | "turn_cancelled") => return Ok(None),
                Some("turn_interrupted") => recorded = true,
                _ => {}
            }
        };
        let mut stmt = conn.prepare_cached(
            "SELECT EXISTS (
                 SELECT 1 FROM session_events
                 WHERE session_id = ?1 AND id > ?2
                   AND json_extract(payload, '$.kind') = 'audit_legacy'
                   AND json_extract(payload, '$.channel') = ?3
                   AND (json_extract(payload, '$.action') = 'message.refused'
                        OR (json_extract(payload, '$.action') = 'message.outbound'
                            AND json_extract(payload, '$.actor_id') IN (?4, ?5)))
             )",
        )?;
        let ended: bool = stmt.query_row(
            params![
                conversation,
                id,
                channel,
                agent_id,
                INTERRUPTED_NOTICE_ACTOR
            ],
            |row| row.get(0),
        )?;
        Ok((!ended).then_some(UnfinishedTurn {
            message_seq: message_seq as u64,
            recorded,
        }))
    }

    /// The newest legacy audit row for each target, among the rows
    /// whose action is one of `actions`, oldest first. An adapter's
    /// connection state is read this way: the newest lifecycle row per
    /// adapter id.
    pub fn latest_legacy_per_target(
        &self,
        actions: &[&str],
    ) -> Result<Vec<crate::event::StoredEvent>, AuditError> {
        crate::legacy_compat::latest_legacy_per_target(self, actions)
    }

    /// Distinct session ids present in `session_events`, ordered
    /// ascending. Used at gateway shutdown to enumerate which
    /// sessions need a `SessionEnd` chain head before flush.
    pub fn list_session_ids(&self) -> Result<Vec<String>, AuditError> {
        let conn = self.conn.lock().expect("session log mutex");
        let mut stmt =
            conn.prepare("SELECT DISTINCT session_id FROM session_events ORDER BY session_id ASC")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// The highest row id in the log, or 0 for an empty one.
    pub fn last_event_id(&self) -> Result<i64, AuditError> {
        let conn = self.conn.lock().expect("session log mutex");
        Ok(conn.query_row(
            "SELECT COALESCE(MAX(id), 0) FROM session_events",
            [],
            |row| row.get(0),
        )?)
    }

    /// Forwarder sweep: all stored events whose global `id` is greater
    /// than `after_id`, ordered by `id`, capped at `limit` rows. One
    /// indexed range scan over the `session_events` primary key, across
    /// every session, returning only genuinely-new rows. Replaces the
    /// per-session `get_since` fan-out in the typed forwarder so poll
    /// cost no longer scales with total session count. `limit`
    /// bounds the per-tick batch so a large backlog (e.g. a forwarder
    /// restart reading from id 0) drains over successive ticks instead
    /// of loading every historical row at once.
    pub fn get_events_after(
        &self,
        after_id: i64,
        limit: i64,
    ) -> Result<Vec<StoredSessionEvent>, AuditError> {
        let conn = self.conn.lock().expect("session log mutex");
        let raw = collect_rows(
            &conn,
            "SELECT id, session_id, seq, ts, trust, payload, leaf_hash, prev_hash, hash
             FROM session_events
             WHERE id > ?1
             ORDER BY id ASC
             LIMIT ?2",
            params![after_id, limit],
        )?;
        raw.into_iter().map(parse_row).collect()
    }

    /// List child session IDs whose session_id starts with
    /// `{parent_id}#sub-`. Returns distinct session IDs
    /// in ascending order. Used by `wirken sessions list --parent`.
    pub fn list_child_sessions(&self, parent_id: &str) -> Vec<String> {
        let prefix = format!("{parent_id}#sub-");
        let conn = self.conn.lock().expect("session log mutex");
        let mut stmt = conn
            .prepare(
                "SELECT DISTINCT session_id FROM session_events
                 WHERE session_id LIKE ?1
                 ORDER BY session_id ASC",
            )
            .unwrap_or_else(|e| panic!("prepare list_child_sessions: {e}"));
        let pattern = format!("{prefix}%");
        stmt.query_map(params![pattern], |row| row.get::<_, String>(0))
            .unwrap_or_else(|e| panic!("query list_child_sessions: {e}"))
            .filter_map(|r| r.ok())
            .collect()
    }

    /// Crate-private accessor for code that needs raw SQL access to
    /// the same underlying connection. Used by `legacy_compat` to
    /// run the SIEM view query, the global verify, and the prune.
    /// External crates have no business calling this — every
    /// supported operation goes through the [`SessionLog`] trait.
    pub(crate) fn with_conn<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&Connection) -> R,
    {
        let conn = self.conn.lock().expect("session log mutex");
        f(&conn)
    }

    /// Append an event with a caller-supplied timestamp. Used by
    /// [`crate::legacy_compat`] to preserve the original
    /// `audit_events.ts` values when wrapping legacy events. Live
    /// flushes also reach this through `write_legacy`, so the
    /// chain-head cadence applies here too.
    pub(crate) fn append_with_ts(
        &self,
        handle: &SessionHandle<OwnSession>,
        trust: TrustLevel,
        event: SessionEvent,
        ts: Timestamp,
    ) -> Result<u64, AuditError> {
        self.append_with_cadence(handle, trust, event, Some(ts))
    }

    /// Shared body for the public append paths. Wraps `append_inner`
    /// with chain-head cadence: emits a `SessionStart` head when the
    /// event is the first row in a fresh session, and a `Checkpoint`
    /// head when the per-session cadence trips.
    fn append_with_cadence(
        &self,
        handle: &SessionHandle<OwnSession>,
        trust: TrustLevel,
        event: SessionEvent,
        ts_override: Option<Timestamp>,
    ) -> Result<u64, AuditError> {
        // Skip cadence on incoming ChainHead events. The caller is
        // already driving emission; layering another head on top
        // would diverge from the canonical "head every N or T,
        // whichever comes first" cadence.
        let is_chain_head = matches!(event, SessionEvent::ChainHead { .. });

        let conn = self.conn.lock().map_err(|_| AuditError::LockPoisoned)?;

        let session_id = handle.id.as_str().to_string();
        let fresh =
            !is_chain_head && self.signer.is_some() && self.is_session_start(&conn, &session_id)?;

        if let Some(signer) = &self.signer
            && event.restricts_the_agent()
        {
            return self.append_under_head(&conn, handle, trust, event, ts_override, fresh, signer);
        }

        let next_seq = append_inner(&conn, handle, trust, event, ts_override)?;
        if !is_chain_head {
            self.cadence_after_append(&conn, handle, fresh)?;
        }

        Ok(next_seq)
    }

    /// Append a row and the signed head over it as one transaction, so
    /// neither is on the lane without the other.
    #[allow(clippy::too_many_arguments)]
    fn append_under_head(
        &self,
        conn: &Connection,
        handle: &SessionHandle<OwnSession>,
        trust: TrustLevel,
        event: SessionEvent,
        ts_override: Option<Timestamp>,
        fresh: bool,
        signer: &AuditSigningKey,
    ) -> Result<u64, AuditError> {
        let heads_fresh = self.heads_lane_fresh(conn, handle)?;
        let tx =
            rusqlite::Transaction::new_unchecked(conn, rusqlite::TransactionBehavior::Immediate)?;
        let seq = insert_row(&tx, handle, trust, event, ts_override, None)?;
        let reason = if fresh {
            ChainHeadReason::SessionStart
        } else {
            ChainHeadReason::Checkpoint
        };
        let head = self.insert_chain_head(&tx, handle, reason, signer, None, None)?;
        tx.commit()?;
        self.after_chain_head(conn, handle, head, heads_fresh)?;
        Ok(seq)
    }

    /// The chain-head cadence after a row that is not itself a head:
    /// a `SessionStart` head when the row opened a `fresh` session, a
    /// `Checkpoint` head when the per-session cadence trips.
    fn cadence_after_append(
        &self,
        conn: &Connection,
        handle: &SessionHandle<OwnSession>,
        fresh: bool,
    ) -> Result<(), AuditError> {
        let session_id = handle.id.as_str();
        self.bump_appends_since_head(session_id)?;

        if let Some(signer) = self.signer.clone() {
            if fresh {
                self.append_chain_head_locked(
                    conn,
                    handle,
                    ChainHeadReason::SessionStart,
                    &signer,
                )?;
            } else if let Some(reason) = self.checkpoint_due(session_id, Timestamp::now())? {
                self.append_chain_head_locked(conn, handle, reason, &signer)?;
            }
        }
        Ok(())
    }

    fn init_schema(conn: &Connection) -> Result<(), AuditError> {
        // Pragmas are per-connection. Every `SqliteSessionLog::open`
        // — including each reopen inside `AuditWriter::flush` every
        // 50ms — MUST set them, or the connection falls back to the
        // SQLite defaults (`DELETE` journal, no busy-wait) and
        // concurrent writers immediately fail with `SQLITE_BUSY`
        // ("database is locked") instead of serializing on the write
        // lock. WAL lets concurrent readers through and keeps a
        // single logical writer at a time; `busy_timeout` gives
        // contending writers a 5-second window to wait for their
        // turn rather than erroring to the caller on the first miss.
        //
        // `synchronous=NORMAL` is the SQLite-recommended pairing
        // with WAL — still fsyncs the WAL on checkpoint but not on
        // every transaction, which is where we need the throughput
        // for the flush path that writes in 50 ms batches.
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA busy_timeout=5000;
             PRAGMA synchronous=NORMAL;
             CREATE TABLE IF NOT EXISTS session_events (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 session_id TEXT NOT NULL,
                 seq INTEGER NOT NULL,
                 ts TEXT NOT NULL,
                 trust TEXT NOT NULL,
                 payload TEXT NOT NULL,
                 leaf_hash TEXT NOT NULL,
                 prev_hash TEXT NOT NULL,
                 hash TEXT NOT NULL,
                 UNIQUE(session_id, seq)
             );
             CREATE INDEX IF NOT EXISTS idx_session_events_session_seq
                 ON session_events(session_id, seq);
             CREATE INDEX IF NOT EXISTS idx_session_events_session_ts
                 ON session_events(session_id, ts);",
        )?;
        build_recorded_lane_index(conn)
    }
}

/// The actor of the `message.outbound` row that tells a channel its
/// previous turn did not finish.
pub const INTERRUPTED_NOTICE_ACTOR: &str = "gateway";

/// A user message no turn answered. See
/// [`SqliteSessionLog::unfinished_turn`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnfinishedTurn {
    pub message_seq: u64,
    /// Whether a `TurnInterrupted` row already follows the message.
    pub recorded: bool,
}

/// How long an open waits for the audit log while its index is missing.
const INDEX_BUILD_WAIT: std::time::Duration = std::time::Duration::from_secs(60 * 60);

/// Create the index that finds the newest head recorded for a lane, in a
/// log without it. Derived from the rows and in no hash. The build reads
/// the whole file, so an open that meets another process building it
/// waits for that build and not for the usual busy timeout.
fn build_recorded_lane_index(conn: &Connection) -> Result<(), AuditError> {
    const NAME: &str = "idx_session_events_recorded_lane";
    let missing = || -> Result<bool, rusqlite::Error> {
        conn.query_row(
            "SELECT NOT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'index' AND name = ?1)",
            params![NAME],
            |row| row.get(0),
        )
    };
    if !missing()? {
        return Ok(());
    }
    let usual: i64 = conn.query_row("PRAGMA busy_timeout", [], |row| row.get(0))?;
    let lock =
        || rusqlite::Transaction::new_unchecked(conn, rusqlite::TransactionBehavior::Immediate);
    conn.busy_timeout(std::time::Duration::from_secs(1))?;
    let tx = match lock() {
        Err(e) if e.sqlite_error_code() == Some(rusqlite::ErrorCode::DatabaseBusy) => {
            eprintln!("  Audit log: in use by another process, waiting for it.");
            conn.busy_timeout(INDEX_BUILD_WAIT)?;
            lock()?
        }
        other => other?,
    };
    // Another process may have built it while this one waited.
    if missing()? {
        if tx.query_row("SELECT EXISTS (SELECT 1 FROM session_events)", [], |row| {
            row.get(0)
        })? {
            eprintln!("  Audit log: building an index, once. This reads the whole log.");
        }
        tx.execute_batch(&format!(
            "CREATE INDEX {NAME} ON session_events({key}, seq) WHERE {rows}",
            key = crate::legacy_compat::RECORDED_LANE_KEY,
            rows = crate::legacy_compat::RECORDED_LANE_ROWS,
        ))?;
    }
    tx.commit()?;
    conn.busy_timeout(std::time::Duration::from_millis(usual.unsigned_abs()))?;
    Ok(())
}

impl SessionLog for SqliteSessionLog {
    fn handle_for(&self, id: SessionId) -> SessionHandle<OwnSession> {
        SessionHandle::new(id)
    }

    fn append(
        &self,
        handle: &SessionHandle<OwnSession>,
        trust: TrustLevel,
        event: SessionEvent,
    ) -> Result<u64, AuditError> {
        self.append_with_cadence(handle, trust, event, None)
    }

    fn get_range(
        &self,
        handle: &SessionHandle<OwnSession>,
        range: Range<u64>,
    ) -> Result<Vec<StoredSessionEvent>, AuditError> {
        if range.start >= range.end {
            return Ok(Vec::new());
        }
        let conn = self.conn.lock().expect("session log mutex");
        let raw = collect_rows(
            &conn,
            "SELECT id, session_id, seq, ts, trust, payload, leaf_hash, prev_hash, hash
             FROM session_events
             WHERE session_id = ?1 AND seq >= ?2 AND seq < ?3
             ORDER BY seq ASC",
            params![handle.id.as_str(), range.start as i64, range.end as i64],
        )?;
        raw.into_iter().map(parse_row).collect()
    }

    fn get_since(
        &self,
        handle: &SessionHandle<OwnSession>,
        start: u64,
    ) -> Result<Vec<StoredSessionEvent>, AuditError> {
        let conn = self.conn.lock().map_err(|_| AuditError::LockPoisoned)?;
        let raw = collect_rows(
            &conn,
            "SELECT id, session_id, seq, ts, trust, payload, leaf_hash, prev_hash, hash
             FROM session_events
             WHERE session_id = ?1 AND seq >= ?2
             ORDER BY seq ASC",
            params![handle.id.as_str(), start as i64],
        )?;
        raw.into_iter().map(parse_row).collect()
    }

    fn last_index(&self, handle: &SessionHandle<OwnSession>) -> Result<Option<u64>, AuditError> {
        let conn = self.conn.lock().map_err(|_| AuditError::LockPoisoned)?;
        let result: Option<i64> = conn.query_row(
            "SELECT MAX(seq) FROM session_events WHERE session_id = ?1",
            params![handle.id.as_str()],
            |row| row.get(0),
        )?;
        Ok(result.map(|n| n as u64))
    }

    fn rewind(
        &self,
        handle: &SessionHandle<OwnSession>,
        n_before: u64,
        reason: &str,
    ) -> Result<u64, AuditError> {
        if n_before == 0 {
            return Ok(0);
        }

        let session_id = handle.id.as_str();
        let conn = self.conn.lock().expect("session log mutex");

        // The DELETE and the marker are one transaction: a crash
        // between them would leave a silent delete, and the next row
        // would take a number a deleted row had.
        let tx =
            rusqlite::Transaction::new_unchecked(&conn, rusqlite::TransactionBehavior::Immediate)?;
        let last: Option<i64> = tx
            .query_row(
                "SELECT MAX(seq) FROM session_events WHERE session_id = ?1",
                params![session_id],
                |row| row.get(0),
            )
            .ok()
            .flatten();
        let Some(old_last_seq) = last.map(|n| n as u64) else {
            return Ok(0);
        };
        // The oldest of the `n_before` newest rows, counted by row and
        // not by number: an earlier rewind leaves a gap in the
        // numbers. Fewer rows than that means all of them.
        let cutoff: u64 = tx
            .query_row(
                "SELECT seq FROM session_events WHERE session_id = ?1
                 ORDER BY seq DESC LIMIT 1 OFFSET ?2",
                params![session_id, i64::try_from(n_before - 1).unwrap_or(i64::MAX)],
                |row| row.get::<_, i64>(0),
            )
            .map(|n| n as u64)
            .unwrap_or(0);
        // A redaction's head is the record that a row was rewritten and
        // what it was before; earlier heads' claims are waived on its
        // word. The cut stops after the newest one rather than take it.
        let cutoff = {
            let mut stmt = tx.prepare(
                "SELECT seq, payload FROM session_events
                  WHERE session_id = ?1 AND seq >= ?2 ORDER BY seq DESC",
            )?;
            let rows = stmt.query_map(params![session_id, cutoff as i64], |row| {
                Ok((row.get::<_, i64>(0)? as u64, row.get::<_, String>(1)?))
            })?;
            let mut floor = cutoff;
            for row in rows {
                let (seq, payload) = row?;
                if let Ok(SessionEvent::ChainHead {
                    reason: ChainHeadReason::Redaction,
                    ..
                }) = serde_json::from_str::<SessionEvent>(&payload)
                {
                    floor = seq + 1;
                    break;
                }
            }
            floor
        };
        if cutoff > old_last_seq {
            return Ok(0);
        }
        let heads_fresh = self.heads_lane_fresh(&tx, handle)?;
        let deleted = tx.execute(
            "DELETE FROM session_events WHERE session_id = ?1 AND seq >= ?2",
            params![session_id, cutoff as i64],
        )? as u64;
        let fresh = self.signer.is_some() && self.is_session_start(&tx, session_id)?;

        // The marker takes the number after the highest one issued, so
        // no number is handed out twice: a reader that keeps its place
        // by number gets the marker and every row after it. Its
        // `prev_hash` picks up from whichever row survived the delete
        // (or the empty string if none did), so `verify()` stays green
        // while still recording that a rewind happened.
        insert_row(
            &tx,
            handle,
            TrustLevel::System,
            SessionEvent::Rewind {
                old_last_seq,
                deleted_count: deleted,
                reason: reason.to_string(),
            },
            None,
            Some(old_last_seq + 1),
        )?;

        // A head the DELETE removed cannot anchor the next head's
        // range; start that range after the last row that survived.
        if let SeqRangeStart::AtSeq(head) = self.read_checkpoint_state(session_id)?.last_head_seq
            && head >= cutoff
        {
            self.reset_checkpoint_before(session_id, cutoff);
        }
        // The DELETE can take the head the heads lane last recorded for
        // this lane. A head over the marker, in the same transaction,
        // is recorded in its place.
        let Some(signer) = self.signer.clone() else {
            tx.commit()?;
            self.cadence_after_append(&conn, handle, fresh)?;
            return Ok(deleted);
        };
        let reason = if fresh {
            ChainHeadReason::SessionStart
        } else {
            ChainHeadReason::Checkpoint
        };
        let head = self.insert_chain_head(&tx, handle, reason, &signer, None, None)?;
        tx.commit()?;
        self.after_chain_head(&conn, handle, head, heads_fresh)?;

        Ok(deleted)
    }

    fn verify(
        &self,
        handle: &SessionHandle<OwnSession>,
    ) -> Result<SessionVerifyResult, AuditError> {
        let conn = self.conn.lock().map_err(|_| AuditError::LockPoisoned)?;
        let mut stmt = conn.prepare(
            "SELECT seq, payload, leaf_hash, prev_hash, hash
             FROM session_events
             WHERE session_id = ?1
             ORDER BY seq ASC",
        )?;
        let rows = stmt.query_map(params![handle.id.as_str()], |row| {
            Ok((
                row.get::<_, i64>(0)? as u64,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
            ))
        })?;

        let mut count = 0usize;
        let mut expected_prev = String::new();
        for row in rows {
            let (seq, payload, leaf_hash, prev_hash, stored_hash) = row?;

            if prev_hash != expected_prev {
                return Ok(SessionVerifyResult::Broken {
                    seq,
                    expected_hash: expected_prev,
                    actual_hash: prev_hash,
                    verified_count: count as u64,
                });
            }

            // Hashes the raw stored `payload` text, not a
            // deserialize-then-reserialize round-trip. This is what
            // keeps schema renames safe: an event variant can gain
            // or rename a field between versions and the leaf hash
            // on rows already on disk still verifies, because the
            // bytes that were stored at append time are the bytes
            // being rehashed here. Any future schema work can rely
            // on this; there is no migration path needed for chain
            // integrity.
            let recomputed_leaf = sha256_hex(payload.as_bytes());
            if recomputed_leaf != leaf_hash {
                return Ok(SessionVerifyResult::Broken {
                    seq,
                    expected_hash: recomputed_leaf,
                    actual_hash: leaf_hash,
                    verified_count: count as u64,
                });
            }

            let recomputed_chain = chain_hex(&prev_hash, &leaf_hash);
            if recomputed_chain != stored_hash {
                return Ok(SessionVerifyResult::Broken {
                    seq,
                    expected_hash: recomputed_chain,
                    actual_hash: stored_hash,
                    verified_count: count as u64,
                });
            }

            expected_prev = stored_hash;
            count += 1;
        }

        if count == 0 {
            Ok(SessionVerifyResult::Empty)
        } else {
            Ok(SessionVerifyResult::Ok {
                rows_verified: count,
            })
        }
    }

    fn verify_to_recorded_head(
        &self,
        handle: &SessionHandle<OwnSession>,
    ) -> Result<SessionVerifyResult, AuditError> {
        let chain = self.verify(handle)?;
        let verified_count = match chain {
            SessionVerifyResult::Ok { rows_verified } => rows_verified as u64,
            SessionVerifyResult::Empty => 0,
            SessionVerifyResult::Broken { .. } => return Ok(chain),
        };
        let conn = self.conn.lock().map_err(|_| AuditError::LockPoisoned)?;
        let cut = crate::legacy_compat::lane_recorded_head_break(&conn, handle.id.as_str())?;
        Ok(match cut {
            None => chain,
            Some(cut) => SessionVerifyResult::Broken {
                seq: cut.head_seq,
                expected_hash: cut.recorded_hash,
                actual_hash: cut.stored_hash,
                verified_count,
            },
        })
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Raw row tuple as it comes back from SQLite, before parsing the
/// payload JSON and trust label.
type RawRow = (
    i64,    // id
    String, // session_id
    i64,    // seq
    String, // ts
    String, // trust
    String, // payload
    String, // leaf_hash
    String, // prev_hash
    String, // hash
);

fn collect_rows(
    conn: &Connection,
    sql: &str,
    params: &[&dyn rusqlite::ToSql],
) -> Result<Vec<RawRow>, AuditError> {
    let mut stmt = conn.prepare(sql)?;
    let rows = stmt.query_map(params, |row| {
        Ok((
            row.get(0)?,
            row.get(1)?,
            row.get(2)?,
            row.get(3)?,
            row.get(4)?,
            row.get(5)?,
            row.get(6)?,
            row.get(7)?,
            row.get(8)?,
        ))
    })?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

fn parse_row(row: RawRow) -> Result<StoredSessionEvent, AuditError> {
    let (id, session_id, seq, ts_str, trust_str, payload, leaf_hash, prev_hash, hash) = row;
    let event: SessionEvent =
        serde_json::from_str(&payload).map_err(|e| AuditError::SchemaDrift {
            session_id: session_id.clone(),
            seq: seq as u64,
            reason: e.to_string(),
        })?;
    // An unknown trust string is a schema-evolution event (a newer
    // binary wrote a variant this one does not know), not a SIEM-config
    // error. Reclassify it as SchemaDrift, carrying the same
    // session_id/seq context as an unparseable payload, so the
    // drift-tolerant reader degrades to a drift record instead of
    // aborting the read. The three `.collect()` read paths still
    // short-circuit on the Err, so they stay fail-closed; no unknown
    // string is ever silently mapped to a known TrustLevel.
    let trust = trust_from_str(&trust_str).map_err(|e| AuditError::SchemaDrift {
        session_id: session_id.clone(),
        seq: seq as u64,
        reason: e.to_string(),
    })?;
    let ts = wirken_time::parse_rfc3339(&ts_str)
        .map_err(|e| AuditError::SiemConfig(format!("invalid timestamp in session_events: {e}")))?;
    Ok(StoredSessionEvent {
        id,
        session_id: SessionId(session_id),
        seq: seq as u64,
        ts,
        trust,
        event,
        leaf_hash: HashHex(leaf_hash),
        prev_hash: HashHex(prev_hash),
        hash: HashHex(hash),
    })
}

/// Internal append shared by [`SessionLog::append`] (which stamps
/// `Timestamp::now()`) and [`SqliteSessionLog::append_with_ts`] (which
/// preserves the caller's timestamp for migration use). The
/// transaction is opened on `conn` directly so the caller controls
/// the lock.
fn append_inner(
    conn: &Connection,
    handle: &SessionHandle<OwnSession>,
    trust: TrustLevel,
    event: SessionEvent,
    ts_override: Option<Timestamp>,
) -> Result<u64, AuditError> {
    // IMMEDIATE (not DEFERRED) so the write lock is claimed up front.
    // DEFERRED promotes read-to-write on the first INSERT, and in WAL
    // mode that upgrade path returns `SQLITE_BUSY` immediately when
    // another connection already holds the write lock — `busy_timeout`
    // only applies to the initial acquisition, not the upgrade. With
    // IMMEDIATE the timeout is effective and concurrent writers
    // serialize instead of erroring. Session-log appends are small so
    // holding the write lock for the full SELECT+INSERT is fine.
    let tx = rusqlite::Transaction::new_unchecked(conn, rusqlite::TransactionBehavior::Immediate)?;
    let next_seq = insert_row(&tx, handle, trust, event, ts_override, None)?;
    tx.commit()?;
    Ok(next_seq)
}

/// Insert one row inside the caller's transaction, numbered `seq`, or
/// the number after the session's highest when `None`.
fn insert_row(
    tx: &Connection,
    handle: &SessionHandle<OwnSession>,
    trust: TrustLevel,
    event: SessionEvent,
    ts_override: Option<Timestamp>,
    seq: Option<u64>,
) -> Result<u64, AuditError> {
    // Compute next seq atomically inside the transaction. SQLite
    // serializes writers in WAL mode so the read-then-insert is
    // safe against concurrent appenders to the same session.
    let next_seq: u64 = match seq {
        Some(seq) => seq,
        None => {
            let max: Option<i64> = tx
                .query_row(
                    "SELECT MAX(seq) FROM session_events WHERE session_id = ?1",
                    params![handle.id.as_str()],
                    |row| row.get(0),
                )
                .ok()
                .flatten();
            match max {
                Some(n) => (n as u64) + 1,
                None => 0,
            }
        }
    };

    // Previous chain hash for this session, or empty for the first
    // event.
    let prev_hash: String = tx
        .query_row(
            "SELECT hash FROM session_events
             WHERE session_id = ?1
             ORDER BY seq DESC LIMIT 1",
            params![handle.id.as_str()],
            |row| row.get::<_, String>(0),
        )
        .unwrap_or_default();

    let payload_bytes = canonicalize_payload(&event)?;
    let leaf_hash = sha256_hex(&payload_bytes);
    let row_hash = chain_hex(&prev_hash, &leaf_hash);
    let payload_str =
        String::from_utf8(payload_bytes).expect("serde_json output is always valid utf-8");

    let ts = ts_override.unwrap_or_else(Timestamp::now).to_rfc3339();
    let trust_str = trust_to_str(trust);

    tx.execute(
        "INSERT INTO session_events
             (session_id, seq, ts, trust, payload, leaf_hash, prev_hash, hash)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            handle.id.as_str(),
            next_seq as i64,
            ts,
            trust_str,
            payload_str,
            leaf_hash,
            prev_hash,
            row_hash,
        ],
    )?;

    Ok(next_seq)
}

/// The bytes hashed and stored for a row at append: what
/// `serde_json::to_vec` produces from the [`SessionEvent`]. Verification
/// hashes the stored text, so a field added to a variant leaves the
/// hashes of rows already on disk as they are.
fn canonicalize_payload(event: &SessionEvent) -> Result<Vec<u8>, AuditError> {
    Ok(serde_json::to_vec(event)?)
}

fn attestation_version_1() -> u32 {
    1
}

fn is_attestation_version_1(v: &u32) -> bool {
    *v == 1
}

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

/// The two hash steps, reachable from the crate's tests so a test
/// can put a rewritten row's own hashes back the way an attacker
/// would, rather than approximating it.
#[cfg(test)]
pub(crate) fn sha256_hex_for_test(bytes: &[u8]) -> String {
    sha256_hex(bytes)
}

#[cfg(test)]
pub(crate) fn chain_hex_for_test(prev_hash: &str, leaf_hash: &str) -> String {
    chain_hex(prev_hash, leaf_hash)
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex_encode(&hasher.finalize())
}

fn chain_hex(prev_hash: &str, leaf_hash: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(prev_hash.as_bytes());
    hasher.update(leaf_hash.as_bytes());
    hex_encode(&hasher.finalize())
}

pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        write!(&mut s, "{b:02x}").expect("write to String");
    }
    s
}

fn trust_to_str(t: TrustLevel) -> &'static str {
    match t {
        TrustLevel::System => "system",
        TrustLevel::User => "user",
        TrustLevel::Tool => "tool",
        TrustLevel::ExternalTool => "external_tool",
        TrustLevel::Compaction => "compaction",
    }
}

fn trust_from_str(s: &str) -> Result<TrustLevel, AuditError> {
    match s {
        "system" => Ok(TrustLevel::System),
        "user" => Ok(TrustLevel::User),
        "tool" => Ok(TrustLevel::Tool),
        "external_tool" => Ok(TrustLevel::ExternalTool),
        "compaction" => Ok(TrustLevel::Compaction),
        other => Err(AuditError::SiemConfig(format!(
            "unknown trust level in session_events: {other}"
        ))),
    }
}

/// Build a sibling path by appending `suffix` to `path`'s file name.
/// `with_suffix("/x/y/audit.db", "-wal")` returns `/x/y/audit.db-wal`.
fn with_suffix(path: &Path, suffix: &str) -> std::path::PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(suffix);
    std::path::PathBuf::from(s)
}

/// On unix, ensure `path` exists with mode 0o600 before SQLite opens
/// it. SQLite's open routine creates the file with default umask
/// permissions and does not expose a hook to change the mode at
/// creation time, so the only way to land 0o600 is to create the file
/// first ourselves and let SQLite open the existing handle. No-op on
/// non-unix; emits a warning the first time a database is opened
/// without an owner-only equivalent.
fn precreate_owner_only(path: &Path) -> Result<(), AuditError> {
    if path.exists() {
        return Ok(());
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|e| {
            AuditError::SiemConfig(format!("create parent {}: {e}", parent.display()))
        })?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        match std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(path)
        {
            Ok(_) => Ok(()),
            // Another opener won the race against the `path.exists()`
            // check. SQLite creates `-wal` and `-shm` sidecars on
            // every WAL-mode connection, so concurrent gateway
            // components (the AuditWriter's flush loop and the
            // typed-event forwarder both open the audit db at
            // startup) routinely race here. Treat the loss as
            // success after re-stat'ing the mode and chmod'ing
            // down if the winner didn't land 0o600.
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                ensure_owner_only_perms(path)
            }
            Err(e) => Err(AuditError::SiemConfig(format!(
                "create {}: {e}",
                path.display()
            ))),
        }
    }
    #[cfg(not(unix))]
    {
        tracing::warn!(
            "creating audit database at {} without 0o600-equivalent file permissions; \
             relying on user profile isolation for confidentiality",
            path.display()
        );
        match std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(path)
        {
            Ok(_) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
            Err(e) => Err(AuditError::SiemConfig(format!(
                "create {}: {e}",
                path.display()
            ))),
        }
    }
}

/// Stat `path` and chmod to 0o600 if it isn't already. Used by
/// [`precreate_owner_only`] when another caller won the create race;
/// our 0o600-or-else guarantee still has to hold against whatever
/// mode the winner created the file with (in practice SQLite creates
/// WAL/SHM sidecars at the process umask, which is typically 0o644).
#[cfg(unix)]
fn ensure_owner_only_perms(path: &Path) -> Result<(), AuditError> {
    use std::os::unix::fs::PermissionsExt;
    let meta = std::fs::metadata(path)
        .map_err(|e| AuditError::SiemConfig(format!("stat {}: {e}", path.display())))?;
    let mode = meta.permissions().mode() & 0o777;
    if mode != 0o600 {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| AuditError::SiemConfig(format!("chmod 0o600 {}: {e}", path.display())))?;
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod precreate_perms_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use tempfile::TempDir;

    #[test]
    fn precreate_handles_existing_file_with_wrong_mode() {
        // Direct test of `ensure_owner_only_perms`: drop a 0o644
        // file at the target path, then call precreate. The
        // path.exists() early-return covers the file-already-there
        // case; this test verifies the chmod path that
        // `precreate_owner_only`'s race-loss branch relies on.
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("audit.db-wal");
        std::fs::write(&path, b"").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();

        ensure_owner_only_perms(&path).unwrap();

        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "race-loss branch must chmod down to 0o600");
    }

    #[test]
    fn precreate_owner_only_concurrent_calls_all_succeed() {
        // Race-condition coverage: spawn N threads that all call
        // `precreate_owner_only` against the same fresh path. Without
        // the AlreadyExists handling on `create_new`, the losing
        // threads return Err and the gateway's flush_loop or typed
        // forwarder exits at startup. With the fix, every thread
        // returns Ok and the file ends up at 0o600 regardless of
        // who won the create.
        use std::sync::Arc;
        use std::sync::Barrier;
        use std::thread;

        let tmp = TempDir::new().unwrap();
        let path = Arc::new(tmp.path().join("audit.db-wal"));
        let barrier = Arc::new(Barrier::new(16));
        let mut handles = Vec::new();
        for _ in 0..16 {
            let p = Arc::clone(&path);
            let b = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                b.wait();
                precreate_owner_only(&p)
            }));
        }
        for h in handles {
            h.join()
                .unwrap()
                .expect("every concurrent precreate must return Ok");
        }
        let mode = std::fs::metadata(&*path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn open_lands_0o600_on_db_and_wal_and_shm_after_first_transaction() {
        let tmp = TempDir::new().unwrap();
        let db_path = tmp.path().join("audit.db");
        let log = SqliteSessionLog::open(&db_path).unwrap();

        // Force a write so SQLite materializes the WAL/SHM files. The
        // schema-init runs in `open` but the WAL/SHM sidecars are not
        // necessarily fully populated until a real transaction commits.
        let h = log.handle_for(SessionId::new("perm-test"));
        log.append(
            &h,
            TrustLevel::User,
            SessionEvent::UserMessage {
                content: "hi".into(),
                inbound_id: None,
                adapter_id: None,
                sender_id: None,
            },
        )
        .unwrap();

        for suffix in ["", "-wal", "-shm"] {
            let p = with_suffix(&db_path, suffix);
            if !p.exists() {
                continue;
            }
            let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
            assert_eq!(
                mode,
                0o600,
                "{}: expected 0o600, got 0o{mode:o}",
                p.display()
            );
        }
    }
}

/// Outcome of pairing a child session's `SubagentSessionBound` row
/// with the `SubagentSpawned` row on its parent's chain.
///
/// The two record the same grant from the two sides and are written by
/// different code at different moments. Each verifies inside its own
/// per-session hash chain, so neither can be edited after the fact
/// without breaking that chain. A disagreement is therefore not a
/// tampered row: it is either the spawn path writing two different
/// values, or two chains that do not belong together being presented
/// as a pair, which is what a spliced audit trail looks like.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubagentCrossCheck {
    pub child_session_id: String,
    /// The parent the child's own row names. `None` when the child
    /// carries no binding row.
    pub parent_session_id: Option<String>,
    pub status: CrossCheckStatus,
    /// Fields the two rows disagree on. Empty on agreement.
    pub disagreements: Vec<CrossCheckDisagreement>,
    /// Whether the parent's row recorded a permission-tier cap at
    /// all. `false` for a row written before the field existed, where
    /// the tier is not comparable and its agreement is unknown rather
    /// than established.
    pub parent_tier_recorded: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CrossCheckStatus {
    /// The session carries no `SubagentSessionBound` row, so there is
    /// no claim to check. Every ordinary session, and any sub-agent
    /// session recorded before the row existed.
    NotASubagentSession,
    /// The child names a parent, and that parent's chain carries no
    /// `SubagentSpawned` row for this child session. Either the
    /// parent's chain is absent, or the pair does not correspond.
    ParentRowMissing,
    /// Both rows were found and compared.
    Checked,
}

/// One field on which the parent's and child's records disagree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrossCheckDisagreement {
    pub field: &'static str,
    pub parent_value: String,
    pub child_value: String,
}

/// Pair a child session's binding row with its parent's spawn row and
/// report where the two disagree.
///
/// `offered_tools` is deliberately not compared. It is `tools_granted`
/// after the per-skill profile filter, so it is a subset rather than
/// an equal, and asserting equality would report a disagreement every
/// time a profile did its job.
pub fn cross_check_subagent_session(
    log: &dyn SessionLog,
    child_session_id: &str,
) -> Result<SubagentCrossCheck, AuditError> {
    let child_handle = log.handle_for(SessionId::new(child_session_id.to_string()));
    let child_rows = log.get_since(&child_handle, 0)?;

    // Last binding wins, matching the replay.
    let mut binding = None;
    for stored in child_rows {
        if let SessionEvent::SubagentSessionBound { .. } = &stored.event {
            binding = Some(stored.event);
        }
    }
    let Some(SessionEvent::SubagentSessionBound {
        agent_id: child_agent_id,
        parent_session_id,
        max_permission_tier: child_tier,
        tools_granted: child_tools,
        ..
    }) = binding
    else {
        return Ok(SubagentCrossCheck {
            child_session_id: child_session_id.to_string(),
            parent_session_id: None,
            status: CrossCheckStatus::NotASubagentSession,
            disagreements: Vec::new(),
            parent_tier_recorded: false,
        });
    };

    let parent_handle = log.handle_for(SessionId::new(parent_session_id.clone()));
    let parent_rows = log.get_since(&parent_handle, 0)?;
    let spawn = parent_rows
        .into_iter()
        .find_map(|stored| match stored.event {
            SessionEvent::SubagentSpawned {
                child_session_id: ref sid,
                ..
            } if sid == child_session_id => Some(stored.event),
            _ => None,
        });
    let Some(SessionEvent::SubagentSpawned {
        child_agent_id: parent_child_agent_id,
        tools_granted: parent_tools,
        max_permission_tier: parent_tier,
        ..
    }) = spawn
    else {
        return Ok(SubagentCrossCheck {
            child_session_id: child_session_id.to_string(),
            parent_session_id: Some(parent_session_id),
            status: CrossCheckStatus::ParentRowMissing,
            disagreements: Vec::new(),
            parent_tier_recorded: false,
        });
    };

    let (disagreements, parent_tier_recorded) = compare_spawn_with_binding(
        SpawnSide {
            child_agent_id: &parent_child_agent_id,
            tools: &parent_tools,
            tier: parent_tier.as_deref(),
        },
        BindingSide {
            agent_id: &child_agent_id,
            tools: &child_tools,
            tier: &child_tier,
        },
    );

    Ok(SubagentCrossCheck {
        child_session_id: child_session_id.to_string(),
        parent_session_id: Some(parent_session_id),
        status: CrossCheckStatus::Checked,
        disagreements,
        parent_tier_recorded,
    })
}

/// The parent's `SubagentSpawned` row, as the comparison reads it.
struct SpawnSide<'a> {
    child_agent_id: &'a str,
    tools: &'a [String],
    tier: Option<&'a str>,
}

/// The child's `SubagentSessionBound` row, as the comparison reads it.
struct BindingSide<'a> {
    agent_id: &'a str,
    tools: &'a [String],
    tier: &'a str,
}

/// The one comparison both directions use: `--with-parent` checks a child
/// against its spawn row, and `--with-children` checks a spawn row against
/// its child's binding. Returns the fields that disagree, and whether the
/// spawn row recorded a tier at all.
fn compare_spawn_with_binding(
    spawn: SpawnSide<'_>,
    bound: BindingSide<'_>,
) -> (Vec<CrossCheckDisagreement>, bool) {
    let mut disagreements = Vec::new();
    if spawn.child_agent_id != bound.agent_id {
        disagreements.push(CrossCheckDisagreement {
            field: "agent_id",
            parent_value: spawn.child_agent_id.to_string(),
            child_value: bound.agent_id.to_string(),
        });
    }
    // Order is not meaningful on either side; the sets are.
    let mut p_tools = spawn.tools.to_vec();
    let mut c_tools = bound.tools.to_vec();
    p_tools.sort();
    p_tools.dedup();
    c_tools.sort();
    c_tools.dedup();
    if p_tools != c_tools {
        disagreements.push(CrossCheckDisagreement {
            field: "tools_granted",
            parent_value: p_tools.join(","),
            child_value: c_tools.join(","),
        });
    }

    // A tier on one side only is a claim nothing can check, so it is
    // reported as not comparable rather than passed over as agreement.
    let parent_tier_recorded = spawn.tier.is_some();
    if let Some(pt) = spawn.tier
        && pt != bound.tier
    {
        disagreements.push(CrossCheckDisagreement {
            field: "max_permission_tier",
            parent_value: pt.to_string(),
            child_value: bound.tier.to_string(),
        });
    }
    (disagreements, parent_tier_recorded)
}

/// How one `SubagentSpawned` row on a parent's chain compares with the
/// child lane it names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChildCheckStatus {
    /// The child's lane carries a binding row, compared with the spawn row.
    Checked,
    /// The lane has rows but no binding row, and the spawn records a tier.
    /// The build that wrote the spawn had the binding row, so this child
    /// is missing it.
    Unbound,
    /// The lane has no rows, and the parent recorded no failed result for
    /// the child. The spawn says a child ran, and none did.
    NeverWoken,
    /// The lane has no rows, and the parent recorded the spawn with a
    /// non-ok result. The bind failed, so there is nothing to find.
    FailedBind,
    /// The lane has rows but no binding row, and the spawn predates the
    /// tier. The claim cannot be checked, so it is not passed as agreement.
    NotComparable,
}

/// One child named by a spawn row on the parent's chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChildCheck {
    pub child_session_id: String,
    pub status: ChildCheckStatus,
    /// Fields the spawn and the binding disagree on, and a binding that
    /// names a different parent. Empty unless `status` is `Checked`.
    pub disagreements: Vec<CrossCheckDisagreement>,
}

impl ChildCheck {
    /// Whether this child is a finding. `FailedBind` and `NotComparable`
    /// are not: the first is a bind that failed on purpose, the second a
    /// claim nothing can check.
    pub fn is_finding(&self) -> bool {
        match self.status {
            ChildCheckStatus::Checked => !self.disagreements.is_empty(),
            ChildCheckStatus::Unbound | ChildCheckStatus::NeverWoken => true,
            ChildCheckStatus::FailedBind | ChildCheckStatus::NotComparable => false,
        }
    }
}

/// Pair each `SubagentSpawned` row on `parent_session_id`'s chain with the
/// child lane it names. One level only: a child's own children are not
/// opened, and `cross_check_subagent_session` is the child-side check.
pub fn cross_check_spawned_children(
    log: &dyn SessionLog,
    parent_session_id: &str,
) -> Result<Vec<ChildCheck>, AuditError> {
    let parent_handle = log.handle_for(SessionId::new(parent_session_id.to_string()));
    let parent_rows = log.get_since(&parent_handle, 0)?;

    let mut spawns = Vec::new();
    let mut results: std::collections::HashMap<String, SubagentStatus> =
        std::collections::HashMap::new();
    for stored in parent_rows {
        match stored.event {
            SessionEvent::SubagentSpawned {
                child_session_id,
                child_agent_id,
                tools_granted,
                max_permission_tier,
            } => spawns.push((
                child_session_id,
                child_agent_id,
                tools_granted,
                max_permission_tier,
            )),
            SessionEvent::SubagentResult {
                child_session_id,
                status,
                ..
            } => {
                results.insert(child_session_id, status);
            }
            _ => {}
        }
    }

    let mut out = Vec::with_capacity(spawns.len());
    for (child_session_id, child_agent_id, tools, tier) in spawns {
        let child_handle = log.handle_for(SessionId::new(child_session_id.clone()));
        let child_rows = log.get_since(&child_handle, 0)?;
        let lane_empty = child_rows.is_empty();

        // Last binding wins, matching the replay.
        let binding = child_rows
            .into_iter()
            .rev()
            .filter_map(|stored| match stored.event {
                SessionEvent::SubagentSessionBound {
                    agent_id,
                    parent_session_id: bound_parent,
                    max_permission_tier,
                    tools_granted,
                    ..
                } => Some((agent_id, bound_parent, max_permission_tier, tools_granted)),
                _ => None,
            })
            .next();

        let check = match binding {
            Some((bound_agent, bound_parent, bound_tier, bound_tools)) => {
                let (mut disagreements, _) = compare_spawn_with_binding(
                    SpawnSide {
                        child_agent_id: &child_agent_id,
                        tools: &tools,
                        tier: tier.as_deref(),
                    },
                    BindingSide {
                        agent_id: &bound_agent,
                        tools: &bound_tools,
                        tier: &bound_tier,
                    },
                );
                if bound_parent != parent_session_id {
                    disagreements.push(CrossCheckDisagreement {
                        field: "parent_session_id",
                        parent_value: parent_session_id.to_string(),
                        child_value: bound_parent,
                    });
                }
                ChildCheck {
                    child_session_id,
                    status: ChildCheckStatus::Checked,
                    disagreements,
                }
            }
            None => {
                let status = if lane_empty {
                    match results.get(&child_session_id) {
                        Some(status) if *status != SubagentStatus::Ok => {
                            ChildCheckStatus::FailedBind
                        }
                        _ => ChildCheckStatus::NeverWoken,
                    }
                } else if tier.is_some() {
                    ChildCheckStatus::Unbound
                } else {
                    ChildCheckStatus::NotComparable
                };
                ChildCheck {
                    child_session_id,
                    status,
                    disagreements: Vec::new(),
                }
            }
        };
        out.push(check);
    }
    Ok(out)
}

#[cfg(test)]
mod audit_legacy_deserialize_tests {
    //! Regression tests for the `actor_kind` deserialization gap
    //! that halted the audit writer on 1.5.1 first-run against an
    //! existing audit.db. Pre-1.2.0 rows lacked `actor_kind`; the
    //! variant declared it without a default, so chain verification
    //! failed with `serialization error: missing field actor_kind`
    //! after three flushes.
    //!
    //! The fix makes `actor_kind` default to `Service` and aliases
    //! `actor_id` to accept the pre-split `actor` field. These tests
    //! pin both shapes against the same `SessionEvent` deserializer
    //! the live writer uses.

    use super::SessionEvent;
    use crate::event::ActorKind;

    #[test]
    fn deserializes_legacy_row_missing_actor_kind() {
        let payload = r#"{
            "kind": "audit_legacy",
            "actor_id": "alice",
            "action": "exec",
            "target": "ls",
            "detail": {}
        }"#;
        let event: SessionEvent =
            serde_json::from_str(payload).expect("legacy row must deserialize");
        match event {
            SessionEvent::AuditLegacy {
                actor_kind,
                actor_id,
                action,
                ..
            } => {
                assert_eq!(actor_kind, ActorKind::Service);
                assert_eq!(actor_id, "alice");
                assert_eq!(action, "exec");
            }
            other => panic!("expected AuditLegacy, got {other:?}"),
        }
    }

    #[test]
    fn deserializes_pre_split_row_with_actor_field() {
        // Pre-1.2.0 wire shape: single `actor` string, no
        // `actor_kind`. The alias on actor_id picks up the value;
        // actor_kind defaults to Service.
        let payload = r#"{
            "kind": "audit_legacy",
            "actor": "gateway",
            "action": "channel.open",
            "target": "slack",
            "detail": {}
        }"#;
        let event: SessionEvent =
            serde_json::from_str(payload).expect("pre-split row must deserialize");
        match event {
            SessionEvent::AuditLegacy {
                actor_kind,
                actor_id,
                ..
            } => {
                assert_eq!(actor_kind, ActorKind::Service);
                assert_eq!(actor_id, "gateway");
            }
            other => panic!("expected AuditLegacy, got {other:?}"),
        }
    }

    #[test]
    fn deserializes_post_1_2_0_row_unchanged() {
        // Pin the wire shape: rows written by 1.2.0+ with explicit
        // actor_kind + actor_id must deserialize without the default
        // or alias firing.
        let payload = r#"{
            "kind": "audit_legacy",
            "actor_kind": "user",
            "actor_id": "bob",
            "action": "message.send",
            "target": "slack",
            "channel": "slack",
            "detail": {}
        }"#;
        let event: SessionEvent =
            serde_json::from_str(payload).expect("post-1.2.0 row must deserialize");
        match event {
            SessionEvent::AuditLegacy {
                actor_kind,
                actor_id,
                channel,
                ..
            } => {
                assert_eq!(actor_kind, ActorKind::User);
                assert_eq!(actor_id, "bob");
                assert_eq!(channel.as_deref(), Some("slack"));
            }
            other => panic!("expected AuditLegacy, got {other:?}"),
        }
    }

    #[test]
    fn fully_populated_audit_legacy_roundtrips() {
        // Symmetric regression coverage: pin that a fully-populated
        // typed event survives serialize -> deserialize equal. The
        // hand-written payload tests above only confirm the
        // deserializer accepts an expected wire shape; this catches
        // the inverse failure (renamed field, dropped field on the
        // Serialize side, asymmetric alias handling) that a wire-shape
        // test cannot.
        let original = SessionEvent::AuditLegacy {
            actor_kind: ActorKind::User,
            actor_id: "bob".to_string(),
            action: "message.send".to_string(),
            target: "slack".to_string(),
            channel: Some("slack".to_string()),
            detail: serde_json::json!({"trust": "low", "reply_to": 42}),
        };
        let json = serde_json::to_string(&original).expect("serialize");
        let parsed: SessionEvent = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(parsed, original);
    }
}
