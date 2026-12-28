//! Typed SessionEvent forwarder. Polls `session_events` via
//! [`SessionLog::get_since`] and dispatches new rows to the
//! configured SIEM target.
//!
//! Hybrid path: targets that tolerate mixed payload shapes (Datadog,
//! Splunk HEC, generic webhook) carry typed events on the same
//! endpoint as the legacy `AuditEvent` batch. The Sentinel target,
//! whose Data Collection Rule pins the legacy stream
//! (`Custom-WirkenAudit`) to a column set the typed events do not
//! match, requires a second endpoint configured in
//! [`crate::SentinelTypedEndpoint`].
//!
//! The polling seam is the cheapest write-path cost: the typed-event
//! append path in [`SessionLog::append`] is zero-touch. The forwarder
//! runs on its own tokio task, queries `get_since` on a tick, and
//! advances its per-session cursor only after a successful POST.
//! Failed POSTs leave the cursor where it was so the next tick retries
//! the same rows.
//!
//! Chain integrity: this module never writes. The SQLite chain is
//! source-of-truth; a forwarder restart that re-reads from cursor
//! zero replays cleanly because the chain is append-only.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::oneshot;
use tokio::time::interval;

use crate::session_log::{SessionEvent, SqliteSessionLog, StoredSessionEvent};
use crate::siem::{SiemConfig, SiemTarget};

/// How often the typed forwarder polls `session_events` for new
/// rows. Matches the legacy [`crate::writer::AuditWriter`] flush
/// cadence so a SOC team observes consistent latency across both
/// pipes.
pub const TYPED_POLL_INTERVAL: Duration = Duration::from_millis(50);

/// Floor for an operator-configured poll interval. A `0` or
/// near-zero `typed_poll_interval_ms` is clamped up to this so a
/// misconfiguration cannot busy-spin the poll loop.
const POLL_INTERVAL_FLOOR_MS: u64 = 10;

/// Resolve the forwarder poll interval from config. `None`
/// uses [`TYPED_POLL_INTERVAL`] (the 50ms default). A configured value
/// is clamped up to [`POLL_INTERVAL_FLOOR_MS`].
pub fn resolve_poll_interval(config: &SiemConfig) -> Duration {
    match config.typed_poll_interval_ms {
        None => TYPED_POLL_INTERVAL,
        Some(ms) => Duration::from_millis(ms.max(POLL_INTERVAL_FLOOR_MS)),
    }
}

/// Decide whether a freshly read row should be forwarded under the
/// caller's typed-event configuration.
///
/// Default-include set (the variants Detections 1-4 plus close
/// neighbours need):
///
/// - `AssistantToolCalls`, `ToolResult`: shell-sink + binary-write
///   detections.
/// - `HttpFetch`: out-of-process fetch detections (zirkel-driven).
/// - `PermissionDenied`, `SkillPermissionDenied`: gate-denial alerts.
/// - `SubagentSpawned`, `SubagentResult`: child-process fork
///   correlation.
/// - `SubagentSpawnRefused`: a spawn over the per-round limit.
/// - `SessionGrantRevoked`: one session-scoped grant turned off.
/// - `TurnCancelled`: a chat's turn ended from its surface.
/// - `TurnInterrupted`: a turn the gateway found unfinished at start.
/// - `ReadSensitivityObserved`: a session reading something that
///   escalates its later `http_request` calls.
/// - `ReadSensitivityExempted`: an agent's setting leaving exec and
///   MCP output out of that escalation.
/// - `ChainHead`: per-session signed-head feed.
/// - `LaneHeadRecorded`: each signed head, recorded on `gateway-heads`.
/// - `ExecInjectRefused`: a request on an exec's injected route turned away.
/// - `ExecCredentialInjected`: a request an exec sent with a granted credential set.
/// - `ProxyRunRecordingArchived`: the recorded pieces of a run written to the archive bucket.
/// - `SandboxEgressUnasked`: the sidecar refusals that wrote no verdict, counted by reason.
/// - `ObservationSources`: the recorders live for a lane, and those not.
/// - `WorkspaceChanged`, `WorkspaceUnobserved`, `WorkspaceRestored`:
///   what a tool changed in a workspace, what it changed unrecorded, and
///   a rollback.
/// - `McpEntryVerified`, `McpEntryRefused`: MCP load-time signature
///   and sandbox posture on the `gateway-mcp` sentinel session.
/// - `McpServerSandboxed`, `McpServerUnsandboxed`: what each stdio MCP
///   server started with, contained or on the host.
/// - `McpServerExited`, `McpServerRestart`, `McpServerRestartAbandoned`:
///   a contained server's container exiting, being started again, and
///   being given up on.
/// - `McpCredentialRefetched`: the gateway giving the MCP proxy a
///   credential's current vault value after a server refused it.
/// - `ProxyRequest`, `ProxyResponse`, `ProxyRefused`,
///   `ProxyArchiveRedacted`: each call a client made through the proxy
///   listener, forwarded or refused, and an archived body made
///   unreadable. Hashes and counts, never a body.
/// - `ProxyToolsListed`, `ProxyToolCall`, `ProxyToolRepeated`,
///   `ProxyToolRefused`: the tools a client was shown at the proxy's MCP
///   endpoint, each call it made, each it sent again, and each request
///   refused before the gate. Names, hashes and counts.
/// - `ProxyTokenExchanged`: a client's JWT exchanged for a token of a
///   downstream audience. The audience and the expiry, never a token.
/// - `ProxyRunStarted`, `ProxyRunEnded`: a client `wirken proxy run`
///   started in a container, what it was given, and how it ended.
/// - `McpCallRefused`: a tool call at an MCP server not made because the
///   server was held by another call past the wait the call may make.
/// - `McpCredentialInjected`, `McpInjectRefused`: each request on a
///   contained server's injected route, made with the credential or
///   refused, with the `call_id` and `session_id` of the tool call
///   under way at the server when there is one.
/// - `LeakRefused`: content carrying a stored secret, refused. Names
///   the credential, never the value.
/// - `EgressHookDispatched`, `ToolOutputRedacted`: post-execution
///   egress-hook outcomes and redaction events. Plaintext is never
///   on the row; both carry sha256 hashes only.
/// - `BudgetExceeded`: per-agent spend-ceiling breach (alert or
///   block). An enforcement signal; carries no message body.
/// - `SandboxEgressVerdict`: one row per sandbox egress request,
///   allow or deny, carrying the confidentiality basis it was decided
///   on. `SandboxEgressUnsupported`: the platform refusal.
/// - `MemoryEntryWritten`, `CrossChannelMemoryRead`: memory
///   provenance and trust-zone crossings. Labels and counts only; no
///   entry content is on either row.
/// - `ImportStarted`, `ImportCompleted`: archive imports and what they
///   did to the store. Counts and stable identifiers only; no title
///   and no message text is on either row.
/// - `ImportedChatRead`: an agent reaching into an imported corpus
///   through the Tier 3 gate. Identifiers and a count; no content.
/// - `ImportedChatSearched`: every search attempt that reached the
///   tool, with its outcome, its match count, and a keyed digest of
///   the query. The query itself is never on the row.
///
/// Every other variant is excluded by default and reachable only by
/// opting in. The match below names each one with the reason it is
/// out, rather than a list here that drifts from it.
///
/// Operator overrides via
/// [`SiemConfig::typed_include_variants`] and
/// [`SiemConfig::typed_exclude_variants`]. Include wins over
/// exclude when both are present.
pub fn should_forward(event: &SessionEvent, config: &SiemConfig) -> bool {
    let kind = variant_kind(event);

    if let Some(include) = &config.typed_include_variants {
        return include.iter().any(|k| k == kind);
    }
    // Exhaustive on purpose: this decides what leaves the box, so a
    // new variant has to be answered for here rather than defaulting
    // to silence.
    let in_default = match event {
        SessionEvent::AssistantToolCalls { .. } => true,
        SessionEvent::ToolResult { .. } => true,
        SessionEvent::HttpFetch { .. } => true,
        SessionEvent::PermissionDenied { .. } => true,
        // Forwarded for the same reason `PermissionDenied` is: it is
        // a gate outcome that turned a call away.
        SessionEvent::PermissionGrantExpired { .. } => true,
        // A row the gate could never have read, removed. Same reason
        // as the lapse above: it changes what is granted.
        SessionEvent::PermissionGrantPruned { .. } => true,
        SessionEvent::SkillPermissionDenied { .. } => true,
        SessionEvent::SubagentSpawned { .. } => true,
        SessionEvent::SubagentSpawnRefused { .. } => true,
        SessionEvent::SessionGrantRevoked { .. } => true,
        // Same reason as the spawn row: it records what a child was
        // granted, from the child's own side.
        SessionEvent::SubagentSessionBound { .. } => true,
        // An operator told one place for an exec that ran in another.
        // Forwarded because the approval rows it is drawn from are not.
        SessionEvent::ExecLocationDisagreement { .. } => true,
        // What the install runs changed, by the operator's hand.
        SessionEvent::BinaryInstalled { .. } => true,
        // Something other than the operator tried to.
        SessionEvent::UpdateRefused { .. } => true,
        SessionEvent::SubagentResult { .. } => true,
        SessionEvent::ReadSensitivityObserved { .. } => true,
        SessionEvent::ReadSensitivityExempted { .. } => true,
        SessionEvent::ChainHead { .. } => true,
        // A copy of each recorded head off the box is what makes a lane
        // cut together with its heads visible.
        SessionEvent::LaneHeadRecorded { .. } => true,
        // A refusal on a credentialed route, as an MCP server's is.
        SessionEvent::ExecInjectRefused { .. } => true,
        // A request made with a credential, as an MCP server's is.
        SessionEvent::ExecCredentialInjected { .. } => true,
        // Where a recording's pieces went, beside the pieces.
        SessionEvent::ProxyRunRecordingArchived { .. } => true,
        // Refusals that wrote no verdict, counted, beside the verdicts.
        SessionEvent::SandboxEgressUnasked { .. } => true,
        // What a lane could not be seen by belongs beside what it was.
        SessionEvent::ObservationSources { .. } => true,
        SessionEvent::McpEntryVerified { .. } => true,
        SessionEvent::McpEntryRefused { .. } => true,
        SessionEvent::McpServerSandboxed { .. } => true,
        SessionEvent::McpServerUnsandboxed { .. } => true,
        SessionEvent::McpServerExited { .. } => true,
        SessionEvent::McpServerRestart { .. } => true,
        SessionEvent::McpServerRestartAbandoned { .. } => true,
        SessionEvent::McpCredentialRefetched { .. } => true,
        SessionEvent::McpCredentialInjected { .. } => true,
        SessionEvent::McpInjectRefused { .. } => true,
        SessionEvent::McpCallRefused { .. } => true,
        // Inference a client outside Wirken made through it.
        SessionEvent::ProxyRequest { .. } => true,
        SessionEvent::ProxyResponse { .. } => true,
        SessionEvent::ProxyRefused { .. } => true,
        // Tools a client outside Wirken reached through it.
        SessionEvent::ProxyToolsListed { .. } => true,
        SessionEvent::ProxyToolCall { .. } => true,
        SessionEvent::ProxyToolRepeated { .. } => true,
        SessionEvent::ProxyToolRefused { .. } => true,
        SessionEvent::ProxyTokenExchanged { .. } => true,
        // A client Wirken started in a container, and how it ended.
        SessionEvent::ProxyRunStarted { .. } => true,
        // The hash of each recorded piece, off the box beside the run's
        // start and end.
        SessionEvent::ProxyRunTerminalChunk { .. } => true,
        SessionEvent::ProxyRunEnded { .. } => true,
        SessionEvent::ProxyArchiveRedacted { .. } => true,
        // A refresh that lost to a removal or a new sign-in.
        SessionEvent::McpCredentialRefreshDiscarded { .. } => true,
        // Where credentials may go, and where they went.
        SessionEvent::CredentialDestinationRefused { .. }
        | SessionEvent::CredentialDestinationGranted { .. }
        | SessionEvent::CredentialDestinationRevoked { .. }
        | SessionEvent::CredentialHandedOut { .. }
        | SessionEvent::VaultMigrated { .. } => true,
        SessionEvent::LeakRefused { .. } => true,
        SessionEvent::EgressHookDispatched { .. } => true,
        SessionEvent::ToolOutputRedacted { .. } => true,
        SessionEvent::BudgetExceeded { .. } => true,
        SessionEvent::SandboxEgressVerdict { .. } => true,
        SessionEvent::SandboxEgressUnsupported { .. } => true,
        SessionEvent::ExecRuntimeAtStart { .. } => true,
        SessionEvent::ExecRuntimeUnavailable { .. } => true,
        SessionEvent::MemoryEntryWritten { .. } => true,
        SessionEvent::CrossChannelMemoryRead { .. } => true,
        SessionEvent::ImportStarted { .. } => true,
        SessionEvent::ImportCompleted { .. } => true,
        SessionEvent::ImportedChatRead { .. } => true,
        SessionEvent::ImportedChatSearched { .. } => true,
        // Not in the default set. An operator reaches any of these
        // with `typed_include_variants`.
        // Carries the message body.
        SessionEvent::UserMessage { .. } => false,
        // Carries the reply body.
        SessionEvent::AssistantMessage { .. } => false,
        // The built-in tool's request line. Its ToolResult row is already in
        // the set.
        SessionEvent::HttpRequest { .. } => false,
        // Token accounting.
        SessionEvent::LlmRequest { .. } => false,
        // Token accounting.
        SessionEvent::LlmResponse { .. } => false,
        // A failed model call. Off like its pair: a provider's error
        // text can quote the request it refused.
        SessionEvent::LlmRequestFailed { .. } => false,
        // A grant made. The set carries denials and lapses, which are what
        // turn a call away.
        SessionEvent::PermissionApproved { .. } => false,
        // A decision refused at the gate's own boundary, not a call outcome.
        SessionEvent::PermissionApprovalRefused { .. } => false,
        // An operator action on the store, not a call outcome.
        SessionEvent::PermissionRevoked { .. } => false,
        // Follows PermissionApproved rather than the denial side.
        SessionEvent::PermissionRenewed { .. } => false,
        // Session teardown bookkeeping.
        SessionEvent::SessionScopedApprovalsCleared { .. } => false,
        // Skill phase bookkeeping.
        SessionEvent::PhaseEntered { .. } => false,
        // Skill phase bookkeeping.
        SessionEvent::PhaseExited { .. } => false,
        // A Zirkel pipeline row.
        SessionEvent::PerspectiveSkipped { .. } => false,
        // A Zirkel pipeline row.
        SessionEvent::PerspectiveExpansion { .. } => false,
        // A Zirkel pipeline row.
        SessionEvent::CandidateScored { .. } => false,
        // A Zirkel pipeline row.
        SessionEvent::CandidateLlmScored { .. } => false,
        // A Zirkel pipeline row.
        SessionEvent::CandidateKept { .. } => false,
        // A Zirkel pipeline row.
        SessionEvent::CandidateSkipped { .. } => false,
        // A Zirkel pipeline row.
        SessionEvent::ThemeNamed { .. } => false,
        // A Zirkel pipeline row.
        SessionEvent::InterestsEdited { .. } => false,
        // Context housekeeping.
        SessionEvent::Compaction { .. } => false,
        // Carries an external analyzer's findings, which are attacker-
        // influenceable text.
        SessionEvent::ExternalToolOutput { .. } => false,
        // ChainHead is the signed-head feed; this is its detached signature.
        SessionEvent::Attestation { .. } => false,
        // Carries the prompt body.
        SessionEvent::SystemPromptSet { .. } => false,
        SessionEvent::ChildOpened { .. } => false,
        // Chain housekeeping.
        SessionEvent::Rewind { .. } => false,
        // Adapter delivery receipts, not gate outcomes.
        SessionEvent::DeliveryConfirmed { .. } => false,
        // Adapter delivery receipts, not gate outcomes.
        SessionEvent::DeliveryFailed { .. } => false,
        // Already on the legacy pipe.
        SessionEvent::AuditLegacy { .. } => false,
        // Startup lifecycle, not a per-call outcome.
        SessionEvent::HookRegistered { .. } => false,
        // An adapter's connection and restarts: what a detection on a
        // channel going dark or a restart loop reads.
        SessionEvent::AdapterConnect { .. } => true,
        SessionEvent::AdapterDisconnect { .. } => true,
        SessionEvent::AdapterRestart { .. } => true,
        SessionEvent::AdapterRestartAbandoned { .. } => true,
        SessionEvent::AdapterUnconfined { .. } => true,
        // A gate outcome that turned a message away before any session.
        SessionEvent::InboundSenderRefused { .. } => true,
        // Who can drive an agent changed, by the operator's hand.
        SessionEvent::InboundSenderAdded { .. } => true,
        SessionEvent::InboundSenderRemoved { .. } => true,
        // Who can approve changed, by the operator's hand.
        SessionEvent::ApproverAdded { .. } => true,
        SessionEvent::ApproverRemoved { .. } => true,
        // Where approval prompts go changed, by the operator's hand.
        SessionEvent::ApprovalChatSet { .. } => true,
        // What the gateway trusts or runs changed, by the operator's hand.
        SessionEvent::OperatorCommand { .. } => true,
        // A revocation or rotation taking effect without a restart.
        SessionEvent::AuthorityReloaded { .. } => true,
        // Something other than the operator tried to.
        SessionEvent::OperatorCommandRefused { .. } => true,
        SessionEvent::SessionLivenessUnavailable { .. } => true,
        SessionEvent::AgentStopped { .. } => true,
        // What a tool changed on disk, forwarded for the reason a tool
        // result is; a rollback, for the reason a stop is; a call whose
        // changes went unrecorded, so the gap is seen where the rows are.
        SessionEvent::WorkspaceChanged { .. } => true,
        SessionEvent::WorkspaceUnobserved { .. } => true,
        SessionEvent::WorkspaceRestored { .. } => true,
        SessionEvent::TurnCancelled { .. } => true,
        SessionEvent::TurnInterrupted { .. } => true,
        SessionEvent::AgentResumed { .. } => true,
        // The tool-call hook's verdict; EgressHookDispatched is the egress
        // half the set carries.
        SessionEvent::HookDispatched { .. } => false,
        // An operator's hook failing, not a gate outcome.
        SessionEvent::HookCrashed { .. } => false,
    };
    if !in_default {
        return false;
    }
    if let Some(exclude) = &config.typed_exclude_variants
        && exclude.iter().any(|k| k == kind)
    {
        return false;
    }
    true
}

/// Snake_case kind tag that matches the serde rename on
/// [`SessionEvent`]'s `tag = "kind"` enum repr. Stable across
/// rename refactors because the source of truth is the variant
/// itself.
pub(crate) fn variant_kind_for(event: &SessionEvent) -> &'static str {
    variant_kind(event)
}

pub(crate) fn variant_kind(event: &SessionEvent) -> &'static str {
    match event {
        SessionEvent::UserMessage { .. } => "user_message",
        SessionEvent::AssistantMessage { .. } => "assistant_message",
        SessionEvent::AssistantToolCalls { .. } => "assistant_tool_calls",
        SessionEvent::ToolResult { .. } => "tool_result",
        SessionEvent::HttpRequest { .. } => "http_request",
        SessionEvent::LlmRequest { .. } => "llm_request",
        SessionEvent::LlmResponse { .. } => "llm_response",
        SessionEvent::LlmRequestFailed { .. } => "llm_request_failed",
        SessionEvent::BudgetExceeded { .. } => "budget_exceeded",
        SessionEvent::PermissionDenied { .. } => "permission_denied",
        SessionEvent::PermissionApproved { .. } => "permission_approved",
        SessionEvent::PermissionRevoked { .. } => "permission_revoked",
        SessionEvent::PermissionApprovalRefused { .. } => "permission_approval_refused",
        SessionEvent::ExecLocationDisagreement { .. } => "exec_location_disagreement",
        SessionEvent::BinaryInstalled { .. } => "binary_installed",
        SessionEvent::UpdateRefused { .. } => "update_refused",
        SessionEvent::PermissionRenewed { .. } => "permission_renewed",
        SessionEvent::PermissionGrantExpired { .. } => "permission_grant_expired",
        SessionEvent::PermissionGrantPruned { .. } => "permission_grant_pruned",
        SessionEvent::SessionScopedApprovalsCleared { .. } => "session_scoped_approvals_cleared",
        SessionEvent::PhaseEntered { .. } => "phase_entered",
        SessionEvent::PhaseExited { .. } => "phase_exited",
        SessionEvent::SkillPermissionDenied { .. } => "skill_permission_denied",
        SessionEvent::PerspectiveSkipped { .. } => "perspective_skipped",
        SessionEvent::PerspectiveExpansion { .. } => "perspective_expansion",
        SessionEvent::HttpFetch { .. } => "http_fetch",
        SessionEvent::CandidateScored { .. } => "candidate_scored",
        SessionEvent::CandidateLlmScored { .. } => "candidate_llm_scored",
        SessionEvent::CandidateKept { .. } => "candidate_kept",
        SessionEvent::CandidateSkipped { .. } => "candidate_skipped",
        SessionEvent::ThemeNamed { .. } => "theme_named",
        SessionEvent::InterestsEdited { .. } => "interests_edited",
        SessionEvent::Compaction { .. } => "compaction",
        SessionEvent::ExternalToolOutput { .. } => "external_tool_output",
        SessionEvent::Attestation { .. } => "attestation",
        SessionEvent::ChainHead { .. } => "chain_head",
        SessionEvent::LaneHeadRecorded { .. } => "lane_head_recorded",
        SessionEvent::ExecInjectRefused { .. } => "exec_inject_refused",
        SessionEvent::ExecCredentialInjected { .. } => "exec_credential_injected",
        SessionEvent::ProxyRunRecordingArchived { .. } => "proxy_run_recording_archived",
        SessionEvent::SandboxEgressUnasked { .. } => "sandbox_egress_unasked",
        SessionEvent::ObservationSources { .. } => "observation_sources",
        SessionEvent::SystemPromptSet { .. } => "system_prompt_set",
        SessionEvent::ChildOpened { .. } => "child_opened",
        SessionEvent::Rewind { .. } => "rewind",
        SessionEvent::SubagentSpawned { .. } => "subagent_spawned",
        SessionEvent::SubagentSpawnRefused { .. } => "subagent_spawn_refused",
        SessionEvent::SessionGrantRevoked { .. } => "session_grant_revoked",
        SessionEvent::SubagentSessionBound { .. } => "subagent_session_bound",
        SessionEvent::SubagentResult { .. } => "subagent_result",
        SessionEvent::ReadSensitivityObserved { .. } => "read_sensitivity_observed",
        SessionEvent::ReadSensitivityExempted { .. } => "read_sensitivity_exempted",
        SessionEvent::DeliveryConfirmed { .. } => "delivery_confirmed",
        SessionEvent::DeliveryFailed { .. } => "delivery_failed",
        SessionEvent::AuditLegacy { .. } => "audit_legacy",
        SessionEvent::HookRegistered { .. } => "hook_registered",
        SessionEvent::AdapterConnect { .. } => "adapter_connect",
        SessionEvent::AdapterDisconnect { .. } => "adapter_disconnect",
        SessionEvent::AdapterRestart { .. } => "adapter_restart",
        SessionEvent::AdapterRestartAbandoned { .. } => "adapter_restart_abandoned",
        SessionEvent::AdapterUnconfined { .. } => "adapter_unconfined",
        SessionEvent::InboundSenderRefused { .. } => "inbound_sender_refused",
        SessionEvent::InboundSenderAdded { .. } => "inbound_sender_added",
        SessionEvent::InboundSenderRemoved { .. } => "inbound_sender_removed",
        SessionEvent::ApproverAdded { .. } => "approver_added",
        SessionEvent::ApproverRemoved { .. } => "approver_removed",
        SessionEvent::ApprovalChatSet { .. } => "approval_chat_set",
        SessionEvent::OperatorCommand { .. } => "operator_command",
        SessionEvent::AuthorityReloaded { .. } => "authority_reloaded",
        SessionEvent::OperatorCommandRefused { .. } => "operator_command_refused",
        SessionEvent::SessionLivenessUnavailable { .. } => "session_liveness_unavailable",
        SessionEvent::AgentStopped { .. } => "agent_stopped",
        SessionEvent::WorkspaceChanged { .. } => "workspace_changed",
        SessionEvent::WorkspaceUnobserved { .. } => "workspace_unobserved",
        SessionEvent::WorkspaceRestored { .. } => "workspace_restored",
        SessionEvent::TurnCancelled { .. } => "turn_cancelled",
        SessionEvent::TurnInterrupted { .. } => "turn_interrupted",
        SessionEvent::AgentResumed { .. } => "agent_resumed",
        SessionEvent::HookDispatched { .. } => "hook_dispatched",
        SessionEvent::HookCrashed { .. } => "hook_crashed",
        SessionEvent::McpEntryVerified { .. } => "mcp_entry_verified",
        SessionEvent::McpEntryRefused { .. } => "mcp_entry_refused",
        SessionEvent::McpServerSandboxed { .. } => "mcp_server_sandboxed",
        SessionEvent::McpServerUnsandboxed { .. } => "mcp_server_unsandboxed",
        SessionEvent::McpServerExited { .. } => "mcp_server_exited",
        SessionEvent::McpServerRestart { .. } => "mcp_server_restart",
        SessionEvent::McpServerRestartAbandoned { .. } => "mcp_server_restart_abandoned",
        SessionEvent::McpCredentialRefetched { .. } => "mcp_credential_refetched",
        SessionEvent::McpCredentialInjected { .. } => "mcp_credential_injected",
        SessionEvent::McpInjectRefused { .. } => "mcp_inject_refused",
        SessionEvent::McpCallRefused { .. } => "mcp_call_refused",
        SessionEvent::ProxyRequest { .. } => "proxy_request",
        SessionEvent::ProxyResponse { .. } => "proxy_response",
        SessionEvent::ProxyRefused { .. } => "proxy_refused",
        SessionEvent::ProxyToolsListed { .. } => "proxy_tools_listed",
        SessionEvent::ProxyToolCall { .. } => "proxy_tool_call",
        SessionEvent::ProxyToolRepeated { .. } => "proxy_tool_repeated",
        SessionEvent::ProxyToolRefused { .. } => "proxy_tool_refused",
        SessionEvent::ProxyTokenExchanged { .. } => "proxy_token_exchanged",
        SessionEvent::ProxyRunStarted { .. } => "proxy_run_started",
        SessionEvent::ProxyRunTerminalChunk { .. } => "proxy_run_terminal_chunk",
        SessionEvent::ProxyRunEnded { .. } => "proxy_run_ended",
        SessionEvent::ProxyArchiveRedacted { .. } => "proxy_archive_redacted",
        SessionEvent::McpCredentialRefreshDiscarded { .. } => "mcp_credential_refresh_discarded",
        SessionEvent::CredentialDestinationRefused { .. } => "credential_destination_refused",
        SessionEvent::CredentialDestinationGranted { .. } => "credential_destination_granted",
        SessionEvent::CredentialDestinationRevoked { .. } => "credential_destination_revoked",
        SessionEvent::CredentialHandedOut { .. } => "credential_handed_out",
        SessionEvent::VaultMigrated { .. } => "vault_migrated",
        SessionEvent::LeakRefused { .. } => "leak_refused",
        SessionEvent::EgressHookDispatched { .. } => "egress_hook_dispatched",
        SessionEvent::SandboxEgressVerdict { .. } => "sandbox_egress_verdict",
        SessionEvent::SandboxEgressUnsupported { .. } => "sandbox_egress_unsupported",
        SessionEvent::ExecRuntimeAtStart { .. } => "exec_runtime_at_start",
        SessionEvent::ExecRuntimeUnavailable { .. } => "exec_runtime_unavailable",
        SessionEvent::MemoryEntryWritten { .. } => "memory_entry_written",
        SessionEvent::CrossChannelMemoryRead { .. } => "cross_channel_memory_read",
        SessionEvent::ImportedChatRead { .. } => "imported_chat_read",
        SessionEvent::ImportedChatSearched { .. } => "imported_chat_searched",
        SessionEvent::ImportStarted { .. } => "import_started",
        SessionEvent::ImportCompleted { .. } => "import_completed",
        SessionEvent::ToolOutputRedacted { .. } => "tool_output_redacted",
    }
}

/// Outgoing transport for typed events. Pulled out as a trait so
/// the end-to-end test can swap in a stub that records what would
/// have been sent. The production impl is
/// [`HttpTypedSink`].
#[async_trait::async_trait]
pub trait TypedSink: Send + Sync {
    /// Forward a batch of typed events. Return an error on transport
    /// or upstream failure; the forwarder treats `Err` as "do not
    /// advance the cursor for these rows" and retries on the next
    /// tick.
    async fn forward(&self, events: &[StoredSessionEvent]) -> Result<(), String>;
}

/// Production HTTP transport for typed events. Dispatches per the
/// [`TypedTransport`] decision: shared endpoint (Datadog / Splunk
/// HEC / webhook) or Sentinel's separate DCR stream.
pub struct HttpTypedSink {
    config: SiemConfig,
    http: reqwest::Client,
}

impl HttpTypedSink {
    pub fn new(config: SiemConfig) -> Self {
        Self {
            config,
            http: reqwest::Client::new(),
        }
    }
}

#[async_trait::async_trait]
impl TypedSink for HttpTypedSink {
    async fn forward(&self, events: &[StoredSessionEvent]) -> Result<(), String> {
        if events.is_empty() {
            return Ok(());
        }
        let stored_refs: Vec<&StoredSessionEvent> = events.iter().collect();

        match TypedTransport::for_config(&self.config) {
            None => {
                tracing::debug!("typed-SIEM: no transport for this config; dropping batch");
                Ok(())
            }
            Some(TypedTransport::SentinelSeparate { endpoint, api_key }) => {
                let payload = crate::siem::build_sentinel_typed_payload(&stored_refs);
                crate::siem::delivered(
                    self.http
                        .post(endpoint)
                        .header("Authorization", format!("Bearer {api_key}"))
                        .header("Content-Type", "application/json")
                        .json(&payload),
                    "Sentinel typed",
                )
                .await
            }
            Some(TypedTransport::Shared { target, config }) => match target {
                SiemTarget::Datadog => {
                    let payload = crate::siem::build_datadog_typed_payload(&stored_refs, config);
                    crate::siem::delivered(
                        self.http
                            .post(&config.endpoint)
                            .header("DD-API-KEY", &config.api_key)
                            .header("Content-Type", "application/json")
                            .json(&payload),
                        "Datadog typed",
                    )
                    .await
                }
                SiemTarget::Splunk => {
                    let body = crate::siem::build_splunk_typed_body(&stored_refs);
                    crate::siem::delivered(
                        self.http
                            .post(&config.endpoint)
                            .header("Authorization", format!("Splunk {}", config.api_key))
                            .header("Content-Type", "application/json")
                            .body(body),
                        "Splunk typed",
                    )
                    .await
                }
                SiemTarget::Webhook => {
                    let (body, signature) =
                        crate::siem::build_webhook_typed_request(&stored_refs, config)?;
                    let mut req = self
                        .http
                        .post(&config.endpoint)
                        .header("Content-Type", "application/json");
                    if !config.api_key.is_empty() {
                        req = req.header("Authorization", format!("Bearer {}", config.api_key));
                    }
                    if let Some(sig) = signature {
                        req = req.header("X-Wirken-Signature", format!("sha256={sig}"));
                    }
                    crate::siem::delivered(req.body(body), "Webhook typed").await
                }
                SiemTarget::Sentinel => {
                    // Unreachable under `TypedTransport::Shared`; the
                    // for_config dispatch routes Sentinel to
                    // SentinelSeparate or returns None.
                    Err("Sentinel typed transport not configured".into())
                }
            },
        }
    }
}

/// Standalone polling worker handle. Carries the spawn handle and a
/// shutdown signal channel so the caller (gateway startup) can stop
/// the worker on graceful shutdown.
pub struct TypedEventForwarder {
    shutdown: Option<oneshot::Sender<()>>,
    handle: Option<tokio::task::JoinHandle<()>>,
}

impl TypedEventForwarder {
    /// Spawn a polling worker against `log`. Returns the handle on
    /// the spawned task plus a `shutdown` channel; the caller is
    /// responsible for signalling shutdown.
    ///
    /// The worker drives [`run_one_pass`] every
    /// [`TYPED_POLL_INTERVAL`] until the shutdown signal fires.
    pub fn spawn(log: Arc<SqliteSessionLog>, sink: Arc<dyn TypedSink>, config: SiemConfig) -> Self {
        let (tx, mut rx) = oneshot::channel();
        let handle = tokio::spawn(async move {
            // Single global cursor over the `session_events.id` primary
            // key, not a per-session map: one indexed query per tick
            // regardless of how many sessions exist. Starts at 0,
            // so a fresh worker re-reads from the start and relies on
            // SIEM dedup, the same restart-replay contract as before.
            let mut cursor: i64 = 0;
            let mut tick = interval(resolve_poll_interval(&config));
            loop {
                tokio::select! {
                    _ = &mut rx => break,
                    _ = tick.tick() => {
                        let _ = run_one_pass(&log, sink.as_ref(), &config, &mut cursor).await;
                    }
                }
            }
        });
        Self {
            shutdown: Some(tx),
            handle: Some(handle),
        }
    }

    /// Signal shutdown. The worker exits at the next tick boundary.
    pub fn shutdown(&mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
    }

    /// Wait for the worker task to exit. Call after [`Self::shutdown`].
    pub async fn join(&mut self) {
        if let Some(h) = self.handle.take() {
            let _ = h.await;
        }
    }
}

/// Maximum rows pulled per polling pass. Bounds the batch handed to
/// the sink and the memory held per tick; a backlog larger than this
/// (a forwarder restart reading from `id` 0, or a burst) drains over
/// successive ticks rather than in one query. Chosen well above a
/// steady-state tick's row count so normal operation always clears in
/// a single pass.
const POLL_BATCH_LIMIT: i64 = 1000;

/// One polling pass. Pulled out for direct test invocation so the
/// end-to-end test does not need to race a spawned worker.
///
/// Issues a single [`SqliteSessionLog::get_events_after`] query for
/// rows past the global `id` cursor, across all sessions, filters via
/// [`should_forward`], hands the batch to `sink`, and on success
/// advances the cursor to the highest `id` read. This is O(1) queries
/// per tick rather than one-per-session; the cursor is the
/// monotonic `session_events.id`, not a per-session seq.
///
/// On sink error the cursor is not advanced. The next pass replays the
/// same rows; SIEM destinations idempotent on event identity (most
/// are; HEC dedups by ack id, Sentinel by `_ResourceId` + timestamp,
/// Datadog by `id`) will deduplicate. For a destination that does not
/// dedup, replay produces double-counts on transient failure; that is
/// the documented trade-off of "no advance on failure". Because the
/// batch now spans sessions, a failed pass replays every new row since
/// the cursor, not one session's rows; the dedup contract is the same.
pub async fn run_one_pass(
    log: &Arc<SqliteSessionLog>,
    sink: &dyn TypedSink,
    config: &SiemConfig,
    cursor: &mut i64,
) -> Result<(), String> {
    let rows = log
        .get_events_after(*cursor, POLL_BATCH_LIMIT)
        .map_err(|e| format!("get_events_after start={cursor}: {e}"))?;
    if rows.is_empty() {
        return Ok(());
    }

    // Highest id read, including rows filtered out below: advancing
    // past them is correct, they have been seen and are not
    // forwardable. Rows arrive ordered by id, so the last is the max.
    let new_high = rows.last().map(|r| r.id).unwrap_or(*cursor);
    let forwardable: Vec<StoredSessionEvent> = rows
        .into_iter()
        .filter(|r| should_forward(&r.event, config))
        .collect();

    if !forwardable.is_empty() {
        sink.forward(&forwardable).await.map_err(|e| {
            tracing::warn!(
                error = %e,
                up_to_id = new_high,
                "typed-event forward failed; cursor not advanced"
            );
            e
        })?;
    }
    *cursor = new_high;
    Ok(())
}

/// Filter for a runtime-configurable variant list.
///
/// Used by the worker when the operator overrides the default set
/// via env or config; kept separate from [`should_forward`] so the
/// match arm there stays a closed enum without runtime allocation
/// in the hot path. The wrapper [`should_forward`] checks the
/// override lists first and falls through to the closed-enum
/// default.
pub fn variants_from_list(items: &[String]) -> HashSet<&str> {
    items.iter().map(|s| s.as_str()).collect()
}

/// Compose the on-the-wire HTTP request for the typed-event
/// Sentinel stream. Returns `(body, signature)` mirroring
/// [`crate::siem::build_webhook_request`]; the signature is `None`
/// because Sentinel uses Azure AD bearer auth, not HMAC.
pub fn build_sentinel_typed_request(events: &[&StoredSessionEvent]) -> Result<Vec<u8>, String> {
    let payload = crate::siem::build_sentinel_typed_payload(events);
    serde_json::to_vec(&payload).map_err(|e| format!("Sentinel typed serialize: {e}"))
}

/// Determine which target hosts the typed-event pipe. Returns the
/// endpoint URL and optional bearer for the Sentinel parallel pipe;
/// for every other target the legacy `endpoint` is reused (mixed
/// batch on the same wire).
pub enum TypedTransport<'a> {
    /// Same endpoint as the legacy pipe; mixed-batch.
    Shared {
        target: &'a SiemTarget,
        config: &'a SiemConfig,
    },
    /// Separate Sentinel DCR stream for typed events.
    SentinelSeparate { endpoint: &'a str, api_key: &'a str },
}

impl<'a> TypedTransport<'a> {
    /// Pick the transport for `config`. For Sentinel a configured
    /// `sentinel_typed` is required; without it the typed pipe is
    /// disabled (`None`).
    pub fn for_config(config: &'a SiemConfig) -> Option<Self> {
        match config.target {
            SiemTarget::Sentinel => {
                let typed = config.sentinel_typed.as_ref()?;
                let api_key = typed.api_key.as_deref().unwrap_or(config.api_key.as_str());
                Some(Self::SentinelSeparate {
                    endpoint: typed.endpoint.as_str(),
                    api_key,
                })
            }
            _ => Some(Self::Shared {
                target: &config.target,
                config,
            }),
        }
    }
}

#[cfg(test)]
mod import_variant_tests {
    use super::*;
    use crate::session_log::SessionEvent;

    fn started() -> SessionEvent {
        SessionEvent::ImportStarted {
            source_id: "src-1".into(),
            provider: "anthropic".into(),
            source_account: "acct-1".into(),
            archive_sha256: "abc".into(),
            actor: "an-operator".into(),
        }
    }

    fn completed() -> SessionEvent {
        SessionEvent::ImportCompleted {
            source_id: "src-1".into(),
            provider: "anthropic".into(),
            source_account: "acct-1".into(),
            archive_sha256: "abc".into(),
            actor: "an-operator".into(),
            added: 1,
            updated: 2,
            unchanged: 3,
            unorderable: 4,
            skipped: 5,
        }
    }

    #[test]
    fn the_variants_have_stable_kinds() {
        assert_eq!(variant_kind_for(&started()), "import_started");
        assert_eq!(variant_kind_for(&completed()), "import_completed");
    }

    #[test]
    fn the_variants_forward_by_default() {
        // The default-include list is not compiler-forced. A variant
        // left out of it is silently never forwarded.
        let config = SiemConfig {
            target: SiemTarget::Webhook,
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
        assert!(should_forward(&started(), &config));
        assert!(should_forward(&completed(), &config));
    }

    #[test]
    fn the_completed_row_carries_the_five_counts_and_no_content() {
        let json = serde_json::to_string(&completed()).unwrap();
        for field in [
            "\"added\":1",
            "\"updated\":2",
            "\"unchanged\":3",
            "\"unorderable\":4",
            "\"skipped\":5",
        ] {
            assert!(json.contains(field), "missing {field} in {json}");
        }
        assert!(json.contains("\"kind\":\"import_completed\""));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::ActorKind;
    use crate::session_log::{
        HashHex, HexBytes, SessionEvent, SessionId, SubagentStatus, ToolCallRecord,
    };

    fn config_default() -> SiemConfig {
        SiemConfig {
            target: SiemTarget::Webhook,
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

    fn sample_tool_calls() -> SessionEvent {
        SessionEvent::AssistantToolCalls {
            calls: vec![ToolCallRecord {
                id: "c1".into(),
                name: "exec".into(),
                arguments: "{}".into(),
            }],
            agent_id: "default".into(),
            adapter_id: Some("slack".into()),
            sender_id: Some("U123".into()),
            text: None,
            reasoning: None,
            step: None,
        }
    }

    fn stored_tool_calls(id: i64) -> StoredSessionEvent {
        StoredSessionEvent {
            id,
            session_id: SessionId::new("s1"),
            seq: 0,
            ts: wirken_time::now(),
            trust: crate::session_log::TrustLevel::System,
            event: sample_tool_calls(),
            leaf_hash: HashHex("aa".repeat(32)),
            prev_hash: HashHex("bb".repeat(32)),
            hash: HashHex("cc".repeat(32)),
        }
    }

    async fn deliver_typed(target: &SiemTarget, status: u16) -> Result<(), String> {
        let endpoint = crate::siem::endpoint_answering(status).await;
        let config = SiemConfig {
            target: target.clone(),
            endpoint: endpoint.clone(),
            api_key: "k".into(),
            typed_forwarding_enabled: Some(true),
            sentinel_typed: matches!(target, SiemTarget::Sentinel).then(|| {
                crate::siem::SentinelTypedEndpoint {
                    endpoint,
                    api_key: None,
                }
            }),
            ..config_default()
        };
        HttpTypedSink::new(config)
            .forward(&[stored_tool_calls(1)])
            .await
    }

    /// A typed batch the endpoint answered with anything but a success
    /// status was not delivered, so the pass keeps its cursor.
    #[tokio::test]
    async fn a_typed_batch_the_endpoint_refused_is_not_delivered() {
        for target in [
            SiemTarget::Datadog,
            SiemTarget::Splunk,
            SiemTarget::Sentinel,
            SiemTarget::Webhook,
        ] {
            for status in [200, 204] {
                assert!(
                    deliver_typed(&target, status).await.is_ok(),
                    "{target:?} {status}"
                );
            }
            for status in [401, 403, 429, 500, 503] {
                let err = deliver_typed(&target, status)
                    .await
                    .expect_err(&format!("{target:?} {status}"));
                assert!(err.contains(&status.to_string()), "{err}");
            }
        }
    }

    #[test]
    fn default_includes_shell_sink_relevant_variants() {
        let cfg = config_default();
        assert!(should_forward(&sample_tool_calls(), &cfg));
        let tr = SessionEvent::ToolResult {
            call_id: "c1".into(),
            tool_name: "exec".into(),
            output: "ok".into(),
            success: true,
            agent_id: "default".into(),
            adapter_id: None,
            sender_id: None,
            sandbox: None,
            allowed_by: None,
        };
        assert!(should_forward(&tr, &cfg));
        let http = SessionEvent::HttpFetch {
            source: "x".into(),
            host: "h".into(),
            url: "u".into(),
            outcome: crate::session_log::HttpFetchOutcome::Success,
            http_status_code: None,
            bytes: 0,
            run_id: None,
            expansion_id: None,
            agent_id: None,
            skill_name: None,
        };
        assert!(should_forward(&http, &cfg));
    }

    #[test]
    fn budget_exceeded_is_default_forwarded() {
        let cfg = config_default();
        let ev = SessionEvent::BudgetExceeded {
            agent_id: "work".into(),
            credential_id: Some("work-openai-key".into()),
            window_spend_usd_micros: 12_000,
            ceiling_usd_micros: 10_000,
            window: "day".into(),
            action: crate::session_log::BudgetAction::Blocked,
            tool: None,
            model_time: None,
            tokens: None,
            uncounted: None,
        };
        assert!(should_forward(&ev, &cfg));
        assert_eq!(variant_kind_for(&ev), "budget_exceeded");
    }

    #[test]
    fn an_exec_location_disagreement_is_default_forwarded_and_approvals_are_not() {
        let cfg = config_default();
        let told = crate::session_log::ExecLocation {
            mode: crate::session_log::SandboxModeLabel::ExecOnly,
            text: "runs in sandbox container (exec_only, read-only root, workspace at /workspace, no network)".into(),
        };
        let finding = SessionEvent::ExecLocationDisagreement {
            verified_session_id: "slackbot/slack/D0AQ1PPAGEP".into(),
            approval_seq: 12,
            result_seq: 14,
            told: told.clone(),
            ran: crate::session_log::SandboxProvenance {
                mode: crate::session_log::SandboxModeLabel::Off,
                runtime: crate::session_log::SandboxRuntimeLabel::Host,
                container_id: None,
                limits: None,
                timed_out: false,
                reached: false,
                asserted: false,
                sanitizer_report: None,
            },
            agent_id: "slackbot".into(),
            adapter_id: Some("slack".into()),
            sender_id: Some("U07P53Y41FF".into()),
        };
        assert!(should_forward(&finding, &cfg));
        assert_eq!(variant_kind_for(&finding), "exec_location_disagreement");

        // The approval row carrying the same `told` is not in the
        // default set, which is why the finding is its own event.
        let approval = SessionEvent::PermissionApproved {
            action_key: "shell:ls".into(),
            agent_id: "slackbot".into(),
            approved_by: "davi".into(),
            scope: crate::session_log::ApprovalScopeKind::OneShot,
            session_id: None,
            approved_via: None,
            adapter_id: None,
            sender_id: None,
            tier: None,
            expires_at: None,
            exec_location: Some(told),
            approver_display: None,
            channel: None,
            call_id: None,
            grant_id: None,
        };
        assert!(!should_forward(&approval, &cfg));
    }

    /// A row for the model-time ceiling carries the figures, and a row
    /// written before the field existed reads with none.
    #[test]
    fn budget_exceeded_carries_model_time_only_when_that_ceiling_was_reached() {
        use crate::session_log::{BudgetAction, BudgetModelTime};
        let ev = SessionEvent::BudgetExceeded {
            agent_id: "local".into(),
            credential_id: None,
            window_spend_usd_micros: 0,
            ceiling_usd_micros: 0,
            window: "hour".into(),
            action: BudgetAction::Blocked,
            tool: None,
            model_time: Some(BudgetModelTime {
                window_model_seconds: 3_605,
                ceiling_model_seconds: 3_600,
            }),
            tokens: None,
            uncounted: None,
        };
        let json = serde_json::to_string(&ev).unwrap();
        assert!(
            json.contains(
                "\"model_time\":{\"window_model_seconds\":3605,\"ceiling_model_seconds\":3600}"
            ),
            "{json}"
        );
        assert_eq!(serde_json::from_str::<SessionEvent>(&json).unwrap(), ev);

        let before: SessionEvent = serde_json::from_str(
            r#"{"kind":"budget_exceeded","agent_id":"work","window_spend_usd_micros":5,
                "ceiling_usd_micros":4,"window":"day","action":"blocked"}"#,
        )
        .unwrap();
        assert!(matches!(
            before,
            SessionEvent::BudgetExceeded {
                model_time: None,
                tokens: None,
                uncounted: None,
                ..
            }
        ));
    }

    #[test]
    fn budget_exceeded_round_trips() {
        let ev = SessionEvent::BudgetExceeded {
            agent_id: "work".into(),
            credential_id: None,
            window_spend_usd_micros: 5,
            ceiling_usd_micros: 4,
            window: "hour".into(),
            action: crate::session_log::BudgetAction::Alerted,
            tool: None,
            model_time: None,
            tokens: None,
            uncounted: None,
        };
        let json = serde_json::to_string(&ev).unwrap();
        assert!(json.contains("\"kind\":\"budget_exceeded\""));
        assert!(json.contains("\"action\":\"alerted\""));
        // A USD row is written as it was before the model-time field.
        assert!(!json.contains("model_time"));
        // credential_id is None, so it is omitted from the wire.
        assert!(!json.contains("credential_id"));
        let back: SessionEvent = serde_json::from_str(&json).unwrap();
        assert_eq!(back, ev);
    }

    #[test]
    fn sender_id_round_trips_on_llm_and_tool_rows() {
        // Channel-originated: sender_id is present on the LLM boundary
        // rows and the tool row, and survives a round trip.
        let req = SessionEvent::LlmRequest {
            provider: "openai".into(),
            model: "gpt-4o".into(),
            request_id: "r1".into(),
            tools_hash_version: crate::session_log::ToolsHashVersion::V2,
            tools_hash: HashHex("aa".repeat(32)),
            messages_hash: HashHex("bb".repeat(32)),
            agent_id: "work".into(),
            credential_id: Some("work-openai-key".into()),
            sender_id: Some("U123".into()),
            request_bytes: None,
            purpose: Default::default(),
            step: None,
        };
        let json = serde_json::to_string(&req).unwrap();
        assert!(json.contains("\"sender_id\":\"U123\""));
        assert_eq!(serde_json::from_str::<SessionEvent>(&json).unwrap(), req);

        let tr = SessionEvent::ToolResult {
            call_id: "c1".into(),
            tool_name: "exec".into(),
            output: "ok".into(),
            success: true,
            agent_id: "work".into(),
            adapter_id: Some("slack".into()),
            sender_id: Some("U123".into()),
            sandbox: None,
            allowed_by: None,
        };
        assert_eq!(
            serde_json::from_str::<SessionEvent>(&serde_json::to_string(&tr).unwrap()).unwrap(),
            tr
        );

        // Operator-originated: sender_id is None, omitted from the wire
        // (an Option, never an empty string), and round-trips as None.
        let resp = SessionEvent::LlmResponse {
            request_id: "r1".into(),
            finish_reason: "stop".into(),
            stop_reason: None,
            stop_reason_raw: None,
            input_tokens: 1,
            output_tokens: 2,
            cache_creation_input_tokens: 0,
            cache_read_input_tokens: 0,
            latency_ms: 5,
            agent_id: "work".into(),
            credential_id: None,
            input_cost_usd_micros: None,
            output_cost_usd_micros: None,
            total_cost_usd_micros: None,
            sender_id: None,
            step: None,
            reported: None,
            estimated_cost_usd_micros: None,
            billed: None,
        };
        let json = serde_json::to_string(&resp).unwrap();
        assert!(
            !json.contains("sender_id"),
            "a None sender_id is omitted, not serialized as an empty string"
        );
        match serde_json::from_str::<SessionEvent>(&json).unwrap() {
            SessionEvent::LlmResponse { sender_id, .. } => assert_eq!(sender_id, None),
            other => panic!("expected LlmResponse, got {other:?}"),
        }
    }

    #[test]
    fn default_excludes_pii_carrying_variants() {
        let cfg = config_default();
        let user = SessionEvent::UserMessage {
            content: "secret".into(),
            inbound_id: None,
            adapter_id: None,
            sender_id: None,
        };
        assert!(!should_forward(&user, &cfg));
        let asm = SessionEvent::AssistantMessage {
            content: "reply".into(),
            agent_id: "default".into(),
        };
        assert!(!should_forward(&asm, &cfg));
        let req = SessionEvent::LlmRequest {
            provider: "p".into(),
            model: "m".into(),
            request_id: "r".into(),
            tools_hash_version: crate::session_log::ToolsHashVersion::V2,
            tools_hash: HashHex("aa".repeat(32)),
            messages_hash: HashHex("bb".repeat(32)),
            agent_id: "default".into(),
            credential_id: None,
            sender_id: None,
            request_bytes: None,
            purpose: Default::default(),
            step: None,
        };
        assert!(!should_forward(&req, &cfg));
    }

    #[test]
    fn include_list_overrides_default() {
        let mut cfg = config_default();
        cfg.typed_include_variants = Some(vec!["user_message".into()]);
        let user = SessionEvent::UserMessage {
            content: "x".into(),
            inbound_id: None,
            adapter_id: None,
            sender_id: None,
        };
        assert!(
            should_forward(&user, &cfg),
            "include list lets opt-in variants through"
        );
        // Variants outside the include list are now excluded even if
        // they were in the default set.
        assert!(
            !should_forward(&sample_tool_calls(), &cfg),
            "include list is exhaustive"
        );
    }

    #[test]
    fn exclude_list_drops_otherwise_default_variant() {
        let mut cfg = config_default();
        cfg.typed_exclude_variants = Some(vec!["tool_result".into()]);
        let tr = SessionEvent::ToolResult {
            call_id: "c1".into(),
            tool_name: "exec".into(),
            output: "ok".into(),
            success: true,
            agent_id: "default".into(),
            adapter_id: None,
            sender_id: None,
            sandbox: None,
            allowed_by: None,
        };
        assert!(!should_forward(&tr, &cfg));
        // Variants not on the exclude list still pass.
        assert!(should_forward(&sample_tool_calls(), &cfg));
    }

    #[test]
    fn audit_legacy_is_excluded_so_we_do_not_double_forward() {
        let cfg = config_default();
        let legacy = SessionEvent::AuditLegacy {
            actor_kind: ActorKind::Service,
            actor_id: "gateway".into(),
            action: "gateway.start".into(),
            target: "daemon".into(),
            channel: None,
            detail: serde_json::Value::Null,
        };
        assert!(!should_forward(&legacy, &cfg));
    }

    #[test]
    fn resolve_poll_interval_defaults_and_clamps() {
        let mut cfg = config_default();
        // None -> the 50ms default.
        assert_eq!(resolve_poll_interval(&cfg), TYPED_POLL_INTERVAL);
        // A sane configured value is honored as-is.
        cfg.typed_poll_interval_ms = Some(250);
        assert_eq!(resolve_poll_interval(&cfg), Duration::from_millis(250));
        // 0 is clamped up off the busy-spin floor.
        cfg.typed_poll_interval_ms = Some(0);
        assert_eq!(
            resolve_poll_interval(&cfg),
            Duration::from_millis(POLL_INTERVAL_FLOOR_MS)
        );
    }

    #[test]
    fn typed_transport_returns_sentinel_separate_when_configured() {
        let mut cfg = config_default();
        cfg.target = SiemTarget::Sentinel;
        cfg.sentinel_typed = Some(crate::SentinelTypedEndpoint {
            endpoint: "https://example.invalid/typed".into(),
            api_key: None,
        });
        cfg.api_key = "shared-bearer".into();
        match TypedTransport::for_config(&cfg).unwrap() {
            TypedTransport::SentinelSeparate { endpoint, api_key } => {
                assert_eq!(endpoint, "https://example.invalid/typed");
                assert_eq!(
                    api_key, "shared-bearer",
                    "falls back to legacy api_key when typed.api_key is None"
                );
            }
            _ => panic!("expected SentinelSeparate"),
        }
    }

    #[test]
    fn typed_transport_is_disabled_on_sentinel_without_typed_endpoint() {
        let mut cfg = config_default();
        cfg.target = SiemTarget::Sentinel;
        assert!(
            TypedTransport::for_config(&cfg).is_none(),
            "no typed pipe when Sentinel is configured without sentinel_typed"
        );
    }

    #[test]
    fn typed_transport_shares_endpoint_on_non_sentinel_targets() {
        let cfg = config_default();
        match TypedTransport::for_config(&cfg).unwrap() {
            TypedTransport::Shared { .. } => {}
            _ => panic!("expected Shared transport on webhook"),
        }
    }

    #[test]
    fn build_sentinel_typed_request_round_trips() {
        let stored = StoredSessionEvent {
            id: 1,
            session_id: SessionId::new("s1"),
            seq: 0,
            ts: wirken_time::now(),
            trust: crate::session_log::TrustLevel::System,
            event: sample_tool_calls(),
            leaf_hash: HashHex("aa".repeat(32)),
            prev_hash: HashHex("bb".repeat(32)),
            hash: HashHex("cc".repeat(32)),
        };
        let body = build_sentinel_typed_request(&[&stored]).unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let arr = parsed.as_array().unwrap();
        assert_eq!(arr.len(), 1);
        let entry = &arr[0];
        assert!(entry.get("Kind").is_some());
        assert_eq!(
            entry.get("AdapterId").and_then(|v| v.as_str()),
            Some("slack")
        );
        let _ = HexBytes::from_bytes(b"unused"); // keep the HexBytes import alive in cfg(test)
        let _ = SubagentStatus::Ok; // same for SubagentStatus
    }
}
