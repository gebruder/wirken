// Slicing a str off a character boundary panics. Each slice that
// stays carries an allow naming why its offsets are boundaries.
#![cfg_attr(not(test), deny(clippy::string_slice))]

pub mod alarm_log;
pub mod atif;
mod error;
mod event;
pub mod hex;
mod legacy_compat;
mod log;
pub mod otel_exporter;
pub mod otel_forwarder;
pub mod otel_otlp;
pub mod otel_projector;
pub mod pricing;
pub mod search;
mod session_log;
pub mod siem;
pub mod siem_legacy_shim;
pub mod siem_typed;
pub mod signing;
pub mod user_resolver;
mod writer;

pub use alarm_log::{
    ACKNOWLEDGE_PROCEED_TYPES, AlarmLog, AlarmRecord, AlarmVerifyStatus,
    UnacknowledgedBlocksReport, VerifiedAlarmRecord, imported_search_digest,
};
pub use error::AuditError;
pub use event::{ActorKind, AuditEvent, StoredEvent};
pub use log::{AuditLog, AuditQuery, PruneReport, VerifyResult};
pub use otel_exporter::{FederatedIdentity, OtelConfig, OtelError, StaticFederatedIdentity};
pub use otel_projector::{OtelProjector, Span, SpanId, SpanKind, SpanStatus, TraceId};
pub use session_log::{
    ADAPTER_LIFECYCLE_SESSION, AdapterDisconnectReason, AdapterRestartCause, AllowedBy,
    ApprovalRefusalReason, ApprovalScopeKind, ApprovalSource, BilledCost, BudgetAction,
    BudgetModelTime, BudgetTokens, BudgetUncounted, BuildIdentity, CREDENTIALS_SESSION,
    ChainHeadReason, ChildCheck, ChildCheckStatus, ChildToolServer, CrossCheckDisagreement,
    CrossCheckStatus, DenialSource, EgressDecision, ExecLocation, GATEWAY_HEADS_SESSION,
    GrantExpiryDetection, GrantKind, HashHex, HexBytes, HookDecision, HookKind,
    HookSignatureStatus, HttpFetchOutcome, INBOUND_SENDERS_SESSION, INTERRUPTED_NOTICE_ACTOR,
    ImportedSearchOutcome, InboundRefusalReason, InstructionFile, LIVE_RELOAD_SESSION, LeakSurface,
    LlmCallPurpose, MCP_CREDENTIAL_SESSION, McpCallRefusal, McpInjectRefusal,
    McpServerRestartCause, OPERATOR_APPROVERS_SESSION, OPERATOR_COMMANDS_SESSION,
    OPERATOR_SENDERS_SESSION, ObservationSource, OwnSession, PROXY_SESSION, PermissionDenialRecord,
    PhaseDenyContent, PhaseExitReason, ProxyIdentity, ProxyRefusal, ProxyShape, ProxyToolRefusal,
    RedactionRecord, ReportedCacheWrite, ReportedCall, SANDBOX_RUNTIME_SESSION,
    SandboxEgressDenyReason, SandboxEgressModeLabel, SandboxLimits, SandboxModeLabel,
    SandboxProvenance, SandboxRuntimeLabel, SchemaDriftRecord, SessionEvent, SessionHandle,
    SessionId, SessionLog, SessionScope, SessionVerifyResult, SkillDeniedReason, SqliteSessionLog,
    StoredSessionEvent, SubagentCrossCheck, SubagentStatus, ToolCallRecord, ToolsHashVersion,
    TrustLevel, UncountedReason, UnfinishedTurn, WorkspaceChange, cross_check_spawned_children,
    cross_check_subagent_session, kept_hashes, proxy_session, set_build_identity,
};
pub use siem::{
    SentinelTypedEndpoint, SiemConfig, SiemForwarder, SiemTarget, build_datadog_payload,
    build_datadog_typed_entry, build_datadog_typed_payload, build_sentinel_payload,
    build_sentinel_typed_payload, build_splunk_body, build_splunk_typed_body,
    build_webhook_request, build_webhook_typed_request, compute_webhook_signature,
};
pub use siem_typed::{TYPED_POLL_INTERVAL, TypedEventForwarder, TypedSink, TypedTransport};
pub use signing::{
    AuditSigningKey, CHAIN_HEAD_DOMAIN, CHAIN_HEAD_SCHEMA_VERSION, audit_public_key_path,
    audit_secret_key_path, audit_signing_dir,
};
pub use user_resolver::{DeterministicUserResolver, UserId, UserResolver};
pub use writer::AuditWriter;

#[cfg(test)]
mod tests;
