//! Operator-approval surface for `NeedsApproval` tool calls.
//!
//! The runtime hits [`crate::error::PermissionDenialContext`] when a
//! Tier-2 action wants approval. By default the call refuses
//! terminally; when an [`ApprovalGate`] is attached, the runtime
//! consults it once, and on `Approved` retries the call via the
//! one-shot bypass field on `Agent`.
//!
//! `Option<Arc<dyn ApprovalGate>>` on the Agent is the right shape;
//! a `NoopApprovalGate` would change current behavior (today's
//! unmediated denial path emits `denied_via: None`, whereas a noop
//! gate would emit `denied_via: Some(_)` even when no operator
//! interaction occurred). `None` preserves the existing audit row;
//! `Some` opts into the gate flow.
//!
//! The trait surface is shared with every future approval surface
//! (webchat SSE, `wirken permissions approve` CLI, channel adapters).
//! `source()` returns the structured [`wirken_audit::ApprovalSource`]
//! that lands on the audit row so SIEM detections can pivot
//! per-surface.

use async_trait::async_trait;

use wirken_audit::ApprovalSource;
pub use wirken_gateway::pending_approvals::DecisionActor;

use crate::error::PermissionDenialContext;

/// Outcome of a single approval-gate consult.
///
/// `actor` ([`DecisionActor`]): `id` becomes `approved_by` /
/// `denied_by`, `display` becomes `approver_display` /
/// `denier_display`. When `None`, the
/// runtime falls back to the surface-derived default label
/// (`"stdin"`, `"cli"`, etc.) so the chain always has a non-empty
/// value. The structured `approved_via` / `denied_via` field on the
/// audit row continues to carry the surface independently.
///
/// `Denied` carries the operator's reason verbatim (surfaced to the
/// LLM as the tool call's failure message). `Timeout` is the
/// read-deadline case; the runtime treats it as a deny with a
/// synthetic `"approval timeout"` reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalOutcome {
    Approved {
        actor: Option<DecisionActor>,
    },
    Denied {
        reason: Option<String>,
        actor: Option<DecisionActor>,
    },
    Timeout,
}

/// One mediated decision per `NeedsApproval` short-circuit. The
/// runtime passes the full [`PermissionDenialContext`] (tool name,
/// action, agent id, trigger message) so a surface that wants to
/// render operator-facing text can include the trigger that drove
/// the call.
///
/// `source()` is queried separately because the runtime audit-emits
/// happen outside the gate call — keeping the surface label fixed
/// for the lifetime of a gate (rather than per-call) matches the
/// real model: a stdin gate is always stdin, a Telegram gate is
/// always Telegram.
#[async_trait]
pub trait ApprovalGate: Send + Sync {
    async fn request_approval(&self, ctx: &PermissionDenialContext) -> ApprovalOutcome;

    /// Which surface this gate represents. Recorded on
    /// `SessionEvent::PermissionApproved.approved_via` /
    /// `SessionEvent::PermissionDenied.denied_via` so the audit
    /// chain carries the mediation point.
    fn source(&self) -> ApprovalSource;

    /// The surface behind the decision on `ctx`. [`Self::source`]
    /// unless the gate decides some calls without asking, in which
    /// case it says what decided those.
    fn source_for(&self, _ctx: &PermissionDenialContext) -> ApprovalSource {
        self.source()
    }

    /// Whether the gate decides `ctx` itself, putting it to nobody: a
    /// call a standing grant covers, such as a run's sign-off. Nothing
    /// is shown for such a call, so the rule that refuses a call whose
    /// arguments an approval could not show whole does not apply to
    /// it. `false` for every gate that asks a person.
    fn decides_without_asking(&self, _ctx: &PermissionDenialContext) -> bool {
        false
    }
}

/// Whether a request raised on `session_id` came from one of
/// `conversations` of `channel`: the session, or the session a
/// sub-agent's descends from, is that conversation's. Every entry names
/// the same conversation, as a Signal DM is named by its account's
/// number or by its UUID. A session id that does not parse as one of
/// `channel`'s is from somewhere else.
pub fn raised_in(session_id: &str, channel: &str, conversations: &[&str]) -> bool {
    let root = crate::factory::root_session_id(session_id);
    let mut parts = root.splitn(3, '/');
    let (Some(agent), Some(session_channel)) = (parts.next(), parts.next()) else {
        return false;
    };
    session_channel == channel
        && conversations
            .iter()
            .any(|c| root == crate::factory::session_id_for(agent, channel, c))
}

/// The `ApprovalRequest` frame a channel gate sends `channel`'s
/// adapter, to render as a card in `target_conversation`.
/// `target_account_uuid` is the UUID set beside a Signal approval chat
/// named by its number: a request from a session under that UUID is
/// from the approval chat too.
///
/// The one place a channel gate decides what the card carries. A
/// request raised in another conversation than the card's leaves out
/// the message that triggered the turn and the model's text beside
/// the call, and sets `contextWithheld` when either was there, so the
/// approval chat is never sent a private conversation's words. The
/// request, the action key, the arguments, where an `exec` runs and
/// under which runtime, and the agent asking stay on the card. The
/// queue entry and the audit rows keep the full context.
pub(crate) fn channel_approval_request(
    ctx: &PermissionDenialContext,
    request_id: &str,
    channel: &str,
    target_conversation: &str,
    target_account_uuid: Option<&str>,
    timeout: std::time::Duration,
) -> capnp::message::Builder<capnp::message::HeapAllocator> {
    let names: Vec<&str> = std::iter::once(target_conversation)
        .chain(target_account_uuid)
        .collect();
    let same_conversation = raised_in(&ctx.session_id, channel, &names);
    fn shown(text: &Option<String>, same_conversation: bool) -> &str {
        match text.as_deref() {
            Some(text) if same_conversation => text,
            _ => "",
        }
    }
    let has_text = |text: &Option<String>| text.as_deref().is_some_and(|t| !t.is_empty());
    let withheld =
        !same_conversation && (has_text(&ctx.trigger_message) || has_text(&ctx.assistant_text));
    let runtime = ctx
        .exec_location
        .as_ref()
        .map_or("", |l| crate::exec_location::runtime_name(l.mode));

    let mut message = capnp::message::Builder::new_default();
    {
        let mut req = message
            .init_root::<wirken_ipc::wirken_capnp::frame::Builder<'_>>()
            .init_approval_request();
        req.set_request_id(request_id);
        req.set_tool_name(&ctx.tool_name);
        req.set_action_key(ctx.action.approval_key());
        req.set_requested_tier(ctx.requested_tier.label());
        req.set_triggering_agent(&ctx.agent_id);
        req.set_trigger_message(shown(&ctx.trigger_message, same_conversation));
        req.set_target_conversation_id(target_conversation);
        req.set_exec_location(ctx.exec_location.as_ref().map_or("", |l| l.text.as_str()));
        req.set_exec_runtime(runtime);
        req.set_arguments(ctx.arguments.as_deref().unwrap_or(""));
        req.set_assistant_text(shown(&ctx.assistant_text, same_conversation));
        req.set_context_withheld(withheld);
        req.set_timeout_secs(u32::try_from(timeout.as_secs()).unwrap_or(u32::MAX));
    }
    message
}

// Allow `Arc<dyn ApprovalGate>` storage: async_trait already makes
// the trait object-safe by boxing the future, but spelling out the
// requirement is clearer than the inferred bound.

#[cfg(test)]
mod tests {
    use super::raised_in;

    #[test]
    fn a_request_is_raised_in_its_sessions_conversation_only() {
        assert!(raised_in("default/discord/111", "discord", &["111"]));
        assert!(
            raised_in("default/discord/111#sub-0#sub-1", "discord", &["111"]),
            "a sub-agent's request is its root session's"
        );
        assert!(!raised_in("default/discord/222", "discord", &["111"]));
        assert!(!raised_in("default/telegram/111", "discord", &["111"]));
        assert!(!raised_in("default/discord/111x", "discord", &["111"]));
        assert!(!raised_in("__system__", "discord", &["111"]));
        assert!(!raised_in("default/cron/111", "discord", &["111"]));
        // A conversation id holding the marker is written encoded in
        // its session id, and still matches its own conversation.
        assert!(raised_in(
            "default/signal/g%23sub-1",
            "signal",
            &["g#sub-1"]
        ));
        // Either name of a Signal account is its DM.
        let chat = ["+15550001111", "5f1c0a3e-1111-4222-8333-444455556666"];
        assert!(raised_in("default/signal/+15550001111", "signal", &chat));
        assert!(raised_in(
            "default/signal/5f1c0a3e-1111-4222-8333-444455556666",
            "signal",
            &chat
        ));
        assert!(!raised_in(
            "default/signal/0a0a0a0a-1111-4222-8333-444455556666",
            "signal",
            &chat
        ));
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use std::sync::Mutex;

    /// Test gate that returns scripted outcomes in order. Each
    /// `request_approval` call pops the next outcome. Used by
    /// runtime tests to drive Approved / Denied / Timeout paths
    /// deterministically without spinning up real stdin.
    #[allow(dead_code)]
    pub struct ScriptedGate {
        pub script: Mutex<Vec<ApprovalOutcome>>,
        pub calls: Mutex<Vec<String>>,
    }

    #[allow(dead_code)]
    impl ScriptedGate {
        pub fn new(outcomes: Vec<ApprovalOutcome>) -> Self {
            Self {
                script: Mutex::new(outcomes),
                calls: Mutex::new(Vec::new()),
            }
        }
    }

    #[async_trait]
    impl ApprovalGate for ScriptedGate {
        async fn request_approval(&self, ctx: &PermissionDenialContext) -> ApprovalOutcome {
            self.calls.lock().unwrap().push(ctx.tool_name.clone());
            self.script
                .lock()
                .unwrap()
                .pop()
                .unwrap_or(ApprovalOutcome::Denied {
                    reason: Some("scripted gate empty".into()),
                    actor: None,
                })
        }

        fn source(&self) -> ApprovalSource {
            ApprovalSource::Stdin
        }
    }
}
