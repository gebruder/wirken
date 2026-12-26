//! Slack approval gate. Posts an `ApprovalRequest` frame to the Slack
//! adapter, which renders it as a Block Kit card with Approve and Deny
//! buttons, and waits on the pending-approval queue for the decision
//! the gateway resolves. The request stays in that queue, where
//! `wirken permissions pending` answers it too: the first answer wins.
//!
//! The card goes to the approval chat `wirken approvers set-chat slack`
//! names, or, with none set, to the conversation the request came from.
//! Who may decide is checked by the gateway against the approver
//! allowlist, not here and not in the adapter.
//!
//! When the request ends, however it ends, the adapter is told with an
//! `ApprovalDecisionResult` carrying no `pressId` and the outcome
//! `closed`, so a card nobody pressed stops offering its buttons.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;

use wirken_audit::ApprovalSource;
use wirken_gateway::approver_registry::ApproverRegistry;
use wirken_gateway::outbound_dispatcher::OutboundDispatcher;
use wirken_gateway::pending_approvals::{PendingApprovalQueue, PendingDecision, PendingRequest};

use crate::approval_gate::{ApprovalGate, ApprovalOutcome};
use crate::error::PermissionDenialContext;
use crate::exec_location::runtime_name;

/// Adapter id and channel name of the Slack adapter.
const SLACK: &str = "slack";

/// Seconds an undecided request waits before it is refused.
pub const DEFAULT_SLACK_TIMEOUT_SECS: u64 = 300;

/// `WIRKEN_SLACK_APPROVAL_TIMEOUT_S`, else the default.
pub fn resolve_slack_timeout() -> Duration {
    slack_timeout_from(
        std::env::var("WIRKEN_SLACK_APPROVAL_TIMEOUT_S")
            .ok()
            .as_deref(),
    )
}

fn slack_timeout_from(raw: Option<&str>) -> Duration {
    match raw.and_then(|s| s.trim().parse::<u64>().ok()) {
        Some(secs) if secs > 0 => Duration::from_secs(secs),
        _ => Duration::from_secs(DEFAULT_SLACK_TIMEOUT_SECS),
    }
}

pub struct SlackApprovalGate {
    queue: Arc<PendingApprovalQueue>,
    approvers: Arc<ApproverRegistry>,
    outbound: Arc<OutboundDispatcher>,
    timeout: Duration,
}

impl SlackApprovalGate {
    pub fn new(
        queue: Arc<PendingApprovalQueue>,
        approvers: Arc<ApproverRegistry>,
        outbound: Arc<OutboundDispatcher>,
    ) -> Self {
        Self::with_timeout(queue, approvers, outbound, resolve_slack_timeout())
    }

    pub fn with_timeout(
        queue: Arc<PendingApprovalQueue>,
        approvers: Arc<ApproverRegistry>,
        outbound: Arc<OutboundDispatcher>,
        timeout: Duration,
    ) -> Self {
        Self {
            queue,
            approvers,
            outbound,
            timeout,
        }
    }
}

/// Where the card for a request raised on `session_id` goes: the
/// configured approval chat, else the Slack conversation the request
/// came from. `None` for a request from no Slack conversation with no
/// approval chat set.
fn card_conversation(approval_chat: Option<String>, session_id: &str) -> Option<String> {
    approval_chat.or_else(|| crate::factory::conversation_from_session_id(session_id, SLACK))
}

/// The frame that tells the adapter `request_id` is no longer open.
fn closed_frame(request_id: &str) -> capnp::message::Builder<capnp::message::HeapAllocator> {
    let mut message = capnp::message::Builder::new_default();
    {
        let mut r = message
            .init_root::<wirken_ipc::wirken_capnp::frame::Builder<'_>>()
            .init_approval_decision_result();
        r.set_press_id("");
        r.set_request_id(request_id);
        r.set_outcome(wirken_ipc::wirken_capnp::approval_decision_result::Outcome::Closed);
    }
    message
}

#[async_trait]
impl ApprovalGate for SlackApprovalGate {
    async fn request_approval(&self, ctx: &PermissionDenialContext) -> ApprovalOutcome {
        // Both checks run before a queue entry exists.
        let Some(conversation) =
            card_conversation(self.approvers.approval_conversation(SLACK), &ctx.session_id)
        else {
            tracing::warn!(
                agent = %ctx.agent_id,
                tool = %ctx.tool_name,
                "slack approval: no approval chat set and no Slack conversation to ask in; \
                 refused. Set one with `wirken approvers set-chat slack <channel_id>`."
            );
            return ApprovalOutcome::Timeout;
        };
        let Some(writer) = self.outbound.writer_for(SLACK) else {
            tracing::warn!(
                agent = %ctx.agent_id,
                tool = %ctx.tool_name,
                "slack approval: adapter not connected; refused"
            );
            return ApprovalOutcome::Timeout;
        };

        let runtime = ctx.exec_location.as_ref().map(|l| runtime_name(l.mode));
        let deadline = std::time::Instant::now() + self.timeout;
        let (request_id, decided) = self.queue.register(PendingRequest {
            agent_id: ctx.agent_id.clone(),
            session_id: ctx.session_id.clone(),
            tool_name: ctx.tool_name.clone(),
            action_key: ctx.action.approval_key(),
            requested_tier: ctx.requested_tier.label().to_string(),
            trigger_message: ctx.trigger_message.clone(),
            arguments: ctx.arguments.clone(),
            assistant_text: ctx.assistant_text.clone(),
            exec_location: ctx.exec_location.as_ref().map(|l| l.text.clone()),
            exec_runtime: runtime.map(str::to_string),
            prompt_conversation: Some(conversation.clone()),
            deadline,
            exec_network: ctx.exec_network.clone(),
            call_id: ctx.call_id.clone(),
        });

        let message = crate::approval_gate::channel_approval_request(
            ctx,
            &request_id,
            SLACK,
            &conversation,
            None,
            self.timeout,
        );
        if let Err(e) = writer.lock().await.write_message(&message).await {
            tracing::warn!(
                request_id = %request_id,
                error = %e,
                "slack approval: could not send the card; refused"
            );
            self.queue.forget(&request_id);
            return ApprovalOutcome::Timeout;
        }
        tracing::info!(
            request_id = %request_id,
            tool = %ctx.tool_name,
            agent = %ctx.agent_id,
            "slack approval: card sent, waiting for a decision"
        );

        let outcome = match tokio::time::timeout_at(
            tokio::time::Instant::from_std(deadline),
            decided,
        )
        .await
        {
            Ok(Ok(PendingDecision::Allow { actor })) => ApprovalOutcome::Approved { actor },
            Ok(Ok(PendingDecision::Deny { reason, actor })) => {
                ApprovalOutcome::Denied { reason, actor }
            }
            Ok(Ok(PendingDecision::Timeout)) | Ok(Err(_)) => ApprovalOutcome::Timeout,
            Err(_) => {
                // A press after this finds no entry.
                self.queue.forget(&request_id);
                ApprovalOutcome::Timeout
            }
        };
        // The card closes, whoever answered: a card decided by a press
        // is already closed, and the adapter leaves it as it is.
        if let Err(e) = writer
            .lock()
            .await
            .write_message(&closed_frame(&request_id))
            .await
        {
            tracing::warn!(
                request_id = %request_id,
                error = %e,
                "slack approval: could not tell the adapter the request closed; its card \
                 stays until pressed"
            );
        }
        outcome
    }

    fn source(&self) -> ApprovalSource {
        ApprovalSource::ChannelAdapter {
            channel: SLACK.to_string(),
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use tokio::sync::Mutex as AsyncMutex;
    use wirken_gateway::pending_approvals::DecisionActor;
    use wirken_gateway::permissions::{Action, PermissionTier};
    use wirken_ipc::wirken_capnp::{approval_decision_result, frame};
    use wirken_ipc::{IpcFrameReader, split_stream, test_pair};

    const DM: &str = "D0AQ1PPAGEP";
    const APPROVAL_CHAT: &str = "C0APPROVALS";

    fn asked(conversation: &str) -> PermissionDenialContext {
        PermissionDenialContext {
            tool_name: "exec".into(),
            action: Action::ShellExec {
                pattern: "date".into(),
            },
            requested_tier: PermissionTier::Tier2,
            agent_id: "slackbot".into(),
            session_id: format!("slackbot/slack/{conversation}"),
            trigger_message: Some("what time is it?".into()),
            arguments: Some(r#"{"command":"date"}"#.into()),
            assistant_text: Some("Checking.".into()),
            exec_location: None,
            exec_network: None,
            call_id: None,
        }
    }

    struct Rig {
        _dir: tempfile::TempDir,
        queue: Arc<PendingApprovalQueue>,
        approvers: Arc<ApproverRegistry>,
        outbound: Arc<OutboundDispatcher>,
    }

    fn rig(chat: Option<&str>) -> Rig {
        let dir = tempfile::tempdir().unwrap();
        let approvers = ApproverRegistry::open(&dir.path().join("approvers.db")).unwrap();
        if let Some(c) = chat {
            approvers.set_approval_conversation(SLACK, c).unwrap();
        }
        Rig {
            _dir: dir,
            queue: Arc::new(PendingApprovalQueue::new()),
            approvers: Arc::new(approvers),
            outbound: Arc::new(OutboundDispatcher::new()),
        }
    }

    fn connect(rig: &Rig) -> IpcFrameReader {
        let (gateway_end, adapter_end) = test_pair().unwrap();
        let (_, writer) = split_stream(gateway_end);
        let (reader, _) = split_stream(adapter_end);
        rig.outbound
            .register(SLACK, Arc::new(AsyncMutex::new(writer)));
        reader
    }

    fn gate(rig: &Rig, timeout: Duration) -> SlackApprovalGate {
        SlackApprovalGate::with_timeout(
            rig.queue.clone(),
            rig.approvers.clone(),
            rig.outbound.clone(),
            timeout,
        )
    }

    /// The card: request id, target, trigger message, model text and
    /// whether context was withheld.
    async fn read_card(reader: &mut IpcFrameReader) -> (String, String, String, String, bool) {
        let msg = reader.read_message().await.unwrap();
        let frame::ApprovalRequest(card) = msg
            .get_root::<frame::Reader<'_>>()
            .unwrap()
            .which()
            .unwrap()
        else {
            panic!("expected an ApprovalRequest");
        };
        let card = card.unwrap();
        let text = |t: capnp::text::Reader<'_>| t.to_string().unwrap();
        (
            text(card.get_request_id().unwrap()),
            text(card.get_target_conversation_id().unwrap()),
            text(card.get_trigger_message().unwrap()),
            text(card.get_assistant_text().unwrap()),
            card.get_context_withheld(),
        )
    }

    /// The `closed` notice that follows the end of a request.
    async fn read_closed(reader: &mut IpcFrameReader) -> String {
        let msg = reader.read_message().await.unwrap();
        let frame::ApprovalDecisionResult(r) = msg
            .get_root::<frame::Reader<'_>>()
            .unwrap()
            .which()
            .unwrap()
        else {
            panic!("expected an ApprovalDecisionResult");
        };
        let r = r.unwrap();
        assert_eq!(r.get_press_id().unwrap().to_str().unwrap(), "");
        assert_eq!(
            r.get_outcome().unwrap(),
            approval_decision_result::Outcome::Closed
        );
        r.get_request_id().unwrap().to_string().unwrap()
    }

    /// With no approval chat set, the card goes to the conversation the
    /// request came from, with the requester's message on it.
    #[tokio::test]
    async fn with_no_approval_chat_the_card_goes_to_the_requesting_conversation() {
        let rig = rig(None);
        let mut reader = connect(&rig);
        let g = gate(&rig, Duration::from_secs(5));
        let waiting = tokio::spawn(async move { g.request_approval(&asked(DM)).await });

        let (request_id, target, trigger, text, withheld) = read_card(&mut reader).await;
        assert_eq!(target, DM);
        assert_eq!(
            (trigger.as_str(), text.as_str()),
            ("what time is it?", "Checking.")
        );
        assert!(!withheld);
        assert_eq!(
            rig.queue
                .show(&request_id)
                .unwrap()
                .prompt_conversation
                .as_deref(),
            Some(DM)
        );

        let actor = DecisionActor::new("U07P53Y41FF").with_display("davi");
        rig.queue.resolve(
            &request_id,
            PendingDecision::Allow {
                actor: Some(actor.clone()),
            },
        );
        assert_eq!(
            waiting.await.unwrap(),
            ApprovalOutcome::Approved { actor: Some(actor) }
        );
        assert_eq!(read_closed(&mut reader).await, request_id);
    }

    /// With an approval chat set, the card goes there, and the message
    /// that triggered the turn and the model's text are left out.
    #[tokio::test]
    async fn the_approval_chat_gets_the_card_without_the_requesters_message() {
        let rig = rig(Some(APPROVAL_CHAT));
        let mut reader = connect(&rig);
        let g = gate(&rig, Duration::from_secs(5));
        let waiting = tokio::spawn(async move { g.request_approval(&asked(DM)).await });

        let (request_id, target, trigger, text, withheld) = read_card(&mut reader).await;
        assert_eq!(target, APPROVAL_CHAT);
        assert_eq!((trigger.as_str(), text.as_str()), ("", ""));
        assert!(withheld);
        rig.queue.resolve(
            &request_id,
            PendingDecision::Deny {
                reason: None,
                actor: Some(DecisionActor::new("U07P53Y41FF")),
            },
        );
        assert!(matches!(
            waiting.await.unwrap(),
            ApprovalOutcome::Denied { .. }
        ));
        assert_eq!(read_closed(&mut reader).await, request_id);
    }

    /// The approval chat the request came from keeps its message.
    #[tokio::test]
    async fn a_request_from_the_approval_chat_keeps_its_message() {
        let rig = rig(Some(DM));
        let mut reader = connect(&rig);
        let g = gate(&rig, Duration::from_secs(5));
        let waiting = tokio::spawn(async move { g.request_approval(&asked(DM)).await });
        let (request_id, target, trigger, _, withheld) = read_card(&mut reader).await;
        assert_eq!(
            (target.as_str(), trigger.as_str(), withheld),
            (DM, "what time is it?", false)
        );
        rig.queue.resolve(&request_id, PendingDecision::Timeout);
        assert_eq!(waiting.await.unwrap(), ApprovalOutcome::Timeout);
    }

    /// A request from no Slack conversation, with no approval chat, is
    /// refused before anything is queued; so is one with the adapter
    /// down.
    #[tokio::test]
    async fn with_nowhere_to_ask_or_no_adapter_it_refuses_before_queueing() {
        let nowhere = rig(None);
        let _reader = connect(&nowhere);
        let mut ctx = asked(DM);
        ctx.session_id = "slackbot/webchat/c-1".into();
        assert_eq!(
            gate(&nowhere, Duration::from_secs(5))
                .request_approval(&ctx)
                .await,
            ApprovalOutcome::Timeout
        );
        assert!(nowhere.queue.is_empty());

        let down = rig(Some(APPROVAL_CHAT));
        assert_eq!(
            gate(&down, Duration::from_secs(5))
                .request_approval(&asked(DM))
                .await,
            ApprovalOutcome::Timeout
        );
        assert!(down.queue.is_empty());
    }

    /// A request nobody decides is refused, forgotten, and its card
    /// closed.
    #[tokio::test]
    async fn an_undecided_request_is_refused_forgotten_and_closed() {
        let rig = rig(None);
        let mut reader = connect(&rig);
        let outcome = gate(&rig, Duration::from_millis(50))
            .request_approval(&asked(DM))
            .await;
        assert_eq!(outcome, ApprovalOutcome::Timeout);
        let (request_id, ..) = read_card(&mut reader).await;
        assert!(rig.queue.show(&request_id).is_none());
        assert_eq!(read_closed(&mut reader).await, request_id);
    }

    /// A sub-agent's request is asked about in its root session's
    /// conversation.
    #[test]
    fn a_sub_agents_request_is_asked_in_its_root_conversation() {
        assert_eq!(
            card_conversation(None, "slackbot/slack/D0AQ1PPAGEP#sub-0").as_deref(),
            Some(DM)
        );
        assert_eq!(card_conversation(None, "slackbot/discord/123"), None);
        assert_eq!(
            card_conversation(Some(APPROVAL_CHAT.into()), "x/webchat/y").as_deref(),
            Some(APPROVAL_CHAT)
        );
    }

    #[test]
    fn the_timeout_is_300_seconds_unless_set() {
        assert_eq!(slack_timeout_from(None), Duration::from_secs(300));
        assert_eq!(slack_timeout_from(Some("0")), Duration::from_secs(300));
        assert_eq!(slack_timeout_from(Some(" 45 ")), Duration::from_secs(45));
    }

    #[test]
    fn the_source_is_the_slack_channel() {
        let rig = rig(None);
        assert_eq!(
            gate(&rig, Duration::from_secs(1)).source(),
            ApprovalSource::ChannelAdapter {
                channel: "slack".into()
            }
        );
    }
}
