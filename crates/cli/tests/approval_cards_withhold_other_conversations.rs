//! A channel approval card posted in another conversation than the one
//! the request came from carries neither the triggering message nor the
//! model's text, and says in their place that they are not shown. A
//! request raised in the approval chat itself keeps the whole card.
//!
//! Each case runs the channel's gate, reads the frame it sends, and
//! renders the card with that channel's adapter, so what is checked is
//! the text the approval chat would receive.
#![cfg(unix)]

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Mutex;
use wirken_adapter_core::approval_card::{ApprovalCard, CardStyle, WITHHELD_CONTEXT};
use wirken_agent::PermissionDenialContext;
use wirken_agent::approval_gate::ApprovalGate;
use wirken_gateway::approver_registry::ApproverRegistry;
use wirken_gateway::outbound_dispatcher::OutboundDispatcher;
use wirken_gateway::pending_approvals::{PendingApprovalQueue, PendingDecision};
use wirken_gateway::permissions::{Action, PermissionTier};
use wirken_ipc::wirken_capnp::frame;
use wirken_ipc::{split_stream, test_pair};

const PRIVATE: &str = "my landlord's name is on the lease, delete it";
const MODEL_SAID: &str = "I'll remove the lease file.";
const ARGUMENTS: &str = r#"{"command":"rm lease.pdf"}"#;

/// One channel: its name, the approval chat, a DM elsewhere, and how
/// its adapter turns the frame into a card and the card into text.
struct Channel {
    name: &'static str,
    approval_chat: &'static str,
    dm: &'static str,
    render: fn(&capnp::message::Reader<capnp::serialize::OwnedSegments>) -> (ApprovalCard, String),
}

fn discord(
    msg: &capnp::message::Reader<capnp::serialize::OwnedSegments>,
) -> (ApprovalCard, String) {
    let card = wirken_adapter_discord::convert::parse_approval_request(msg)
        .unwrap()
        .card();
    let text = card.render(CardStyle::Discord);
    (card, text)
}

fn telegram(
    msg: &capnp::message::Reader<capnp::serialize::OwnedSegments>,
) -> (ApprovalCard, String) {
    let card = wirken_adapter_telegram::convert::parse_approval_request(msg)
        .unwrap()
        .card();
    let text = card.render(CardStyle::TelegramHtml);
    (card, text)
}

fn signal(msg: &capnp::message::Reader<capnp::serialize::OwnedSegments>) -> (ApprovalCard, String) {
    let card = wirken_adapter_signal::convert::parse_approval_request(msg)
        .unwrap()
        .card();
    let text = card.render(CardStyle::Plain);
    (card, text)
}

const CHANNELS: [Channel; 3] = [
    Channel {
        name: "discord",
        approval_chat: "11223344556677889",
        dm: "99887766554433221",
        render: discord,
    },
    Channel {
        name: "telegram",
        approval_chat: "-1001234500",
        dm: "424242",
        render: telegram,
    },
    Channel {
        name: "signal",
        approval_chat: "Z3JvdXAtYXBwcm92YWxz",
        dm: "+15550001111",
        render: signal,
    },
];

fn asked(session_id: String) -> PermissionDenialContext {
    PermissionDenialContext {
        tool_name: "exec".into(),
        action: Action::ShellExec {
            pattern: "rm".into(),
        },
        requested_tier: PermissionTier::Tier2,
        agent_id: "default".into(),
        session_id,
        trigger_message: Some(PRIVATE.into()),
        arguments: Some(ARGUMENTS.into()),
        assistant_text: Some(MODEL_SAID.into()),
        exec_location: None,
        exec_network: None,
        call_id: None,
    }
}

/// The card `channel`'s gate posts for a request raised in
/// `conversation`, as its adapter reads and renders it.
async fn card_for(channel: &Channel, conversation: &str) -> (ApprovalCard, String) {
    card_in(channel, channel.approval_chat, None, conversation).await
}

/// The same with the approval chat set to `approval_chat`, and
/// `account_uuid` beside it.
async fn card_in(
    channel: &Channel,
    approval_chat: &str,
    account_uuid: Option<&str>,
    conversation: &str,
) -> (ApprovalCard, String) {
    let dir = tempfile::tempdir().unwrap();
    let approvers = Arc::new(ApproverRegistry::open(&dir.path().join("approvers.db")).unwrap());
    approvers
        .set_approval_chat(channel.name, approval_chat, account_uuid)
        .unwrap();
    let queue = Arc::new(PendingApprovalQueue::new());
    let outbound = Arc::new(OutboundDispatcher::new());
    let (gateway_end, adapter_end) = test_pair().unwrap();
    let (_, writer) = split_stream(gateway_end);
    let (mut reader, _) = split_stream(adapter_end);
    outbound.register(channel.name, Arc::new(Mutex::new(writer)));

    let timeout = Duration::from_secs(10);
    let gate: Arc<dyn ApprovalGate> = match channel.name {
        "discord" => Arc::new(
            wirken_agent::discord_approval_gate::DiscordApprovalGate::with_timeout(
                queue.clone(),
                approvers,
                outbound,
                timeout,
            ),
        ),
        "telegram" => Arc::new(
            wirken_agent::telegram_approval_gate::TelegramApprovalGate::with_timeout(
                queue.clone(),
                approvers,
                outbound,
                timeout,
            ),
        ),
        "signal" => Arc::new(
            wirken_agent::signal_approval_gate::SignalApprovalGate::with_timeout(
                queue.clone(),
                approvers,
                outbound,
                timeout,
            ),
        ),
        other => panic!("no gate for {other}"),
    };
    let ctx = asked(format!("default/{}/{conversation}", channel.name));
    let waiting = tokio::spawn(async move { gate.request_approval(&ctx).await });

    let msg = tokio::time::timeout(timeout, reader.read_message())
        .await
        .expect("the gate sends the card")
        .unwrap();
    let request_id = match msg
        .get_root::<frame::Reader<'_>>()
        .unwrap()
        .which()
        .unwrap()
    {
        frame::ApprovalRequest(r) => r.unwrap().get_request_id().unwrap().to_string().unwrap(),
        _ => panic!("expected an ApprovalRequest"),
    };
    let rendered = (channel.render)(&msg);

    let entry = queue.show(&request_id).unwrap();
    assert_eq!(
        entry.trigger_message.as_deref(),
        Some(PRIVATE),
        "the queue keeps the whole request"
    );
    queue.resolve(
        &request_id,
        PendingDecision::Deny {
            reason: None,
            actor: None,
        },
    );
    waiting.await.unwrap();
    rendered
}

#[tokio::test]
async fn a_request_from_a_dm_posts_a_card_without_its_text() {
    for channel in &CHANNELS {
        let (card, text) = card_for(channel, channel.dm).await;
        assert!(card.context_withheld, "{}", channel.name);
        assert_eq!(card.trigger_message, None, "{}", channel.name);
        assert_eq!(card.assistant_text, None, "{}", channel.name);
        assert_eq!(
            card.lines().last().unwrap().value,
            WITHHELD_CONTEXT,
            "{}",
            channel.name
        );
        assert!(!text.contains("landlord"), "{}: {text}", channel.name);
        assert!(!text.contains("lease file"), "{}: {text}", channel.name);
        assert!(text.contains("lease.pdf"), "the arguments stay: {text}");
        assert!(text.contains("shell:rm"), "the action key stays: {text}");
        assert!(text.contains("agent default requests exec"), "{text}");
    }
}

#[tokio::test]
async fn a_request_from_the_approval_chat_keeps_the_whole_card() {
    for channel in &CHANNELS {
        let (card, text) = card_for(channel, channel.approval_chat).await;
        assert!(!card.context_withheld, "{}", channel.name);
        assert_eq!(card.trigger_message.as_deref(), Some(PRIVATE));
        assert_eq!(card.assistant_text.as_deref(), Some(MODEL_SAID));
        assert!(text.contains("landlord"), "{}: {text}", channel.name);
        assert!(text.contains("lease file"), "{}: {text}", channel.name);
        assert!(!card.lines().iter().any(|l| l.value == WITHHELD_CONTEXT));
    }
}

/// A Signal approval chat set by its number and the same account's
/// UUID: a request from that account arriving by UUID keeps the whole
/// card, and another account's DM by UUID is still withheld.
#[tokio::test]
async fn a_signal_account_named_by_its_uuid_is_the_approval_chat() {
    const NUMBER: &str = "+15550002222";
    const UUID: &str = "5f1c0a3e-1111-4222-8333-444455556666";
    let signal = CHANNELS.iter().find(|c| c.name == "signal").unwrap();

    let (card, text) = card_in(signal, NUMBER, Some(UUID), UUID).await;
    assert!(!card.context_withheld, "{text}");
    assert!(text.contains("landlord"), "{text}");
    assert!(text.contains("lease file"), "{text}");

    let (card, text) = card_in(signal, NUMBER, None, UUID).await;
    assert!(
        card.context_withheld,
        "without the UUID set, a UUID is another conversation: {text}"
    );

    let (card, text) = card_in(
        signal,
        NUMBER,
        Some(UUID),
        "0a0a0a0a-1111-4222-8333-444455556666",
    )
    .await;
    assert!(card.context_withheld, "{text}");
    assert!(!text.contains("landlord"), "{text}");
    assert!(!text.contains("lease file"), "{text}");
}
