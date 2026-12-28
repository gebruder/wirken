//! Turns the last run of the gateway left without a reply.
//!
//! At start each session a channel, WebChat, a terminal or a cron job
//! talks to is read back to its last user message. One with no reply
//! after it gets a `turn_interrupted` row, and its channel is told once
//! its adapter connects. Nothing is run again. WebChat and the terminal
//! read the row off the session; a cron job has nobody to tell.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use wirken_agent::factory::conversation_from_session_id;
use wirken_audit::{
    ActorKind, AuditEvent, AuditWriter, INTERRUPTED_NOTICE_ACTOR, SessionEvent, SessionId,
    SessionLog, SessionVerifyResult, SqliteSessionLog, TrustLevel,
};
use wirken_gateway::outbound_dispatcher::OutboundDispatcher;
use wirken_gateway::terminal_sessions::TERMINAL_CHANNEL;

/// What the channel is sent.
pub const NOTICE: &str = "The previous turn did not finish: the gateway stopped before it could \
                          reply. Nothing was run again. Send the message again if you still \
                          need it.";

/// How often a notice looks for its channel's adapter.
const POLL: Duration = Duration::from_secs(1);

/// A session whose channel has still to be told.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notice {
    pub session_id: String,
    pub agent_id: String,
    pub conversation: String,
}

#[derive(Debug, Default)]
pub struct Interrupted {
    /// Rows written now.
    pub recorded: usize,
    /// By channel, the notices to send.
    pub notices: BTreeMap<String, Vec<Notice>>,
}

/// Record each unfinished turn on its session. `adapters` are the
/// registered channels, the ones a notice can be sent on.
pub fn record(log: &SqliteSessionLog, adapters: &[String]) -> Interrupted {
    let mut out = Interrupted::default();
    let sessions = match log.list_session_ids() {
        Ok(sessions) => sessions,
        Err(e) => {
            tracing::error!("could not read the sessions for interrupted turns: {e}");
            return out;
        }
    };
    for session_id in sessions {
        let mut parts = session_id.splitn(3, '/');
        let (Some(agent_id), Some(channel)) = (parts.next(), parts.next()) else {
            continue;
        };
        let has_adapter = adapters.iter().any(|a| a == channel);
        if !has_adapter && !["webchat", "cron", TERMINAL_CHANNEL].contains(&channel) {
            continue;
        }
        // A sub-agent's lane is its root's turn.
        if wirken_agent::factory::root_session_id(&session_id) != session_id {
            continue;
        }
        let Some(conversation) = conversation_from_session_id(&session_id, channel) else {
            continue;
        };
        let turn = match log.unfinished_turn(&session_id, agent_id, channel, &conversation) {
            Ok(Some(turn)) => turn,
            Ok(None) => continue,
            Err(e) => {
                tracing::error!("could not read session {session_id} for an interrupted turn: {e}");
                continue;
            }
        };
        if !turn.recorded {
            if let Err(e) = write_row(log, &session_id, agent_id, turn.message_seq) {
                tracing::error!("interrupted turn in session {session_id} not recorded: {e}");
                continue;
            }
            out.recorded += 1;
        }
        if has_adapter {
            out.notices
                .entry(channel.to_string())
                .or_default()
                .push(Notice {
                    agent_id: agent_id.to_string(),
                    conversation,
                    session_id: session_id.clone(),
                });
        }
    }
    out
}

/// A session that no longer verifies is left as it is: a row added
/// after a cut would extend the shortened chain.
fn write_row(
    log: &SqliteSessionLog,
    session_id: &str,
    agent_id: &str,
    message_seq: u64,
) -> anyhow::Result<()> {
    let handle = log.handle_for(SessionId::new(session_id.to_string()));
    match log.verify_to_recorded_head(&handle)? {
        SessionVerifyResult::Broken { .. } => anyhow::bail!("its chain does not verify"),
        SessionVerifyResult::Ok { .. } | SessionVerifyResult::Empty => {}
    }
    log.append(
        &handle,
        TrustLevel::System,
        SessionEvent::TurnInterrupted {
            agent_id: agent_id.to_string(),
            message_seq,
        },
    )?;
    Ok(())
}

/// Tell each channel, once its adapter connects. A notice not sent
/// before the gateway stops is sent by the next start.
pub async fn tell_channels(
    mut notices: BTreeMap<String, Vec<Notice>>,
    dispatcher: Arc<OutboundDispatcher>,
    log: Arc<SqliteSessionLog>,
    audit: Arc<AuditWriter>,
) {
    while !notices.is_empty() {
        let connected: Vec<String> = notices
            .keys()
            .filter(|c| dispatcher.writer_for(c).is_some())
            .cloned()
            .collect();
        for channel in connected {
            let Some(writer) = dispatcher.writer_for(&channel) else {
                continue;
            };
            let mut unsent = Vec::new();
            for notice in notices.remove(&channel).unwrap_or_default() {
                // The conversation may have moved on since the scan.
                let open = log.unfinished_turn(
                    &notice.session_id,
                    &notice.agent_id,
                    &channel,
                    &notice.conversation,
                );
                if !matches!(open, Ok(Some(turn)) if turn.recorded) {
                    continue;
                }
                let target = format!("{channel}:out:{}", uuid::Uuid::new_v4());
                let frame =
                    super::run::outbound_push(&channel, &notice.conversation, "", NOTICE, &target);
                if let Err(e) = writer.lock().await.write_message(&frame).await {
                    tracing::warn!("interrupted-turn notice on '{channel}' not sent: {e}");
                    unsent.push(notice);
                    continue;
                }
                let row = AuditEvent::new(
                    ActorKind::Service,
                    INTERRUPTED_NOTICE_ACTOR,
                    "message.outbound",
                    &target,
                )
                .with_channel(&channel)
                .with_session(&notice.conversation)
                .with_detail(serde_json::json!({ "content": NOTICE }));
                if let Err(e) = audit.log(row).await {
                    tracing::error!("interrupted-turn notice on '{channel}' not recorded: {e}");
                }
            }
            if !unsent.is_empty() {
                notices.insert(channel, unsent);
            }
        }
        tokio::time::sleep(POLL).await;
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use tokio::sync::Mutex;
    use wirken_ipc::wirken_capnp::frame;
    use wirken_ipc::{split_stream, test_pair};

    fn log_at(dir: &std::path::Path) -> Arc<SqliteSessionLog> {
        Arc::new(SqliteSessionLog::open(&dir.join("audit.db")).unwrap())
    }

    fn add(log: &SqliteSessionLog, session: &str, event: SessionEvent) {
        log.append(
            &log.handle_for(SessionId::new(session.to_string())),
            TrustLevel::User,
            event,
        )
        .unwrap();
    }

    fn user(text: &str) -> SessionEvent {
        SessionEvent::UserMessage {
            content: text.into(),
            inbound_id: Some(format!("in-{text}")),
            adapter_id: None,
            sender_id: None,
        }
    }

    fn reply() -> SessionEvent {
        SessionEvent::AssistantMessage {
            content: "done".into(),
            agent_id: "default".into(),
        }
    }

    fn interruptions(log: &SqliteSessionLog, session: &str) -> Vec<u64> {
        log.get_since(&log.handle_for(SessionId::new(session.to_string())), 0)
            .unwrap()
            .into_iter()
            .filter_map(|r| match r.event {
                SessionEvent::TurnInterrupted { message_seq, .. } => Some(message_seq),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn a_message_with_no_reply_is_recorded_once() {
        let tmp = tempfile::tempdir().unwrap();
        let log = log_at(tmp.path());
        for s in [
            "default/telegram/7",
            "default/webchat/c-1",
            "default/cron/j",
        ] {
            add(&log, s, user("a"));
            add(&log, s, reply());
            add(&log, s, user("b"));
        }
        add(&log, "default/telegram/8", user("a"));
        add(&log, "default/telegram/8", reply());
        add(&log, "default/telegram/9", user("a"));
        add(
            &log,
            "default/telegram/9",
            SessionEvent::TurnCancelled {
                cancelled_by: "x".into(),
                approvals_denied: 0,
            },
        );
        // Lanes the gateway holds no conversation on.
        for s in ["default", "lyrik-r/walk/sink", "default/telegram/8#sub-1"] {
            add(&log, s, user("a"));
        }

        let first = record(&log, &["telegram".into()]);
        assert_eq!(first.recorded, 3);
        assert_eq!(interruptions(&log, "default/telegram/7"), [2]);
        assert_eq!(interruptions(&log, "default/webchat/c-1"), [2]);
        assert_eq!(interruptions(&log, "default/cron/j"), [2]);
        assert_eq!(first.notices.len(), 1);
        assert_eq!(first.notices["telegram"][0].conversation, "7");

        // Not told yet: the next start sends the notice, with no new row.
        let second = record(&log, &["telegram".into()]);
        assert_eq!(second.recorded, 0);
        assert_eq!(second.notices, first.notices);
        assert_eq!(interruptions(&log, "default/telegram/7"), [2]);

        // A later message with no reply is a turn of its own.
        add(&log, "default/webchat/c-1", user("c"));
        assert_eq!(record(&log, &[]).recorded, 1);
    }

    #[tokio::test]
    async fn a_turn_that_ended_in_an_error_is_not_interrupted() {
        let tmp = tempfile::tempdir().unwrap();
        let log = log_at(tmp.path());
        let (audit, task) = AuditWriter::new(&tmp.path().join("audit.db")).unwrap();
        for (conversation, actor) in [("7", "default"), ("8", "orchestrator")] {
            add(&log, &format!("default/telegram/{conversation}"), user("a"));
            audit
                .log(
                    AuditEvent::new(ActorKind::Agent, actor, "message.outbound", "t")
                        .with_channel("telegram")
                        .with_session(conversation),
                )
                .await
                .unwrap();
        }
        drop(audit);
        task.await.unwrap();
        let found = record(&log, &["telegram".into()]);
        assert_eq!(found.recorded, 1);
        assert_eq!(found.notices["telegram"][0].conversation, "8");
    }

    #[tokio::test]
    async fn the_channel_is_told_once_its_adapter_connects() {
        let tmp = tempfile::tempdir().unwrap();
        let log = log_at(tmp.path());
        add(&log, "default/telegram/7", user("a"));
        let found = record(&log, &["telegram".into()]);

        let (audit, task) = AuditWriter::new(&tmp.path().join("audit.db")).unwrap();
        let audit = Arc::new(audit);
        let dispatcher = Arc::new(OutboundDispatcher::new());
        let telling = tokio::spawn(tell_channels(
            found.notices,
            dispatcher.clone(),
            log.clone(),
            audit.clone(),
        ));
        let (adapter_end, gateway_end) = test_pair().unwrap();
        let (_gateway_reader, gateway_writer) = split_stream(gateway_end);
        let (mut adapter_reader, _adapter_writer) = split_stream(adapter_end);
        dispatcher.register("telegram", Arc::new(Mutex::new(gateway_writer)));

        let msg = adapter_reader.read_message().await.unwrap();
        match msg
            .get_root::<frame::Reader<'_>>()
            .unwrap()
            .which()
            .unwrap()
        {
            frame::Outbound(o) => {
                let o = o.unwrap();
                assert_eq!(o.get_conversation_id().unwrap().to_str().unwrap(), "7");
                assert_eq!(o.get_text().unwrap().to_str().unwrap(), NOTICE);
            }
            _ => panic!("expected an outbound frame"),
        }
        telling.await.unwrap();
        drop(audit);
        task.await.unwrap();

        let next = record(&log, &["telegram".into()]);
        assert_eq!(next.recorded, 0);
        assert!(next.notices.is_empty());
    }
}
