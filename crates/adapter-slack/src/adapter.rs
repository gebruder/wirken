use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

use slack_morphism::prelude::*;
use tokio::sync::{Mutex, oneshot};

use wirken_adapter_core::approval::{self, ApprovalPayload, Decision};
use wirken_adapter_core::approval_card::CardStyle;
use wirken_adapter_core::{OutboundFormatter, SlackFormatter};
use wirken_ipc::wirken_capnp::frame;
use wirken_ipc::{
    AdapterIdentity, IpcFrameReader, IpcFrameWriter, connect, perform_adapter_handshake,
    split_stream,
};

use crate::convert;
use crate::error::SlackError;

/// Shared context threaded through the Slack Socket Mode listener.
/// Carries the inbound event forwarder plus the bot's self-identity
/// (user id + bot id) so [`convert::from_push_event`] can drop the
/// bot's own messages from `message.im` events instead of forwarding
/// them to the agent — Slack delivers a bot's own outbound back
/// through `message.im` and the agent treats every one as fresh user
/// input, generating a reply, which Slack delivers back, ad infinitum.
///
/// Also carries the IPC writer, bot token and posted cards for the
/// interaction-event callback. Block-action presses produce
/// `ApprovalDecision` frames that go directly to the IPC writer
/// (independent of push-event ordering); the gateway's answer settles
/// the card and the reply only the presser sees.
struct SlackBotContext {
    tx: tokio::sync::mpsc::Sender<convert::SlackInbound>,
    identity: convert::SlackBotIdentity,
    writer: Arc<Mutex<IpcFrameWriter>>,
    bot_token: String,
    cards: Arc<Mutex<Cards>>,
}

/// How long a press waits for the gateway's answer before the presser
/// is told there was none.
const PRESS_ANSWER_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// What the gateway made of a press, or of a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PressOutcome {
    /// The decision resolved the request.
    Accepted,
    /// The presser is not on the approver list; the request stays open.
    NotApprover,
    /// The press came from another conversation than the card's; the
    /// request stays open.
    Misplaced,
    /// No pending request has the card's id: it was decided elsewhere,
    /// timed out or withdrawn.
    Closed,
}

/// A card posted in Slack: where it is, the text it shows, and whether
/// it still offers its buttons.
#[derive(Debug, Clone)]
pub(crate) struct PostedCard {
    channel: String,
    ts: String,
    body: String,
    closed: bool,
    /// Closed by an answer to a press still waiting, which redraws it
    /// with who pressed.
    redraw_for_press: bool,
}

/// The cards this adapter posted, keyed by request id, and the presses
/// forwarded to the gateway and waiting for its answer, keyed by press
/// id. A press the gateway refuses leaves its card live; an accepted or
/// closed one closes it.
#[derive(Default)]
pub(crate) struct Cards {
    posted: HashMap<String, PostedCard>,
    waiting: HashMap<String, (String, oneshot::Sender<PressOutcome>)>,
}

/// Where a press stands before anything is sent.
pub(crate) enum PressStart {
    /// The card is closed, or was not posted by this adapter.
    Closed,
    /// Forward the press; the gateway's answer arrives here.
    Forward(oneshot::Receiver<PressOutcome>),
}

impl Cards {
    pub(crate) fn posted(&mut self, request_id: &str, channel: &str, ts: &str, body: &str) {
        self.posted.insert(
            request_id.to_string(),
            PostedCard {
                channel: channel.to_string(),
                ts: ts.to_string(),
                body: body.to_string(),
                closed: false,
                redraw_for_press: false,
            },
        );
    }

    /// A press on `request_id`'s card; `press_id` is unique to it.
    pub(crate) fn start(&mut self, request_id: &str, press_id: &str) -> PressStart {
        match self.posted.get(request_id) {
            Some(card) if !card.closed => {
                let (tx, rx) = oneshot::channel();
                self.waiting
                    .insert(press_id.to_string(), (request_id.to_string(), tx));
                PressStart::Forward(rx)
            }
            _ => PressStart::Closed,
        }
    }

    /// The gateway's answer to `press_id`. An accepted or closed answer
    /// closes the card as it is read, so a press that starts after it
    /// finds the card closed. The press waiting on the answer redraws
    /// the card ([`Self::take_redraw`]); one that stopped waiting
    /// leaves that to the caller, to whom the card is returned.
    pub(crate) fn answer(
        &mut self,
        press_id: &str,
        request_id: &str,
        outcome: PressOutcome,
    ) -> Option<PostedCard> {
        let closes = matches!(outcome, PressOutcome::Accepted | PressOutcome::Closed);
        let waiter = self.waiting.remove(press_id);
        let card = self
            .posted
            .get_mut(request_id)
            .filter(|card| closes && !card.closed);
        let redraw = match (card, &waiter) {
            (Some(card), Some(_)) => {
                card.closed = true;
                card.redraw_for_press = true;
                None
            }
            (Some(card), None) => {
                card.closed = true;
                Some(card.clone())
            }
            (None, _) => None,
        };
        if let Some((_, tx)) = waiter {
            let _ = tx.send(outcome);
        }
        redraw
    }

    /// The card a press's answer closed, once, for that press to redraw.
    pub(crate) fn take_redraw(&mut self, request_id: &str) -> Option<PostedCard> {
        let card = self.posted.get_mut(request_id)?;
        std::mem::take(&mut card.redraw_for_press).then(|| card.clone())
    }

    /// The gate's word that `request_id` is no longer open. Closes its
    /// card and returns it to be redrawn, unless a press is waiting on
    /// it, whose answer settles the card, or the card is closed already.
    pub(crate) fn request_closed(&mut self, request_id: &str) -> Option<PostedCard> {
        if self.waiting.values().any(|(r, _)| r == request_id) {
            return None;
        }
        let card = self.posted.get_mut(request_id)?;
        if card.closed {
            return None;
        }
        card.closed = true;
        Some(card.clone())
    }

    /// A press that stopped waiting.
    pub(crate) fn forget(&mut self, press_id: &str) {
        self.waiting.remove(press_id);
    }
}

/// The reply only the presser sees, once the gateway has answered, or
/// `None` when it did not.
pub(crate) fn press_reply(outcome: Option<PressOutcome>, is_allow: bool) -> &'static str {
    match outcome {
        Some(PressOutcome::Accepted) if is_allow => "Approved",
        Some(PressOutcome::Accepted) => "Denied",
        Some(PressOutcome::NotApprover) => "You are not an approver for this request.",
        Some(PressOutcome::Misplaced) => "This request cannot be decided from this channel.",
        Some(PressOutcome::Closed) => "This request is no longer open.",
        None => "The gateway did not answer. The request is still open.",
    }
}

/// The line a closed card shows in place of its buttons.
pub(crate) fn closed_line(outcome: PressOutcome, is_allow: bool, presser: &str) -> String {
    match outcome {
        PressOutcome::Accepted if is_allow => format!("Approved by <@{presser}>."),
        PressOutcome::Accepted => format!("Denied by <@{presser}>."),
        _ => "This request is no longer open.".to_string(),
    }
}

/// Slack adapter: bridges Slack API <-> Wirken gateway IPC.
/// Uses Socket Mode (WebSocket) — no public URL required.
pub struct SlackAdapter {
    identity: AdapterIdentity,
    bot_token: String,
    app_token: String,
}

impl SlackAdapter {
    pub fn new(identity: AdapterIdentity, bot_token: String, app_token: String) -> Self {
        Self {
            identity,
            bot_token,
            app_token,
        }
    }

    /// Connect to the gateway, authenticate, then run the Slack client.
    pub async fn run(&self, socket_path: &Path) -> Result<(), SlackError> {
        tracing::info!("Connecting to gateway at {}", socket_path.display());
        let stream = connect(socket_path).await?;
        let (mut reader, mut writer) = split_stream(stream);

        tracing::info!("Performing handshake as '{}'", self.identity.adapter_id());
        perform_adapter_handshake(&mut reader, &mut writer, &self.identity).await?;
        tracing::info!("Handshake complete");

        let writer = Arc::new(Mutex::new(writer));
        let cards: Arc<Mutex<Cards>> = Arc::default();

        // Spawn outbound handler (gateway -> Slack)
        let outbound_writer = writer.clone();
        let outbound_bot_token = self.bot_token.clone();
        let outbound_cards = cards.clone();
        let outbound_handle = tokio::spawn(async move {
            handle_outbound(reader, outbound_bot_token, outbound_writer, outbound_cards).await;
        });

        // Spawn heartbeat
        let hb_writer = writer.clone();
        let hb_handle = tokio::spawn(async move {
            heartbeat_loop(hb_writer).await;
        });

        // Run Socket Mode listener
        tracing::info!("Starting Slack Socket Mode");

        let client = SlackClient::new(
            SlackClientHyperConnector::new()
                .map_err(|e| SlackError::Slack(format!("connector: {e}")))?,
        );

        // Resolve the bot's own Slack user id once at connect time.
        // `auth.test` returns the bot-user id that Slack uses in
        // `<@Uxxx>` mention syntax. Storing it here lets the event
        // handler match exact mentions of the bot rather than any
        // user mention. If auth.test fails the adapter refuses to
        // start: running without bot_user_id means we would either
        // accept every mention (the bug we are fixing) or drop
        // every mention.
        let bot_token = make_token(&self.bot_token);
        let auth_client = Arc::new(SlackClient::new(
            SlackClientHyperConnector::new()
                .map_err(|e| SlackError::Slack(format!("connector: {e}")))?,
        ));
        let auth_session = auth_client.open_session(&bot_token);
        let auth_resp = auth_session
            .auth_test()
            .await
            .map_err(|e| SlackError::Slack(format!("auth.test: {e}")))?;
        let bot_user_id = auth_resp.user_id.0.clone();
        let bot_id = auth_resp.bot_id.as_ref().map(|b| b.0.clone());
        tracing::info!(
            "Slack bot identity resolved: user_id={bot_user_id} bot_id={}",
            bot_id.as_deref().unwrap_or("(none)")
        );

        // Use a channel to bridge Socket Mode events to our IPC writer
        let (event_tx, mut event_rx) = tokio::sync::mpsc::channel::<convert::SlackInbound>(256);

        // Spawn event processor
        let event_writer = writer.clone();
        let event_handle = tokio::spawn(async move {
            while let Some(inbound) = event_rx.recv().await {
                if !convert::should_process(&inbound) {
                    continue;
                }

                let mut capnp_msg = capnp::message::Builder::new_default();
                convert::slack_to_inbound(&inbound, &mut capnp_msg);

                let mut w: tokio::sync::MutexGuard<'_, IpcFrameWriter> = event_writer.lock().await;
                if let Err(e) = w.write_message(&capnp_msg).await {
                    tracing::error!("Failed to send inbound to gateway: {e}");
                }
            }
        });

        let ctx = SlackBotContext {
            tx: event_tx,
            identity: convert::SlackBotIdentity {
                user_id: bot_user_id,
                bot_id,
            },
            writer: writer.clone(),
            bot_token: self.bot_token.clone(),
            cards,
        };
        let listener_env = Arc::new(
            SlackClientEventsListenerEnvironment::new(Arc::new(client)).with_user_state(ctx),
        );

        let callbacks = SlackSocketModeListenerCallbacks::new()
            .with_push_events(
                |event: SlackPushEventCallback, _client: Arc<SlackHyperClient>, states| async move {
                    tracing::info!("Slack push event received");
                    let state_lock = states.read().await;
                    if let Some(ctx) = state_lock.get_user_state::<SlackBotContext>() {
                        process_push_event(event, &ctx.tx, &ctx.identity).await;
                    } else {
                        tracing::warn!("No SlackBotContext in user state");
                    }
                    Ok(())
                },
            )
            .with_interaction_events(
                |event: SlackInteractionEvent, client: Arc<SlackHyperClient>, states| async move {
                    let state_lock = states.read().await;
                    if let Some(ctx) = state_lock.get_user_state::<SlackBotContext>() {
                        // Slack wants the envelope acknowledged within
                        // three seconds, and it is when this returns;
                        // the gateway's answer is waited for apart.
                        let (writer, token, cards) =
                            (ctx.writer.clone(), ctx.bot_token.clone(), ctx.cards.clone());
                        tokio::spawn(async move {
                            process_interaction_event(event, client, writer, token, cards).await;
                        });
                    } else {
                        tracing::warn!("No SlackBotContext in user state for interaction event");
                    }
                    Ok(())
                },
            );

        let socket_listener = SlackClientSocketModeListener::new(
            &SlackClientSocketModeConfig::new(),
            Arc::clone(&listener_env),
            callbacks,
        );

        let app_token = make_token(&self.app_token);
        socket_listener
            .listen_for(&app_token)
            .await
            .map_err(|e| SlackError::Slack(format!("socket mode register: {e}")))?;

        // `listen_for` only registers the app token with the clients
        // manager; it does not open a WSS connection. `start()` is
        // what drives the WSS handshake. Done explicitly rather than
        // via `serve()` so the adapter owns its own shutdown
        // ordering: ctrl_c here, then shutdown(), then abort the
        // task handles below — instead of nesting slack-morphism's
        // `await_term_signals` under our task supervision.
        socket_listener.start().await;
        tracing::info!("Slack Socket Mode WSS connection started");

        tokio::signal::ctrl_c().await.ok();

        tracing::info!("Slack Socket Mode shutdown initiated");
        socket_listener.shutdown().await;

        outbound_handle.abort();
        hb_handle.abort();
        event_handle.abort();
        Ok(())
    }
}

/// Process a push event and send to the event channel.
async fn process_push_event(
    event: SlackPushEventCallback,
    tx: &tokio::sync::mpsc::Sender<convert::SlackInbound>,
    identity: &convert::SlackBotIdentity,
) {
    // All filtering — bot self-message drop, subtype allowlist, empty
    // text, missing sender — lives in `convert::from_push_event` so
    // it can be unit-tested without spinning up the listener.
    let Some(inbound) = convert::from_push_event(&event, identity) else {
        return;
    };
    let _ = tx.send(inbound).await;
}

/// Handle a Socket Mode interaction event (button presses, modal
/// submissions, etc.). Only `BlockActions` is wired; other variants
/// drop. Each action decodes its `action_id` under the cross-adapter
/// encoding from `wirken_adapter_core::approval` and goes to the
/// gateway as an `ApprovalDecision` carrying a press id.
///
/// Authorization is gateway-side; the adapter forwards every press on
/// a card it has not closed. An accepted decision closes the card: its
/// buttons give way to a line naming who decided. A press the gateway
/// refuses leaves the card live, and the presser alone is told why,
/// as on Discord. A press on a closed card is told so and sends
/// nothing.
async fn process_interaction_event(
    event: SlackInteractionEvent,
    client: Arc<SlackHyperClient>,
    writer: Arc<Mutex<IpcFrameWriter>>,
    bot_token: String,
    cards: Arc<Mutex<Cards>>,
) {
    let SlackInteractionEvent::BlockActions(press) = event else {
        return;
    };
    let Some(user) = press.user else {
        tracing::warn!("slack interaction: BlockActions missing user; dropping");
        return;
    };
    let Some(actions) = press.actions else {
        tracing::debug!("slack interaction: BlockActions has no actions array; dropping");
        return;
    };
    let channel = press
        .channel
        .as_ref()
        .map(|c| c.id.clone())
        .or_else(|| match &press.container {
            SlackInteractionActionContainer::Message(m) => m.channel_id.clone(),
            _ => None,
        });
    let Some(channel) = channel else {
        // A decision is matched to the conversation its card was posted
        // in; a press that names none could not be.
        tracing::warn!(
            user = %user.id.0,
            "slack interaction: BlockActions missing channel; dropping"
        );
        return;
    };
    let session = PressSession {
        client: &client,
        bot_token: &bot_token,
        writer: &writer,
        cards: &cards,
    };
    for (n, action) in actions.iter().enumerate() {
        let press_id = format!("{}-{n}", press.trigger_id.0);
        session
            .press(&action.action_id.0, &user, &channel, &press_id)
            .await;
    }
}

/// What one press needs to reach the gateway and to answer the presser.
struct PressSession<'a> {
    client: &'a Arc<SlackHyperClient>,
    bot_token: &'a str,
    writer: &'a Arc<Mutex<IpcFrameWriter>>,
    cards: &'a Arc<Mutex<Cards>>,
}

impl PressSession<'_> {
    async fn press(
        &self,
        action_id: &str,
        user: &SlackBasicUserInfo,
        channel: &SlackChannelId,
        press_id: &str,
    ) {
        let payload = match approval::decode(action_id) {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!(
                    user = %user.id.0,
                    action_id = %action_id,
                    error = %e,
                    "slack interaction: unrecognized action_id; dropping"
                );
                return;
            }
        };
        let is_allow = matches!(payload.decision, Decision::Allow);
        let answer = match self.cards.lock().await.start(&payload.request_id, press_id) {
            PressStart::Closed => {
                self.ephemeral(channel, &user.id, "This request is no longer open.")
                    .await;
                return;
            }
            PressStart::Forward(answer) => answer,
        };

        let user_display = user
            .username
            .clone()
            .or_else(|| user.name.clone())
            .unwrap_or_else(|| user.id.0.clone());
        let mut capnp_msg = capnp::message::Builder::new_default();
        convert::build_approval_decision(
            &mut capnp_msg,
            &payload.request_id,
            is_allow,
            &user.id.0,
            &user_display,
            &channel.0,
            press_id,
        );
        let sent = self.writer.lock().await.write_message(&capnp_msg).await;
        if let Err(e) = sent {
            tracing::error!("slack interaction: failed to send ApprovalDecision to gateway: {e}");
            self.cards.lock().await.forget(press_id);
            self.ephemeral(channel, &user.id, press_reply(None, is_allow))
                .await;
            return;
        }

        let outcome = match tokio::time::timeout(PRESS_ANSWER_WAIT, answer).await {
            Ok(Ok(outcome)) => Some(outcome),
            _ => {
                self.cards.lock().await.forget(press_id);
                tracing::warn!(
                    request_id = %payload.request_id,
                    "slack interaction: no answer from the gateway; card left live"
                );
                None
            }
        };
        // `answer` closed the card as it was read; redraw it here, with
        // who decided, where this press is the one that closed it.
        if let Some(outcome) = outcome
            && matches!(outcome, PressOutcome::Accepted | PressOutcome::Closed)
            && let Some(card) = self.cards.lock().await.take_redraw(&payload.request_id)
        {
            let line = closed_line(outcome, is_allow, &user.id.0);
            redraw_closed(self.client, self.bot_token, &card, &line).await;
        }
        self.ephemeral(channel, &user.id, press_reply(outcome, is_allow))
            .await;
    }

    async fn ephemeral(&self, channel: &SlackChannelId, user: &SlackUserId, text: &str) {
        post_ephemeral(
            self.client,
            self.bot_token,
            channel.clone(),
            user.clone(),
            text,
        )
        .await;
    }
}

async fn post_ephemeral(
    client: &Arc<SlackHyperClient>,
    bot_token: &str,
    channel: SlackChannelId,
    user: SlackUserId,
    text: &str,
) {
    let token = make_token(bot_token);
    let session = client.open_session(&token);
    let content = SlackMessageContent::new().with_text(text.to_string());
    let req = SlackApiChatPostEphemeralRequest::new(channel, user, content);
    if let Err(e) = session.chat_post_ephemeral(&req).await {
        // A reply that did not land does not undo the decision.
        tracing::debug!("slack interaction: postEphemeral failed: {e}");
    }
}

/// Replace a closed card's buttons with `line`.
async fn redraw_closed(
    client: &Arc<SlackHyperClient>,
    bot_token: &str,
    card: &PostedCard,
    line: &str,
) {
    let token = make_token(bot_token);
    let session = client.open_session(&token);
    if let Err(e) = session.chat_update(&closed_card_update(card, line)).await {
        tracing::warn!(
            channel = %card.channel,
            error = %e,
            "slack approval: could not close the card; its buttons stay, and a press on them \
             is told the request is no longer open"
        );
    }
}

/// Handle outbound messages from gateway and send via Slack Web API.
async fn handle_outbound(
    mut reader: IpcFrameReader,
    bot_token: String,
    writer: Arc<Mutex<IpcFrameWriter>>,
    cards: Arc<Mutex<Cards>>,
) {
    let client = SlackClient::new(SlackClientHyperConnector::new().expect("slack connector"));
    let token = make_token(&bot_token);
    let session = client.open_session(&token);

    loop {
        let msg = match reader.read_message().await {
            Ok(msg) => msg,
            Err(wirken_ipc::IpcError::ConnectionClosed) => {
                tracing::info!("Gateway connection closed");
                break;
            }
            Err(e) => {
                tracing::error!("IPC read error: {e}");
                break;
            }
        };

        let action = {
            let frame_reader = match msg.get_root::<frame::Reader<'_>>() {
                Ok(r) => r,
                Err(e) => {
                    tracing::error!("Failed to parse frame: {e}");
                    continue;
                }
            };

            match frame_reader.which() {
                Ok(frame::Outbound(_)) => match convert::parse_outbound(&msg) {
                    Ok(fields) => FrameAction::SendMessage(fields),
                    Err(e) => {
                        tracing::error!("Failed to parse outbound: {e}");
                        FrameAction::Skip
                    }
                },
                Ok(frame::ApprovalRequest(_)) => match convert::parse_approval_request(&msg) {
                    Ok(fields) => FrameAction::SendApprovalRequest(fields),
                    Err(e) => {
                        tracing::error!("Failed to parse approval request: {e}");
                        FrameAction::Skip
                    }
                },
                Ok(frame::ApprovalDecisionResult(_)) => {
                    match convert::parse_decision_result(&msg) {
                        Ok(fields) => FrameAction::DecisionResult(fields),
                        Err(e) => {
                            tracing::error!("Failed to parse approval decision result: {e}");
                            FrameAction::Skip
                        }
                    }
                }
                Ok(frame::Heartbeat(_)) => FrameAction::Skip,
                Ok(_) => FrameAction::Skip,
                Err(e) => {
                    tracing::error!("Frame variant error: {e}");
                    FrameAction::Skip
                }
            }
        };

        match action {
            FrameAction::SendMessage(fields) => {
                let channel: SlackChannelId = fields.channel_id.into();
                // Render the agent's markdown into Slack mrkdwn before
                // handing it to the SDK. Without this, `**bold**`,
                // `[text](url)`, GFM tables, and `# headings` reach
                // Slack as literal text rather than rendered markup.
                let rendered = SlackFormatter.format(&fields.text);
                let content = SlackMessageContent::new().with_text(rendered);
                let mut req = SlackApiChatPostMessageRequest::new(channel, content);

                if let Some(ref ts) = fields.thread_ts {
                    req = req.with_thread_ts(SlackTs(ts.clone()));
                }

                let (success, msg_id, error) = match session.chat_post_message(&req).await {
                    Ok(resp) => (true, resp.ts.0.clone(), String::new()),
                    Err(e) => (false, String::new(), e.to_string()),
                };

                let mut result_msg = capnp::message::Builder::new_default();
                convert::build_outbound_result(
                    &mut result_msg,
                    success,
                    &msg_id,
                    &error,
                    &fields.correlation_id,
                );
                let mut w: tokio::sync::MutexGuard<'_, IpcFrameWriter> = writer.lock().await;
                if let Err(e) = w.write_message(&result_msg).await {
                    tracing::error!("Failed to send outbound result: {e}");
                }
            }
            FrameAction::SendApprovalRequest(fields) => {
                send_approval_request(&session, &writer, &cards, fields).await;
            }
            FrameAction::DecisionResult(result) => {
                // An empty press id is the gate saying the request is no
                // longer open; any other is the answer to one press.
                let closed = if result.press_id.is_empty() {
                    cards.lock().await.request_closed(&result.request_id)
                } else {
                    cards
                        .lock()
                        .await
                        .answer(&result.press_id, &result.request_id, result.outcome)
                };
                if let Some(card) = closed {
                    let line = closed_line(PressOutcome::Closed, false, "");
                    if let Err(e) = session.chat_update(&closed_card_update(&card, &line)).await {
                        tracing::warn!(
                            channel = %card.channel,
                            error = %e,
                            "slack approval: could not close the card; a press on it is told \
                             the request is no longer open"
                        );
                    }
                }
            }
            FrameAction::Skip => {}
        }
    }
}

/// Render an approval message in the configured channel and ship
/// it with a Block Kit message containing a section block (prompt)
/// and an actions block carrying Approve / Deny buttons. Each
/// button's `action_id` is the cross-adapter encoding from
/// `wirken_adapter_core::approval`.
///
/// On send failure (channel inaccessible, Slack API rejection, or
/// an encode failure on a malformed `request_id`), emits an
/// `ApprovalRequestFailed` frame back to the gateway with a
/// snake_case reason label so the audit row records the failure
/// distinctly from a generic timeout.
/// The approval message body: the card every surface renders, plain.
/// It is sent as a `plain_text` object, which Slack displays as
/// written: mrkdwn has no escape for a backtick or an asterisk, so a
/// value in it would be restyled. The actions block under it carries
/// the decision.
pub(crate) fn approval_text(fields: &convert::ApprovalRequestFields) -> String {
    fields.card().render(CardStyle::Plain)
}

/// The most characters Slack takes in one section block's text.
pub(crate) const SECTION_TEXT_MAX: usize = 3000;

/// The card a request is posted as: its body as plain-text sections,
/// with emoji shortcodes left as written, and an actions block with
/// Approve and Deny, whose `action_id`s carry the request id and the
/// decision. `text` is the notification line Slack shows where blocks
/// are not drawn. `None` when a button id cannot be encoded.
pub(crate) fn card_content(fields: &convert::ApprovalRequestFields) -> Option<SlackMessageContent> {
    let id = |decision| {
        approval::encode(&ApprovalPayload {
            request_id: fields.request_id.clone(),
            decision,
        })
        .ok()
    };
    let (allow_id, deny_id) = (id(Decision::Allow)?, id(Decision::Deny)?);
    let approve = SlackBlockButtonElement::new(SlackBlockPlainTextOnly::from("Approve"))
        .with_action_id(SlackActionId(allow_id))
        .with_style(SlackBlockButtonStyle::Primary);
    let deny = SlackBlockButtonElement::new(SlackBlockPlainTextOnly::from("Deny"))
        .with_action_id(SlackActionId(deny_id))
        .with_style(SlackBlockButtonStyle::Danger);
    let actions = SlackActionsBlock::new(vec![
        SlackActionBlockElement::Button(approve),
        SlackActionBlockElement::Button(deny),
    ]);
    Some(
        SlackMessageContent::new()
            .with_text(card_notification(fields))
            .with_blocks(
                body_sections(&approval_text(fields))
                    .into_iter()
                    .chain(std::iter::once(actions.into()))
                    .collect(),
            ),
    )
}

/// The line Slack shows for a card where blocks are not drawn, as in a
/// notification.
fn card_notification(fields: &convert::ApprovalRequestFields) -> String {
    use wirken_adapter_core::approval_card::one_line;
    format!(
        "Approval requested for {} ({}).",
        one_line(&fields.tool_name),
        one_line(&fields.requested_tier)
    )
}

/// A card body as plain-text sections, split between lines so that no
/// section is longer than Slack takes. A card's lines each hold at most
/// [`wirken_adapter_core::approval_card::MAX_VALUE_CHARS`] of value, so
/// every line fits in one section.
pub(crate) fn body_sections(body: &str) -> Vec<SlackBlock> {
    let mut sections: Vec<String> = Vec::new();
    for line in body.split('\n') {
        match sections.last_mut() {
            Some(last) if last.chars().count() + 1 + line.chars().count() <= SECTION_TEXT_MAX => {
                last.push('\n');
                last.push_str(line);
            }
            _ => sections.push(line.to_string()),
        }
    }
    sections
        .into_iter()
        .map(|text| {
            SlackSectionBlock::new()
                .with_text(SlackBlockText::Plain(
                    SlackBlockPlainText::new(text).with_emoji(false),
                ))
                .into()
        })
        .collect()
}

/// The update that closes `card`: the same body, and `line` in place of
/// the buttons, so nothing on it can be pressed.
pub(crate) fn closed_card_update(card: &PostedCard, line: &str) -> SlackApiChatUpdateRequest {
    let content = SlackMessageContent::new()
        .with_text(line.to_string())
        .with_blocks(
            body_sections(&card.body)
                .into_iter()
                .chain(std::iter::once(
                    SlackContextBlock::new(vec![SlackContextBlockElement::MarkDown(
                        SlackBlockMarkDownText::new(line.to_string()),
                    )])
                    .into(),
                ))
                .collect(),
        );
    SlackApiChatUpdateRequest::new(
        SlackChannelId(card.channel.clone()),
        content,
        SlackTs(card.ts.clone()),
    )
}

async fn send_approval_request<C: SlackClientHttpConnector + Send + Sync>(
    session: &SlackClientSession<'_, C>,
    writer: &Arc<Mutex<IpcFrameWriter>>,
    cards: &Arc<Mutex<Cards>>,
    fields: convert::ApprovalRequestFields,
) {
    let Some(content) = card_content(&fields) else {
        tracing::error!(
            request_id = %fields.request_id,
            "slack approval: encode failed; emitting ApprovalRequestFailed"
        );
        emit_approval_failure(writer, &fields.request_id, "encode_failed").await;
        return;
    };
    let channel = SlackChannelId(fields.target_channel_id.clone());
    let req = SlackApiChatPostMessageRequest::new(channel, content);

    match session.chat_post_message(&req).await {
        Ok(resp) => cards.lock().await.posted(
            &fields.request_id,
            &resp.channel.0,
            &resp.ts.0,
            &approval_text(&fields),
        ),
        Err(e) => {
            tracing::error!(
                request_id = %fields.request_id,
                channel_id = %fields.target_channel_id,
                error = %e,
                "slack approval: send failed; emitting ApprovalRequestFailed"
            );
            emit_approval_failure(writer, &fields.request_id, classify_send_error(&e)).await;
        }
    }
}

async fn emit_approval_failure(
    writer: &Arc<Mutex<IpcFrameWriter>>,
    request_id: &str,
    reason: &str,
) {
    let mut failure = capnp::message::Builder::new_default();
    convert::build_approval_request_failed(&mut failure, request_id, reason);
    let mut w = writer.lock().await;
    if let Err(send_err) = w.write_message(&failure).await {
        tracing::error!("slack approval: failed to send ApprovalRequestFailed: {send_err}");
    }
}

/// Map a slack-morphism error to a stable snake_case label for
/// `ApprovalRequestFailed.reason`. Used by SIEM detections to
/// group failures without parsing free text. Longer error detail
/// goes to gateway logs via the error! call above.
fn classify_send_error(e: &slack_morphism::errors::SlackClientError) -> &'static str {
    use slack_morphism::errors::SlackClientError as E;
    match e {
        E::ApiError(_) => "slack_api_error",
        E::HttpError(_) => "network_error",
        E::HttpProtocolError(_) => "network_error",
        E::EndOfStream(_) => "network_error",
        E::SystemError(_) => "network_error",
        E::ProtocolError(_) => "slack_api_error",
        E::SocketModeProtocolError(_) => "slack_api_error",
        E::RateLimitError(_) => "slack_api_error",
    }
}

fn make_token(value: &str) -> SlackApiToken {
    SlackApiToken {
        token_value: SlackApiTokenValue(value.to_string()),
        cookie: None,
        team_id: None,
        scope: None,
        token_type: None,
    }
}

enum FrameAction {
    SendMessage(convert::OutboundFields),
    SendApprovalRequest(convert::ApprovalRequestFields),
    DecisionResult(convert::DecisionResultFields),
    Skip,
}

/// Send periodic heartbeats to the gateway.
async fn heartbeat_loop(writer: Arc<Mutex<IpcFrameWriter>>) {
    let mut seq = 0u64;
    let mut interval = tokio::time::interval(std::time::Duration::from_secs(15));

    loop {
        interval.tick().await;
        seq += 1;

        let mut msg = capnp::message::Builder::new_default();
        convert::build_heartbeat(&mut msg, seq);

        let mut w: tokio::sync::MutexGuard<'_, IpcFrameWriter> = writer.lock().await;
        if let Err(e) = w.write_message(&msg).await {
            tracing::error!("Heartbeat send failed: {e}");
            break;
        }
    }
}
