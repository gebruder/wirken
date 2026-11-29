use std::collections::HashSet;

use wirken_ipc::wirken_capnp::frame;

/// Reason an allowlist entry failed to parse. Surfaced to the
/// operator at adapter startup so misconfigured entries do not
/// silently drop legitimate senders at runtime.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SignalAllowlistError {
    #[error(
        "allowlist entry '{0}' looks like a phone number but is missing the leading '+'; use E.164 format (e.g. +15551234567)"
    )]
    PhoneMissingPlus(String),
    #[error("allowlist entry '{0}' looks like a phone number but contains no digits")]
    PhoneNoDigits(String),
}

/// Parsed inbound Signal message.
pub struct SignalInbound {
    pub message_id: String,
    /// Addressable identifier for the sender. Phone number in E.164
    /// form when signal-cli supplies one; otherwise the ACI UUID. Used
    /// as the `conversation_id` for 1:1 DMs so replies can be routed
    /// back through the same channel via signal-cli's `recipient`
    /// field (which accepts both phone and UUID).
    pub sender: String,
    pub sender_name: String,
    pub text: String,
    pub timestamp: i64,
    /// Sender's Signal ACI UUID, when the envelope supplied one.
    /// Carried independently of `sender` so the allowlist can match
    /// either form — necessary for contacts who have enabled phone
    /// number privacy and reach others by username / UUID only.
    pub sender_uuid: Option<String>,
    /// Group ID if this message was sent to a group, None for 1:1 DMs.
    pub group_id: Option<String>,
}

/// Fields extracted from an outbound frame.
pub struct OutboundFields {
    pub conversation_id: String,
    pub text: String,
    pub reply_to_id: Option<String>,
    /// Gateway handle for this send, echoed back on the result.
    pub correlation_id: String,
}

/// Sender allowlist for the Signal adapter.
///
/// Entries are matched against the `conversation_id` of each inbound message:
/// - For 1:1 DMs, the sender's phone number (E.164) must be in the set.
/// - For group messages, the group ID must be in the set.
///
/// An empty allowlist drops every message (fail-closed). This is deliberate:
/// without an explicit list, any Signal contact who knows the linked number
/// can drive the agent, which is rarely the intent. See `docs/channels.md`.
#[derive(Debug, Clone, Default)]
pub struct SignalAllowlist {
    entries: HashSet<String>,
}

impl SignalAllowlist {
    /// Parse from a comma-separated string, as stored in the
    /// credential vault. Whitespace is trimmed and empty segments are
    /// ignored. Phone-shaped entries are normalized to digits with a
    /// leading `+` so runtime senders that arrive in a slightly
    /// different format (extra spaces, dashes) still match. Group ids
    /// are a separate namespace and are kept verbatim.
    ///
    /// Entries that look like phone numbers but cannot be normalized
    /// (e.g., no leading `+`) are rejected here so the operator sees
    /// the error at startup rather than discovering silent drops in
    /// production.
    pub fn from_csv(s: &str) -> Result<Self, SignalAllowlistError> {
        let mut entries = HashSet::new();
        for raw in s.split(',') {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            entries.insert(normalize_entry(trimmed)?);
        }
        Ok(Self { entries })
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns true iff this message should be delivered to the gateway.
    /// Group messages are keyed on the group ID; DMs on the sender's
    /// phone number OR UUID.
    ///
    /// Phone-shaped senders go through the same normalization as the
    /// allowlist entries so format drift between signal-cli and the
    /// operator-configured list does not cause silent drops. If the
    /// sender cannot be normalized as a phone (or has no phone at all,
    /// only a UUID because of Signal's phone-privacy feature), the
    /// UUID is checked as a fallback. Allowlist entries can be either
    /// phone numbers or UUIDs — they live in the same set.
    pub fn allows(&self, msg: &SignalInbound) -> bool {
        if let Some(g) = msg.group_id.as_deref() {
            return self.entries.contains(g);
        }
        if let Ok(p) = normalize_phone(msg.sender.as_str())
            && self.entries.contains(&p)
        {
            return true;
        }
        if let Some(u) = msg.sender_uuid.as_deref()
            && self.entries.contains(u)
        {
            return true;
        }
        false
    }
}

/// Normalize a single allowlist entry. Classification order is
/// load-bearing:
///
/// 1. Canonical UUID layout (36 chars, dashes at 8/13/18/23, hex
///    elsewhere): return verbatim. Checked FIRST so an all-numeric
///    ACI UUID like `00000000-0000-4000-8000-000000000001` is not
///    misclassified as a phone-shaped string and rejected by the
///    phone normalizer. Hex letters incidentally exclude most
///    UUIDs from the phone path anyway; the layout check is the
///    structural guarantee.
/// 2. Phone-shaped (digits plus separators with at least one
///    digit): go through `normalize_phone` which enforces the
///    leading `+`.
/// 3. Anything else (group ids): return verbatim.
fn normalize_entry(entry: &str) -> Result<String, SignalAllowlistError> {
    if is_canonical_uuid(entry) {
        Ok(entry.to_string())
    } else if looks_like_phone(entry) {
        normalize_phone(entry)
    } else {
        Ok(entry.to_string())
    }
}

/// `true` if `s` matches the canonical 8-4-4-4-12 hex UUID layout:
/// 36 characters with dashes at positions 8/13/18/23 and ASCII hex
/// (case-insensitive) everywhere else. Used by the allowlist
/// classifier and by `adapter::is_group_id`; signal-cli only emits
/// canonical UUIDs so we don't need to handle URN-prefixed or
/// braced forms.
pub(crate) fn is_canonical_uuid(s: &str) -> bool {
    if s.len() != 36 {
        return false;
    }
    for (i, c) in s.as_bytes().iter().enumerate() {
        match i {
            8 | 13 | 18 | 23 => {
                if *c != b'-' {
                    return false;
                }
            }
            _ => {
                if !c.is_ascii_hexdigit() {
                    return false;
                }
            }
        }
    }
    true
}

/// `true` if every character is one of `+0-9` plus the common
/// human-written separators (space, `-`, `(`, `)`, `.`) AND there is
/// at least one digit. Group ids contain other characters and fail
/// this test, which is what routes them past the phone normalizer.
fn looks_like_phone(s: &str) -> bool {
    let has_digit = s.chars().any(|c| c.is_ascii_digit());
    let only_phone_chars = s
        .chars()
        .all(|c| c.is_ascii_digit() || matches!(c, '+' | '-' | ' ' | '(' | ')' | '.'));
    has_digit && only_phone_chars
}

/// Produce the canonical E.164 form `+<digits>`. Requires a leading
/// `+` in the input to avoid heuristically assuming country code.
pub(crate) fn normalize_phone(raw: &str) -> Result<String, SignalAllowlistError> {
    let trimmed = raw.trim();
    if !trimmed.starts_with('+') {
        return Err(SignalAllowlistError::PhoneMissingPlus(raw.to_string()));
    }
    let digits: String = trimmed.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        return Err(SignalAllowlistError::PhoneNoDigits(raw.to_string()));
    }
    Ok(format!("+{digits}"))
}

/// Envelope kind, used by the adapter to gate linked-device sends and to
/// record the self-echo fingerprint for outgoing `send` RPCs. Consumers
/// downstream of the adapter do not distinguish; allowlist and gateway
/// both see a single [`SignalInbound`] shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InboundKind {
    /// `envelope.dataMessage` — an inbound DM or group message from
    /// another contact. Production case for an allowlisted sender.
    Data,
    /// `envelope.syncMessage.sentMessage` — a message the operator sent
    /// from another linked device (e.g., their phone), mirrored to this
    /// daemon by Signal's multi-device protocol. Gated by the adapter's
    /// `forward_linked_device_sends` flag and the self-echo filter.
    SyncSent,
}

/// Parse a single envelope JSON value (as carried inside a
/// `subscribeReceive` notification's `params.result.envelope`) into the
/// adapter's internal inbound shape. Returns `None` for envelopes the
/// adapter should drop silently: receipts, typing indicators, and empty
/// sync envelopes that carry no user text.
///
/// Extraction rules:
/// - `source` prefers an E.164 phone number from the `source` /
///   `sourceNumber` fields, and falls back to the ACI UUID from
///   `sourceUuid` when the envelope has no phone (Signal's phone-
///   privacy feature). The UUID is also surfaced independently in
///   `sender_uuid` so allowlists can match either form.
/// - Data messages use the message text from `dataMessage.message`.
///   Group id (if any) is drawn from `dataMessage.groupV2.id` (modern
///   signal-cli emits v2 for all new groups) with a fallback to the
///   legacy `dataMessage.groupInfo.groupId` so pre-v2 group backlogs
///   still route.
/// - Sync-sent messages use the destination as the conversation key so
///   the allowlist matches the contact the operator was messaging, not
///   their own number. Tests-to-self work when the operator's own
///   number is in the allowlist.
pub fn extract_inbound(envelope: &serde_json::Value) -> Option<(SignalInbound, InboundKind)> {
    let source_phone = envelope
        .get("source")
        .or_else(|| envelope.get("sourceNumber"))
        .and_then(|s| s.as_str())
        .filter(|s| s.starts_with('+'))
        .map(|s| s.to_string());
    let source_uuid = envelope
        .get("sourceUuid")
        .and_then(|s| s.as_str())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());
    // Prefer the phone number as the canonical sender/conversation id
    // so replies still route to legacy E.164-allowlisted contacts
    // without change. Fall back to the UUID when the envelope has no
    // phone — Signal's phone-privacy users reach us by ACI only.
    let source = source_phone
        .clone()
        .or_else(|| source_uuid.clone())
        .unwrap_or_default();
    let source_name = envelope
        .get("sourceName")
        .and_then(|s| s.as_str())
        .unwrap_or("")
        .to_string();
    let timestamp = envelope
        .get("timestamp")
        .and_then(|t| t.as_i64())
        .unwrap_or(0);

    if let Some(dm) = envelope.get("dataMessage") {
        let text = dm
            .get("message")
            .and_then(|m| m.as_str())
            .unwrap_or("")
            .to_string();
        if text.is_empty() {
            return None;
        }
        // Modern signal-cli emits `dataMessage.groupV2.id` (base64) for
        // group messages. Legacy envelopes used
        // `dataMessage.groupInfo.groupId`; accept both so pre-v2 group
        // backlogs still route. groupV2 takes precedence when both are
        // present.
        let group_id = dm
            .get("groupV2")
            .and_then(|g| g.get("id"))
            .and_then(|id| id.as_str())
            .or_else(|| {
                dm.get("groupInfo")
                    .and_then(|g| g.get("groupId"))
                    .and_then(|id| id.as_str())
            })
            .map(|s| s.to_string());
        let message_id = format!("{source}_{timestamp}");
        return Some((
            SignalInbound {
                message_id,
                sender: source,
                sender_name: source_name,
                text,
                timestamp,
                sender_uuid: source_uuid,
                group_id,
            },
            InboundKind::Data,
        ));
    }

    if let Some(sent) = envelope
        .get("syncMessage")
        .and_then(|s| s.get("sentMessage"))
    {
        let text = sent
            .get("message")
            .and_then(|m| m.as_str())
            .unwrap_or("")
            .to_string();
        if text.is_empty() {
            return None;
        }
        let destination = sent
            .get("destination")
            .or_else(|| sent.get("destinationNumber"))
            .and_then(|d| d.as_str())
            .unwrap_or("")
            .to_string();
        if destination.is_empty() {
            return None;
        }
        let message_id = format!("sync_{timestamp}");
        return Some((
            SignalInbound {
                message_id,
                sender: destination,
                sender_name: source_name,
                text,
                timestamp,
                // Sync-sent envelopes describe the operator's own
                // outbound to a destination — the destination UUID
                // field is under `syncMessage.sentMessage` rather than
                // the envelope root, and the adapter currently does
                // not surface it. sourceUuid on the envelope itself
                // is the operator's own ACI, which is not useful as
                // an allowlist key.
                sender_uuid: None,
                group_id: None,
            },
            InboundKind::SyncSent,
        ));
    }

    None
}

/// Check if an inbound message should be processed.
///
/// A message is processed only if it has non-empty text AND its sender (or
/// group, for group messages) is in the allowlist. An empty allowlist drops
/// every message.
pub fn should_process(msg: &SignalInbound, allowlist: &SignalAllowlist) -> bool {
    if msg.text.is_empty() {
        return false;
    }
    allowlist.allows(msg)
}

/// Convert a Signal inbound message to a Cap'n Proto inbound frame.
pub fn signal_to_inbound(
    msg: &SignalInbound,
    builder: &mut capnp::message::Builder<capnp::message::HeapAllocator>,
) {
    let frame_builder = builder.init_root::<frame::Builder<'_>>();
    let mut inbound = frame_builder.init_inbound();
    inbound.set_id(&msg.message_id);
    inbound.set_sender_id(&msg.sender);
    inbound.set_sender_name(&msg.sender_name);
    inbound.set_channel("signal");
    // Group messages use the group ID as conversation; DMs use the sender phone number.
    let conversation_id = msg.group_id.as_deref().unwrap_or(&msg.sender);
    inbound.set_conversation_id(conversation_id);
    inbound.set_text(&msg.text);
    inbound.set_timestamp(msg.timestamp);
    inbound.set_is_group(msg.group_id.is_some());
    inbound.set_reply_to_id("");
    inbound.set_metadata("{}");
}

/// Parse an outbound frame from the gateway.
pub fn parse_outbound(
    msg: &capnp::message::Reader<capnp::serialize::OwnedSegments>,
) -> Result<OutboundFields, capnp::Error> {
    let frame_reader = msg.get_root::<frame::Reader<'_>>()?;
    match frame_reader.which()? {
        frame::Outbound(outbound) => {
            let o = outbound?;
            // Opaque to the adapter: carried through, echoed on the
            // result, never interpreted. Empty rather than fatal on
            // bad utf8, so a malformed handle costs the join and not
            // the delivery.
            let correlation_id = o
                .get_correlation_id()?
                .to_str()
                .unwrap_or_default()
                .to_string();

            Ok(OutboundFields {
                conversation_id: o.get_conversation_id()?.to_string()?,
                text: o.get_text()?.to_string()?,
                reply_to_id: {
                    let r = o.get_reply_to_id()?.to_str()?;
                    if r.is_empty() {
                        None
                    } else {
                        Some(r.to_string())
                    }
                },
                correlation_id,
            })
        }
        _ => Err(capnp::Error::failed("expected Outbound frame".into())),
    }
}

/// Build a heartbeat frame.
pub fn build_heartbeat(
    builder: &mut capnp::message::Builder<capnp::message::HeapAllocator>,
    seq: u64,
) {
    let frame_builder = builder.init_root::<frame::Builder<'_>>();
    let mut hb = frame_builder.init_heartbeat();
    hb.set_seq(seq);
}

/// Build an outbound result frame.
pub fn build_outbound_result(
    builder: &mut capnp::message::Builder<capnp::message::HeapAllocator>,
    success: bool,
    message_id: &str,
    error: &str,
    correlation_id: &str,
) {
    let frame_builder = builder.init_root::<frame::Builder<'_>>();
    let mut result = frame_builder.init_outbound_result();
    result.set_success(success);
    result.set_message_id(message_id);
    result.set_error(error);
    // Echoed verbatim. The gateway minted it and is the only reader;
    // an adapter that inspected it would be guessing at a handle
    // whose shape is not part of this contract.
    result.set_correlation_id(correlation_id);
}

/// Fields parsed from an `ApprovalRequest` frame the adapter
/// renders as a text-command prompt in the configured approval
/// conversation. `target_conversation_id` is adapter-native: a
/// base64 group_id for groups; E.164 phone or ACI UUID for 1:1
/// approval channels. The adapter passes it through to signal-cli
/// verbatim; the existing `is_group_id` heuristic in `adapter.rs`
/// routes to the right RPC param.
pub struct ApprovalRequestFields {
    pub request_id: String,
    pub tool_name: String,
    pub action_key: String,
    pub requested_tier: String,
    pub triggering_agent: String,
    pub trigger_message: String,
    /// The rest of the card: the arguments the model sent, what it said
    /// beside the call, where an `exec` runs and under which runtime.
    /// Empty when the ask has none, and from a gateway that predates
    /// the field.
    pub arguments: String,
    pub assistant_text: String,
    /// The gateway left the triggering message and the model's text
    /// out: the request came from another conversation.
    pub context_withheld: bool,
    pub exec_location: String,
    pub exec_runtime: String,
    pub target_conversation_id: String,
}

impl ApprovalRequestFields {
    /// The card every surface renders, from the frame's fields; an
    /// empty field is a value the ask does not have.
    pub fn card(&self) -> wirken_adapter_core::approval_card::ApprovalCard {
        let present = |s: &String| (!s.is_empty()).then(|| s.clone());
        wirken_adapter_core::approval_card::ApprovalCard {
            request_id: Some(self.request_id.clone()),
            agent: self.triggering_agent.clone(),
            tool_name: self.tool_name.clone(),
            tier: self.requested_tier.clone(),
            action_key: self.action_key.clone(),
            arguments: present(&self.arguments),
            exec_location: present(&self.exec_location),
            exec_runtime: present(&self.exec_runtime),
            trigger_message: present(&self.trigger_message),
            assistant_text: present(&self.assistant_text),
            context_withheld: self.context_withheld,
        }
    }
}

pub fn parse_approval_request(
    msg: &capnp::message::Reader<capnp::serialize::OwnedSegments>,
) -> Result<ApprovalRequestFields, capnp::Error> {
    let frame_reader = msg.get_root::<frame::Reader<'_>>()?;
    match frame_reader.which()? {
        frame::ApprovalRequest(req) => {
            let r = req?;
            let request_id = r
                .get_request_id()?
                .to_str()
                .map_err(|e| capnp::Error::failed(format!("request_id not utf8: {e}")))?
                .to_string();
            let tool_name = r
                .get_tool_name()?
                .to_str()
                .map_err(|e| capnp::Error::failed(format!("tool_name not utf8: {e}")))?
                .to_string();
            let action_key = r
                .get_action_key()?
                .to_str()
                .map_err(|e| capnp::Error::failed(format!("action_key not utf8: {e}")))?
                .to_string();
            let requested_tier = r
                .get_requested_tier()?
                .to_str()
                .map_err(|e| capnp::Error::failed(format!("requested_tier not utf8: {e}")))?
                .to_string();
            let triggering_agent = r
                .get_triggering_agent()?
                .to_str()
                .map_err(|e| capnp::Error::failed(format!("triggering_agent not utf8: {e}")))?
                .to_string();
            let trigger_message = r
                .get_trigger_message()?
                .to_str()
                .map_err(|e| capnp::Error::failed(format!("trigger_message not utf8: {e}")))?
                .to_string();
            let arguments = r
                .get_arguments()?
                .to_str()
                .map_err(|e| capnp::Error::failed(format!("arguments not utf8: {e}")))?
                .to_string();
            let assistant_text = r
                .get_assistant_text()?
                .to_str()
                .map_err(|e| capnp::Error::failed(format!("assistant_text not utf8: {e}")))?
                .to_string();
            let exec_location = r
                .get_exec_location()?
                .to_str()
                .map_err(|e| capnp::Error::failed(format!("exec_location not utf8: {e}")))?
                .to_string();
            let exec_runtime = r
                .get_exec_runtime()?
                .to_str()
                .map_err(|e| capnp::Error::failed(format!("exec_runtime not utf8: {e}")))?
                .to_string();
            let target_conversation_id = r
                .get_target_conversation_id()?
                .to_str()
                .map_err(|e| capnp::Error::failed(format!("target_conversation_id not utf8: {e}")))?
                .to_string();
            let context_withheld = r.get_context_withheld();
            Ok(ApprovalRequestFields {
                request_id,
                tool_name,
                action_key,
                requested_tier,
                triggering_agent,
                trigger_message,
                arguments,
                assistant_text,
                context_withheld,
                exec_location,
                exec_runtime,
                target_conversation_id,
            })
        }
        _ => Err(capnp::Error::failed(
            "expected ApprovalRequest frame".into(),
        )),
    }
}

/// The ids a decision from `inbound` carries: the actor, the ACI UUID
/// when the envelope has one and else the E.164 number, and beside it
/// the number when the envelope carried both, else empty. An envelope
/// with only a UUID names the actor by that UUID alone.
pub fn decision_actor(inbound: &SignalInbound) -> (String, String) {
    match inbound.sender_uuid.as_deref() {
        Some(uuid) if inbound.sender.starts_with('+') => (uuid.to_string(), inbound.sender.clone()),
        Some(uuid) => (uuid.to_string(), String::new()),
        None => (inbound.sender.clone(), String::new()),
    }
}

/// Build an `ApprovalDecision` frame to send back to the gateway
/// when an operator's `!approve` / `!deny` text command lands
/// from an allowlisted sender. `actor_user_id` and `actor_number` are
/// [`decision_actor`]'s pair; the gateway takes the decision when
/// either is on the Signal approver list, and records
/// `actor_user_id`. `actor_display` is the sender's display name when
/// the Signal envelope provided one, or empty when not (the gateway
/// falls back to the registry-stored display, then to the user id).
#[allow(clippy::too_many_arguments)]
pub fn build_approval_decision(
    builder: &mut capnp::message::Builder<capnp::message::HeapAllocator>,
    request_id: &str,
    is_allow: bool,
    deny_reason: &str,
    actor_user_id: &str,
    actor_number: &str,
    actor_display: &str,
    conversation_id: &str,
) {
    let frame_builder = builder.init_root::<frame::Builder<'_>>();
    let mut decision = frame_builder.init_approval_decision();
    decision.set_request_id(request_id);
    decision.set_actor_user_id(actor_user_id);
    decision.set_actor_other_user_id(actor_number);
    decision.set_actor_display(actor_display);
    decision.set_conversation_id(conversation_id);
    let mut kind = decision.init_decision();
    if is_allow {
        kind.set_allow(());
    } else {
        kind.set_deny(deny_reason);
    }
}

/// Build an `ApprovalRequestFailed` frame. Sent when the approval
/// message cannot be delivered (signal-cli connection closed mid
/// flight, signal-cli `send` RPC returned an error, configured
/// conversation does not exist). Snake_case reason labels match
/// the Telegram adapter's set so SIEM detections can group across
/// channels.
pub fn build_approval_request_failed(
    builder: &mut capnp::message::Builder<capnp::message::HeapAllocator>,
    request_id: &str,
    reason: &str,
) {
    let frame_builder = builder.init_root::<frame::Builder<'_>>();
    let mut failed = frame_builder.init_approval_request_failed();
    failed.set_request_id(request_id);
    failed.set_reason(reason);
}
