//! `wirken approvers` subcommand surface for managing the channel-
//! adapter approval allowlist plus per-adapter approval-chat
//! configuration. Direct SQLite writes against
//! `<data_dir>/approvers.db`, read by the gateway on every decision.
//! Changes are rows on the signed `gateway-approvers` lane. Refused
//! under the `exec` marker.

use anyhow::{Context, Result, bail};

use wirken_audit::{
    OPERATOR_APPROVERS_SESSION, SessionEvent, SessionId, SessionLog as _, SqliteSessionLog,
    TrustLevel,
};
use wirken_gateway::approver_registry::ApproverRegistry;

use super::{config, local_operator, open_signed_session_log, seal_operator_lane};

/// Refuse under the `exec` marker and record it; the row is best effort.
fn refuse_inside_exec(invocation: &str) -> Result<()> {
    if std::env::var_os(wirken_agent::tool::EXEC_MARKER_ENV).is_some() {
        let recorded = open_signed_session_log(&config()).and_then(|log| {
            record(
                &log,
                SessionEvent::OperatorCommandRefused {
                    command: "approvers".to_string(),
                    invocation: invocation.to_string(),
                    reason: "inside_exec".to_string(),
                },
            )
        });
        if let Err(e) = recorded {
            tracing::warn!(
                error = %e,
                "could not record the refusal on the {OPERATOR_APPROVERS_SESSION} lane"
            );
        }
        bail!(
            "wirken approvers refuses to run inside a Wirken exec ({} is set); run it \
             yourself, from a terminal",
            wirken_agent::tool::EXEC_MARKER_ENV
        );
    }
    Ok(())
}

fn open_registry() -> Result<ApproverRegistry> {
    let cfg = config();
    let path = cfg.data_dir.join("approvers.db");
    ApproverRegistry::open(&path)
        .map_err(|e| anyhow::anyhow!("open approver registry at {}: {e}", path.display()))
}

/// Append `event` to the operator approvers lane and seal it.
fn record(log: &SqliteSessionLog, event: SessionEvent) -> Result<()> {
    let handle = log.handle_for(SessionId::new(OPERATOR_APPROVERS_SESSION.to_string()));
    log.append(&handle, TrustLevel::User, event)
        .context("append the approver row")?;
    seal_operator_lane(log, OPERATOR_APPROVERS_SESSION);
    Ok(())
}

/// Add `user_id` as an approver on `adapter_id`. A new entry whose row
/// fails is removed.
pub fn add(adapter_id: &str, user_id: &str, display: Option<&str>) -> Result<()> {
    refuse_inside_exec("add")?;
    let display = display.unwrap_or("");
    let log = open_signed_session_log(&config())?;
    let registry = open_registry()?;
    let new = registry
        .register(adapter_id, user_id, display)
        .map_err(|e| anyhow::anyhow!("register approver: {e}"))?;
    let recorded = record(
        &log,
        SessionEvent::ApproverAdded {
            adapter_id: adapter_id.to_string(),
            user_id: user_id.to_string(),
            display_name: display.to_string(),
            added_by: local_operator(),
        },
    );
    if let Err(e) = recorded {
        if new {
            registry
                .unregister(adapter_id, user_id)
                .map_err(|e| anyhow::anyhow!("take the unrecorded approver out again: {e}"))?;
        }
        return Err(e.context(format!(
            "'{user_id}' was not made an approver on {adapter_id}: its \
             {OPERATOR_APPROVERS_SESSION} audit row could not be written"
        )));
    }
    println!(
        "Approver added: adapter='{adapter_id}', user_id='{user_id}', display='{display}'.\n\
         It applies to the next decision."
    );
    Ok(())
}

pub fn list(adapter_id: Option<&str>) -> Result<()> {
    refuse_inside_exec("list")?;
    let entries = open_registry()?
        .list(adapter_id)
        .map_err(|e| anyhow::anyhow!("read the approver allowlist: {e}"))?;
    if entries.is_empty() {
        if let Some(a) = adapter_id {
            println!("No approvers registered for adapter '{a}'.");
        } else {
            println!("No approvers registered.");
        }
        return Ok(());
    }
    println!("{:<20}  {:<20}  DISPLAY", "ADAPTER", "USER_ID");
    for e in entries {
        println!(
            "{:<20}  {:<20}  {}",
            e.adapter_id, e.user_id, e.display_name
        );
    }
    Ok(())
}

/// Remove `user_id` from `adapter_id`. Stands even if the row fails.
pub fn remove(adapter_id: &str, user_id: &str) -> Result<()> {
    refuse_inside_exec("remove")?;
    let removed = open_registry()?
        .unregister(adapter_id, user_id)
        .map_err(|e| anyhow::anyhow!("unregister approver: {e}"))?;
    if !removed {
        println!("No approver matching adapter='{adapter_id}', user_id='{user_id}'.");
        return Ok(());
    }
    let recorded = open_signed_session_log(&config()).and_then(|log| {
        record(
            &log,
            SessionEvent::ApproverRemoved {
                adapter_id: adapter_id.to_string(),
                user_id: user_id.to_string(),
                removed_by: local_operator(),
            },
        )
    });
    if let Err(e) = recorded {
        eprintln!(
            "  The approver is removed, but its {OPERATOR_APPROVERS_SESSION} audit row could \
             not be written: {e:#}"
        );
    }
    println!(
        "Approver removed: adapter='{adapter_id}', user_id='{user_id}'.\n\
         It applies to the next decision."
    );
    Ok(())
}

/// The account UUID `set-chat --uuid` takes: Signal only, beside an
/// E.164 number, in the canonical form signal-cli reports, lowercased.
fn account_uuid(adapter_id: &str, conversation_id: &str, uuid: &str) -> Result<String> {
    if adapter_id != "signal" {
        anyhow::bail!("--uuid applies to the signal adapter only");
    }
    if !conversation_id.starts_with('+') {
        anyhow::bail!(
            "--uuid names the account of a DM approval chat; give the chat as its E.164 \
             number, not '{conversation_id}'"
        );
    }
    let parsed = uuid::Uuid::try_parse(uuid)
        .map_err(|e| anyhow::anyhow!("--uuid '{uuid}' is not a UUID: {e}"))?;
    Ok(parsed.hyphenated().to_string())
}

/// Set `adapter_id`'s approval conversation, and for a Signal number
/// the same account's UUID. Reverted if the row fails.
pub fn set_chat(adapter_id: &str, conversation_id: &str, uuid: Option<&str>) -> Result<()> {
    refuse_inside_exec("set-chat")?;
    let uuid = uuid
        .map(|u| account_uuid(adapter_id, conversation_id, u))
        .transpose()?;
    let log = open_signed_session_log(&config())?;
    let registry = open_registry()?;
    let previous = registry
        .set_approval_chat(adapter_id, conversation_id, uuid.as_deref())
        .context("set approval conversation")?;
    let recorded = record(
        &log,
        SessionEvent::ApprovalChatSet {
            adapter_id: adapter_id.to_string(),
            previous_conversation_id: previous.conversation_id.clone(),
            conversation_id: conversation_id.to_string(),
            set_by: local_operator(),
            account_uuid: uuid.clone(),
            previous_account_uuid: previous.account_uuid.clone(),
        },
    );
    if let Err(e) = recorded {
        match &previous.conversation_id {
            Some(old) => registry
                .set_approval_chat(adapter_id, old, previous.account_uuid.as_deref())
                .map(|_| ()),
            None => registry.clear_approval_conversation(adapter_id).map(|_| ()),
        }
        .map_err(|e| anyhow::anyhow!("put the unrecorded approval conversation back: {e}"))?;
        return Err(e.context(format!(
            "the approval conversation for {adapter_id} was not changed: its \
             {OPERATOR_APPROVERS_SESSION} audit row could not be written"
        )));
    }
    match &uuid {
        Some(uuid) => println!(
            "Approval conversation set: adapter='{adapter_id}', \
             conversation_id='{conversation_id}', account_uuid='{uuid}'.\n\
             It applies to the next approval request."
        ),
        None => println!(
            "Approval conversation set: adapter='{adapter_id}', \
             conversation_id='{conversation_id}'.\n\
             It applies to the next approval request."
        ),
    }
    Ok(())
}

pub fn show_chat(adapter_id: &str) -> Result<()> {
    refuse_inside_exec("show-chat")?;
    let registry = open_registry()?;
    match registry.approval_conversation(adapter_id) {
        Some(c) => match registry.approval_conversation_uuid(adapter_id) {
            Some(u) => {
                println!("adapter='{adapter_id}' approval_conversation_id='{c}' account_uuid='{u}'")
            }
            None => println!("adapter='{adapter_id}' approval_conversation_id='{c}'"),
        },
        None => println!("adapter='{adapter_id}' has no approval conversation configured"),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::account_uuid;

    #[test]
    fn a_uuid_is_taken_for_a_signal_number_only_and_in_canonical_form() {
        assert_eq!(
            account_uuid(
                "signal",
                "+15550002222",
                "5F1C0A3E-1111-4222-8333-444455556666"
            )
            .unwrap(),
            "5f1c0a3e-1111-4222-8333-444455556666"
        );
        assert!(
            account_uuid(
                "telegram",
                "+15550002222",
                "5f1c0a3e-1111-4222-8333-444455556666"
            )
            .is_err()
        );
        assert!(
            account_uuid(
                "signal",
                "Z3JvdXAtMQ==",
                "5f1c0a3e-1111-4222-8333-444455556666"
            )
            .is_err()
        );
        assert!(account_uuid("signal", "+15550002222", "not-a-uuid").is_err());
    }
}
