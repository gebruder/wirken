use anyhow::{Context, Result};
use std::collections::HashSet;

use wirken_audit::{SessionId, SessionLog, SqliteSessionLog};
use wirken_gateway::permissions::{
    ApprovalScope, OPERATOR_PERMISSIONS_SESSION, approve_and_log_by_key_with_expiry,
    emit_permission_revoked, list_active_session_scoped_grants_for_agent,
};
use wirken_ipc::permissions::{PermissionsRequest, PermissionsResponse};

use super::{
    config, local_operator, open_permission_store, open_signed_session_log, seal_operator_lane,
};

/// Connect to `gateway-permissions.sock`, send one request, read
/// one response, close. Mirrors the orchestrator-push client
/// shape: blocking single-shot RPC against a same-UID local
/// gateway. The socket has 0o600 perms so cross-user access is
/// already blocked at the filesystem layer.
#[cfg(unix)]
async fn permissions_rpc(req: &PermissionsRequest) -> Result<PermissionsResponse> {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixStream;

    let cfg = config();
    let path = cfg.socket_dir().join("gateway-permissions.sock");
    let stream = UnixStream::connect(&path)
        .await
        .with_context(|| format!("permissions IPC: connect {}", path.display()))?;
    let (reader, mut writer) = stream.into_split();
    let mut br = BufReader::new(reader);
    // The gateway accepts a decision only from the operator key, and
    // records it against that key.
    let key = wirken_ipc::operator::OperatorKey::load_or_create(&cfg.data_dir)
        .context("permissions IPC: load the operator key")?;
    wirken_ipc::operator::handshake_as_operator(
        &mut br,
        &mut writer,
        &key,
        wirken_ipc::operator::PERMISSIONS_SOCKET,
    )
    .await
    .context("permissions IPC: operator handshake")?;

    let body = serde_json::to_string(req).context("permissions IPC: serialize request")?;
    writer
        .write_all(body.as_bytes())
        .await
        .context("permissions IPC: write request body")?;
    writer
        .write_all(b"\n")
        .await
        .context("permissions IPC: write request newline")?;
    writer
        .shutdown()
        .await
        .context("permissions IPC: shutdown write side")?;

    let mut line = String::new();
    br.read_line(&mut line)
        .await
        .context("permissions IPC: read response")?;
    serde_json::from_str(line.trim_end()).context("permissions IPC: parse response")
}

#[cfg(not(unix))]
async fn permissions_rpc(_req: &PermissionsRequest) -> Result<PermissionsResponse> {
    anyhow::bail!("permissions IPC is unix-only");
}

/// `wirken permissions pending list`: print every in-flight
/// `NeedsApproval` request the gateway is holding. Distinct from
/// `wirken permissions list-pending` (which walks the audit log
/// for historical denials without a matching approval); this
/// command shows the live queue an operator can `approve` or
/// `deny` right now.
/// Send `req` to the running gateway. `None` when no gateway is
/// running: no socket, or one a stopped gateway left that refuses the
/// connection.
pub async fn gateway_rpc(req: &PermissionsRequest) -> Result<Option<PermissionsResponse>> {
    let path = config().socket_dir().join("gateway-permissions.sock");
    if !path.exists() {
        return Ok(None);
    }
    match permissions_rpc(req).await {
        Ok(response) => Ok(Some(response)),
        Err(e)
            if e.chain().any(|cause| {
                cause
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|io| io.kind() == std::io::ErrorKind::ConnectionRefused)
            }) =>
        {
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

pub async fn pending_list() -> Result<()> {
    let resp = permissions_rpc(&PermissionsRequest::PendingList).await?;
    match resp {
        PermissionsResponse::PendingList { entries } => {
            if entries.is_empty() {
                println!("No pending approvals.");
                return Ok(());
            }
            for line in pending_table(&entries) {
                println!("{line}");
            }
            println!();
            println!("approve / deny / show take the id above, or any prefix unique to one row.");
            Ok(())
        }
        PermissionsResponse::Error { message } => anyhow::bail!("gateway error: {message}"),
        other => anyhow::bail!("unexpected response: {other:?}"),
    }
}

/// The `pending list` table: a header, then one row per request. The
/// action key is last, since it can be as long as a file path. Every
/// field passes through `one_line` so a crafted tool name or action key
/// cannot emit terminal escapes, bidi controls, or extra table rows.
fn pending_table(entries: &[wirken_ipc::permissions::PendingSummary]) -> Vec<String> {
    use wirken_adapter_core::approval_card::one_line;
    let mut lines = vec![format!(
        "{:<36}  {:<14}  {:<18}  {:<6}  {:<6}  ACTION",
        "REQUEST", "AGENT", "TOOL", "TIER", "AGE"
    )];
    for e in entries {
        // The whole id. `show`, `approve` and `deny` match on it, and
        // it appears nowhere else.
        lines.push(format!(
            "{:<36}  {:<14}  {:<18}  {:<6}  {:<6}  {}",
            one_line(&e.request_id),
            one_line(&e.agent_id),
            one_line(&e.tool_name),
            one_line(&e.requested_tier),
            format!("{}s", e.age_seconds),
            one_line(&e.action_key),
        ));
    }
    lines
}

/// Outcome of matching an operator-supplied id against the queue.
#[derive(Debug, PartialEq)]
enum IdMatch {
    /// The input is a request id verbatim.
    Exact(String),
    /// The input is a prefix of exactly one request id.
    Unique(String),
    /// The input names nothing in the queue.
    NoMatch,
    /// The input is a prefix of more than one request id.
    Ambiguous(Vec<String>),
}

/// Match an operator-supplied id against the ids the gateway holds.
///
/// An exact match wins outright, so a full id never depends on what
/// else is queued. Otherwise a prefix naming exactly one entry
/// resolves to it. An ambiguous prefix resolves to nothing: picking
/// one of several would approve a tool call the operator has not
/// read.
fn resolve_request_id<'a>(input: &str, ids: impl IntoIterator<Item = &'a str>) -> IdMatch {
    // Every id starts with the empty string, so an empty argument
    // would otherwise resolve whenever exactly one entry is queued.
    if input.is_empty() {
        return IdMatch::NoMatch;
    }
    let mut prefix_hits: Vec<String> = Vec::new();
    for id in ids {
        if id == input {
            return IdMatch::Exact(id.to_string());
        }
        if id.starts_with(input) {
            prefix_hits.push(id.to_string());
        }
    }
    match prefix_hits.len() {
        0 => IdMatch::NoMatch,
        1 => IdMatch::Unique(prefix_hits.remove(0)),
        _ => IdMatch::Ambiguous(prefix_hits),
    }
}

/// Expand an operator-supplied id to the full request id by reading
/// the live queue first.
///
/// An id that names nothing is passed through untouched so the
/// gateway answers for it: its reply separates "already resolved by
/// someone else, or timed out" from "never existed", which this side
/// cannot tell apart.
async fn resolved_request_id(input: &str) -> Result<String> {
    let entries = match permissions_rpc(&PermissionsRequest::PendingList).await? {
        PermissionsResponse::PendingList { entries } => entries,
        PermissionsResponse::Error { message } => anyhow::bail!("gateway error: {message}"),
        other => anyhow::bail!("unexpected response: {other:?}"),
    };
    let ids: Vec<&str> = entries.iter().map(|e| e.request_id.as_str()).collect();
    match resolve_request_id(input, ids.iter().copied()) {
        IdMatch::Exact(id) | IdMatch::Unique(id) => Ok(id),
        IdMatch::NoMatch => Ok(input.to_string()),
        IdMatch::Ambiguous(hits) => {
            let mut msg = format!("'{input}' matches {} pending requests:", hits.len());
            for id in hits {
                msg.push_str(&format!("\n  {id}"));
            }
            msg.push_str("\nSupply enough characters to name one.");
            anyhow::bail!(msg)
        }
    }
}

/// `wirken permissions pending show <request_id>`: render the
/// full context for one pending entry including the trigger
/// message.
pub async fn pending_show(request_id: &str) -> Result<()> {
    let request_id = &resolved_request_id(request_id).await?;
    let resp = permissions_rpc(&PermissionsRequest::PendingShow {
        request_id: request_id.to_string(),
    })
    .await?;
    match resp {
        PermissionsResponse::PendingShow { entry: Some(d) } => {
            print!("{}", render_pending_detail(&d));
            Ok(())
        }
        PermissionsResponse::PendingShow { entry: None } => {
            anyhow::bail!("no pending entry with request id '{request_id}'")
        }
        PermissionsResponse::Error { message } => anyhow::bail!("gateway error: {message}"),
        other => anyhow::bail!("unexpected response: {other:?}"),
    }
}

/// What `pending show` prints for one entry: the queue's own facts
/// about it, then the approval card every surface renders.
fn render_pending_detail(d: &wirken_ipc::permissions::PendingDetail) -> String {
    use std::fmt::Write as _;
    use wirken_adapter_core::approval_card::{ApprovalCard, CardStyle};
    let mut out = String::new();
    let _ = writeln!(out, "Request ID:    {}", d.summary.request_id);
    let _ = writeln!(out, "Requested at:  {}", d.summary.requested_at);
    let _ = writeln!(out, "Age:           {}s", d.summary.age_seconds);
    let _ = writeln!(out);
    let card = ApprovalCard {
        // Printed above, with the queue's other facts.
        request_id: None,
        agent: d.summary.agent_id.clone(),
        tool_name: d.summary.tool_name.clone(),
        tier: d.summary.requested_tier.clone(),
        action_key: d.summary.action_key.clone(),
        arguments: d.arguments.clone(),
        exec_location: d.exec_location.clone(),
        exec_runtime: d.exec_runtime.clone(),
        trigger_message: d.trigger_message.clone(),
        assistant_text: d.assistant_text.clone(),
        // The operator's own screen: the whole card.
        context_withheld: false,
    };
    let _ = writeln!(out, "{}", card.render(CardStyle::Plain));
    out
}

/// `wirken permissions pending approve <request_id>`: resolve the
/// pending entry as `Allow`. `approved_by` carries the OS account this
/// runs as, from [`super::local_operator`].
pub async fn pending_approve(request_id: &str) -> Result<()> {
    let request_id = &resolved_request_id(request_id).await?;
    let approved_by = super::local_operator();
    let resp = permissions_rpc(&PermissionsRequest::PendingApprove {
        request_id: request_id.to_string(),
        approved_by,
    })
    .await?;
    print_decision(resp, request_id, "approve")
}

/// `wirken permissions pending deny <request_id> [reason]`: resolve
/// the pending entry as `Deny`. The reason, if supplied, surfaces
/// to the LLM as the failed tool result's output and lands on the
/// audit row's `denial_reason`.
pub async fn pending_deny(request_id: &str, reason: Option<String>) -> Result<()> {
    let request_id = &resolved_request_id(request_id).await?;
    let denied_by = super::local_operator();
    let resp = permissions_rpc(&PermissionsRequest::PendingDeny {
        request_id: request_id.to_string(),
        denied_by,
        reason,
    })
    .await?;
    print_decision(resp, request_id, "deny")
}

fn print_decision(resp: PermissionsResponse, request_id: &str, verb: &str) -> Result<()> {
    use wirken_ipc::permissions::DecisionResult;
    match resp {
        PermissionsResponse::Decision {
            result: DecisionResult::Accepted,
        } => {
            println!("{verb}: accepted (request {request_id})");
            Ok(())
        }
        PermissionsResponse::Decision {
            result: DecisionResult::UnknownKey,
        } => {
            anyhow::bail!(
                "{verb}: unknown or already-resolved request id '{request_id}'. \
                 Another operator may have already decided, the agent's own \
                 timeout may have fired, or the gateway restarted."
            )
        }
        PermissionsResponse::Error { message } => anyhow::bail!("gateway error: {message}"),
        other => anyhow::bail!("unexpected response: {other:?}"),
    }
}

/// List both persisted approvals (from SQLite) and active
/// session-scoped grants (from the on-disk session log, replayed
/// last-event-wins per session id). Out-of-process safe: the
/// daemon's in-memory cache is not consulted, so session-scoped
/// grants made and not yet replayed to the audit log will not
/// appear. The append-on-every-grant pattern in
/// `approve_and_log_by_key` keeps that gap to a single un-flushed
/// row at worst.
///
/// The two scopes share one table; the SCOPE column distinguishes
/// them. For session-scoped rows the expiry column shows the
/// session id instead of a date (session-scoped has no time-based
/// expiry; it ends with the session).
pub async fn list(agent: &str) -> Result<()> {
    let cfg = config();
    let store = open_permission_store(&cfg)?;

    let persisted = store.list(agent).context("Failed to list permissions")?;

    let log = SqliteSessionLog::open(&cfg.audit_db_path()).context("Failed to open session log")?;
    let session_scoped = list_active_session_scoped_grants_for_agent(&log, agent)
        .context("Failed to scan session-scoped grants")?;

    if persisted.is_empty() && session_scoped.is_empty() {
        println!("  No permissions granted for agent '{agent}'.");
        return Ok(());
    }

    println!("  Permissions for agent '{agent}':");
    println!();
    println!(
        "  {:30}  {:12}  {:10}  {:12}  {:20}  EXPIRES AT / SESSION",
        "ACTION", "CHANNEL", "SCOPE", "APPROVED BY", "APPROVED AT"
    );
    println!(
        "  {}  {}  {}  {}  {}  {}",
        "─".repeat(30),
        "─".repeat(12),
        "─".repeat(10),
        "─".repeat(12),
        "─".repeat(20),
        "─".repeat(40)
    );

    for approval in &persisted {
        println!(
            "  {:30}  {:12}  {:10}  {:12}  {:20}  {}",
            approval.action_key,
            approval.channel,
            "persisted",
            approval.approved_by,
            approval.approved_at.strftime("%Y-%m-%d %H:%M:%S"),
            approval.expires_at.strftime("%Y-%m-%d %H:%M:%S"),
        );
    }
    for grant in &session_scoped {
        println!(
            "  {:30}  {:12}  {:10}  {:12}  {:20}  {}",
            grant.action_key,
            wirken_gateway::permissions::channel_of_session(&grant.session_id).unwrap_or("-"),
            "session",
            grant.approved_by,
            grant.approved_at.strftime("%Y-%m-%d %H:%M:%S"),
            grant.session_id,
        );
    }
    println!();
    println!(
        "  {} grant(s): {} persisted, {} session-scoped.",
        persisted.len() + session_scoped.len(),
        persisted.len(),
        session_scoped.len(),
    );
    Ok(())
}

pub async fn revoke(key: &str, agent: &str, channel: &str) -> Result<()> {
    let cfg = config();
    let store = open_permission_store(&cfg)?;

    // Read the window before the DELETE: afterwards there is nothing
    // left to say how much of the grant was cut short.
    let removed = store
        .revoke_reporting(key, agent, channel)
        .context(format!("Failed to revoke permission '{key}'"))?;

    let log = open_signed_session_log(&cfg)?;
    let handle = log.handle_for(SessionId::new(OPERATOR_PERMISSIONS_SESSION.to_string()));
    emit_permission_revoked(
        log.as_ref(),
        &handle,
        key,
        agent,
        channel,
        &local_operator(),
        removed,
    )
    .context("Failed to record the revoke in the audit chain")?;
    seal_operator_lane(log.as_ref(), OPERATOR_PERMISSIONS_SESSION);

    match removed {
        Some(until) => println!(
            "  Permission '{key}' revoked for agent '{agent}' on {channel} (its window ran to {}).",
            until.strftime("%Y-%m-%d %H:%M:%S UTC")
        ),
        None => println!(
            "  Permission '{key}' was not granted for agent '{agent}' on {channel}; nothing to revoke."
        ),
    }
    Ok(())
}

/// Grant an approval for `key`, operator-initiated.
///
/// When `session` is `None`, writes a persisted approval to
/// `permissions.db` for the store's configured default window, or
/// for `expires_in_days` when the operator named one.
///
/// When `session` is `Some(session_id)`, writes a session-scoped
/// approval to the in-memory cache; the grant covers only the named
/// session and is cleared on session end. A day count passed
/// alongside `--session` is refused rather than ignored: session
/// grants end with the session and carry no window, so accepting the
/// flag would tell the operator they had set an expiry that nothing
/// reads.
///
/// Both paths append to the audit chain. The session path writes to
/// the named session; the persisted path writes to the
/// `gateway-permissions` sentinel lane, because an operator grant made
/// out of band of any conversation belongs to no agent session. The
/// persisted path used to write nothing at all, which left the only
/// production writer of persisted grants absent from the chain.
pub async fn approve(
    key: &str,
    agent: &str,
    channel: Option<&str>,
    session: Option<&str>,
    expires_in_days: Option<u32>,
) -> Result<()> {
    let channel = match (channel, session) {
        (Some(c), None) => c.to_string(),
        (None, Some(s)) => wirken_gateway::permissions::channel_of_session(s)
            .with_context(|| format!("'{s}' is not an {{agent}}/{{channel}}/{{conversation}} id"))?
            .to_string(),
        (Some(_), Some(_)) => {
            anyhow::bail!("--channel and --session are exclusive: a session names its channel")
        }
        (None, None) => anyhow::bail!(
            "a grant applies on one channel: pass --channel (for example telegram, slack \
             or terminal), or --session for a single session"
        ),
    };
    let cfg = config();
    let store = open_permission_store(&cfg)?;
    let log = open_signed_session_log(&cfg)?;
    let operator = local_operator();

    match session {
        None => {
            let handle = log.handle_for(SessionId::new(OPERATOR_PERMISSIONS_SESSION.to_string()));
            let approval = approve_and_log_by_key_with_expiry(
                &store,
                key,
                agent,
                &channel,
                &operator,
                ApprovalScope::Persisted,
                log.as_ref(),
                &handle,
                None,
                None,
                expires_in_days,
            )
            .context(format!("Failed to approve permission '{key}'"))?;
            seal_operator_lane(log.as_ref(), OPERATOR_PERMISSIONS_SESSION);
            println!(
                "  Approved '{}' for agent '{}' on {} until {}.",
                approval.action_key,
                approval.agent_id,
                approval.channel,
                approval.expires_at.strftime("%Y-%m-%d %H:%M:%S UTC"),
            );
        }
        Some(session_id) => {
            if expires_in_days.is_some() {
                anyhow::bail!(
                    "--expires-in-days does not apply to a session-scoped grant: it is \
                     cleared on session end, not on a date. Drop --session for a persisted \
                     grant with a window, or drop --expires-in-days."
                );
            }
            let handle = log.handle_for(SessionId::new(session_id.to_string()));
            let scope = ApprovalScope::Session {
                session_id: session_id.to_string(),
            };
            let approval = approve_and_log_by_key_with_expiry(
                &store,
                key,
                agent,
                &channel,
                &operator,
                scope,
                log.as_ref(),
                &handle,
                None,
                None,
                None,
            )
            .context(format!(
                "Failed to approve permission '{key}' for session '{session_id}'"
            ))?;
            println!(
                "  Approved '{}' for session '{}' (agent '{}'); cleared on session end.",
                approval.action_key, session_id, approval.agent_id,
            );
        }
    }
    Ok(())
}

/// Show `PermissionDenied` audit entries for `agent` whose action
/// key has no current approval. Deduped by action_key so a single
/// denied tool does not spam the list. Most recent occurrence wins.
pub async fn list_pending(agent: &str) -> Result<()> {
    let cfg = config();
    let log = SqliteSessionLog::open(&cfg.audit_db_path()).context("Failed to open session log")?;
    let perms = open_permission_store(&cfg)?;

    let denials = log.find_permission_denials(agent);

    let mut seen: HashSet<(String, String)> = HashSet::new();
    let mut pending: Vec<_> = Vec::new();
    for rec in denials {
        let channel = wirken_gateway::permissions::channel_of_session(&rec.session_id)
            .unwrap_or("-")
            .to_string();
        if !seen.insert((rec.action_key.clone(), channel.clone())) {
            continue;
        }
        if perms
            .has_approval(&rec.action_key, agent, &channel)
            .unwrap_or(false)
        {
            continue;
        }
        pending.push((rec, channel));
    }

    if pending.is_empty() {
        println!("  No pending permission approvals for agent '{agent}'.");
        return Ok(());
    }

    println!("  Pending approvals for agent '{agent}':");
    println!();
    println!(
        "  {:30}  {:12}  {:6}  {:20}  TOOL",
        "ACTION KEY", "CHANNEL", "TIER", "LAST SEEN",
    );
    println!(
        "  {}  {}  {}  {}  {}",
        "─".repeat(30),
        "─".repeat(12),
        "─".repeat(6),
        "─".repeat(20),
        "─".repeat(8),
    );
    for (rec, channel) in &pending {
        let ts_short = rec.ts.get(..19).unwrap_or(rec.ts.as_str());
        let tier_label = rec.tier.as_deref().unwrap_or("-");
        println!(
            "  {:30}  {:12}  {:6}  {:20}  {}",
            rec.action_key, channel, tier_label, ts_short, rec.tool,
        );
    }
    println!();
    println!(
        "  Approve one with: wirken permissions approve <ACTION KEY> --agent {agent} \
         --channel <CHANNEL>"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{IdMatch, pending_table, resolve_request_id};

    #[test]
    fn the_pending_table_names_the_action_key() {
        let entry = wirken_ipc::permissions::PendingSummary {
            request_id: "5a6255fd-1111-4000-8000-000000000001".into(),
            agent_id: "default".into(),
            tool_name: "exec".into(),
            action_key: "shell:ls".into(),
            requested_tier: "tier2".into(),
            requested_at: "2026-10-27T00:00:00Z".into(),
            age_seconds: 12,
        };
        let lines = pending_table(&[entry]);
        assert!(lines[0].ends_with("ACTION"), "{}", lines[0]);
        assert!(lines[1].ends_with("12s     shell:ls"), "{}", lines[1]);
    }

    const A: &str = "5a6255fd-1111-4000-8000-000000000001";
    const B: &str = "5a6255fd-2222-4000-8000-000000000002";
    const C: &str = "9f0e1d2c-3333-4000-8000-000000000003";

    #[test]
    fn full_id_matches_exactly() {
        assert_eq!(
            resolve_request_id(A, [A, B, C]),
            IdMatch::Exact(A.to_string())
        );
    }

    /// An id that is also a prefix of another resolves to itself
    /// rather than being reported ambiguous.
    #[test]
    fn exact_match_wins_over_prefix_of_another() {
        let short = "5a6255fd-1111";
        let longer = "5a6255fd-1111-4000-8000-000000000001";
        assert_eq!(
            resolve_request_id(short, [short, longer]),
            IdMatch::Exact(short.to_string())
        );
    }

    #[test]
    fn unique_prefix_resolves() {
        assert_eq!(
            resolve_request_id("9f0e", [A, B, C]),
            IdMatch::Unique(C.to_string())
        );
    }

    /// The truncation `pending list` used to print. It names two
    /// rows here, so it has to be refused rather than guessed.
    #[test]
    fn ambiguous_prefix_lists_every_match() {
        let IdMatch::Ambiguous(hits) = resolve_request_id("5a6255fd", [A, B, C]) else {
            panic!("expected an ambiguous match");
        };
        assert_eq!(hits, vec![A.to_string(), B.to_string()]);
    }

    #[test]
    fn unknown_prefix_does_not_match() {
        assert_eq!(resolve_request_id("dead", [A, B, C]), IdMatch::NoMatch);
    }

    /// Every id starts with "", so an empty argument must not
    /// resolve to the only queued entry.
    #[test]
    fn empty_input_never_resolves() {
        assert_eq!(resolve_request_id("", [A]), IdMatch::NoMatch);
        assert_eq!(resolve_request_id("", [A, B, C]), IdMatch::NoMatch);
    }
}

#[cfg(test)]
mod pending_detail_tests {
    use super::render_pending_detail;
    use wirken_ipc::permissions::{PendingDetail, PendingSummary};

    fn detail(exec_location: Option<&str>, exec_runtime: Option<&str>) -> PendingDetail {
        PendingDetail {
            summary: PendingSummary {
                request_id: "985759c5-c480-44f8-9d26-c41b3af51cbf".into(),
                agent_id: "slackbot".into(),
                tool_name: "exec".into(),
                action_key: "shell:ls".into(),
                requested_tier: "tier2".into(),
                requested_at: "2026-10-07T20:00:47+00:00".into(),
                age_seconds: 63,
            },
            trigger_message: Some("run ls ~ with the exec tool".into()),
            arguments: Some(r#"{"command":"ls ~"}"#.into()),
            assistant_text: Some("Listing your home directory.".into()),
            exec_location: exec_location.map(str::to_string),
            exec_runtime: exec_runtime.map(str::to_string),
        }
    }

    /// The queue's facts first, then the card every surface renders.
    #[test]
    fn pending_show_prints_the_card() {
        let shown = render_pending_detail(&detail(
            Some(
                "runs in sandbox container (exec_only, read-only root, workspace at /workspace, no network)",
            ),
            Some("docker"),
        ));
        assert!(
            shown.starts_with("Request ID:    985759c5-c480-44f8-9d26-c41b3af51cbf\n"),
            "{shown}"
        );
        assert!(shown.contains("Age:           63s\n\n"), "{shown}");
        assert!(
            shown.contains(
                "request: agent slackbot requests exec (tier2)\n\
                 action key: shell:ls\n\
                 arguments: {\"command\":\"ls ~\"}\n\
                 runs: runs in sandbox container (exec_only, read-only root, workspace at /workspace, no network)\n\
                 runtime: Docker default runtime (runc)\n\
                 in reply to: run ls ~ with the exec tool\n\
                 model's claim (unverified): Listing your home directory.\n"
            ),
            "{shown}"
        );
    }

    #[test]
    fn pending_show_has_no_runs_line_without_one() {
        let shown = render_pending_detail(&detail(None, None));
        assert!(!shown.contains("runs:"), "{shown}");
        assert!(!shown.contains("runtime:"), "{shown}");
    }
}
