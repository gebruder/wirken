use std::collections::BTreeSet;
use std::path::Path;
use wirken_time::TimestampExt;

use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::json;

use wirken_audit::{AlarmLog, AuditLog, AuditQuery, VerifyResult, audit_public_key_path};

use super::config;

/// JSON schema version for `wirken audit` output.
///
/// Bump when the output shape changes in a way that breaks
/// existing consumers; the doc page (`docs/audit-cli.md`)
/// describes what's stable per version.
///
/// v2 adds chain-head signature reporting on `verify --format json`:
/// the `signed_heads_count`, `unsigned_heads_count`,
/// `invalid_signatures_count`, `signing_key_ids_seen`,
/// `sessions_with_no_signed_heads`, and `unsigned_tail_max_len`
/// fields, plus two new `result` values: `signature_invalid` and
/// `missing_chain_head`. Existing v1 fields stay where they were.
const SCHEMA_VERSION: u32 = 2;

const WIRKEN_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Decomposed view of a session id, structured so consumers can
/// filter on agent/channel without re-parsing the slash-delimited
/// string. `full` is always present and is the round-trippable form;
/// `agent`/`channel`/`id` are convenience fields and may be absent
/// for non-canonical session ids (system sentinel sessions etc.).
#[derive(Debug, Serialize)]
struct SessionView {
    full: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    agent: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    channel: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<String>,
}

impl SessionView {
    fn from_session_string(s: &str) -> Self {
        let mut parts = s.splitn(3, '/');
        let agent = parts.next();
        let channel = parts.next();
        let id = parts.next();
        match (agent, channel, id) {
            (Some(a), Some(c), Some(i)) if !a.is_empty() && !c.is_empty() && !i.is_empty() => {
                Self {
                    full: s.to_string(),
                    agent: Some(a.to_string()),
                    channel: Some(c.to_string()),
                    id: Some(i.to_string()),
                }
            }
            _ => Self {
                full: s.to_string(),
                agent: None,
                channel: None,
                id: None,
            },
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn log(
    action: Option<String>,
    channel: Option<String>,
    actor: Option<String>,
    session: Option<String>,
    since: Option<String>,
    until: Option<String>,
    limit: Option<usize>,
    format: &str,
) -> Result<()> {
    let cfg = config();
    let audit = AuditLog::open(&cfg.audit_db_path()).context("Failed to open audit log")?;

    let since_dt = since
        .as_deref()
        .map(parse_rfc3339)
        .transpose()
        .context("--since must be an RFC 3339 timestamp")?;
    let until_dt = until
        .as_deref()
        .map(parse_rfc3339)
        .transpose()
        .context("--until must be an RFC 3339 timestamp")?;

    let query = AuditQuery {
        action,
        channel,
        actor,
        session: session.clone(),
        since: since_dt,
        until: until_dt,
        limit,
    };

    let events = audit.query(&query).context("Failed to query audit log")?;

    match format {
        "json" => print_log_json(&events, session.as_deref()),
        "human" | "" => print_log_human(&events, session.as_deref()),
        other => anyhow::bail!("--format must be 'human' or 'json', got '{other}'"),
    }
}

/// The agent a sub-agent session was woken as, from the last
/// `SubagentSessionBound` row on its own chain. `None` for a session
/// with no such row. An error where a sub-agent session cannot be read:
/// that is not one with no binding.
pub(crate) fn bound_agent(
    log: &dyn wirken_audit::SessionLog,
    session_id: &str,
) -> std::result::Result<Option<String>, wirken_agent::AgentError> {
    let handle = log.handle_for(wirken_audit::SessionId::new(session_id.to_string()));
    let rows = match log.get_since(&handle, 0) {
        Ok(rows) => rows,
        Err(e) if session_id.contains("#sub-") => {
            return Err(wirken_agent::AgentError::SessionLog(format!(
                "the sub-agent's binding could not be read from {session_id}: {e}"
            )));
        }
        // Only a sub-agent session carries the row.
        Err(_) => return Ok(None),
    };
    Ok(rows.into_iter().rev().find_map(|r| match r.event {
        wirken_audit::SessionEvent::SubagentSessionBound { agent_id, .. } => Some(agent_id),
        _ => None,
    }))
}

/// Resolve the agent a session belongs to.
///
/// A sub-agent session's id names its parent, so the prefix is wrong
/// for one; its own `SubagentSessionBound` row names the agent it was
/// woken as. Everything else takes the prefix before the first `/`.
pub(crate) fn agent_for_session(
    log: &dyn wirken_audit::SessionLog,
    session_id: &str,
) -> std::result::Result<String, wirken_agent::AgentError> {
    if let Some(agent) = bound_agent(log, session_id)? {
        return Ok(agent);
    }
    Ok(session_id
        .split_once('/')
        .map(|(a, _)| a.to_string())
        .unwrap_or_else(|| session_id.to_string()))
}

/// [`wirken_agent::attestation::verify_recent_attestations`] with each
/// session's keys taken from its agent's identity on disk, or from
/// `pin_agent`'s. A session whose agent could not be read fails the
/// check rather than being counted as unpinned.
pub(crate) fn verify_recent_attestations_on_disk(
    log: &dyn wirken_audit::SessionLog,
    session_ids: &[String],
    data_dir: &Path,
    pin_agent: Option<&str>,
) -> std::result::Result<wirken_agent::attestation::RecentAttestationResult, wirken_agent::AgentError>
{
    let unread = std::cell::RefCell::new(None);
    let resolve = |sid: &str| {
        let agent = match pin_agent.map_or_else(|| agent_for_session(log, sid), |a| Ok(a.into())) {
            Ok(agent) => agent,
            Err(e) => {
                unread.borrow_mut().get_or_insert(e);
                return None;
            }
        };
        wirken_agent::identity::load_attestation_keys(data_dir, &agent)
            .ok()
            .flatten()
    };
    let result = wirken_agent::attestation::verify_recent_attestations(log, session_ids, &resolve)?;
    match unread.into_inner() {
        Some(e) => Err(e),
        None => Ok(result),
    }
}

pub async fn verify_attestations(pin_agent: Option<String>, require_pq: bool) -> Result<()> {
    let cfg = config();
    let audit = AuditLog::open(&cfg.audit_db_path()).context("Failed to open audit log")?;
    let session_log = audit.session_log();
    let session_ids = audit.list_session_ids()?;

    // The verifying keys come from the agent's configured identity on
    // disk, never from the attestation row. A row naming its own
    // signer and checked against that same key establishes only that
    // the row is self-consistent, which is true of any row an
    // attacker writes.
    let result = verify_recent_attestations_on_disk(
        session_log.as_ref(),
        &session_ids,
        &cfg.data_dir,
        pin_agent.as_deref(),
    )
    .map_err(|e| anyhow::anyhow!("attestation verification: {e}"))?;
    use wirken_agent::attestation::RecentAttestationResult;
    match result {
        RecentAttestationResult::Ok {
            sessions_checked,
            attestations_verified,
            attestations_hybrid,
            attestations_classical,
            sessions_unpinned,
            attestations_unpinned,
        } => {
            let refused_classical = require_pq && attestations_classical > 0;
            if refused_classical {
                println!("  Attestation verification: FAILED, ED25519-ONLY ATTESTATIONS");
            } else if sessions_unpinned == 0 {
                println!("  Attestation verification: OK");
            } else {
                println!("  Attestation verification: OK, WITH UNPINNED SESSIONS");
            }
            println!(
                "  {sessions_checked} sessions with attestations checked, \
                 {attestations_verified} signatures verified against the agent's \
                 configured identity."
            );
            println!(
                "  {attestations_hybrid} carry Ed25519 and ML-DSA-65 signatures, \
                 {attestations_classical} carry Ed25519 alone."
            );
            if refused_classical {
                println!(
                    "  --require-pq: {attestations_classical} attestations carry no \
                     ML-DSA-65 signature."
                );
                std::process::exit(1);
            }
            if sessions_unpinned > 0 {
                println!(
                    "  {sessions_unpinned} sessions ({attestations_unpinned} attestations) \
                     UNPINNED: their agent has no identity on disk, or no ML-DSA-65"
                );
                println!("        public key for an attestation that carries that signature.");
                println!("        Those signatures are real and nothing here can say whose.");
                println!("        Configure an identity for the agent, or treat its sessions");
                println!("        as unattributed.");
                std::process::exit(6);
            }
        }
        RecentAttestationResult::ChainBroken {
            session_id,
            seq,
            reason,
        } => {
            println!("  Attestation verification: SESSION CHAIN BROKEN");
            println!("  Session: {session_id}");
            println!("  Seq: {seq}");
            println!("  Reason: {reason}");
            std::process::exit(1);
        }
        RecentAttestationResult::Broken {
            session_id,
            attestation_seq,
            attestations_verified_before,
            reason,
        } => {
            println!("  Attestation verification: BROKEN");
            println!("  Session: {session_id}");
            println!("  Attestation seq: {attestation_seq}");
            println!("  Verified before break: {attestations_verified_before}");
            println!("  Reason: {reason}");
            std::process::exit(1);
        }
    }
    Ok(())
}

/// Acknowledge every record currently in `audit-alarms.log` by
/// renaming it to a timestamped sibling file. The next `wirken
/// run` starts with an empty alarm-log surface while the history
/// is preserved on disk. `--all` is currently the only mode; we
/// intentionally do not support selective acknowledgement.
pub async fn acknowledge(all: bool) -> Result<()> {
    if !all {
        anyhow::bail!("--all is required (selective acknowledgement is not supported)");
    }
    let cfg = config();
    let alarm_log = AlarmLog::new(&cfg.data_dir);
    match alarm_log
        .acknowledge_all()
        .context("rename audit-alarms.log")?
    {
        Some(archive) => {
            println!(
                "  Acknowledged. Alarm log archived to {}",
                archive.display()
            );
            println!(
                "  History is preserved on disk; the gateway will start on next `wirken run`."
            );
        }
        None => {
            println!(
                "  No alarm records to acknowledge ({} does not exist).",
                alarm_log.path().display()
            );
        }
    }
    Ok(())
}

pub async fn verify(format: &str, require_signed: bool, anchors: &[String]) -> Result<()> {
    let cfg = config();
    let audit = AuditLog::open(&cfg.audit_db_path()).context("Failed to open audit log")?;
    let result = if require_signed {
        audit.verify_require_signed()?
    } else {
        audit.verify()?
    };

    // Under --require-signed, enforce an operator-pinned trust anchor.
    // The chain-head signature only proves a holder of *some* key signed
    // the recorded hashes; without an anchor a compromised gateway can
    // mint a fresh key, sign a fabricated chain, and pass verification.
    // Anchoring rejects any chain-head whose embedded signing key is not
    // operator-supplied. Without --require-signed the verifier stays
    // report-only and the anchor set is never consulted, so prior
    // behaviour is preserved exactly.
    // Anchor provenance drives a loud warning so verifying against a
    // co-resident (same-data-dir) anchor is never a silent default: that
    // anchor is swappable by the same-UID attacker who can rewrite the
    // chain, so such a run is not tamper-evident against that attacker.
    let mut anchor_note: Option<String> = None;
    if require_signed {
        let (anchor_set, coresident_default) = resolve_anchors(anchors, &cfg.data_dir)?;
        if anchor_set.is_empty() {
            anyhow::bail!(
                "--require-signed needs an audit-signing trust anchor, but none was \
                 found: pass --anchor <hex-or-path>, or run where {} exists",
                audit_public_key_path(&cfg.data_dir).display()
            );
        }
        let unanchored = result.unanchored_signing_keys(&anchor_set);
        if !unanchored.is_empty() {
            anyhow::bail!(
                "audit chain-head signed by un-anchored key id(s): {}. Not in the \
                 operator anchor set; the chain may have been signed by a key this \
                 gateway minted rather than the pinned key.",
                unanchored.join(", ")
            );
        }
        if coresident_default {
            anchor_note = Some(format!(
                "the audit trust anchor set includes the co-resident key {} (reached by \
                 default or by naming that file/key explicitly). A same-UID attacker can \
                 rewrite the chain and swap this key together and still pass, so this run \
                 is NOT tamper-evident against that attacker. Use an out-of-band --anchor \
                 (a key held outside the data dir) for real assurance.",
                audit_public_key_path(&cfg.data_dir).display()
            ));
        }
    } else {
        anchor_note = Some(
            "report-only: the hash chain and self-attested chain-head signatures were \
             checked, but no operator trust anchor was consulted, so a same-UID rewrite \
             is not detected. Pass --require-signed with an out-of-band --anchor for \
             tamper-evident verification."
                .to_string(),
        );
    }

    match format {
        "json" => {
            // The note rides in the JSON body as well; this line is for
            // the person at the terminal, kept off the machine-readable
            // stream. The human printer says it once itself.
            if let Some(note) = &anchor_note {
                eprintln!("  warning (audit anchor): {note}");
            }
            print_verify_json(&result, require_signed, anchor_note.as_deref())
        }
        "human" | "" => print_verify_human(&result, require_signed, anchor_note.as_deref()),
        other => anyhow::bail!("--format must be 'human' or 'json', got '{other}'"),
    }
}

/// Resolve the operator anchor set for `--require-signed`. Each
/// `--anchor` value is either a 64-character hex Ed25519 public key or
/// a path to a file containing one (the local `audit-signing.pub`
/// form). When no `--anchor` is given, the local
/// `<data_dir>/audit/audit-signing.pub` is used as the default anchor
/// when present, so a chain signed by the local key verifies without
/// extra flags.
///
/// The second return value is `true` when the set came from that
/// co-resident default rather than an out-of-band `--anchor`. That
/// anchor lives beside `audit.db`, so a same-UID attacker can swap it
/// together with the chain and still pass; the caller surfaces a loud
/// warning so this is not a silent default. Returns an empty set only
/// when no flag is given and the default public-key file is absent; the
/// caller fails closed on that.
fn resolve_anchors(anchors: &[String], data_dir: &Path) -> Result<(BTreeSet<String>, bool)> {
    // The co-resident default anchor's key, if the local pub file exists.
    // Any anchor equal to this key is swappable by a same-UID attacker,
    // whether it is reached via the no-flag default, an explicit --anchor
    // pointing at the file, or the same key passed as hex. Comparing by
    // key bytes flags all three, so the loud warning is not escapable by
    // naming the co-resident file explicitly.
    let default_pub = audit_public_key_path(data_dir);
    let coresident_key = if default_pub.is_file() {
        let hex = std::fs::read_to_string(&default_pub)
            .with_context(|| format!("read default anchor {}", default_pub.display()))?;
        Some(
            parse_anchor_key(&hex)
                .with_context(|| format!("parse default anchor {}", default_pub.display()))?,
        )
    } else {
        None
    };

    let mut set = BTreeSet::new();
    if anchors.is_empty() {
        if let Some(k) = &coresident_key {
            set.insert(k.clone());
        }
    } else {
        for value in anchors {
            let raw = if Path::new(value).is_file() {
                std::fs::read_to_string(value)
                    .with_context(|| format!("read anchor file {value}"))?
            } else {
                value.clone()
            };
            set.insert(parse_anchor_key(&raw).with_context(|| format!("parse anchor '{value}'"))?);
        }
    }

    let coresident = coresident_key.as_ref().is_some_and(|k| set.contains(k));
    Ok((set, coresident))
}

/// Validate an Ed25519 public-key hex string and normalise it to
/// lowercase so it matches the `signing_key_id` form embedded in chain
/// heads (`AuditSigningKey::key_id_hex`).
fn parse_anchor_key(raw: &str) -> Result<String> {
    let key = raw.trim();
    if key.len() != 64 || !key.bytes().all(|b| b.is_ascii_hexdigit()) {
        anyhow::bail!("anchor must be a 64-character hex Ed25519 public key");
    }
    Ok(key.to_ascii_lowercase())
}

// ---------------------------------------------------------------------------
// Human output
// ---------------------------------------------------------------------------

fn print_log_human(
    events: &[wirken_audit::StoredEvent],
    session_filter: Option<&str>,
) -> Result<()> {
    if let Some(s) = session_filter {
        let view = SessionView::from_session_string(s);
        println!("  Session: {}", view.full);
        if let (Some(a), Some(c), Some(i)) = (&view.agent, &view.channel, &view.id) {
            println!("    Agent:   {a}");
            println!("    Channel: {c}");
            println!("    ID:      {i}");
        }
        println!();
    }

    if events.is_empty() {
        println!("  No audit events found.");
        return Ok(());
    }

    println!(
        "  {:>6}  {:20}  {:16}  {:20}  TARGET",
        "ID", "TIMESTAMP", "ACTOR", "ACTION"
    );
    println!(
        "  {}  {}  {}  {}  {}",
        "─".repeat(6),
        "─".repeat(20),
        "─".repeat(16),
        "─".repeat(20),
        "─".repeat(30)
    );

    for event in events {
        println!(
            "  {:>6}  {:20}  {:16}  {:20}  {}",
            event.id,
            event.event.ts.strftime("%Y-%m-%d %H:%M:%S"),
            truncate(&event.event.actor_id, 16),
            truncate(&event.event.action, 20),
            truncate(&event.event.target, 40),
        );
    }
    println!();
    println!("  {} events shown.", events.len());
    Ok(())
}

fn print_verify_human(
    result: &VerifyResult,
    require_signed: bool,
    anchor_note: Option<&str>,
) -> Result<()> {
    if let Some(note) = anchor_note {
        println!("  WARNING (audit anchor): {note}");
    }
    match result {
        VerifyResult::Ok {
            rows_verified,
            sessions_total,
            signed_heads_count,
            unsigned_heads_count: _,
            invalid_signatures_count: _,
            sessions_with_no_signed_heads,
            signing_key_ids_seen,
            unsigned_tail_max_len,
            schema_drift_records,
        } => {
            println!("  Audit log integrity: OK");
            println!(
                "  {rows_verified} rows verified across {sessions_total} sessions, hash chain intact."
            );
            println!("  Chain-head signatures: {signed_heads_count} verified.");
            if !signing_key_ids_seen.is_empty() {
                println!(
                    "  Signing key ids seen: {}",
                    signing_key_ids_seen.join(", ")
                );
            }
            if *sessions_with_no_signed_heads > 0 {
                if require_signed {
                    // Cannot reach here under require_signed; that
                    // path returns MissingChainHead. Belt-and-braces.
                    println!(
                        "  WARN: {sessions_with_no_signed_heads} sessions have no signed ChainHead rows."
                    );
                } else {
                    println!(
                        "  Transition-era sessions (no signed heads): {sessions_with_no_signed_heads}. \
                         Pass --require-signed to fail on these."
                    );
                }
            }
            if *unsigned_tail_max_len > 0 {
                println!("  Unsigned tail (max events past last head): {unsigned_tail_max_len}.");
            }
            if !schema_drift_records.is_empty() {
                let n = schema_drift_records.len();
                let seq_min = schema_drift_records
                    .iter()
                    .map(|r| r.seq)
                    .min()
                    .unwrap_or(0);
                let seq_max = schema_drift_records
                    .iter()
                    .map(|r| r.seq)
                    .max()
                    .unwrap_or(0);
                println!(
                    "  Unverifiable rows (schema drift): {n}. seq range [{seq_min}..={seq_max}]. \
                     Chain hashes verified on raw payload bytes; rows could not be deserialized. \
                     See audit.row_unverifiable events for per-row detail."
                );
            }
        }
        VerifyResult::Broken {
            session_id,
            seq,
            expected_hash,
            actual_hash,
            verified_count,
        } => {
            println!("  Audit log integrity: BROKEN");
            println!("  Session: {session_id}");
            println!("  Hash chain broken at seq {seq}.");
            println!("  Expected hash: {expected_hash}");
            if actual_hash.is_empty() {
                println!("  Actual hash:   none, the row is gone");
            } else {
                println!("  Actual hash:   {actual_hash}");
            }
            println!(
                "  {verified_count} events verified before the break; events at and after seq {seq} in this session should not be relied on."
            );
            println!();
            println!("  The audit log has been tampered with.");
            std::process::exit(1);
        }
        VerifyResult::SignatureInvalid {
            session_id,
            seq,
            signing_key_id,
            reason,
            verified_count,
            invalid_signatures_count: _,
        } => {
            println!("  Audit log integrity: SIGNATURE INVALID");
            println!("  Session: {session_id}");
            println!("  Offending ChainHead seq: {seq}");
            println!("  Signing key id: {signing_key_id}");
            println!("  Reason: {reason}");
            println!(
                "  {verified_count} events verified across earlier sessions before the invalid signature."
            );
            println!();
            println!("  The chain head signature does not anchor the recorded chain.");
            std::process::exit(1);
        }
        VerifyResult::MissingChainHead {
            session_id,
            rows,
            verified_count,
        } => {
            println!("  Audit log integrity: MISSING CHAIN HEAD");
            println!("  Session: {session_id}");
            println!("  Rows in session: {rows}");
            println!("  {verified_count} events verified across earlier sessions before this gap.");
            println!();
            println!("  --require-signed is set and this session has no signed ChainHead rows.");
            std::process::exit(1);
        }
        VerifyResult::Empty => {
            println!("  Audit log is empty.");
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// JSON output
// ---------------------------------------------------------------------------

fn print_log_json(
    events: &[wirken_audit::StoredEvent],
    _session_filter: Option<&str>,
) -> Result<()> {
    let json_events: Vec<_> = events
        .iter()
        .map(|e| {
            json!({
                "id": e.id,
                "ts": e.event.ts.to_rfc3339(),
                "actor_kind": match e.event.actor_kind {
                    wirken_audit::ActorKind::User => "user",
                    wirken_audit::ActorKind::Agent => "agent",
                    wirken_audit::ActorKind::Service => "service",
                },
                "actor_id": e.event.actor_id,
                "action": e.event.action,
                "target": e.event.target,
                "channel": e.event.channel,
                "session": SessionView::from_session_string(e.event.session.as_deref().unwrap_or("")),
                "detail": e.event.detail,
                "hash": e.hash,
            })
        })
        .collect();

    let body = json!({
        "schema_version": SCHEMA_VERSION,
        "wirken_version": WIRKEN_VERSION,
        "events": json_events,
    });

    println!("{}", serde_json::to_string_pretty(&body)?);
    Ok(())
}

fn print_verify_json(
    result: &VerifyResult,
    require_signed: bool,
    anchor_note: Option<&str>,
) -> Result<()> {
    let mut body = match result {
        VerifyResult::Ok {
            rows_verified,
            sessions_total,
            signed_heads_count,
            unsigned_heads_count,
            invalid_signatures_count,
            sessions_with_no_signed_heads,
            signing_key_ids_seen,
            unsigned_tail_max_len,
            schema_drift_records,
        } => json!({
            "schema_version": SCHEMA_VERSION,
            "wirken_version": WIRKEN_VERSION,
            "result": "ok",
            "rows_verified": rows_verified,
            "sessions_total": sessions_total,
            "signed_heads_count": signed_heads_count,
            "unsigned_heads_count": unsigned_heads_count,
            "invalid_signatures_count": invalid_signatures_count,
            "sessions_with_no_signed_heads": sessions_with_no_signed_heads,
            "signing_key_ids_seen": signing_key_ids_seen,
            "unsigned_tail_max_len": unsigned_tail_max_len,
            "schema_drift_records": schema_drift_records.iter().map(|r| json!({
                "session": r.session_id,
                "seq": r.seq,
                "reason": r.reason,
            })).collect::<Vec<_>>(),
            "require_signed": require_signed,
        }),
        VerifyResult::Empty => json!({
            "schema_version": SCHEMA_VERSION,
            "wirken_version": WIRKEN_VERSION,
            "result": "empty",
            "require_signed": require_signed,
        }),
        VerifyResult::Broken {
            session_id,
            seq,
            expected_hash,
            actual_hash,
            verified_count,
        } => json!({
            "schema_version": SCHEMA_VERSION,
            "wirken_version": WIRKEN_VERSION,
            "result": "broken",
            "session": SessionView::from_session_string(session_id.as_str()),
            "seq": seq,
            "expected_hash": expected_hash,
            "actual_hash": actual_hash,
            "verified_count": verified_count,
            "require_signed": require_signed,
        }),
        VerifyResult::SignatureInvalid {
            session_id,
            seq,
            signing_key_id,
            reason,
            verified_count,
            invalid_signatures_count,
        } => json!({
            "schema_version": SCHEMA_VERSION,
            "wirken_version": WIRKEN_VERSION,
            "result": "signature_invalid",
            "session": SessionView::from_session_string(session_id.as_str()),
            "seq": seq,
            "signing_key_id": signing_key_id,
            "reason": reason,
            "verified_count": verified_count,
            "invalid_signatures_count": invalid_signatures_count,
            "require_signed": require_signed,
        }),
        VerifyResult::MissingChainHead {
            session_id,
            rows,
            verified_count,
        } => json!({
            "schema_version": SCHEMA_VERSION,
            "wirken_version": WIRKEN_VERSION,
            "result": "missing_chain_head",
            "session": SessionView::from_session_string(session_id.as_str()),
            "rows": rows,
            "verified_count": verified_count,
            "require_signed": require_signed,
        }),
    };
    if let Some(note) = anchor_note {
        body["anchor_warning"] = serde_json::Value::String(note.to_string());
    }
    println!("{}", serde_json::to_string_pretty(&body)?);
    if matches!(
        result,
        VerifyResult::Broken { .. }
            | VerifyResult::SignatureInvalid { .. }
            | VerifyResult::MissingChainHead { .. }
    ) {
        std::process::exit(1);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn parse_rfc3339(s: &str) -> Result<wirken_time::Timestamp> {
    let dt = wirken_time::parse_rfc3339(s)
        .with_context(|| format!("not an RFC 3339 timestamp: '{s}'"))?;
    Ok(dt)
}

#[allow(
    clippy::string_slice,
    reason = "cut is walked back to a char boundary before slicing"
)]
fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut cut = max.saturating_sub(1);
    while !s.is_char_boundary(cut) {
        cut -= 1;
    }
    format!("{}…", &s[..cut])
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Takes one read, then fails the next.
    struct SecondReadFails(
        wirken_audit::SqliteSessionLog,
        std::sync::atomic::AtomicUsize,
    );

    type Handle = wirken_audit::SessionHandle<wirken_audit::OwnSession>;
    type Rows = Vec<wirken_audit::StoredSessionEvent>;

    impl wirken_audit::SessionLog for SecondReadFails {
        fn handle_for(&self, id: wirken_audit::SessionId) -> Handle {
            self.0.handle_for(id)
        }
        fn append(
            &self,
            handle: &Handle,
            trust: wirken_audit::TrustLevel,
            event: wirken_audit::SessionEvent,
        ) -> std::result::Result<u64, wirken_audit::AuditError> {
            self.0.append(handle, trust, event)
        }
        fn get_range(
            &self,
            handle: &Handle,
            range: std::ops::Range<u64>,
        ) -> std::result::Result<Rows, wirken_audit::AuditError> {
            self.0.get_range(handle, range)
        }
        fn get_since(
            &self,
            handle: &Handle,
            start: u64,
        ) -> std::result::Result<Rows, wirken_audit::AuditError> {
            if self.1.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 1 {
                return Err(wirken_audit::AuditError::ChannelClosed);
            }
            self.0.get_since(handle, start)
        }
        fn last_index(
            &self,
            handle: &Handle,
        ) -> std::result::Result<Option<u64>, wirken_audit::AuditError> {
            self.0.last_index(handle)
        }
        fn rewind(
            &self,
            handle: &Handle,
            n_before: u64,
            reason: &str,
        ) -> std::result::Result<u64, wirken_audit::AuditError> {
            self.0.rewind(handle, n_before, reason)
        }
        fn verify(
            &self,
            handle: &Handle,
        ) -> std::result::Result<wirken_audit::SessionVerifyResult, wirken_audit::AuditError>
        {
            self.0.verify(handle)
        }
        fn verify_to_recorded_head(
            &self,
            handle: &Handle,
        ) -> std::result::Result<wirken_audit::SessionVerifyResult, wirken_audit::AuditError>
        {
            self.0.verify_to_recorded_head(handle)
        }
    }

    /// The read that finds which agent a sub-agent session ran as fails.
    /// The check is an error, not a count of sessions with no identity.
    #[test]
    fn an_attested_session_whose_agent_is_unread_fails_the_check() {
        use wirken_audit::SessionLog;
        let dir = tempfile::tempdir().unwrap();
        let sid = "default/test/c1#sub-0".to_string();
        let log = SecondReadFails(
            wirken_audit::SqliteSessionLog::open_in_memory().unwrap(),
            Default::default(),
        );
        let handle = log.handle_for(wirken_audit::SessionId::new(sid.clone()));
        log.append(
            &handle,
            wirken_audit::TrustLevel::System,
            serde_json::from_value(json!({
                "kind": "attestation",
                "chain_head_seq": 0,
                "chain_head_hash": "0".repeat(64),
                "signature": "00".repeat(64),
                "signer_pubkey": "0".repeat(64),
            }))
            .unwrap(),
        )
        .unwrap();
        let checked = verify_recent_attestations_on_disk(&log, &[sid], dir.path(), None);
        let said = checked.unwrap_err().to_string();
        assert!(
            said.contains("the sub-agent's binding could not be read"),
            "{said}"
        );
    }

    #[test]
    fn session_view_decomposes_canonical_form() {
        let v = SessionView::from_session_string("assistant/webchat/abc123");
        assert_eq!(v.full, "assistant/webchat/abc123");
        assert_eq!(v.agent.as_deref(), Some("assistant"));
        assert_eq!(v.channel.as_deref(), Some("webchat"));
        assert_eq!(v.id.as_deref(), Some("abc123"));
    }

    #[test]
    fn session_view_keeps_full_for_non_canonical() {
        let v = SessionView::from_session_string("dryrun");
        assert_eq!(v.full, "dryrun");
        assert!(v.agent.is_none());
        assert!(v.channel.is_none());
        assert!(v.id.is_none());
    }

    #[test]
    fn session_view_keeps_full_for_two_part_id() {
        let v = SessionView::from_session_string("agent/channel");
        assert_eq!(v.full, "agent/channel");
        assert!(
            v.agent.is_none(),
            "two-part id should not partially decompose"
        );
        assert!(v.channel.is_none());
        assert!(v.id.is_none());
    }

    #[test]
    fn session_view_serializes_decomposed_when_present() {
        let v = SessionView::from_session_string("assistant/webchat/abc");
        let json = serde_json::to_value(&v).unwrap();
        assert_eq!(json["full"], "assistant/webchat/abc");
        assert_eq!(json["agent"], "assistant");
        assert_eq!(json["channel"], "webchat");
        assert_eq!(json["id"], "abc");
    }

    #[test]
    fn session_view_omits_decomposed_when_absent() {
        let v = SessionView::from_session_string("dryrun");
        let json = serde_json::to_value(&v).unwrap();
        assert_eq!(json["full"], "dryrun");
        assert!(json.get("agent").is_none());
        assert!(json.get("channel").is_none());
        assert!(json.get("id").is_none());
    }

    #[test]
    fn parse_anchor_key_accepts_64_hex_and_lowercases() {
        assert_eq!(parse_anchor_key(&"AB".repeat(32)).unwrap(), "ab".repeat(32));
        // Tolerates surrounding whitespace, as a .pub file carries a
        // trailing newline.
        let padded = format!("  {}\n", "cd".repeat(32));
        assert_eq!(parse_anchor_key(&padded).unwrap(), "cd".repeat(32));
    }

    #[test]
    fn parse_anchor_key_rejects_malformed() {
        assert!(parse_anchor_key("").is_err());
        assert!(parse_anchor_key(&"ab".repeat(31)).is_err(), "too short");
        assert!(parse_anchor_key(&"zz".repeat(32)).is_err(), "non-hex");
    }

    #[test]
    fn resolve_anchors_reads_literal_hex_and_file() {
        let tmp = tempfile::tempdir().unwrap();
        let hex = "12".repeat(32);
        let file_key = "34".repeat(32);
        let pub_path = tmp.path().join("anchor.pub");
        // Mimic audit-signing.pub: hex with a trailing newline.
        std::fs::write(&pub_path, format!("{file_key}\n")).unwrap();

        let anchors = vec![hex.clone(), pub_path.to_string_lossy().into_owned()];
        let (set, coresident) = resolve_anchors(&anchors, tmp.path()).unwrap();
        assert_eq!(set.len(), 2);
        assert!(set.contains(&hex));
        assert!(set.contains(&file_key));
        assert!(
            !coresident,
            "explicit --anchor is out of band, not co-resident"
        );
    }

    #[test]
    fn resolve_anchors_defaults_to_local_pub_when_no_flag() {
        let tmp = tempfile::tempdir().unwrap();
        let pub_path = audit_public_key_path(tmp.path());
        std::fs::create_dir_all(pub_path.parent().unwrap()).unwrap();
        let key = "56".repeat(32);
        std::fs::write(&pub_path, key.clone()).unwrap();

        let (set, coresident) = resolve_anchors(&[], tmp.path()).unwrap();
        assert_eq!(set, [key].into_iter().collect());
        assert!(
            coresident,
            "local-pub fallback is the co-resident default and must be flagged loud"
        );
    }

    #[test]
    fn resolve_anchors_empty_without_flag_or_local_pub() {
        let tmp = tempfile::tempdir().unwrap();
        let (set, coresident) = resolve_anchors(&[], tmp.path()).unwrap();
        assert!(set.is_empty());
        assert!(!coresident);
    }

    #[test]
    fn resolve_anchors_flags_explicit_coresident_anchor() {
        // Regression: an explicit --anchor that resolves to the
        // co-resident key must still be flagged, so naming the local file
        // (or its hex) does not escape the tamperable-anchor warning.
        let tmp = tempfile::tempdir().unwrap();
        let pub_path = audit_public_key_path(tmp.path());
        std::fs::create_dir_all(pub_path.parent().unwrap()).unwrap();
        let key = "ab".repeat(32);
        std::fs::write(&pub_path, &key).unwrap();

        // --anchor <co-resident file path>
        let (set, coresident) =
            resolve_anchors(&[pub_path.to_string_lossy().into_owned()], tmp.path()).unwrap();
        assert!(
            coresident,
            "explicit --anchor at the co-resident file must warn"
        );
        assert_eq!(set.len(), 1);

        // --anchor <co-resident key hex>
        let (_s2, coresident2) = resolve_anchors(std::slice::from_ref(&key), tmp.path()).unwrap();
        assert!(
            coresident2,
            "explicit --anchor with the co-resident key hex must warn"
        );

        // A genuinely out-of-band key is not flagged.
        let (_s3, coresident3) = resolve_anchors(&["cd".repeat(32)], tmp.path()).unwrap();
        assert!(!coresident3);
    }
}
