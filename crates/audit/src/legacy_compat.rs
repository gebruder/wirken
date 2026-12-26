//! Backward-compatibility layer between the legacy [`AuditLog`] API
//! and the new [`SqliteSessionLog`] storage.
//!
//! `session_events` is the single source of truth. The legacy
//! `audit_events` table no longer exists as a real table: it is a SQL
//! view that COALESCEs JSON fields out of the
//! [`SessionEvent`] payload so existing SIEM consumers see both
//! legacy events and typed events without changing their queries.
//!
//! This module owns:
//!
//! - [`migrate_legacy_audit_events`] — one-shot migration that
//!   copies any existing `audit_events` rows into `session_events`
//!   under a sentinel session id, then drops the table and creates
//!   the view in its place. Idempotent: safe to call on every open.
//! - [`write_legacy`] — converts an [`AuditEvent`] into a
//!   [`SessionEvent::AuditLegacy`] and appends it to the session
//!   log.
//! - [`query_legacy`] — runs the existing [`AuditQuery`] filter
//!   against the new view.
//! - [`verify_legacy`] — walks every session in the log and verifies
//!   each chain independently. Returns the same [`VerifyResult`]
//!   shape so the existing `wirken audit verify` CLI keeps working.
//! - [`prune_legacy`] — applies the legacy retention policy by
//!   deleting old `session_events` rows, preserving each per-session
//!   chain by keeping a checkpoint row.
//!
//! [`AuditLog`]: crate::AuditLog
//! [`SessionEvent`]: crate::SessionEvent

use rusqlite::{Connection, OptionalExtension, params};
use sha2::{Digest, Sha256};
use wirken_time::{Timestamp, TimestampExt};

use crate::error::AuditError;
use crate::event::{ActorKind, AuditEvent, StoredEvent};
use crate::log::{AuditQuery, VerifyResult};
use crate::session_log::{
    GATEWAY_HEADS_SESSION, SessionEvent, SessionId, SessionLog, SessionVerifyResult,
    SqliteSessionLog, TrustLevel,
};

fn classify_legacy_actor(actor: &str) -> ActorKind {
    matches!(actor, "gateway" | "orchestrator" | "audit" | "webchat-user")
        .then_some(ActorKind::Service)
        .unwrap_or(ActorKind::User)
}

/// Sentinel session id for legacy audit events that have no session
/// (empty `session` field on the original [`AuditEvent`] — typically
/// gateway-level events like `gateway.start`, `adapter.connect`).
pub(crate) const SYSTEM_SESSION: &str = "__system__";

/// Sentinel session id used by [`migrate_legacy_audit_events`] for
/// rows copied out of the legacy `audit_events` table.
pub(crate) const PRE_MIGRATION_SESSION: &str = "__pre_migration__";

// ---------------------------------------------------------------------------
// Migration
// ---------------------------------------------------------------------------

/// One-shot migration: if `audit_events` exists as a real table,
/// copy every row into `session_events` under
/// [`PRE_MIGRATION_SESSION`], drop the table, and create the view in
/// its place. If `audit_events` is already a view (i.e. migration
/// already ran), or if it doesn't exist at all, just create the view
/// idempotently.
///
/// Always safe to call on every open.
pub(crate) fn migrate_legacy_audit_events(log: &SqliteSessionLog) -> Result<usize, AuditError> {
    log.with_conn(|conn| {
        let kind: Option<String> = conn
            .query_row(
                "SELECT type FROM sqlite_master WHERE name = 'audit_events'",
                [],
                |row| row.get(0),
            )
            .ok();

        match kind.as_deref() {
            Some("view") => {
                // Migration already ran, but `CREATE VIEW` does not
                // redefine an existing view, so a definition that
                // changed between releases would never reach a
                // database created by an older one. Recreate it, so
                // the binary always reads through the definition it
                // was built with.
                create_legacy_view(conn)?;
                Ok(0)
            }
            Some("table") => {
                let migrated = copy_legacy_table_into_session_events(conn)?;
                conn.execute("DROP TABLE audit_events", [])?;
                create_legacy_view(conn)?;
                Ok(migrated)
            }
            Some(other) => Err(AuditError::SiemConfig(format!(
                "audit_events exists as unexpected kind: {other}"
            ))),
            None => {
                // Fresh install. Just create the view.
                create_legacy_view(conn)?;
                Ok(0)
            }
        }
    })
}

fn create_legacy_view(conn: &Connection) -> Result<(), AuditError> {
    // `actor_id` (1.2.0+) is the canonical key; `actor` (pre-1.2.0)
    // is the fallback so SIEM consumers querying old and new rows
    // through the same view see a non-empty `actor` column for both.
    // `actor_kind` is exposed alongside so callers that want the
    // typed dimension can group on it without re-parsing the payload.
    //
    // `detail` carries an `AuditLegacy` row's own `detail` when the
    // payload has that key, and otherwise the rest of a native
    // session-log payload with the fields this view already exposes
    // as columns removed. Extracting only `$.detail` left every
    // native event with a null: `permission_approved` reported no
    // `approved_by`, `tool_result` no output. `json_type` rather
    // than `json_extract` decides which branch applies, so a row
    // whose `detail` is JSON null keeps reading as null instead of
    // falling through to the payload.
    conn.execute_batch(
        "DROP VIEW IF EXISTS audit_events;
         CREATE VIEW audit_events AS
         SELECT
             id,
             ts,
             COALESCE(
                 json_extract(payload, '$.actor_id'),
                 json_extract(payload, '$.actor'),
                 ''
             ) AS actor,
             COALESCE(json_extract(payload, '$.actor_kind'), '') AS actor_kind,
             COALESCE(
                 json_extract(payload, '$.action'),
                 json_extract(payload, '$.kind'),
                 ''
             ) AS action,
             COALESCE(json_extract(payload, '$.target'), '') AS target,
             COALESCE(json_extract(payload, '$.channel'), '') AS channel,
             session_id AS session,
             COALESCE(
                 CASE
                     WHEN json_type(payload, '$.detail') IS NOT NULL
                         THEN json_extract(payload, '$.detail')
                     ELSE json_remove(
                         payload,
                         '$.kind',
                         '$.actor_id',
                         '$.actor',
                         '$.actor_kind',
                         '$.action',
                         '$.target',
                         '$.channel'
                     )
                 END,
                 'null'
             ) AS detail,
             hash
         FROM session_events;",
    )?;
    Ok(())
}

fn copy_legacy_table_into_session_events(conn: &Connection) -> Result<usize, AuditError> {
    let mut stmt = conn.prepare(
        "SELECT ts, actor, action, target, channel, session, detail
         FROM audit_events
         ORDER BY id ASC",
    )?;
    let rows = stmt.query_map([], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, String>(3)?,
            row.get::<_, String>(4)?,
            row.get::<_, String>(5)?,
            row.get::<_, String>(6)?,
        ))
    })?;

    let tx = conn.unchecked_transaction()?;
    let mut count = 0usize;

    // All migrated rows go into a single chain under the
    // pre-migration sentinel so the original ordering is preserved.
    let session_id = PRE_MIGRATION_SESSION;
    let initial_seq: u64 = tx
        .query_row(
            "SELECT MAX(seq) FROM session_events WHERE session_id = ?1",
            params![session_id],
            |row| row.get::<_, Option<i64>>(0),
        )
        .ok()
        .flatten()
        .map(|n| (n as u64) + 1)
        .unwrap_or(0);
    let mut prev_hash: String = tx
        .query_row(
            "SELECT hash FROM session_events
             WHERE session_id = ?1
             ORDER BY seq DESC LIMIT 1",
            params![session_id],
            |row| row.get::<_, String>(0),
        )
        .unwrap_or_default();

    for (idx, row) in rows.enumerate() {
        let (ts, actor, action, target, channel, _session, detail_json) = row?;
        let detail: serde_json::Value = serde_json::from_str(&detail_json)?;
        let actor_kind = classify_legacy_actor(&actor);
        let channel = if channel.is_empty() {
            None
        } else {
            Some(channel)
        };

        let event = SessionEvent::AuditLegacy {
            actor_kind,
            actor_id: actor,
            action,
            target,
            channel,
            detail,
        };

        let payload_bytes = serde_json::to_vec(&event)?;
        let leaf_hash = sha256_hex(&payload_bytes);
        let row_hash = chain_hex(&prev_hash, &leaf_hash);
        let payload_str =
            String::from_utf8(payload_bytes).expect("serde_json output is always valid utf-8");

        let next_seq = initial_seq + idx as u64;
        tx.execute(
            "INSERT INTO session_events
                 (session_id, seq, ts, trust, payload, leaf_hash, prev_hash, hash)
             VALUES (?1, ?2, ?3, 'system', ?4, ?5, ?6, ?7)",
            params![
                session_id,
                next_seq as i64,
                ts,
                payload_str,
                leaf_hash,
                prev_hash,
                row_hash,
            ],
        )?;

        prev_hash = row_hash;
        count = idx + 1;
    }

    tx.commit()?;
    Ok(count)
}

// ---------------------------------------------------------------------------
// Write
// ---------------------------------------------------------------------------

/// Convert an [`AuditEvent`] into a [`SessionEvent::AuditLegacy`]
/// and append it to the session log under either the event's
/// `session` field or [`SYSTEM_SESSION`] if absent. The original
/// timestamp is preserved.
pub(crate) fn write_legacy(log: &SqliteSessionLog, event: &AuditEvent) -> Result<(), AuditError> {
    let session_id = event.session.as_deref().unwrap_or(SYSTEM_SESSION);
    let handle = log.handle_for(SessionId::new(session_id));
    let session_event = SessionEvent::AuditLegacy {
        actor_kind: event.actor_kind,
        actor_id: event.actor_id.clone(),
        action: event.action.clone(),
        target: event.target.clone(),
        channel: event.channel.clone(),
        detail: event.detail.clone(),
    };
    log.append_with_ts(&handle, TrustLevel::System, session_event, event.ts)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Query
// ---------------------------------------------------------------------------

/// Run the legacy [`AuditQuery`] against the `audit_events` view.
/// Returns rows in `id DESC` order to match the pre-slice-2
/// behaviour. Per-row `hash` is the chain hash of the underlying
/// `session_events` row, which is per-session — callers that
/// compared global hashes will not get meaningful equality across
/// sessions, but row-level tamper detection still works.
pub(crate) fn query_legacy(
    log: &SqliteSessionLog,
    q: &AuditQuery,
) -> Result<Vec<StoredEvent>, AuditError> {
    log.with_conn(|conn| {
        let mut sql = String::from(
            "SELECT id, ts, actor, actor_kind, action, target, channel, session, detail, hash
             FROM audit_events WHERE 1=1",
        );
        let mut bind_values: Vec<Box<dyn rusqlite::types::ToSql>> = Vec::new();

        if let Some(ref action) = q.action {
            sql.push_str(&format!(" AND action = ?{}", bind_values.len() + 1));
            bind_values.push(Box::new(action.clone()));
        }
        if let Some(ref channel) = q.channel {
            sql.push_str(&format!(" AND channel = ?{}", bind_values.len() + 1));
            bind_values.push(Box::new(channel.clone()));
        }
        if let Some(ref actor) = q.actor {
            sql.push_str(&format!(" AND actor = ?{}", bind_values.len() + 1));
            bind_values.push(Box::new(actor.clone()));
        }
        if let Some(ref session) = q.session {
            sql.push_str(&format!(" AND session = ?{}", bind_values.len() + 1));
            bind_values.push(Box::new(session.clone()));
        }
        if let Some(since) = q.since {
            sql.push_str(&format!(" AND ts >= ?{}", bind_values.len() + 1));
            bind_values.push(Box::new(since.to_rfc3339()));
        }
        if let Some(until) = q.until {
            sql.push_str(&format!(" AND ts <= ?{}", bind_values.len() + 1));
            bind_values.push(Box::new(until.to_rfc3339()));
        }

        sql.push_str(" ORDER BY id DESC");
        if let Some(limit) = q.limit {
            sql.push_str(&format!(" LIMIT {limit}"));
        }

        let params_refs: Vec<&dyn rusqlite::types::ToSql> =
            bind_values.iter().map(|b| b.as_ref()).collect();
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(params_refs.as_slice(), |row| {
            let ts_str: String = row.get(1)?;
            let actor_id: String = row.get(2)?;
            let actor_kind_str: String = row.get(3)?;
            let channel: String = row.get(6)?;
            let session: String = row.get(7)?;
            let detail_str: String = row.get(8)?;
            let actor_kind = if actor_kind_str.is_empty() {
                classify_legacy_actor(&actor_id)
            } else {
                match actor_kind_str.as_str() {
                    "user" => crate::event::ActorKind::User,
                    "agent" => crate::event::ActorKind::Agent,
                    "service" => crate::event::ActorKind::Service,
                    _ => classify_legacy_actor(&actor_id),
                }
            };
            Ok(StoredEvent {
                id: row.get(0)?,
                event: AuditEvent {
                    ts: wirken_time::parse_rfc3339(&ts_str).unwrap_or_default(),
                    actor_kind,
                    actor_id,
                    action: row.get(4)?,
                    target: row.get(5)?,
                    channel: if channel.is_empty() {
                        None
                    } else {
                        Some(channel)
                    },
                    session: if session.is_empty() {
                        None
                    } else {
                        Some(session)
                    },
                    detail: serde_json::from_str(&detail_str).unwrap_or_default(),
                },
                hash: row.get(9)?,
            })
        })?;

        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    })
}

/// The newest legacy row for each target, among the rows whose action
/// is one of `actions`, oldest first. Reads `session_events` itself
/// rather than the `audit_events` view, so it needs nothing beyond
/// [`SqliteSessionLog::open`] and works on a log no gateway has
/// migrated. Row ids are global, so the newest row is the highest id.
pub(crate) fn latest_legacy_per_target(
    log: &SqliteSessionLog,
    actions: &[&str],
) -> Result<Vec<StoredEvent>, AuditError> {
    if actions.is_empty() {
        return Ok(Vec::new());
    }
    log.with_conn(|conn| {
        let placeholders = (1..=actions.len())
            .map(|i| format!("?{i}"))
            .collect::<Vec<_>>()
            .join(", ");
        let sql = format!(
            "SELECT id, ts, session_id, payload, hash FROM session_events
             WHERE id IN (
                 SELECT MAX(id) FROM session_events
                 WHERE json_extract(payload, '$.kind') = 'audit_legacy'
                   AND json_extract(payload, '$.action') IN ({placeholders})
                 GROUP BY json_extract(payload, '$.target')
             )
             ORDER BY id ASC"
        );
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(actions.iter()), |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id, ts, session, payload, hash) = row?;
            // The SQL matched on the payload's kind; a payload that then
            // fails to parse as the legacy variant is skipped.
            let Ok(SessionEvent::AuditLegacy {
                actor_kind,
                actor_id,
                action,
                target,
                channel,
                detail,
            }) = serde_json::from_str::<SessionEvent>(&payload)
            else {
                continue;
            };
            out.push(StoredEvent {
                id,
                event: AuditEvent {
                    ts: wirken_time::parse_rfc3339(&ts).unwrap_or_default(),
                    actor_kind,
                    actor_id,
                    action,
                    target,
                    channel,
                    session: Some(session),
                    detail,
                },
                hash,
            });
        }
        Ok(out)
    })
}

// ---------------------------------------------------------------------------
// Verify
// ---------------------------------------------------------------------------

/// Walk every session in `session_events` and run
/// [`SessionLog::verify`] on each. Returns the legacy
/// [`VerifyResult`] shape:
///
/// - `Ok { rows_verified }` — total events across all sessions
/// - `Empty` — no rows in any session
/// - `Broken { session_id, seq, expected_hash, actual_hash,
///   verified_count }` — first session that fails. `verified_count`
///   sums events from sessions that completed verification plus the
///   per-session count up to (but not including) the breaking event.
pub(crate) fn verify_legacy(
    log: &SqliteSessionLog,
    require_signed: bool,
) -> Result<VerifyResult, AuditError> {
    let session_ids = list_session_ids(log)?;
    if session_ids.is_empty() {
        return Ok(VerifyResult::Empty);
    }

    let mut total = 0usize;
    let mut sessions_total = 0usize;
    let mut signed_heads_count = 0usize;
    let mut sessions_with_no_signed_heads = 0usize;
    let mut signing_key_ids: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut unsigned_tail_max_len = 0usize;
    let mut schema_drift_records: Vec<crate::session_log::SchemaDriftRecord> = Vec::new();

    for sid in &session_ids {
        let handle = log.handle_for(SessionId::new(sid.clone()));

        // Phase 1: chain integrity. Unchanged from the pre-signing
        // verifier; signature checks run on top of an intact chain.
        match log.verify(&handle)? {
            SessionVerifyResult::Ok { rows_verified } => {
                total += rows_verified;
            }
            SessionVerifyResult::Empty => {
                continue;
            }
            SessionVerifyResult::Broken {
                seq,
                expected_hash,
                actual_hash,
                verified_count,
            } => {
                return Ok(VerifyResult::Broken {
                    session_id: SessionId::new(sid.clone()),
                    seq,
                    expected_hash,
                    actual_hash,
                    verified_count: total as u64 + verified_count,
                });
            }
        }

        sessions_total += 1;

        // Phase 2: signatures. An invalid signature is always a
        // hard fail. A session with zero ChainHead rows is a
        // hard fail only when require_signed is set; otherwise it
        // is counted as transition-era.
        let sigres = log.verify_signatures(&handle)?;
        if let Some(detail) = sigres.first_invalid {
            return Ok(VerifyResult::SignatureInvalid {
                session_id: SessionId::new(sid.clone()),
                seq: detail.seq,
                signing_key_id: detail.signing_key_id,
                reason: detail.reason,
                verified_count: total as u64,
                invalid_signatures_count: 1,
            });
        }

        if sigres.signed_heads_count == 0 {
            if require_signed {
                return Ok(VerifyResult::MissingChainHead {
                    session_id: SessionId::new(sid.clone()),
                    rows: sigres.session_total_events as u64,
                    verified_count: total as u64,
                });
            }
            sessions_with_no_signed_heads += 1;
        }

        signed_heads_count += sigres.signed_heads_count;
        for k in sigres.signing_key_ids_seen {
            signing_key_ids.insert(k);
        }
        if sigres.unsigned_tail_len > unsigned_tail_max_len {
            unsigned_tail_max_len = sigres.unsigned_tail_len;
        }
        schema_drift_records.extend(sigres.schema_drift_records);
    }

    // Phase 3: every lane against the newest head the heads lane
    // recorded for it. A lane that ends before that head was cut.
    if let Some(cut) = recorded_head_break(log)? {
        return Ok(VerifyResult::Broken {
            session_id: SessionId::new(cut.lane),
            seq: cut.head_seq,
            expected_hash: cut.recorded_hash,
            actual_hash: cut.stored_hash,
            verified_count: total as u64,
        });
    }

    if total == 0 {
        Ok(VerifyResult::Empty)
    } else {
        Ok(VerifyResult::Ok {
            rows_verified: total,
            sessions_total,
            signed_heads_count,
            unsigned_heads_count: 0,
            invalid_signatures_count: 0,
            sessions_with_no_signed_heads,
            signing_key_ids_seen: signing_key_ids.into_iter().collect(),
            unsigned_tail_max_len,
            schema_drift_records,
        })
    }
}

/// A lane that no longer holds the head the heads lane last recorded
/// for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RecordedHeadBreak {
    pub lane: String,
    pub head_seq: u64,
    pub recorded_hash: String,
    /// The hash at `head_seq` now, empty when the row is gone.
    pub stored_hash: String,
}

/// The first lane, by name, whose newest recorded head is not on it:
/// the row is gone or its hash moved. Read in one transaction, so a
/// head and the row recording it are seen together. A head numbered
/// below the lane's first row was pruned from the front with the rows
/// before it, and is not held against the lane.
pub(crate) fn recorded_head_break(
    log: &SqliteSessionLog,
) -> Result<Option<RecordedHeadBreak>, AuditError> {
    log.with_conn(|conn| {
        let tx =
            rusqlite::Transaction::new_unchecked(conn, rusqlite::TransactionBehavior::Deferred)?;
        let mut newest: std::collections::BTreeMap<String, (u64, String)> =
            std::collections::BTreeMap::new();
        {
            let mut stmt = tx.prepare(
                "SELECT payload FROM session_events WHERE session_id = ?1 ORDER BY seq ASC",
            )?;
            let rows = stmt.query_map(params![GATEWAY_HEADS_SESSION], |row| {
                row.get::<_, String>(0)
            })?;
            for payload in rows {
                if let Ok(SessionEvent::LaneHeadRecorded {
                    lane,
                    head_seq,
                    head_hash,
                }) = serde_json::from_str::<SessionEvent>(&payload?)
                {
                    newest.insert(lane, (head_seq, head_hash.0));
                }
            }
        }
        for (lane, (head_seq, recorded_hash)) in newest {
            let cut = head_break(&tx, lane, head_seq, recorded_hash)?;
            if cut.is_some() {
                return Ok(cut);
            }
        }
        Ok(None)
    })
}

/// The rows of the heads lane that name a lane. A query uses the index
/// over them only where it repeats this text.
pub(crate) const RECORDED_LANE_ROWS: &str =
    r#"session_id = 'gateway-heads' AND instr(payload, '"lane":') > 0"#;

/// The lane such a row names, where the payload is exactly what an
/// append writes, and empty for any other payload. Never an error, so no
/// stored row can keep the index from being built.
pub(crate) const RECORDED_LANE_KEY: &str = "CASE WHEN json_valid(payload) THEN
     CASE WHEN payload = json_object(
         'kind', 'lane_head_recorded',
         'lane', json_extract(payload, '$.lane'),
         'head_seq', json_extract(payload, '$.head_seq'),
         'head_hash', json_extract(payload, '$.head_hash'))
     THEN json_extract(payload, '$.lane') ELSE '' END
 ELSE '' END";

/// The newest row of the heads lane that names a lane: `?1` its name,
/// `?2` the field as an append stores it. The second half reads the rows
/// that are not as an append writes them, so one of those that names the
/// lane is still found.
pub(crate) fn newest_recorded_head_sql() -> String {
    let newest = |key: &str| {
        format!(
            "SELECT * FROM (SELECT seq, payload FROM session_events
               WHERE {RECORDED_LANE_ROWS} AND {RECORDED_LANE_KEY} = {key}
                 AND instr(payload, ?2) > 0
               ORDER BY seq DESC LIMIT 1)"
        )
    };
    format!(
        "SELECT payload FROM ({} UNION ALL {}) ORDER BY seq DESC LIMIT 1",
        newest("?1"),
        newest("''"),
    )
}

/// [`recorded_head_break`] for one lane, found by the lane's name.
pub(crate) fn lane_recorded_head_break(
    conn: &rusqlite::Connection,
    lane: &str,
) -> Result<Option<RecordedHeadBreak>, AuditError> {
    let tx = rusqlite::Transaction::new_unchecked(conn, rusqlite::TransactionBehavior::Deferred)?;
    // The field as an append stores it.
    let named = format!("\"lane\":{}", serde_json::to_string(lane)?);
    let newest: Option<String> = tx
        .query_row(&newest_recorded_head_sql(), params![lane, named], |row| {
            row.get(0)
        })
        .optional()?;
    let Some(payload) = newest else {
        return Ok(None);
    };
    match serde_json::from_str::<SessionEvent>(&payload)? {
        SessionEvent::LaneHeadRecorded {
            lane,
            head_seq,
            head_hash,
        } => head_break(&tx, lane, head_seq, head_hash.0),
        _ => Ok(None),
    }
}

/// The break where `lane` does not hold the head recorded for it.
fn head_break(
    conn: &rusqlite::Connection,
    lane: String,
    head_seq: u64,
    recorded_hash: String,
) -> Result<Option<RecordedHeadBreak>, AuditError> {
    let first: Option<i64> = conn.query_row(
        "SELECT MIN(seq) FROM session_events WHERE session_id = ?1",
        params![lane],
        |row| row.get(0),
    )?;
    if first.is_some_and(|first| head_seq < first as u64) {
        return Ok(None);
    }
    let stored_hash: Option<String> = conn
        .query_row(
            "SELECT hash FROM session_events WHERE session_id = ?1 AND seq = ?2",
            params![lane, head_seq as i64],
            |row| row.get(0),
        )
        .optional()?;
    if stored_hash.as_deref() == Some(recorded_hash.as_str()) {
        return Ok(None);
    }
    Ok(Some(RecordedHeadBreak {
        lane,
        head_seq,
        recorded_hash,
        stored_hash: stored_hash.unwrap_or_default(),
    }))
}

pub(crate) fn list_session_ids(log: &SqliteSessionLog) -> Result<Vec<String>, AuditError> {
    log.with_conn(|conn| {
        let mut stmt =
            conn.prepare("SELECT DISTINCT session_id FROM session_events ORDER BY session_id ASC")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    })
}

// ---------------------------------------------------------------------------
// Prune
// ---------------------------------------------------------------------------

/// Delete session events older than `retention_days`. Per-session
/// chains are preserved by keeping the most recent event before the
/// cutoff in each session as a checkpoint, so [`verify_legacy`]
/// continues to validate the surviving rows.
pub(crate) fn prune_legacy(
    log: &SqliteSessionLog,
    retention_days: u32,
) -> Result<crate::log::PruneReport, AuditError> {
    let cutoff = Timestamp::now() - wirken_time::days(retention_days as i64);
    let cutoff_str = cutoff.to_rfc3339();

    log.with_conn(|conn| {
        let tx =
            rusqlite::Transaction::new_unchecked(conn, rusqlite::TransactionBehavior::Immediate)?;
        let session_ids: Vec<String> = {
            let mut stmt = tx.prepare("SELECT DISTINCT session_id FROM session_events")?;
            let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            out
        };

        let mut total_deleted = 0usize;
        let mut named: std::collections::BTreeSet<String> = Default::default();
        for sid in &session_ids {
            // Find the most recent event in this session before the
            // cutoff. We keep it as a checkpoint so the chain stays
            // valid.
            let checkpoint_seq: Option<i64> = tx
                .query_row(
                    "SELECT seq FROM session_events
                     WHERE session_id = ?1 AND ts < ?2
                     ORDER BY seq DESC LIMIT 1",
                    params![sid, cutoff_str],
                    |row| row.get(0),
                )
                .ok();

            if let Some(keep_seq) = checkpoint_seq {
                {
                    let mut stmt = tx.prepare(
                        "SELECT payload FROM session_events
                         WHERE session_id = ?1 AND ts < ?2 AND seq < ?3",
                    )?;
                    let rows = stmt.query_map(params![sid, cutoff_str, keep_seq], |row| {
                        row.get::<_, String>(0)
                    })?;
                    for payload in rows {
                        if let Ok(event) = serde_json::from_str::<SessionEvent>(&payload?) {
                            named.extend(crate::session_log::kept_hashes(&event));
                        }
                    }
                }
                let deleted = tx.execute(
                    "DELETE FROM session_events
                     WHERE session_id = ?1 AND ts < ?2 AND seq < ?3",
                    params![sid, cutoff_str, keep_seq],
                )?;
                total_deleted += deleted;
            }
            // If no event exists before the cutoff, the entire
            // session is recent — nothing to prune.
        }

        // Content a surviving row still names stays.
        if !named.is_empty() {
            let mut stmt = tx.prepare(
                "SELECT payload FROM session_events
                 WHERE payload LIKE '%\"workspace_changed\"%'
                    OR payload LIKE '%\"proxy_run_terminal_chunk\"%'",
            )?;
            let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
            for payload in rows {
                if let Ok(event) = serde_json::from_str::<SessionEvent>(&payload?) {
                    for sha in crate::session_log::kept_hashes(&event) {
                        named.remove(&sha);
                    }
                }
            }
        }
        tx.commit()?;
        Ok(crate::log::PruneReport {
            deleted: total_deleted,
            orphaned: named.into_iter().collect(),
        })
    })
}

// ---------------------------------------------------------------------------
// Hash helpers (duplicated from session_log to avoid exposing them)
// ---------------------------------------------------------------------------

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let mut s = String::with_capacity(64);
    use std::fmt::Write;
    for b in hasher.finalize().iter() {
        write!(&mut s, "{b:02x}").expect("write to String");
    }
    s
}

fn chain_hex(prev_hash: &str, leaf_hash: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(prev_hash.as_bytes());
    hasher.update(leaf_hash.as_bytes());
    let mut s = String::with_capacity(64);
    use std::fmt::Write;
    for b in hasher.finalize().iter() {
        write!(&mut s, "{b:02x}").expect("write to String");
    }
    s
}
