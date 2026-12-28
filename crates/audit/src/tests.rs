use tempfile::TempDir;
use wirken_time::{Timestamp, TimestampExt};

use crate::event::{ActorKind, AuditEvent};
// Every field type `every_session_event` has to name. Imported rather
// than path-qualified because the list below reads as data.
use crate::log::{AuditLog, AuditQuery, VerifyResult};
use crate::session_log::HexBytes;
use crate::session_log::{
    ApprovalRefusalReason, ApprovalScopeKind, BudgetAction, ChainHeadReason, EgressDecision,
    GrantExpiryDetection, HookDecision, HookKind, HookSignatureStatus, HttpFetchOutcome,
    ImportedSearchOutcome, PhaseDenyContent, PhaseExitReason, SandboxEgressModeLabel,
    SkillDeniedReason, SubagentStatus, ToolsHashVersion,
};
use crate::writer::AuditWriter;

// ---------------------------------------------------------------------------
// Direct log tests (no async, no batching)
// ---------------------------------------------------------------------------

#[test]
fn write_and_query_single_event() {
    let log = AuditLog::open_in_memory().unwrap();
    let event =
        AuditEvent::new(ActorKind::User, "user", "exec", "/bin/ls").with_channel("telegram");

    log.write_batch(&[event]).unwrap();

    let results = log.query(&AuditQuery::default()).unwrap();
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].event.action, "exec");
    assert_eq!(results[0].event.target, "/bin/ls");
    assert_eq!(results[0].event.channel.as_deref(), Some("telegram"));
}

#[test]
fn hash_chain_integrity_on_sequential_writes() {
    let log = AuditLog::open_in_memory().unwrap();

    for i in 0..100 {
        let event = AuditEvent::new(ActorKind::User, "actor", format!("action-{i}"), "target");
        log.write_batch(&[event]).unwrap();
    }

    match log.verify().unwrap() {
        VerifyResult::Ok { rows_verified, .. } => assert_eq!(rows_verified, 100),
        other => panic!("Expected Ok, got {other:?}"),
    }
}

#[test]
fn hash_chain_integrity_on_batch_write() {
    let log = AuditLog::open_in_memory().unwrap();

    let events: Vec<AuditEvent> = (0..1000)
        .map(|i| {
            AuditEvent::new(
                ActorKind::User,
                "actor",
                format!("action-{i}"),
                format!("target-{i}"),
            )
        })
        .collect();

    log.write_batch(&events).unwrap();

    match log.verify().unwrap() {
        VerifyResult::Ok { rows_verified, .. } => assert_eq!(rows_verified, 1000),
        other => panic!("Expected Ok, got {other:?}"),
    }
}

#[test]
fn tampered_row_detected() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("audit.db");
    let log = AuditLog::open(&db_path).unwrap();

    let events: Vec<AuditEvent> = (0..10)
        .map(|i| AuditEvent::new(ActorKind::User, "actor", format!("action-{i}"), "target"))
        .collect();
    log.write_batch(&events).unwrap();

    // Tamper with row 5's hash. `audit_events` is a SQL view over
    // `session_events`, so the UPDATE has to name the real table.
    drop(log);
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute(
            "UPDATE session_events SET hash = 'tampered' WHERE id = 5",
            [],
        )
        .unwrap();
    }

    let log = AuditLog::open(&db_path).unwrap();
    match log.verify().unwrap() {
        // SQL row id 5 corresponds to the 5th event in the sentinel
        // session, which is at seq 4 since per-session seq is 0-indexed.
        VerifyResult::Broken { seq, .. } => assert_eq!(seq, 4),
        other => panic!("Expected Broken at row 5, got {other:?}"),
    }
}

#[test]
fn tampered_row_data_detected() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("audit.db");
    let log = AuditLog::open(&db_path).unwrap();

    let events: Vec<AuditEvent> = (0..10)
        .map(|i| AuditEvent::new(ActorKind::User, "actor", format!("action-{i}"), "target"))
        .collect();
    log.write_batch(&events).unwrap();

    // Tamper with row 3's payload: rewrite the AuditLegacy variant so
    // the leaf_hash no longer matches the stored value. The real
    // table is `session_events`.
    drop(log);
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        let new_payload = serde_json::to_string(&serde_json::json!({
            "kind": "audit_legacy",
            "actor": "actor",
            "action": "HACKED",
            "target": "target",
            "channel": "",
            "detail": null
        }))
        .unwrap();
        conn.execute(
            "UPDATE session_events SET payload = ?1 WHERE id = 3",
            rusqlite::params![new_payload],
        )
        .unwrap();
    }

    let log = AuditLog::open(&db_path).unwrap();
    match log.verify().unwrap() {
        // SQL row id 3 corresponds to the 3rd event in the sentinel
        // session, which is at seq 2 since per-session seq is 0-indexed.
        VerifyResult::Broken { seq, .. } => assert_eq!(seq, 2),
        other => panic!("Expected Broken at row 3, got {other:?}"),
    }
}

#[test]
fn verify_empty_log() {
    let log = AuditLog::open_in_memory().unwrap();
    match log.verify().unwrap() {
        VerifyResult::Empty => {}
        other => panic!("Expected Empty, got {other:?}"),
    }
}

#[test]
fn query_filter_by_action() {
    let log = AuditLog::open_in_memory().unwrap();

    let events = vec![
        AuditEvent::new(ActorKind::User, "user", "exec", "cmd1"),
        AuditEvent::new(ActorKind::User, "user", "message.send", "msg1"),
        AuditEvent::new(ActorKind::User, "user", "exec", "cmd2"),
        AuditEvent::new(ActorKind::User, "user", "credential.access", "key1"),
    ];
    log.write_batch(&events).unwrap();

    let results = log
        .query(&AuditQuery {
            action: Some("exec".into()),
            ..Default::default()
        })
        .unwrap();

    assert_eq!(results.len(), 2);
    assert!(results.iter().all(|r| r.event.action == "exec"));
}

#[test]
fn query_filter_by_channel() {
    let log = AuditLog::open_in_memory().unwrap();

    let events = vec![
        AuditEvent::new(ActorKind::User, "user", "send", "msg").with_channel("telegram"),
        AuditEvent::new(ActorKind::User, "user", "send", "msg").with_channel("discord"),
        AuditEvent::new(ActorKind::User, "user", "send", "msg").with_channel("telegram"),
    ];
    log.write_batch(&events).unwrap();

    let results = log
        .query(&AuditQuery {
            channel: Some("telegram".into()),
            ..Default::default()
        })
        .unwrap();

    assert_eq!(results.len(), 2);
}

#[test]
fn query_with_limit() {
    let log = AuditLog::open_in_memory().unwrap();

    let events: Vec<AuditEvent> = (0..50)
        .map(|i| AuditEvent::new(ActorKind::User, "actor", "action", format!("target-{i}")))
        .collect();
    log.write_batch(&events).unwrap();

    let results = log
        .query(&AuditQuery {
            limit: Some(10),
            ..Default::default()
        })
        .unwrap();

    assert_eq!(results.len(), 10);
}

/// A prune names the kept content only the rows it deleted named: a
/// hash a surviving row still names is not orphaned.
#[test]
fn a_prune_names_the_kept_content_its_rows_alone_named() {
    use crate::session_log::{
        HashHex, SessionEvent, SessionId, SessionLog, TrustLevel, WorkspaceChange,
    };
    let tmp = TempDir::new().unwrap();
    let log = AuditLog::open(&tmp.path().join("audit.db")).unwrap();
    let inner = log.session_log();
    let h = inner.handle_for(SessionId::new("a/web/1"));
    let change = |before: &str, after: &str| SessionEvent::WorkspaceChanged {
        agent_id: "a".into(),
        tool: "exec".into(),
        changes: vec![WorkspaceChange {
            path: "f".into(),
            before: Some(HashHex(before.repeat(64))),
            after: Some(HashHex(after.repeat(64))),
        }],
        excluded: Vec::new(),
        unobserved: Vec::new(),
    };
    let old = Timestamp::now() - wirken_time::days(100);
    inner
        .append_with_ts(&h, TrustLevel::Tool, change("1", "2"), old)
        .unwrap();
    inner
        .append_with_ts(&h, TrustLevel::Tool, change("2", "3"), old)
        .unwrap();
    inner
        .append(&h, TrustLevel::Tool, change("3", "4"))
        .unwrap();
    let report = log.prune_reporting(90).unwrap();
    // The first row goes; the second is kept as the checkpoint.
    assert_eq!(report.deleted, 1);
    assert_eq!(report.orphaned, ["1".repeat(64)]);
}

#[test]
fn prune_old_events() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("audit.db");
    let log = AuditLog::open(&db_path).unwrap();

    // Insert events with backdated timestamps directly into
    // `session_events`: `audit_events` is a view and cannot be
    // inserted into. The hash chain values are dummy strings, which
    // is safe here because the prune logic filters on ts alone and
    // nothing calls verify() afterwards.
    let conn = rusqlite::Connection::open(&db_path).unwrap();
    let old_ts = (Timestamp::now() - wirken_time::days(100)).to_rfc3339();
    let recent_ts = Timestamp::now().to_rfc3339();

    for i in 0..5u64 {
        conn.execute(
            "INSERT INTO session_events
                 (session_id, seq, ts, trust, payload, leaf_hash, prev_hash, hash)
             VALUES ('__system__', ?1, ?2, 'system', '{}', '', '', ?3)",
            rusqlite::params![i as i64, old_ts, format!("hash-old-{i}")],
        )
        .unwrap();
    }
    for i in 0..3u64 {
        let seq = (i + 5) as i64;
        conn.execute(
            "INSERT INTO session_events
                 (session_id, seq, ts, trust, payload, leaf_hash, prev_hash, hash)
             VALUES ('__system__', ?1, ?2, 'system', '{}', '', '', ?3)",
            rusqlite::params![seq, recent_ts, format!("hash-new-{i}")],
        )
        .unwrap();
    }
    drop(conn);

    let log2 = AuditLog::open(&db_path).unwrap();
    let deleted = log2.prune(90).unwrap();
    // 4 deleted: the last old event is kept as a per-session
    // checkpoint so the chain (hypothetically) stays valid.
    assert_eq!(deleted, 4);

    let remaining = log.query(&AuditQuery::default()).unwrap();
    // 3 recent + 1 checkpoint = 4
    assert_eq!(remaining.len(), 4);
}

// ---------------------------------------------------------------------------
// Migration from the legacy audit_events table to session_events
// plus a view.
// ---------------------------------------------------------------------------

#[test]
fn migration_on_fresh_db_is_a_noop() {
    // Fresh in-memory DB has no audit_events table. Open should
    // create the view directly without complaint.
    let log = AuditLog::open_in_memory().unwrap();
    let results = log.query(&AuditQuery::default()).unwrap();
    assert!(results.is_empty());
}

#[test]
fn migration_of_legacy_table_copies_rows_under_sentinel() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("audit.db");

    // Create the pre-slice-2 schema by hand and insert some rows.
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE audit_events (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 ts TEXT NOT NULL,
                 actor TEXT NOT NULL,
                 action TEXT NOT NULL,
                 target TEXT NOT NULL,
                 channel TEXT NOT NULL DEFAULT '',
                 session TEXT NOT NULL DEFAULT '',
                 detail JSON NOT NULL DEFAULT 'null',
                 hash TEXT NOT NULL
             );",
        )
        .unwrap();
        let ts = Timestamp::now().to_rfc3339();
        for i in 0..3 {
            conn.execute(
                "INSERT INTO audit_events
                     (ts, actor, action, target, channel, session, detail, hash)
                 VALUES (?1, 'legacy-actor', ?2, 'legacy-target', '', '', 'null', ?3)",
                rusqlite::params![ts, format!("legacy-action-{i}"), format!("h{i}")],
            )
            .unwrap();
        }
    }

    // First open runs migration: copy → drop table → create view.
    let log = AuditLog::open(&db_path).unwrap();

    let results = log.query(&AuditQuery::default()).unwrap();
    assert_eq!(results.len(), 3);
    // Migrated rows landed under the pre-migration sentinel.
    assert!(
        results
            .iter()
            .all(|r| r.event.session.as_deref() == Some("__pre_migration__"))
    );
    assert!(results.iter().all(|r| r.event.actor_id == "legacy-actor"));

    // Verify still works on the migrated chain.
    match log.verify().unwrap() {
        VerifyResult::Ok { rows_verified, .. } => assert_eq!(rows_verified, 3),
        other => panic!("expected Ok(3), got {other:?}"),
    }

    // The audit_events table no longer exists as a table.
    let conn = rusqlite::Connection::open(&db_path).unwrap();
    let kind: String = conn
        .query_row(
            "SELECT type FROM sqlite_master WHERE name = 'audit_events'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(kind, "view");
}

#[test]
fn migration_is_idempotent_across_repeated_opens() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("audit.db");

    // Create legacy table with one row.
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE audit_events (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 ts TEXT NOT NULL,
                 actor TEXT NOT NULL,
                 action TEXT NOT NULL,
                 target TEXT NOT NULL,
                 channel TEXT NOT NULL DEFAULT '',
                 session TEXT NOT NULL DEFAULT '',
                 detail JSON NOT NULL DEFAULT 'null',
                 hash TEXT NOT NULL
             );",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO audit_events
                 (ts, actor, action, target, channel, session, detail, hash)
             VALUES (?1, 'a', 'x', 't', '', '', 'null', 'h')",
            rusqlite::params![Timestamp::now().to_rfc3339()],
        )
        .unwrap();
    }

    // First open: migration runs.
    let log1 = AuditLog::open(&db_path).unwrap();
    assert_eq!(log1.query(&AuditQuery::default()).unwrap().len(), 1);
    drop(log1);

    // Second open: migration is a no-op. No rows added, no errors.
    let log2 = AuditLog::open(&db_path).unwrap();
    assert_eq!(log2.query(&AuditQuery::default()).unwrap().len(), 1);

    // Third open through write_batch path: migration still no-op.
    let log3 = AuditLog::open(&db_path).unwrap();
    log3.write_batch(&[AuditEvent::new(
        ActorKind::User,
        "new",
        "post-migration",
        "t",
    )])
    .unwrap();
    assert_eq!(log3.query(&AuditQuery::default()).unwrap().len(), 2);
}

#[test]
fn audit_event_with_session_routes_to_named_session() {
    let log = AuditLog::open_in_memory().unwrap();

    // Two events: one with a session field, one without.
    log.write_batch(&[
        AuditEvent::new(ActorKind::User, "u", "send", "msg").with_session("conv-42"),
        AuditEvent::new(ActorKind::User, "u", "system.start", "daemon"),
    ])
    .unwrap();

    let results = log.query(&AuditQuery::default()).unwrap();
    assert_eq!(results.len(), 2);

    let by_action: std::collections::HashMap<&str, &str> = results
        .iter()
        .map(|r| {
            (
                r.event.action.as_str(),
                r.event.session.as_deref().unwrap_or(""),
            )
        })
        .collect();

    assert_eq!(by_action.get("send"), Some(&"conv-42"));
    assert_eq!(by_action.get("system.start"), Some(&"__system__"));
}

#[test]
fn write_empty_batch_is_noop() {
    let log = AuditLog::open_in_memory().unwrap();
    log.write_batch(&[]).unwrap();

    let results = log.query(&AuditQuery::default()).unwrap();
    assert_eq!(results.len(), 0);
}

#[test]
fn multiple_batches_maintain_chain() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("audit.db");

    // Write batch 1
    let log = AuditLog::open(&db_path).unwrap();
    let batch1: Vec<AuditEvent> = (0..50)
        .map(|i| AuditEvent::new(ActorKind::User, "actor", format!("batch1-{i}"), "target"))
        .collect();
    log.write_batch(&batch1).unwrap();
    drop(log);

    // Write batch 2 (reopens DB — simulates restart)
    let log = AuditLog::open(&db_path).unwrap();
    let batch2: Vec<AuditEvent> = (0..50)
        .map(|i| AuditEvent::new(ActorKind::User, "actor", format!("batch2-{i}"), "target"))
        .collect();
    log.write_batch(&batch2).unwrap();

    // Verify chain across both batches
    match log.verify().unwrap() {
        VerifyResult::Ok { rows_verified, .. } => assert_eq!(rows_verified, 100),
        other => panic!("Expected Ok with 100 rows, got {other:?}"),
    }
}

#[test]
fn events_with_json_detail() {
    let log = AuditLog::open_in_memory().unwrap();

    let detail = serde_json::json!({
        "command": "rm -rf /tmp/test",
        "exit_code": 0,
        "duration_ms": 42
    });

    let event = AuditEvent::new(ActorKind::Agent, "agent-1", "exec", "/tmp/test")
        .with_detail(detail.clone());
    log.write_batch(&[event]).unwrap();

    let results = log.query(&AuditQuery::default()).unwrap();
    assert_eq!(results[0].event.detail, detail);
}

// ---------------------------------------------------------------------------
// Async writer tests
// ---------------------------------------------------------------------------

/// The newest row per target among the asked-for actions, read from a
/// log opened the way the CLI opens it. Rows of other actions are not
/// counted.
#[tokio::test]
async fn latest_legacy_per_target_takes_the_newest_row_of_each() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("audit.db");
    let (writer, handle) = AuditWriter::new(&db_path).unwrap();
    for (action, target) in [
        ("adapter.connect", "telegram"),
        ("adapter.connect", "slack"),
        ("adapter.disconnect", "telegram"),
        ("message.inbound", "telegram"),
        ("adapter.restart", "slack"),
    ] {
        writer
            .log(AuditEvent::new(
                ActorKind::Service,
                "gateway",
                action,
                target,
            ))
            .await
            .unwrap();
    }
    drop(writer);
    handle.await.unwrap();

    let log = crate::SqliteSessionLog::open(&db_path).unwrap();

    let rows = log
        .latest_legacy_per_target(&["adapter.connect", "adapter.disconnect", "adapter.restart"])
        .unwrap();
    let got: Vec<(&str, &str)> = rows
        .iter()
        .map(|r| (r.event.target.as_str(), r.event.action.as_str()))
        .collect();
    assert_eq!(
        got,
        [
            ("telegram", "adapter.disconnect"),
            ("slack", "adapter.restart")
        ]
    );
    assert!(log.latest_legacy_per_target(&[]).unwrap().is_empty());
}

#[tokio::test]
async fn writer_flushes_events() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("audit.db");

    let (writer, handle) = AuditWriter::new(&db_path).unwrap();

    // Write 10 events
    for i in 0..10 {
        let event = AuditEvent::new(
            ActorKind::User,
            "writer-test",
            format!("action-{i}"),
            "target",
        );
        writer.log(event).await.unwrap();
    }

    // Drop writer to close channel, triggering final flush
    drop(writer);
    handle.await.unwrap();

    // Verify events were flushed
    let log = AuditLog::open(&db_path).unwrap();
    let results = log.query(&AuditQuery::default()).unwrap();
    assert_eq!(results.len(), 10);

    // Verify hash chain
    match log.verify().unwrap() {
        VerifyResult::Ok { rows_verified, .. } => assert_eq!(rows_verified, 10),
        other => panic!("Expected Ok, got {other:?}"),
    }
}

#[tokio::test]
async fn writer_batch_flush_at_capacity() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("audit.db");

    let (writer, handle) = AuditWriter::new(&db_path).unwrap();

    // Write more than BATCH_SIZE events quickly
    for i in 0..250 {
        let event = AuditEvent::new(
            ActorKind::User,
            "batch-test",
            format!("action-{i}"),
            "target",
        );
        writer.log(event).await.unwrap();
    }

    drop(writer);
    handle.await.unwrap();

    let log = AuditLog::open(&db_path).unwrap();
    let results = log.query(&AuditQuery::default()).unwrap();
    assert_eq!(results.len(), 250);

    match log.verify().unwrap() {
        VerifyResult::Ok { rows_verified, .. } => assert_eq!(rows_verified, 250),
        other => panic!("Expected Ok, got {other:?}"),
    }
}

#[tokio::test]
async fn writer_1000_events_hash_chain_intact() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("audit.db");

    let (writer, handle) = AuditWriter::new(&db_path).unwrap();

    for i in 0..1000 {
        let event = AuditEvent::new(
            ActorKind::User,
            "stress",
            format!("op-{i}"),
            format!("t-{i}"),
        )
        .with_channel("telegram")
        .with_detail(serde_json::json!({"i": i}));
        writer.log(event).await.unwrap();
    }

    drop(writer);
    handle.await.unwrap();

    let log = AuditLog::open(&db_path).unwrap();
    match log.verify().unwrap() {
        VerifyResult::Ok { rows_verified, .. } => assert_eq!(rows_verified, 1000),
        other => panic!("Expected Ok with 1000, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Session log
// ---------------------------------------------------------------------------

mod session {
    use super::*;
    use crate::session_log::{
        SessionEvent, SessionHandle, SessionId, SessionLog, SessionVerifyResult, SqliteSessionLog,
        ToolCallRecord, TrustLevel,
    };

    fn user_msg(s: &str) -> SessionEvent {
        SessionEvent::UserMessage {
            content: s.into(),
            inbound_id: None,
            adapter_id: None,
            sender_id: None,
        }
    }

    fn assistant_msg(s: &str) -> SessionEvent {
        SessionEvent::AssistantMessage {
            content: s.into(),
            agent_id: "test-agent".into(),
        }
    }

    fn tool_result(call_id: &str, name: &str, output: &str) -> SessionEvent {
        SessionEvent::ToolResult {
            call_id: call_id.into(),
            tool_name: name.into(),
            output: output.into(),
            success: true,
            agent_id: "test-agent".into(),
            adapter_id: None,
            sender_id: None,
            sandbox: None,
            allowed_by: None,
        }
    }

    fn fresh() -> (
        SqliteSessionLog,
        SessionHandle<crate::session_log::OwnSession>,
    ) {
        let log = SqliteSessionLog::open_in_memory().unwrap();
        let h = log.handle_for(SessionId::new("sess-A"));
        (log, h)
    }

    fn external_tool_output(tool: &str, run: &str, n: u32) -> SessionEvent {
        SessionEvent::ExternalToolOutput {
            tool: tool.into(),
            run_id: run.into(),
            item_count: n,
            items: serde_json::json!([
                {"seed_id": "s1", "rule_id": "r1", "file": "a.rs", "line": 10, "message": "m"}
            ]),
            ruleset_sha: Some("deadbeef".into()),
            agent_id: "lyrik-run-1".into(),
        }
    }

    #[test]
    fn external_tool_output_round_trips_at_external_tool_trust() {
        // Exercises trust_to_str on write and trust_from_str on read for
        // the new ExternalTool variant, plus ExternalToolOutput serde.
        let (log, h) = fresh();
        log.append(
            &h,
            TrustLevel::ExternalTool,
            external_tool_output("semgrep", "run-1", 1),
        )
        .unwrap();
        let rows = log.get_range(&h, 0..100).unwrap();
        let row = rows
            .iter()
            .find(|r| matches!(r.event, SessionEvent::ExternalToolOutput { .. }))
            .expect("ExternalToolOutput row present");
        assert_eq!(row.trust, TrustLevel::ExternalTool);
        match &row.event {
            SessionEvent::ExternalToolOutput {
                tool,
                run_id,
                item_count,
                ruleset_sha,
                agent_id,
                ..
            } => {
                assert_eq!(tool, "semgrep");
                assert_eq!(run_id, "run-1");
                assert_eq!(*item_count, 1);
                assert_eq!(ruleset_sha.as_deref(), Some("deadbeef"));
                assert_eq!(agent_id, "lyrik-run-1");
            }
            _ => unreachable!("matched above"),
        }
    }

    #[test]
    fn unknown_trust_string_degrades_to_drift_not_abort() {
        // A newer binary writing a trust variant this one does not know
        // must surface as a SchemaDrift record, not abort the read or be
        // silently mapped to a known TrustLevel.
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("s.db");
        let log = SqliteSessionLog::open(&db).unwrap();
        let h = log.handle_for(SessionId::new("sess-drift"));
        log.append(&h, TrustLevel::User, user_msg("hi")).unwrap();

        // Raw-insert a row with a valid payload but an unknown trust
        // string, so the drift is attributable to the trust path and not
        // to payload parsing.
        let payload = serde_json::to_string(&user_msg("drift-row")).unwrap();
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute(
            "INSERT INTO session_events
                 (session_id, seq, ts, trust, payload, leaf_hash, prev_hash, hash)
             VALUES ('sess-drift', 999, ?1, 'totally_unknown', ?2, '', '', 'h')",
            rusqlite::params![Timestamp::now().to_rfc3339(), payload],
        )
        .unwrap();
        drop(conn);

        let result = log
            .verify_signatures(&h)
            .expect("unknown trust degrades, does not abort the read");
        assert!(
            result.schema_drift_records.iter().any(|d| d.seq == 999),
            "unknown trust string must surface as a drift record"
        );
    }

    #[test]
    fn empty_session_reports_no_index_no_rows() {
        let (log, h) = fresh();
        assert_eq!(log.last_index(&h).unwrap(), None);
        assert!(log.get_range(&h, 0..100).unwrap().is_empty());
        assert!(log.get_since(&h, 0).unwrap().is_empty());
        assert_eq!(log.verify(&h).unwrap(), SessionVerifyResult::Empty);
    }

    #[test]
    fn append_returns_monotonic_seq_starting_at_zero() {
        let (log, h) = fresh();
        let s0 = log.append(&h, TrustLevel::User, user_msg("hi")).unwrap();
        let s1 = log
            .append(&h, TrustLevel::System, assistant_msg("hello"))
            .unwrap();
        let s2 = log
            .append(&h, TrustLevel::Tool, tool_result("c1", "exec", "ok"))
            .unwrap();
        assert_eq!((s0, s1, s2), (0, 1, 2));
        assert_eq!(log.last_index(&h).unwrap(), Some(2));
    }

    #[test]
    fn get_range_is_half_open_and_ascending() {
        let (log, h) = fresh();
        for i in 0..5 {
            log.append(&h, TrustLevel::User, user_msg(&format!("m{i}")))
                .unwrap();
        }
        let rows = log.get_range(&h, 1..4).unwrap();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].seq, 1);
        assert_eq!(rows[1].seq, 2);
        assert_eq!(rows[2].seq, 3);
        // start >= end → empty. Construct via variables to keep
        // clippy::reversed_empty_ranges off our backs.
        assert!(log.get_range(&h, 3..3).unwrap().is_empty());
        let (start, end): (u64, u64) = (5, 2);
        assert!(log.get_range(&h, start..end).unwrap().is_empty());
    }

    #[test]
    fn get_since_returns_tail_of_session() {
        let (log, h) = fresh();
        for i in 0..5 {
            log.append(&h, TrustLevel::User, user_msg(&format!("m{i}")))
                .unwrap();
        }
        let rows = log.get_since(&h, 3).unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].seq, 3);
        assert_eq!(rows[1].seq, 4);
    }

    #[test]
    fn rewind_drops_most_recent_n_events() {
        use crate::{SessionEvent, SessionVerifyResult};

        let (log, h) = fresh();
        for i in 0..5 {
            log.append(&h, TrustLevel::User, user_msg(&format!("m{i}")))
                .unwrap();
        }
        // rewind(0) is a no-op and appends no marker
        assert_eq!(log.rewind(&h, 0, "test").unwrap(), 0);
        assert_eq!(log.last_index(&h).unwrap(), Some(4));

        // rewind(2) drops seqs 3 and 4, then appends a Rewind marker
        // at seq=5, after the highest number issued, so 3 and 4 are
        // never handed out again. The returned count is the delete
        // count, not including the appended marker.
        let deleted = log.rewind(&h, 2, "crash_recovery").unwrap();
        assert_eq!(deleted, 2);
        assert_eq!(log.last_index(&h).unwrap(), Some(5));

        // The marker records what happened.
        let rows = log.get_range(&h, 5..6).unwrap();
        match &rows[0].event {
            SessionEvent::Rewind {
                old_last_seq,
                deleted_count,
                reason,
            } => {
                assert_eq!(*old_last_seq, 4);
                assert_eq!(*deleted_count, 2);
                assert_eq!(reason, "crash_recovery");
            }
            other => panic!("expected Rewind, got {other:?}"),
        }

        // The chain is still intact after the delete + marker.
        match log.verify(&h).unwrap() {
            SessionVerifyResult::Ok { rows_verified, .. } => {
                // seqs 0, 1, 2 survive + the Rewind marker at 5 = 4 rows
                assert_eq!(rows_verified, 4);
            }
            other => panic!("expected Ok, got {other:?}"),
        }

        // rewind(big_n) deletes everything still there (seqs 0, 1,
        // 2, 5 = 4 rows), then appends a fresh Rewind marker as the
        // new chain head at seq 6, still after the highest number
        // issued although the session is now empty after the DELETE.
        let deleted = log.rewind(&h, 1000, "wipe").unwrap();
        assert_eq!(deleted, 4);
        assert_eq!(log.last_index(&h).unwrap(), Some(6));
    }

    #[test]
    fn rewind_on_empty_session_is_safe() {
        let (log, h) = fresh();
        // No events in the session, so the rewind is a no-op and
        // does NOT append a marker. An empty session stays empty.
        assert_eq!(log.rewind(&h, 5, "nothing").unwrap(), 0);
        assert_eq!(log.last_index(&h).unwrap(), None);
    }

    #[test]
    fn two_sessions_are_isolated() {
        let log = SqliteSessionLog::open_in_memory().unwrap();
        let a = log.handle_for(SessionId::new("alice"));
        let b = log.handle_for(SessionId::new("bob"));

        log.append(&a, TrustLevel::User, user_msg("a0")).unwrap();
        log.append(&a, TrustLevel::User, user_msg("a1")).unwrap();
        log.append(&b, TrustLevel::User, user_msg("b0")).unwrap();

        assert_eq!(log.last_index(&a).unwrap(), Some(1));
        assert_eq!(log.last_index(&b).unwrap(), Some(0));

        let rows_a = log.get_since(&a, 0).unwrap();
        assert_eq!(rows_a.len(), 2);
        for r in &rows_a {
            assert_eq!(r.session_id.as_str(), "alice");
        }

        let rows_b = log.get_since(&b, 0).unwrap();
        assert_eq!(rows_b.len(), 1);
        assert_eq!(rows_b[0].session_id.as_str(), "bob");
    }

    #[test]
    fn two_sessions_have_independent_chains() {
        let log = SqliteSessionLog::open_in_memory().unwrap();
        let a = log.handle_for(SessionId::new("alice"));
        let b = log.handle_for(SessionId::new("bob"));

        // Same payload in both sessions. Their leaf hashes should
        // match (deterministic), but their chain hashes must differ
        // because each chain starts from an empty prev_hash.
        log.append(&a, TrustLevel::User, user_msg("hello")).unwrap();
        log.append(&b, TrustLevel::User, user_msg("hello")).unwrap();

        let row_a = &log.get_since(&a, 0).unwrap()[0];
        let row_b = &log.get_since(&b, 0).unwrap()[0];

        // First event in both sessions: prev_hash empty, leaf_hash
        // identical, chain hash identical. (This is fine — it just
        // means a single-event chain isn't unique. The uniqueness
        // kicks in once a session has more than one event.)
        assert_eq!(row_a.leaf_hash, row_b.leaf_hash);
        assert_eq!(row_a.prev_hash.0, "");
        assert_eq!(row_b.prev_hash.0, "");

        // Append a second event to each, with the SAME payload. Now
        // the chains diverge IF and only IF prev_hash is per-session.
        // Since prev_hash is the same in both first events, the
        // second events should also produce the same chain hash for
        // identical payloads. The point of the per-session chain
        // isn't divergence on identical inputs — it's that you can
        // verify a single session in isolation.
        log.append(&a, TrustLevel::User, user_msg("two")).unwrap();
        log.append(&b, TrustLevel::User, user_msg("two")).unwrap();

        // verify both chains independently
        assert_eq!(
            log.verify(&a).unwrap(),
            SessionVerifyResult::Ok { rows_verified: 2 }
        );
        assert_eq!(
            log.verify(&b).unwrap(),
            SessionVerifyResult::Ok { rows_verified: 2 }
        );
    }

    #[test]
    fn verify_intact_chain() {
        let (log, h) = fresh();
        for i in 0..50 {
            log.append(&h, TrustLevel::User, user_msg(&format!("event {i}")))
                .unwrap();
        }
        match log.verify(&h).unwrap() {
            SessionVerifyResult::Ok { rows_verified, .. } => assert_eq!(rows_verified, 50),
            other => panic!("expected Ok(50), got {other:?}"),
        }
    }

    #[test]
    fn verify_detects_payload_tampering() {
        let (log, h) = fresh();
        log.append(&h, TrustLevel::User, user_msg("first")).unwrap();
        log.append(&h, TrustLevel::User, user_msg("second"))
            .unwrap();
        log.append(&h, TrustLevel::User, user_msg("third")).unwrap();

        // Tamper: rewrite the payload of seq=1 directly via the
        // raw connection without recomputing the hashes.
        {
            let conn = log.raw_conn_for_test();
            let conn = conn.lock().unwrap();
            conn.execute(
                "UPDATE session_events SET payload = ?1
                 WHERE session_id = 'sess-A' AND seq = 1",
                rusqlite::params![serde_json::to_string(&user_msg("EVIL")).unwrap()],
            )
            .unwrap();
        }

        match log.verify(&h).unwrap() {
            SessionVerifyResult::Broken {
                seq,
                expected_hash,
                actual_hash,
                ..
            } => {
                assert_eq!(seq, 1);
                // leaf_hash mismatch: expected = recomputed hash of
                // tampered payload, actual = leaf_hash stored in row
                // (which still matches the original payload).
                assert_ne!(expected_hash, actual_hash);
            }
            other => panic!("expected Broken at seq 1, got {other:?}"),
        }
    }

    #[test]
    fn verify_detects_chain_hash_tampering() {
        let (log, h) = fresh();
        log.append(&h, TrustLevel::User, user_msg("first")).unwrap();
        log.append(&h, TrustLevel::User, user_msg("second"))
            .unwrap();

        // Corrupt the chain hash of seq=0 — leaves leaf_hash and
        // payload intact, but breaks the link to seq=1.
        {
            let conn = log.raw_conn_for_test();
            let conn = conn.lock().unwrap();
            conn.execute(
                "UPDATE session_events SET hash = ?1
                 WHERE session_id = 'sess-A' AND seq = 0",
                rusqlite::params![
                    "0000000000000000000000000000000000000000000000000000000000000000"
                ],
            )
            .unwrap();
        }

        match log.verify(&h).unwrap() {
            SessionVerifyResult::Broken {
                seq,
                expected_hash,
                actual_hash,
                ..
            } => {
                // The break is detected at seq=0 itself when the
                // recomputed chain hash doesn't match the stored
                // (corrupted) hash.
                assert_eq!(seq, 0);
                assert_ne!(expected_hash, actual_hash);
                assert_eq!(
                    actual_hash,
                    "0000000000000000000000000000000000000000000000000000000000000000"
                );
            }
            other => panic!("expected Broken at seq 0, got {other:?}"),
        }
    }

    #[test]
    fn append_persists_across_open() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("session.db");
        {
            let log = SqliteSessionLog::open(&path).unwrap();
            let h = log.handle_for(SessionId::new("persist"));
            log.append(&h, TrustLevel::User, user_msg("hello")).unwrap();
            log.append(&h, TrustLevel::User, user_msg("world")).unwrap();
        }
        let log = SqliteSessionLog::open(&path).unwrap();
        let h = log.handle_for(SessionId::new("persist"));
        assert_eq!(log.last_index(&h).unwrap(), Some(1));
        assert_eq!(
            log.verify(&h).unwrap(),
            SessionVerifyResult::Ok { rows_verified: 2 }
        );
    }

    #[test]
    fn handle_stores_session_id() {
        let log = SqliteSessionLog::open_in_memory().unwrap();
        let h = log.handle_for(SessionId::new("xyz"));
        assert_eq!(h.id().as_str(), "xyz");
    }

    #[test]
    fn round_trip_every_event_variant() {
        let (log, h) = fresh();

        let calls = vec![
            ToolCallRecord {
                id: "c1".into(),
                name: "exec".into(),
                arguments: r#"{"command":"ls"}"#.into(),
            },
            ToolCallRecord {
                id: "c2".into(),
                name: "read_file".into(),
                arguments: r#"{"path":"a.txt"}"#.into(),
            },
        ];

        let events: Vec<(TrustLevel, SessionEvent)> = vec![
            (TrustLevel::User, user_msg("a user message")),
            (TrustLevel::System, assistant_msg("an assistant reply")),
            (
                TrustLevel::System,
                SessionEvent::AssistantToolCalls {
                    calls: calls.clone(),
                    agent_id: "test-agent".into(),
                    adapter_id: None,
                    sender_id: None,
                    text: None,
                    reasoning: None,
                    step: None,
                },
            ),
            (
                TrustLevel::Tool,
                tool_result("c1", "exec", "command output"),
            ),
            (
                TrustLevel::System,
                SessionEvent::LlmRequest {
                    provider: "anthropic".into(),
                    model: "model-a".into(),
                    request_id: "req-1".into(),
                    tools_hash_version: crate::session_log::ToolsHashVersion::V2,
                    tools_hash: crate::session_log::HashHex("deadbeef".repeat(8)),
                    messages_hash: crate::session_log::HashHex("cafebabe".repeat(8)),
                    agent_id: "test-agent".into(),
                    credential_id: None,
                    sender_id: None,
                    request_bytes: None,
                    purpose: Default::default(),
                    step: None,
                },
            ),
            (
                TrustLevel::System,
                SessionEvent::LlmResponse {
                    request_id: "req-1".into(),
                    finish_reason: "end_turn".into(),
                    stop_reason: None,
                    stop_reason_raw: None,
                    input_tokens: 100,
                    output_tokens: 50,
                    cache_creation_input_tokens: 0,
                    cache_read_input_tokens: 0,
                    latency_ms: 1234,
                    agent_id: "test-agent".into(),
                    credential_id: None,
                    input_cost_usd_micros: None,
                    output_cost_usd_micros: None,
                    total_cost_usd_micros: None,
                    sender_id: None,
                    step: None,
                    reported: None,
                    estimated_cost_usd_micros: None,
                    billed: None,
                },
            ),
            (
                TrustLevel::System,
                SessionEvent::PermissionDenied {
                    tool: "exec".into(),
                    action_key: "shell:curl".into(),
                    denial_source: crate::session_log::DenialSource::Tier,
                    tier: Some("tier3".into()),
                    agent_id: "default".into(),
                    trigger: Some("delete the universe".into()),
                    denied_via: None,
                    denial_reason: None,
                    adapter_id: None,
                    sender_id: None,
                    exec_location: None,
                    denied_by: None,
                    denier_display: None,
                    call_id: None,
                },
            ),
            (
                TrustLevel::Compaction,
                SessionEvent::Compaction {
                    spans: vec![0, 1, 2, 3],
                    extracts: serde_json::json!({
                        "files_read": ["a.txt", "b.txt"],
                        "user_stated_goal": "rename"
                    }),
                    via_model: false,
                    agent_id: "test-agent".into(),
                    provider: None,
                    model: None,
                },
            ),
            (
                TrustLevel::System,
                SessionEvent::Attestation {
                    chain_head_seq: 8,
                    chain_head_hash: crate::session_log::HashHex("1234".repeat(16)),
                    signature: crate::session_log::HexBytes("5678".repeat(32)),
                    signer_pubkey: crate::session_log::HashHex("9abc".repeat(16)),
                    version: 1,
                    pq_alg: None,
                    pq_signature: None,
                    pq_signer_key_id: None,
                },
            ),
            (
                TrustLevel::System,
                SessionEvent::SubagentSpawned {
                    child_session_id: "sess-A/sub-0".into(),
                    child_agent_id: "researcher".into(),
                    tools_granted: vec!["read_file".into(), "web_search".into()],
                    max_permission_tier: None,
                },
            ),
            (
                TrustLevel::Tool,
                SessionEvent::SubagentResult {
                    child_session_id: "sess-A/sub-0".into(),
                    output: "found the answer".into(),
                    status: crate::session_log::SubagentStatus::Ok,
                },
            ),
        ];

        let n = events.len();
        for (trust, event) in &events {
            log.append(&h, *trust, event.clone()).unwrap();
        }

        let rows = log.get_since(&h, 0).unwrap();
        assert_eq!(rows.len(), n);
        for (row, (expected_trust, expected_event)) in rows.iter().zip(events.iter()) {
            assert_eq!(row.trust, *expected_trust);
            assert_eq!(row.event, *expected_event);
        }

        // The whole chain must verify intact.
        assert_eq!(
            log.verify(&h).unwrap(),
            SessionVerifyResult::Ok { rows_verified: n }
        );
    }

    #[test]
    fn leaf_hash_is_deterministic_for_same_event() {
        // Byte-stability of the canonical encoding. If serde_json
        // ever produces different bytes for the same struct (key
        // reordering, whitespace, escape changes), this test fails
        // and we know to migrate to a stricter canonical form.
        let (log, h) = fresh();
        let event = SessionEvent::ToolResult {
            call_id: "c".into(),
            tool_name: "exec".into(),
            output: "hello".into(),
            success: true,
            agent_id: "test-agent".into(),
            adapter_id: None,
            sender_id: None,
            sandbox: None,
            allowed_by: None,
        };
        log.append(&h, TrustLevel::Tool, event.clone()).unwrap();
        log.append(&h, TrustLevel::Tool, event).unwrap();
        let rows = log.get_since(&h, 0).unwrap();
        assert_eq!(rows[0].leaf_hash, rows[1].leaf_hash);
    }

    #[test]
    fn merkle_frontier_chain_shape() {
        // row.hash == SHA-256(prev_hash || leaf_hash). Recompute
        // manually for a tiny chain to lock the encoding.
        use sha2::{Digest, Sha256};

        let (log, h) = fresh();
        log.append(&h, TrustLevel::User, user_msg("a")).unwrap();
        log.append(&h, TrustLevel::User, user_msg("b")).unwrap();
        let rows = log.get_since(&h, 0).unwrap();

        // First row: prev_hash is empty.
        assert_eq!(rows[0].prev_hash.0, "");
        let mut hasher = Sha256::new();
        hasher.update("".as_bytes());
        hasher.update(rows[0].leaf_hash.0.as_bytes());
        let expected0 = crate::session_log::hex_encode(&hasher.finalize());
        assert_eq!(rows[0].hash.0, expected0);

        // Second row: prev_hash is the previous chain hash.
        assert_eq!(rows[1].prev_hash.0, rows[0].hash.0);
        let mut hasher = Sha256::new();
        hasher.update(rows[1].prev_hash.0.as_bytes());
        hasher.update(rows[1].leaf_hash.0.as_bytes());
        let expected1 = crate::session_log::hex_encode(&hasher.finalize());
        assert_eq!(rows[1].hash.0, expected1);
    }

    /// The build holds the log's write lock for longer than the usual busy
    /// timeout, as a large log's does.
    #[test]
    fn an_open_waits_for_another_process_building_the_index() {
        use crate::session_log::{SessionEvent, SessionId, SqliteSessionLog, TrustLevel};
        use crate::{SessionLog, legacy_compat};
        use std::time::{Duration, Instant};

        let tmp = tempfile::TempDir::new().unwrap();
        let db_path = tmp.path().join("audit.db");
        let append = |log: &SqliteSessionLog| {
            log.append(
                &log.handle_for(SessionId::new("s".to_string())),
                TrustLevel::User,
                SessionEvent::AssistantMessage {
                    content: "hi".into(),
                    agent_id: "a".into(),
                },
            )
            .unwrap()
        };
        append(&SqliteSessionLog::open(&db_path).unwrap());

        let builder = rusqlite::Connection::open(&db_path).unwrap();
        builder
            .execute_batch("DROP INDEX idx_session_events_recorded_lane; BEGIN IMMEDIATE;")
            .unwrap();
        let started = Instant::now();
        let second = {
            let db_path = db_path.clone();
            std::thread::spawn(move || SqliteSessionLog::open(&db_path))
        };
        std::thread::sleep(Duration::from_millis(7000));
        assert!(!second.is_finished(), "the open did not wait");
        builder
            .execute_batch(&format!(
                "CREATE INDEX idx_session_events_recorded_lane
                   ON session_events({}, seq) WHERE {}; COMMIT;",
                legacy_compat::RECORDED_LANE_KEY,
                legacy_compat::RECORDED_LANE_ROWS,
            ))
            .unwrap();
        let log = second.join().unwrap().expect("the second open succeeds");
        assert!(started.elapsed() >= Duration::from_millis(7000));

        assert_eq!(append(&log), 1);
        let conn = log.raw_conn_for_test();
        let conn = conn.lock().unwrap();
        let timeout: i64 = conn
            .query_row("PRAGMA busy_timeout", [], |r| r.get(0))
            .unwrap();
        assert_eq!(timeout, 5000, "the usual busy timeout is back");
    }

    /// Opens that find the index missing at the same time all succeed, and
    /// the log has it afterwards.
    #[test]
    fn opens_racing_to_build_the_index_all_succeed() {
        use crate::session_log::SqliteSessionLog;

        let tmp = tempfile::TempDir::new().unwrap();
        let db_path = tmp.path().join("audit.db");
        drop(SqliteSessionLog::open(&db_path).unwrap());
        let raw = rusqlite::Connection::open(&db_path).unwrap();
        raw.execute_batch("DROP INDEX idx_session_events_recorded_lane")
            .unwrap();
        let opens: Vec<_> = (0..8)
            .map(|_| {
                let db_path = db_path.clone();
                std::thread::spawn(move || SqliteSessionLog::open(&db_path).map(|_| ()))
            })
            .collect();
        for open in opens {
            open.join().unwrap().unwrap();
        }
        let built: i64 = raw
            .query_row(
                "SELECT count(*) FROM sqlite_master WHERE name = 'idx_session_events_recorded_lane'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(built, 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_appends_across_distinct_connections_all_succeed() {
        // Regression for "database is locked" errors surfaced in the
        // 0.7.9 signal smoke test. Two separate `SqliteSessionLog`
        // instances on the same file now coexist because the WAL +
        // busy_timeout pragmas are set on every open. Before the
        // fix, the second writer errored immediately with
        // `SQLITE_BUSY` and the error text surfaced to the user via
        // the channel adapter.
        use crate::SessionLog;
        use crate::session_log::{SessionEvent, SessionId, SqliteSessionLog, TrustLevel};
        use std::sync::Arc;

        let tmp = tempfile::TempDir::new().unwrap();
        let db_path = tmp.path().join("concurrency.db");

        // Two independent opens on the same file — mirrors the
        // production case where AuditWriter::flush opens a fresh
        // log every 50ms while the agent holds its own handle.
        let log_a = Arc::new(SqliteSessionLog::open(&db_path).unwrap());
        let log_b = Arc::new(SqliteSessionLog::open(&db_path).unwrap());

        let handle_a = log_a.handle_for(SessionId::new("sess-a".to_string()));
        let handle_b = log_b.handle_for(SessionId::new("sess-b".to_string()));

        let a_clone = log_a.clone();
        let b_clone = log_b.clone();

        let task_a = tokio::spawn(async move {
            for i in 0..50 {
                a_clone
                    .append(
                        &handle_a,
                        TrustLevel::User,
                        SessionEvent::AssistantMessage {
                            content: format!("a-{i}"),
                            agent_id: "test-agent".into(),
                        },
                    )
                    .expect("append via log_a must succeed under contention");
            }
        });
        let task_b = tokio::spawn(async move {
            for i in 0..50 {
                b_clone
                    .append(
                        &handle_b,
                        TrustLevel::User,
                        SessionEvent::AssistantMessage {
                            content: format!("b-{i}"),
                            agent_id: "test-agent".into(),
                        },
                    )
                    .expect("append via log_b must succeed under contention");
            }
        });

        let (ra, rb) = tokio::join!(task_a, task_b);
        ra.unwrap();
        rb.unwrap();

        // Both sessions' chains are intact and contain exactly the
        // rows each task wrote.
        let probe_a = log_a.handle_for(SessionId::new("sess-a".to_string()));
        let probe_b = log_a.handle_for(SessionId::new("sess-b".to_string()));
        assert_eq!(log_a.last_index(&probe_a).unwrap(), Some(49));
        assert_eq!(log_a.last_index(&probe_b).unwrap(), Some(49));
    }

    #[test]
    fn permission_denied_deserializes_without_action_key() {
        // Legacy rows written before `action_key` was added must
        // still deserialize; the field defaults to an empty string.
        let legacy = r#"{"kind":"permission_denied","tool":"exec","tier":"tier3","agent_id":"default","trigger":"hi"}"#;
        let event: SessionEvent = serde_json::from_str(legacy).unwrap();
        match event {
            SessionEvent::PermissionDenied {
                tool,
                action_key,
                denial_source,
                tier,
                agent_id,
                trigger,
                ..
            } => {
                assert_eq!(tool, "exec");
                assert_eq!(action_key, "");
                assert_eq!(denial_source, crate::session_log::DenialSource::Tier);
                assert_eq!(tier.as_deref(), Some("tier3"));
                assert_eq!(agent_id, "default");
                assert_eq!(trigger.as_deref(), Some("hi"));
            }
            other => panic!("expected PermissionDenied, got {other:?}"),
        }
    }

    /// Pre-slice rows have no `denied_via` / `denial_reason` fields
    /// on the wire. They must deserialize with both fields `None`
    /// so a forward-compat reader doesn't choke on archived audit
    /// logs. This is the back-compat regression guard for the
    /// stdin-gate slice.
    #[test]
    fn permission_denied_deserializes_without_denied_via_or_denial_reason() {
        let legacy = r#"{"kind":"permission_denied","tool":"exec","action_key":"shell:curl","denial_source":"tier","tier":"tier3","agent_id":"default","trigger":"hi"}"#;
        let event: SessionEvent = serde_json::from_str(legacy).unwrap();
        match event {
            SessionEvent::PermissionDenied {
                denied_via,
                denial_reason,
                ..
            } => {
                assert!(denied_via.is_none());
                assert!(denial_reason.is_none());
            }
            other => panic!("expected PermissionDenied, got {other:?}"),
        }
    }

    /// New-shape PermissionDenied row carries `denied_via:
    /// Some(Stdin)` and an operator-supplied reason. Round-trips
    /// cleanly and the audit chain verifies under the chain head.
    #[test]
    fn permission_denied_round_trips_with_stdin_denied_via_and_reason() {
        let (log, h) = fresh();
        log.append(
            &h,
            TrustLevel::System,
            SessionEvent::PermissionDenied {
                tool: "exec".into(),
                action_key: "shell:rm".into(),
                denial_source: crate::session_log::DenialSource::Tier,
                tier: Some("tier3".into()),
                agent_id: "default".into(),
                trigger: Some("operator pasted a bad command".into()),
                denied_via: Some(crate::session_log::ApprovalSource::Stdin),
                denial_reason: Some("looks dangerous".into()),
                adapter_id: None,
                sender_id: None,
                exec_location: None,
                denied_by: None,
                denier_display: None,
                call_id: None,
            },
        )
        .unwrap();
        let events = log.get_range(&h, 0..1).unwrap();
        match &events[0].event {
            SessionEvent::PermissionDenied {
                denied_via,
                denial_reason,
                ..
            } => {
                assert_eq!(*denied_via, Some(crate::session_log::ApprovalSource::Stdin));
                assert_eq!(denial_reason.as_deref(), Some("looks dangerous"));
            }
            other => panic!("expected PermissionDenied, got {other:?}"),
        }
        match log.verify(&h).unwrap() {
            SessionVerifyResult::Ok { rows_verified, .. } => {
                assert_eq!(rows_verified, 1)
            }
            other => panic!("expected Ok, got {other:?}"),
        }
    }

    /// PermissionApproved gains `approved_via`. Pre-slice rows
    /// without the field must deserialize with `None` so the
    /// existing audit log archive keeps working.
    #[test]
    fn permission_approved_deserializes_without_approved_via() {
        let legacy = r#"{"kind":"permission_approved","action_key":"shell:ls","agent_id":"default","approved_by":"operator","scope":"persisted"}"#;
        let event: SessionEvent = serde_json::from_str(legacy).unwrap();
        match event {
            SessionEvent::PermissionApproved { approved_via, .. } => {
                assert!(approved_via.is_none());
            }
            other => panic!("expected PermissionApproved, got {other:?}"),
        }
    }

    /// New-shape PermissionApproved with `approved_via: Some(Stdin)`
    /// round-trips and verifies under the chain head.
    #[test]
    fn permission_approved_round_trips_with_stdin_approved_via() {
        let (log, h) = fresh();
        log.append(
            &h,
            TrustLevel::System,
            SessionEvent::PermissionApproved {
                action_key: "shell:ls".into(),
                agent_id: "default".into(),
                approved_by: "stdin".into(),
                scope: crate::session_log::ApprovalScopeKind::Persisted,
                session_id: None,
                approved_via: Some(crate::session_log::ApprovalSource::Stdin),
                adapter_id: None,
                sender_id: None,
                tier: None,
                expires_at: None,
                exec_location: None,
                approver_display: None,
                channel: None,
                call_id: None,
                grant_id: None,
            },
        )
        .unwrap();
        let events = log.get_range(&h, 0..1).unwrap();
        match &events[0].event {
            SessionEvent::PermissionApproved { approved_via, .. } => {
                assert_eq!(
                    *approved_via,
                    Some(crate::session_log::ApprovalSource::Stdin)
                );
            }
            other => panic!("expected PermissionApproved, got {other:?}"),
        }
        match log.verify(&h).unwrap() {
            SessionVerifyResult::Ok { rows_verified, .. } => {
                assert_eq!(rows_verified, 1)
            }
            other => panic!("expected Ok, got {other:?}"),
        }
    }

    /// `ApprovalSource::ChannelAdapter { channel }` round-trips
    /// with the channel string preserved. Pins the wire shape so
    /// future channel-adapter slices land without touching this
    /// enum's serde representation.
    #[test]
    fn approval_source_channel_adapter_round_trips() {
        let src = crate::session_log::ApprovalSource::ChannelAdapter {
            channel: "telegram".into(),
        };
        let json = serde_json::to_string(&src).unwrap();
        let back: crate::session_log::ApprovalSource = serde_json::from_str(&json).unwrap();
        assert_eq!(back, src);
    }

    #[test]
    fn llm_response_round_trips_with_cache_fields() {
        let (log, h) = fresh();
        log.append(
            &h,
            TrustLevel::System,
            SessionEvent::LlmResponse {
                request_id: "req-cache".into(),
                finish_reason: "end_turn".into(),
                stop_reason: None,
                stop_reason_raw: None,
                input_tokens: 1234,
                output_tokens: 567,
                cache_creation_input_tokens: 800,
                cache_read_input_tokens: 9000,
                latency_ms: 42,
                agent_id: "test-agent".into(),
                credential_id: None,
                input_cost_usd_micros: None,
                output_cost_usd_micros: None,
                total_cost_usd_micros: None,
                sender_id: None,
                step: None,
                reported: None,
                estimated_cost_usd_micros: None,
                billed: None,
            },
        )
        .unwrap();
        let events = log.get_range(&h, 0..1).unwrap();
        match &events[0].event {
            SessionEvent::LlmResponse {
                input_tokens,
                output_tokens,
                cache_creation_input_tokens,
                cache_read_input_tokens,
                ..
            } => {
                assert_eq!(*input_tokens, 1234);
                assert_eq!(*output_tokens, 567);
                assert_eq!(*cache_creation_input_tokens, 800);
                assert_eq!(*cache_read_input_tokens, 9000);
            }
            other => panic!("expected LlmResponse, got {other:?}"),
        }
    }

    #[test]
    fn llm_response_deserializes_without_cache_fields() {
        // Rows from non-anthropic providers (which never carry cache
        // info) must still deserialize; both cache fields default to
        // zero. Uses the 1.2.0 wire shape (`input_tokens` /
        // `output_tokens`); the pre-1.2.0 wire (`tokens_in` /
        // `tokens_out`) is not back-compat by design; see
        // CHANGELOG.md.
        let payload = r#"{"kind":"llm_response","request_id":"req-1","finish_reason":"end_turn","input_tokens":100,"output_tokens":50,"latency_ms":1234,"agent_id":"test"}"#;
        let event: SessionEvent = serde_json::from_str(payload).unwrap();
        match event {
            SessionEvent::LlmResponse {
                input_tokens,
                output_tokens,
                cache_creation_input_tokens,
                cache_read_input_tokens,
                ..
            } => {
                assert_eq!(input_tokens, 100);
                assert_eq!(output_tokens, 50);
                assert_eq!(cache_creation_input_tokens, 0);
                assert_eq!(cache_read_input_tokens, 0);
            }
            other => panic!("expected LlmResponse, got {other:?}"),
        }
    }

    #[test]
    fn llm_response_round_trips_with_cost_fields() {
        let (log, h) = fresh();
        log.append(
            &h,
            TrustLevel::System,
            SessionEvent::LlmResponse {
                request_id: "req-cost".into(),
                finish_reason: "end_turn".into(),
                stop_reason: None,
                stop_reason_raw: None,
                input_tokens: 1_000,
                output_tokens: 500,
                cache_creation_input_tokens: 0,
                cache_read_input_tokens: 0,
                latency_ms: 42,
                agent_id: "test-agent".into(),
                credential_id: None,
                input_cost_usd_micros: Some(15_000),
                output_cost_usd_micros: Some(37_500),
                total_cost_usd_micros: Some(52_500),
                sender_id: None,
                step: None,
                reported: None,
                estimated_cost_usd_micros: None,
                billed: None,
            },
        )
        .unwrap();
        let events = log.get_range(&h, 0..1).unwrap();
        match &events[0].event {
            SessionEvent::LlmResponse {
                input_cost_usd_micros,
                output_cost_usd_micros,
                total_cost_usd_micros,
                ..
            } => {
                assert_eq!(*input_cost_usd_micros, Some(15_000));
                assert_eq!(*output_cost_usd_micros, Some(37_500));
                assert_eq!(*total_cost_usd_micros, Some(52_500));
            }
            other => panic!("expected LlmResponse, got {other:?}"),
        }
    }

    #[test]
    fn llm_response_deserializes_without_cost_fields() {
        // Pre-cost wire shape (rows written before the three
        // *_cost_usd_micros fields landed) must still deserialize with
        // all three defaulting to None. Locks back-compat: a future
        // edit that removed the #[serde(default)] would break it.
        let payload = r#"{"kind":"llm_response","request_id":"req-1","finish_reason":"end_turn","input_tokens":100,"output_tokens":50,"latency_ms":1234,"agent_id":"test"}"#;
        let event: SessionEvent = serde_json::from_str(payload).unwrap();
        match event {
            SessionEvent::LlmResponse {
                input_cost_usd_micros,
                output_cost_usd_micros,
                total_cost_usd_micros,
                ..
            } => {
                assert_eq!(input_cost_usd_micros, None);
                assert_eq!(output_cost_usd_micros, None);
                assert_eq!(total_cost_usd_micros, None);
            }
            other => panic!("expected LlmResponse, got {other:?}"),
        }
    }

    #[test]
    fn llm_response_omits_none_cost_fields_on_serialize() {
        // Mirror of the cache-fields skip test: cost fields are
        // skip_serializing_if = "Option::is_none" so a row from an
        // unpriced model does not pollute the wire shape with three
        // null fields. Important because every ollama/tinfoil call
        // takes this path.
        let event = SessionEvent::LlmResponse {
            request_id: "r".into(),
            finish_reason: "end_turn".into(),
            stop_reason: None,
            stop_reason_raw: None,
            input_tokens: 10,
            output_tokens: 5,
            cache_creation_input_tokens: 0,
            cache_read_input_tokens: 0,
            latency_ms: 1,
            agent_id: "test-agent".into(),
            credential_id: None,
            input_cost_usd_micros: None,
            output_cost_usd_micros: None,
            total_cost_usd_micros: None,
            sender_id: None,
            step: None,
            reported: None,
            estimated_cost_usd_micros: None,
            billed: None,
        };
        let json = serde_json::to_string(&event).unwrap();
        assert!(
            !json.contains("input_cost_usd_micros"),
            "None input_cost_usd_micros should be skipped: {json}"
        );
        assert!(
            !json.contains("output_cost_usd_micros"),
            "None output_cost_usd_micros should be skipped: {json}"
        );
        assert!(
            !json.contains("total_cost_usd_micros"),
            "None total_cost_usd_micros should be skipped: {json}"
        );
    }

    #[test]
    fn chain_verifies_with_cost_fields_present() {
        // Append a row that carries the three new cost fields, then
        // re-run the per-session chain verifier. The leaf hash covers
        // the serialized event payload, so adding fields could only
        // break verify() if the serialize path were inconsistent
        // with itself; this test pins that it isn't.
        let (log, h) = fresh();
        log.append(
            &h,
            TrustLevel::User,
            SessionEvent::UserMessage {
                content: "hi".into(),
                inbound_id: Some("t:1".into()),
                adapter_id: Some("telegram".into()),
                sender_id: Some("u:42".into()),
            },
        )
        .unwrap();
        log.append(
            &h,
            TrustLevel::System,
            SessionEvent::LlmResponse {
                request_id: "req-verify".into(),
                finish_reason: "end_turn".into(),
                stop_reason: None,
                stop_reason_raw: None,
                input_tokens: 7,
                output_tokens: 3,
                cache_creation_input_tokens: 0,
                cache_read_input_tokens: 0,
                latency_ms: 12,
                agent_id: "test-agent".into(),
                credential_id: None,
                input_cost_usd_micros: Some(1),
                output_cost_usd_micros: Some(1),
                total_cost_usd_micros: Some(2),
                sender_id: None,
                step: None,
                reported: None,
                estimated_cost_usd_micros: None,
                billed: None,
            },
        )
        .unwrap();
        match log.verify(&h).unwrap() {
            SessionVerifyResult::Ok { rows_verified, .. } => {
                assert_eq!(rows_verified, 2);
            }
            other => panic!("expected SessionVerifyResult::Ok, got {other:?}"),
        }
    }

    #[test]
    fn llm_response_omits_zero_cache_fields_on_serialize() {
        // The skip_serializing_if predicate keeps the wire format
        // tight for non-cached responses (every openai/gemini/bedrock
        // response, plus any anthropic response with no cache hit).
        let event = SessionEvent::LlmResponse {
            request_id: "r".into(),
            finish_reason: "end_turn".into(),
            stop_reason: None,
            stop_reason_raw: None,
            input_tokens: 10,
            output_tokens: 5,
            cache_creation_input_tokens: 0,
            cache_read_input_tokens: 0,
            latency_ms: 1,
            agent_id: "test-agent".into(),
            credential_id: None,
            input_cost_usd_micros: None,
            output_cost_usd_micros: None,
            total_cost_usd_micros: None,
            sender_id: None,
            step: None,
            reported: None,
            estimated_cost_usd_micros: None,
            billed: None,
        };
        let json = serde_json::to_string(&event).unwrap();
        assert!(
            !json.contains("cache_creation_input_tokens"),
            "zero cache_creation_input_tokens should be skipped: {json}"
        );
        assert!(
            !json.contains("cache_read_input_tokens"),
            "zero cache_read_input_tokens should be skipped: {json}"
        );
    }

    // -----------------------------------------------------------------
    // Hook variants: HookRegistered / HookDispatched / HookCrashed
    // -----------------------------------------------------------------

    #[test]
    fn hook_registered_round_trips() {
        let (log, h) = fresh();
        log.append(
            &h,
            TrustLevel::System,
            SessionEvent::HookRegistered {
                hook_id: "policy-eval".into(),
                hook_type: crate::session_log::HookKind::Veto,
                signature_status: crate::session_log::HookSignatureStatus::Registered,
            },
        )
        .unwrap();
        let events = log.get_range(&h, 0..1).unwrap();
        match &events[0].event {
            SessionEvent::HookRegistered {
                hook_id,
                hook_type,
                signature_status,
            } => {
                assert_eq!(hook_id, "policy-eval");
                assert_eq!(*hook_type, crate::session_log::HookKind::Veto);
                assert_eq!(
                    *signature_status,
                    crate::session_log::HookSignatureStatus::Registered
                );
            }
            other => panic!("expected HookRegistered, got {other:?}"),
        }
    }

    #[test]
    fn hook_dispatched_carries_decision_variants() {
        let (log, h) = fresh();
        for decision in [
            crate::session_log::HookDecision::Allow,
            crate::session_log::HookDecision::Deny {
                reason: "policy/no-shell".into(),
            },
            crate::session_log::HookDecision::Timeout,
        ] {
            log.append(
                &h,
                TrustLevel::System,
                SessionEvent::HookDispatched {
                    hook_id: "policy-eval".into(),
                    tool_name: "shell".into(),
                    agent_id: "default".into(),
                    decision,
                    adapter_id: None,
                    sender_id: None,
                    call_id: None,
                },
            )
            .unwrap();
        }
        let events = log.get_range(&h, 0..3).unwrap();
        let decisions: Vec<_> = events
            .iter()
            .map(|e| match &e.event {
                SessionEvent::HookDispatched { decision, .. } => decision.clone(),
                other => panic!("expected HookDispatched, got {other:?}"),
            })
            .collect();
        assert_eq!(decisions[0], crate::session_log::HookDecision::Allow);
        assert!(matches!(
            decisions[1],
            crate::session_log::HookDecision::Deny { ref reason } if reason == "policy/no-shell"
        ));
        assert_eq!(decisions[2], crate::session_log::HookDecision::Timeout);
    }

    #[test]
    fn hook_crashed_round_trips() {
        let (log, h) = fresh();
        log.append(
            &h,
            TrustLevel::System,
            SessionEvent::HookCrashed {
                hook_id: "policy-eval".into(),
                error: "connection_dropped".into(),
            },
        )
        .unwrap();
        let events = log.get_range(&h, 0..1).unwrap();
        match &events[0].event {
            SessionEvent::HookCrashed { hook_id, error } => {
                assert_eq!(hook_id, "policy-eval");
                assert_eq!(error, "connection_dropped");
            }
            other => panic!("expected HookCrashed, got {other:?}"),
        }
    }

    #[test]
    fn hook_signature_status_defaults_to_registered_on_missing_field() {
        // Pre-hook wire shape has no `signature_status` field; the
        // default lands as Registered (the conservative production
        // posture). Locks the #[serde(default)] in.
        let payload = r#"{"kind":"hook_registered","hook_id":"h1","hook_type":"observe"}"#;
        let event: SessionEvent = serde_json::from_str(payload).unwrap();
        match event {
            SessionEvent::HookRegistered {
                signature_status, ..
            } => {
                assert_eq!(
                    signature_status,
                    crate::session_log::HookSignatureStatus::Registered
                );
            }
            other => panic!("expected HookRegistered, got {other:?}"),
        }
    }

    #[test]
    fn chain_verifies_with_all_three_hook_variants() {
        let (log, h) = fresh();
        log.append(
            &h,
            TrustLevel::System,
            SessionEvent::HookRegistered {
                hook_id: "h1".into(),
                hook_type: crate::session_log::HookKind::Veto,
                signature_status: crate::session_log::HookSignatureStatus::Registered,
            },
        )
        .unwrap();
        log.append(
            &h,
            TrustLevel::System,
            SessionEvent::HookDispatched {
                hook_id: "h1".into(),
                tool_name: "shell".into(),
                agent_id: "default".into(),
                decision: crate::session_log::HookDecision::Deny {
                    reason: "policy/no-shell".into(),
                },
                adapter_id: None,
                sender_id: None,
                call_id: None,
            },
        )
        .unwrap();
        log.append(
            &h,
            TrustLevel::System,
            SessionEvent::HookCrashed {
                hook_id: "h1".into(),
                error: "veto_timeout".into(),
            },
        )
        .unwrap();
        match log.verify(&h).unwrap() {
            SessionVerifyResult::Ok { rows_verified, .. } => {
                assert_eq!(rows_verified, 3);
            }
            other => panic!("expected SessionVerifyResult::Ok, got {other:?}"),
        }
    }

    #[test]
    fn pre_hook_session_logs_still_deserialize() {
        // A pre-hook row that knows nothing about HookRegistered et al
        // must still deserialize; we never emit the new variants on
        // legacy data, but any forward-compat reader must tolerate the
        // existing variants without choking. UserMessage is the
        // canonical pre-hook row.
        let payload = r#"{"kind":"user_message","content":"hi","inbound_id":"t:1","adapter_id":"telegram","sender_id":"u:42"}"#;
        let event: SessionEvent = serde_json::from_str(payload).unwrap();
        assert!(matches!(event, SessionEvent::UserMessage { .. }));
    }
}

// ---------------------------------------------------------------------------
// Chain-head signing regressions
// ---------------------------------------------------------------------------

#[cfg(test)]
mod chain_head_signing {
    use std::sync::Arc;

    use rusqlite::params;

    use crate::log::{AuditLog, VerifyResult};
    use crate::session_log::{
        ChainHeadReason, SessionEvent, SessionHandle, SessionId, SessionLog, SqliteSessionLog,
        TrustLevel,
    };
    use crate::signing::{AuditSigningKey, CHAIN_HEAD_SCHEMA_VERSION, build_signed_message};

    fn user_msg(s: &str) -> SessionEvent {
        SessionEvent::UserMessage {
            content: s.into(),
            inbound_id: None,
            adapter_id: None,
            sender_id: None,
        }
    }

    fn fresh_signed() -> (
        Arc<SqliteSessionLog>,
        SessionHandle<crate::session_log::OwnSession>,
        Arc<AuditSigningKey>,
    ) {
        let signer = Arc::new(AuditSigningKey::generate());
        let log = SqliteSessionLog::open_in_memory_with_signer(signer.clone()).unwrap();
        let log = Arc::new(log);
        let h = log.handle_for(SessionId::new("sig-sess"));
        (log, h, signer)
    }

    /// Every ChainHead row in a session, oldest first.
    fn head_rows(
        log: &SqliteSessionLog,
        h: &SessionHandle<crate::session_log::OwnSession>,
    ) -> Vec<SessionEvent> {
        log.get_since(h, 0)
            .unwrap()
            .into_iter()
            .map(|r| r.event)
            .filter(|e| matches!(e, SessionEvent::ChainHead { .. }))
            .collect()
    }

    /// A rewind never hands out a sequence number twice. Its marker
    /// takes the number after the highest one issued and the rows after
    /// it carry on from there, so a reader that keeps its place by
    /// number, as a hook does (siem-forwarder.md), gets the marker and
    /// every row after it. A second rewind counts rows, not numbers,
    /// across the first one's gap; the chain and its signed heads still
    /// verify, and a head the rewind removed no longer anchors the next
    /// one.
    #[test]
    fn a_rewind_never_reuses_a_sequence_number() {
        let tmp = tempfile::tempdir().unwrap();
        let signer = Arc::new(AuditSigningKey::generate());
        let audit = AuditLog::open_with_signer(&tmp.path().join("audit.db"), signer).unwrap();
        let log = audit.session_log();
        let h = log.handle_for(SessionId::new("rewound"));

        // Every number the session has issued, with the leaf hash of
        // the row that had it.
        let mut issued: std::collections::BTreeMap<u64, String> = Default::default();
        let mut record = |log: &SqliteSessionLog| {
            for row in log.get_since(&h, 0).unwrap() {
                let leaf = row.leaf_hash.0.clone();
                let had = issued.entry(row.seq).or_insert_with(|| leaf.clone());
                assert_eq!(*had, leaf, "seq {} was issued twice", row.seq);
            }
        };

        // seq 0, its SessionStart head at 1, rows 2..=6, a head at 7,
        // a row at 8.
        for n in 0..6 {
            log.append(&h, TrustLevel::User, user_msg(&format!("before {n}")))
                .unwrap();
        }
        log.emit_chain_head(&h, ChainHeadReason::Checkpoint)
            .unwrap()
            .expect("a signed head");
        log.append(&h, TrustLevel::User, user_msg("after the head"))
            .unwrap();
        assert_eq!(log.last_index(&h).unwrap(), Some(8));
        record(&log);
        // A hook that has read all of it.
        let cursor = 9;

        // Rows 6, 7 (the head) and 8 go; the marker is 9, not 6, and a
        // head over it is 10.
        assert_eq!(log.rewind(&h, 3, "user_undo").unwrap(), 3);
        log.append(&h, TrustLevel::User, user_msg("after 0"))
            .unwrap();
        log.append(&h, TrustLevel::User, user_msg("after 1"))
            .unwrap();
        let pulled = log.get_since(&h, cursor).unwrap();
        let pulled: Vec<_> = pulled.iter().map(|r| (r.seq, &r.event)).collect();
        assert!(
            matches!(
                pulled.as_slice(),
                [
                    (
                        9,
                        SessionEvent::Rewind {
                            old_last_seq: 8,
                            deleted_count: 3,
                            ..
                        }
                    ),
                    (10, SessionEvent::ChainHead { .. }),
                    (11, SessionEvent::UserMessage { .. }),
                    (12, SessionEvent::UserMessage { .. }),
                ]
            ),
            "the hook's next pull: {pulled:?}"
        );
        record(&log);

        // The newest two rows, 11 and 12, go; the marker is 13 and its
        // head 14.
        assert_eq!(log.rewind(&h, 2, "user_undo").unwrap(), 2);
        log.append(&h, TrustLevel::User, user_msg("last")).unwrap();
        log.emit_chain_head(&h, ChainHeadReason::Checkpoint)
            .unwrap()
            .expect("a signed head");
        record(&log);
        let rows = log.get_since(&h, 0).unwrap();
        let seqs: Vec<u64> = rows.iter().map(|r| r.seq).collect();
        assert_eq!(seqs, [0, 1, 2, 3, 4, 5, 9, 10, 13, 14, 15, 16]);
        assert!(matches!(
            rows[8].event,
            SessionEvent::Rewind {
                old_last_seq: 12,
                deleted_count: 2,
                ..
            }
        ));

        // The head over the first rewind's marker starts after the last
        // row that rewind left, not after the head it removed.
        let SessionEvent::ChainHead {
            sequence_range_start,
            prev_chain_hash,
            ..
        } = &rows[7].event
        else {
            panic!("expected a head at 10, got {:?}", rows[7].event);
        };
        assert_eq!(*sequence_range_start, 6);
        assert_eq!(prev_chain_hash.0, rows[5].hash.0);

        match audit.verify_require_signed().unwrap() {
            VerifyResult::Ok { .. } => {}
            other => panic!("the rewound chain does not verify: {other:?}"),
        }
    }

    /// Ten rows, a sealed head, then row 4 rewritten in place.
    ///
    /// This is what "redacting" a row means with no redaction
    /// operation to call: an operator with write access edits the
    /// payload. The chain is over payloads, so the edit moves every
    /// hash from that row onward and the head signed before it stops
    /// covering what is on disk. The log reads as tampered, and the
    /// nine rows after the edit are unusable along with it.
    #[test]
    fn a_row_rewritten_by_hand_breaks_the_chain() {
        let tmp = tempfile::tempdir().unwrap();
        let db_path = tmp.path().join("audit.db");
        let signer = Arc::new(AuditSigningKey::generate());
        let audit = AuditLog::open_with_signer(&db_path, signer.clone()).unwrap();
        let log = audit.session_log();
        let h = log.handle_for(SessionId::new("by-hand"));
        for n in 0..10 {
            log.append(&h, TrustLevel::User, user_msg(&format!("row {n}")))
                .unwrap();
        }
        log.emit_chain_head(&h, ChainHeadReason::Checkpoint)
            .unwrap()
            .expect("a signed head");
        match audit.verify_require_signed().unwrap() {
            crate::VerifyResult::Ok { .. } => {}
            other => panic!("expected a clean chain before the edit, got {other:?}"),
        }

        log.with_conn(|conn| {
            let changed = conn.execute(
                "UPDATE session_events
                    SET payload = json_set(payload, '$.content', '[redacted]')
                  WHERE session_id = ?1 AND seq = 4",
                rusqlite::params![h.id().as_str()],
            )?;
            assert_eq!(changed, 1, "exactly one row is rewritten");
            Ok::<_, rusqlite::Error>(())
        })
        .unwrap();

        match audit.verify_require_signed().unwrap() {
            crate::VerifyResult::Broken {
                seq,
                verified_count,
                ..
            } => {
                assert_eq!(seq, 4, "the break is at the row that was rewritten");
                assert_eq!(verified_count, 4, "the four rows before it still verify");
            }
            other => panic!("a rewritten row verified clean: {other:?}"),
        }
    }

    /// The same rewrite through [`SqliteSessionLog::redact`].
    ///
    /// The chain verifies afterwards, and the rewrite is on the
    /// record: a `Redaction` head covers the rewritten range and
    /// carries the hash and signature of the head it replaced. An
    /// auditor holding the old head sees the range it signed, the
    /// hash it signed it to, and that the hash on disk is a different
    /// one. Redaction buys attribution, not invisibility.
    /// A session with several heads, and two rows rewritten in it, one
    /// under the first head and one under a later one. Every head
    /// written before a redaction made its claims over hashes that
    /// have moved since; the signed redaction heads account for the
    /// move, and the session still verifies. A row altered with no
    /// redaction head still does not.
    #[test]
    fn several_redactions_in_a_session_with_several_heads_verify() {
        let tmp = tempfile::tempdir().unwrap();
        let db_path = tmp.path().join("audit.db");
        let signer = Arc::new(AuditSigningKey::generate());
        let audit = AuditLog::open_with_signer(&db_path, signer).unwrap();
        let log = audit.session_log();
        let h = log.handle_for(SessionId::new("several"));
        for part in 0..3 {
            for n in 0..3 {
                log.append(
                    &h,
                    TrustLevel::User,
                    user_msg(&format!("part {part} row {n}")),
                )
                .unwrap();
            }
            log.emit_chain_head(&h, ChainHeadReason::Checkpoint)
                .unwrap()
                .expect("a signed head");
        }
        let seq_of = |text: &str| {
            log.get_since(&h, 0)
                .unwrap()
                .into_iter()
                .find(|r| matches!(&r.event, SessionEvent::UserMessage { content, .. } if content == text))
                .unwrap()
                .seq
        };
        for text in ["part 0 row 1", "part 2 row 0"] {
            log.redact(&h, seq_of(text), &user_msg("[removed]"), "op", "test")
                .unwrap();
        }
        assert!(matches!(
            log.verify(&h).unwrap(),
            crate::session_log::SessionVerifyResult::Ok { .. }
        ));
        let sig = log.verify_signatures(&h).unwrap();
        assert!(sig.first_invalid.is_none(), "{:?}", sig.first_invalid);

        // A row changed behind the chain's back, with no head to say so.
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute(
            "UPDATE session_events SET payload = replace(payload, 'part 1 row 1', 'altered')
              WHERE session_id = 'several'",
            [],
        )
        .unwrap();
        assert!(matches!(
            log.verify(&h).unwrap(),
            crate::session_log::SessionVerifyResult::Broken { .. }
        ));
    }

    #[test]
    fn a_redaction_reseals_the_chain_and_names_the_head_it_replaced() {
        let tmp = tempfile::tempdir().unwrap();
        let db_path = tmp.path().join("audit.db");
        let signer = Arc::new(AuditSigningKey::generate());
        let audit = AuditLog::open_with_signer(&db_path, signer.clone()).unwrap();
        let log = audit.session_log();
        let h = log.handle_for(SessionId::new("redaction"));
        for n in 0..10 {
            log.append(&h, TrustLevel::User, user_msg(&format!("row {n}")))
                .unwrap();
        }
        log.emit_chain_head(&h, ChainHeadReason::Checkpoint)
            .unwrap()
            .expect("a signed head");

        // The hash the sealed head signed its range to, read before
        // anything moves.
        let sealed = head_rows(&log, &h).pop().expect("the checkpoint head");
        let (sealed_hash, sealed_sig) = match &sealed {
            SessionEvent::ChainHead {
                current_chain_hash,
                signature,
                ..
            } => (current_chain_hash.clone(), signature.clone()),
            other => panic!("expected a ChainHead, got {other:?}"),
        };

        // Seq 4 is not the fourth append: the SessionStart head takes
        // a sequence number of its own. Read what is there rather
        // than assuming.
        let before = log
            .get_since(&h, 0)
            .unwrap()
            .into_iter()
            .find(|r| r.seq == 4)
            .map(|r| match r.event {
                SessionEvent::UserMessage { content, .. } => content,
                other => panic!("expected a user message at seq 4, got {other:?}"),
            })
            .expect("row at seq 4");

        let head_seq = log
            .redact(
                &h,
                4,
                &SessionEvent::UserMessage {
                    content: "[redacted]".into(),
                    inbound_id: None,
                    adapter_id: None,
                    sender_id: None,
                },
                "operator",
                "customer asked for their message to be removed",
            )
            .expect("the redaction succeeds");

        // The chain is verifiable again, under the stricter check.
        match audit.verify_require_signed().unwrap() {
            crate::VerifyResult::Ok { .. } => {}
            other => panic!("a resealed chain must verify: {other:?}"),
        }

        // The row says what it now says, and nothing else does.
        let rows = log.get_since(&h, 0).unwrap();
        match &rows.iter().find(|r| r.seq == 4).expect("row 4").event {
            SessionEvent::UserMessage { content, .. } => assert_eq!(content, "[redacted]"),
            other => panic!("expected the replacement, got {other:?}"),
        }
        assert!(
            rows.iter().all(|r| {
                !matches!(&r.event, SessionEvent::UserMessage { content, .. } if *content == before)
            }),
            "the original content, {before:?}, is gone from every row"
        );

        // And the rewrite is on the record.
        let head = rows
            .iter()
            .find(|r| r.seq == head_seq)
            .map(|r| &r.event)
            .expect("the redaction head");
        match head {
            SessionEvent::ChainHead {
                reason,
                sequence_range_start,
                sequence_range_end,
                current_chain_hash,
                superseded_chain_hash,
                superseded_signature,
                ..
            } => {
                assert_eq!(*reason, ChainHeadReason::Redaction);
                assert!(
                    *sequence_range_start <= 4 && *sequence_range_end >= 10,
                    "the head covers every row the rewrite moved: {sequence_range_start}..={sequence_range_end}"
                );
                assert_eq!(
                    superseded_chain_hash.as_ref(),
                    Some(&sealed_hash),
                    "it names the hash the old head signed its range to"
                );
                assert_eq!(
                    superseded_signature.as_ref(),
                    Some(&sealed_sig),
                    "and carries that head's signature"
                );
                assert_ne!(
                    current_chain_hash, &sealed_hash,
                    "the range ends on a different hash than it used to, which is the rewrite"
                );
            }
            other => panic!("expected a ChainHead, got {other:?}"),
        }
    }

    /// The redaction head says what was cut, by whom and why, without
    /// the payload that was cut.
    ///
    /// Five facts, because a reader holding only this row has to be
    /// able to answer five questions: which row, what it was, what it
    /// is now, who ordered it, and why. The chain says a range was
    /// resealed; without these it does not say what happened.
    #[test]
    fn a_redaction_head_names_the_row_the_hashes_the_operator_and_the_reason() {
        let tmp = tempfile::tempdir().unwrap();
        let db_path = tmp.path().join("audit.db");
        let signer = Arc::new(AuditSigningKey::generate());
        let audit = AuditLog::open_with_signer(&db_path, signer.clone()).unwrap();
        let log = audit.session_log();
        let h = log.handle_for(SessionId::new("named"));
        for n in 0..10 {
            log.append(&h, TrustLevel::User, user_msg(&format!("row {n}")))
                .unwrap();
        }
        log.emit_chain_head(&h, ChainHeadReason::Checkpoint)
            .unwrap()
            .unwrap();

        let original_leaf = log
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT leaf_hash FROM session_events WHERE session_id = ?1 AND seq = 4",
                    rusqlite::params![h.id().as_str()],
                    |row| row.get::<_, String>(0),
                )
            })
            .unwrap();

        // Which append lands at seq 4 depends on the heads written
        // before it, so read the content rather than assuming it.
        let cut = log
            .get_since(&h, 0)
            .unwrap()
            .into_iter()
            .find(|r| r.seq == 4)
            .map(|r| match r.event {
                SessionEvent::UserMessage { content, .. } => content,
                other => panic!("expected a user message at seq 4, got {other:?}"),
            })
            .expect("row at seq 4");

        let replacement = SessionEvent::UserMessage {
            content: "[redacted]".into(),
            inbound_id: None,
            adapter_id: None,
            sender_id: None,
        };
        let head_seq = log
            .redact(
                &h,
                4,
                &replacement,
                "operator",
                "customer asked for their message to be removed",
            )
            .unwrap();

        let rows = log.get_since(&h, 0).unwrap();
        let record = match &rows.iter().find(|r| r.seq == head_seq).unwrap().event {
            SessionEvent::ChainHead {
                redaction: Some(record),
                ..
            } => record.clone(),
            other => panic!("expected a redaction record on the head, got {other:?}"),
        };

        assert_eq!(record.seq, 4, "which row");
        assert_eq!(
            record.original_leaf_hash.0, original_leaf,
            "what it was: the leaf hash the row had before"
        );
        let expected_now = log
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT leaf_hash FROM session_events WHERE session_id = ?1 AND seq = 4",
                    rusqlite::params![h.id().as_str()],
                    |row| row.get::<_, String>(0),
                )
            })
            .unwrap();
        assert_eq!(
            record.redacted_leaf_hash.0, expected_now,
            "what it is now, so the replacement cannot be swapped later either"
        );
        assert_ne!(
            record.original_leaf_hash, record.redacted_leaf_hash,
            "the two hashes are the before and after of one row"
        );
        assert_eq!(record.operator, "operator", "who ordered it");
        assert_eq!(
            record.reason, "customer asked for their message to be removed",
            "why"
        );

        // The payload itself is gone. The hash is what is left of it.
        let text =
            serde_json::to_string(&rows.iter().map(|r| &r.event).collect::<Vec<_>>()).unwrap();
        assert!(
            !text.contains(&cut),
            "the cut content, {cut:?}, is not on the chain"
        );

        // An ordinary head carries no record: this is not a field
        // every head has to answer for.
        let plain = rows
            .iter()
            .find_map(|r| match &r.event {
                SessionEvent::ChainHead {
                    reason: ChainHeadReason::Checkpoint,
                    redaction,
                    ..
                } => Some(redaction.clone()),
                _ => None,
            })
            .expect("the checkpoint head");
        assert_eq!(plain, None);
    }

    /// A redaction head is the last row in its session, so rewriting
    /// it and recomputing its own hashes leaves the chain walk clean:
    /// nothing follows it to disagree. The signature is the only
    /// thing standing between an operator's stated reason and any
    /// other reason someone prefers, which is why the signed message
    /// binds the record.
    #[test]
    fn altering_the_reason_on_a_tail_redaction_head_fails_the_signature() {
        let tmp = tempfile::tempdir().unwrap();
        let db_path = tmp.path().join("audit.db");
        let signer = Arc::new(AuditSigningKey::generate());
        let audit = AuditLog::open_with_signer(&db_path, signer.clone()).unwrap();
        let log = audit.session_log();
        let h = log.handle_for(SessionId::new("tail"));
        for n in 0..10 {
            log.append(&h, TrustLevel::User, user_msg(&format!("row {n}")))
                .unwrap();
        }
        log.emit_chain_head(&h, ChainHeadReason::Checkpoint)
            .unwrap()
            .unwrap();
        let head_seq = log
            .redact(
                &h,
                4,
                &SessionEvent::UserMessage {
                    content: "[redacted]".into(),
                    inbound_id: None,
                    adapter_id: None,
                    sender_id: None,
                },
                "operator",
                "customer asked for their message to be removed",
            )
            .unwrap();
        match audit.verify_require_signed().unwrap() {
            crate::VerifyResult::Ok { .. } => {}
            other => panic!("expected a clean chain after the redaction, got {other:?}"),
        }

        // The head is the last row: nothing after it holds its hash.
        let last: u64 = log
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT MAX(seq) FROM session_events WHERE session_id = ?1",
                    rusqlite::params![h.id().as_str()],
                    |row| row.get::<_, i64>(0),
                )
            })
            .unwrap() as u64;
        assert_eq!(last, head_seq, "the redaction head is the tail row");

        // Rewrite the stated reason and put the row's own hashes back
        // in order, which is everything the chain walk checks.
        log.with_conn(|conn| {
            let payload: String = conn.query_row(
                "SELECT payload FROM session_events WHERE session_id = ?1 AND seq = ?2",
                rusqlite::params![h.id().as_str(), head_seq as i64],
                |row| row.get(0),
            )?;
            let forged = payload.replace(
                "customer asked for their message to be removed",
                "routine cleanup",
            );
            assert_ne!(forged, payload, "the reason was on the row to rewrite");
            let prev_hash: String = conn.query_row(
                "SELECT hash FROM session_events WHERE session_id = ?1 AND seq = ?2",
                rusqlite::params![h.id().as_str(), (head_seq as i64) - 1],
                |row| row.get(0),
            )?;
            let leaf = crate::session_log::sha256_hex_for_test(forged.as_bytes());
            let row_hash = crate::session_log::chain_hex_for_test(&prev_hash, &leaf);
            conn.execute(
                "UPDATE session_events SET payload = ?1, leaf_hash = ?2, hash = ?3
                  WHERE session_id = ?4 AND seq = ?5",
                rusqlite::params![forged, leaf, row_hash, h.id().as_str(), head_seq as i64],
            )?;
            Ok::<_, rusqlite::Error>(())
        })
        .unwrap();

        // The chain walk alone sees nothing: the row hashes to what it
        // says it hashes to, and no later row disagrees.
        match log.verify(&h).unwrap() {
            crate::session_log::SessionVerifyResult::Ok { .. } => {}
            other => panic!("the chain walk should be clean after the fixup: {other:?}"),
        }

        // The signature is what catches it.
        let sig = log.verify_signatures(&h).unwrap();
        let invalid = sig
            .first_invalid
            .expect("a rewritten record must fail the signature");
        assert_eq!(invalid.seq, head_seq);
        match audit.verify_require_signed().unwrap() {
            crate::VerifyResult::SignatureInvalid { seq, .. } => assert_eq!(seq, head_seq),
            other => panic!("expected a signature failure, got {other:?}"),
        }
    }

    /// Write a chain head the way a build before the record did, with
    /// a real signature over the version 2 layout, and put the row's
    /// hashes in order. Returns the head's seq.
    fn append_v2_head(
        log: &SqliteSessionLog,
        h: &SessionHandle<crate::session_log::OwnSession>,
        signer: &AuditSigningKey,
        redaction: Option<crate::RedactionRecord>,
    ) -> u64 {
        let (range_end, current) = log
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT seq, hash FROM session_events
                      WHERE session_id = ?1 ORDER BY seq DESC LIMIT 1",
                    rusqlite::params![h.id().as_str()],
                    |row| Ok((row.get::<_, i64>(0)? as u64, row.get::<_, String>(1)?)),
                )
            })
            .unwrap();
        let sig = signer.sign_chain_head_at_version((0, range_end), "", &current, 2, None);
        let event = SessionEvent::ChainHead {
            reason: ChainHeadReason::Checkpoint,
            sequence_range_start: 0,
            sequence_range_end: range_end,
            prev_chain_hash: crate::HashHex(String::new()),
            current_chain_hash: crate::HashHex(current),
            signature: crate::HexBytes::from_bytes(&sig.to_bytes()),
            signing_pubkey: crate::HashHex(signer.key_id_hex()),
            schema_version: 2,
            superseded_chain_hash: None,
            superseded_signature: None,
            redaction,
            build: None,
        };
        let payload = serde_json::to_string(&event).unwrap();
        log.with_conn(|conn| {
            let (prev_hash, seq): (String, i64) = conn.query_row(
                "SELECT hash, seq + 1 FROM session_events
                  WHERE session_id = ?1 ORDER BY seq DESC LIMIT 1",
                rusqlite::params![h.id().as_str()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?;
            let leaf = crate::session_log::sha256_hex_for_test(payload.as_bytes());
            let row_hash = crate::session_log::chain_hex_for_test(&prev_hash, &leaf);
            conn.execute(
                "INSERT INTO session_events
                     (session_id, seq, ts, trust, payload, leaf_hash, prev_hash, hash)
                 VALUES (?1, ?2, ?3, 'system', ?4, ?5, ?6, ?7)",
                rusqlite::params![
                    h.id().as_str(),
                    seq,
                    wirken_time::TimestampExt::to_rfc3339(&wirken_time::now()),
                    payload,
                    leaf,
                    prev_hash,
                    row_hash
                ],
            )?;
            Ok::<_, rusqlite::Error>(seq as u64)
        })
        .unwrap()
    }

    /// A head signed before the record existed verifies under the
    /// layout it was signed with. Bumping the layout must not
    /// invalidate what is already on disk.
    #[test]
    fn a_head_signed_at_the_older_layout_still_verifies() {
        let tmp = tempfile::tempdir().unwrap();
        let db_path = tmp.path().join("audit.db");
        let signer = Arc::new(AuditSigningKey::generate());
        let audit = AuditLog::open_with_signer(&db_path, signer.clone()).unwrap();
        let log = audit.session_log();
        let h = log.handle_for(SessionId::new("older"));
        log.append(&h, TrustLevel::User, user_msg("hello")).unwrap();

        let seq = append_v2_head(&log, &h, &signer, None);
        let sig = log.verify_signatures(&h).unwrap();
        assert!(
            sig.first_invalid.is_none(),
            "a version 2 head must verify under version 2: {:?}",
            sig.first_invalid
        );
        assert!(
            sig.signed_heads_count >= 2,
            "the session-start head and the version 2 one both counted"
        );
        assert!(seq > 0);
    }

    /// A record on a head signed at the older layout is a record no
    /// signature covers. Reading it would be reading an unauthenticated
    /// claim about what was cut and by whom, so the verifier refuses.
    #[test]
    fn a_record_on_an_older_head_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let db_path = tmp.path().join("audit.db");
        let signer = Arc::new(AuditSigningKey::generate());
        let audit = AuditLog::open_with_signer(&db_path, signer.clone()).unwrap();
        let log = audit.session_log();
        let h = log.handle_for(SessionId::new("older-with-record"));
        log.append(&h, TrustLevel::User, user_msg("hello")).unwrap();

        let seq = append_v2_head(
            &log,
            &h,
            &signer,
            Some(crate::RedactionRecord {
                seq: 0,
                original_leaf_hash: crate::HashHex("aa".repeat(32)),
                redacted_leaf_hash: crate::HashHex("bb".repeat(32)),
                operator: "someone".into(),
                reason: "routine cleanup".into(),
            }),
        );

        let sig = log.verify_signatures(&h).unwrap();
        let invalid = sig
            .first_invalid
            .expect("an unsigned record must be refused");
        assert_eq!(invalid.seq, seq);
        assert!(
            invalid.reason.contains("does not cover"),
            "the reason says why: {}",
            invalid.reason
        );
    }

    /// Without a signing key there is no head to mint, so a
    /// redaction would be indistinguishable from the hand edit above.
    /// It refuses instead.
    #[test]
    fn an_unsigned_log_refuses_to_redact() {
        let log = SqliteSessionLog::open_in_memory().unwrap();
        let h = log.handle_for(SessionId::new("unsigned"));
        log.append(&h, TrustLevel::User, user_msg("row")).unwrap();
        let err = log
            .redact(
                &h,
                0,
                &SessionEvent::UserMessage {
                    content: "[redacted]".into(),
                    inbound_id: None,
                    adapter_id: None,
                    sender_id: None,
                },
                "operator",
                "customer asked for their message to be removed",
            )
            .expect_err("an unsigned log cannot reseal");
        assert!(format!("{err}").contains("redaction refused"), "{err}");
    }

    /// Session-start fires a SessionStart head on the first append.
    /// Verifier confirms one signed head and zero invalid signatures.
    #[test]
    fn session_start_emits_signed_chain_head() {
        let (log, h, signer) = fresh_signed();
        log.append(&h, TrustLevel::User, user_msg("hello")).unwrap();

        let rows = log.get_since(&h, 0).unwrap();
        assert_eq!(rows.len(), 2, "regular event then SessionStart head");
        match &rows[1].event {
            SessionEvent::ChainHead {
                reason,
                signing_pubkey: signing_key_id,
                schema_version,
                ..
            } => {
                assert_eq!(*reason, ChainHeadReason::SessionStart);
                assert_eq!(*schema_version, CHAIN_HEAD_SCHEMA_VERSION);
                assert_eq!(signing_key_id.0, signer.key_id_hex());
            }
            other => panic!("expected ChainHead at seq 1, got {other:?}"),
        }

        let sig = log.verify_signatures(&h).unwrap();
        assert_eq!(sig.signed_heads_count, 1);
        assert!(sig.first_invalid.is_none());
        assert_eq!(sig.signing_key_ids_seen.len(), 1);
    }

    /// Tampering with a ChainHead's claimed current_chain_hash makes
    /// the signature payload mismatch the row's stored chain hash.
    /// The verifier hard-fails on signature check.
    #[test]
    fn tampered_chain_head_current_hash_rejected_by_signature() {
        let tmp = tempfile::tempdir().unwrap();
        let db_path = tmp.path().join("audit.db");
        let signer = Arc::new(AuditSigningKey::generate());
        let log = AuditLog::open_with_signer(&db_path, signer.clone()).unwrap();
        let inner = log.session_log();
        let handle = inner.handle_for(SessionId::new("tampered"));
        inner
            .append(&handle, TrustLevel::User, user_msg("first"))
            .unwrap();

        // Locate the SessionStart head and corrupt its current_chain_hash
        // claim by editing the payload JSON directly. The chain hash and
        // leaf hash on the row are recomputed so the chain check itself
        // still passes; only the signature pass surfaces the break.
        let conn = inner.raw_conn_for_test().lock().unwrap();
        let (id, payload, prev_hash): (i64, String, String) = conn
            .query_row(
                "SELECT id, payload, prev_hash FROM session_events
                 WHERE session_id = 'tampered' AND seq = 1",
                [],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                    ))
                },
            )
            .unwrap();
        let mut payload_json: serde_json::Value = serde_json::from_str(&payload).unwrap();
        payload_json["current_chain_hash"] = serde_json::Value::String("a".repeat(64));
        let new_payload = serde_json::to_string(&payload_json).unwrap();
        let new_leaf = sha256_hex(new_payload.as_bytes());
        let new_chain = chain_hash(&prev_hash, &new_leaf);
        conn.execute(
            "UPDATE session_events
             SET payload = ?1, leaf_hash = ?2, hash = ?3
             WHERE id = ?4",
            params![new_payload, new_leaf, new_chain, id],
        )
        .unwrap();
        drop(conn);

        match log.verify().unwrap() {
            VerifyResult::SignatureInvalid { reason, .. } => {
                assert!(
                    reason.contains("current_chain_hash") || reason.contains("ed25519"),
                    "reason should cite the failing check, got: {reason}"
                );
            }
            other => panic!("expected SignatureInvalid, got {other:?}"),
        }
    }

    /// A ChainHead whose signature field holds non-ASCII text, with the
    /// row's hashes recomputed so the chain check passes, is reported
    /// as an invalid signature at that head. `"a\u{e9}a"` is four bytes
    /// with a character spanning offsets 1..3.
    #[test]
    fn non_ascii_signature_hex_is_reported_as_first_invalid() {
        let tmp = tempfile::tempdir().unwrap();
        let db_path = tmp.path().join("audit.db");
        let signer = Arc::new(AuditSigningKey::generate());
        let log = AuditLog::open_with_signer(&db_path, signer.clone()).unwrap();
        let inner = log.session_log();
        let handle = inner.handle_for(SessionId::new("non-ascii-sig"));
        inner
            .append(&handle, TrustLevel::User, user_msg("first"))
            .unwrap();

        let conn = inner.raw_conn_for_test().lock().unwrap();
        let (id, payload, prev_hash): (i64, String, String) = conn
            .query_row(
                "SELECT id, payload, prev_hash FROM session_events
                 WHERE session_id = 'non-ascii-sig' AND seq = 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        let mut payload_json: serde_json::Value = serde_json::from_str(&payload).unwrap();
        payload_json["signature"] = serde_json::Value::String("a\u{e9}a".into());
        let new_payload = serde_json::to_string(&payload_json).unwrap();
        let new_leaf = sha256_hex(new_payload.as_bytes());
        let new_chain = chain_hash(&prev_hash, &new_leaf);
        conn.execute(
            "UPDATE session_events
             SET payload = ?1, leaf_hash = ?2, hash = ?3
             WHERE id = ?4",
            params![new_payload, new_leaf, new_chain, id],
        )
        .unwrap();
        drop(conn);

        let sigres = inner.verify_signatures(&handle).unwrap();
        let detail = sigres.first_invalid.expect("first_invalid is set");
        assert_eq!(detail.seq, 1);
        assert_eq!(detail.reason, "signature is not 64 bytes of hex");

        match log.verify().unwrap() {
            VerifyResult::SignatureInvalid { seq, reason, .. } => {
                assert_eq!(seq, 1);
                assert_eq!(reason, "signature is not 64 bytes of hex");
            }
            other => panic!("expected SignatureInvalid, got {other:?}"),
        }
    }

    /// Removing every ChainHead row from a session is a hard fail
    /// under --require-signed. Without --require-signed the verifier
    /// reports the session as transition-era.
    #[test]
    fn missing_chain_head_hard_fails_under_require_signed() {
        let tmp = tempfile::tempdir().unwrap();
        let db_path = tmp.path().join("audit.db");
        let signer = Arc::new(AuditSigningKey::generate());
        let log = AuditLog::open_with_signer(&db_path, signer.clone()).unwrap();
        let inner = log.session_log();
        let handle = inner.handle_for(SessionId::new("losing-heads"));
        inner
            .append(&handle, TrustLevel::User, user_msg("alpha"))
            .unwrap();
        inner
            .append(&handle, TrustLevel::User, user_msg("beta"))
            .unwrap();

        // Strip every ChainHead row. The chain over the surviving
        // events still needs to recompute correctly, so we rebuild
        // each leaf/prev/chain hash from the surviving payloads.
        let conn = inner.raw_conn_for_test().lock().unwrap();
        // A transition-era log has no heads lane either.
        conn.execute(
            "DELETE FROM session_events WHERE session_id = ?1",
            params![crate::GATEWAY_HEADS_SESSION],
        )
        .unwrap();
        conn.execute(
            "DELETE FROM session_events
             WHERE session_id = 'losing-heads'
               AND payload LIKE '%\"chain_head\"%'",
            [],
        )
        .unwrap();
        // Renumber + rehash the survivors as a fresh chain so
        // verify() does not fail on chain integrity before reaching
        // the signature pass.
        let surviving: Vec<(i64, u64, String)> = {
            let mut stmt = conn
                .prepare(
                    "SELECT id, seq, payload FROM session_events
                     WHERE session_id = 'losing-heads'
                     ORDER BY seq ASC",
                )
                .unwrap();
            let rows = stmt
                .query_map([], |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, i64>(1)? as u64,
                        row.get::<_, String>(2)?,
                    ))
                })
                .unwrap();
            rows.filter_map(|r| r.ok()).collect()
        };
        let mut prev = String::new();
        for (idx, (id, _old_seq, payload)) in surviving.iter().enumerate() {
            let leaf = sha256_hex(payload.as_bytes());
            let chain = chain_hash(&prev, &leaf);
            conn.execute(
                "UPDATE session_events
                 SET seq = ?1, leaf_hash = ?2, prev_hash = ?3, hash = ?4
                 WHERE id = ?5",
                params![idx as i64, leaf, prev.clone(), chain.clone(), id],
            )
            .unwrap();
            prev = chain;
        }
        drop(conn);

        match log.verify().unwrap() {
            VerifyResult::Ok {
                sessions_with_no_signed_heads,
                signed_heads_count,
                ..
            } => {
                assert_eq!(sessions_with_no_signed_heads, 1);
                assert_eq!(signed_heads_count, 0);
            }
            other => panic!("transition-era verify expected Ok, got {other:?}"),
        }

        match log.verify_require_signed().unwrap() {
            VerifyResult::MissingChainHead { session_id, .. } => {
                assert_eq!(session_id.as_str(), "losing-heads");
            }
            other => panic!("require-signed verify expected MissingChainHead, got {other:?}"),
        }
    }

    /// Signing-key rotation across two sessions: each session is
    /// signed by a different key, the verifier accepts both, and
    /// signing_key_ids_seen contains both ids.
    #[test]
    fn signing_key_rotation_across_two_sessions() {
        let tmp = tempfile::tempdir().unwrap();
        let db_path = tmp.path().join("audit.db");
        let signer_a = Arc::new(AuditSigningKey::generate());
        let signer_b = Arc::new(AuditSigningKey::generate());
        assert_ne!(signer_a.key_id_hex(), signer_b.key_id_hex());

        // First session under signer A.
        {
            let log = AuditLog::open_with_signer(&db_path, signer_a.clone()).unwrap();
            let inner = log.session_log();
            let h = inner.handle_for(SessionId::new("rot-A"));
            inner.append(&h, TrustLevel::User, user_msg("a-1")).unwrap();
        }
        // Second session under signer B against the same DB.
        {
            let log = AuditLog::open_with_signer(&db_path, signer_b.clone()).unwrap();
            let inner = log.session_log();
            let h = inner.handle_for(SessionId::new("rot-B"));
            inner.append(&h, TrustLevel::User, user_msg("b-1")).unwrap();
        }

        let log = AuditLog::open_with_signer(&db_path, signer_a.clone()).unwrap();
        match log.verify().unwrap() {
            VerifyResult::Ok {
                signing_key_ids_seen,
                signed_heads_count,
                ..
            } => {
                // One head per session, and the head that opened the
                // heads lane.
                assert_eq!(signed_heads_count, 3);
                assert_eq!(signing_key_ids_seen.len(), 2);
                assert!(signing_key_ids_seen.contains(&signer_a.key_id_hex()));
                assert!(signing_key_ids_seen.contains(&signer_b.key_id_hex()));
            }
            other => panic!("rotation verify expected Ok, got {other:?}"),
        }
    }

    /// Regression for T1.1 / P9: the chain-head verifier must use
    /// `verify_strict`, not the legacy `verify`, so a non-canonical
    /// signature variant is rejected at the chain head. Mirrors the
    /// agent identity verifier's malleability regression: force the
    /// high byte of the signature's `s` scalar (byte 63) past the group
    /// order. The row's leaf/chain hashes are recomputed so chain
    /// integrity still passes and the verifier reaches the signature
    /// pass.
    #[test]
    fn non_canonical_chain_head_signature_rejected() {
        let tmp = tempfile::tempdir().unwrap();
        let db_path = tmp.path().join("audit.db");
        let signer = Arc::new(AuditSigningKey::generate());
        let log = AuditLog::open_with_signer(&db_path, signer.clone()).unwrap();
        let inner = log.session_log();
        let handle = inner.handle_for(SessionId::new("malleable"));
        inner
            .append(&handle, TrustLevel::User, user_msg("first"))
            .unwrap();

        let conn = inner.raw_conn_for_test().lock().unwrap();
        let (id, payload, prev_hash): (i64, String, String) = conn
            .query_row(
                "SELECT id, payload, prev_hash FROM session_events
                 WHERE session_id = 'malleable' AND seq = 1",
                [],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                    ))
                },
            )
            .unwrap();
        let mut payload_json: serde_json::Value = serde_json::from_str(&payload).unwrap();
        let sig_hex = payload_json["signature"].as_str().unwrap().to_string();
        // Force byte 63 (the high byte of the s scalar) to 0xff so s is
        // non-canonical. The hex is little-endian last byte = last 2 chars.
        let mangled_hex = format!("{}ff", &sig_hex[..sig_hex.len() - 2]);
        payload_json["signature"] = serde_json::Value::String(mangled_hex);
        let new_payload = serde_json::to_string(&payload_json).unwrap();
        let new_leaf = sha256_hex(new_payload.as_bytes());
        let new_chain = chain_hash(&prev_hash, &new_leaf);
        conn.execute(
            "UPDATE session_events
             SET payload = ?1, leaf_hash = ?2, hash = ?3
             WHERE id = ?4",
            params![new_payload, new_leaf, new_chain, id],
        )
        .unwrap();
        drop(conn);

        match log.verify().unwrap() {
            VerifyResult::SignatureInvalid { reason, .. } => {
                assert!(
                    reason.contains("ed25519"),
                    "reason should cite the signature check, got: {reason}"
                );
            }
            other => panic!("expected SignatureInvalid for non-canonical sig, got {other:?}"),
        }
    }

    /// T1.2 / P3: under `--require-signed` the verifier rejects a
    /// chain-head whose signing key is not in the operator anchor set.
    /// (a) the chain's own key, when anchored, is accepted; (b) a chain
    /// whose signing key is not in the anchor set (e.g. one a
    /// compromised gateway freshly minted) is rejected, naming the
    /// un-anchored key id.
    #[test]
    fn require_signed_anchor_accepts_pinned_rejects_unanchored() {
        use std::collections::BTreeSet;
        let tmp = tempfile::tempdir().unwrap();
        let db_path = tmp.path().join("audit.db");
        let signer = Arc::new(AuditSigningKey::generate());
        let log = AuditLog::open_with_signer(&db_path, signer.clone()).unwrap();
        let inner = log.session_log();
        let h = inner.handle_for(SessionId::new("anchored"));
        inner
            .append(&h, TrustLevel::User, user_msg("hello"))
            .unwrap();

        let result = log.verify_require_signed().unwrap();

        // (a) chain key is anchored -> nothing un-anchored.
        let pinned: BTreeSet<String> = [signer.key_id_hex()].into_iter().collect();
        assert!(
            result.unanchored_signing_keys(&pinned).is_empty(),
            "chain signed by the anchored key must be accepted"
        );

        // (b) anchor only a different key -> the chain's key is rejected
        // and reported by id.
        let unrelated = Arc::new(AuditSigningKey::generate());
        let only_unrelated: BTreeSet<String> = [unrelated.key_id_hex()].into_iter().collect();
        assert_eq!(
            result.unanchored_signing_keys(&only_unrelated),
            vec![signer.key_id_hex()]
        );
    }

    /// T1.2 / P3: a rotated key set is supported. Two anchored keys are
    /// both accepted under `--require-signed`; dropping one from the
    /// anchor set rejects the chain head it signed.
    #[test]
    fn require_signed_anchor_accepts_rotated_key_set() {
        use std::collections::BTreeSet;
        let tmp = tempfile::tempdir().unwrap();
        let db_path = tmp.path().join("audit.db");
        let signer_a = Arc::new(AuditSigningKey::generate());
        let signer_b = Arc::new(AuditSigningKey::generate());
        {
            let log = AuditLog::open_with_signer(&db_path, signer_a.clone()).unwrap();
            let inner = log.session_log();
            let h = inner.handle_for(SessionId::new("rot-A"));
            inner.append(&h, TrustLevel::User, user_msg("a-1")).unwrap();
        }
        {
            let log = AuditLog::open_with_signer(&db_path, signer_b.clone()).unwrap();
            let inner = log.session_log();
            let h = inner.handle_for(SessionId::new("rot-B"));
            inner.append(&h, TrustLevel::User, user_msg("b-1")).unwrap();
        }
        let log = AuditLog::open_with_signer(&db_path, signer_a.clone()).unwrap();
        let result = log.verify_require_signed().unwrap();

        // Both keys anchored (rotation) -> accepted.
        let both: BTreeSet<String> = [signer_a.key_id_hex(), signer_b.key_id_hex()]
            .into_iter()
            .collect();
        assert!(result.unanchored_signing_keys(&both).is_empty());

        // Drop B -> B's head is reported un-anchored.
        let only_a: BTreeSet<String> = [signer_a.key_id_hex()].into_iter().collect();
        assert_eq!(
            result.unanchored_signing_keys(&only_a),
            vec![signer_b.key_id_hex()]
        );
    }

    /// Cadence path 1: append-count trigger fires before any
    /// wall-clock elapsed. The SessionStart head at iter 0 resets
    /// the counter to 0, so iters 1..=1000 are what bump the
    /// counter against the >= 1000 threshold; the loop runs 1001
    /// times so the threshold is reached on the last iteration.
    #[test]
    fn cadence_appends_path_emits_checkpoint() {
        let (log, h, _signer) = fresh_signed();
        for i in 0..=1000 {
            log.append(&h, TrustLevel::User, user_msg(&format!("m{i}")))
                .unwrap();
        }

        let rows = log.get_since(&h, 0).unwrap();
        let chain_heads: Vec<&crate::session_log::SessionEvent> = rows
            .iter()
            .map(|r| &r.event)
            .filter(|e| matches!(e, SessionEvent::ChainHead { .. }))
            .collect();
        assert!(
            chain_heads.len() >= 2,
            "expected SessionStart + at least one Checkpoint head, got {} heads",
            chain_heads.len()
        );
        let has_checkpoint = chain_heads.iter().any(|e| {
            matches!(
                e,
                SessionEvent::ChainHead {
                    reason: ChainHeadReason::Checkpoint,
                    ..
                }
            )
        });
        assert!(has_checkpoint, "expected at least one Checkpoint head");
    }

    /// With the connection's lock poisoned, what a wake reads and writes
    /// is an error, and no row is written.
    #[test]
    fn a_poisoned_connection_lock_is_an_error_and_writes_no_row() {
        let (log, h, _signer) = fresh_signed();
        log.append(&h, TrustLevel::User, user_msg("before"))
            .unwrap();
        let count = |log: &SqliteSessionLog| -> i64 {
            log.raw_conn_for_test()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .query_row("SELECT COUNT(*) FROM session_events", [], |r| r.get(0))
                .unwrap()
        };
        let rows = count(&log);
        log.poison_for_test(false);
        assert!(matches!(
            log.append(&h, TrustLevel::User, user_msg("after")),
            Err(crate::AuditError::LockPoisoned)
        ));
        assert!(matches!(
            log.get_since(&h, 0),
            Err(crate::AuditError::LockPoisoned)
        ));
        assert!(matches!(
            log.last_index(&h),
            Err(crate::AuditError::LockPoisoned)
        ));
        assert!(matches!(
            log.verify(&h),
            Err(crate::AuditError::LockPoisoned)
        ));
        assert_eq!(count(&log), rows);
    }

    /// A failed query for the last row is an error, not an empty session.
    #[test]
    fn a_failed_last_index_query_is_an_error() {
        let log = SqliteSessionLog::open_in_memory().unwrap();
        let h = log.handle_for(SessionId::new("s"));
        log.append(&h, TrustLevel::User, user_msg("row")).unwrap();
        let run = |sql: &str| {
            let conn = log.raw_conn_for_test().lock().unwrap();
            conn.execute_batch(sql).unwrap();
        };
        run("ALTER TABLE session_events RENAME TO gone");
        assert!(matches!(
            log.last_index(&h),
            Err(crate::AuditError::Database(_))
        ));
        run("ALTER TABLE gone RENAME TO session_events");
        assert_eq!(log.last_index(&h).unwrap(), Some(0));
    }

    /// With the checkpoint state's lock poisoned an append is an error
    /// before its row is written, on a signed log.
    #[test]
    fn a_poisoned_checkpoint_lock_is_an_error_and_writes_no_row() {
        let (log, h, _signer) = fresh_signed();
        log.append(&h, TrustLevel::User, user_msg("before"))
            .unwrap();
        let rows = log.get_since(&h, 0).unwrap().len();
        log.poison_for_test(true);
        assert!(matches!(
            log.append(&h, TrustLevel::User, user_msg("after")),
            Err(crate::AuditError::LockPoisoned)
        ));
        assert_eq!(log.get_since(&h, 0).unwrap().len(), rows);
    }

    /// Cadence path 2: wall-clock trigger fires before the append
    /// counter reaches 1000. Backdate the session's last_head_ts by
    /// 6 minutes (above the 5-minute threshold), then a single
    /// append is enough to trip a Checkpoint head.
    #[test]
    fn cadence_wall_clock_path_emits_checkpoint() {
        let (log, h, _signer) = fresh_signed();
        log.append(&h, TrustLevel::User, user_msg("warm")).unwrap();
        // After SessionStart there are two rows. Backdate so the next
        // append's checkpoint_due check sees > 5 minutes elapsed.
        log.backdate_checkpoint_for_test(h.id().as_str(), 360);
        log.append(&h, TrustLevel::User, user_msg("triggers"))
            .unwrap();

        let rows = log.get_since(&h, 0).unwrap();
        let checkpoint_count = rows
            .iter()
            .filter(|r| {
                matches!(
                    r.event,
                    SessionEvent::ChainHead {
                        reason: ChainHeadReason::Checkpoint,
                        ..
                    }
                )
            })
            .count();
        assert_eq!(
            checkpoint_count, 1,
            "elapsed-time path should emit exactly one Checkpoint head"
        );
    }

    /// Shutdown emission: emit_chain_head(SessionEnd) writes a
    /// signed terminal head. Mirrors the gateway's SIGTERM path.
    #[test]
    fn session_end_emit_writes_signed_terminal_head() {
        let (log, h, signer) = fresh_signed();
        log.append(&h, TrustLevel::User, user_msg("only-msg"))
            .unwrap();
        let seq = log
            .emit_chain_head(&h, ChainHeadReason::SessionEnd)
            .unwrap()
            .expect("signer present");

        let rows = log.get_since(&h, 0).unwrap();
        let last = rows.last().unwrap();
        assert_eq!(last.seq, seq);
        match &last.event {
            SessionEvent::ChainHead {
                reason,
                signing_pubkey: signing_key_id,
                ..
            } => {
                assert_eq!(*reason, ChainHeadReason::SessionEnd);
                assert_eq!(signing_key_id.0, signer.key_id_hex());
            }
            other => panic!("expected ChainHead, got {other:?}"),
        }

        let sig = log.verify_signatures(&h).unwrap();
        assert_eq!(sig.unsigned_tail_len, 0);
        assert!(sig.first_invalid.is_none());
    }

    /// A row inside a signed range whose payload this binary cannot
    /// deserialize is schema drift, not a bad signature. The verifier
    /// resolves `current_chain_hash` and `prev_chain_hash` from the
    /// stored `hash` column, which rides on raw bytes and is
    /// independent of whether the payload parses, so an older binary
    /// reading a newer row reports drift and leaves the signature
    /// verdict alone.
    ///
    /// Observed on a real log: session D0AQ1PPAGEP, seq 21, verified
    /// with an older binary on PATH, failed as
    /// `SignatureInvalid` with an empty stored hash because the
    /// drifted row had been dropped from the list the hash lookup
    /// searched.
    #[test]
    fn drift_row_inside_a_signed_range_is_drift_not_invalid_signature() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("drift-sig.db");
        let signer = std::sync::Arc::new(AuditSigningKey::generate());
        let log = SqliteSessionLog::open_with_signer(&db, signer.clone()).unwrap();
        let h = log.handle_for(SessionId::new("drift-sig-sess"));

        log.append(&h, TrustLevel::User, user_msg("one")).unwrap();
        log.append(&h, TrustLevel::User, user_msg("two")).unwrap();
        let head_seq = log
            .emit_chain_head(&h, ChainHeadReason::SessionEnd)
            .unwrap()
            .expect("signer present");

        // Clean baseline: the head verifies before anything drifts.
        let before = log.verify_signatures(&h).unwrap();
        assert!(
            before.first_invalid.is_none(),
            "baseline must verify, got {:?}",
            before.first_invalid
        );
        assert!(before.signed_heads_count >= 1);

        // The seq the head claims a hash for.
        let covered = log
            .get_since(&h, 0)
            .unwrap()
            .into_iter()
            .find_map(|r| match r.event {
                SessionEvent::ChainHead {
                    sequence_range_end, ..
                } if r.seq == head_seq => Some(sequence_range_end),
                _ => None,
            })
            .expect("head row carries its covered range");

        // Make that row undeserializable without touching its hash,
        // which is what a newer writer's unknown variant looks like to
        // this binary.
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute(
            "UPDATE session_events SET payload = ?1
             WHERE session_id = 'drift-sig-sess' AND seq = ?2",
            rusqlite::params![
                r#"{"kind":"from_a_newer_binary","field":1}"#,
                covered as i64
            ],
        )
        .unwrap();
        drop(conn);

        let after = log.verify_signatures(&h).unwrap();
        assert!(
            after.schema_drift_records.iter().any(|d| d.seq == covered),
            "the unparseable row must be reported as drift, got {:?}",
            after.schema_drift_records
        );
        assert!(
            after.first_invalid.is_none(),
            "a drift row inside a signed range must not read as a bad \
             signature, got {:?}",
            after.first_invalid
        );
        assert_eq!(
            after.signed_heads_count, before.signed_heads_count,
            "the head still verifies; only the covered row drifted"
        );
    }

    /// Build_signed_message round-trip used by tampering tests:
    /// confirms the verifier's canonical layout matches signing.
    #[test]
    fn signed_message_layout_round_trip() {
        let key = AuditSigningKey::generate();
        let sig = key.sign_chain_head((10, 20), "deadbeef", "feedface", None);
        let msg = build_signed_message(
            (10, 20),
            "deadbeef",
            "feedface",
            CHAIN_HEAD_SCHEMA_VERSION,
            None,
        );
        use ed25519_dalek::Verifier;
        key.verifying_key().verify(&msg, &sig).unwrap();
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(bytes);
        let out = h.finalize();
        let mut s = String::with_capacity(out.len() * 2);
        for b in out.iter() {
            use std::fmt::Write;
            write!(&mut s, "{b:02x}").unwrap();
        }
        s
    }

    fn chain_hash(prev: &str, leaf: &str) -> String {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(prev.as_bytes());
        h.update(leaf.as_bytes());
        let out = h.finalize();
        let mut s = String::with_capacity(out.len() * 2);
        for b in out.iter() {
            use std::fmt::Write;
            write!(&mut s, "{b:02x}").unwrap();
        }
        s
    }

    /// Each signed head on a lane is recorded on the heads lane, with
    /// the head's number and chain hash.
    #[test]
    fn every_signed_head_is_recorded_on_the_heads_lane() {
        let tmp = tempfile::tempdir().unwrap();
        let signer = Arc::new(AuditSigningKey::generate());
        let audit = AuditLog::open_with_signer(&tmp.path().join("audit.db"), signer).unwrap();
        let log = audit.session_log();
        let h = log.handle_for(SessionId::new("lane-a"));
        log.append(&h, TrustLevel::User, user_msg("one")).unwrap();
        let head = log
            .emit_chain_head(&h, ChainHeadReason::Checkpoint)
            .unwrap()
            .expect("a signed head");

        let heads = log.handle_for(SessionId::new(crate::GATEWAY_HEADS_SESSION.to_string()));
        let recorded: Vec<(String, u64, String)> = log
            .get_since(&heads, 0)
            .unwrap()
            .into_iter()
            .filter_map(|r| match r.event {
                SessionEvent::LaneHeadRecorded {
                    lane,
                    head_seq,
                    head_hash,
                } => Some((lane, head_seq, head_hash.0)),
                _ => None,
            })
            .collect();
        let rows = log.get_since(&h, 0).unwrap();
        let stored = |seq: u64| {
            rows.iter()
                .find(|r| r.seq == seq)
                .map(|r| r.hash.0.clone())
                .unwrap()
        };
        // The SessionStart head at 1 and the checkpoint.
        assert_eq!(
            recorded,
            [
                ("lane-a".to_string(), 1, stored(1)),
                ("lane-a".to_string(), head, stored(head)),
            ]
        );
    }

    /// Rows cut from the end of a lane, its newest head among them,
    /// leave a shorter chain that verifies on its own. The heads lane
    /// still names the head, so the cut is a break at that head.
    #[test]
    fn a_lane_cut_at_its_end_with_its_heads_is_a_break() {
        let tmp = tempfile::tempdir().unwrap();
        let signer = Arc::new(AuditSigningKey::generate());
        let audit = AuditLog::open_with_signer(&tmp.path().join("audit.db"), signer).unwrap();
        let log = audit.session_log();
        let h = log.handle_for(SessionId::new("cut"));
        for n in 0..4 {
            log.append(&h, TrustLevel::User, user_msg(&format!("row {n}")))
                .unwrap();
        }
        let head = log
            .emit_chain_head(&h, ChainHeadReason::Checkpoint)
            .unwrap()
            .expect("a signed head");
        log.append(&h, TrustLevel::User, user_msg("after")).unwrap();
        let recorded_hash = log
            .get_since(&h, head)
            .unwrap()
            .first()
            .map(|r| r.hash.0.clone())
            .unwrap();
        match audit.verify_require_signed().unwrap() {
            VerifyResult::Ok { .. } => {}
            other => panic!("the whole log does not verify: {other:?}"),
        }

        // Cut the head and the row after it.
        log.raw_conn_for_test()
            .lock()
            .unwrap()
            .execute(
                "DELETE FROM session_events WHERE session_id = 'cut' AND seq >= ?1",
                params![head as i64],
            )
            .unwrap();
        // The lane alone still verifies.
        assert!(matches!(
            log.verify(&h).unwrap(),
            crate::session_log::SessionVerifyResult::Ok { .. }
        ));
        match audit.verify_require_signed().unwrap() {
            VerifyResult::Broken {
                session_id,
                seq,
                expected_hash,
                actual_hash,
                ..
            } => {
                assert_eq!(session_id.as_str(), "cut");
                assert_eq!(seq, head);
                assert_eq!(expected_hash, recorded_hash);
                assert_eq!(actual_hash, "");
            }
            other => panic!("a cut tail verified: {other:?}"),
        }
    }

    /// The check of one lane agrees with that of the whole log, through
    /// a cut, a redaction, a rewind and a prune of its first rows.
    #[test]
    fn one_lane_is_held_to_its_newest_recorded_head() {
        use crate::session_log::SessionVerifyResult;
        let (log, h, _signer) = fresh_signed();
        // A name that is the start of another lane's is not that lane.
        let other = log.handle_for(SessionId::new("sig-sess-2"));
        for n in 0..4 {
            for h in [&h, &other] {
                log.append(h, TrustLevel::User, user_msg(&format!("row {n}")))
                    .unwrap();
            }
        }
        let whole = |h| {
            matches!(
                log.verify_to_recorded_head(h).unwrap(),
                SessionVerifyResult::Ok { .. }
            )
        };
        log.redact(&h, 2, &user_msg("[removed]"), "op", "test")
            .unwrap();
        log.append(&h, TrustLevel::User, user_msg("later")).unwrap();
        assert!(whole(&h));
        log.rewind(&h, 1, "user_undo").unwrap();
        assert!(whole(&h));
        let head = log
            .emit_chain_head(&h, ChainHeadReason::Checkpoint)
            .unwrap()
            .unwrap();
        let delete = |lane: &str, op: &str, at: u64| {
            log.raw_conn_for_test()
                .lock()
                .unwrap()
                .execute(
                    &format!("DELETE FROM session_events WHERE session_id = ?1 AND seq {op} ?2"),
                    params![lane, at as i64],
                )
                .unwrap()
        };
        assert_eq!(delete("sig-sess", ">=", head), 1);
        match log.verify_to_recorded_head(&h).unwrap() {
            SessionVerifyResult::Broken {
                seq, actual_hash, ..
            } => assert_eq!((seq, actual_hash.as_str()), (head, "")),
            cut => panic!("a cut lane verified: {cut:?}"),
        }
        assert!(
            crate::legacy_compat::recorded_head_break(&log)
                .unwrap()
                .is_some()
        );
        assert!(whole(&other));
        // Its newest head was the one after its first row.
        delete("sig-sess-2", "<", 3);
        assert!(
            crate::legacy_compat::lane_recorded_head_break(
                &log.raw_conn_for_test().lock().unwrap(),
                "sig-sess-2"
            )
            .unwrap()
            .is_none()
        );
    }

    /// The lookup gives what a read of the whole heads lane from its end
    /// gives, for names that need escaping and for rows no append wrote.
    #[test]
    fn the_newest_recorded_head_is_found_by_lane() {
        use crate::legacy_compat::{lane_recorded_head_break, newest_recorded_head_sql};
        assert_eq!(crate::session_log::GATEWAY_HEADS_SESSION, "gateway-heads");
        let (log, _h, _signer) = fresh_signed();
        let names = [
            "a/t/1",
            "a/t/12",
            "",
            "5",
            "q\"uo\\te",
            "tab\t\u{1}\u{7f}",
            "\u{fc}\u{1f600}\u{2028}",
            "x\",\"lane\":\"a/t/1",
        ];
        for name in names.iter().chain(names.iter().rev()) {
            let h = log.handle_for(SessionId::new(name.to_string()));
            log.append(&h, TrustLevel::User, user_msg("row")).unwrap();
            log.emit_chain_head(&h, ChainHeadReason::Checkpoint)
                .unwrap();
        }
        let conn = log.raw_conn_for_test();
        let conn = conn.lock().unwrap();
        let field = |name: &str| format!("\"lane\":{}", serde_json::to_string(name).unwrap());
        let agrees = |name: &str| {
            let found = |sql: &str, params: &[&dyn rusqlite::ToSql]| -> Option<String> {
                use rusqlite::OptionalExtension;
                conn.query_row(sql, params, |r| r.get(0))
                    .optional()
                    .unwrap()
            };
            let scanned = found(
                "SELECT payload FROM session_events
                  WHERE session_id = 'gateway-heads' AND instr(payload, ?1) > 0
                  ORDER BY seq DESC LIMIT 1",
                &[&field(name)],
            );
            let looked_up = found(&newest_recorded_head_sql(), &[&name, &field(name)]);
            assert_eq!(looked_up, scanned, "{name:?}");
            looked_up
        };
        for name in names {
            assert!(agrees(name).is_some(), "{name:?}");
            assert!(lane_recorded_head_break(&conn, name).unwrap().is_none());
        }
        assert_eq!(agrees("a/t/none"), None);
        // Each was written as the index reads it.
        let other_forms: i64 = conn
            .query_row(
                &format!(
                    "SELECT count(*) FROM session_events WHERE {} AND {} = ''
                       AND instr(payload, '\"lane\":\"\"') = 0",
                    crate::legacy_compat::RECORDED_LANE_ROWS,
                    crate::legacy_compat::RECORDED_LANE_KEY,
                ),
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(other_forms, 0);

        let mut seq: i64 = conn
            .query_row(
                "SELECT max(seq) FROM session_events WHERE session_id = 'gateway-heads'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let mut put = |payload: &str| {
            seq += 1;
            conn.execute(
                "INSERT INTO session_events
                   (session_id, seq, ts, trust, payload, leaf_hash, prev_hash, hash)
                 VALUES ('gateway-heads', ?1, '', 'system', ?2, '', '', '')",
                params![seq, payload],
            )
            .unwrap();
        };
        let hash = "0".repeat(64);
        // Spaced, with another field between, and out of order.
        for (n, payload) in [
            format!(r#"{{"kind":"lane_head_recorded","lane":"a/t/1", "head_seq":90,"head_hash":"{hash}"}}"#),
            format!(r#"{{"kind":"lane_head_recorded","lane":"a/t/1","x":1,"head_seq":91,"head_hash":"{hash}"}}"#),
            format!(r#"{{"lane":"a/t/1","kind":"lane_head_recorded","head_seq":92,"head_hash":"{hash}"}}"#),
        ]
        .iter()
        .enumerate()
        {
            put(payload);
            assert_eq!(agrees("a/t/1").as_deref(), Some(payload.as_str()));
            let cut = lane_recorded_head_break(&conn, "a/t/1").unwrap().unwrap();
            assert_eq!(cut.head_seq, 90 + n as u64);
        }
        // Cut short, and naming two lanes: neither is a head, and
        // neither is passed over.
        for payload in [
            r#"{"kind":"lane_head_recorded","lane":"a/t/12","head_s"#.to_string(),
            format!(
                r#"{{"kind":"lane_head_recorded","lane":"5","lane":"a/t/12","head_seq":0,"head_hash":"{hash}"}}"#
            ),
        ] {
            put(&payload);
            assert_eq!(agrees("a/t/12").as_deref(), Some(payload.as_str()));
            assert!(lane_recorded_head_break(&conn, "a/t/12").is_err());
        }
        assert!(lane_recorded_head_break(&conn, "").unwrap().is_none());
    }

    /// The lookup goes to the lane's entries by index, in both halves,
    /// and sorts and scans no rows of the log.
    #[test]
    fn the_newest_recorded_head_is_read_by_index() {
        let (log, _h, _signer) = fresh_signed();
        let conn = log.raw_conn_for_test();
        let conn = conn.lock().unwrap();
        let plan: Vec<String> = conn
            .prepare(&format!(
                "EXPLAIN QUERY PLAN {}",
                crate::legacy_compat::newest_recorded_head_sql()
            ))
            .unwrap()
            .query_map(params!["a/t/1", "x"], |r| r.get(3))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        let reads: Vec<&String> = plan
            .iter()
            .filter(|step| step.contains("session_events"))
            .collect();
        assert_eq!(reads.len(), 2, "{plan:?}");
        for step in reads {
            assert!(
                step.starts_with("SEARCH session_events")
                    && step.contains("idx_session_events_recorded_lane (<expr>=?"),
                "{plan:?}"
            );
        }
    }

    /// A log written before the index was: it opens, with rows of any
    /// form on the heads lane, keeps every byte of its rows, and is
    /// checked as it was.
    #[test]
    fn a_log_without_the_lane_index_opens_and_verifies() {
        use crate::session_log::SessionVerifyResult;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.db");
        let signer = Arc::new(AuditSigningKey::generate());
        let rows = || -> Vec<(String, i64, String, String)> {
            rusqlite::Connection::open(&path)
                .unwrap()
                .prepare("SELECT session_id, seq, payload, hash FROM session_events ORDER BY id")
                .unwrap()
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap()
        };
        let change = |sql: &str| {
            rusqlite::Connection::open(&path)
                .unwrap()
                .execute_batch(sql)
                .unwrap()
        };
        let head = {
            let log = SqliteSessionLog::open_with_signer(&path, signer.clone()).unwrap();
            for lane in ["a/t/1", "a/t/2"] {
                let h = log.handle_for(SessionId::new(lane));
                for n in 0..3 {
                    log.append(&h, TrustLevel::User, user_msg(&format!("row {n}")))
                        .unwrap();
                }
                log.emit_chain_head(&h, ChainHeadReason::Checkpoint)
                    .unwrap();
            }
            log.last_index(&log.handle_for(SessionId::new("a/t/1")))
                .unwrap()
                .unwrap()
        };
        change("DROP INDEX idx_session_events_recorded_lane");
        let before = rows();

        let log = SqliteSessionLog::open_with_signer(&path, signer.clone()).unwrap();
        assert_eq!(rows(), before);
        let lane = |log: &SqliteSessionLog, name: &str| {
            log.verify_to_recorded_head(&log.handle_for(SessionId::new(name)))
                .unwrap()
        };
        for name in ["a/t/1", "a/t/2", "gateway-heads"] {
            assert!(
                matches!(lane(&log, name), SessionVerifyResult::Ok { .. }),
                "{name}"
            );
        }
        drop(log);

        change(&format!(
            "DROP INDEX idx_session_events_recorded_lane;
             DELETE FROM session_events WHERE session_id = 'a/t/1' AND seq = {head};
             INSERT INTO session_events
               (session_id, seq, ts, trust, payload, leaf_hash, prev_hash, hash)
             VALUES ('gateway-heads', 900, '', 'system', '\"lane\":{{not json', '', '', '')"
        ));
        let log = SqliteSessionLog::open_with_signer(&path, signer).unwrap();
        assert!(matches!(
            lane(&log, "a/t/1"),
            SessionVerifyResult::Broken { seq, .. } if seq == head
        ));
        assert!(matches!(
            lane(&log, "a/t/2"),
            SessionVerifyResult::Ok { .. }
        ));
    }

    /// Each restricting row is followed by one head over it, recorded
    /// on the heads lane, and no other row gets one of its own.
    #[test]
    fn a_restricting_row_is_written_under_a_head() {
        let (log, h, _signer) = fresh_signed();
        let label = SessionEvent::ReadSensitivityObserved {
            sensitivity: "workspace".into(),
            tool: "read_file".into(),
        };
        log.append(&h, TrustLevel::User, user_msg("one")).unwrap();
        let at = log.append(&h, TrustLevel::System, label.clone()).unwrap();
        log.append(&h, TrustLevel::User, user_msg("two")).unwrap();
        // The first row of a session opens it under one head, not two.
        let first = log.handle_for(SessionId::new("opens-restricted"));
        log.append(&first, TrustLevel::System, label).unwrap();

        let ranges = |h| -> Vec<(ChainHeadReason, u64, u64)> {
            head_rows(&log, h)
                .into_iter()
                .filter_map(|e| match e {
                    SessionEvent::ChainHead {
                        reason,
                        sequence_range_start,
                        sequence_range_end,
                        ..
                    } => Some((reason, sequence_range_start, sequence_range_end)),
                    _ => None,
                })
                .collect()
        };
        assert_eq!(at, 2);
        assert_eq!(
            ranges(&h),
            [
                (ChainHeadReason::SessionStart, 0, 0),
                (ChainHeadReason::Checkpoint, 2, 2),
            ]
        );
        assert_eq!(ranges(&first), [(ChainHeadReason::SessionStart, 0, 0)]);
        for h in [&h, &first] {
            assert!(matches!(
                log.verify_to_recorded_head(h).unwrap(),
                crate::session_log::SessionVerifyResult::Ok { .. }
            ));
            let signatures = log.verify_signatures(h).unwrap();
            assert_eq!(signatures.first_invalid, None);
        }
    }

    /// The row and its head are one write: where the head cannot be
    /// recorded, the row is not on the lane either.
    #[test]
    fn a_restricting_row_whose_head_fails_is_not_written() {
        let (log, h, _signer) = fresh_signed();
        log.append(&h, TrustLevel::User, user_msg("one")).unwrap();
        let before = log.last_index(&h).unwrap();
        let refuse = |sql: &str| {
            log.raw_conn_for_test()
                .lock()
                .unwrap()
                .execute_batch(sql)
                .unwrap()
        };
        refuse(
            "CREATE TRIGGER no_heads BEFORE INSERT ON session_events
             WHEN NEW.session_id = 'gateway-heads'
             BEGIN SELECT RAISE(ABORT, 'refused'); END;",
        );
        let entered = SessionEvent::PhaseEntered {
            skill_id: "s".into(),
            phase_name: "p".into(),
            denied: Default::default(),
        };
        log.append(&h, TrustLevel::System, entered.clone())
            .unwrap_err();
        assert_eq!(log.last_index(&h).unwrap(), before);
        refuse("DROP TRIGGER no_heads;");
        log.append(&h, TrustLevel::System, entered).unwrap();
    }

    /// A redaction rewrites hashes under heads the heads lane recorded,
    /// and a rewind deletes one. Each writes a head in the same
    /// transaction, recorded in turn, so the log still verifies.
    #[test]
    fn a_redaction_and_a_rewind_leave_the_recorded_heads_whole() {
        let tmp = tempfile::tempdir().unwrap();
        let signer = Arc::new(AuditSigningKey::generate());
        let audit = AuditLog::open_with_signer(&tmp.path().join("audit.db"), signer).unwrap();
        let log = audit.session_log();
        let h = log.handle_for(SessionId::new("kept"));
        for n in 0..4 {
            log.append(&h, TrustLevel::User, user_msg(&format!("row {n}")))
                .unwrap();
        }
        log.emit_chain_head(&h, ChainHeadReason::Checkpoint)
            .unwrap()
            .expect("a signed head");
        log.append(&h, TrustLevel::User, user_msg("later")).unwrap();
        log.emit_chain_head(&h, ChainHeadReason::Checkpoint)
            .unwrap()
            .expect("a signed head");

        log.redact(&h, 2, &user_msg("[removed]"), "op", "test")
            .unwrap();
        match audit.verify_require_signed().unwrap() {
            VerifyResult::Ok { .. } => {}
            other => panic!("a redacted log does not verify: {other:?}"),
        }

        let r = log.handle_for(SessionId::new("rewound"));
        for n in 0..4 {
            log.append(&r, TrustLevel::User, user_msg(&format!("row {n}")))
                .unwrap();
        }
        log.emit_chain_head(&r, ChainHeadReason::Checkpoint)
            .unwrap()
            .expect("a signed head");
        log.append(&r, TrustLevel::User, user_msg("later")).unwrap();
        // The newest head and the row after it go.
        log.rewind(&r, 2, "user_undo").unwrap();
        match audit.verify_require_signed().unwrap() {
            VerifyResult::Ok { .. } => {}
            other => panic!("a rewound log does not verify: {other:?}"),
        }
    }

    /// A rewind that reaches a redaction's head stops after it: the
    /// head, and the waiver it gives the heads before it, stay, and the
    /// log still verifies.
    #[test]
    fn a_rewind_keeps_a_redactions_head() {
        let tmp = tempfile::tempdir().unwrap();
        let signer = Arc::new(AuditSigningKey::generate());
        let audit = AuditLog::open_with_signer(&tmp.path().join("audit.db"), signer).unwrap();
        let log = audit.session_log();
        let h = log.handle_for(SessionId::new("kept"));
        for n in 0..4 {
            log.append(&h, TrustLevel::User, user_msg(&format!("row {n}")))
                .unwrap();
        }
        log.emit_chain_head(&h, ChainHeadReason::Checkpoint)
            .unwrap()
            .expect("a signed head");
        log.append(&h, TrustLevel::User, user_msg("later")).unwrap();
        let redaction_head = log
            .redact(&h, 2, &user_msg("[removed]"), "op", "test")
            .unwrap();
        log.append(&h, TrustLevel::User, user_msg("after")).unwrap();

        // Asked for five, it takes only the row after the head.
        assert_eq!(log.rewind(&h, 5, "user_undo").unwrap(), 1);
        assert!(
            log.get_since(&h, 0)
                .unwrap()
                .iter()
                .any(|r| r.seq == redaction_head)
        );
        match audit.verify_require_signed().unwrap() {
            VerifyResult::Ok { .. } => {}
            other => panic!("a rewound redacted log does not verify: {other:?}"),
        }
        // Nothing past the head left to take.
        let last = log.last_index(&h).unwrap().unwrap();
        let _ = log.rewind(&h, 1, "user_undo").unwrap();
        assert!(
            log.get_since(&h, 0)
                .unwrap()
                .iter()
                .any(|r| r.seq == redaction_head)
        );
        assert!(log.last_index(&h).unwrap().unwrap() >= last);
    }

    /// A recorded head numbered below a lane's first row went with the
    /// rows pruned from its front, and is not held against the lane. A
    /// recorded head inside the lane's range that is gone is.
    #[test]
    fn a_head_pruned_from_the_front_is_not_held_against_its_lane() {
        let tmp = tempfile::tempdir().unwrap();
        let signer = Arc::new(AuditSigningKey::generate());
        let audit = AuditLog::open_with_signer(&tmp.path().join("audit.db"), signer).unwrap();
        let log = audit.session_log();
        let h = log.handle_for(SessionId::new("pruned"));
        // 0, its SessionStart head at 1, then 2..=5.
        for n in 0..5 {
            log.append(&h, TrustLevel::User, user_msg(&format!("row {n}")))
                .unwrap();
        }
        let delete_below = |seq: i64| {
            log.raw_conn_for_test()
                .lock()
                .unwrap()
                .execute(
                    "DELETE FROM session_events WHERE session_id = 'pruned' AND seq < ?1",
                    params![seq],
                )
                .unwrap();
        };
        delete_below(3);
        assert_eq!(
            crate::legacy_compat::recorded_head_break(&log).unwrap(),
            None
        );

        // Rows 1..=5 again, the head among them, then the head cut on
        // its own from inside the range.
        let h2 = log.handle_for(SessionId::new("holed"));
        for n in 0..5 {
            log.append(&h2, TrustLevel::User, user_msg(&format!("row {n}")))
                .unwrap();
        }
        log.raw_conn_for_test()
            .lock()
            .unwrap()
            .execute(
                "DELETE FROM session_events WHERE session_id = 'holed' AND seq = 1",
                [],
            )
            .unwrap();
        let cut = crate::legacy_compat::recorded_head_break(&log)
            .unwrap()
            .expect("a break");
        assert_eq!((cut.lane.as_str(), cut.head_seq), ("holed", 1));
    }
}

use crate::{
    CrossCheckStatus, DenialSource, HashHex, SessionEvent, SessionId, SessionLog, SqliteSessionLog,
    TrustLevel, cross_check_subagent_session,
};

/// One value of every `SessionEvent` variant.
///
/// The list used to be read out of `session_log.rs` with
/// `include_str!`, which made the test pass or fail on the text of a
/// source file: a rename that kept the wire tag broke it, and a
/// variant declared in a shape the parser did not expect went
/// unchecked. These are real values, so what the tests below read is
/// what serde and the shipped functions actually produce.
///
/// Kept in step with the enum by [`variant_name`] below, whose match
/// the compiler requires to be exhaustive, and by
/// [`SESSION_EVENT_VARIANTS`].
fn every_session_event() -> Vec<SessionEvent> {
    vec![
        SessionEvent::ChildOpened {
            agent_id: String::new(),
            step: None,
            tools: Vec::new(),
            servers: None,
            key_source: None,
            model: None,
            refused: None,
        },
        SessionEvent::UserMessage {
            content: String::new(),
            inbound_id: None,
            adapter_id: None,
            sender_id: None,
        },
        SessionEvent::AssistantMessage {
            content: String::new(),
            agent_id: String::new(),
        },
        SessionEvent::AssistantToolCalls {
            calls: Vec::new(),
            agent_id: String::new(),
            adapter_id: None,
            sender_id: None,
            text: None,
            reasoning: None,
            step: None,
        },
        SessionEvent::ToolResult {
            call_id: String::new(),
            tool_name: String::new(),
            output: String::new(),
            success: false,
            agent_id: String::new(),
            adapter_id: None,
            sender_id: None,
            sandbox: None,
            allowed_by: None,
        },
        SessionEvent::HttpRequest {
            method: String::new(),
            host: String::new(),
            path: String::new(),
            status: 0,
            credential: None,
            truncated: false,
            agent_id: String::new(),
        },
        SessionEvent::LlmRequest {
            provider: String::new(),
            model: String::new(),
            request_id: String::new(),
            tools_hash: HashHex(String::new()),
            tools_hash_version: ToolsHashVersion::V1,
            messages_hash: HashHex(String::new()),
            agent_id: String::new(),
            credential_id: None,
            sender_id: None,
            request_bytes: None,
            purpose: Default::default(),
            step: None,
        },
        SessionEvent::LlmResponse {
            request_id: String::new(),
            finish_reason: String::new(),
            stop_reason: None,
            stop_reason_raw: None,
            input_tokens: 0,
            output_tokens: 0,
            cache_creation_input_tokens: 0,
            cache_read_input_tokens: 0,
            latency_ms: 0,
            agent_id: String::new(),
            credential_id: None,
            input_cost_usd_micros: None,
            output_cost_usd_micros: None,
            total_cost_usd_micros: None,
            sender_id: None,
            step: None,
            reported: None,
            estimated_cost_usd_micros: None,
            billed: None,
        },
        SessionEvent::BudgetExceeded {
            agent_id: String::new(),
            credential_id: None,
            window_spend_usd_micros: 0,
            ceiling_usd_micros: 0,
            window: String::new(),
            action: BudgetAction::Alerted,
            tool: None,
            model_time: None,
            tokens: None,
            uncounted: None,
        },
        SessionEvent::PermissionDenied {
            tool: String::new(),
            action_key: String::new(),
            denial_source: DenialSource::Tier,
            tier: None,
            agent_id: String::new(),
            trigger: None,
            denied_via: None,
            denial_reason: None,
            adapter_id: None,
            sender_id: None,
            exec_location: None,
            denied_by: None,
            denier_display: None,
            call_id: None,
        },
        SessionEvent::PermissionApproved {
            action_key: String::new(),
            agent_id: String::new(),
            approved_by: String::new(),
            scope: ApprovalScopeKind::Persisted,
            session_id: None,
            approved_via: None,
            adapter_id: None,
            sender_id: None,
            tier: None,
            expires_at: None,
            exec_location: None,
            approver_display: None,
            channel: None,
            call_id: None,
            grant_id: None,
        },
        SessionEvent::PermissionRevoked {
            action_key: String::new(),
            agent_id: String::new(),
            revoked_by: String::new(),
            tier: None,
            expires_at: None,
            channel: None,
        },
        SessionEvent::PermissionApprovalRefused {
            request_id: String::new(),
            action_key: None,
            caller: String::new(),
            reason: ApprovalRefusalReason::UnauthorizedActor,
            adapter_id: None,
            actor_id: None,
            channel: None,
        },
        SessionEvent::BinaryInstalled {
            from_version: String::new(),
            to_version: String::new(),
            binary_sha256: String::new(),
            target: String::new(),
            verifying_key: None,
            rollback: false,
        },
        SessionEvent::UpdateRefused {
            invocation: String::new(),
            reason: String::new(),
        },
        SessionEvent::ExecLocationDisagreement {
            verified_session_id: String::new(),
            approval_seq: 0,
            result_seq: 0,
            told: crate::session_log::ExecLocation {
                mode: crate::session_log::SandboxModeLabel::ExecOnly,
                text: String::new(),
            },
            ran: crate::session_log::SandboxProvenance {
                mode: crate::session_log::SandboxModeLabel::Off,
                runtime: crate::session_log::SandboxRuntimeLabel::Host,
                container_id: None,
                limits: None,
                timed_out: false,
                reached: false,
                asserted: false,
                sanitizer_report: None,
            },
            agent_id: String::new(),
            adapter_id: None,
            sender_id: None,
        },
        SessionEvent::PermissionRenewed {
            action_key: String::new(),
            agent_id: String::new(),
            approved_by: String::new(),
            previous_expires_at: Timestamp::now(),
            expires_at: Timestamp::now(),
            approved_via: None,
            adapter_id: None,
            sender_id: None,
            channel: None,
            grant_id: None,
        },
        SessionEvent::PermissionGrantExpired {
            action_key: String::new(),
            agent_id: String::new(),
            tool: None,
            tier: None,
            expired_at: Timestamp::now(),
            detected_by: GrantExpiryDetection::ToolCall,
            adapter_id: None,
            sender_id: None,
            channel: None,
        },
        SessionEvent::PermissionGrantPruned {
            action_key: String::new(),
            agent_id: String::new(),
            expires_at: Timestamp::now(),
            channel: None,
        },
        SessionEvent::SubagentSessionBound {
            agent_id: String::new(),
            parent_session_id: String::new(),
            depth: 0,
            max_permission_tier: String::new(),
            tools_granted: Vec::new(),
            offered_tools: Vec::new(),
        },
        SessionEvent::SessionScopedApprovalsCleared {
            session_id: String::new(),
            count: 0,
            reason: String::new(),
        },
        SessionEvent::PhaseEntered {
            skill_id: String::new(),
            phase_name: String::new(),
            denied: PhaseDenyContent::default(),
        },
        SessionEvent::PhaseExited {
            skill_id: String::new(),
            phase_name: String::new(),
            reason: PhaseExitReason::PhaseChange,
        },
        SessionEvent::SkillPermissionDenied {
            axis: String::new(),
            requested: String::new(),
            agent_id: String::new(),
            trigger: None,
            denied_reason: SkillDeniedReason::Profile,
            method: None,
            host: None,
            call_id: None,
        },
        SessionEvent::PerspectiveSkipped {
            run_id: String::new(),
            topic: String::new(),
            reason: String::new(),
        },
        SessionEvent::PerspectiveExpansion {
            run_id: String::new(),
            topic: String::new(),
            perspectives: Vec::new(),
            expansion_id: String::new(),
            dropped_for_collision: Vec::new(),
        },
        SessionEvent::HttpFetch {
            source: String::new(),
            host: String::new(),
            url: String::new(),
            outcome: HttpFetchOutcome::Success,
            http_status_code: None,
            bytes: 0,
            run_id: None,
            expansion_id: None,
            agent_id: None,
            skill_name: None,
        },
        SessionEvent::CandidateScored {
            run_id: String::new(),
            candidate_id: 0,
            keyword_match_score: 0,
            matched_keywords: Vec::new(),
            expansion_id: None,
        },
        SessionEvent::CandidateLlmScored {
            run_id: String::new(),
            candidate_id: 0,
            llm_relevance_score: 0,
            matched_keyword: String::new(),
            why_surfaced: String::new(),
        },
        SessionEvent::CandidateKept {
            run_id: String::new(),
            candidate_id: 0,
            via: String::new(),
        },
        SessionEvent::CandidateSkipped {
            run_id: String::new(),
            url_hash: HashHex(String::new()),
            source: String::new(),
            reason: String::new(),
        },
        SessionEvent::ThemeNamed {
            run_id: String::new(),
            theme_id: 0,
            name: String::new(),
            member_count: 0,
        },
        SessionEvent::InterestsEdited {
            before_hash: HashHex(String::new()),
            after_hash: HashHex(String::new()),
        },
        SessionEvent::Compaction {
            spans: Vec::new(),
            extracts: serde_json::Value::Null,
            via_model: false,
            agent_id: String::new(),
            provider: None,
            model: None,
        },
        SessionEvent::ExternalToolOutput {
            tool: String::new(),
            run_id: String::new(),
            item_count: 0,
            items: serde_json::Value::Null,
            ruleset_sha: None,
            agent_id: String::new(),
        },
        SessionEvent::Attestation {
            chain_head_seq: 0,
            chain_head_hash: HashHex(String::new()),
            signature: HexBytes(String::new()),
            signer_pubkey: HashHex(String::new()),
            version: 1,
            pq_alg: None,
            pq_signature: None,
            pq_signer_key_id: None,
        },
        SessionEvent::ChainHead {
            reason: ChainHeadReason::SessionStart,
            sequence_range_start: 0,
            sequence_range_end: 0,
            prev_chain_hash: HashHex(String::new()),
            current_chain_hash: HashHex(String::new()),
            signature: HexBytes(String::new()),
            signing_pubkey: HashHex(String::new()),
            schema_version: 0,
            superseded_chain_hash: None,
            superseded_signature: None,
            redaction: None,
            build: None,
        },
        SessionEvent::SystemPromptSet {
            content: String::new(),
            agent_id: String::new(),
        },
        SessionEvent::Rewind {
            old_last_seq: 0,
            deleted_count: 0,
            reason: String::new(),
        },
        SessionEvent::SubagentSpawned {
            child_session_id: String::new(),
            child_agent_id: String::new(),
            tools_granted: Vec::new(),
            max_permission_tier: None,
        },
        SessionEvent::SubagentResult {
            child_session_id: String::new(),
            output: String::new(),
            status: SubagentStatus::Ok,
        },
        SessionEvent::DeliveryConfirmed {
            target: String::new(),
            message_id: String::new(),
            adapter_id: None,
        },
        SessionEvent::DeliveryFailed {
            target: String::new(),
            error: String::new(),
            adapter_id: None,
        },
        SessionEvent::AuditLegacy {
            actor_kind: ActorKind::User,
            actor_id: String::new(),
            action: String::new(),
            target: String::new(),
            channel: None,
            detail: serde_json::Value::Null,
        },
        SessionEvent::HookRegistered {
            hook_id: String::new(),
            hook_type: HookKind::Observe,
            signature_status: HookSignatureStatus::Registered,
        },
        SessionEvent::HookDispatched {
            hook_id: String::new(),
            tool_name: String::new(),
            agent_id: String::new(),
            decision: HookDecision::Allow,
            adapter_id: None,
            sender_id: None,
            call_id: None,
        },
        SessionEvent::EgressHookDispatched {
            hook_id: String::new(),
            tool_name: String::new(),
            agent_id: String::new(),
            decision: EgressDecision::Allow,
            adapter_id: None,
            sender_id: None,
            call_id: None,
        },
        SessionEvent::ToolOutputRedacted {
            call_id: String::new(),
            hook_id: String::new(),
            reason: String::new(),
            original_sha256: HashHex(String::new()),
            original_size: 0,
            redacted_sha256: HashHex(String::new()),
            redacted_size: 0,
            agent_id: String::new(),
            adapter_id: None,
            sender_id: None,
        },
        SessionEvent::MemoryEntryWritten {
            entry_id: String::new(),
            channel: String::new(),
            adapter_id: String::new(),
            sender_id: String::new(),
            agent_id: String::new(),
            origin_session_id: String::new(),
        },
        SessionEvent::ImportedChatRead {
            source_id: String::new(),
            source_account: None,
            conversation_uuid: String::new(),
            message_count: 0,
            agent_id: String::new(),
            adapter_id: None,
            sender_id: None,
        },
        SessionEvent::ImportedChatSearched {
            source_id: None,
            outcome: ImportedSearchOutcome::Hits,
            match_count: 0,
            query_digest: None,
            agent_id: String::new(),
            adapter_id: None,
            sender_id: None,
        },
        SessionEvent::ImportStarted {
            source_id: String::new(),
            provider: String::new(),
            source_account: String::new(),
            archive_sha256: String::new(),
            actor: String::new(),
        },
        SessionEvent::ImportCompleted {
            source_id: String::new(),
            provider: String::new(),
            source_account: String::new(),
            archive_sha256: String::new(),
            actor: String::new(),
            added: 0,
            updated: 0,
            unchanged: 0,
            unorderable: 0,
            skipped: 0,
        },
        SessionEvent::CrossChannelMemoryRead {
            from_channel: String::new(),
            to_channel: String::new(),
            entry_count: 0,
            agent_id: String::new(),
            adapter_id: None,
            sender_id: None,
        },
        SessionEvent::SandboxEgressVerdict {
            host: String::new(),
            port: 0,
            method: None,
            allowed: false,
            reason: None,
            mode: SandboxEgressModeLabel::None,
            sensitivity_basis: Vec::new(),
            escalated: false,
            agent_id: String::new(),
            channel: None,
            adapter_id: None,
            sender_id: None,
            mcp_server: None,
            call_id: None,
            session_id: None,
        },
        SessionEvent::SandboxEgressUnsupported {
            mode: SandboxEgressModeLabel::None,
            agent_id: String::new(),
            channel: None,
            adapter_id: None,
            sender_id: None,
        },
        SessionEvent::ExecRuntimeAtStart {
            mode: crate::SandboxModeLabel::Gvisor,
            runtime: Some("runsc".into()),
            available: false,
            reason: Some(String::new()),
            sidecar_runtime: Some("runc".into()),
        },
        SessionEvent::ExecRuntimeUnavailable {
            mode: crate::SandboxModeLabel::Gvisor,
            runtime: Some("runsc".into()),
            reason: String::new(),
            agent_id: String::new(),
            adapter_id: None,
            sender_id: None,
        },
        SessionEvent::HookCrashed {
            hook_id: String::new(),
            error: String::new(),
        },
        SessionEvent::McpEntryRefused {
            server_name: String::new(),
            reason: String::new(),
        },
        SessionEvent::McpEntryVerified {
            server_name: String::new(),
            signer: String::new(),
        },
        SessionEvent::McpServerSandboxed {
            server_name: String::new(),
            agent_id: String::new(),
            image: String::new(),
            image_id: None,
            image_digest: None,
            runtime: crate::session_log::SandboxRuntimeLabel::Docker,
            container_id: String::new(),
            egress_hosts: Vec::new(),
            mounts: Vec::new(),
            memory_bytes: 0,
            pids: 0,
            nano_cpus: 0,
            secrets_as_files: Vec::new(),
            secrets_in_env: Vec::new(),
            secrets_injected: Vec::new(),
            inject_host: None,
        },
        SessionEvent::McpServerUnsandboxed {
            server_name: String::new(),
            agent_id: String::new(),
            floor: None,
        },
        SessionEvent::McpServerExited {
            server_name: String::new(),
            agent_id: String::new(),
            container_id: String::new(),
            exit_code: None,
            stopped_by_proxy: false,
        },
        SessionEvent::McpServerRestart {
            server_name: String::new(),
            agent_id: String::new(),
            attempt: 0,
            cause: crate::session_log::McpServerRestartCause::Exited,
            detail: String::new(),
            delay_ms: 0,
            ran_for_ms: None,
        },
        SessionEvent::McpServerRestartAbandoned {
            server_name: String::new(),
            agent_id: String::new(),
            attempts: 0,
            last_cause: crate::session_log::McpServerRestartCause::StartFailed,
            last_detail: String::new(),
        },
        SessionEvent::McpCredentialRefetched {
            credential: String::new(),
        },
        SessionEvent::McpCredentialInjected {
            server_name: String::new(),
            agent_id: String::new(),
            credential: String::new(),
            host: String::new(),
            method: String::new(),
            path: String::new(),
            exchanged_for: None,
            call_id: None,
            session_id: None,
        },
        SessionEvent::McpInjectRefused {
            server_name: String::new(),
            agent_id: String::new(),
            host: String::new(),
            method: String::new(),
            path: String::new(),
            reason: crate::session_log::McpInjectRefusal::UnmappedPath,
            call_id: None,
            session_id: None,
        },
        SessionEvent::ProxyRequest {
            request_id: String::new(),
            token_id: String::new(),
            token_name: String::new(),
            upstream: String::new(),
            provider: String::new(),
            model: String::new(),
            shape: crate::session_log::ProxyShape::OpenaiChat,
            stream: false,
            request_sha256: HashHex(String::new()),
            request_bytes: 0,
            credential_id: None,
            archived: false,
            identity: None,
        },
        SessionEvent::ProxyResponse {
            request_id: String::new(),
            token_id: String::new(),
            status: 0,
            latency_ms: 0,
            input_tokens: None,
            output_tokens: None,
            cache_read_input_tokens: None,
            cache_creation_input_tokens: None,
            total_cost_usd_micros: None,
            billed: None,
            response_sha256: HashHex(String::new()),
            response_bytes: 0,
            complete: false,
            archived: false,
            identity: None,
        },
        SessionEvent::ProxyRefused {
            token_id: None,
            shape: None,
            model: None,
            reason: crate::session_log::ProxyRefusal::UnknownToken,
            identity: None,
        },
        SessionEvent::ProxyToolsListed {
            token_id: String::new(),
            agent_id: String::new(),
            mcp_session: String::new(),
            servers: Vec::new(),
            tools: Vec::new(),
            tools_sha256: HashHex(String::new()),
            archived: false,
            identity: None,
        },
        SessionEvent::ProxyToolCall {
            call_id: String::new(),
            token_id: String::new(),
            agent_id: String::new(),
            mcp_session: String::new(),
            tool: String::new(),
            success: false,
            latency_ms: 0,
            request_sha256: HashHex(String::new()),
            request_bytes: 0,
            response_sha256: HashHex(String::new()),
            response_bytes: 0,
            archived: false,
            identity: None,
        },
        SessionEvent::ProxyToolRepeated {
            call_id: String::new(),
            token_id: String::new(),
            agent_id: String::new(),
            mcp_session: String::new(),
            tool: String::new(),
            answered: false,
            request_sha256: HashHex(String::new()),
            request_bytes: 0,
            identity: None,
        },
        SessionEvent::ProxyToolRefused {
            token_id: String::new(),
            agent_id: None,
            mcp_session: None,
            tool: None,
            reason: crate::session_log::ProxyToolRefusal::NotGranted,
            identity: None,
        },
        SessionEvent::ProxyRunStarted {
            token_id: String::new(),
            image: String::new(),
            image_id: None,
            image_digest: None,
            runtime: crate::session_log::SandboxRuntimeLabel::Docker,
            container_id: String::new(),
            command: Vec::new(),
            mounts: Vec::new(),
            egress_hosts: Vec::new(),
            egress_ask: false,
            instructions: Vec::new(),
            instructions_signed: false,
            recorded: false,
            memory_bytes: 0,
            pids: 0,
            nano_cpus: 0,
        },
        SessionEvent::ProxyRunEnded {
            token_id: String::new(),
            container_id: String::new(),
            exit_code: None,
            stopped: false,
            duration_ms: 0,
        },
        SessionEvent::ProxyTokenExchanged {
            token_id: String::new(),
            agent_id: String::new(),
            mcp_session: String::new(),
            server: String::new(),
            audience: String::new(),
            expires_at: wirken_time::Timestamp::UNIX_EPOCH,
            identity: crate::session_log::ProxyIdentity {
                issuer: String::new(),
                grant_set: None,
                jti: None,
                subject_hash: None,
                subject: None,
            },
        },
        SessionEvent::ProxyArchiveRedacted {
            sha256: HashHex(String::new()),
            operator: String::new(),
            reason: String::new(),
            session: None,
        },
        SessionEvent::LeakRefused {
            credential: String::new(),
            surface: crate::session_log::LeakSurface::ToolOutput,
            agent_id: String::new(),
            channel: None,
            adapter_id: None,
            sender_id: None,
            tool_name: None,
            server_name: None,
            skill_name: None,
        },
        SessionEvent::LlmRequestFailed {
            request_id: String::new(),
            error: String::new(),
            latency_ms: 0,
            agent_id: String::new(),
            credential_id: None,
            sender_id: None,
        },
        SessionEvent::AdapterConnect {
            adapter_id: String::new(),
            channel: String::new(),
            pubkey_fingerprint: String::new(),
        },
        SessionEvent::AdapterDisconnect {
            adapter_id: String::new(),
            channel: String::new(),
            pubkey_fingerprint: String::new(),
            reason: crate::session_log::AdapterDisconnectReason::Ended,
        },
        SessionEvent::AdapterRestart {
            adapter_id: String::new(),
            channel: String::new(),
            attempt: 0,
            cause: crate::session_log::AdapterRestartCause::ProcessExited,
            exit: String::new(),
            delay_ms: 0,
            connected_for_ms: None,
        },
        SessionEvent::AdapterRestartAbandoned {
            adapter_id: String::new(),
            channel: String::new(),
            attempts: 0,
            last_cause: crate::session_log::AdapterRestartCause::ProcessExited,
            last_exit: String::new(),
        },
        SessionEvent::AdapterUnconfined {
            adapter_id: String::new(),
            channel: String::new(),
            platform: String::new(),
            reason: String::new(),
        },
        SessionEvent::InboundSenderRefused {
            channel: String::new(),
            adapter_id: String::new(),
            sender_id: String::new(),
            conversation_id: String::new(),
            reason: crate::session_log::InboundRefusalReason::NotAllowed,
            suppressed: 0,
            suppressed_on_lane: 0,
        },
        SessionEvent::InboundSenderAdded {
            channel: String::new(),
            id: String::new(),
            group: false,
            label: String::new(),
            added_by: String::new(),
        },
        SessionEvent::InboundSenderRemoved {
            channel: String::new(),
            id: String::new(),
            group: false,
            removed_by: String::new(),
        },
        SessionEvent::ApproverAdded {
            adapter_id: String::new(),
            user_id: String::new(),
            display_name: String::new(),
            added_by: String::new(),
        },
        SessionEvent::ApproverRemoved {
            adapter_id: String::new(),
            user_id: String::new(),
            removed_by: String::new(),
        },
        SessionEvent::McpCredentialRefreshDiscarded {
            credential: String::new(),
            reason: String::new(),
        },
        SessionEvent::ApprovalChatSet {
            adapter_id: String::new(),
            previous_conversation_id: None,
            conversation_id: String::new(),
            set_by: String::new(),
            account_uuid: None,
            previous_account_uuid: None,
        },
        SessionEvent::OperatorCommand {
            command: String::new(),
            target: String::new(),
            detail: String::new(),
            run_by: String::new(),
        },
        SessionEvent::AuthorityReloaded {
            subject_kind: String::new(),
            subject: String::new(),
            change: String::new(),
            reloaded: Vec::new(),
        },
        SessionEvent::OperatorCommandRefused {
            command: String::new(),
            invocation: String::new(),
            reason: String::new(),
        },
        SessionEvent::SessionLivenessUnavailable {
            error: String::new(),
        },
        SessionEvent::AgentStopped {
            agent_id: String::new(),
            stopped_by: String::new(),
            grants_revoked: 0,
            session_grants_cleared: 0,
        },
        SessionEvent::AgentResumed {
            agent_id: String::new(),
            resumed_by: String::new(),
        },
        SessionEvent::CredentialDestinationRefused {
            credential: String::new(),
            destination_kind: String::new(),
            destination: String::new(),
            named_by: String::new(),
        },
        SessionEvent::CredentialDestinationGranted {
            credential: String::new(),
            destination_kind: String::new(),
            destination: String::new(),
            granted_by: String::new(),
        },
        SessionEvent::CredentialDestinationRevoked {
            credential: String::new(),
            destination_kind: String::new(),
            destination: String::new(),
            revoked_by: String::new(),
        },
        SessionEvent::CredentialHandedOut {
            credential: String::new(),
            destination_kind: String::new(),
            destination: String::new(),
        },
        SessionEvent::VaultMigrated {
            rows: 0,
            from_format: 1,
            to_format: 2,
            backup: String::new(),
        },
        SessionEvent::ReadSensitivityObserved {
            sensitivity: String::new(),
            tool: String::new(),
        },
        SessionEvent::ReadSensitivityExempted {
            exempted: Vec::new(),
            still_escalated: false,
        },
        SessionEvent::LaneHeadRecorded {
            lane: String::new(),
            head_seq: 0,
            head_hash: HashHex(String::new()),
        },
        SessionEvent::ObservationSources {
            sources: Vec::new(),
        },
        SessionEvent::ProxyRunTerminalChunk {
            token_id: String::new(),
            index: 0,
            sha256: HashHex(String::new()),
            bytes: 0,
            redactions: 0,
        },
        SessionEvent::WorkspaceChanged {
            agent_id: String::new(),
            tool: String::new(),
            changes: Vec::new(),
            excluded: Vec::new(),
            unobserved: Vec::new(),
        },
        SessionEvent::WorkspaceUnobserved {
            agent_id: String::new(),
            tool: String::new(),
            reason: String::new(),
        },
        SessionEvent::WorkspaceRestored {
            agent_id: String::new(),
            scope: String::new(),
            to_seq: None,
            restored: Vec::new(),
            conflicts: Vec::new(),
            unavailable: Vec::new(),
            forced: false,
            run_by: String::new(),
        },
        SessionEvent::SandboxEgressUnasked {
            refused: Default::default(),
            agent_id: String::new(),
            channel: None,
            adapter_id: None,
            sender_id: None,
            mcp_server: None,
        },
        SessionEvent::ProxyRunRecordingArchived {
            token_id: String::new(),
            archived: Vec::new(),
            failed: 0,
        },
        SessionEvent::ExecCredentialInjected {
            agent_id: String::new(),
            credential: String::new(),
            host: String::new(),
            method: String::new(),
            path: String::new(),
        },
        SessionEvent::ExecInjectRefused {
            agent_id: String::new(),
            credential: String::new(),
            host: String::new(),
            method: String::new(),
            path: String::new(),
            reason: crate::McpInjectRefusal::Malformed,
        },
        SessionEvent::McpCallRefused {
            server_name: String::new(),
            agent_id: String::new(),
            tool: String::new(),
            reason: crate::McpCallRefusal::ServerBusy,
            waited_ms: 0,
            call_id: None,
            session_id: None,
        },
    ]
}

/// The Rust variant name, from an exhaustive match.
///
/// This is the tripwire. A variant added to `SessionEvent` stops this
/// file compiling until someone writes an arm, and the count assert
/// then fails until they add a value to [`every_session_event`].
fn variant_name(event: &SessionEvent) -> &'static str {
    match event {
        SessionEvent::UserMessage { .. } => "UserMessage",
        SessionEvent::AssistantMessage { .. } => "AssistantMessage",
        SessionEvent::AssistantToolCalls { .. } => "AssistantToolCalls",
        SessionEvent::ToolResult { .. } => "ToolResult",
        SessionEvent::HttpRequest { .. } => "HttpRequest",
        SessionEvent::LlmRequest { .. } => "LlmRequest",
        SessionEvent::LlmResponse { .. } => "LlmResponse",
        SessionEvent::BudgetExceeded { .. } => "BudgetExceeded",
        SessionEvent::PermissionDenied { .. } => "PermissionDenied",
        SessionEvent::PermissionApproved { .. } => "PermissionApproved",
        SessionEvent::PermissionRevoked { .. } => "PermissionRevoked",
        SessionEvent::PermissionApprovalRefused { .. } => "PermissionApprovalRefused",
        SessionEvent::ExecLocationDisagreement { .. } => "ExecLocationDisagreement",
        SessionEvent::BinaryInstalled { .. } => "BinaryInstalled",
        SessionEvent::UpdateRefused { .. } => "UpdateRefused",
        SessionEvent::PermissionRenewed { .. } => "PermissionRenewed",
        SessionEvent::PermissionGrantExpired { .. } => "PermissionGrantExpired",
        SessionEvent::PermissionGrantPruned { .. } => "PermissionGrantPruned",
        SessionEvent::SubagentSessionBound { .. } => "SubagentSessionBound",
        SessionEvent::SessionScopedApprovalsCleared { .. } => "SessionScopedApprovalsCleared",
        SessionEvent::PhaseEntered { .. } => "PhaseEntered",
        SessionEvent::PhaseExited { .. } => "PhaseExited",
        SessionEvent::SkillPermissionDenied { .. } => "SkillPermissionDenied",
        SessionEvent::PerspectiveSkipped { .. } => "PerspectiveSkipped",
        SessionEvent::PerspectiveExpansion { .. } => "PerspectiveExpansion",
        SessionEvent::HttpFetch { .. } => "HttpFetch",
        SessionEvent::CandidateScored { .. } => "CandidateScored",
        SessionEvent::CandidateLlmScored { .. } => "CandidateLlmScored",
        SessionEvent::CandidateKept { .. } => "CandidateKept",
        SessionEvent::CandidateSkipped { .. } => "CandidateSkipped",
        SessionEvent::ThemeNamed { .. } => "ThemeNamed",
        SessionEvent::InterestsEdited { .. } => "InterestsEdited",
        SessionEvent::Compaction { .. } => "Compaction",
        SessionEvent::ExternalToolOutput { .. } => "ExternalToolOutput",
        SessionEvent::Attestation { .. } => "Attestation",
        SessionEvent::ChainHead { .. } => "ChainHead",
        SessionEvent::LaneHeadRecorded { .. } => "LaneHeadRecorded",
        SessionEvent::ExecInjectRefused { .. } => "ExecInjectRefused",
        SessionEvent::ExecCredentialInjected { .. } => "ExecCredentialInjected",
        SessionEvent::ProxyRunRecordingArchived { .. } => "ProxyRunRecordingArchived",
        SessionEvent::SandboxEgressUnasked { .. } => "SandboxEgressUnasked",
        SessionEvent::ObservationSources { .. } => "ObservationSources",
        SessionEvent::ProxyRunTerminalChunk { .. } => "ProxyRunTerminalChunk",
        SessionEvent::WorkspaceChanged { .. } => "WorkspaceChanged",
        SessionEvent::WorkspaceUnobserved { .. } => "WorkspaceUnobserved",
        SessionEvent::WorkspaceRestored { .. } => "WorkspaceRestored",
        SessionEvent::SystemPromptSet { .. } => "SystemPromptSet",
        SessionEvent::ChildOpened { .. } => "ChildOpened",
        SessionEvent::Rewind { .. } => "Rewind",
        SessionEvent::SubagentSpawned { .. } => "SubagentSpawned",
        SessionEvent::SubagentSpawnRefused { .. } => "SubagentSpawnRefused",
        SessionEvent::SessionGrantRevoked { .. } => "SessionGrantRevoked",
        SessionEvent::SubagentResult { .. } => "SubagentResult",
        SessionEvent::ReadSensitivityObserved { .. } => "ReadSensitivityObserved",
        SessionEvent::ReadSensitivityExempted { .. } => "ReadSensitivityExempted",
        SessionEvent::DeliveryConfirmed { .. } => "DeliveryConfirmed",
        SessionEvent::DeliveryFailed { .. } => "DeliveryFailed",
        SessionEvent::AuditLegacy { .. } => "AuditLegacy",
        SessionEvent::HookRegistered { .. } => "HookRegistered",
        SessionEvent::AdapterConnect { .. } => "AdapterConnect",
        SessionEvent::AdapterDisconnect { .. } => "AdapterDisconnect",
        SessionEvent::AdapterRestart { .. } => "AdapterRestart",
        SessionEvent::AdapterRestartAbandoned { .. } => "AdapterRestartAbandoned",
        SessionEvent::AdapterUnconfined { .. } => "AdapterUnconfined",
        SessionEvent::InboundSenderRefused { .. } => "InboundSenderRefused",
        SessionEvent::InboundSenderAdded { .. } => "InboundSenderAdded",
        SessionEvent::InboundSenderRemoved { .. } => "InboundSenderRemoved",
        SessionEvent::ApproverAdded { .. } => "ApproverAdded",
        SessionEvent::ApproverRemoved { .. } => "ApproverRemoved",
        SessionEvent::ApprovalChatSet { .. } => "ApprovalChatSet",
        SessionEvent::McpCredentialRefreshDiscarded { .. } => "McpCredentialRefreshDiscarded",
        SessionEvent::OperatorCommand { .. } => "OperatorCommand",
        SessionEvent::AuthorityReloaded { .. } => "AuthorityReloaded",
        SessionEvent::OperatorCommandRefused { .. } => "OperatorCommandRefused",
        SessionEvent::SessionLivenessUnavailable { .. } => "SessionLivenessUnavailable",
        SessionEvent::AgentStopped { .. } => "AgentStopped",
        SessionEvent::TurnCancelled { .. } => "TurnCancelled",
        SessionEvent::TurnInterrupted { .. } => "TurnInterrupted",
        SessionEvent::AgentResumed { .. } => "AgentResumed",
        SessionEvent::CredentialDestinationRefused { .. } => "CredentialDestinationRefused",
        SessionEvent::CredentialDestinationGranted { .. } => "CredentialDestinationGranted",
        SessionEvent::CredentialDestinationRevoked { .. } => "CredentialDestinationRevoked",
        SessionEvent::CredentialHandedOut { .. } => "CredentialHandedOut",
        SessionEvent::VaultMigrated { .. } => "VaultMigrated",
        SessionEvent::HookDispatched { .. } => "HookDispatched",
        SessionEvent::EgressHookDispatched { .. } => "EgressHookDispatched",
        SessionEvent::ToolOutputRedacted { .. } => "ToolOutputRedacted",
        SessionEvent::MemoryEntryWritten { .. } => "MemoryEntryWritten",
        SessionEvent::ImportedChatRead { .. } => "ImportedChatRead",
        SessionEvent::ImportedChatSearched { .. } => "ImportedChatSearched",
        SessionEvent::ImportStarted { .. } => "ImportStarted",
        SessionEvent::ImportCompleted { .. } => "ImportCompleted",
        SessionEvent::CrossChannelMemoryRead { .. } => "CrossChannelMemoryRead",
        SessionEvent::SandboxEgressVerdict { .. } => "SandboxEgressVerdict",
        SessionEvent::SandboxEgressUnsupported { .. } => "SandboxEgressUnsupported",
        SessionEvent::ExecRuntimeAtStart { .. } => "ExecRuntimeAtStart",
        SessionEvent::ExecRuntimeUnavailable { .. } => "ExecRuntimeUnavailable",
        SessionEvent::HookCrashed { .. } => "HookCrashed",
        SessionEvent::McpEntryRefused { .. } => "McpEntryRefused",
        SessionEvent::McpServerSandboxed { .. } => "McpServerSandboxed",
        SessionEvent::McpServerUnsandboxed { .. } => "McpServerUnsandboxed",
        SessionEvent::McpServerExited { .. } => "McpServerExited",
        SessionEvent::McpServerRestart { .. } => "McpServerRestart",
        SessionEvent::McpServerRestartAbandoned { .. } => "McpServerRestartAbandoned",
        SessionEvent::McpCredentialRefetched { .. } => "McpCredentialRefetched",
        SessionEvent::McpCredentialInjected { .. } => "McpCredentialInjected",
        SessionEvent::McpInjectRefused { .. } => "McpInjectRefused",
        SessionEvent::McpCallRefused { .. } => "McpCallRefused",
        SessionEvent::ProxyRequest { .. } => "ProxyRequest",
        SessionEvent::ProxyResponse { .. } => "ProxyResponse",
        SessionEvent::ProxyRefused { .. } => "ProxyRefused",
        SessionEvent::ProxyToolsListed { .. } => "ProxyToolsListed",
        SessionEvent::ProxyToolCall { .. } => "ProxyToolCall",
        SessionEvent::ProxyToolRepeated { .. } => "ProxyToolRepeated",
        SessionEvent::ProxyToolRefused { .. } => "ProxyToolRefused",
        SessionEvent::ProxyTokenExchanged { .. } => "ProxyTokenExchanged",
        SessionEvent::ProxyRunStarted { .. } => "ProxyRunStarted",
        SessionEvent::ProxyRunEnded { .. } => "ProxyRunEnded",
        SessionEvent::ProxyArchiveRedacted { .. } => "ProxyArchiveRedacted",
        SessionEvent::LeakRefused { .. } => "LeakRefused",
        SessionEvent::LlmRequestFailed { .. } => "LlmRequestFailed",
        SessionEvent::McpEntryVerified { .. } => "McpEntryVerified",
    }
}

/// Raised in the same edit that adds a variant.
const SESSION_EVENT_VARIANTS: usize = 118;

/// The list covers the enum.
#[test]
fn every_session_event_variant_has_a_value() {
    let events = every_session_event();
    assert_eq!(
        events.len(),
        SESSION_EVENT_VARIANTS,
        "every_session_event() lists {} of {SESSION_EVENT_VARIANTS} variants; \
         variant_name's match will have named the new one",
        events.len()
    );
    let names: std::collections::BTreeSet<&str> = events.iter().map(variant_name).collect();
    assert_eq!(
        names.len(),
        events.len(),
        "two entries in every_session_event() are the same variant"
    );
}

/// `siem_typed::variant_kind` hand-writes the same strings serde
/// derives, and nothing makes the two agree.
///
/// The strings are not cosmetic: operators select events with them
/// through `typed_include_variants` / `typed_exclude_variants`, so a
/// label that drifts from the tag on the forwarded JSON silently
/// filters the wrong set. The match itself is exhaustive, so the
/// compiler catches a missing arm; only the string content can rot.
///
/// Every variant is run through both, so what is compared is the
/// label the shipped function returns against the tag serde actually
/// emits for the same value.
#[test]
fn every_variant_kind_label_is_the_serde_wire_tag() {
    for event in every_session_event() {
        let serde_tag = serde_json::to_value(&event).expect("event serialises")["kind"]
            .as_str()
            .expect("the tagged representation always carries a string kind")
            .to_string();
        assert_eq!(
            crate::siem_typed::variant_kind(&event),
            serde_tag,
            "variant_kind disagrees with serde on {}",
            variant_name(&event)
        );
    }
}

#[test]
fn find_permission_denials_matches_on_the_logical_agent_id() {
    let tmp = tempfile::NamedTempFile::new().unwrap();
    let log = SqliteSessionLog::open(tmp.path()).unwrap();
    // A factory-woken agent's session id. The row's `agent_id` field
    // carries the logical agent; the session lives on the row's key.
    let handle = log.handle_for(SessionId::new("default/webchat/conv-1".to_string()));
    log.append(
        &handle,
        TrustLevel::System,
        SessionEvent::PermissionDenied {
            tool: "exec".into(),
            action_key: "shell:ls".into(),
            denial_source: DenialSource::Tier,
            tier: Some("tier2".into()),
            agent_id: "default".into(),
            trigger: None,
            denied_via: None,
            denial_reason: None,
            adapter_id: None,
            sender_id: None,
            exec_location: None,
            denied_by: None,
            denier_display: None,
            call_id: None,
        },
    )
    .unwrap();

    let found = log.find_permission_denials("default");
    assert_eq!(found.len(), 1, "operator filters on the logical agent");
    assert_eq!(found[0].action_key, "shell:ls");
    assert_eq!(found[0].session_id, "default/webchat/conv-1");

    assert!(
        log.find_permission_denials("default/webchat/conv-1")
            .is_empty(),
        "the session id is not what the agent_id field holds",
    );
    assert!(log.find_permission_denials("other").is_empty());
}

fn seed_bound(log: &SqliteSessionLog, child: &str, parent: &str, agent: &str, tools: &[&str]) {
    let h = log.handle_for(SessionId::new(child.to_string()));
    log.append(
        &h,
        TrustLevel::System,
        SessionEvent::SubagentSessionBound {
            agent_id: agent.into(),
            parent_session_id: parent.into(),
            depth: 1,
            max_permission_tier: "tier2".into(),
            tools_granted: tools.iter().map(|t| t.to_string()).collect(),
            offered_tools: tools.iter().map(|t| t.to_string()).collect(),
        },
    )
    .unwrap();
}

fn seed_spawned(
    log: &SqliteSessionLog,
    parent: &str,
    child: &str,
    agent: &str,
    tools: &[&str],
    tier: &str,
) {
    let h = log.handle_for(SessionId::new(parent.to_string()));
    log.append(
        &h,
        TrustLevel::System,
        SessionEvent::SubagentSpawned {
            child_session_id: child.into(),
            child_agent_id: agent.into(),
            tools_granted: tools.iter().map(|t| t.to_string()).collect(),
            max_permission_tier: Some(tier.to_string()),
        },
    )
    .unwrap();
}

/// The two sides agreeing is the ordinary case.
#[test]
fn cross_check_agrees_when_both_rows_match() {
    let tmp = tempfile::NamedTempFile::new().unwrap();
    let log = SqliteSessionLog::open(tmp.path()).unwrap();
    seed_spawned(
        &log,
        "p/webchat/c1",
        "p/webchat/c1#sub-0",
        "researcher",
        &["exec"],
        "tier2",
    );
    seed_bound(
        &log,
        "p/webchat/c1#sub-0",
        "p/webchat/c1",
        "researcher",
        &["exec"],
    );

    let out = cross_check_subagent_session(&log, "p/webchat/c1#sub-0").unwrap();
    assert_eq!(out.status, CrossCheckStatus::Checked);
    assert!(out.disagreements.is_empty(), "{out:?}");
    assert_eq!(out.parent_session_id.as_deref(), Some("p/webchat/c1"));
}

/// A session with no binding row has no claim to check, which is
/// every ordinary session.
#[test]
fn cross_check_is_not_applicable_without_a_binding_row() {
    let tmp = tempfile::NamedTempFile::new().unwrap();
    let log = SqliteSessionLog::open(tmp.path()).unwrap();
    let h = log.handle_for(SessionId::new("p/webchat/c1".to_string()));
    log.append(
        &h,
        TrustLevel::System,
        SessionEvent::AssistantMessage {
            content: "hi".into(),
            agent_id: "p".into(),
        },
    )
    .unwrap();
    let out = cross_check_subagent_session(&log, "p/webchat/c1").unwrap();
    assert_eq!(out.status, CrossCheckStatus::NotASubagentSession);
    assert_eq!(out.parent_session_id, None);
}

/// A child naming a parent whose chain records no such spawn. This is
/// the splice shape: a child session offered as evidence for a spawn
/// that chain does not contain.
#[test]
fn cross_check_reports_a_missing_parent_row() {
    let tmp = tempfile::NamedTempFile::new().unwrap();
    let log = SqliteSessionLog::open(tmp.path()).unwrap();
    seed_bound(
        &log,
        "p/webchat/c1#sub-0",
        "p/webchat/c1",
        "researcher",
        &["exec"],
    );
    // The parent chain exists but spawned a different child.
    seed_spawned(
        &log,
        "p/webchat/c1",
        "p/webchat/c1#sub-9",
        "other",
        &["exec"],
        "tier2",
    );

    let out = cross_check_subagent_session(&log, "p/webchat/c1#sub-0").unwrap();
    assert_eq!(out.status, CrossCheckStatus::ParentRowMissing);
}

/// The two sides disagreeing on who the child was, and on what it was
/// granted.
#[test]
fn cross_check_names_each_field_the_two_sides_disagree_on() {
    let tmp = tempfile::NamedTempFile::new().unwrap();
    let log = SqliteSessionLog::open(tmp.path()).unwrap();
    seed_spawned(
        &log,
        "p/webchat/c1",
        "p/webchat/c1#sub-0",
        "researcher",
        &["exec"],
        "tier2",
    );
    seed_bound(
        &log,
        "p/webchat/c1#sub-0",
        "p/webchat/c1",
        "impostor",
        &["exec", "write_file"],
    );

    let out = cross_check_subagent_session(&log, "p/webchat/c1#sub-0").unwrap();
    assert_eq!(out.status, CrossCheckStatus::Checked);
    let fields: Vec<&str> = out.disagreements.iter().map(|d| d.field).collect();
    assert_eq!(fields, vec!["agent_id", "tools_granted"]);
    assert_eq!(out.disagreements[0].parent_value, "researcher");
    assert_eq!(out.disagreements[0].child_value, "impostor");
}

/// Tool order is not meaningful on either side, so it is not a
/// disagreement.
#[test]
fn cross_check_compares_granted_tools_as_a_set() {
    let tmp = tempfile::NamedTempFile::new().unwrap();
    let log = SqliteSessionLog::open(tmp.path()).unwrap();
    seed_spawned(
        &log,
        "p/c/1",
        "p/c/1#sub-0",
        "r",
        &["exec", "read_file"],
        "tier2",
    );
    seed_bound(&log, "p/c/1#sub-0", "p/c/1", "r", &["read_file", "exec"]);
    let out = cross_check_subagent_session(&log, "p/c/1#sub-0").unwrap();
    assert!(out.disagreements.is_empty(), "{out:?}");
}

/// The tier is compared, so a ceiling that disagrees between the two
/// sides is a finding rather than something only one side records.
#[test]
fn cross_check_reports_a_tier_disagreement() {
    let tmp = tempfile::NamedTempFile::new().unwrap();
    let log = SqliteSessionLog::open(tmp.path()).unwrap();
    seed_spawned(&log, "p/c/1", "p/c/1#sub-0", "r", &["exec"], "tier2");
    // The child claims it ran under a looser cap than the parent set.
    let h = log.handle_for(SessionId::new("p/c/1#sub-0".to_string()));
    log.append(
        &h,
        TrustLevel::System,
        SessionEvent::SubagentSessionBound {
            agent_id: "r".into(),
            parent_session_id: "p/c/1".into(),
            depth: 1,
            max_permission_tier: "tier3".into(),
            tools_granted: vec!["exec".into()],
            offered_tools: vec!["exec".into()],
        },
    )
    .unwrap();

    let out = cross_check_subagent_session(&log, "p/c/1#sub-0").unwrap();
    let fields: Vec<&str> = out.disagreements.iter().map(|d| d.field).collect();
    assert_eq!(fields, vec!["max_permission_tier"]);
    assert_eq!(out.disagreements[0].parent_value, "tier2");
    assert_eq!(out.disagreements[0].child_value, "tier3");
    assert!(out.parent_tier_recorded);
}

/// A parent row from before the tier existed cannot be compared, and
/// says so rather than passing as agreement.
#[test]
fn cross_check_marks_the_tier_not_comparable_on_an_older_parent_row() {
    let tmp = tempfile::NamedTempFile::new().unwrap();
    let log = SqliteSessionLog::open(tmp.path()).unwrap();
    let h = log.handle_for(SessionId::new("p/c/1".to_string()));
    log.append(
        &h,
        TrustLevel::System,
        SessionEvent::SubagentSpawned {
            child_session_id: "p/c/1#sub-0".into(),
            child_agent_id: "r".into(),
            tools_granted: vec!["exec".into()],
            max_permission_tier: None,
        },
    )
    .unwrap();
    seed_bound(&log, "p/c/1#sub-0", "p/c/1", "r", &["exec"]);

    let out = cross_check_subagent_session(&log, "p/c/1#sub-0").unwrap();
    assert!(
        out.disagreements.is_empty(),
        "nothing to compare is not a disagreement"
    );
    assert!(
        !out.parent_tier_recorded,
        "and the caller is told the tier was not checked",
    );
}

// ---------------------------------------------------------------------------
// Legacy view: native session-log payloads project into `detail`
// ---------------------------------------------------------------------------

/// A native session-log event carries its fields in the payload
/// itself, not under a `detail` key. Extracting only `$.detail` gave
/// every one of them a null, so `wirken audit log --format json`
/// reported a `permission_approved` with no `approved_by` and a
/// `tool_result` with no output.
#[test]
fn legacy_view_projects_native_session_payloads_into_detail() {
    use crate::{SessionEvent, SessionId, SessionLog, TrustLevel};

    let log = AuditLog::open_in_memory().unwrap();
    let inner = log.session_log();
    let handle = inner.handle_for(SessionId::new("agent/slack/C1".to_string()));
    inner
        .append(
            &handle,
            TrustLevel::System,
            SessionEvent::PermissionApproved {
                action_key: "shell:date".into(),
                agent_id: "slackbot".into(),
                approved_by: "davi".into(),
                scope: crate::session_log::ApprovalScopeKind::OneShot,
                session_id: None,
                approved_via: Some(crate::ApprovalSource::Cli),
                adapter_id: Some("slack".into()),
                sender_id: Some("U07P53Y41FF".into()),
                tier: None,
                expires_at: None,
                exec_location: None,
                approver_display: None,
                channel: None,
                call_id: None,
                grant_id: None,
            },
        )
        .unwrap();

    let rows = log
        .query(&AuditQuery {
            action: Some("permission_approved".into()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(rows.len(), 1);
    let detail = &rows[0].event.detail;

    assert_eq!(detail["approved_by"], "davi");
    assert_eq!(detail["action_key"], "shell:date");
    assert_eq!(detail["scope"], "one_shot");
    assert_eq!(detail["approved_via"]["kind"], "cli");
    // `kind` is already the `action` column, so it is not repeated.
    assert!(detail.get("kind").is_none(), "detail: {detail}");
}

/// An `AuditLegacy` row keeps projecting its own `detail`, and a row
/// whose `detail` is JSON null still reads as null rather than
/// falling through to the payload.
#[test]
fn legacy_view_still_projects_audit_legacy_detail() {
    let log = AuditLog::open_in_memory().unwrap();
    log.write_batch(&[
        AuditEvent::new(
            ActorKind::Agent,
            "slackbot",
            "message.outbound",
            "slack:out:1",
        )
        .with_detail(serde_json::json!({ "content": "hello" })),
        AuditEvent::new(ActorKind::User, "u1", "gateway.start", "daemon"),
    ])
    .unwrap();

    let rows = log.query(&AuditQuery::default()).unwrap();
    let outbound = rows
        .iter()
        .find(|r| r.event.action == "message.outbound")
        .expect("outbound row");
    assert_eq!(outbound.event.detail["content"], "hello");

    let start = rows
        .iter()
        .find(|r| r.event.action == "gateway.start")
        .expect("start row");
    assert!(
        start.event.detail.is_null(),
        "detail: {}",
        start.event.detail
    );
}

/// `--with-children`: each spawn row on a parent's chain is paired with
/// the child lane it names.
mod children_check {
    use super::{seed_bound, seed_spawned};
    use crate::{
        ChildCheck, ChildCheckStatus, SessionEvent, SessionId, SessionLog, SqliteSessionLog,
        SubagentStatus, TrustLevel, cross_check_spawned_children,
    };

    fn log() -> SqliteSessionLog {
        SqliteSessionLog::open_in_memory().unwrap()
    }

    fn seed_untiered_spawn(log: &SqliteSessionLog, parent: &str, child: &str, agent: &str) {
        let h = log.handle_for(SessionId::new(parent.to_string()));
        log.append(
            &h,
            TrustLevel::System,
            SessionEvent::SubagentSpawned {
                child_session_id: child.into(),
                child_agent_id: agent.into(),
                tools_granted: vec!["exec".into()],
                max_permission_tier: None,
            },
        )
        .unwrap();
    }

    fn seed_result(log: &SqliteSessionLog, parent: &str, child: &str, status: SubagentStatus) {
        let h = log.handle_for(SessionId::new(parent.to_string()));
        log.append(
            &h,
            TrustLevel::System,
            SessionEvent::SubagentResult {
                child_session_id: child.into(),
                output: String::new(),
                status,
            },
        )
        .unwrap();
    }

    /// A row on the child's lane with no binding row.
    fn seed_child_lane_row(log: &SqliteSessionLog, child: &str) {
        let h = log.handle_for(SessionId::new(child.to_string()));
        log.append(
            &h,
            TrustLevel::System,
            SessionEvent::SystemPromptSet {
                content: "prompt".into(),
                agent_id: "researcher".into(),
            },
        )
        .unwrap();
    }

    fn only(checks: &[ChildCheck]) -> &ChildCheck {
        assert_eq!(checks.len(), 1, "{checks:?}");
        &checks[0]
    }

    #[test]
    fn a_child_whose_binding_agrees_is_checked_and_not_a_finding() {
        let log = log();
        seed_spawned(
            &log,
            "p/webchat/c1",
            "p/webchat/c1#sub-0",
            "researcher",
            &["exec"],
            "tier2",
        );
        seed_bound(
            &log,
            "p/webchat/c1#sub-0",
            "p/webchat/c1",
            "researcher",
            &["exec"],
        );
        let checks = cross_check_spawned_children(&log, "p/webchat/c1").unwrap();
        let check = only(&checks);
        assert_eq!(check.status, ChildCheckStatus::Checked);
        assert!(check.disagreements.is_empty(), "{check:?}");
        assert!(!check.is_finding());
    }

    #[test]
    fn a_binding_that_disagrees_on_tools_is_a_finding() {
        let log = log();
        seed_spawned(
            &log,
            "p/webchat/c1",
            "p/webchat/c1#sub-0",
            "researcher",
            &["exec"],
            "tier2",
        );
        seed_bound(
            &log,
            "p/webchat/c1#sub-0",
            "p/webchat/c1",
            "researcher",
            &["read_file"],
        );
        let checks = cross_check_spawned_children(&log, "p/webchat/c1").unwrap();
        let check = only(&checks);
        assert_eq!(check.status, ChildCheckStatus::Checked);
        assert_eq!(check.disagreements.len(), 1, "{check:?}");
        assert_eq!(check.disagreements[0].field, "tools_granted");
        assert!(check.is_finding());
    }

    #[test]
    fn a_binding_naming_another_parent_is_a_finding() {
        let log = log();
        seed_spawned(
            &log,
            "p/webchat/c1",
            "p/webchat/c1#sub-0",
            "researcher",
            &["exec"],
            "tier2",
        );
        seed_bound(
            &log,
            "p/webchat/c1#sub-0",
            "p/webchat/other",
            "researcher",
            &["exec"],
        );
        let checks = cross_check_spawned_children(&log, "p/webchat/c1").unwrap();
        let check = only(&checks);
        assert_eq!(check.disagreements.len(), 1, "{check:?}");
        assert_eq!(check.disagreements[0].field, "parent_session_id");
        assert!(check.is_finding());
    }

    /// The case the PR was written for: a child that ran with rows but no
    /// binding, from a build whose spawn row records a tier.
    #[test]
    fn a_child_with_rows_and_no_binding_under_a_tiered_spawn_is_unbound() {
        let log = log();
        seed_spawned(
            &log,
            "p/cron/j1",
            "p/cron/j1#sub-0",
            "researcher",
            &["exec"],
            "tier2",
        );
        seed_child_lane_row(&log, "p/cron/j1#sub-0");
        let checks = cross_check_spawned_children(&log, "p/cron/j1").unwrap();
        let check = only(&checks);
        assert_eq!(check.status, ChildCheckStatus::Unbound);
        assert!(check.is_finding());
    }

    #[test]
    fn a_child_with_rows_and_no_binding_under_an_untiered_spawn_is_not_comparable() {
        let log = log();
        seed_untiered_spawn(&log, "p/cron/j1", "p/cron/j1#sub-0", "researcher");
        seed_child_lane_row(&log, "p/cron/j1#sub-0");
        let checks = cross_check_spawned_children(&log, "p/cron/j1").unwrap();
        let check = only(&checks);
        assert_eq!(check.status, ChildCheckStatus::NotComparable);
        assert!(!check.is_finding());
    }

    /// A spawn the parent recorded but no child ever ran is a finding: the
    /// parent-side twin of a missing spawn row.
    #[test]
    fn a_spawn_with_an_empty_lane_and_no_failed_result_is_never_woken() {
        let log = log();
        seed_spawned(
            &log,
            "p/cron/j1",
            "p/cron/j1#sub-0",
            "researcher",
            &["exec"],
            "tier2",
        );
        let checks = cross_check_spawned_children(&log, "p/cron/j1").unwrap();
        let check = only(&checks);
        assert_eq!(check.status, ChildCheckStatus::NeverWoken);
        assert!(check.is_finding());
    }

    /// A bind the parent recorded as an error is a failed bind, not a
    /// finding: the child was never meant to run.
    #[test]
    fn a_spawn_with_an_empty_lane_and_an_error_result_is_a_failed_bind() {
        let log = log();
        seed_spawned(
            &log,
            "p/cron/j1",
            "p/cron/j1#sub-0",
            "researcher",
            &["exec"],
            "tier2",
        );
        seed_result(&log, "p/cron/j1", "p/cron/j1#sub-0", SubagentStatus::Error);
        let checks = cross_check_spawned_children(&log, "p/cron/j1").unwrap();
        let check = only(&checks);
        assert_eq!(check.status, ChildCheckStatus::FailedBind);
        assert!(!check.is_finding());
    }

    #[test]
    fn a_session_with_no_spawns_has_no_children() {
        let log = log();
        seed_child_lane_row(&log, "p/cron/j1");
        assert!(
            cross_check_spawned_children(&log, "p/cron/j1")
                .unwrap()
                .is_empty()
        );
    }

    /// The child-side check reads the same comparison: a child whose
    /// binding names a parent with no spawn row is still a missing row.
    #[test]
    fn the_child_side_check_still_reports_a_missing_spawn_row() {
        let log = log();
        seed_bound(
            &log,
            "p/cron/j1#sub-0",
            "p/cron/j1",
            "researcher",
            &["exec"],
        );
        let out = crate::cross_check_subagent_session(&log, "p/cron/j1#sub-0").unwrap();
        assert_eq!(out.status, crate::CrossCheckStatus::ParentRowMissing);
    }
}

/// The kinds a default `siem.json` forwards, and the rest.
fn forwarded_by_default() -> (Vec<&'static str>, Vec<&'static str>) {
    let config = crate::siem::SiemConfig {
        target: crate::siem::SiemTarget::Webhook,
        endpoint: "https://siem.example/hook".into(),
        api_key: String::new(),
        service: "wirken".into(),
        environment: "test".into(),
        hmac_secret: None,
        sentinel_typed: None,
        typed_include_variants: None,
        typed_exclude_variants: None,
        typed_forwarding_enabled: None,
        typed_poll_interval_ms: None,
    };
    let mut forwarded = Vec::new();
    let mut held = Vec::new();
    for event in every_session_event() {
        if crate::siem_typed::should_forward(&event, &config) {
            forwarded.push(variant_name(&event));
        } else {
            held.push(variant_name(&event));
        }
    }
    (forwarded, held)
}

/// The two pages that list what is forwarded by default name what the
/// code forwards: `docs/siem-forwarder.md` every variant on either side,
/// and the `typed_include_variants` example in `docs/cost-monitoring.md`
/// the default set plus `llm_response`, nothing else.
#[test]
fn the_documented_default_forward_set_is_the_one_in_code() {
    let (forwarded, held) = forwarded_by_default();

    let page = include_str!("../../../docs/siem-forwarder.md");
    let section = |from: &str, to: &str| -> &str {
        let start = page.find(from).unwrap_or_else(|| panic!("no {from:?}"));
        let rest = &page[start..];
        &rest[..rest.find(to).unwrap_or(rest.len())]
    };
    let listed_forward = section("Default forward:", "\n\n");
    let listed_held = section("Default exclude", "\n\n");
    let named = |text: &str, name: &str| text.contains(&format!("`{name}`"));
    let missing: Vec<_> = forwarded
        .iter()
        .filter(|name| !named(listed_forward, name))
        .collect();
    assert!(
        missing.is_empty(),
        "forwarded, not listed as such: {missing:?}"
    );
    let wrong: Vec<_> = held
        .iter()
        .filter(|name| named(listed_forward, name))
        .collect();
    assert!(wrong.is_empty(), "listed as forwarded, and held: {wrong:?}");
    let unlisted: Vec<_> = held
        .iter()
        .filter(|name| !named(listed_held, name))
        .collect();
    assert!(
        unlisted.is_empty(),
        "held, not listed as such: {unlisted:?}"
    );

    let page = include_str!("../../../docs/cost-monitoring.md");
    let start = page.find("\"typed_include_variants\": [").unwrap();
    let list = &page[start..];
    let list = &list[list.find('[').unwrap() + 1..list.find(']').unwrap()];
    let mut example: Vec<String> = list
        .split(',')
        .map(|item| item.trim().trim_matches('"').to_string())
        .filter(|item| !item.is_empty())
        .collect();
    example.sort();
    let mut want: Vec<String> = every_session_event()
        .iter()
        .filter(|event| forwarded.contains(&variant_name(event)))
        .map(|event| crate::siem_typed::variant_kind_for(event).to_string())
        .chain(["llm_response".to_string()])
        .collect();
    want.sort();
    assert_eq!(example, want);
}

/// A proxied call made with a JWT carries who it was made as; one made
/// with a token carries nothing more than it did, and a row written
/// before the field existed reads as it was.
#[test]
fn a_proxy_row_carries_an_identity_only_where_a_jwt_was_presented() {
    let identity = crate::ProxyIdentity {
        issuer: "https://idp.example.com".into(),
        grant_set: Some("engineers".into()),
        jti: Some("j1".into()),
        subject_hash: Some("ab".repeat(32)),
        subject: None,
    };
    let row = |identity| SessionEvent::ProxyRefused {
        token_id: None,
        shape: None,
        model: None,
        reason: crate::ProxyRefusal::JwtNoGrant,
        identity,
    };
    let with = serde_json::to_value(row(Some(identity.clone()))).unwrap();
    assert_eq!(with["reason"], "jwt_no_grant");
    assert_eq!(with["identity"]["issuer"], "https://idp.example.com");
    assert_eq!(with["identity"]["grant_set"], "engineers");
    assert_eq!(with["identity"]["jti"], "j1");
    assert!(with["identity"].get("subject").is_none(), "{with}");
    assert_eq!(
        serde_json::from_value::<SessionEvent>(with).unwrap(),
        row(Some(identity))
    );

    let without = serde_json::to_value(row(None)).unwrap();
    assert!(without.get("identity").is_none(), "{without}");
    assert_eq!(
        serde_json::from_value::<SessionEvent>(without).unwrap(),
        row(None)
    );

    for reason in [
        crate::ProxyRefusal::JwtInvalid,
        crate::ProxyRefusal::JwtExpired,
        crate::ProxyRefusal::JwtWrongIssuer,
        crate::ProxyRefusal::JwtWrongAudience,
        crate::ProxyRefusal::JwtKeysUnavailable,
        crate::ProxyRefusal::JwtNoGrant,
        crate::ProxyRefusal::JwtAmbiguousGrant,
    ] {
        assert_eq!(serde_json::to_value(reason).unwrap(), reason.as_str());
    }
}

/// The call fields on `gateway-mcp` rows are additive: a row written
/// before they existed reads and verifies as it was written, and a row
/// with no call under way is written exactly as it was before.
mod mcp_call_fields {
    use std::sync::Arc;

    use crate::log::AuditLog;
    use crate::session_log::{
        McpInjectRefusal, SessionEvent, SessionId, SessionLog, SessionVerifyResult, TrustLevel,
    };
    use crate::signing::AuditSigningKey;

    /// Rows as a build before the call fields wrote them on the
    /// `gateway-mcp` lane, byte for byte.
    const BEFORE: [&str; 3] = [
        r#"{"kind":"mcp_credential_injected","server_name":"github","agent_id":"agent-1","credential":"github-token","host":"api.github.com","method":"GET","path":"/user"}"#,
        r#"{"kind":"mcp_inject_refused","server_name":"github","agent_id":"agent-1","host":"api.github.com","method":"DELETE","path":"/user","reason":"method_not_allowed"}"#,
        r#"{"kind":"sandbox_egress_verdict","host":"evil.example.com","port":443,"method":"CONNECT","allowed":false,"reason":"not_allowed","mode":"allowlist","escalated":false,"agent_id":"agent-1","mcp_server":"github"}"#,
    ];

    fn injected(call: Option<(&str, &str)>) -> SessionEvent {
        SessionEvent::McpCredentialInjected {
            server_name: "github".into(),
            agent_id: "agent-1".into(),
            credential: "github-token".into(),
            host: "api.github.com".into(),
            method: "GET".into(),
            path: "/user".into(),
            exchanged_for: None,
            call_id: call.map(|c| c.0.to_string()),
            session_id: call.map(|c| c.1.to_string()),
        }
    }

    /// With no call under way, each of the three rows serializes to
    /// the bytes a build before the fields wrote.
    #[test]
    fn a_row_with_no_call_is_written_as_before_the_fields() {
        let refused = SessionEvent::McpInjectRefused {
            server_name: "github".into(),
            agent_id: "agent-1".into(),
            host: "api.github.com".into(),
            method: "DELETE".into(),
            path: "/user".into(),
            reason: McpInjectRefusal::MethodNotAllowed,
            call_id: None,
            session_id: None,
        };
        let verdict = SessionEvent::SandboxEgressVerdict {
            host: "evil.example.com".into(),
            port: 443,
            method: Some("CONNECT".into()),
            allowed: false,
            reason: Some(crate::SandboxEgressDenyReason::NotAllowed),
            mode: crate::SandboxEgressModeLabel::Allowlist,
            sensitivity_basis: Vec::new(),
            escalated: false,
            agent_id: "agent-1".into(),
            channel: None,
            adapter_id: None,
            sender_id: None,
            mcp_server: Some("github".into()),
            call_id: None,
            session_id: None,
        };
        let now = [injected(None), refused, verdict].map(|e| serde_json::to_string(&e).unwrap());
        assert_eq!(now, BEFORE);
    }

    /// A `gateway-mcp` chain written before the fields existed still
    /// verifies, its rows read with no call, and a row written after
    /// carries its call on the same chain, which verifies whole.
    #[test]
    fn a_chain_written_before_the_call_fields_still_verifies() {
        let tmp = tempfile::tempdir().unwrap();
        let signer = Arc::new(AuditSigningKey::generate());
        let audit = AuditLog::open_with_signer(&tmp.path().join("audit.db"), signer).unwrap();
        let log = audit.session_log();
        let h = log.handle_for(SessionId::new("gateway-mcp"));
        // The rows as the earlier build stored them: its payload bytes
        // and the hashes over them.
        log.with_conn(|conn| {
            let mut prev = String::new();
            for (seq, payload) in BEFORE.iter().enumerate() {
                let leaf = crate::session_log::sha256_hex_for_test(payload.as_bytes());
                let hash = crate::session_log::chain_hex_for_test(&prev, &leaf);
                conn.execute(
                    "INSERT INTO session_events
                         (session_id, seq, ts, trust, payload, leaf_hash, prev_hash, hash)
                     VALUES (?1, ?2, ?3, 'system', ?4, ?5, ?6, ?7)",
                    rusqlite::params![
                        h.id().as_str(),
                        seq as i64,
                        wirken_time::TimestampExt::to_rfc3339(&wirken_time::now()),
                        payload,
                        leaf,
                        prev,
                        hash
                    ],
                )?;
                prev = hash;
            }
            Ok::<_, rusqlite::Error>(())
        })
        .unwrap();
        assert_eq!(
            log.verify(&h).unwrap(),
            SessionVerifyResult::Ok { rows_verified: 3 }
        );

        log.append(
            &h,
            TrustLevel::System,
            injected(Some(("call-7", "telegram:42"))),
        )
        .unwrap();
        assert!(matches!(
            log.verify(&h).unwrap(),
            SessionVerifyResult::Ok { rows_verified } if rows_verified >= 4
        ));
        let sig = log.verify_signatures(&h).unwrap();
        assert!(sig.first_invalid.is_none(), "{:?}", sig.first_invalid);

        let calls: Vec<(Option<String>, Option<String>)> = log
            .get_range(&h, 0..100)
            .unwrap()
            .into_iter()
            .filter_map(|row| match row.event {
                SessionEvent::McpCredentialInjected {
                    call_id,
                    session_id,
                    ..
                }
                | SessionEvent::McpInjectRefused {
                    call_id,
                    session_id,
                    ..
                }
                | SessionEvent::SandboxEgressVerdict {
                    call_id,
                    session_id,
                    ..
                } => Some((call_id, session_id)),
                _ => None,
            })
            .collect();
        assert_eq!(
            calls,
            [
                (None, None),
                (None, None),
                (None, None),
                (Some("call-7".into()), Some("telegram:42".into())),
            ]
        );
    }
}
