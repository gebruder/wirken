//! `wirken sessions close` ends the grants made for that session. The
//! row that says so is under a signed head, so cutting it from the end
//! of the session is reported by `wirken sessions verify`.

#![cfg(not(windows))]

mod common;

use std::sync::Arc;

use common::wirken;
use wirken_audit::{AuditSigningKey, SessionEvent, SessionId, SessionLog, SqliteSessionLog};

const LANE: &str = "default/telegram/c1";

#[test]
fn the_row_that_ends_a_sessions_grants_is_under_a_head() {
    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path();
    let audit = data.join("audit.db");
    std::fs::write(
        data.join("provider.json"),
        r#"{"provider":"ollama","model":"test"}"#,
    )
    .unwrap();
    let store_id =
        wirken_gateway::session::SessionStore::open(&data.join("sessions.db"), 24 * 60 * 60)
            .unwrap()
            .get_or_create("telegram", "c1")
            .unwrap()
            .id;
    let open = || {
        let signer = Arc::new(AuditSigningKey::load_or_create(data).unwrap());
        SqliteSessionLog::open_with_signer(&audit, signer).unwrap()
    };
    let store =
        wirken_gateway::permissions::PermissionStore::open(&data.join("permissions.db")).unwrap();
    wirken_gateway::permissions::approve_for_session_from_surface(
        &store,
        "shell:ls",
        "default",
        LANE,
        "operator",
        wirken_audit::ApprovalSource::Sse,
        None,
        &open(),
    )
    .unwrap();

    let out = wirken(data)
        .env_remove("WIRKEN_EXEC")
        .args(["sessions", "close", &store_id])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let log = open();
    let rows = log
        .get_since(&log.handle_for(SessionId::new(LANE)), 0)
        .unwrap();
    let [.., ended, head] = &rows[..] else {
        panic!("{rows:?}");
    };
    assert!(
        matches!(
            ended.event,
            SessionEvent::SessionScopedApprovalsCleared { count: 1, .. }
        ),
        "{rows:?}"
    );
    assert!(
        matches!(head.event, SessionEvent::ChainHead { sequence_range_end, .. }
            if sequence_range_end == ended.seq),
        "{rows:?}"
    );

    rusqlite::Connection::open(&audit)
        .unwrap()
        .execute(
            "DELETE FROM session_events WHERE session_id = ?1 AND seq >= ?2",
            rusqlite::params![LANE, ended.seq as i64],
        )
        .unwrap();
    let out = wirken(data)
        .env_remove("WIRKEN_EXEC")
        .args(["sessions", "verify", LANE])
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(3), "{said}");
    assert!(
        said.contains(&format!("BROKEN at seq {}", head.seq))
            && said.contains("none, the row is gone"),
        "{said}"
    );
}
