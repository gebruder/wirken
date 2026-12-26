//! A session command that cannot read what limits an agent says so. It
//! does not go on as if there were nothing to read.

#![cfg(not(windows))]

mod common;

use std::path::Path;

use common::wirken;
use wirken_audit::SqliteSessionLog;

fn run(data: &Path, args: &[&str]) -> (Option<i32>, String) {
    let out = wirken(data)
        .env_remove("WIRKEN_EXEC")
        .args(args)
        .output()
        .unwrap();
    (
        out.status.code(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

/// The agent whose session it is cannot be looked up, so its grants
/// cannot be found. The close fails, and one that can look ends them.
#[test]
fn a_close_that_cannot_find_the_sessions_grants_fails() {
    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path();
    let model = common::ScriptedModel::start(Vec::new());
    common::register_agent(data, "work", &model);
    let agents = data.join("agent_config.db");
    wirken_gateway::agent_config::AgentConfigStore::open(&agents)
        .unwrap()
        .bind_channel("work", "telegram")
        .unwrap();
    let id = wirken_gateway::session::SessionStore::open(&data.join("sessions.db"), 86_400)
        .unwrap()
        .get_or_create("telegram", "c1")
        .unwrap()
        .id;
    let lane = "work/telegram/c1";
    let log = SqliteSessionLog::open(&data.join("audit.db")).unwrap();
    wirken_gateway::permissions::approve_for_session_from_surface(
        &wirken_gateway::permissions::PermissionStore::open(&data.join("permissions.db")).unwrap(),
        "shell:ls",
        "work",
        lane,
        "operator",
        wirken_audit::ApprovalSource::Sse,
        None,
        &log,
    )
    .unwrap();
    let held =
        || wirken_gateway::permissions::count_active_session_scoped_approvals(&log, lane).unwrap();

    let db = rusqlite::Connection::open(&agents).unwrap();
    db.execute_batch("ALTER TABLE agents RENAME COLUMN provider TO gone")
        .unwrap();
    let (code, said) = run(data, &["sessions", "close", &id]);
    assert_ne!(code, Some(0), "{said}");
    assert!(!said.contains("closed."), "{said}");
    assert!(said.contains("which agent"), "{said}");
    assert_eq!(held(), 1);

    db.execute_batch("ALTER TABLE agents RENAME COLUMN gone TO provider")
        .unwrap();
    let (code, said) = run(data, &["sessions", "close", &id]);
    assert_eq!(code, Some(0), "{said}");
    assert_eq!(held(), 0);
}
