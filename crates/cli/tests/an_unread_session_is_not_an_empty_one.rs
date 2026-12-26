//! A session command that cannot read what limits an agent says so. It
//! does not go on as if there were nothing to read.

#![cfg(not(windows))]

mod common;

use std::path::Path;

use common::wirken;
use wirken_audit::{SessionEvent, SessionId, SessionLog, SqliteSessionLog};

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

fn provider(data: &Path) {
    std::fs::write(
        data.join("provider.json"),
        r#"{"provider":"ollama","model":"test"}"#,
    )
    .unwrap();
}

/// Give the first row of `lane` a hash no reader takes.
fn make_unreadable(data: &Path, lane: &str) {
    let changed = rusqlite::Connection::open(data.join("audit.db"))
        .unwrap()
        .execute(
            "UPDATE session_events SET leaf_hash = x'00' WHERE session_id = ?1 AND seq = 0",
            [lane],
        )
        .unwrap();
    assert_eq!(changed, 1);
}

fn append(data: &Path, lane: &str, event: SessionEvent) {
    let log = SqliteSessionLog::open(&data.join("audit.db")).unwrap();
    log.append(
        &log.handle_for(SessionId::new(lane)),
        wirken_audit::TrustLevel::System,
        event,
    )
    .unwrap();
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

/// A sub-agent's binding row names the agent it ran as. Unread, it is
/// not taken for a session that has none, which is verified as its
/// parent's agent.
#[test]
fn a_verify_that_cannot_read_the_binding_says_so() {
    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path();
    provider(data);
    let lane = "default/test/c1#sub-0";
    append(
        data,
        lane,
        SessionEvent::SubagentSessionBound {
            agent_id: "default".into(),
            parent_session_id: "default/test/c1".into(),
            depth: 1,
            max_permission_tier: "tier1".into(),
            tools_granted: vec!["read_file".into()],
            offered_tools: vec!["read_file".into()],
        },
    );
    let (code, said) = run(data, &["sessions", "verify", lane]);
    assert_eq!(code, Some(0), "{said}");

    make_unreadable(data, lane);
    let (code, said) = run(data, &["sessions", "verify", lane]);
    assert_ne!(code, Some(0), "{said}");
    assert!(
        said.contains("the sub-agent's binding could not be read"),
        "{said}"
    );
}

/// A chain that could not be read is not an empty one.
#[test]
fn a_verify_that_cannot_read_the_chain_does_not_call_it_empty() {
    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path();
    provider(data);
    append(
        data,
        "lyrik-unread",
        SessionEvent::UserMessage {
            content: "hello".into(),
            inbound_id: None,
            adapter_id: None,
            sender_id: None,
        },
    );
    make_unreadable(data, "lyrik-unread");
    let (code, said) = run(data, &["sessions", "verify", "lyrik-unread"]);
    assert_eq!(code, Some(6), "{said}");
    assert!(!said.contains("EMPTY"), "{said}");
    assert!(said.contains("NOT READ"), "{said}");
}
