//! `wirken ask --allow`: a grant for one ask, with nobody to prompt.

mod common;

use common::{ScriptedModel, register_agent, wirken};
use wirken_audit::{GrantKind, SessionEvent, SessionId, SessionLog, SqliteSessionLog};

fn exec(command: &str) -> serde_json::Value {
    serde_json::json!({"role": "assistant", "content": "",
        "tool_calls": [{"function": {"name": "exec", "arguments": {"command": command}}}]})
}

fn done() -> serde_json::Value {
    serde_json::json!({"role": "assistant", "content": "Done."})
}

fn ask(data: &std::path::Path, extra: &[&str]) -> std::process::Output {
    // Exec on the host, so the test needs no container runtime.
    std::fs::write(data.join("sandbox.json"), r#"{"mode":"off"}"#).unwrap();
    wirken(data)
        .args(["ask", "--agent", "a", "-m", "go"])
        .args(extra)
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap()
}

fn events(data: &std::path::Path) -> Vec<SessionEvent> {
    let log = SqliteSessionLog::open(&data.join("audit.db")).unwrap();
    log.get_since(&log.handle_for(SessionId::new("a".to_string())), 0)
        .unwrap()
        .into_iter()
        .map(|r| r.event)
        .collect()
}

#[test]
fn an_allowed_key_runs_and_another_is_refused_and_the_grant_ends_with_the_ask() {
    let data = tempfile::tempdir().unwrap();
    let model = ScriptedModel::start(vec![
        exec("pwd"),
        exec("rm -f x"),
        done(),
        exec("pwd"),
        done(),
    ]);
    register_agent(data.path(), "a", &model);
    let out = ask(data.path(), &["--allow", "shell:pwd"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let first = events(data.path());
    let granted = first
        .iter()
        .find_map(|e| match e {
            SessionEvent::PermissionApproved {
                action_key,
                grant_id,
                ..
            } if action_key == "shell:pwd" => Some(grant_id.clone()),
            _ => None,
        })
        .expect("the grant is on the chain");
    let results: Vec<_> = first
        .iter()
        .filter_map(|e| match e {
            SessionEvent::ToolResult {
                success,
                allowed_by,
                ..
            } => Some((*success, allowed_by.clone())),
            _ => None,
        })
        .collect();
    assert!(results[0].0);
    let by = results[0].1.clone().expect("the result names its grant");
    assert_eq!((by.kind, by.id), (GrantKind::Session, granted));
    assert!(!results[1].0, "rm is not covered by the grant");
    assert!(
        first
            .iter()
            .any(|e| matches!(e, SessionEvent::SessionScopedApprovalsCleared { .. }))
    );

    assert!(ask(data.path(), &[]).status.success());
    let all = events(data.path());
    let refused = all[first.len()..]
        .iter()
        .any(|e| matches!(e, SessionEvent::PermissionDenied { action_key, .. } if action_key == "shell:pwd"));
    assert!(refused, "the next ask starts without the grant");
}

#[test]
fn a_key_that_is_asked_for_every_time_is_not_taken() {
    let data = tempfile::tempdir().unwrap();
    let model = ScriptedModel::start(vec![done()]);
    register_agent(data.path(), "a", &model);
    for key in ["shell:rm", "http_request", "file:/etc/hosts"] {
        let out = ask(data.path(), &["--allow", key]);
        assert!(!out.status.success(), "{key} was taken");
        assert!(String::from_utf8_lossy(&out.stderr).contains("--allow"));
    }
    assert!(model.received().is_empty(), "nothing reached the model");
}
