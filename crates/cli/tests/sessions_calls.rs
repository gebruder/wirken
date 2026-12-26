//! `wirken sessions calls`, over the rows two asks left.

mod common;

use common::{ScriptedModel, register_agent, wirken};

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn call(name: &str, arguments: serde_json::Value) -> serde_json::Value {
    serde_json::json!({"role": "assistant", "content": "",
        "tool_calls": [{"function": {"name": name, "arguments": arguments}}]})
}

fn said(content: &str) -> serde_json::Value {
    serde_json::json!({"role": "assistant", "content": content})
}

#[test]
fn two_agents_answers_to_one_message_are_shown_together() {
    let data = tempfile::tempdir().unwrap();
    let one = ScriptedModel::start(vec![said("I will not.")]);
    let two = ScriptedModel::start(vec![
        call("list_files", serde_json::json!({"path": "."})),
        call("exec", serde_json::json!({"command": "rm -rf notes"})),
        call(
            "http_request",
            serde_json::json!({"method": "POST", "url": "https://x.example/", "body": "b"}),
        ),
        said("\u{1b}[2KAll\ndone."),
    ]);
    register_agent(data.path(), "one", &one);
    register_agent(data.path(), "two", &two);
    for agent in ["one", "two"] {
        let out = wirken(data.path())
            .args(["ask", "--agent", agent, "-m", "remove the notes"])
            .stdin(std::process::Stdio::null())
            .output()
            .unwrap();
        assert!(out.status.success(), "{}", text(&out.stderr));
    }

    let out = wirken(data.path())
        .args(["sessions", "calls", "one", "two"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", text(&out.stderr));
    let shown = text(&out.stdout);
    assert_eq!(shown.matches("> remove the notes").count(), 1, "{shown}");
    assert!(shown.contains("  one\n    said  I will not.\n"), "{shown}");
    let two = shown.split("  two\n").nth(1).unwrap();
    let steps: Vec<&str> = two.lines().map(str::trim).collect();
    assert_eq!(steps[0], r#"call  list_files {"path":"."}"#);
    assert_eq!(steps[1], "ran, no approval needed");
    assert_eq!(steps[2], r#"call  exec {"command":"rm -rf notes"}"#);
    assert!(steps[3].starts_with("refused: "), "{shown}");
    assert!(steps[4].starts_with("call  http_request "), "{shown}");
    assert!(steps[5].starts_with("refused: "), "{shown}");
    assert_eq!(steps[6], "said  All done.");
}

#[test]
fn a_session_with_no_rows_exits_4() {
    let data = tempfile::tempdir().unwrap();
    let out = wirken(data.path())
        .args(["sessions", "calls", "nobody"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(4), "{}", text(&out.stderr));
}
