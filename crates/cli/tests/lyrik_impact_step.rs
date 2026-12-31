//! After a per-walk run's findings are merged, the runner asks a model
//! with no tools what each finding's defect does. A stronger effect is
//! added to the finding's impact; the stated impact stays.
//!
//! Driven through the binary with a scripted model.

mod common;

use common::{ScriptedModel, wirken};

const STATED: &str = "the process evaluates a request field";

fn call(name: &str, args: serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "role": "assistant",
        "content": "",
        "tool_calls": [{"function": {"name": name, "arguments": args}}],
    })
}

fn say(text: impl ToString) -> serde_json::Value {
    serde_json::json!({"role": "assistant", "content": text.to_string()})
}

/// What a run came to: its finding, what the model received, the run's
/// output, and the exit code and output of `sessions verify`.
struct Ran {
    finding: serde_json::Value,
    received: Vec<common::Received>,
    report: String,
    verified: (Option<i32>, String),
}

fn run(run: &str, impact: serde_json::Value, answers: Vec<serde_json::Value>) -> Ran {
    let tmp = tempfile::tempdir().unwrap();
    let (home, data, target) = (
        tmp.path().join("home"),
        tmp.path().join("data"),
        tmp.path().join("target"),
    );
    std::fs::create_dir_all(&home).unwrap();
    let walk = data.join("lyrik/walks/sink-walk");
    std::fs::create_dir_all(&walk).unwrap();
    std::fs::write(
        walk.join("SKILL.md"),
        "---\nname: sink-walk\ndescription: test walk\n---\n\n# sink-walk\n",
    )
    .unwrap();
    std::fs::create_dir_all(target.join("src")).unwrap();
    std::fs::write(
        target.join("src/app.py"),
        "def run_expr(x):\n    return eval(x)\n",
    )
    .unwrap();
    let staged = serde_json::json!({
        "id": "sink-walk-1",
        "stable_id": "injection::src/app.py:2",
        "framing": ["injection"],
        "location": {"file": "src/app.py", "line_start": 2, "quote": "    return eval(x)"},
        "title": "eval of a request field",
        "summary": "run_expr() evaluates x",
        "tier": "MEDIUM",
        "threat_model": {"attacker_capability": "sends a request", "harm_path": STATED},
        "impact_trace": {"added": "written by the walk"},
    });
    let mut replies = vec![
        call("probe_ping", serde_json::json!({"marker": "ok"})),
        call(
            "write_file",
            serde_json::json!({
                "path": format!(".lyrik/state/runs/{run}/staging/sink-walk/findings/finding-001.json"),
                "content": staged.to_string(),
            }),
        ),
        say("Done."),
    ];
    replies.extend(answers);
    let model = ScriptedModel::start(replies);
    std::fs::create_dir_all(target.join(".lyrik")).unwrap();
    std::fs::write(
        common::lyrik_config(&data, &target),
        serde_json::json!({
            "phases": {"framing": {
                "provider": "ollama", "model": "scripted", "base_url": model.base_url,
            }},
            "walks": ["sink-walk"],
            "mode": "pentest",
            "scope": {"include": ["src/**/*"]},
            "impact": impact,
        })
        .to_string(),
    )
    .unwrap();
    let out = wirken(&data)
        .env("HOME", &home)
        .args(["lyrik", "run", "--bench", "--target"])
        .arg(&target)
        .args(["--run", run])
        .output()
        .unwrap();
    let report = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "{report}");
    let body: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(target.join(format!(".lyrik/state/runs/{run}/findings.json")))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(body["findings"].as_array().unwrap().len(), 1, "{report}");
    let verify = wirken(&data)
        .env("HOME", &home)
        .args(["sessions", "verify", &format!("lyrik-{run}")])
        .output()
        .unwrap();
    Ran {
        finding: body["findings"][0].clone(),
        received: model.received(),
        report,
        verified: (
            verify.status.code(),
            String::from_utf8_lossy(&verify.stdout).to_string(),
        ),
    }
}

fn answer(stronger: bool) -> serde_json::Value {
    say(serde_json::json!({
        "trace": [{"file": "src/app.py", "line": 2, "what": "evaluates x and returns the value"}],
        "stronger": stronger,
        "effects": ["data_disclosed"],
        "added": "the value is returned to the caller (src/app.py:2)",
    }))
}

#[test]
fn a_stronger_effect_is_added_and_the_stated_impact_stays() {
    // The first reply cannot be read, so the finding is sent again.
    let ran = run(
        "impact",
        serde_json::json!({}),
        vec![say("I cannot tell."), answer(true)],
    );
    let f = &ran.finding;
    assert_eq!(
        f["threat_model"]["harm_path"],
        format!("{STATED}\nTraced in the code: the value is returned to the caller (src/app.py:2)"),
        "{}",
        ran.report
    );
    assert_eq!(f["threat_model"]["attacker_capability"], "sends a request");
    assert_eq!(
        f["impact_trace"]["effects"],
        serde_json::json!(["data_disclosed"])
    );
    assert_eq!(f["impact_trace"]["trace"][0]["line"], 2);
    assert!(
        ran.report
            .contains("impact step: 1 finding(s), a stronger effect added to 1"),
        "{}",
        ran.report
    );
    // Each attempt is a conversation of its own, with no tools.
    for r in &ran.received[3..] {
        assert_eq!(common::offered_tools(&r.body), Vec::<String>::new());
        assert!(common::system_prompt(&r.body).starts_with("You check whether a code defect"));
        assert_eq!(r.body["messages"].as_array().unwrap().len(), 2);
    }
    assert_eq!(ran.received.len(), 5);
    let (code, text) = &ran.verified;
    assert_eq!(*code, Some(0), "{text}");
    assert!(text.contains("impact:1-2"), "{text}");
}

#[test]
fn a_finding_is_left_as_staged_when_no_stronger_effect_is_traced() {
    for (id, impact, answers, requests) in [
        ("weaker", serde_json::json!({}), vec![answer(false)], 4),
        ("off", serde_json::json!({"run": false}), vec![], 3),
        // The model stops answering: the run still ends well.
        ("gone", serde_json::json!({}), vec![], 3),
    ] {
        let ran = run(id, impact, answers);
        assert_eq!(ran.finding["threat_model"]["harm_path"], STATED, "{id}");
        assert!(ran.finding.get("impact_trace").is_none(), "{id}");
        assert_eq!(ran.received.len(), requests, "{id}: {}", ran.report);
        assert_eq!(
            ran.report.contains("impact step:"),
            id != "off",
            "{id}: {}",
            ran.report
        );
    }
}
