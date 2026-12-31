//! With `siblings.run` on, after a per-walk run's findings are merged, the runner lists the other
//! routes, methods and branches beside each finding in a PHP or JavaScript
//! file and asks a model with no tools which have the same flaw. Each one
//! is added to the report as a variant of the finding.
//!
//! Driven through the binary with a scripted model.

mod common;

use common::{ScriptedModel, wirken};

const ROUTES: &str = "Routes.add('GET', '/a', function(req, res) {\n  send(res, all());\n});\n\
    Routes.add('PUT', '/a/:id', function(req, res) {\n  store(req.body);\n});\n\
    Routes.add('GET', '/b', function(req, res) {\n  admin(req);\n  send(res, b());\n});\n";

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

/// A run whose walk stages one finding at `src/routes.js:2`: its findings,
/// what the model received, the output, and what `sessions verify` said.
fn run(
    run: &str,
    config: serde_json::Value,
    answers: Vec<serde_json::Value>,
) -> (
    Vec<serde_json::Value>,
    Vec<common::Received>,
    String,
    (Option<i32>, String),
) {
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
    std::fs::write(target.join("src/routes.js"), ROUTES).unwrap();
    let staged = serde_json::json!({
        "id": "sink-walk-1",
        "stable_id": "auth::src/routes.js:2",
        "framing": ["auth"],
        "location": {"file": "src/routes.js", "line_start": 2, "quote": "  send(res, all());"},
        "title": "GET /a has no login check",
        "summary": "the handler sends every record",
        "tier": "HIGH",
        "variant_of": "written by the walk",
        "threat_model": {"attacker_capability": "sends a request", "harm_path": "reads all"},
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
    let mut body = serde_json::json!({
        "phases": {"framing": {
            "provider": "ollama", "model": "scripted", "base_url": model.base_url,
        }},
        "walks": ["sink-walk"],
        "mode": "pentest",
        "scope": {"include": ["src/**/*"]},
        "impact": {"run": false},
    });
    for (k, v) in config.as_object().unwrap() {
        body[k] = v.clone();
    }
    std::fs::write(common::lyrik_config(&data, &target), body.to_string()).unwrap();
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
    let verify = wirken(&data)
        .env("HOME", &home)
        .args(["sessions", "verify", &format!("lyrik-{run}")])
        .output()
        .unwrap();
    (
        body["findings"].as_array().unwrap().clone(),
        model.received(),
        report,
        (
            verify.status.code(),
            String::from_utf8_lossy(&verify.stdout).to_string(),
        ),
    )
}

#[test]
fn a_sibling_with_the_same_flaw_is_added_as_a_variant() {
    let answer = serde_json::json!({"siblings": [
        {"n": 1, "applies": true, "line": 5, "quote": "store(req.body);",
         "title": "PUT /a/:id has no login check", "root_cause": "no check before the write",
         "attacker_control": "the body", "impact": "changes any record"},
        {"n": 2, "applies": false},
    ]});
    let (findings, received, report, (code, text)) = run(
        "siblings",
        serde_json::json!({"siblings": {"run": true}}),
        vec![say("I cannot tell."), say(answer)],
    );
    assert_eq!(findings.len(), 2, "{report}");
    let parent = findings
        .iter()
        .find(|f| f["location"]["line_start"] == 2)
        .unwrap();
    assert!(parent.get("variant_of").is_none(), "{parent}");
    let v = findings
        .iter()
        .find(|f| f["location"]["line_start"] == 5)
        .unwrap();
    assert_eq!(v["variant_of"], "auth::src/routes.js:2");
    assert_eq!(v["stable_id"], "auth::src/routes.js:5");
    assert_eq!(v["threat_model"]["harm_path"], "changes any record");
    assert_eq!(v["cvss_v4"]["status"], "missing");
    assert!(
        report.contains("sibling step: 1 finding(s) with siblings, 1 variant(s) added"),
        "{report}"
    );
    // The unreadable reply is asked again, each time with no tools.
    assert_eq!(received.len(), 5);
    for r in &received[3..] {
        assert_eq!(common::offered_tools(&r.body), Vec::<String>::new());
        assert!(r.body.to_string().contains("### Sibling 2: add GET /b"));
    }
    assert_eq!(code, Some(0), "{text}");
    assert!(text.contains("siblings:1-2"), "{text}");
}

#[test]
fn the_step_is_off_by_default_and_a_lost_model_adds_nothing() {
    for (id, config, says) in [
        (
            "off",
            serde_json::json!({"siblings": {"run": false}}),
            false,
        ),
        ("default", serde_json::json!({}), false),
        ("gone", serde_json::json!({"siblings": {"run": true}}), true),
    ] {
        let (findings, received, report, _) = run(id, config, vec![]);
        assert_eq!(findings.len(), 1, "{id}: {report}");
        assert_eq!(received.len(), 3, "{id}: {report}");
        assert_eq!(
            report.contains("sibling step: off (siblings.run is not true in the run config)"),
            !says,
            "{id}: {report}"
        );
        assert_eq!(
            report.contains("0 variant(s) added"),
            says,
            "{id}: {report}"
        );
    }
}
