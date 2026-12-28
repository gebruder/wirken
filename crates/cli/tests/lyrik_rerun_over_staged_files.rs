//! A run that ends before its findings are aggregated leaves them staged.
//! A second run with the same `--run` value is refused, so none of them
//! reaches its `findings.json`.

mod common;

use std::path::Path;
use std::process::Output;

use common::{ScriptedModel, wirken};

const RUN: &str = "r1";

fn call(name: &str, args: serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "role": "assistant",
        "content": "",
        "tool_calls": [{"function": {"name": name, "arguments": args}}],
    })
}

/// Stage one finding titled `title` as `finding-<n>.json`.
fn stage(run: &str, n: u32, title: &str) -> serde_json::Value {
    call(
        "write_file",
        serde_json::json!({
            "path": format!(".lyrik/state/runs/{run}/staging/findings/finding-00{n}.json"),
            "content": serde_json::json!({
                "id": format!("F00{n}"),
                "stable_id": format!("auth::src/auth.c:{n}"),
                "framing": ["auth"],
                "location": {"file": "src/auth.c", "line_start": n},
                "title": title,
                "summary": "stub",
                "tier": "LOW",
            }).to_string(),
        }),
    )
}

/// One run against a model that gives `replies` and then is gone.
fn run(root: &Path, run: &str, replies: Vec<serde_json::Value>) -> Output {
    let (home, data, target) = (root.join("home"), root.join("data"), root.join("target"));
    for dir in [&home, &target.join("src"), &target.join(".lyrik")] {
        std::fs::create_dir_all(dir).unwrap();
    }
    std::fs::write(
        target.join("src/auth.c"),
        "int check(void) { return 0; }\nint more(void) { return 1; }\n",
    )
    .unwrap();
    let mut script = vec![call("probe_ping", serde_json::json!({"marker": "ok"}))];
    script.extend(replies);
    let model = ScriptedModel::start(script);
    std::fs::write(
        common::lyrik_config(&data, &target),
        serde_json::json!({"bench_mode": true, "phases": {"framing": {
            "provider": "ollama", "model": "scripted",
            "base_url": model.base_url, "temperature": 0.0,
        }}})
        .to_string(),
    )
    .unwrap();
    wirken(&data)
        .env("HOME", &home)
        .args(["lyrik", "run", "--bench", "--target"])
        .arg(&target)
        .args(["--run", run])
        .output()
        .unwrap()
}

fn text(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

fn done() -> serde_json::Value {
    serde_json::json!({"role": "assistant", "content": "Done."})
}

#[test]
fn findings_a_dead_run_staged_never_reach_a_later_run() {
    let tmp = tempfile::tempdir().unwrap();
    let runs = tmp.path().join("target/.lyrik/state/runs");
    let staged = runs.join(RUN).join("staging/findings/finding-009.json");

    // What a run killed after staging leaves behind.
    std::fs::create_dir_all(staged.parent().unwrap()).unwrap();
    let call = stage(RUN, 2, "from the dead run");
    let content = call["tool_calls"][0]["function"]["arguments"]["content"].as_str();
    std::fs::write(&staged, content.unwrap()).unwrap();

    let again = run(
        tmp.path(),
        RUN,
        vec![stage(RUN, 1, "from this run"), done()],
    );
    let findings = runs.join(RUN).join("findings.json");
    if let Ok(body) = std::fs::read_to_string(&findings) {
        assert!(!body.contains("from the dead run"), "{body}");
    }
    assert!(!again.status.success(), "{}", text(&again));
    assert!(text(&again).contains("--run"), "{}", text(&again));
    assert!(staged.is_file(), "the staged file is left for the operator");
    assert!(!runs.join(RUN).join("audit.log").exists());

    // Another value runs, and holds its own finding alone.
    let fresh = run(
        tmp.path(),
        "r2",
        vec![stage("r2", 1, "from this run"), done()],
    );
    assert!(fresh.status.success(), "{}", text(&fresh));
    let body = std::fs::read_to_string(runs.join("r2/findings.json")).unwrap();
    assert!(body.contains("from this run"));
    assert!(!body.contains("from the dead run"));
}
