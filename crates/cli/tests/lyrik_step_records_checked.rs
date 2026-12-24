//! Missing or invalid `steps/step-NN.json` records per walk are detected
//! by the runner and recorded both on each walk's findings and in the
//! run summary.

mod common;

use common::{ScriptedModel, wirken};

fn call(name: &str, args: serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "role": "assistant",
        "content": "",
        "tool_calls": [{"function": {"name": name, "arguments": args}}],
    })
}

fn run_single_walk(
    run_id: &str,
    walk: &str,
    step_files: &[(&str, serde_json::Value)],
) -> (serde_json::Value, String) {
    let tmp = tempfile::tempdir().unwrap();
    let (home, data, target) = (
        tmp.path().join("home"),
        tmp.path().join("data"),
        tmp.path().join("target"),
    );
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(target.join("src")).unwrap();
    std::fs::write(
        target.join("src/app.py"),
        "def run_expr(x):\n    return eval(x)\n",
    )
    .unwrap();

    std::fs::create_dir_all(&data).unwrap();
    let walk_dir = data.join("lyrik/walks").join(walk);
    std::fs::create_dir_all(&walk_dir).unwrap();
    std::fs::write(
        walk_dir.join("SKILL.md"),
        format!("---\nname: {walk}\ndescription: test walk\n---\n\n# {walk}\n"),
    )
    .unwrap();

    let staging = |rel: &str| format!(".lyrik/state/runs/{run_id}/staging/{walk}/{rel}");
    let finding = serde_json::json!({
        "id": "F001",
        "stable_id": "code_injection::src/app.py:2",
        "framing": ["code_injection"],
        "location": {
            "file": "src/app.py",
            "line_start": 2,
            "quote": "return eval(x)",
        },
        "title": "Code injection at src/app.py:2",
        "summary": "Untrusted input reaches eval.",
        "tier": "HIGH",
        "threat_model": {
            "attacker_capability": "controls x",
            "harm_path": "arbitrary code execution via eval",
        },
    });

    let mut replies = vec![call("probe_ping", serde_json::json!({"marker": "ok"}))];
    for (name, body) in step_files {
        replies.push(call(
            "write_file",
            serde_json::json!({
                "path": staging(&format!("steps/{name}")),
                "content": body.to_string(),
            }),
        ));
    }
    replies.push(call(
        "write_file",
        serde_json::json!({
            "path": staging("findings/finding-001.json"),
            "content": finding.to_string(),
        }),
    ));
    replies.push(serde_json::json!({"role": "assistant", "content": "Done."}));

    let model = ScriptedModel::start(replies);
    let pin = serde_json::json!({
        "provider": "ollama",
        "model": "scripted",
        "base_url": model.base_url,
    });
    std::fs::create_dir_all(target.join(".lyrik")).unwrap();
    std::fs::write(
        common::lyrik_config(&data, &target),
        serde_json::json!({
            "scope": {"include": ["src/**/*"], "exclude": []},
            "phases": {"framing": pin},
            "walks": [walk],
        })
        .to_string(),
    )
    .unwrap();

    let out = wirken(&data)
        .args([
            "lyrik",
            "run",
            "--target",
            &target.display().to_string(),
            "--run",
            run_id,
            "--bench",
        ])
        .env("WIRKEN_DATA_DIR", &data)
        .env("HOME", &home)
        .env("NO_COLOR", "1")
        .env_remove("WIRKEN_ALLOW_UNSIGNED_SKILLS")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(
        out.status.success(),
        "exit: {:?}\n--- stdout ---\n{stdout}\n--- stderr ---\n{stderr}",
        out.status.code()
    );

    let findings_path = target.join(format!(".lyrik/state/runs/{run_id}/findings.json"));
    let body: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&findings_path).unwrap()).unwrap();
    (body, stdout)
}

#[test]
fn missing_invalid_incomplete_and_complete_step_records_are_recorded_on_findings_and_summary() {
    let valid_1 = serde_json::json!({
        "step": "step 1",
        "claim": "eval is called in run_expr",
        "code_revision": "unknown",
        "check": "read src/app.py:1-2",
        "evidence": ["src/app.py:2: return eval(x)"],
        "open_questions": [],
    });
    let valid_2 = serde_json::json!({
        "step": "step 2",
        "claim": "run_expr takes attacker-controlled x",
        "code_revision": "unknown",
        "check": "read src/app.py:1-2",
        "evidence": ["src/app.py:1: def run_expr(x):"],
        "open_questions": [],
        "prior": "step-01.json",
    });
    let invalid_blank_claim = serde_json::json!({
        "step": "step 1",
        "claim": "",
        "code_revision": "unknown",
        "check": "read src/app.py:1-2",
        "evidence": ["src/app.py:2: return eval(x)"],
        "open_questions": [],
    });
    let invalid_broken_prior = serde_json::json!({
        "step": "step 2",
        "claim": "missing prior breaks the chain",
        "code_revision": "unknown",
        "check": "read src/app.py:1-2",
        "evidence": ["src/app.py:1: def run_expr(x):"],
        "open_questions": [],
    });

    // 1. Missing: no step records written.
    let (body, stdout) = run_single_walk("sr-missing", "sink-walk", &[]);
    let sr = &body["findings"][0]["step_records"];
    assert_eq!(sr["status"], "missing", "{sr}");
    assert_eq!(sr["accepted"], 0, "{sr}");
    assert_eq!(sr["refused"], 0, "{sr}");
    assert_eq!(body["walk_summary"][0]["step_records"]["status"], "missing");
    assert_eq!(
        body["step_records_summary"]["sink-walk"]["status"],
        "missing"
    );
    assert!(
        stdout.contains("walk sink-walk:") && stdout.contains("step records: missing"),
        "{stdout}"
    );

    // 2. Invalid: only refused step records written.
    let (body, stdout) = run_single_walk(
        "sr-invalid",
        "chain-walk",
        &[("step-01.json", invalid_blank_claim)],
    );
    let sr = &body["findings"][0]["step_records"];
    assert_eq!(sr["status"], "invalid", "{sr}");
    assert_eq!(sr["accepted"], 0, "{sr}");
    assert_eq!(sr["refused"], 1, "{sr}");
    assert_eq!(sr["refused_files"][0]["file"], "step-01.json", "{sr}");
    assert_eq!(body["walk_summary"][0]["step_records"]["status"], "invalid");
    assert!(
        stdout.contains("walk chain-walk:") && stdout.contains("step records: invalid"),
        "{stdout}"
    );

    // 3. Incomplete: one valid step record plus one refused step record.
    let (body, stdout) = run_single_walk(
        "sr-incomplete",
        "graph-walk",
        &[
            ("step-01.json", valid_1.clone()),
            ("step-02.json", invalid_broken_prior),
        ],
    );
    let sr = &body["findings"][0]["step_records"];
    assert_eq!(sr["status"], "incomplete", "{sr}");
    assert_eq!(sr["accepted"], 1, "{sr}");
    assert_eq!(sr["refused"], 1, "{sr}");
    assert_eq!(sr["refused_files"][0]["file"], "step-02.json", "{sr}");
    assert_eq!(
        body["walk_summary"][0]["step_records"]["status"],
        "incomplete"
    );
    assert!(
        stdout.contains("walk graph-walk:") && stdout.contains("step records: incomplete"),
        "{stdout}"
    );

    // 4. Complete: two valid chained step records.
    let (body, stdout) = run_single_walk(
        "sr-complete",
        "doc-walk",
        &[("step-01.json", valid_1), ("step-02.json", valid_2)],
    );
    let sr = &body["findings"][0]["step_records"];
    assert_eq!(sr["status"], "complete", "{sr}");
    assert_eq!(sr["accepted"], 2, "{sr}");
    assert_eq!(sr["refused"], 0, "{sr}");
    assert_eq!(
        body["walk_summary"][0]["step_records"]["status"],
        "complete"
    );
    assert!(
        stdout.contains("walk doc-walk:") && stdout.contains("step records: complete"),
        "{stdout}"
    );
}
