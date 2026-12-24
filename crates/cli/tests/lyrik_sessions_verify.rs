//! `wirken sessions verify` on `lyrik-<run-id>` sessions resolves the
//! run's target workspace and staged skills instead of falling back to
//! `provider.json`, the default workspace, and default skills. When it
//! cannot resolve or replay the run offline, it reports the session as
//! unverifiable with the reason and exits 6, never as verified (0) or
//! divergent (1).

mod common;

use std::path::Path;

use common::{ScriptedModel, wirken};

fn call(id: &str, name: &str, args: serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "role": "assistant",
        "content": "",
        "tool_calls": [{"id": id, "function": {"name": name, "arguments": args}}],
    })
}

fn run_lyrik_single_walk(data: &Path, home: &Path, target: &Path, run_id: &str) {
    std::fs::create_dir_all(home).unwrap();
    std::fs::create_dir_all(target.join("src")).unwrap();
    std::fs::write(
        target.join("src/app.py"),
        "def run_expr(x):\n    return eval(x)\n",
    )
    .unwrap();
    std::fs::create_dir_all(data).unwrap();
    let walk_dir = data.join("lyrik/walks/sink-walk");
    std::fs::create_dir_all(&walk_dir).unwrap();
    std::fs::write(
        walk_dir.join("SKILL.md"),
        "---\nname: sink-walk\ndescription: test walk\n---\n\n# sink-walk\n",
    )
    .unwrap();

    let model = ScriptedModel::start(vec![
        call(
            "call_probe",
            "probe_ping",
            serde_json::json!({"marker": "ok"}),
        ),
        call(
            "call_list",
            "list_files",
            serde_json::json!({"path": "src"}),
        ),
        call(
            "call_read",
            "read_file",
            serde_json::json!({"path": "src/app.py"}),
        ),
        serde_json::json!({"role": "assistant", "content": "Done."}),
    ]);
    let pin = serde_json::json!({
        "provider": "ollama",
        "model": "scripted",
        "base_url": model.base_url,
    });
    std::fs::create_dir_all(target.join(".lyrik")).unwrap();
    std::fs::write(
        common::lyrik_config(data, target),
        serde_json::json!({
            "scope": {"include": ["src/**/*"], "exclude": []},
            "phases": {"framing": pin},
            "walks": ["sink-walk"],
        })
        .to_string(),
    )
    .unwrap();

    let out = wirken(data)
        .args([
            "lyrik",
            "run",
            "--target",
            &target.display().to_string(),
            "--run",
            run_id,
            "--bench",
        ])
        .env("HOME", home)
        .env("NO_COLOR", "1")
        .env_remove("WIRKEN_ALLOW_UNSIGNED_SKILLS")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "lyrik run failed ({:?}):\n--- stdout ---\n{}\n--- stderr ---\n{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

fn verify_session(data: &Path, home: &Path, session_id: &str) -> (Option<i32>, String) {
    let out = wirken(data)
        .args(["sessions", "verify", session_id])
        .env("HOME", home)
        .env("NO_COLOR", "1")
        .env_remove("WIRKEN_ALLOW_UNSIGNED_SKILLS")
        .output()
        .unwrap();
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    (out.status.code(), combined)
}

#[test]
fn sessions_verify_resolves_lyrik_target_workspace_and_staged_skills_without_provider_json() {
    let tmp = tempfile::tempdir().unwrap();
    let (home, data, target) = (
        tmp.path().join("home"),
        tmp.path().join("data"),
        tmp.path().join("target"),
    );
    let run_id = "verify-ok";
    run_lyrik_single_walk(&data, &home, &target, run_id);

    // Ensure no provider.json exists in data_dir.
    assert!(!data.join("provider.json").exists());

    let (code, output) = verify_session(&data, &home, &format!("lyrik-{run_id}"));
    assert_eq!(code, Some(0), "expected exit 0:\n{output}");
    assert!(
        output.contains("events_divergent:    0"),
        "expected zero divergences:\n{output}"
    );
    assert!(
        output.contains("chain:               OK"),
        "expected OK chain:\n{output}"
    );
}

#[test]
fn sessions_verify_exits_6_unverifiable_when_staged_skills_or_target_missing() {
    let tmp = tempfile::tempdir().unwrap();
    let (home, data, target) = (
        tmp.path().join("home"),
        tmp.path().join("data"),
        tmp.path().join("target"),
    );
    let run_id = "verify-missing";
    run_lyrik_single_walk(&data, &home, &target, run_id);

    // Plant a decoy provider.json + default workspace to prove verify
    // never falls back to them for a lyrik-* session.
    std::fs::write(
        data.join("provider.json"),
        r#"{"provider":"ollama","model":"decoy","base_url":"http://127.0.0.1:11434/v1"}"#,
    )
    .unwrap();
    std::fs::create_dir_all(data.join("workspace")).unwrap();

    // 1. Remove the staged Lyrik skills directory.
    let staged_lyrik = target.join(format!(".lyrik/state/runs/{run_id}/lyrik-skill"));
    std::fs::remove_dir_all(&staged_lyrik).unwrap();

    let (code, output) = verify_session(&data, &home, &format!("lyrik-{run_id}"));
    assert_eq!(
        code,
        Some(6),
        "missing staged skills must exit 6 (unverifiable):\n{output}"
    );
    assert!(
        output.to_ascii_lowercase().contains("unverifiable"),
        "expected unverifiable message:\n{output}"
    );

    // 2. Remove the entire target workspace.
    std::fs::remove_dir_all(&target).unwrap();
    let (code, output) = verify_session(&data, &home, &format!("lyrik-{run_id}"));
    assert_eq!(
        code,
        Some(6),
        "missing target workspace must exit 6 (unverifiable):\n{output}"
    );
    assert!(
        output.to_ascii_lowercase().contains("unverifiable"),
        "expected unverifiable message:\n{output}"
    );
}

#[test]
fn sessions_verify_without_lyrik_run_metadata_never_falls_back_to_provider_json() {
    let tmp = tempfile::tempdir().unwrap();
    let (home, data, target) = (
        tmp.path().join("home"),
        tmp.path().join("data"),
        tmp.path().join("target"),
    );
    let run_id = "verify-no-meta";
    run_lyrik_single_walk(&data, &home, &target, run_id);

    std::fs::write(
        data.join("provider.json"),
        r#"{"provider":"ollama","model":"decoy","base_url":"http://127.0.0.1:11434/v1"}"#,
    )
    .unwrap();
    std::fs::create_dir_all(data.join("workspace")).unwrap();

    let runs_meta = data.join("lyrik/runs");
    if runs_meta.is_dir() {
        std::fs::remove_dir_all(&runs_meta).unwrap();
    }

    let (code, output) = verify_session(&data, &home, &format!("lyrik-{run_id}"));
    assert_eq!(
        code,
        Some(6),
        "missing run metadata must exit 6 (unverifiable), never fall back to provider.json:\n{output}"
    );
    assert!(
        output.to_ascii_lowercase().contains("unverifiable"),
        "expected unverifiable message:\n{output}"
    );
}

#[test]
fn sessions_verify_on_multi_walk_lyrik_run_exits_6_unverifiable_not_divergent() {
    let tmp = tempfile::tempdir().unwrap();
    let (home, data, target) = (
        tmp.path().join("home"),
        tmp.path().join("data"),
        tmp.path().join("target"),
    );
    let run_id = "verify-multi";
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(target.join("src")).unwrap();
    std::fs::write(target.join("src/a.py"), "x = 1\n").unwrap();
    std::fs::create_dir_all(&data).unwrap();
    for walk in ["sink-walk", "chain-walk"] {
        let dir = data.join("lyrik/walks").join(walk);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("SKILL.md"),
            format!("---\nname: {walk}\ndescription: test walk\n---\n\n# {walk}\n"),
        )
        .unwrap();
    }

    let model = ScriptedModel::start(vec![
        call(
            "call_probe",
            "probe_ping",
            serde_json::json!({"marker": "ok"}),
        ),
        serde_json::json!({"role": "assistant", "content": "walk 1 done."}),
        serde_json::json!({"role": "assistant", "content": "walk 2 done."}),
    ]);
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
            "walks": ["sink-walk", "chain-walk"],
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
        .env("HOME", &home)
        .env("NO_COLOR", "1")
        .env_remove("WIRKEN_ALLOW_UNSIGNED_SKILLS")
        .output()
        .unwrap();
    assert!(out.status.success());

    let (code, output) = verify_session(&data, &home, &format!("lyrik-{run_id}"));
    assert_eq!(
        code,
        Some(6),
        "interleaved multi-walk lyrik session must exit 6 (unverifiable), never 0 or 1:\n{output}"
    );
    assert!(
        output.contains("chain:               OK"),
        "expected OK chain:\n{output}"
    );
    assert!(
        output.to_ascii_lowercase().contains("unverifiable"),
        "expected unverifiable message:\n{output}"
    );
}
