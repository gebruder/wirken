//! A `wirken lyrik run` walk runs under the run's own skills, and a
//! refused call skips a step rather than ending the run. The refused
//! calls a walk reports are the ones on the chain, however its turn
//! ended.
//!
//! Driven through the binary: a target with one walk selected, a
//! scripted model making the calls a walk would, and a shared skills
//! directory holding a skill that grants writes across the whole
//! workspace. The run's agents never attach it.

mod common;

use std::path::Path;

use common::{ScriptedModel, wirken, write_skill};

const RUN: &str = "refusals";

fn call(name: &str, args: serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "role": "assistant",
        "content": "",
        "tool_calls": [{"function": {"name": name, "arguments": args}}],
    })
}

fn write_target(data: &Path, target: &Path, model: &ScriptedModel) {
    std::fs::create_dir_all(target.join("src")).unwrap();
    std::fs::write(target.join("src/auth.c"), "int check(void) { return 0; }\n").unwrap();
    let pin = serde_json::json!({
        "provider": "ollama", "model": "scripted", "base_url": model.base_url, "temperature": 0.0,
    });
    std::fs::create_dir_all(target.join(".lyrik")).unwrap();
    std::fs::write(
        common::lyrik_config(data, target),
        serde_json::json!({
            "bench_mode": true,
            "scope": {"include": ["src/**/*"], "exclude": []},
            "phases": {
                "articulate": pin, "rubric": pin, "recon": pin,
                "framing": pin, "score": pin, "exploit": pin,
            },
            "walks": ["sink-walk"],
        })
        .to_string(),
    )
    .unwrap();
}

#[test]
fn a_refused_exec_is_skipped_and_writes_stay_under_lyrik() {
    let tmp = tempfile::tempdir().unwrap();
    let (home, data, target) = (
        tmp.path().join("home"),
        tmp.path().join("data"),
        tmp.path().join("target"),
    );
    // A Lyrik run gives its agents `exec` only under gVisor or Kata.
    std::fs::create_dir_all(&data).unwrap();
    std::fs::write(data.join("sandbox.json"), r#"{"mode":"gvisor"}"#).unwrap();
    // The walk body, where `lyrik` reads walks from.
    let walk = data.join("lyrik/walks/sink-walk");
    std::fs::create_dir_all(&walk).unwrap();
    std::fs::write(
        walk.join("SKILL.md"),
        "---\nname: sink-walk\ndescription: test walk\n---\n\n# sink-walk\n\nWalk sinks.\n",
    )
    .unwrap();
    // A shared skill granting workspace-wide writes, as `notes` does.
    write_skill(
        &data.join("skills/notes"),
        "notes",
        &["write_file"],
        "Writes anywhere in the workspace.",
    );
    std::fs::write(
        data.join("skills/notes/SKILL.md"),
        std::fs::read_to_string(data.join("skills/notes/SKILL.md"))
            .unwrap()
            .replace(
                "  inference:",
                "    write_paths: [\"<workspace>\"]\n  inference:",
            ),
    )
    .unwrap();
    for stale in ["SKILL.sig", "SKILL.pub"] {
        std::fs::remove_file(data.join("skills/notes").join(stale)).unwrap();
    }
    wirken_agent::bundled_skills::stage_sign_skill_dir(&data.join("skills/notes")).unwrap();

    let finding = format!(".lyrik/state/runs/{RUN}/staging/sink-walk/findings/finding-001.json");
    let model = ScriptedModel::start(vec![
        // The preflight probe.
        call("probe_ping", serde_json::json!({"marker": "ok"})),
        // The walk: an exec the gate refuses, a write outside `.lyrik`,
        // a staged finding, a reply.
        call(
            "exec",
            serde_json::json!({"command": "git log -p -- src/auth.c"}),
        ),
        call(
            "write_file",
            serde_json::json!({"path": "PROMOTED.md", "content": "outside"}),
        ),
        call(
            "write_file",
            serde_json::json!({
                "path": finding,
                "content": r#"{"location": {"file": "src/auth.c", "line_start": 1}}"#,
            }),
        ),
        serde_json::json!({"role": "assistant", "content": "Done."}),
    ]);
    write_target(&data, &target, &model);

    let out = wirken(&data)
        .env("HOME", &home)
        .args(["lyrik", "run", "--bench", "--target"])
        .arg(&target)
        .args(["--run", RUN])
        .output()
        .unwrap();
    let report = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        out.status.success(),
        "a refused exec must not fail the run: {report}"
    );

    // The walk reports the step it skipped, and completed.
    let audit =
        std::fs::read_to_string(target.join(format!(".lyrik/state/runs/{RUN}/audit.log"))).unwrap();
    // The dispatch row keeps its keys: where the run's skills come
    // from, how many it attached, and which.
    let dispatch: serde_json::Value = audit
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .find(|e| e["event"] == "lyrik.dispatch.started")
        .unwrap_or_else(|| panic!("no dispatch.started row:\n{audit}"));
    assert!(
        dispatch["detail"]["skills_dir"]
            .as_str()
            .is_some_and(|d| d.ends_with("lyrik-skill")),
        "{dispatch}"
    );
    assert_eq!(dispatch["detail"]["skills_loaded"], 2, "{dispatch}");
    assert_eq!(
        dispatch["detail"]["skills_attached"],
        serde_json::json!(["lyrik", "sink-walk"]),
        "{dispatch}"
    );
    let completed: serde_json::Value = audit
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .find(|e| e["event"] == "lyrik.walk.completed")
        .unwrap_or_else(|| panic!("no walk.completed row:\n{audit}"));
    assert_eq!(completed["detail"]["status"], "turn_ended", "{completed}");
    assert_eq!(
        completed["detail"]["skipped"],
        serde_json::json!(["exec (shell:git)"]),
        "{completed}"
    );

    // Own skills only: the shared skill's workspace-wide grant is not
    // the run's, so the write outside `.lyrik` was refused, and the
    // staged finding went through.
    assert!(!target.join("PROMOTED.md").exists());
    let db = rusqlite::Connection::open(data.join("audit.db")).unwrap();
    let writes: Vec<(String, bool)> = db
        .prepare(
            "SELECT json_extract(payload, '$.output'), json_extract(payload, '$.success')
               FROM session_events
              WHERE json_extract(payload, '$.kind') = 'tool_result'
                AND json_extract(payload, '$.tool_name') = 'write_file'
              ORDER BY seq",
        )
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(writes.len(), 2, "{writes:?}");
    assert!(
        !writes[0].1 && writes[0].0.contains("PROMOTED.md"),
        "{writes:?}"
    );
    assert!(
        writes[1].1 && writes[1].0.contains("finding-001.json"),
        "{writes:?}"
    );

    // The refusal is on the chain.
    let denied: i64 = db
        .query_row(
            "SELECT COUNT(*) FROM session_events
              WHERE json_extract(payload, '$.kind') = 'permission_denied'
                AND json_extract(payload, '$.tool') = 'exec'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(denied, 1);
}

fn audit_row(target: &Path, event: &str) -> serde_json::Value {
    let audit =
        std::fs::read_to_string(target.join(format!(".lyrik/state/runs/{RUN}/audit.log"))).unwrap();
    audit
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .find(|e| e["event"] == event)
        .unwrap_or_else(|| panic!("no {event} row:\n{audit}"))["detail"]
        .clone()
}

/// A walk stopped at the tool round limit still reports the calls
/// that were refused in that turn, and the run's count is the number
/// of `permission_denied` rows on the chain.
#[test]
fn a_walk_stopped_at_the_round_limit_reports_its_refused_calls() {
    let tmp = tempfile::tempdir().unwrap();
    let (home, data, target) = (
        tmp.path().join("home"),
        tmp.path().join("data"),
        tmp.path().join("target"),
    );
    // A Lyrik run gives its agents `exec` only under gVisor or Kata.
    std::fs::create_dir_all(&data).unwrap();
    std::fs::write(data.join("sandbox.json"), r#"{"mode":"gvisor"}"#).unwrap();
    let walk = data.join("lyrik/walks/sink-walk");
    std::fs::create_dir_all(&walk).unwrap();
    std::fs::write(
        walk.join("SKILL.md"),
        "---\nname: sink-walk\ndescription: test walk\n---\n\n# sink-walk\n\nWalk sinks.\n",
    )
    .unwrap();

    // The probe, a refused exec, then tool calls until the turn is
    // stopped: twenty model calls in the walk's one turn.
    let mut replies = vec![
        call("probe_ping", serde_json::json!({"marker": "ok"})),
        call(
            "exec",
            serde_json::json!({"command": "git log -p -- src/auth.c"}),
        ),
    ];
    replies.extend((0..19).map(|_| call("list_files", serde_json::json!({}))));
    let model = ScriptedModel::start(replies);
    write_target(&data, &target, &model);

    let out = wirken(&data)
        .env("HOME", &home)
        .args(["lyrik", "run", "--bench", "--target"])
        .arg(&target)
        .args(["--run", RUN])
        .output()
        .unwrap();
    let report = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let completed = audit_row(&target, "lyrik.walk.completed");
    assert_eq!(completed["status"], "incomplete", "{completed}\n{report}");
    assert_eq!(completed["tool_rounds"], 20, "{completed}");

    let db = rusqlite::Connection::open(data.join("audit.db")).unwrap();
    let denied: i64 = db
        .query_row(
            "SELECT COUNT(*) FROM session_events
              WHERE json_extract(payload, '$.kind') = 'permission_denied'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(denied, 1, "one refused call on the chain");

    assert_eq!(completed["denials"], denied, "{completed}");
    assert_eq!(
        completed["skipped"],
        serde_json::json!(["exec (shell:git)"]),
        "{completed}"
    );
    let dispatch = audit_row(&target, "lyrik.dispatch.completed");
    assert_eq!(dispatch["denials"], denied, "{dispatch}");
}

/// Every model call of a per-walk run says on its chain rows what it
/// was for: the walk's name on the walk's calls, `probe` on the
/// preflight probe, on the request and on its response.
#[test]
fn model_call_rows_name_the_walk_they_were_made_for() {
    let tmp = tempfile::tempdir().unwrap();
    let (home, data, target) = (
        tmp.path().join("home"),
        tmp.path().join("data"),
        tmp.path().join("target"),
    );
    // A Lyrik run gives its agents `exec` only under gVisor or Kata.
    std::fs::create_dir_all(&data).unwrap();
    std::fs::write(data.join("sandbox.json"), r#"{"mode":"gvisor"}"#).unwrap();
    let walk = data.join("lyrik/walks/sink-walk");
    std::fs::create_dir_all(&walk).unwrap();
    std::fs::write(
        walk.join("SKILL.md"),
        "---\nname: sink-walk\ndescription: test walk\n---\n\n# sink-walk\n\nWalk sinks.\n",
    )
    .unwrap();
    let model = ScriptedModel::start(vec![
        call("probe_ping", serde_json::json!({"marker": "ok"})),
        call("list_files", serde_json::json!({})),
        serde_json::json!({"role": "assistant", "content": "Done."}),
    ]);
    write_target(&data, &target, &model);

    let out = wirken(&data)
        .env("HOME", &home)
        .args(["lyrik", "run", "--bench", "--target"])
        .arg(&target)
        .args(["--run", RUN])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let db = rusqlite::Connection::open(data.join("audit.db")).unwrap();
    let steps: Vec<(String, Option<String>)> = db
        .prepare(
            "SELECT json_extract(payload, '$.kind'), json_extract(payload, '$.step')
               FROM session_events
              WHERE json_extract(payload, '$.kind') IN ('llm_request', 'llm_response')
              ORDER BY seq",
        )
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    // The walk listed files, said it was done and staged nothing. Its
    // row says its turn ended, which is all that happened.
    let completed = audit_row(&target, "lyrik.walk.completed");
    assert_eq!(completed["status"], "turn_ended", "{completed}");
    assert_eq!(completed["findings_staged"], 0, "{completed}");
    let row = |kind: &str, step: &str| (kind.to_string(), Some(step.to_string()));
    assert_eq!(
        steps,
        [
            row("llm_request", "probe"),
            row("llm_response", "probe"),
            row("llm_request", "sink-walk"),
            row("llm_response", "sink-walk"),
            row("llm_request", "sink-walk"),
            row("llm_response", "sink-walk"),
        ]
    );
}

/// The tool rounds a walk's turn gets are the operator's to set:
/// `walk_tool_rounds` in the data directory's `lyrik.json`. A walk
/// that needs more than the default twenty gets them, and one that
/// uses its rounds up is stopped at the number set.
#[test]
fn a_walks_round_limit_is_the_operators_setting() {
    let run = |rounds: u32, calls: usize| -> serde_json::Value {
        let tmp = tempfile::tempdir().unwrap();
        let (home, data, target) = (
            tmp.path().join("home"),
            tmp.path().join("data"),
            tmp.path().join("target"),
        );
        // A Lyrik run gives its agents `exec` only under gVisor or Kata.
        std::fs::create_dir_all(&data).unwrap();
        std::fs::write(data.join("sandbox.json"), r#"{"mode":"gvisor"}"#).unwrap();
        let walk = data.join("lyrik/walks/sink-walk");
        std::fs::create_dir_all(&walk).unwrap();
        std::fs::write(
            walk.join("SKILL.md"),
            "---\nname: sink-walk\ndescription: test walk\n---\n\n# sink-walk\n\nWalk sinks.\n",
        )
        .unwrap();
        std::fs::write(
            data.join("lyrik.json"),
            format!(r#"{{"walk_tool_rounds": {rounds}}}"#),
        )
        .unwrap();
        let mut replies = vec![call("probe_ping", serde_json::json!({"marker": "ok"}))];
        replies.extend((0..calls).map(|_| call("list_files", serde_json::json!({}))));
        replies.push(serde_json::json!({"role": "assistant", "content": "Done."}));
        let model = ScriptedModel::start(replies);
        write_target(&data, &target, &model);
        let out = wirken(&data)
            .env("HOME", &home)
            .args(["lyrik", "run", "--bench", "--target"])
            .arg(&target)
            .args(["--run", RUN])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        // The staged walk is told the number it has.
        let staged = std::fs::read_to_string(target.join(format!(
            ".lyrik/state/runs/{RUN}/walks-skills/sink-walk/SKILL.md"
        )))
        .unwrap();
        assert!(
            staged.contains(&format!("This turn has at most {rounds} tool rounds")),
            "{staged}"
        );
        audit_row(&target, "lyrik.walk.completed")
    };
    // Twenty-two calls and a reply: past the default, inside the 25 set.
    let finished = run(25, 22);
    assert_eq!(finished["status"], "turn_ended", "{finished}");
    // Stopped at the number set, and the row says which.
    let stopped = run(3, 10);
    assert_eq!(stopped["status"], "incomplete", "{stopped}");
    assert_eq!(stopped["tool_rounds"], 3, "{stopped}");
}
