//! Every runner-direct sandbox `exec` in a Lyrik run (`lyrik_cexec`,
//! the tracer, and the preprocessor/sandbox probes) lands on the run's
//! `SessionLog` with what ran (`AssistantToolCalls`) and where
//! (`ToolResult`, carrying `sandbox` when the container ran).
mod common;

use std::path::Path;

use common::{ScriptedModel, wirken};

const RUN: &str = "runner-sandbox-chain";

fn call(name: &str, args: serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "role": "assistant",
        "content": "",
        "tool_calls": [{"function": {"name": name, "arguments": args}}],
    })
}

fn chain_events(data: &Path) -> Vec<serde_json::Value> {
    let db = rusqlite::Connection::open(data.join("audit.db")).unwrap();
    db.prepare("SELECT payload FROM session_events ORDER BY seq")
        .unwrap()
        .query_map([], |r| r.get::<_, String>(0))
        .unwrap()
        .map(|p| serde_json::from_str(&p.unwrap()).unwrap())
        .collect()
}

#[test]
fn lyrik_cexec_and_cleanup_sandbox_calls_are_recorded_on_the_session_log() {
    let tmp = tempfile::tempdir().unwrap();
    let (home, data, target) = (
        tmp.path().join("home"),
        tmp.path().join("data"),
        tmp.path().join("target"),
    );
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&data).unwrap();
    // Enable gVisor so exec_refusal is None and lyrik_cexec attempts to
    // build/run the C driver and then clean up staging/cexec.
    std::fs::write(data.join("sandbox.json"), r#"{"mode":"gvisor"}"#).unwrap();

    let walk_dir = data.join("lyrik/walks/sink-walk");
    std::fs::create_dir_all(&walk_dir).unwrap();
    std::fs::write(
        walk_dir.join("SKILL.md"),
        "---\nname: sink-walk\ndescription: test walk\n---\n\n# sink-walk\n\nWalk.\n",
    )
    .unwrap();

    std::fs::create_dir_all(target.join("src")).unwrap();
    std::fs::write(
        target.join("src/buf.c"),
        "#include <stdlib.h>\n\
         int oob(const unsigned char *in, size_t n) {\n\
             char *p = malloc(4);\n\
             return (int)p[n];\n\
         }\n",
    )
    .unwrap();

    let staging = format!(".lyrik/state/runs/{RUN}/staging/sink-walk");
    let finding = serde_json::json!({
        "id": "F001",
        "stable_id": "heap_overflow::src/buf.c:4",
        "framing": ["heap_overflow"],
        "location": {
            "file": "src/buf.c",
            "line_start": 4,
            "quote": "return (int)p[n];",
        },
        "title": "Heap out-of-bounds read in oob",
        "summary": "p[n] reads past the 4-byte allocation.",
        "tier": "HIGH",
        "threat_model": {
            "attacker_capability": "supplies n > 4",
            "harm_path": "reads past heap buffer",
        },
    });
    let driver = serde_json::json!({
        "finding": "heap_overflow::src/buf.c:4",
        "call": "size_t n = 0; const unsigned char *b = lyrik_input(0, &n); oob(b, 64);",
        "inputs": ["00"],
    });

    let model = ScriptedModel::start(vec![
        call("probe_ping", serde_json::json!({"marker": "ok"})),
        call(
            "write_file",
            serde_json::json!({
                "path": format!("{staging}/findings/finding-001.json"),
                "content": finding.to_string(),
            }),
        ),
        call(
            "write_file",
            serde_json::json!({
                "path": format!("{staging}/drivers/driver-001.json"),
                "content": driver.to_string(),
            }),
        ),
        serde_json::json!({"role": "assistant", "content": "Staged finding and driver."}),
    ]);

    let config = serde_json::json!({
        "scope": {"include": ["src/**/*"], "exclude": []},
        "phases": {
            "framing": {
                "provider": "ollama",
                "model": "scripted",
                "base_url": model.base_url,
                "temperature": 0.0,
            },
        },
        "walks": ["sink-walk"],
    });
    std::fs::write(common::lyrik_config(&data, &target), config.to_string()).unwrap();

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
    assert!(out.status.success(), "{report}");

    let events = chain_events(&data);
    let cexec_calls: Vec<&serde_json::Value> = events
        .iter()
        .filter(|e| {
            e["kind"] == "assistant_tool_calls"
                && e["step"].as_str() == Some("cexec")
                && e["calls"][0]["name"] == "exec"
        })
        .collect();
    assert!(
        !cexec_calls.is_empty(),
        "expected lyrik_cexec sandbox calls on the session log, got:\n{events:#?}"
    );

    let cleanup_calls: Vec<&serde_json::Value> = events
        .iter()
        .filter(|e| {
            e["kind"] == "assistant_tool_calls"
                && e["step"].as_str() == Some("cexec_cleanup")
                && e["calls"][0]["name"] == "exec"
        })
        .collect();
    assert!(
        !cleanup_calls.is_empty(),
        "expected lyrik_cexec cleanup sandbox call on the session log, got:\n{events:#?}"
    );

    // Every runner-direct call has a matching ToolResult row carrying
    // the sandbox location when the container ran.
    for call_row in cexec_calls.iter().chain(&cleanup_calls) {
        let call_id = call_row["calls"][0]["id"].as_str().unwrap();
        let args: serde_json::Value =
            serde_json::from_str(call_row["calls"][0]["arguments"].as_str().unwrap()).unwrap();
        assert!(
            args["command"].as_str().is_some_and(|c| !c.is_empty()),
            "missing command on call row: {call_row}"
        );
        let result = events
            .iter()
            .find(|e| e["kind"] == "tool_result" && e["call_id"] == call_id)
            .unwrap_or_else(|| panic!("missing tool_result for {call_id}"));
        assert_eq!(result["tool_name"], "exec");
        if common::runsc_registered() && result["sandbox"].is_object() {
            assert_eq!(result["sandbox"]["mode"], "gvisor", "{result}");
            assert!(
                result["sandbox"]["container_id"]
                    .as_str()
                    .is_some_and(|id| !id.is_empty()),
                "{result}"
            );
        }
    }
}
