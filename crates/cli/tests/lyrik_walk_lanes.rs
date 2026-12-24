//! Per-walk session lanes for multi-walk Lyrik runs:
//! - a two-walk run verifies clean (exit 0) with both walks reported;
//! - changing one row in one walk's lane makes `sessions verify` report
//!   that walk as divergent and the other as clean (exit 1);
//! - run totals (model calls and cost) match the sum across all lanes.

mod common;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::Path;

use common::wirken;
use sha2::{Digest, Sha256};

/// Order-independent OpenAI-compatible loopback model server.
/// Routes each request by inspecting whether it is the preflight probe,
/// `sink-walk`, or `chain-walk`, and whether a tool result has already
/// been sent in that conversation, so concurrent walks run cleanly in
/// any scheduling order. Returns realistic token usage on every reply
/// so `gpt-4o-mini` produces non-zero recorded cost.
struct WalkRoutedModel {
    base_url: String,
}

impl WalkRoutedModel {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base_url = format!("http://{}/v1", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else {
                    return;
                };
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut req_line = String::new();
                if reader.read_line(&mut req_line).is_err() || req_line.is_empty() {
                    continue;
                }
                let mut content_len = 0usize;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).is_err() || line.trim().is_empty() {
                        break;
                    }
                    if let Some((name, val)) = line.split_once(':')
                        && name.trim().eq_ignore_ascii_case("content-length")
                    {
                        content_len = val.trim().parse().unwrap_or(0);
                    }
                }
                let mut body_bytes = vec![0u8; content_len];
                if content_len > 0 {
                    let _ = reader.read_exact(&mut body_bytes);
                }
                let req: serde_json::Value =
                    serde_json::from_slice(&body_bytes).unwrap_or_default();
                let messages = req["messages"].as_array().cloned().unwrap_or_default();
                let tool_results = messages.iter().filter(|m| m["role"] == "tool").count();
                let all_text: String = messages
                    .iter()
                    .filter_map(|m| m["content"].as_str())
                    .collect::<Vec<_>>()
                    .join("\n");

                let is_probe = req["tools"]
                    .as_array()
                    .is_some_and(|t| t.iter().any(|d| d["function"]["name"] == "probe_ping"));

                let (message, finish_reason, prompt_tokens, completion_tokens) = if is_probe {
                    (
                        serde_json::json!({
                            "role": "assistant",
                            "content": "",
                            "tool_calls": [{
                                "id": "call_probe",
                                "type": "function",
                                "function": {
                                    "name": "probe_ping",
                                    "arguments": "{\"marker\":\"ok\"}",
                                },
                            }],
                        }),
                        "tool_calls",
                        10_000u64,
                        2_000u64,
                    )
                } else if all_text.contains("WALK_TAG_SINK") {
                    if tool_results == 0 {
                        (
                            serde_json::json!({
                                "role": "assistant",
                                "content": "",
                                "tool_calls": [{
                                    "id": "call_sink_read",
                                    "type": "function",
                                    "function": {
                                        "name": "read_file",
                                        "arguments": "{\"path\":\"src/a.py\"}",
                                    },
                                }],
                            }),
                            "tool_calls",
                            40_000u64,
                            10_000u64,
                        )
                    } else {
                        (
                            serde_json::json!({
                                "role": "assistant",
                                "content": "sink-walk done.",
                            }),
                            "stop",
                            50_000u64,
                            12_000u64,
                        )
                    }
                } else if all_text.contains("WALK_TAG_CHAIN") {
                    if tool_results == 0 {
                        (
                            serde_json::json!({
                                "role": "assistant",
                                "content": "",
                                "tool_calls": [{
                                    "id": "call_chain_read",
                                    "type": "function",
                                    "function": {
                                        "name": "read_file",
                                        "arguments": "{\"path\":\"src/b.py\"}",
                                    },
                                }],
                            }),
                            "tool_calls",
                            30_000u64,
                            8_000u64,
                        )
                    } else {
                        (
                            serde_json::json!({
                                "role": "assistant",
                                "content": "chain-walk done.",
                            }),
                            "stop",
                            35_000u64,
                            9_000u64,
                        )
                    }
                } else {
                    (
                        serde_json::json!({
                            "role": "assistant",
                            "content": "Done.",
                        }),
                        "stop",
                        10_000u64,
                        2_000u64,
                    )
                };

                let reply = serde_json::json!({
                    "id": "chatcmpl-test",
                    "object": "chat.completion",
                    "model": "gpt-4o-mini",
                    "choices": [{
                        "index": 0,
                        "message": message,
                        "finish_reason": finish_reason,
                    }],
                    "usage": {
                        "prompt_tokens": prompt_tokens,
                        "completion_tokens": completion_tokens,
                        "total_tokens": prompt_tokens + completion_tokens,
                    },
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    reply.len(),
                    reply
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
        });
        Self { base_url }
    }
}

fn run_two_walk_lyrik(data: &Path, home: &Path, target: &Path, run_id: &str) {
    std::fs::create_dir_all(home).unwrap();
    std::fs::create_dir_all(target.join("src")).unwrap();
    std::fs::write(target.join("src/a.py"), "def alpha(x):\n    return x + 1\n").unwrap();
    std::fs::write(target.join("src/b.py"), "def beta(y):\n    return y * 2\n").unwrap();

    std::fs::create_dir_all(data).unwrap();
    for (walk, tag) in [
        ("sink-walk", "WALK_TAG_SINK"),
        ("chain-walk", "WALK_TAG_CHAIN"),
    ] {
        let dir = data.join("lyrik/walks").join(walk);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("SKILL.md"),
            format!("---\nname: {walk}\ndescription: test walk\n---\n\n# {walk}\n\n{tag}\n"),
        )
        .unwrap();
    }

    let model = WalkRoutedModel::start();
    // Loopback OpenAI endpoint is keyless (needs_api_key() == false) and
    // `gpt-4o-mini` has pricing in Wirken's pricing table.
    let pin = serde_json::json!({
        "provider": "openai",
        "model": "gpt-4o-mini",
        "base_url": model.base_url,
    });
    std::fs::create_dir_all(target.join(".lyrik")).unwrap();
    std::fs::write(
        common::lyrik_config(data, target),
        serde_json::json!({
            "scope": {"include": ["src/**/*"], "exclude": []},
            "phases": {"framing": pin},
            "walks": ["sink-walk", "chain-walk"],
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

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// Replace the `output` field of the first `tool_result` row in
/// `session_id` and re-chain `leaf_hash`/`prev_hash`/`hash` for that
/// lane so the hash chain remains valid while the recorded deterministic
/// tool output diverges from the workspace.
fn alter_one_tool_result_and_rechain(data: &Path, session_id: &str) {
    let db = rusqlite::Connection::open(data.join("audit.db")).unwrap();
    let rows: Vec<(i64, String)> = db
        .prepare("SELECT seq, payload FROM session_events WHERE session_id = ?1 ORDER BY seq")
        .unwrap()
        .query_map([session_id], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert!(
        !rows.is_empty(),
        "expected rows on walk lane '{session_id}', found none"
    );

    let mut mutated = false;
    let mut prev_hash = String::new();
    for (seq, mut payload) in rows {
        if !mutated {
            let mut v: serde_json::Value = serde_json::from_str(&payload).unwrap();
            if v["kind"] == "tool_result" && v["tool_name"] == "read_file" {
                v["output"] = serde_json::json!("TAMPERED OUTPUT THAT DOES NOT MATCH DISK\n");
                payload = serde_json::to_string(&v).unwrap();
                mutated = true;
            }
        }
        let leaf_hash = sha256_hex(payload.as_bytes());
        let mut chain_input = Vec::with_capacity(prev_hash.len() + leaf_hash.len());
        chain_input.extend_from_slice(prev_hash.as_bytes());
        chain_input.extend_from_slice(leaf_hash.as_bytes());
        let row_hash = sha256_hex(&chain_input);
        db.execute(
            "UPDATE session_events SET payload = ?1, leaf_hash = ?2, prev_hash = ?3, hash = ?4
              WHERE session_id = ?5 AND seq = ?6",
            rusqlite::params![payload, leaf_hash, prev_hash, row_hash, session_id, seq],
        )
        .unwrap();
        prev_hash = row_hash;
    }
    assert!(
        mutated,
        "expected a read_file tool_result row in lane '{session_id}'"
    );
}

#[test]
fn two_walk_run_verifies_clean_with_both_walks_reported() {
    let tmp = tempfile::tempdir().unwrap();
    let (home, data, target) = (
        tmp.path().join("home"),
        tmp.path().join("data"),
        tmp.path().join("target"),
    );
    let run_id = "two-walk-clean";
    run_two_walk_lyrik(&data, &home, &target, run_id);

    let (code, output) = verify_session(&data, &home, &format!("lyrik-{run_id}"));
    assert_eq!(code, Some(0), "two-walk run must verify clean:\n{output}");
    assert!(
        output.contains("sink-walk"),
        "verify output must report sink-walk:\n{output}"
    );
    assert!(
        output.contains("chain-walk"),
        "verify output must report chain-walk:\n{output}"
    );
    assert!(
        !output.contains("DIVERGENT"),
        "no walk should be divergent:\n{output}"
    );
}

#[test]
fn editing_one_row_in_one_walk_lane_reports_that_walk_divergent_and_the_other_clean() {
    let tmp = tempfile::tempdir().unwrap();
    let (home, data, target) = (
        tmp.path().join("home"),
        tmp.path().join("data"),
        tmp.path().join("target"),
    );
    let run_id = "two-walk-diverge";
    run_two_walk_lyrik(&data, &home, &target, run_id);

    let sink_lane = format!("lyrik-{run_id}/walk/sink-walk");
    alter_one_tool_result_and_rechain(&data, &sink_lane);

    let (code, output) = verify_session(&data, &home, &format!("lyrik-{run_id}"));
    assert_eq!(code, Some(1), "divergent walk lane must exit 1:\n{output}");

    // Split output into per-walk sections and assert sink-walk is
    // reported divergent while chain-walk is reported clean.
    let sink_pos = output
        .find("sink-walk")
        .unwrap_or_else(|| panic!("missing sink-walk in:\n{output}"));
    let chain_pos = output
        .find("chain-walk")
        .unwrap_or_else(|| panic!("missing chain-walk in:\n{output}"));
    let (sink_section, chain_section) = if sink_pos < chain_pos {
        (&output[sink_pos..chain_pos], &output[chain_pos..])
    } else {
        (&output[sink_pos..], &output[chain_pos..sink_pos])
    };
    assert!(
        sink_section.contains("DIVERGENT") || sink_section.contains("events_divergent:    1"),
        "sink-walk section must report divergence:\n{sink_section}"
    );
    assert!(
        chain_section.contains("events_divergent:    0")
            && chain_section.contains("chain:               OK"),
        "chain-walk section must report clean:\n{chain_section}"
    );
}

#[test]
fn two_walk_run_totals_match_sum_of_lanes() {
    let tmp = tempfile::tempdir().unwrap();
    let (home, data, target) = (
        tmp.path().join("home"),
        tmp.path().join("data"),
        tmp.path().join("target"),
    );
    let run_id = "two-walk-totals";
    run_two_walk_lyrik(&data, &home, &target, run_id);

    let findings_path = target.join(format!(".lyrik/state/runs/{run_id}/findings.json"));
    let body: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&findings_path).unwrap()).unwrap();

    let db = rusqlite::Connection::open(data.join("audit.db")).unwrap();
    let root_lane = format!("lyrik-{run_id}");
    let sink_lane = format!("lyrik-{run_id}/walk/sink-walk");
    let chain_lane = format!("lyrik-{run_id}/walk/chain-walk");

    let lane_counts = |lane: &str| -> (u64, u64, u64) {
        let reqs: i64 = db
            .query_row(
                "SELECT COUNT(*) FROM session_events
                  WHERE session_id = ?1 AND json_extract(payload, '$.kind') = 'llm_request'",
                [lane],
                |r| r.get(0),
            )
            .unwrap();
        let resps: i64 = db
            .query_row(
                "SELECT COUNT(*) FROM session_events
                  WHERE session_id = ?1 AND json_extract(payload, '$.kind') = 'llm_response'",
                [lane],
                |r| r.get(0),
            )
            .unwrap();
        let cost: i64 = db
            .query_row(
                "SELECT COALESCE(SUM(json_extract(payload, '$.total_cost_usd_micros')), 0)
                   FROM session_events
                  WHERE session_id = ?1 AND json_extract(payload, '$.kind') = 'llm_response'",
                [lane],
                |r| r.get(0),
            )
            .unwrap();
        (reqs as u64, resps as u64, cost as u64)
    };

    let (root_reqs, root_resps, root_cost) = lane_counts(&root_lane);
    let (sink_reqs, sink_resps, sink_cost) = lane_counts(&sink_lane);
    let (chain_reqs, chain_resps, chain_cost) = lane_counts(&chain_lane);

    // Every lane has its own model calls and recorded cost.
    assert!(root_reqs >= 1, "root lane should hold the preflight probe");
    assert_eq!(sink_reqs, 2, "sink-walk lane should hold 2 model calls");
    assert_eq!(chain_reqs, 2, "chain-walk lane should hold 2 model calls");
    assert!(sink_cost > 0, "sink-walk lane should have non-zero cost");
    assert!(chain_cost > 0, "chain-walk lane should have non-zero cost");

    let total_reqs = root_reqs + sink_reqs + chain_reqs;
    let total_resps = root_resps + sink_resps + chain_resps;
    let total_cost = root_cost + sink_cost + chain_cost;

    assert_eq!(
        body["inference"]["calls"].as_u64(),
        Some(total_reqs),
        "inference.calls must match sum of lanes: {}",
        body["inference"]
    );
    assert_eq!(
        body["cost"]["spend"]["calls"].as_u64(),
        Some(total_resps),
        "cost.spend.calls must match sum of lanes: {}",
        body["cost"]
    );
    assert_eq!(
        body["cost"]["spend"]["usd_micros"].as_u64(),
        Some(total_cost),
        "cost.spend.usd_micros must match sum of lanes: {}",
        body["cost"]
    );
    assert!(total_cost > 0);
}
