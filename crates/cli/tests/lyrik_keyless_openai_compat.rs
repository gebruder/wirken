//! `wirken lyrik run` on keyless OpenAI-compatible providers (`custom`,
//! `privatemode`, and `openai` on loopback) runs without a vault entry
//! or dummy API key, while a hosted provider that requires a key still
//! fails closed when its key is absent.
mod common;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::sync::{Arc, Mutex};

use common::wirken;

type ReceivedRequests = Arc<Mutex<Vec<(String, Option<String>)>>>;

/// A loopback server speaking OpenAI `/v1/chat/completions`. Records
/// each request path and whether an `Authorization` header was sent.
struct OpenAiScriptedModel {
    base_url: String,
    received: ReceivedRequests,
}

impl OpenAiScriptedModel {
    fn start(replies: Vec<serde_json::Value>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base_url = format!("http://{}/v1", listener.local_addr().unwrap());
        let received = Arc::new(Mutex::new(Vec::new()));
        let log = received.clone();
        std::thread::spawn(move || {
            for message in replies {
                let Ok((mut stream, _)) = listener.accept() else {
                    return;
                };
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut request_line = String::new();
                reader.read_line(&mut request_line).unwrap();
                let path = request_line
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or_default()
                    .to_string();
                let mut length = 0usize;
                let mut auth = None;
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    if line == "\r\n" || line.is_empty() {
                        break;
                    }
                    let lower = line.to_ascii_lowercase();
                    if let Some(v) = lower.strip_prefix("content-length:") {
                        length = v.trim().parse().unwrap();
                    } else if lower.starts_with("authorization:") {
                        auth = Some(
                            line.split_once(':')
                                .map(|(_, v)| v.trim().to_string())
                                .unwrap_or_default(),
                        );
                    }
                }
                let mut body = vec![0u8; length];
                reader.read_exact(&mut body).unwrap();
                log.lock().unwrap().push((path, auth));
                let reply = serde_json::json!({
                    "id": "chatcmpl-test",
                    "object": "chat.completion",
                    "model": "scripted-compat",
                    "choices": [{
                        "index": 0,
                        "message": message,
                        "finish_reason": if message.get("tool_calls").is_some() {
                            "tool_calls"
                        } else {
                            "stop"
                        },
                    }],
                    "usage": {
                        "prompt_tokens": 10,
                        "completion_tokens": 5,
                        "total_tokens": 15,
                    },
                })
                .to_string();
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                     Content-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                    reply.len()
                )
                .unwrap();
                stream.flush().unwrap();
            }
        });
        Self { base_url, received }
    }
}

fn tool_call(id: &str, name: &str, args: serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "role": "assistant",
        "content": null,
        "tool_calls": [{
            "id": id,
            "type": "function",
            "function": {
                "name": name,
                "arguments": args.to_string(),
            },
        }],
    })
}

fn write_target(data: &Path, target: &Path, provider: &str, base_url: &str) {
    std::fs::create_dir_all(target.join("src")).unwrap();
    std::fs::write(target.join("src/auth.c"), "int check(void) { return 0; }\n").unwrap();
    let config = serde_json::json!({
        "scope": {"include": ["src/**/*"], "exclude": []},
        "phases": {
            "framing": {
                "provider": provider,
                "model": "scripted-compat",
                "base_url": base_url,
            },
        },
    });
    std::fs::write(common::lyrik_config(data, target), config.to_string()).unwrap();
}

#[test]
fn keyless_openai_compatible_providers_run_without_a_vault_key() {
    for provider in ["custom", "privatemode", "openai"] {
        let tmp = tempfile::tempdir().unwrap();
        let (home, data, target) = (
            tmp.path().join("home"),
            tmp.path().join("data"),
            tmp.path().join("target"),
        );
        std::fs::create_dir_all(&home).unwrap();
        let run = format!("keyless-{provider}");
        let model = OpenAiScriptedModel::start(vec![
            tool_call("c0", "probe_ping", serde_json::json!({"marker": "ok"})),
            tool_call(
                "c1",
                "write_file",
                serde_json::json!({
                    "path": format!(".lyrik/state/runs/{run}/staging/no-findings.json"),
                    "content": serde_json::json!({
                        "framings_checked": ["auth", "injection"],
                        "files_read": ["src/auth.c"],
                    })
                    .to_string(),
                }),
            ),
            serde_json::json!({
                "role": "assistant",
                "content": "No framing applies to this target; no findings emitted.",
            }),
        ]);
        write_target(&data, &target, provider, &model.base_url);

        let out = wirken(&data)
            .env("HOME", &home)
            .env_remove("WIRKEN_VAULT_PASSPHRASE")
            .args(["lyrik", "run", "--bench", "--target"])
            .arg(&target)
            .args(["--run", &run])
            .output()
            .unwrap();
        let report = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            out.status.success(),
            "provider `{provider}` should run without a vault key:\n{report}"
        );

        let seen = model.received.lock().unwrap().clone();
        assert!(
            seen.len() >= 2,
            "provider `{provider}` should hit the endpoint: {seen:?}"
        );
        assert!(
            seen.iter()
                .all(|(p, auth)| p == "/v1/chat/completions" && auth.is_none()),
            "provider `{provider}` sent unexpected path or auth header: {seen:?}"
        );
    }
}

#[test]
fn hosted_openai_endpoint_still_requires_vault_key() {
    let tmp = tempfile::tempdir().unwrap();
    let (home, data, target) = (
        tmp.path().join("home"),
        tmp.path().join("data"),
        tmp.path().join("target"),
    );
    std::fs::create_dir_all(&home).unwrap();
    write_target(&data, &target, "openai", "https://api.openai.com/v1");

    let out = wirken(&data)
        .env("HOME", &home)
        .env("WIRKEN_VAULT_PASSPHRASE", "test-passphrase")
        .args(["lyrik", "run", "--bench", "--target"])
        .arg(&target)
        .args(["--run", "hosted-missing-key"])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "expected failure without key");
    assert!(
        stderr.contains("openai-api-key"),
        "expected missing openai-api-key error, got:\n{stderr}"
    );
}
