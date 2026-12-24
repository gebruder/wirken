//! `wirken run` must refuse at startup if an agent's workspace
//! resolves to the data directory itself or to `~/.ssh`.
#![cfg(unix)]

mod common;

use std::os::unix::fs::symlink;
use std::process::{Command, Stdio};

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn run_cmd(data: &std::path::Path, home: &std::path::Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_wirken"));
    command
        .args(["run", "--port", &free_port().to_string()])
        .env("WIRKEN_DATA_DIR", data)
        .env("HOME", home)
        .env("NO_COLOR", "1")
        .stdin(Stdio::null());
    command
}

#[test]
fn run_refuses_default_workspace_symlinked_to_data_dir() {
    let data = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    std::fs::write(
        data.path().join("provider.json"),
        r#"{"provider": "ollama", "model": "m", "base_url": "http://127.0.0.1:9"}"#,
    )
    .unwrap();
    symlink(data.path(), data.path().join("workspace")).unwrap();

    let out = run_cmd(data.path(), home.path()).output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success(),
        "gateway unexpectedly started:\n{stderr}"
    );
    assert!(
        stderr.contains("is or contains the data directory"),
        "expected data directory refusal message, got:\n{stderr}"
    );
}

#[test]
fn run_refuses_agent_workspace_pointing_to_dot_ssh() {
    let data = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    let ssh = home.path().join(".ssh");
    std::fs::create_dir_all(&ssh).unwrap();
    std::fs::write(
        data.path().join("provider.json"),
        r#"{"provider": "ollama", "model": "m", "base_url": "http://127.0.0.1:9"}"#,
    )
    .unwrap();

    let model = common::ScriptedModel::start(vec![]);
    common::register_agent(data.path(), "a", &model);
    let ws = data.path().join("agents").join("a").join("workspace");
    if ws.exists() {
        std::fs::remove_dir_all(&ws).unwrap();
    } else if let Some(parent) = ws.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    symlink(&ssh, &ws).unwrap();

    let out = run_cmd(data.path(), home.path())
        .env("WIRKEN_VAULT_PASSPHRASE", "corpus-passphrase")
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success(),
        "gateway unexpectedly started:\n{stderr}"
    );
    assert!(
        stderr.contains("overlaps") && stderr.contains(".ssh"),
        "expected .ssh workspace refusal message, got:\n{stderr}"
    );
}
