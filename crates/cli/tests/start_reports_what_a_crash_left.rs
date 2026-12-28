//! A gateway killed while a cron job's turn waits on the model reports
//! both at its next start, and runs neither again.
#![cfg(target_os = "linux")]

mod common;

use std::io::{BufRead, BufReader};
use std::net::TcpListener;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::time::Duration;

const WAIT: Duration = Duration::from_secs(30);

/// Start the gateway and return it with the lines it prints before it
/// says it is running.
fn start(data: &Path) -> (common::KillOnDrop, Vec<String>) {
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let mut gateway = common::KillOnDrop(
        Command::new(env!("CARGO_BIN_EXE_wirken"))
            .args(["run", "--port", &port.to_string()])
            .env("WIRKEN_DATA_DIR", data)
            .env("NO_COLOR", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let out = BufReader::new(gateway.stdout.take().unwrap());
    let (tx, rx) = channel();
    std::thread::spawn(move || {
        for line in out.lines().map_while(Result::ok) {
            let _ = tx.send(line);
        }
    });
    let mut lines = Vec::new();
    loop {
        let line = rx.recv_timeout(WAIT).expect("the gateway starts");
        if line.contains("Wirken running") {
            return (gateway, lines);
        }
        lines.push(line);
    }
}

/// A model that takes requests and never answers. One message per
/// request.
fn silent_model() -> (String, Receiver<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let (tx, rx) = channel();
    std::thread::spawn(move || {
        let mut held = Vec::new();
        for stream in listener.incoming().flatten() {
            let mut line = String::new();
            let mut reader = BufReader::new(stream);
            let _ = reader.read_line(&mut line);
            if line.starts_with("POST") {
                let _ = tx.send(());
            }
            held.push(reader);
        }
    });
    (url, rx)
}

fn count(data: &Path, kind: &str, action: Option<&str>) -> i64 {
    rusqlite::Connection::open(data.join("audit.db"))
        .unwrap()
        .query_row(
            "SELECT COUNT(*) FROM session_events
             WHERE json_extract(payload, '$.kind') = ?1
               AND (?2 IS NULL OR json_extract(payload, '$.action') = ?2)",
            rusqlite::params![kind, action],
            |r| r.get(0),
        )
        .unwrap()
}

#[test]
fn a_killed_gateway_reports_its_unfinished_work_and_runs_none_of_it() {
    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path();
    let (url, asked) = silent_model();
    std::fs::write(
        data.join("provider.json"),
        format!(r#"{{"provider": "ollama", "model": "m", "base_url": "{url}"}}"#),
    )
    .unwrap();
    let created = common::wirken(data)
        .args(["cron", "create", "0 0 9 1 1 *", "task"])
        .output()
        .unwrap();
    assert!(created.status.success(), "{created:?}");
    rusqlite::Connection::open(data.join("cron.db"))
        .unwrap()
        .execute(
            "UPDATE cron_jobs SET next_run_at = '2020-01-01T00:00:00Z'",
            [],
        )
        .unwrap();

    let (mut gateway, _) = start(data);
    asked.recv_timeout(WAIT).expect("the job reaches the model");
    // The start row is written in batches; wait for it.
    let began = std::time::Instant::now();
    while count(data, "audit_legacy", Some("cron.started")) == 0 && began.elapsed() < WAIT {
        std::thread::sleep(Duration::from_millis(20));
    }
    gateway.kill().unwrap();
    gateway.wait().unwrap();

    let (mut gateway, lines) = start(data);
    let said = lines.join("\n");
    assert!(said.contains("Interrupted turns: 1"), "{said}");
    assert!(said.contains("Cron: 1 firing(s)"), "{said}");
    assert!(
        asked.recv_timeout(Duration::from_secs(2)).is_err(),
        "nothing is run again"
    );
    gateway.kill().unwrap();
    gateway.wait().unwrap();
    assert_eq!(count(data, "turn_interrupted", None), 1);
    assert_eq!(count(data, "audit_legacy", Some("cron.started")), 1);
    assert_eq!(count(data, "audit_legacy", Some("cron.finished")), 0);
    assert_eq!(count(data, "audit_legacy", Some("cron.interrupted")), 1);

    let (_gateway, lines) = start(data);
    let said = lines.join("\n");
    assert!(!said.contains("Interrupted turns"), "{said}");
    assert!(!said.contains("Cron: "), "{said}");
}
