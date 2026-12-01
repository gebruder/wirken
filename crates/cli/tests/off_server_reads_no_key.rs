//! An MCP server with the sandbox off, started by a real gateway with
//! its data directory under the home directory, reads neither the vault
//! nor a key file: not when it is installed in the system, and not when
//! it is installed in the home directory, where its floor's install
//! tree is the home directory itself.

#![cfg(target_os = "linux")]

mod common;

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const PASSPHRASE_ENV: &str = "WIRKEN_VAULT_PASSPHRASE";
const PASSPHRASE: &str = "off-server-test-passphrase";
const DEADLINE: Duration = Duration::from_secs(300);

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// A server that tries each of `targets`, writes what it could read to
/// `result` in its working directory, and then answers `initialize`
/// and `tools/list`.
fn probe_script(targets: &[(&str, PathBuf)]) -> String {
    let tries: String = targets
        .iter()
        .map(|(name, path)| {
            format!(
                "if cat {p} >/dev/null 2>&1; then echo {name}=read; else echo {name}=denied; fi; ",
                p = path.display()
            )
        })
        .collect();
    // The last try leaves its error on the server's stderr, which the
    // proxy reads for a refused path.
    let loud = targets
        .last()
        .map(|(_, p)| format!("cat {} >/dev/null; ", p.display()))
        .unwrap_or_default();
    format!(
        r#"( {tries}) > ./result; {loud}read a; printf '{{"jsonrpc":"2.0","id":1,"result":{{"protocolVersion":"2024-11-05","capabilities":{{}},"serverInfo":{{"name":"t","version":"1"}}}}}}\n'; read b; read c; printf '{{"jsonrpc":"2.0","id":2,"result":{{"tools":[]}}}}\n'; cat >/dev/null"#
    )
}

fn wirken(home: &Path, data: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_wirken"));
    cmd.env("HOME", home)
        .env("WIRKEN_DATA_DIR", data)
        .env(PASSPHRASE_ENV, PASSPHRASE)
        .env("NO_COLOR", "1");
    cmd
}

#[test]
fn an_off_server_reads_no_vault_or_key_file_under_a_home_data_dir() {
    if wirken_sandbox::confine::abi() < wirken_sandbox::confine::REQUIRED_ABI {
        eprintln!(
            "skipping: no Landlock ABI {}",
            wirken_sandbox::confine::REQUIRED_ABI
        );
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().canonicalize().unwrap();
    let data = home.join(".wirken");
    std::fs::create_dir_all(&data).unwrap();
    std::fs::write(
        data.join("provider.json"),
        r#"{"provider": "ollama", "model": "m", "base_url": "http://127.0.0.1:9"}"#,
    )
    .unwrap();
    // A shell installed in the home directory: its install tree is home.
    std::fs::create_dir_all(home.join("bin")).unwrap();
    std::fs::copy("/bin/sh", home.join("bin/sh")).unwrap();
    std::fs::write(home.join("plain"), "not a key").unwrap();

    let targets = [
        ("vault", data.join("vault.db")),
        ("identity", data.join("agents/default/identity.key")),
        ("audit_key", data.join("audit/audit-signing.key")),
        ("plain", home.join("plain")),
    ];
    let script = probe_script(&targets);
    let mcp = serde_json::json!({ "servers": {
        "system": { "command": "sh", "args": ["-c", script], "sandbox": "off" },
        "homebin": {
            "command": home.join("bin/sh").display().to_string(),
            "args": ["-c", script, home.join("projects").display().to_string()],
            "sandbox": "off"
        },
    }});
    std::fs::create_dir_all(home.join("projects")).unwrap();
    std::fs::write(data.join("mcp.json"), mcp.to_string()).unwrap();
    for server in ["system", "homebin"] {
        let signed = wirken(&home, &data)
            .args(["mcp", "sign", server])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .status()
            .unwrap();
        assert!(signed.success());
    }
    // The vault exists before the gateway starts.
    let mut add = wirken(&home, &data)
        .args(["credentials", "add", "unused", "--stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    add.stdin
        .take()
        .unwrap()
        .write_all(b"unused-value")
        .unwrap();
    assert!(add.wait().unwrap().success());

    let mut gateway = common::KillOnDrop(
        wirken(&home, &data)
            .args(["run", "--port", &free_port().to_string()])
            .stdin(Stdio::null())
            .env("RUST_LOG", "warn")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let log = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
    let stdout = gateway.stdout.take().unwrap();
    let stderr = gateway.stderr.take().unwrap();
    for stream in [
        Box::new(stdout) as Box<dyn std::io::Read + Send>,
        Box::new(stderr),
    ] {
        let log = log.clone();
        std::thread::spawn(move || {
            for line in BufReader::new(stream).lines().map_while(Result::ok) {
                let mut log = log.lock().unwrap();
                log.push_str(&line);
                log.push('\n');
            }
        });
    }

    let results: Vec<PathBuf> = ["system", "homebin"]
        .iter()
        .map(|s| data.join("mcp-scratch/default").join(s).join("result"))
        .collect();
    let deadline = Instant::now() + DEADLINE;
    while !results
        .iter()
        .all(|r| std::fs::read_to_string(r).is_ok_and(|t| t.lines().count() == targets.len()))
        && Instant::now() < deadline
    {
        std::thread::sleep(Duration::from_millis(200));
    }
    let read: Vec<String> = results
        .iter()
        .map(|r| std::fs::read_to_string(r).unwrap_or_default())
        .collect();
    // The log names the path the server was refused, and the one its
    // arguments point it at.
    let plain = home.join("plain").display().to_string();
    let projects = home.join("projects").display().to_string();
    let deadline = Instant::now() + Duration::from_secs(30);
    let named = |log: &str| {
        log.contains(&format!("was refused {plain}"))
            && log.contains(&format!("is pointed at {projects}"))
    };
    while !named(&log.lock().unwrap()) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(200));
    }
    let _ = gateway.kill();
    let _ = gateway.wait();
    let log = log.lock().unwrap().clone();
    assert!(
        named(&log),
        "the refused and ungranted paths are not named:\n{log}"
    );

    // The files exist, so a denial is the confinement, not their absence.
    for (_, path) in &targets {
        assert!(path.exists(), "{} was not made", path.display());
    }
    assert_eq!(
        read[0], "vault=denied\nidentity=denied\naudit_key=denied\nplain=denied\n",
        "a server installed in the system"
    );
    assert_eq!(
        read[1], "vault=denied\nidentity=denied\naudit_key=denied\nplain=denied\n",
        "a server installed in the home directory"
    );
}
