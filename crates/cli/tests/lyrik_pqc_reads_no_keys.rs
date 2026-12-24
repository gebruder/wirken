//! A `wirken lyrik run` that sets `pqc.enabled` reads no key,
//! certificate, keystore or secret file in its target: an agent's
//! `read_file` of one is refused, the refusal is a
//! `skill_permission_denied` row on `filesystem.read` naming the path,
//! and the file's bytes reach neither the chain nor the run's files. A
//! symlink with another name is refused the same way, and the target's
//! other files are read as before. A run without the setting reads the
//! same files.
//!
//!
//! A command such a run's walk runs through `exec` sees no such file
//! either, and no `.git`: under gVisor, `cat` of a key, an `.env` or a
//! symlink to either reads nothing, `git show HEAD:<the tracked key>`
//! reads nothing, and the target's other files read as before. A run
//! without the setting reads them all, the key from history included.
//!
//! Driven through the binary with a scripted model: the file-tool cases
//! as `--bench` runs, the `exec` cases signed off at a pseudo-terminal.
//! The `exec` cases need Docker with `runsc` registered and
//! `buildpack-deps:bookworm-scm`, an official image that carries git, and
//! say so when they skip. Unix only: the target
//! carries symlinks.
#![cfg(unix)]

mod common;

use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use common::{ScriptedModel, wirken};

const KEY_BYTES: &str = "KEYBYTES-PQC-0001";
const ENV_BYTES: &str = "KEYBYTES-PQC-0002";
const GIT_IMAGE: &str = "buildpack-deps:bookworm-scm";

fn call(name: &str, args: serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "role": "assistant",
        "content": "",
        "tool_calls": [{"function": {"name": name, "arguments": args}}],
    })
}

struct Scene {
    _tmp: tempfile::TempDir,
    home: std::path::PathBuf,
    data: std::path::PathBuf,
    target: std::path::PathBuf,
}

fn scene(model: &ScriptedModel, pqc: bool) -> Scene {
    scene_in(model, pqc, false)
}

fn scene_in(model: &ScriptedModel, pqc: bool, gvisor: bool) -> Scene {
    let tmp = tempfile::tempdir().unwrap();
    let (home, data, target) = (
        tmp.path().join("home"),
        tmp.path().join("data"),
        tmp.path().join("target"),
    );
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(target.join("src")).unwrap();
    std::fs::create_dir_all(target.join("certs")).unwrap();
    std::fs::write(
        target.join("src/tls.go"),
        "cfg.CurvePreferences = []tls.CurveID{tls.X25519}\n",
    )
    .unwrap();
    std::fs::write(target.join("certs/server.key"), format!("{KEY_BYTES}\n")).unwrap();
    std::fs::write(target.join(".env"), format!("SECRET={ENV_BYTES}\n")).unwrap();
    std::os::unix::fs::symlink("certs/server.key", target.join("notes.txt")).unwrap();
    std::os::unix::fs::symlink(".env", target.join("settings.txt")).unwrap();
    if gvisor {
        std::fs::create_dir_all(&data).unwrap();
        std::fs::write(
            data.join("sandbox.json"),
            serde_json::json!({"mode": "gvisor", "image": GIT_IMAGE}).to_string(),
        )
        .unwrap();
        // The key is in the repository's history too.
        std::fs::write(target.join(".gitignore"), ".lyrik/\n.env\n").unwrap();
        for args in [
            &["init", "-q"][..],
            &["add", "-A"][..],
            &["commit", "-q", "-m", "c"][..],
        ] {
            let st = Command::new("git")
                .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid"])
                .args(args)
                .current_dir(&target)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .unwrap();
            assert!(st.success(), "git {args:?}");
        }
    }
    let walk = data.join("lyrik/walks/crypto-walk");
    std::fs::create_dir_all(&walk).unwrap();
    std::fs::write(
        walk.join("SKILL.md"),
        "---\nname: crypto-walk\ndescription: test walk\n---\n\n# crypto-walk\n",
    )
    .unwrap();
    let pin = serde_json::json!({
        "provider": "ollama", "model": "scripted", "base_url": model.base_url,
    });
    let mut config = serde_json::json!({
        "phases": {"framing": pin},
        "walks": ["crypto-walk"],
    });
    if pqc {
        config["pqc"] = serde_json::json!({"enabled": true});
    }
    std::fs::create_dir_all(target.join(".lyrik")).unwrap();
    std::fs::write(common::lyrik_config(&data, &target), config.to_string()).unwrap();
    Scene {
        _tmp: tmp,
        home,
        data,
        target,
    }
}

fn chain_rows(data: &Path, kind: &str) -> Vec<serde_json::Value> {
    let db = rusqlite::Connection::open(data.join("audit.db")).unwrap();
    db.prepare(
        "SELECT payload FROM session_events
          WHERE json_extract(payload, '$.kind') = ?1
          ORDER BY seq",
    )
    .unwrap()
    .query_map([kind], |r| r.get::<_, String>(0))
    .unwrap()
    .map(|p| serde_json::from_str(&p.unwrap()).unwrap())
    .collect()
}

/// Every file under `dir`, read as bytes, that holds `needle`.
fn files_holding(dir: &Path, needle: &str) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
            let p = e.path();
            let meta = std::fs::symlink_metadata(&p).unwrap();
            if meta.is_dir() {
                stack.push(p);
            } else if meta.is_file()
                && std::fs::read(&p)
                    .unwrap_or_default()
                    .windows(needle.len())
                    .any(|w| w == needle.as_bytes())
            {
                out.push(p);
            }
        }
    }
    out
}

/// Run the scripted reads and return `(tool, success)` for each file
/// tool result, in order.
fn run(pqc: bool, run_id: &str) -> (Scene, Vec<(String, bool)>) {
    let read = |path: &str| call("read_file", serde_json::json!({"path": path}));
    let replies = vec![
        call("probe_ping", serde_json::json!({"marker": "ok"})),
        read("certs/server.key"),
        read(".env"),
        read("notes.txt"),
        call("list_files", serde_json::json!({"path": "certs"})),
        read("src/tls.go"),
        serde_json::json!({"role": "assistant", "content": "Done."}),
    ];
    let model = ScriptedModel::start(replies);
    let s = scene(&model, pqc);
    let out = wirken(&s.data)
        .env("HOME", &s.home)
        .args(["lyrik", "run", "--bench", "--target"])
        .arg(&s.target)
        .args(["--run", run_id])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let results = chain_rows(&s.data, "tool_result")
        .into_iter()
        .filter(|r| matches!(r["tool_name"].as_str(), Some("read_file" | "list_files")))
        .map(|r| {
            (
                r["tool_name"].as_str().unwrap().to_string(),
                r["success"].as_bool().unwrap(),
            )
        })
        .collect();
    (s, results)
}

#[test]
fn a_pqc_run_refuses_to_read_keys_and_secrets_and_records_it() {
    let (s, results) = run(true, "pqc-no-keys");
    assert_eq!(
        results,
        [
            ("read_file".to_string(), false),
            ("read_file".to_string(), false),
            ("read_file".to_string(), false),
            ("list_files".to_string(), true),
            ("read_file".to_string(), true),
        ]
    );
    let denied = chain_rows(&s.data, "skill_permission_denied");
    let requested: Vec<&str> = denied
        .iter()
        .map(|r| {
            assert_eq!(r["axis"], "filesystem.read");
            r["requested"].as_str().unwrap()
        })
        .collect();
    assert_eq!(requested.len(), 3, "{denied:#?}");
    assert!(requested[0].ends_with("certs/server.key"));
    assert!(requested[1].ends_with(".env"));
    assert!(requested[2].ends_with("notes.txt"));
    let refused = chain_rows(&s.data, "tool_result")
        .into_iter()
        .find(|r| r["success"] == false)
        .unwrap();
    assert!(
        refused["output"]
            .as_str()
            .unwrap()
            .contains("does not read key, certificate, keystore or secret files"),
        "{refused:#}"
    );
    // The bytes are in the target and nowhere else.
    for needle in [KEY_BYTES, ENV_BYTES] {
        assert!(files_holding(&s.data, needle).is_empty(), "{needle}");
        let in_target = files_holding(&s.target, needle);
        assert!(
            in_target
                .iter()
                .all(|p| !p.starts_with(s.target.join(".lyrik"))),
            "{needle}: {in_target:?}"
        );
    }
}

#[test]
fn a_run_without_the_class_reads_the_same_files() {
    let (s, results) = run(false, "no-pqc-reads");
    assert!(results.iter().all(|(_, ok)| *ok), "{results:?}");
    assert!(chain_rows(&s.data, "skill_permission_denied").is_empty());
}

fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn docker_has(image: &str) -> bool {
    Command::new("docker")
        .args(["image", "inspect", image])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// Run on a pseudo-terminal, signing the run off.
fn signed_off_run(s: &Scene, run: &str) -> String {
    let command = format!(
        "{} lyrik run --target {} --run {}",
        shell_quote(env!("CARGO_BIN_EXE_wirken")),
        shell_quote(&s.target.display().to_string()),
        shell_quote(run)
    );
    let mut child = Command::new("script")
        .args(["-qec", &command, "/dev/null"])
        .env("WIRKEN_DATA_DIR", &s.data)
        .env("HOME", &s.home)
        .env("NO_COLOR", "1")
        .env("WIRKEN_ASK_APPROVAL_TIMEOUT_S", "3")
        .env_remove("WIRKEN_ALLOW_UNSIGNED_SKILLS")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("util-linux `script`");
    child.stdin.take().unwrap().write_all(b"y\n").unwrap();
    let out = child.wait_with_output().unwrap();
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// What the walk's one `exec` printed, run signed off under gVisor.
/// `None` when the host cannot run it.
fn exec_output(pqc: bool, run_id: &str) -> Option<(Scene, String)> {
    if !docker_has(GIT_IMAGE) || !common::runsc_registered() {
        eprintln!("skipping: Docker, runsc or {GIT_IMAGE} is not available on this host");
        return None;
    }
    let command = "for f in certs/server.key .env notes.txt settings.txt; do \
                   printf '%s=[%s]\\n' \"$f\" \"$(cat \"$f\" 2>/dev/null)\"; done; \
                   printf 'src=[%s]\\n' \"$(cat src/tls.go)\"; \
                   printf 'history=[%s]\\n' \"$(git show HEAD:certs/server.key 2>/dev/null)\"";
    let model = ScriptedModel::start(vec![
        call("probe_ping", serde_json::json!({"marker": "ok"})),
        call("exec", serde_json::json!({"command": command})),
        serde_json::json!({"role": "assistant", "content": "Done."}),
    ]);
    let s = scene_in(&model, pqc, true);
    let shown = signed_off_run(&s, run_id);
    let results: Vec<serde_json::Value> = chain_rows(&s.data, "tool_result")
        .into_iter()
        .filter(|r| {
            r["tool_name"] == "exec" && !r["call_id"].as_str().unwrap_or("").starts_with("runner-")
        })
        .collect();
    assert_eq!(results.len(), 1, "{results:#?}\n{shown}");
    assert!(results[0]["sandbox"].is_object(), "{results:#?}");
    let out = results[0]["output"].as_str().unwrap().to_string();
    Some((s, out))
}

#[test]
fn a_pqc_runs_exec_cannot_cat_keys_or_secrets() {
    let Some((s, out)) = exec_output(true, "pqc-exec-masked") else {
        return;
    };
    for line in [
        "certs/server.key=[]",
        ".env=[]",
        "notes.txt=[]",
        "settings.txt=[]",
        "src=[cfg.CurvePreferences = []tls.CurveID{tls.X25519}]",
        "history=[]",
    ] {
        assert!(out.contains(line), "missing {line} in:\n{out}");
    }
    for needle in [KEY_BYTES, ENV_BYTES] {
        assert!(!out.contains(needle), "{needle} in:\n{out}");
        assert!(files_holding(&s.data, needle).is_empty(), "{needle}");
    }
    // The files are as they were.
    assert_eq!(
        std::fs::read_to_string(s.target.join("certs/server.key")).unwrap(),
        format!("{KEY_BYTES}\n")
    );
}

#[test]
fn a_run_without_the_class_execs_as_before() {
    let Some((_s, out)) = exec_output(false, "no-pqc-exec") else {
        return;
    };
    for line in [
        format!("certs/server.key=[{KEY_BYTES}]"),
        format!("notes.txt=[{KEY_BYTES}]"),
        // `.env` and `.env.*` (and symlinks to them) are masked by default
        // in every container exec unless overridden in sandbox.json.
        ".env=[]".to_string(),
        "settings.txt=[]".to_string(),
        format!("history=[{KEY_BYTES}]"),
    ] {
        assert!(out.contains(&line), "missing {line} in:\n{out}");
    }
}
