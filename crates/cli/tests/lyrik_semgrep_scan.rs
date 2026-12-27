//! The Semgrep prescreen as a run drives it: the same tree gives the
//! same seeds wherever wirken is started, vendored code included, and
//! the Rust taint rules raise the lines they are for.
//!
//! Driven through the binary with a scripted model and the pinned
//! `semgrep` on PATH. Without it the tests say so and pass, unless
//! `LYRIK_REQUIRE_SEMGREP=1` is set, as in CI.
#![cfg(unix)]
mod common;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

use common::{ScriptedModel, wirken};

const PINNED: &str = "1.95.0";
const RUN: &str = "scan";
const SQL: &str = "lyrik.rust.format-sql-taint";
const COMMAND: &str = "lyrik.rust.command-injection-taint";

type Seeds = BTreeSet<(String, u64, String)>;

fn pinned_semgrep() -> bool {
    let found = Command::new("semgrep")
        .arg("--version")
        .env("SEMGREP_SEND_METRICS", "off")
        .env("SEMGREP_ENABLE_VERSION_CHECK", "0")
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string());
    if found.as_deref() == Some(PINNED) {
        return true;
    }
    assert!(
        std::env::var("LYRIK_REQUIRE_SEMGREP").as_deref() != Ok("1"),
        "LYRIK_REQUIRE_SEMGREP=1 and semgrep {PINNED} is not on PATH (found {found:?})"
    );
    eprintln!("skipped: semgrep {PINNED} is not on PATH (found {found:?})");
    false
}

fn write_tree(root: &Path, files: &[(&str, &str)]) {
    for (path, body) in files {
        let p = root.join(path);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, body).unwrap();
    }
}

fn call(name: &str, args: serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "role": "assistant",
        "content": "",
        "tool_calls": [{"function": {"name": name, "arguments": args}}],
    })
}

/// The seeds of one run started in `cwd` with `--target target`, which
/// may be relative to `cwd`.
fn seeds(scratch: &Path, cwd: &Path, target: &Path, run: &str) -> Seeds {
    let root = cwd.join(target).canonicalize().unwrap();
    let (home, data) = (scratch.join("home"), scratch.join("data").join(run));
    std::fs::create_dir_all(&home).unwrap();
    let model = ScriptedModel::start(vec![
        call("probe_ping", serde_json::json!({"marker": "ok"})),
        call(
            "write_file",
            serde_json::json!({
                "path": format!(".lyrik/state/runs/{run}/staging/no-findings.json"),
                "content": serde_json::json!({
                    "framings_checked": ["pqc"],
                    "files_read": ["src/a.rs"],
                })
                .to_string(),
            }),
        ),
        serde_json::json!({"role": "assistant", "content": "Nothing found."}),
    ]);
    let pin = serde_json::json!({
        "provider": "ollama", "model": "scripted", "base_url": model.base_url, "temperature": 0.0,
    });
    std::fs::create_dir_all(root.join(".lyrik")).unwrap();
    std::fs::write(
        common::lyrik_config(&data, &root),
        serde_json::json!({
            "bench_mode": true,
            "scope": {"include": ["src/**/*"], "exclude": []},
            "phases": {"framing": pin},
            "scanner": {"semgrep": {"enabled": true}},
            "pqc": {"enabled": true},
        })
        .to_string(),
    )
    .unwrap();
    let out = wirken(&data)
        .env("HOME", &home)
        .current_dir(cwd)
        .args(["lyrik", "run", "--bench", "--target"])
        .arg(target)
        .args(["--run", run])
        .output()
        .unwrap();
    let report = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !report.contains("semgrep prescreen did not run"),
        "{report}"
    );
    let dir = root.join(format!(".lyrik/state/runs/{run}/seeds"));
    std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("{e}: {report}"))
        .map(|f| {
            let body = std::fs::read(f.unwrap().path()).unwrap();
            let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
            (
                v["location"]["file"].as_str().unwrap().to_string(),
                v["location"]["line_start"].as_u64().unwrap(),
                v["rule_id"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

const SPAWN: &str = "fn a() { let p = std::env::var(\"X\").unwrap(); \
                     std::process::Command::new(p).spawn(); }\n";

#[test]
fn the_same_tree_gives_the_same_seeds_from_inside_and_outside() {
    if !pinned_semgrep() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let tmp = tmp.path().canonicalize().unwrap();
    // Below a folder the list names, which leaves out nothing: patterns
    // are relative to the target.
    let target = tmp.join("build/target");
    let elsewhere = tmp.join("elsewhere");
    std::fs::create_dir_all(&elsewhere).unwrap();
    write_tree(
        &target,
        &[
            ("src/a.rs", SPAWN),
            ("vendor/dep/a.rs", SPAWN),
            ("vendor/dep/kx.js", "const e = crypto.createECDH(c);\n"),
            ("packages/web/vendor/dep/a.rs", SPAWN),
            ("node_modules/dep/a.rs", SPAWN),
            ("sub/tests/a.rs", SPAWN),
            // The target's own ignore file does not narrow the scan.
            (".semgrepignore", "src/\nvendor/\n"),
        ],
    );
    let want: Seeds = [
        ("src/a.rs", COMMAND),
        ("vendor/dep/a.rs", COMMAND),
        ("vendor/dep/kx.js", "lyrik.pqc.kex-curve-unstated"),
        ("packages/web/vendor/dep/a.rs", COMMAND),
    ]
    .into_iter()
    .map(|(f, r)| (f.to_string(), 1, r.to_string()))
    .collect();

    let starts: [(&str, &Path, PathBuf); 4] = [
        ("outside", &elsewhere, target.clone()),
        ("inside", &target, target.clone()),
        ("inside-dot", &target, PathBuf::from(".")),
        ("below", &target.join("src"), PathBuf::from("..")),
    ];
    for (run, cwd, given) in starts {
        assert_eq!(seeds(&tmp, cwd, &given, run), want, "started {run}");
    }
}

/// One function a line. Every line of the first list is raised by the
/// SQL rule, and no line of the second.
/// The `d` and `e` lines are inline `{name}` variables, named and
/// method-call arguments, lowercase and mixed-case SQL, the four macros
/// and both query sinks; and lines that look like them.
const SQL_RAISED: &[&str] = &[
    r#"fn a1() { let n = std::env::var("N").unwrap(); let q = format!("SELECT * FROM t WHERE a = {}", n); }"#,
    r#"fn a2() { let n = std::env::var("N").unwrap(); let q = format!("SELECT {}", n); }"#,
    r#"async fn a3(pool: P) { let n = std::env::var("N").unwrap(); sqlx::query(&format!("SELECT * FROM t WHERE a = {}", n)).execute(&pool).await; }"#,
    r#"fn a4(conn: C) { let n = std::env::args().nth(1).unwrap(); let q = format!("SELECT * FROM t WHERE a = {}", n); conn.execute(&q, []); }"#,
    r#"fn a5(conn: C) { let n = std::env::var("N").unwrap(); conn.execute(&n, []); }"#,
    r#"fn a6() { let n = std::env::var("N").unwrap(); sqlx::query(&n); }"#,
    r#"fn a7() { let n = std::env::args().nth(1).unwrap(); let q = format!("DELETE FROM t WHERE a = {}", n); }"#,
    r#"fn a8() { let n = std::env::var("N").unwrap(); let q = format!("UPDATE t SET a = {}", n); }"#,
    r#"fn a9() { let n = std::env::var("N").unwrap(); let q = format!("INSERT INTO t VALUES ({})", n); }"#,
    r#"fn b1(req: R) { let n = req.headers().get("n").unwrap(); let q = format!("SELECT * FROM t WHERE a = {}", n); }"#,
    r#"fn b2() { let n = std::env::var("N").unwrap(); let q = format!("SELECT {} FROM {}", "a", n); }"#,
    r##"fn b3() { let n = std::env::var("N").unwrap(); let q = format!(r#"SELECT {}"#, n); }"##,
    r#"fn d1() { let n = std::env::var("N").unwrap(); let q = format!("SELECT * FROM t WHERE id = {n}"); }"#,
    r#"fn d2() { let n = std::env::var("N").unwrap(); let q = format!("SELECT * FROM t WHERE id = {n:?}"); }"#,
    r#"fn d3() { let n = std::env::var("N").unwrap(); let q = format!("SELECT * FROM t WHERE id = {n:>5}"); }"#,
    r#"fn d4() { let n = std::env::var("N").unwrap(); let q = format!("SELECT * FROM t WHERE a = {a} AND id = {n}", a = 1); }"#,
    r#"fn d5() { let n = std::env::var("N").unwrap(); write!(s, "SELECT * FROM t WHERE id = {n}"); }"#,
    r#"fn d6() { let n = std::env::var("N").unwrap(); writeln!(&mut s, "DELETE FROM t WHERE id = {n}"); }"#,
    r#"fn d7() { let n = std::env::var("N").unwrap(); let q = format_args!("UPDATE t SET a = {n}"); }"#,
    r#"fn d8() { let n = std::env::var("N").unwrap(); let q = format!("SELECT * FROM t WHERE id = {id}", id = n); }"#,
    r#"fn d9() { let n = std::env::var("N").unwrap(); let q = format!("SELECT * FROM t WHERE id = {id}", id = &n); }"#,
    r#"fn d10() { let n = std::env::var("N").unwrap(); let q = format!("SELECT * FROM t WHERE id = {id}", x = 1, id = n.trim()); }"#,
    r#"fn d11() { let n = std::env::var("N").unwrap(); write!(s, "SELECT * FROM t WHERE id = {id}", id = n); }"#,
    r#"fn d12() { let n = std::env::var("N").unwrap(); writeln!(s, "INSERT INTO t VALUES ({id})", id = n); }"#,
    r#"fn d13() { let n = std::env::var("N").unwrap(); let q = format_args!("SELECT {id} FROM t", id = n); }"#,
    r#"fn d14() { let n = std::env::var("N").unwrap(); let q = format!("select * from t where id = {}", n); }"#,
    r#"fn d15() { let n = std::env::var("N").unwrap(); let q = format!("Select * From t where id = {}", n); }"#,
    r#"fn d16() { let n = std::env::var("N").unwrap(); let q = format!("update t set a = {}", n); }"#,
    r#"fn d17() { let n = std::env::var("N").unwrap(); let q = format!("Delete from t where a = {}", n); }"#,
    r#"fn d18() { let n = std::env::var("N").unwrap(); let q = format!("insert into t values ({})", n); }"#,
    r#"fn d19() { let n = std::env::var("N").unwrap(); write!(s, "select * from t where a = {}", n); }"#,
    r#"fn d20() { let n = std::env::var("N").unwrap(); writeln!(s, "update t set a = {n}"); }"#,
    r#"fn d21() { let n = std::env::var("N").unwrap(); let q = format_args!("select * from t where a = {id}", id = n); }"#,
    r#"fn d22() { let n = std::env::var("N").unwrap(); sqlx::query(&format!("select * from t where id = {n}")).execute(&pool).await; }"#,
    r#"fn d23() { let n = std::env::var("N").unwrap(); conn.execute(&format!("delete from t where id = {id}", id = n), []); }"#,
    r#"fn d24() { let n = std::env::var("N").unwrap(); let q = format!("{n}"); sqlx::query(&q); }"#,
    r#"fn d25() { let n = std::env::var("N").unwrap(); let q = format!("{x}", x = n); conn.execute(&q, []); }"#,
    r#"fn d26() { let n = std::env::var("N").unwrap(); let q = format!("SELECT {}", n); }"#,
    r##"fn d27() { let n = std::env::var("N").unwrap(); let q = format!(r#"SELECT {n} FROM "t""#); }"##,
    r#"fn d28() { let n = std::env::var("N").unwrap(); let u = n.trim().to_string(); let q = format!("SELECT {u} FROM t"); }"#,
    r#"fn d29() { let n = std::env::var("N").unwrap(); let q = format!("SELECT * FROM t WHERE id = {}", n.trim()); }"#,
    r#"fn d30() { if let Ok(n) = std::env::var("N") { let q = format!("SELECT * FROM t WHERE id = {n}"); } }"#,
    r#"fn d31() { for n in std::env::args() { let q = format!("SELECT * FROM t WHERE id = {n}"); } }"#,
    r#"fn d32() { let n: String = std::env::var("N").unwrap(); let q = format!("SELECT * FROM t WHERE id = {n}"); }"#,
    r#"fn d33() { let mut n = std::env::var("N").unwrap(); let q = format!("SELECT * FROM t WHERE id = {n}"); }"#,
    r#"fn d34() { let n = req.headers().get("n").unwrap(); if x { for y in z { let q = format!("SELECT * FROM t WHERE id = {n}"); } } }"#,
    r#"fn d35() { while let Some(n) = std::env::args().next() { let q = format!("SELECT * FROM t WHERE id = {n}"); } }"#,
    r#"fn d36() { let mut n = String::new(); n = std::env::var("N").unwrap(); let q = format!("SELECT * FROM t WHERE id = {}", n); }"#,
    r#"fn d37() { let mut n = String::new(); n = std::env::var("N").unwrap(); let q = format!("SELECT * FROM t WHERE id = {n}"); }"#,
    r#"fn d38() { let n = std::env::var("N").unwrap(); write!(s, "select a, b from t where x = {} and id = {id}", 3, id = n)?; }"#,
    r#"fn d39() { let n = std::env::var("N").unwrap(); let q = format!("SELECT * FROM t WHERE id = {n}"); let n = "x"; }"#,
    r#"fn d40() { let mut n = "x"; n = std::env::var("N").unwrap(); let q = format!("SELECT * FROM t WHERE id = {n}"); }"#,
];
const SQL_CLEAN: &[&str] = &[
    r#"fn c1() { let n = "x"; let q = format!("SELECT {}", n); }"#,
    r#"fn c2() { let n = std::env::var("N").unwrap(); let q = format!("hello {}", n); }"#,
    r#"fn c3() { let n = std::env::var("N").unwrap(); let q = format!("SELECTED {}", n); }"#,
    r#"fn c4(conn: C) { let n = std::env::var("N").unwrap(); conn.execute("DELETE FROM t WHERE a = ?", [n]); }"#,
    r#"fn c5() { let n = std::env::var("N").unwrap(); let q = format!("SELECT * FROM {}", "t"); }"#,
    r#"fn e1() { let n = std::env::var("N").unwrap(); let m = "x"; let q = format!("SELECT * FROM t WHERE id = {m}"); }"#,
    r#"fn e2() { let n = std::env::var("N").unwrap(); let q = format!("SELECT * FROM t WHERE n = {{n}}"); }"#,
    r#"fn e3() { let n = std::env::var("N").unwrap(); let q = format!("SELECT n FROM t WHERE id = {}", 7); }"#,
    r#"fn e4() { let n = std::env::var("N").unwrap(); let q = format!("SELECT * FROM t WHERE id = {n}", n = 7); }"#,
    r#"fn e5() { let n = std::env::var("N").unwrap(); let q = format!("SELECT a, n FROM t WHERE id = {id}", id = 7); }"#,
    r#"fn e6() { let n = std::env::var("N").unwrap(); let m = 1; write!(s, "select * from t where id = {id}", id = m); }"#,
    r#"fn e7() { let n = std::env::var("N").unwrap(); let q = format!("hello {n}"); }"#,
    r#"fn e8() { let n = std::env::var("N").unwrap(); let q = format!("Select a file: {n}"); }"#,
    r#"fn e9() { let n = std::env::var("N").unwrap(); let q = format!("update {} failed", n); }"#,
    r#"fn e10() { let n = std::env::var("N").unwrap(); let q = format!("selected {id} from list", id = n); }"#,
    r#"fn e11() { let n = std::env::var("N").unwrap(); conn.execute("select * from t where n = ?", [n]); }"#,
    r#"fn e12() { let n = std::env::var("N").unwrap(); sqlx::query("select * from t where n = $1").bind(n); }"#,
    r#"fn e13() { let n = std::env::var("N").unwrap(); let q = format!("insert {n} here"); }"#,
    r#"fn e14() { let n = std::env::var("N").unwrap(); let q = format!("deleted from {n}"); }"#,
    r#"fn e15() { let n = std::env::var("N").unwrap(); println!("SELECT {n}"); }"#,
    r#"fn e16() { let n = std::env::var("N").unwrap(); let v = vec![format!("a {n}"), format!("SELECT * FROM t WHERE id = {}", 1)]; }"#,
    r##"fn e17() { let n = std::env::var("N").unwrap(); let q = format!(r#"SELECT "a", n FROM t WHERE id = {}"#, 1); }"##,
    r#"fn e18() { let n = std::env::var("N").unwrap(); let n = "x"; let q = format!("SELECT * FROM t WHERE id = {n}"); }"#,
    r#"fn e19() { let n = std::env::var("N").unwrap(); let n = "x"; let q = format!("SELECT * FROM t WHERE id = {}", n); }"#,
    r#"fn e20() { let n = std::env::var("N").unwrap(); let n = "x"; let q = format!("SELECT * FROM t WHERE id = {id}", id = n); }"#,
    r#"fn e21() { let n = std::env::var("N").unwrap(); let n = 5; let q = format!("SELECT * FROM t WHERE id = {}", n); }"#,
    r#"fn e22() { let n = std::env::var("N").unwrap(); let n = 5; let q = format!("SELECT * FROM t WHERE id = {n}"); }"#,
];

#[test]
fn the_sql_rule_raises_each_injection_and_no_clean_line() {
    if !pinned_semgrep() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let target = tmp.path().join("target");
    let body = [SQL_RAISED, SQL_CLEAN].concat().join("\n") + "\n";
    write_tree(&target, &[("src/a.rs", &body)]);
    let got: BTreeSet<u64> = seeds(tmp.path(), tmp.path(), &target, RUN)
        .into_iter()
        .filter(|(_, _, rule)| rule == SQL)
        .map(|(_, line, _)| line)
        .collect();
    let want: BTreeSet<u64> = (1..=SQL_RAISED.len() as u64).collect();
    assert_eq!(got, want);
}
