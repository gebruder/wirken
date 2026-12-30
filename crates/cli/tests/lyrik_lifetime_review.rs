//! A per-walk run scoped to C files gets a walk the runner writes: the
//! sites where an object's lifetime is at stake, each with the code and
//! the documented expectation for it. The walk runs like any other, and
//! what it stages goes through the same gates.
//!
//! Driven through the binary with a scripted model.

mod common;

use common::{ScriptedModel, wirken};

fn call(name: &str, args: serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "role": "assistant",
        "content": "",
        "tool_calls": [{"function": {"name": name, "arguments": args}}],
    })
}

fn done() -> serde_json::Value {
    serde_json::json!({"role": "assistant", "content": "Done."})
}

const SOURCE: &str = "\
#include <stdlib.h>
struct entry { int fd; int announced; void *user; };
struct ctx { int (*socket_cb)(struct ctx *, int, void *); };

static void update(struct ctx *m, struct entry *e)
{
  m->socket_cb(m, e->fd, e->user);
  e->announced = 1;
}
";

struct Ran {
    findings: serde_json::Value,
    staged_walk: Option<String>,
    report: String,
}

fn run(run: &str, include: serde_json::Value, replies: Vec<serde_json::Value>) -> Ran {
    run_with(run, SOURCE, include, replies)
}

fn run_with(
    run: &str,
    source: &str,
    include: serde_json::Value,
    replies: Vec<serde_json::Value>,
) -> Ran {
    let tmp = tempfile::tempdir().unwrap();
    let (home, data, target) = (
        tmp.path().join("home"),
        tmp.path().join("data"),
        tmp.path().join("target"),
    );
    std::fs::create_dir_all(&home).unwrap();
    let walk = data.join("lyrik/walks/sink-walk");
    std::fs::create_dir_all(&walk).unwrap();
    std::fs::write(
        walk.join("SKILL.md"),
        "---\nname: sink-walk\ndescription: test walk\n---\n\n# sink-walk\n",
    )
    .unwrap();
    std::fs::create_dir_all(target.join("src")).unwrap();
    std::fs::write(target.join("src/ev.c"), source).unwrap();
    let model = ScriptedModel::start(replies);
    let pin = serde_json::json!({
        "provider": "ollama", "model": "scripted", "base_url": model.base_url,
    });
    std::fs::create_dir_all(target.join(".lyrik")).unwrap();
    std::fs::write(
        common::lyrik_config(&data, &target),
        serde_json::json!({
            "phases": {"framing": pin},
            "walks": ["sink-walk"],
            "max_concurrent_walks": 1,
            "mode": "pentest",
            "scope": {"include": include},
        })
        .to_string(),
    )
    .unwrap();
    let out = wirken(&data)
        .env("HOME", &home)
        .args(["lyrik", "run", "--bench", "--target"])
        .arg(&target)
        .args(["--run", run])
        .output()
        .unwrap();
    let report = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "{report}");
    let dir = target.join(format!(".lyrik/state/runs/{run}"));
    Ran {
        findings: serde_json::from_str(
            &std::fs::read_to_string(dir.join("findings.json")).unwrap(),
        )
        .unwrap(),
        staged_walk: std::fs::read_to_string(dir.join("walks-skills/lifetime-review/SKILL.md"))
            .ok(),
        report,
    }
}

fn finding(run: &str, walk: &str, line: usize, class: &str) -> serde_json::Value {
    call(
        "write_file",
        serde_json::json!({
            "path": format!(".lyrik/state/runs/{run}/staging/{walk}/findings/finding-001.json"),
            "content": serde_json::json!({
                "id": format!("{walk}-1"),
                "stable_id": format!("{class}::src/ev.c:{line}"),
                "framing": [class],
                "location": {
                    "file": "src/ev.c",
                    "line_start": line,
                    "quote": SOURCE.lines().nth(line - 1).unwrap(),
                },
                "title": format!("{walk} finding"),
                "summary": "update() writes e->announced after socket_cb returns",
                "tier": "MEDIUM",
                "threat_model": {
                    "attacker_capability": "controls when the callback runs",
                    "harm_path": "callback frees e -> write to freed memory",
                },
            }).to_string(),
        }),
    )
}

#[test]
fn a_run_scoped_to_c_files_reviews_their_lifetime_sites() {
    // Which walk goes first is not fixed, so both get the same turn: read
    // the file whole, write the review's finding and sink-walk's, end. A
    // write outside a walk's own staging is refused and the turn goes on,
    // so each walk stages its own.
    let turn = || {
        vec![
            call("read_file", serde_json::json!({"path": "src/ev.c"})),
            finding("lifetime", "lifetime-review", 8, "use_after_free"),
            finding("lifetime", "sink-walk", 7, "injection"),
            done(),
        ]
    };
    let mut replies = vec![call("probe_ping", serde_json::json!({"marker": "ok"}))];
    replies.extend(turn());
    replies.extend(turn());
    // The review's follow-up turns: the second answers, which ask for
    // the finding's driver, and the site sent again.
    replies.extend(turn());
    replies.extend(turn());
    // The site still open after the round, sent alone.
    replies.extend(turn());
    let ran = run("lifetime", serde_json::json!(["src/ev.c"]), replies);
    let text = ran
        .staged_walk
        .unwrap_or_else(|| panic!("no staged lifetime walk\n{}", ran.report));
    assert!(
        text.contains("- line 7: call through a function pointer (`socket_cb`)"),
        "{text}"
    );
    assert!(
        text.contains("    7    m->socket_cb(m, e->fd, e->user);"),
        "{text}"
    );
    assert!(
        text.contains("CWE-416") && text.contains("MEM30-C"),
        "{text}"
    );
    assert!(!text.contains("CVE"), "{text}");
    // Each finding gets its driver, as every walk's does.
    assert!(text.contains("`drivers/driver-NNN.json`"), "{text}");
    // The runner's wrapper is on it as on any walk.
    assert!(text.contains("## Under `wirken lyrik run`"), "{text}");
    assert!(ran.report.contains("lifetime-review"), "{}", ran.report);

    let walks: Vec<&str> = ran.findings["walk_summary"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| w["walk"].as_str().unwrap())
        .collect();
    assert_eq!(
        walks,
        vec!["sink-walk", "lifetime-review"],
        "{}",
        ran.findings
    );
    let review = &ran.findings["lifetime_review"];
    assert_eq!(review["sites_found"], 1, "{review}");
    // The finding had no driver: asked for one, once. Line 7 had no
    // verdict: sent again, once, and still unanswered.
    assert_eq!(review["batches"]["follow_up_turns"], 3, "{review}");
    assert_eq!(
        review["states"]["unreviewed_by_reason"]["no_verdict"], 1,
        "{review}"
    );
    assert_eq!(review["sites_given"][0]["kind"], "held_across_call");
    assert_eq!(review["sites_given"][0]["line"], 7);
    // The finding went through the same gates: kept, its citation
    // resolved, attributed to the walk.
    let f = ran.findings["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["stable_id"] == "use_after_free::src/ev.c:8")
        .unwrap_or_else(|| panic!("finding not kept: {}", ran.findings));
    assert_eq!(f["dedup_sources"], serde_json::json!(["lifetime-review"]));
    assert_eq!(f["citation_check"]["status"], "resolved", "{f}");
}

/// A run scoped only to non-C files, or by pattern, has no lifetime
/// review.
#[test]
fn a_run_without_scoped_c_files_has_no_lifetime_review() {
    let ran = run(
        "no-lifetime",
        serde_json::json!(["src/**"]),
        vec![
            call("probe_ping", serde_json::json!({"marker": "ok"})),
            done(),
        ],
    );
    assert!(ran.staged_walk.is_none());
    assert!(
        ran.findings.get("lifetime_review").is_none(),
        "{}",
        ran.findings
    );
}

/// A site the review clears by a guard it does not place on the path is
/// unreviewed, with why: in its own section of `findings.json` and
/// counted in the run summary, never a finding.
#[test]
fn a_site_whose_guard_is_not_placed_is_unreviewed_and_no_finding_is_staged() {
    let line = |n: usize| SOURCE.lines().nth(n - 1).unwrap().trim().to_string();
    let verdict = call(
        "write_file",
        serde_json::json!({
            "path": ".lyrik/state/runs/guard/staging/lifetime-review/sites/site-001.json",
            "content": serde_json::json!({
                "file": "src/ev.c", "line": 7, "holds": true, "guarantee": "guard",
                "why": "a flag blocks re-entrant calls",
                "guard": {
                    "name": "in_callback",
                    "set": [{"file": "src/ev.c", "line": 6, "quote": line(6)}],
                    "path": [
                        {"file": "src/ev.c", "line": 7, "quote": line(7)},
                        {"file": "src/ev.c", "line": 8, "quote": line(8)},
                    ],
                    "checked": [{"file": "src/ev.c", "line": 8, "quote": line(8)}],
                },
            }).to_string(),
        }),
    );
    // Each walk reads the scoped file whole, so neither is sent a
    // coverage turn that would take the other's replies.
    let turn = || {
        vec![
            call("read_file", serde_json::json!({"path": "src/ev.c"})),
            verdict.clone(),
            done(),
        ]
    };
    let mut replies = vec![call("probe_ping", serde_json::json!({"marker": "ok"}))];
    replies.extend(turn());
    replies.extend(turn());
    // The review's follow-up turn.
    replies.extend(turn());
    let ran = run("guard", serde_json::json!(["src/ev.c"]), replies);
    let text = ran.staged_walk.unwrap();
    assert!(text.contains("## Verdicts"), "{text}");
    assert!(text.contains("`set`"), "{text}");

    // The failed check was shown to the walk for a second answer, which
    // repeated the verdict: it still does not check.
    assert_eq!(
        ran.findings["lifetime_review"]["batches"]["follow_up_turns"],
        1
    );
    let verdicts = &ran.findings["lifetime_review"]["verdicts"];
    assert_eq!(verdicts["verdicts"], 1, "{verdicts}");
    let g = &verdicts["checks"][0];
    assert_eq!(g["state"], "unreviewed", "{g}");
    assert_eq!(g["reason"], "check_failed", "{g}");
    assert_eq!(g["basis"], "guard", "{g}");
    assert!(
        g["detail"].as_array().unwrap().iter().any(|w| w
            .as_str()
            .unwrap()
            .contains("does not assign `in_callback`")),
        "{g}"
    );
    // Unreviewed is its own section, never a finding.
    let unreviewed = ran.findings["unreviewed_sites"].as_array().unwrap();
    assert_eq!(unreviewed.len(), 1, "{}", ran.findings);
    assert_eq!(unreviewed[0]["line"], 7);
    assert_eq!(unreviewed[0]["reason"], "check_failed");
    assert!(
        ran.findings["findings"]
            .as_array()
            .unwrap()
            .iter()
            .all(|f| f["location"]["line_start"] != 7),
        "{}",
        ran.findings
    );
    assert!(
        ran.report
            .contains("0 sites cleared, 0 findings, 1 unreviewed (check_failed 1)"),
        "{}",
        ran.report
    );
}

/// A file with more functions holding sites than one batch carries:
/// the review is sent the rest in a second turn, so every site found is
/// given to it, and the run says so.
#[test]
fn sites_past_one_batch_are_sent_in_a_later_turn_and_none_is_dropped() {
    let source: String = (0..26)
        .map(|n| format!("static void drop{n}(char *p)\n{{\n  free(p);\n}}\n\n"))
        .collect();
    let turn = || {
        vec![
            call("read_file", serde_json::json!({"path": "src/ev.c"})),
            done(),
        ]
    };
    let mut replies = vec![call("probe_ping", serde_json::json!({"marker": "ok"}))];
    // Sink-walk's turn; the review's first, its second batch, and its
    // 26 unanswered sites sent again eight a turn. Three such turns decide
    // no site, so no more follow.
    for _ in 0..6 {
        replies.extend(turn());
    }
    let ran = run_with("batches", &source, serde_json::json!(["src/ev.c"]), replies);
    let review = &ran.findings["lifetime_review"];
    assert_eq!(review["sites_found"], 26, "{review}");
    assert_eq!(
        review["batches"],
        serde_json::json!({"groups_per_batch": 24, "total": 2, "sent": 2, "follow_up_turns": 3}),
        "{review}"
    );
    assert_eq!(review["sites_given"].as_array().unwrap().len(), 26);
    assert_eq!(review["sites_not_given"], 0);
    // No verdicts were written: every site is unreviewed, none dropped.
    assert_eq!(review["states"]["unreviewed"], 26, "{review}");
    assert_eq!(
        ran.findings["unreviewed_sites"].as_array().unwrap().len(),
        26
    );
    assert!(
        ran.report.contains(
            "lifetime review: 26 sites found; 2 of 2 batches sent (26 groups, 26 sites given)"
        ),
        "{}",
        ran.report
    );
    assert!(
        ran.report.contains("26 unreviewed (no_verdict 26)"),
        "{}",
        ran.report
    );
}
