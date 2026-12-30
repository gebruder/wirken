//! `wirken lyrik rejudge`: decide a stored run again with this binary, from
//! what the run recorded and nothing else. No model is called and no command
//! is run: the confirmations, the executed-evidence check of each
//! reproduction, the variant arm with its poisoned-copy check, the
//! functionality arm and every fix record's arms and verdict are read off the
//! stored `findings.json`, the fix directories and their `observed.json`.
//! One JSON line per finding or record and stage, in a stable order, for a
//! regression harness to compare across builds.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context, Result};
use serde_json::{Value, json};

use super::lyrik_fix::{self, Confirmed, FixInputs, FixOutcome, JudgeInput, TreeRecord};
use super::lyrik_fix_arms::{self as arms, Layout, Observed};
use super::lyrik_ledger::{StagedAt, dropped_claims};

/// Every `exec` result the run's fix directories kept, in order, once each.
fn stored_observed(run_dir: &Path) -> Vec<Observed> {
    let mut by_seq: BTreeMap<usize, Observed> = BTreeMap::new();
    let Ok(dirs) = std::fs::read_dir(run_dir.join("staging/fix")) else {
        return Vec::new();
    };
    for d in dirs.filter_map(|e| e.ok()) {
        let Ok(text) = std::fs::read_to_string(d.path().join("observed.json")) else {
            continue;
        };
        let Ok(rows) = serde_json::from_str::<Vec<Observed>>(&text) else {
            continue;
        };
        for o in rows {
            by_seq.entry(o.seq).or_insert(o);
        }
    }
    by_seq.into_values().collect()
}

fn line(finding: &str, stage: &str, value: impl Into<String>) {
    println!(
        "{}",
        json!({ "finding": finding, "stage": stage, "value": value.into() })
    );
}

fn arms_word(out: &FixOutcome) -> String {
    let order = [
        "reproduction",
        "variant",
        "root_cause",
        "relocation",
        "functionality",
    ];
    order
        .iter()
        .map(
            |name| match out.arms.iter().find(|a| a.arm == *name).map(|a| a.state) {
                Some(arms::ArmState::Pass) => 'P',
                Some(arms::ArmState::Fail) => 'F',
                Some(arms::ArmState::Inconclusive) => 'I',
                Some(arms::ArmState::NotRun) => 'N',
                None => '-',
            },
        )
        .collect()
}

/// The finding as the fix step went on with it: its reproduction the one
/// the record names, the one it replaced among the others.
fn as_fixed(c: &Confirmed, record: &Value) -> Confirmed {
    let command = record
        .pointer("/artifacts/reproduction_command")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .trim();
    match lyrik_fix::reproduction_candidates(c)
        .into_iter()
        .find(|(r, _)| r.command.trim() == command)
    {
        Some((r, _)) => lyrik_fix::with_reproduction(c.clone(), &r),
        None => c.clone(),
    }
}

#[allow(clippy::too_many_arguments)]
fn judge_dir(
    run_dir: &Path,
    run_id: &str,
    target: &Path,
    rel_dir: &str,
    c: &Confirmed,
    record: &Value,
    observed: &[Observed],
    inputs: &FixInputs,
    revision: &str,
) -> FixOutcome {
    let agents: Vec<lyrik_fix::AgentRounds> = record
        .get("agents")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .map(|x| lyrik_fix::AgentRounds {
                    step: x
                        .get("step")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .into(),
                    rounds: x.get("rounds").and_then(Value::as_u64).unwrap_or(0) as usize,
                    round_limit: x.get("round_limit").and_then(Value::as_u64).unwrap_or(0) as usize,
                    incomplete: x
                        .get("incomplete")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                })
                .collect()
        })
        .unwrap_or_default();
    let origin_ran = record
        .pointer("/root_cause_claim/evidence_state")
        .and_then(Value::as_str)
        == Some("confirmed_by_executed_poc");
    lyrik_fix::judge(&JudgeInput {
        run_dir,
        rel_dir,
        run_id,
        confirmed: c,
        revision,
        observed,
        target,
        tree: &TreeRecord::Unchanged,
        agents: &agents,
        fix_model: record
            .get("fix_model")
            .and_then(Value::as_str)
            .unwrap_or_default(),
        inputs,
        changes: &Default::default(),
        origin_ran,
        variant_cap: arms::VARIANT_CAP_DEFAULT,
    })
}

/// Each variant's run in the copy of each cited file with only that file
/// poisoned, where the record holds one: whether the variant runs that
/// file's code. No rule reads it yet; the line keeps it in the replay.
fn report_files(
    id: &str,
    round: &str,
    out: &FixOutcome,
    log: &arms::Log,
    layout: &Layout,
    cited: &[String],
) {
    let key = format!("{id} [{round}]");
    for v in &out.variants {
        for file in cited {
            let e = arms::execution_of_file(log, layout, &v.command, file);
            if e != arms::Execution::Unchecked {
                line(
                    &key,
                    &format!("variant_file {} {file}", v.id),
                    format!("{e:?}").to_lowercase(),
                );
            }
        }
    }
}

fn report(id: &str, round: &str, out: &FixOutcome) {
    let key = format!("{id} [{round}]");
    let count = |o: &str| out.variants.iter().filter(|v| v.outcome == o).count();
    line(
        &key,
        "variant_qualification",
        format!(
            "qualified {} unqualified {} held {} open {} over_cap {}",
            out.variants
                .iter()
                .filter(|v| v.outcome != "unqualified")
                .count(),
            count("unqualified"),
            count("held"),
            count("open"),
            count("over_cap"),
        ),
    );
    for v in &out.variants {
        let reason = v
            .reason
            .as_deref()
            .map(|r| format!(": {r}"))
            .unwrap_or_default();
        // A revision made before variants stopped being copied into it
        // lists the first round's too: its own copies are told apart.
        let home = if v.command.contains("-revision/variants/") {
            "revision:"
        } else {
            ""
        };
        line(
            &key,
            &format!("variant {home}{}", v.id),
            format!("{} (execution {:?}){reason}", v.outcome, v.execution).to_lowercase(),
        );
    }
    let f = out.arms.iter().find(|a| a.arm == "functionality");
    let tests = &out.target_tests;
    line(
        &key,
        "functionality",
        format!(
            "{:?}; tests ran {} regressions {}{}",
            f.map(|a| a.state),
            tests.ran.len(),
            tests.regressions.len(),
            tests
                .not_run
                .as_deref()
                .map(|r| format!("; not run: {r}"))
                .unwrap_or_default()
        )
        .to_lowercase(),
    );
    line(&key, "arms", arms_word(out));
    let mut labels: Vec<&str> = out.labels.to_vec();
    labels.sort_unstable();
    line(
        &key,
        "verdict",
        format!(
            "{} [{}]",
            serde_json::to_value(out.verdict)
                .unwrap_or_default()
                .as_str()
                .unwrap_or("?"),
            labels.join(",")
        ),
    );
}

/// What stands behind a finding's confirmation for the fix step.
#[derive(Debug, PartialEq)]
enum Evidence {
    /// A reproduction the poisoned copy shows runs the target's code.
    Executed(String),
    /// Each checked reproduction a static check or undecided.
    NoneExecuted,
    /// The run had the check and checked no reproduction of it.
    NotChecked,
    /// The run is older than the check: it cannot be decided again.
    OlderThanTheCheck,
}

/// The fix step's evidence for a finding from the poisoned-copy decisions
/// on the log (`rows`, one per reproduction in the order the fix step tries
/// them) and, where they cannot decide, the checks the run recorded
/// (`stored`, source and execution). Only an executed check is evidence: one
/// that could not decide counts as a static check does.
fn decide_evidence(
    rows: &[(&str, arms::Execution)],
    stored: &[(String, String)],
    has_checks: bool,
) -> Evidence {
    if let Some((source, _)) = rows.iter().find(|(_, e)| lyrik_fix::executed_evidence(*e)) {
        return Evidence::Executed(format!("{source} executed"));
    }
    if let Some((source, _)) = stored.iter().find(|(_, e)| e == "executed") {
        return Evidence::Executed(format!("{source} executed (the run's check)"));
    }
    if rows.iter().any(|(_, e)| *e != arms::Execution::Unchecked) || !stored.is_empty() {
        Evidence::NoneExecuted
    } else if has_checks {
        Evidence::NotChecked
    } else {
        Evidence::OlderThanTheCheck
    }
}

/// The records the run staged, off its index: the findings themselves are
/// removed once they are put together.
fn staged_index(run_dir: &Path) -> Vec<Value> {
    std::fs::read_to_string(run_dir.join("staging/index.json"))
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default()
}

/// Each claim a walk registered and staged nothing for, and who gave the
/// reason it ended.
fn report_dropped_claims(run_dir: &Path) {
    let index = staged_index(run_dir);
    let mut walks: Vec<std::path::PathBuf> = std::fs::read_dir(run_dir.join("staging"))
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.join("claims").is_dir())
        .collect();
    walks.sort();
    for dir in walks {
        let Some(walk) = dir.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let staged: Vec<StagedAt> = index
            .iter()
            .filter(|e| e.get("walk").and_then(Value::as_str) == Some(walk))
            .filter_map(|e| {
                let mut at = StagedAt::from_id(e.get("id")?.as_str()?);
                if let (Some(file), Some(line)) = (
                    e.get("file").and_then(Value::as_str),
                    e.get("line").and_then(Value::as_u64),
                ) {
                    at = Some(StagedAt {
                        class: at.map(|a| a.class).unwrap_or_default(),
                        file: file.to_string(),
                        line,
                    });
                }
                at
            })
            .collect();
        for d in dropped_claims(&dir, walk, Some(&staged), "no reason given") {
            line(
                &format!("{walk} {} {}::{}:{}", d.claim, d.class, d.file, d.line),
                "claim",
                format!("dropped, reason by the {}", d.by),
            );
        }
    }
}

/// The state of each lifetime site the review staged a finding on: the
/// state the run recorded, a clearance replaced by a finding of the site's
/// own kind.
fn report_found_sites(run_dir: &Path, body: &Value) {
    let staged: Vec<(String, u64, String)> = staged_index(run_dir)
        .iter()
        .filter(|e| {
            e.get("walk").and_then(Value::as_str) == Some(super::lyrik_lifetime::LIFETIME_WALK)
                && e.get("kind").and_then(Value::as_str) == Some("finding")
        })
        .filter_map(|e| {
            Some((
                e.get("file")?.as_str()?.to_string(),
                e.get("line")?.as_u64()?,
                e.get("id")?.as_str()?.split("::").next()?.to_string(),
            ))
        })
        .collect();
    let checks = body
        .pointer("/lifetime_review/verdicts/checks")
        .and_then(Value::as_array);
    for c in checks.into_iter().flatten() {
        let (Some(file), Some(at), Some(state)) = (
            c.get("file").and_then(Value::as_str),
            c.get("line").and_then(Value::as_u64),
            c.get("state").and_then(Value::as_str),
        ) else {
            continue;
        };
        let here: Vec<&str> = staged
            .iter()
            .filter(|(f, l, _)| f == file && *l == at)
            .map(|(_, _, class)| class.as_str())
            .collect();
        let kind = c.get("kind").cloned().unwrap_or_default();
        let own = serde_json::from_value::<super::lyrik_lifetime::SiteKind>(kind)
            .is_ok_and(|k| here.iter().any(|class| k.answered_by(class)));
        if !here.is_empty() {
            line(
                &super::lyrik_cexec::site_id(file, at as usize),
                "lifetime_site",
                if state == "cleared" && own {
                    "finding, clearance replaced"
                } else {
                    state
                },
            );
        }
    }
}

/// Decide the stored run at `run_dir` (`<target>/.lyrik/state/runs/<run>`)
/// again and print the stage lines.
pub fn run(run_dir: &Path) -> Result<()> {
    let run_dir = run_dir
        .canonicalize()
        .with_context(|| format!("open {}", run_dir.display()))?;
    let run_id = run_dir
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let target = run_dir
        .ancestors()
        .nth(4)
        .context("a run directory sits at <target>/.lyrik/state/runs/<run>")?
        .to_path_buf();
    let findings_path = run_dir.join("findings.json");
    let body: Value = serde_json::from_str(
        &std::fs::read_to_string(&findings_path)
            .with_context(|| format!("read {}", findings_path.display()))?,
    )
    .with_context(|| format!("parse {}", findings_path.display()))?;
    let revision = body
        .get("target_sha")
        .and_then(Value::as_str)
        .unwrap_or("HEAD")
        .to_string();
    let observed = stored_observed(&run_dir);
    let log = arms::Log(&observed);
    let confirmed = lyrik_fix::confirmed_findings(&body);
    let inputs = FixInputs {
        dir: run_dir.clone(),
        config_sha256: String::new(),
        functionality: Default::default(),
        patches: Default::default(),
        reproductions: Default::default(),
        tree: Ok(String::new()),
        opt_outs: Vec::new(),
        run: true,
    };
    // Each finding: whether a reproduction confirms it, and the executed
    // evidence for the one the fix step would go on with.
    let mut ids: Vec<&str> = body
        .get("findings")
        .and_then(Value::as_array)
        .map(|f| {
            f.iter()
                .filter_map(|x| x.get("stable_id").and_then(Value::as_str))
                .collect()
        })
        .unwrap_or_default();
    ids.sort_unstable();
    // Findings the stored checks leave with no executed evidence: the fix
    // step would not take them, so their fix records are not replayed.
    let mut unconfirmed: Vec<&str> = Vec::new();
    let has_checks = body.get("reproduction_checks").is_some();
    for id in ids {
        let Some(c) = confirmed.iter().find(|c| c.stable_id == id) else {
            line(id, "confirmation", "no agreed reproduction at its site");
            continue;
        };
        let rel_dir = format!("staging/fix/{}", lyrik_fix::slug(id));
        // The poisoned-copy decisions on the log first; where they cannot
        // decide, the check the run recorded. Only an executed one is
        // evidence. A run older than the check cannot be decided again.
        let stored: Vec<&Value> = body
            .get("reproduction_checks")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter(|x| x.get("stable_id").and_then(Value::as_str) == Some(id))
                    .collect()
            })
            .unwrap_or_default();
        let mut rows = Vec::new();
        for (r, source) in lyrik_fix::reproduction_candidates(c) {
            let layout = Layout::for_reproduction(&run_id, &rel_dir, &r.command);
            rows.push((source, arms::execution_of(&log, &layout, &r.command)));
        }
        let stored: Vec<(String, String)> = stored
            .iter()
            .map(|s| {
                let f = |k: &str| s.get(k).and_then(Value::as_str).unwrap_or("").to_string();
                (f("source"), f("execution"))
            })
            .collect();
        let confirmed_by = format!("confirmed by {}", c.reproduction.stable_id);
        let (confirmation, execution) = match decide_evidence(&rows, &stored, has_checks) {
            Evidence::Executed(e) => (confirmed_by, e),
            Evidence::NoneExecuted => {
                unconfirmed.push(id);
                (
                    "unconfirmed: no reproduction shown to run the target's code".to_string(),
                    "none executed: each a static check or undecided".to_string(),
                )
            }
            Evidence::NotChecked => {
                unconfirmed.push(id);
                (
                    "unconfirmed: the run did not check a reproduction of it".to_string(),
                    "not checked in the run".to_string(),
                )
            }
            Evidence::OlderThanTheCheck => (
                confirmed_by,
                "unchecked: no stored baseline and poisoned run of a reproduction".to_string(),
            ),
        };
        line(id, "confirmation", confirmation);
        line(id, "reproduction_execution", execution);
    }
    report_dropped_claims(&run_dir);
    report_found_sites(&run_dir, &body);
    // Each fix record, its first round and its revision.
    let records = body
        .get("fixes")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    for record in &records {
        let Some(id) = record.get("stable_id").and_then(Value::as_str) else {
            continue;
        };
        let Some(c) = confirmed.iter().find(|c| c.stable_id == id) else {
            line(
                id,
                "fix",
                "not replayed: the finding is not confirmed from the stored records",
            );
            continue;
        };
        if unconfirmed.contains(&id) {
            line(
                id,
                "fix",
                "not replayed: no reproduction of the finding was shown to run the target's code",
            );
            continue;
        }
        let c = as_fixed(c, record);
        let dir = record
            .get("dir")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let first = record
            .pointer("/revision/first/dir")
            .and_then(Value::as_str)
            .unwrap_or(dir);
        let out = judge_dir(
            &run_dir, &run_id, &target, first, &c, record, &observed, &inputs, &revision,
        );
        report(id, "first", &out);
        let home = lyrik_fix::layout_for(&c, &run_id, first);
        let cited = lyrik_fix::cited_files(&c);
        report_files(id, "first", &out, &log, &home, &cited);
        if first != dir {
            let out = judge_dir(
                &run_dir, &run_id, &target, dir, &c, record, &observed, &inputs, &revision,
            );
            report(id, "revision", &out);
            report_files(id, "revision", &out, &log, &home, &cited);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    /// A stored run with no fix step is read without error, and a run
    /// directory not under `<target>/.lyrik/state/runs/` is refused.
    #[test]
    fn a_stored_run_is_decided_again_from_its_records() {
        let t = tempdir().unwrap();
        let dir = t.path().join("target/.lyrik/state/runs/r1");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("findings.json"),
            r#"{"target_sha":"abc","findings":[{"stable_id":"auth::a.php:9"}],"reproductions":[]}"#,
        )
        .unwrap();
        assert!(run_dir_target(&dir).is_some());
        run(&dir).unwrap();
        assert!(super::run(&t.path().join("missing")).is_err());
    }

    /// The evidence rule on the shapes the stored runs hold: the fourth
    /// draw's Haiku 041 p12_mutl.c:126, whose log cannot decide and whose run
    /// recorded its runner reproduction executed; Haiku 063 roadmap.php:90,
    /// every reproduction a static check; a check the run recorded as
    /// undecided and used, which the earlier rule allowed; a finding the run
    /// did not check; and a run older than the check.
    #[test]
    fn only_an_executed_check_confirms_a_finding() {
        use arms::Execution::*;
        let s = |src: &str, e: &str| (src.to_string(), e.to_string());
        assert_eq!(
            decide_evidence(&[("walk", Unchecked)], &[s("runner", "executed")], true),
            Evidence::Executed("runner executed (the run's check)".into())
        );
        assert_eq!(
            decide_evidence(&[("walk", StaticCheck), ("runner", Executed)], &[], true),
            Evidence::Executed("runner executed".into())
        );
        assert_eq!(
            decide_evidence(
                &[("walk", StaticCheck), ("walk", StaticCheck)],
                &[s("walk", "static_check"), s("walk", "static_check")],
                true
            ),
            Evidence::NoneExecuted
        );
        assert_eq!(
            decide_evidence(&[("runner", Unchecked)], &[s("runner", "unchecked")], true),
            Evidence::NoneExecuted
        );
        assert_eq!(
            decide_evidence(&[("walk", Unchecked)], &[], true),
            Evidence::NotChecked
        );
        assert_eq!(
            decide_evidence(&[("walk", Unchecked)], &[], false),
            Evidence::OlderThanTheCheck
        );
        // The fix step's own rule.
        assert!(lyrik_fix::executed_evidence(Executed));
        assert!(!lyrik_fix::executed_evidence(Unchecked));
        assert!(!lyrik_fix::executed_evidence(StaticCheck));
    }

    fn run_dir_target(p: &Path) -> Option<std::path::PathBuf> {
        p.canonicalize()
            .ok()?
            .ancestors()
            .nth(4)
            .map(Path::to_path_buf)
    }
}
