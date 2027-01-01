//! The ledger: what earlier runs established about a target.
//!
//! One record per claim, one JSON file per record. The ledger itself
//! is kept in the target's inputs directory under the data directory
//! ([`ledger_dir`]), which only the runner writes and no run can
//! reach; a run's walks read a copy staged into the run's own
//! directory ([`staged_dir`]), and nothing reads that copy back. A record says what was claimed, where,
//! at which revision, against which content of the file, whether the
//! claim was observed by an executed run or only reasoned, and which
//! run produced it. Nothing in a record names a model, a provider, a
//! walk or a harness: it is a statement about the target.
//!
//! The runner reads the ledger before a run's walks start and writes
//! it after the run's findings are final. A walk is handed the records
//! for the files it can read. A record with evidence `observed` is
//! settled while its file is unchanged: a staged finding that makes
//! the same claim again is refused with a pointer to the record. A
//! record with evidence `reasoned` is context a walk may re-examine.
//! A record whose file no longer has the content it was established
//! against is `stale`: it is kept, it is marked, and it blocks nothing.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

/// How a claim was established.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Evidence {
    /// Code the claim is about ran, and the run is on record: the
    /// runner traced a reproduction into the cited code, or ran a
    /// patch's check.
    Observed,
    /// A check of the claim ran and agreed, and nothing shows the code
    /// it is about ran: a harness that read or parsed the source.
    StaticConfirmed,
    /// Read from the source; nothing was run.
    Reasoned,
}

/// What kind of claim a record holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// The defect is there.
    Finding,
    /// A proposed defect was examined and set aside.
    Rejection,
    /// A check of a patch against the defect gave a result.
    ArmResult,
}

/// One established claim.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    /// Stable for a `(kind, key)` pair; also the file name.
    pub id: String,
    pub kind: Kind,
    /// `<class>::<file>:<line>`, the key a finding is known by.
    pub key: String,
    /// The claim in words.
    pub claim: String,
    /// The file the claim is about, relative to the target's root.
    pub file: String,
    /// The 1-based line the claim surfaces at.
    pub line: u64,
    /// The revision the claim was established at, when the target is
    /// a git checkout.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit: Option<String>,
    /// SHA-256 of the file's content when the claim was established.
    /// Absent when the file could not be read then; such a record is
    /// never treated as settled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_sha256: Option<String>,
    pub evidence: Evidence,
    /// The run that produced the record.
    pub run: String,
    /// The severity tier the run gave a finding, so a later run can
    /// carry the finding with it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tier: Option<String>,
    /// Set when the file's content is no longer the content the claim
    /// was established against.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub stale: bool,
    /// Set on a finding or rejection whose `observed` rests on the
    /// runner's trace of cited code running. A stored one without it
    /// was written before traces were taken, and is rewritten as
    /// `static_confirmed` when the ledger is read.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub traced: bool,
}

impl Record {
    /// Whether the record stands in the way of the same claim being
    /// checked again: observed, and against the file as it is now.
    pub fn settled(&self) -> bool {
        self.evidence == Evidence::Observed && !self.stale && self.file_sha256.is_some()
    }
}

/// The ledger: `ledger/` in the target's inputs directory
/// (`lyrik_fix::target_inputs_dir`). Only the runner writes it, after a
/// run's findings are final; every decision that reads the ledger
/// reads this one.
pub fn ledger_dir(inputs: &Path) -> PathBuf {
    inputs.join("ledger")
}

/// Where a run's walks read the ledger: `ledger/` in the run's own
/// directory, a copy written at run start. What is there is for a
/// walk to read; the runner never reads it back.
pub fn staged_dir(run_dir: &Path) -> PathBuf {
    run_dir.join("ledger")
}

/// The staged copy's path, relative to the target, as a walk reads it.
pub fn staged_path(run_id: &str) -> String {
    format!(".lyrik/state/runs/{run_id}/ledger")
}

/// Write `records` into the run's staged copy, one file each.
pub fn stage(records: &[Record], run_dir: &Path) -> Result<()> {
    let dir = staged_dir(run_dir);
    for record in records {
        write_record(&dir, record)?;
    }
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// SHA-256 of a file under the target, or `None` when it cannot be
/// read or is not inside the target.
pub fn file_sha256(target: &Path, rel: &str) -> Option<String> {
    let rel_path = Path::new(rel);
    if rel_path.is_absolute()
        || rel_path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return None;
    }
    let bytes = std::fs::read(target.join(rel_path)).ok()?;
    Some(hex(&Sha256::digest(&bytes)))
}

/// The id of the record for `(kind, key)`: 16 hex characters.
pub fn record_id(kind: Kind, key: &str) -> String {
    let tag = match kind {
        Kind::Finding => "finding",
        Kind::Rejection => "rejection",
        Kind::ArmResult => "arm_result",
    };
    let mut h = Sha256::new();
    h.update(tag.as_bytes());
    h.update([0]);
    h.update(key.as_bytes());
    hex(&h.finalize()[..8])
}

/// Read every record, marking as stale each one whose file no longer
/// has the content it was established against. A mark that changed is
/// written back, so the ledger on disk says what the next reader will
/// see. A file that is not a record is skipped.
/// `dir` is the ledger's directory, `target` the tree its records are
/// about.
pub fn load(dir: &Path, target: &Path) -> Result<Vec<Record>> {
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
        .with_context(|| format!("read {}", dir.display()))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.is_file() && p.extension().is_some_and(|x| x == "json"))
        .collect();
    files.sort();
    let mut out = Vec::with_capacity(files.len());
    for path in files {
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        let Ok(mut record) = serde_json::from_str::<Record>(&text) else {
            continue;
        };
        let stale = match &record.file_sha256 {
            Some(was) => file_sha256(target, &record.file).as_ref() != Some(was),
            None => false,
        };
        // An `observed` finding or rejection with no trace behind it
        // was never shown to be more than a check that passed.
        let untraced = record.evidence == Evidence::Observed
            && !record.traced
            && record.kind != Kind::ArmResult;
        if untraced {
            record.evidence = Evidence::StaticConfirmed;
        }
        if stale != record.stale || untraced {
            record.stale = stale;
            write_record(dir, &record)?;
        }
        out.push(record);
    }
    Ok(out)
}

fn write_record(dir: &Path, record: &Record) -> Result<()> {
    std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    let path = dir.join(format!("{}.json", record.id));
    let tmp = dir.join(format!("{}.json.tmp", record.id));
    std::fs::write(&tmp, serde_json::to_string_pretty(record)?)
        .with_context(|| format!("write {}", tmp.display()))?;
    std::fs::rename(&tmp, &path).with_context(|| format!("write {}", path.display()))
}

/// Write `records` into the ledger. A record replaces the one with
/// its id, except that a reasoned record never replaces a settled
/// one: what a run observed is not overwritten by what a later run
/// only read. Returns how many records were written.
pub fn upsert(dir: &Path, target: &Path, records: &[Record]) -> Result<usize> {
    let existing = load(dir, target)?;
    let mut written = 0;
    for record in records {
        let held = existing.iter().find(|e| e.id == record.id);
        if let Some(held) = held
            && held.settled()
            && record.evidence == Evidence::Reasoned
        {
            continue;
        }
        if held == Some(record) {
            continue;
        }
        write_record(dir, record)?;
        written += 1;
    }
    Ok(written)
}

/// `(key, file, line)` of a finding-shaped object: its `stable_id`
/// when it has one, else the key built from its first `framing` and
/// its `location`.
pub fn claim_key(finding: &Value) -> Option<(String, String, u64)> {
    let location = finding.get("location")?;
    let file = location.get("file")?.as_str()?.to_string();
    let line = location.get("line_start")?.as_u64()?;
    let key = match finding.get("stable_id").and_then(Value::as_str) {
        Some(id) if !id.is_empty() => id.to_string(),
        _ => {
            let class = finding.get("framing")?.as_array()?.first()?.as_str()?;
            format!("{class}::{file}:{line}")
        }
    };
    Some((key, file, line))
}

/// The records a finished run establishes, from its `findings.json`
/// body and its rejection records.
///
/// - A kept finding is a `finding` record: `observed` when a
///   reproduction of it ran and its replay agreed, else `reasoned`.
/// - A rejection is a `rejection` record: `observed` when the replay
///   rule (8) made it, since a command was run and showed otherwise,
///   else `reasoned`.
/// - Each arm of a fix record that passed or failed on an executed run
///   is an `arm_result` record, `observed`. An arm that did not run or
///   was inconclusive establishes nothing and writes none.
pub fn records_from_run(
    target: &Path,
    body: &Value,
    rejections: &[Value],
    run_id: &str,
) -> Vec<Record> {
    let commit = body
        .get("target_sha")
        .and_then(Value::as_str)
        .map(str::to_string);
    let empty = Vec::new();
    let reproductions = body
        .get("reproductions")
        .and_then(Value::as_array)
        .unwrap_or(&empty);
    // What the reproductions of `key` are evidence of: `observed`
    // where the runner's trace shows cited code ran, a check that
    // agreed where one was reproduced without that, else nothing run.
    let evidence_of = |key: &str, agreed: bool| {
        let mut best = Evidence::Reasoned;
        for r in reproductions.iter().filter(|r| {
            r.get("stable_id").and_then(Value::as_str) == Some(key)
                && r.get("agreement").and_then(Value::as_bool) == Some(agreed)
                && (!agreed || r.get("outcome").and_then(Value::as_str) == Some("reproduced"))
        }) {
            match r.get("evidence").and_then(Value::as_str) {
                Some("observed") => return Evidence::Observed,
                Some(_) => best = Evidence::StaticConfirmed,
                None => {}
            }
        }
        best
    };
    let record =
        |kind: Kind, key: String, claim: String, file: String, line: u64, ev: Evidence| Record {
            id: record_id(kind, &key),
            kind,
            file_sha256: file_sha256(target, &file),
            key,
            claim,
            file,
            line,
            commit: commit.clone(),
            evidence: ev,
            run: run_id.to_string(),
            tier: None,
            stale: false,
            traced: ev == Evidence::Observed && kind != Kind::ArmResult,
        };
    let mut out: Vec<Record> = Vec::new();
    let findings = body
        .get("findings")
        .and_then(Value::as_array)
        .unwrap_or(&empty);
    for f in findings {
        // A finding this run carried from the ledger is not something
        // this run established.
        if f.get("carried").is_some() {
            continue;
        }
        let Some((key, file, line)) = claim_key(f) else {
            continue;
        };
        let claim = f
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let ev = evidence_of(&key, true);
        let mut made = record(Kind::Finding, key, claim, file, line, ev);
        made.tier = f.get("tier").and_then(Value::as_str).map(str::to_string);
        out.push(made);
    }
    for r in rejections {
        let Some((key, file, line)) = claim_key(r) else {
            continue;
        };
        let title = r.get("title").and_then(Value::as_str).unwrap_or_default();
        let reason = r.get("reason").and_then(Value::as_str).unwrap_or_default();
        // A replay that disagreed ran the command and saw otherwise.
        // It observed that only where the runner's trace of it shows
        // cited code ran; else it is a check that ran, and no more.
        let ev = if r.get("rule").and_then(Value::as_u64) == Some(8) {
            match evidence_of(&key, false) {
                Evidence::Observed => Evidence::Observed,
                _ => Evidence::StaticConfirmed,
            }
        } else {
            Evidence::Reasoned
        };
        out.push(record(
            Kind::Rejection,
            key,
            format!("set aside: {title}: {reason}"),
            file,
            line,
            ev,
        ));
    }
    let fixes = body
        .get("fixes")
        .and_then(Value::as_array)
        .unwrap_or(&empty);
    for fix in fixes {
        let Some(stable_id) = fix.get("stable_id").and_then(Value::as_str) else {
            continue;
        };
        let Some(finding) = findings
            .iter()
            .find(|f| f.get("stable_id").and_then(Value::as_str) == Some(stable_id))
        else {
            continue;
        };
        let Some((_, file, line)) = claim_key(finding) else {
            continue;
        };
        let arms = fix.get("arms").and_then(Value::as_array).unwrap_or(&empty);
        for arm in arms {
            let (Some(name), Some(state)) = (
                arm.get("arm").and_then(Value::as_str),
                arm.get("state").and_then(Value::as_str),
            ) else {
                continue;
            };
            let executed = arm.get("basis").and_then(Value::as_str) == Some("executed");
            if !executed || !matches!(state, "pass" | "fail") {
                continue;
            }
            let verb = if state == "pass" { "passed" } else { "failed" };
            out.push(record(
                Kind::ArmResult,
                format!("{stable_id}#{name}"),
                format!("a patch for this finding {verb} the {name} check"),
                file.clone(),
                line,
                Evidence::Observed,
            ));
        }
    }
    // One record per id: the first stands.
    let mut seen = std::collections::HashSet::new();
    out.retain(|r| seen.insert(r.id.clone()));
    out
}

/// Whether `path` matches `pattern`, a glob over `/`-separated
/// segments: `*` and `?` stay inside one segment, `**` spans any
/// number of them.
fn glob_matches(pattern: &str, path: &str) -> bool {
    fn segment(p: &[u8], t: &[u8]) -> bool {
        match (p.first(), t.first()) {
            (None, None) => true,
            (Some(b'*'), _) => segment(&p[1..], t) || (!t.is_empty() && segment(p, &t[1..])),
            (Some(b'?'), Some(_)) => segment(&p[1..], &t[1..]),
            (Some(a), Some(b)) if a == b => segment(&p[1..], &t[1..]),
            _ => false,
        }
    }
    fn parts(p: &[&str], t: &[&str]) -> bool {
        match p.first() {
            None => t.is_empty(),
            Some(&"**") => parts(&p[1..], t) || (!t.is_empty() && parts(p, &t[1..])),
            Some(first) => {
                !t.is_empty()
                    && segment(first.as_bytes(), t[0].as_bytes())
                    && parts(&p[1..], &t[1..])
            }
        }
    }
    let p: Vec<&str> = pattern.split('/').collect();
    let t: Vec<&str> = path.split('/').collect();
    parts(&p, &t)
}

/// The files a run's walks work on, from `scope` in the target's
/// `.lyrik/config.json`: a path is in the area when an `include`
/// pattern matches it and no `exclude` pattern does. With no `include`
/// every file is in the area. A pattern with no `/` matches a file of
/// that name in any directory.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Area {
    include: Vec<String>,
    exclude: Vec<String>,
}

impl Area {
    pub fn from_config(config: &Value) -> Self {
        let list = |key: &str| -> Vec<String> {
            config
                .pointer(&format!("/scope/{key}"))
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default()
        };
        Area {
            include: list("include"),
            exclude: list("exclude"),
        }
    }

    pub fn contains(&self, path: &str) -> bool {
        let hit = |pattern: &String| {
            glob_matches(pattern, path)
                || (!pattern.contains('/') && glob_matches(&format!("**/{pattern}"), path))
        };
        (self.include.is_empty() || self.include.iter().any(hit)) && !self.exclude.iter().any(hit)
    }
}

/// What a walk is handed before it starts: in `area`, the full records
/// that are not stale for the files of its area; in `index`, one line
/// for every other record (stale ones, and those for files outside the
/// area) with its id, key, evidence and stale mark. A record in the
/// index is read whole from the run's staged copy, `staged_at/<id>.json`.
pub fn for_walk(records: &[Record], area: &Area, staged_at: &str) -> Value {
    let full: Vec<&Record> = records
        .iter()
        .filter(|r| !r.stale && area.contains(&r.file))
        .collect();
    let index: Vec<Value> = records
        .iter()
        .filter(|r| r.stale || !area.contains(&r.file))
        .map(|r| {
            serde_json::json!({
                "id": r.id, "key": r.key, "evidence": r.evidence, "stale": r.stale,
            })
        })
        .collect();
    serde_json::json!({
        "area": full,
        "index": index,
        "read_a_record_at": format!("{staged_at}/<id>.json"),
    })
}

/// How far apart two lines may be and still be the same place. A
/// walk and an earlier run often name a defect one or two lines apart
/// (the function's first line, or the statement inside it).
pub const LINE_WINDOW: u64 = 2;

/// The settled record at a place, if there is one: observed, against
/// the file as it is now, in the same file within [`LINE_WINDOW`]
/// lines. The class a walk gave the claim is not compared: two names
/// for one defect are one defect. An arm result is about a patch and
/// settles nothing about the code.
pub fn settled_at<'a>(records: &'a [Record], file: &str, line: u64) -> Option<&'a Record> {
    records
        .iter()
        .filter(|r| r.settled() && r.kind != Kind::ArmResult && r.file == file)
        .filter(|r| r.line.abs_diff(line) <= LINE_WINDOW)
        .min_by_key(|r| r.line.abs_diff(line))
}

/// The runner's answer to a claim a walk registered.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ClaimDecision {
    pub walk: String,
    /// The claim file's name, `claim-NNN.json`.
    pub file: String,
    pub key: String,
    /// Where the claim is: the target file and line it named.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub at: Option<(String, u64)>,
    /// `registered`; `refused` when the ledger already settles the
    /// place; `registered_distinct` when the walk named the settled
    /// record and said how its claim differs.
    pub decision: &'static str,
    /// The settled record at the place, when there is one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub record: Option<String>,
    /// The run that record came from.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub established_by_run: Option<String>,
    /// The walk's sentence on how its claim differs from the record.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub how: Option<String>,
}

/// Whether `name`, in a walk's `claims/`, is a claim, not the runner's
/// answer to one or the walk's record of dropping one.
fn is_claim_file(name: &str) -> bool {
    name.ends_with(".json") && !name.ends_with(".decision.json") && !name.ends_with(".dropped.json")
}

/// A claim a walk registered: its file's stem, and what it names.
#[derive(Debug, Clone, PartialEq)]
pub struct RegisteredClaim {
    pub stem: String,
    pub class: String,
    pub file: String,
    pub line: u64,
}

/// Where a walk staged a record: its class, file and line.
#[derive(Debug, Clone, PartialEq)]
pub struct StagedAt {
    pub class: String,
    pub file: String,
    pub line: u64,
}

impl StagedAt {
    /// Read off a `<class>::<file>:<line>` id.
    pub fn from_id(id: &str) -> Option<StagedAt> {
        let (class, place) = id.split_once("::")?;
        let (file, line) = place.rsplit_once(':')?;
        Some(StagedAt {
            class: class.to_string(),
            file: file.to_string(),
            line: line.parse().ok()?,
        })
    }
}

/// A claim that ended with no staged finding, and why.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct DroppedClaim {
    pub walk: String,
    /// The claim file's name, `claim-NNN.json`.
    pub claim: String,
    pub class: String,
    pub file: String,
    pub line: u64,
    pub reason: String,
    /// `walk` when the reason is the walk's, `runner` when it gave none.
    pub by: &'static str,
    /// The line of the target, `<file>:<line>`, the walk cited against it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub defeated_by: Option<String>,
    /// The staged finding it repeats, `<class>::<file>:<line>`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub same_as: Option<String>,
}

/// The claims under `<walk_dir>/claims/` the runner did not refuse, in
/// file order. One that cannot be read was answered `refused`.
fn registered_claims(walk_dir: &Path) -> Vec<RegisteredClaim> {
    let dir = walk_dir.join("claims");
    let read = |name: &str| -> Option<Value> {
        serde_json::from_str(&std::fs::read_to_string(dir.join(name)).ok()?).ok()
    };
    let mut names: Vec<String> = std::fs::read_dir(&dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().to_str().map(str::to_string))
        .filter(|n| is_claim_file(n))
        .collect();
    names.sort();
    names
        .iter()
        .filter_map(|name| {
            let stem = name.trim_end_matches(".json");
            let refused = read(&format!("{stem}.decision.json"))
                .is_some_and(|d| d.get("decision").and_then(Value::as_str) == Some("refused"));
            if refused {
                return None;
            }
            let (class, file, line) = claim_fields(&read(name)?)?;
            Some(RegisteredClaim {
                stem: stem.to_string(),
                class,
                file,
                line,
            })
        })
        .collect()
}

/// What `walk_dir` holds staged: its findings, its rejections, and the
/// findings the ledger refused.
fn staged_in(walk_dir: &Path) -> Vec<StagedAt> {
    staged_from(walk_dir, &["findings", "rejections", "ledger-refused"])
}

fn staged_from(walk_dir: &Path, subs: &[&str]) -> Vec<StagedAt> {
    let mut out = Vec::new();
    for sub in subs {
        for e in std::fs::read_dir(walk_dir.join(sub))
            .into_iter()
            .flatten()
            .flatten()
        {
            let Ok(v) = super::lyrik_walks::read_staged_json(&e.path()) else {
                continue;
            };
            // A finding the runner cannot read answers no claim.
            if *sub == "findings" && super::lyrik_walks::malformed(&v).is_some() {
                continue;
            }
            let by_id = v
                .get("stable_id")
                .and_then(Value::as_str)
                .and_then(StagedAt::from_id);
            let at = v
                .pointer("/location/file")
                .and_then(Value::as_str)
                .zip(v.pointer("/location/line_start").and_then(Value::as_u64));
            match (at, by_id) {
                (Some((file, line)), id) => out.push(StagedAt {
                    class: v
                        .pointer("/framing/0")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                        .or(id.map(|i| i.class))
                        .unwrap_or_default(),
                    file: file.to_string(),
                    line,
                }),
                (None, Some(id)) => out.push(id),
                (None, None) => {}
            }
        }
    }
    out
}

/// The claims no staged record answers. A record answers a claim in its
/// file within [`LINE_WINDOW`] lines, whatever its class; one left over
/// answers the nearest claim of its own class in the file, once.
fn unanswered_claims(claims: Vec<RegisteredClaim>, staged: &[StagedAt]) -> Vec<RegisteredClaim> {
    let near = |c: &RegisteredClaim, s: &StagedAt| {
        c.file == s.file && c.line.abs_diff(s.line) <= LINE_WINDOW
    };
    let mut spare: Vec<&StagedAt> = staged
        .iter()
        .filter(|s| !claims.iter().any(|c| near(c, s)))
        .collect();
    let mut open: Vec<RegisteredClaim> = claims
        .into_iter()
        .filter(|c| !staged.iter().any(|s| near(c, s)))
        .collect();
    while let Some((_, i, j)) = open
        .iter()
        .enumerate()
        .flat_map(|(i, c)| {
            spare
                .iter()
                .enumerate()
                .filter(|(_, s)| s.file == c.file && s.class == c.class)
                .map(move |(j, s)| (s.line.abs_diff(c.line), i, j))
        })
        .min()
    {
        open.remove(i);
        spare.remove(j);
    }
    open
}

/// The walk's record of dropping a claim, where it wrote one with a reason.
fn drop_record(walk_dir: &Path, stem: &str) -> Option<(String, Value)> {
    let path = walk_dir.join(format!("claims/{stem}.dropped.json"));
    let v = super::lyrik_walks::read_staged_json(&path).ok()?;
    let reason = v.get("reason")?.as_str()?.trim();
    (!reason.is_empty()).then(|| (reason.to_string(), v.clone()))
}

/// The text of `line` of `file`, a path inside `target`.
fn target_line(target: &Path, file: &str, line: u64) -> Option<String> {
    let root = target.canonicalize().ok()?;
    let path = root.join(file).canonicalize().ok()?;
    if Path::new(file).is_absolute() || !path.starts_with(&root) {
        return None;
    }
    let text = String::from_utf8_lossy(&std::fs::read(path).ok()?).into_owned();
    let n = usize::try_from(line).ok()?.checked_sub(1)?;
    text.lines().nth(n).map(str::to_string)
}

/// The line `defeated_by` cites, `<file>:<line>`, or why the runner cannot
/// place it. The quote has to be on that line of the target.
fn cited_against(target: &Path, drop: &Value) -> Result<String, String> {
    let Some(cite) = drop.get("defeated_by") else {
        return Err("it cites no line in `defeated_by`".to_string());
    };
    let file = cite.get("file").and_then(Value::as_str).unwrap_or_default();
    let line = cite.get("line").and_then(Value::as_u64).unwrap_or(0);
    let squash = |t: &str| t.split_whitespace().collect::<Vec<_>>().join(" ");
    let quote = squash(
        cite.get("quote")
            .and_then(Value::as_str)
            .unwrap_or_default(),
    );
    match target_line(target, file, line) {
        None => Err(format!(
            "`defeated_by` {file}:{line} is no line of the repository"
        )),
        Some(text) if quote.is_empty() || !squash(&text).contains(&quote) => Err(format!(
            "the quote in `defeated_by` is not on {file}:{line}"
        )),
        Some(_) => Ok(format!("{file}:{line}")),
    }
}

/// The findings every walk of the run staged, by the run's staging
/// directory.
fn staged_by_all(staging: &Path) -> Vec<StagedAt> {
    let mut walks: Vec<std::path::PathBuf> = std::fs::read_dir(staging)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    walks.sort();
    walks
        .iter()
        .flat_map(|w| staged_from(w, &["findings", "ledger-refused"]))
        .collect()
}

/// How an unanswered claim ends.
#[derive(Debug, Clone, PartialEq)]
enum Ending {
    /// Ruled out by this line of the target.
    Defeated(String, String),
    /// Repeats this staged finding.
    Repeats(String, String),
    /// Neither: the walk's reason, where it gave one, and what it lacks.
    Unproven(Option<String>, String),
}

fn ending(target: &Path, walk_dir: &Path, c: &RegisteredClaim, all: &[StagedAt]) -> Ending {
    let near = |file: &str, line: u64| {
        all.iter()
            .find(|s| s.file == file && s.line.abs_diff(line) <= LINE_WINDOW)
            .map(|s| format!("{}::{}:{}", s.class, s.file, s.line))
    };
    let drop = drop_record(walk_dir, &c.stem);
    let reason = drop.as_ref().map(|(r, _)| r.clone());
    let named = drop
        .as_ref()
        .and_then(|(_, v)| StagedAt::from_id(v.get("same_as")?.as_str()?))
        .and_then(|at| near(&at.file, at.line));
    let lacks = match &drop {
        None => "no finding and no reason".to_string(),
        Some((r, v)) => match cited_against(target, v) {
            Ok(at) => return Ending::Defeated(r.clone(), at),
            Err(why) => why,
        },
    };
    match named.or_else(|| near(&c.file, c.line)) {
        Some(id) => Ending::Repeats(
            reason.unwrap_or_else(|| "a staged finding has its place".to_string()),
            id,
        ),
        None => Ending::Unproven(reason, lacks),
    }
}

/// The turn that asks a walk about each claim it registered and left with
/// no finding, no line cited against it and no staged finding it repeats.
/// `None` when there is none.
pub fn open_claims_prompt(
    target: &Path,
    walk_dir: &Path,
    walk: &str,
    run_id: &str,
) -> Option<String> {
    let all = walk_dir.parent().map(staged_by_all).unwrap_or_default();
    let list: String = unanswered_claims(registered_claims(walk_dir), &staged_in(walk_dir))
        .into_iter()
        .filter_map(|c| match ending(target, walk_dir, &c, &all) {
            Ending::Unproven(_, lacks) => Some(format!(
                "- `{}`: `{}` at `{}:{}`: {lacks}\n",
                c.stem, c.class, c.file, c.line
            )),
            _ => None,
        })
        .collect();
    if list.is_empty() {
        return None;
    }
    Some(format!(
        "You registered the claims below in {walk} and they are still open. End each one now, \
         under `.lyrik/state/runs/{run_id}/staging/{walk}/`. {CLAIM_ENDINGS} A claim you leave \
         open is reported as an unproven finding. Do not start new work.\n\n{list}"
    ))
}

/// The ways a claim ends, as a walk is told them.
pub const CLAIM_ENDINGS: &str = "If the defect stands, stage its finding. If a line of this \
     repository defeats it, write `claims/<claim>.dropped.json` with `{\"reason\": \"<how that \
     line defeats it>\", \"defeated_by\": {\"file\", \"line\", \"quote\"}}`, the quote copied from \
     that line. If it repeats a finding already staged, or you registered it on the wrong line, \
     write `{\"reason\": \"<why>\", \"same_as\": \"<class>::<file>:<line>\"}` naming that finding. \
     If you would drop it because something you cannot see may stop it, a check outside the \
     repository or code you did not read, that does not rule it out: stage its finding, complete, \
     with one more field, `\"unproven\": \"<what may stop it>\"`. A defect you traced in the code \
     is not unproven because nothing ran it or because you do not know how it is deployed: stage \
     it without the field.";

/// Every claim of `walk` that ended with no staged record, with the walk's
/// reason, or `otherwise` where it gave none. `staged` is what the walk
/// staged; `None` reads its staging directory.
pub fn dropped_claims(
    walk_dir: &Path,
    walk: &str,
    staged: Option<&[StagedAt]>,
    otherwise: &str,
) -> Vec<DroppedClaim> {
    let read;
    let staged = match staged {
        Some(s) => s,
        None => {
            read = staged_in(walk_dir);
            &read
        }
    };
    unanswered_claims(registered_claims(walk_dir), staged)
        .into_iter()
        .map(|c| {
            let given = drop_record(walk_dir, &c.stem).map(|(r, _)| r);
            dropped(walk, c, given, otherwise)
        })
        .collect()
}

fn dropped(walk: &str, c: RegisteredClaim, given: Option<String>, otherwise: &str) -> DroppedClaim {
    DroppedClaim {
        walk: walk.to_string(),
        claim: format!("{}.json", c.stem),
        class: c.class,
        file: c.file,
        line: c.line,
        by: if given.is_some() { "walk" } else { "runner" },
        reason: given.unwrap_or_else(|| otherwise.to_string()),
        defeated_by: None,
        same_as: None,
    }
}

/// End every open claim of `walk`: dropped where a line of the target or a
/// staged finding ends it, and otherwise staged as a finding marked
/// `unproven` with the walk's reason. Returns the dropped claims and the
/// ones staged. A claim `settled` names, or at a place that is no line of
/// the target, is dropped.
pub fn end_open_claims(
    target: &Path,
    walk_dir: &Path,
    walk: &str,
    settled: &dyn Fn(&str, u64) -> bool,
    otherwise: &str,
) -> std::io::Result<(Vec<DroppedClaim>, Vec<DroppedClaim>)> {
    let all = walk_dir.parent().map(staged_by_all).unwrap_or_default();
    let (mut out, mut unproven) = (Vec::new(), Vec::new());
    for c in unanswered_claims(registered_claims(walk_dir), &staged_in(walk_dir)) {
        let quote = target_line(target, &c.file, c.line);
        match ending(target, walk_dir, &c, &all) {
            Ending::Defeated(reason, at) => out.push(DroppedClaim {
                defeated_by: Some(at),
                ..dropped(walk, c, Some(reason), otherwise)
            }),
            Ending::Repeats(reason, id) => {
                let given = drop_record(walk_dir, &c.stem).map(|(r, _)| r);
                out.push(DroppedClaim {
                    same_as: Some(id),
                    ..dropped(walk, c, given, &reason)
                });
            }
            Ending::Unproven(given, _) if settled(&c.file, c.line) => {
                out.push(dropped(walk, c, given, "the site's state decides it"));
            }
            Ending::Unproven(given, _) => {
                let Some(quote) = quote else {
                    out.push(dropped(
                        walk,
                        c,
                        given,
                        "it names no line of the repository",
                    ));
                    continue;
                };
                let stem = c.stem.clone();
                let d = dropped(walk, c, given, otherwise);
                let dir = walk_dir.join("findings");
                std::fs::create_dir_all(&dir)?;
                std::fs::write(
                    dir.join(format!("finding-unproven-{stem}.json")),
                    serde_json::to_string_pretty(&unproven_finding(&d, quote.trim()))?,
                )?;
                unproven.push(d);
            }
        }
    }
    Ok((out, unproven))
}

/// Of the claims dropped as repeats, those at a place `found` says has the
/// defect and outside the function of the finding they name: each is staged
/// as a finding at its own place, with the named finding's text and
/// `related` naming it. Returns the claims still dropped and these.
pub fn keep_places(
    target: &Path,
    staging: &Path,
    walk: &str,
    dropped: Vec<DroppedClaim>,
    found: &dyn Fn(&str, u64) -> bool,
) -> std::io::Result<(Vec<DroppedClaim>, Vec<DroppedClaim>)> {
    let (mut out, mut apart) = (Vec::new(), Vec::new());
    for d in dropped {
        let named = d
            .same_as
            .as_deref()
            .filter(|_| found(&d.file, d.line))
            .and_then(StagedAt::from_id)
            .filter(|at| {
                !super::lyrik_classes::same_function(target, (&d.file, d.line), (&at.file, at.line))
            })
            .and_then(|at| staged_finding(staging, &at));
        let (Some(named), Some(quote)) = (named, target_line(target, &d.file, d.line)) else {
            out.push(d);
            continue;
        };
        let dir = staging.join(walk).join("findings");
        std::fs::create_dir_all(&dir)?;
        std::fs::write(
            dir.join(format!("finding-place-{}", d.claim)),
            serde_json::to_string_pretty(&finding_at(&d, &named, quote.trim()))?,
        )?;
        apart.push(d);
    }
    Ok((out, apart))
}

/// The finding a walk staged at `at`, first by the walk's name.
fn staged_finding(staging: &Path, at: &StagedAt) -> Option<Value> {
    let mut paths: Vec<std::path::PathBuf> = std::fs::read_dir(staging)
        .ok()?
        .flatten()
        .filter_map(|w| std::fs::read_dir(w.path().join("findings")).ok())
        .flat_map(|d| d.flatten().map(|e| e.path()))
        .collect();
    paths.sort();
    paths
        .iter()
        .filter_map(|p| super::lyrik_walks::read_staged_json(p).ok())
        .find(|v| {
            v.pointer("/location/file").and_then(Value::as_str) == Some(&at.file)
                && v.pointer("/location/line_start").and_then(Value::as_u64) == Some(at.line)
                && v.pointer("/framing/0")
                    .and_then(Value::as_str)
                    .is_none_or(|c| c == at.class)
        })
}

/// `named`, the finding claim `d` repeats, at the claim's own place.
fn finding_at(d: &DroppedClaim, named: &Value, quote: &str) -> Value {
    let id = format!("{}::{}:{}", d.class, d.file, d.line);
    let mut f = named.clone();
    let said = |k: &str| named.get(k).and_then(Value::as_str).unwrap_or_default();
    f["id"] = serde_json::json!(id);
    f["stable_id"] = serde_json::json!(id);
    f["framing"] = serde_json::json!([d.class]);
    f["location"] = serde_json::json!({"file": d.file, "line_start": d.line, "quote": quote});
    f["summary"] = serde_json::json!(format!("{} {}", d.reason, said("summary")));
    f["related"] = serde_json::json!([said("stable_id")]);
    f
}

/// The finding the runner stages for a claim left unproven.
fn unproven_finding(d: &DroppedClaim, quote: &str) -> Value {
    let id = format!("{}::{}:{}", d.class, d.file, d.line);
    serde_json::json!({
        "id": id,
        "stable_id": id,
        "framing": [d.class],
        "location": {"file": d.file, "line_start": d.line, "quote": quote},
        "title": format!("Unproven {} at {}:{}", d.class.replace('_', " "), d.file, d.line),
        "summary": format!(
            "{} registered this claim and neither staged a finding for it nor cited a line of \
             the repository that defeats it. {}: {}",
            d.walk,
            if d.by == "walk" { "Its reason" } else { "The runner's note" },
            d.reason
        ),
        "tier": "LOW",
        "unproven": d.reason,
    })
}

/// Give a finding marked `unproven` low confidence. A mark that is not a
/// reason in words is taken off.
pub fn stamp_unproven(f: &mut Value) {
    let Some(obj) = f.as_object_mut() else { return };
    let Some(mark) = obj.remove("unproven") else {
        return;
    };
    if let Some(why) = mark.as_str().map(str::trim).filter(|w| !w.is_empty()) {
        obj.insert("unproven".to_string(), serde_json::json!(why));
        obj.insert("confidence".to_string(), serde_json::json!("low"));
    }
}

/// Take the `unproven` mark off a finding.
pub fn clear_unproven(f: &mut Value) {
    if let Some(obj) = f.as_object_mut()
        && obj.remove("unproven").is_some()
    {
        obj.remove("confidence");
    }
}

/// The class, file and line a claim names, in either of its shapes.
fn claim_fields(c: &Value) -> Option<(String, String, u64)> {
    let class = c
        .get("class")
        .and_then(Value::as_str)
        .or_else(|| c.pointer("/framing/0").and_then(Value::as_str))?;
    let file = c
        .get("file")
        .and_then(Value::as_str)
        .or_else(|| c.pointer("/location/file").and_then(Value::as_str))?;
    let line = c
        .get("line")
        .and_then(Value::as_u64)
        .or_else(|| c.pointer("/location/line_start").and_then(Value::as_u64))?;
    Some((class.to_string(), file.to_string(), line))
}

/// Answer each claim under `<walk_dir>/claims/` that has no answer
/// yet. A claim is `claim-NNN.json` with `class` (or the first of
/// `framing`), `file` and `line` (or a `location`). The answer is
/// written beside it as `claim-NNN.decision.json`.
///
/// A claim at a place the ledger already settles ([`settled_at`]) is
/// `refused`, with the record and its run, whatever class it names.
/// The walk may register again with `differs_from` naming that record
/// and `how`, one sentence on how its claim differs: that is accepted
/// as `registered_distinct` and recorded. Any other claim is
/// `registered`. Every answer carries the full records for the claim's
/// file that are not stale, so registering a claim is also how a walk
/// gets the ledger for the file it is about to work on. A claim that
/// cannot be read is answered `refused` with the reason, so a walk is
/// never left waiting.
pub fn answer_claims(
    walk_dir: &Path,
    walk: &str,
    records: &[Record],
    staged_at: &str,
) -> Result<Vec<ClaimDecision>> {
    let dir = walk_dir.join("claims");
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut names: Vec<String> = std::fs::read_dir(&dir)
        .with_context(|| format!("read {}", dir.display()))?
        .filter_map(|e| e.ok())
        .filter_map(|e| e.file_name().to_str().map(str::to_string))
        .filter(|n| is_claim_file(n))
        .collect();
    names.sort();
    let mut out = Vec::new();
    for name in names {
        let stem = name.trim_end_matches(".json");
        let answer_path = dir.join(format!("{stem}.decision.json"));
        if answer_path.exists() {
            continue;
        }
        let parsed: Option<Value> = std::fs::read_to_string(dir.join(&name))
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok());
        let claim = parsed
            .as_ref()
            .and_then(claim_fields)
            .map(|(class, file, line)| (format!("{class}::{file}:{line}"), file, line));
        let text = |k: &str| {
            parsed
                .as_ref()
                .and_then(|c| c.get(k))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(str::to_string)
        };
        let mut decision = ClaimDecision {
            walk: walk.to_string(),
            file: name.clone(),
            key: String::new(),
            at: None,
            decision: "refused",
            record: None,
            established_by_run: None,
            how: None,
        };
        let body = match claim {
            None => serde_json::json!({
                "decision": "refused",
                "reason": "the claim needs `class`, `file` and `line`",
            }),
            Some((key, file, line)) => {
                let for_file: Vec<&Record> = records
                    .iter()
                    .filter(|r| !r.stale && r.file == file)
                    .collect();
                decision.key = key.clone();
                decision.at = Some((file.clone(), line));
                match settled_at(records, &file, line) {
                    None => {
                        decision.decision = "registered";
                        serde_json::json!({
                            "decision": "registered",
                            "key": key,
                            "records_for_file": for_file,
                        })
                    }
                    Some(held) => {
                        decision.record = Some(held.id.clone());
                        decision.established_by_run = Some(held.run.clone());
                        let names_it = text("differs_from").as_deref() == Some(held.id.as_str());
                        match (names_it, text("how")) {
                            (true, Some(how)) => {
                                decision.decision = "registered_distinct";
                                decision.how = Some(how.clone());
                                serde_json::json!({
                                    "decision": "registered_distinct",
                                    "key": key,
                                    "differs_from": held.id,
                                    "how": how,
                                    "records_for_file": for_file,
                                })
                            }
                            _ => serde_json::json!({
                                "decision": "refused",
                                "key": key,
                                "reason": "an earlier run observed a defect at this place against the \
                                           file as it is now; do not check it again and do not stage a \
                                           finding for it",
                                "record": held.id,
                                "record_key": held.key,
                                "record_claim": held.claim,
                                "record_path": format!("{staged_at}/{}.json", held.id),
                                "established_by_run": held.run,
                                "if_yours_is_a_different_defect":
                                    "register again with `differs_from` set to the record id and \
                                     `how`, one sentence on how your claim differs from it",
                                "records_for_file": for_file,
                            }),
                        }
                    }
                }
            }
        };
        let tmp = dir.join(format!("{stem}.decision.json.tmp"));
        std::fs::write(&tmp, serde_json::to_string_pretty(&body)?)
            .with_context(|| format!("write {}", tmp.display()))?;
        std::fs::rename(&tmp, &answer_path)
            .with_context(|| format!("write {}", answer_path.display()))?;
        out.push(decision);
    }
    Ok(out)
}

/// A staged finding the runner refused because the ledger already
/// holds an observed claim at its place, against the file as it is
/// now.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Refused {
    pub walk: String,
    /// The staged file's name.
    pub file: String,
    pub key: String,
    /// The ledger record that settles it.
    pub record: String,
    /// The run that record came from.
    pub established_by_run: String,
}

/// Move each staged finding of `walk` at a place the ledger settles
/// out of `findings/` into `ledger-refused/` beside it, so it is not
/// aggregated, and return what was refused. A finding the walk
/// registered as distinct from the settled record (`distinct`, this
/// walk's `registered_distinct` answers) is left in place.
pub fn refuse_duplicates(
    walk_dir: &Path,
    walk: &str,
    records: &[Record],
    distinct: &[ClaimDecision],
) -> Result<Vec<Refused>> {
    let findings = walk_dir.join("findings");
    if !findings.is_dir() {
        return Ok(Vec::new());
    }
    let mut files: Vec<PathBuf> = std::fs::read_dir(&findings)
        .with_context(|| format!("read {}", findings.display()))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.is_file() && p.extension().is_some_and(|x| x == "json"))
        .collect();
    files.sort();
    let mut out = Vec::new();
    for path in files {
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        let Ok(parsed) = serde_json::from_str::<Value>(&text) else {
            continue;
        };
        let Some((key, file, line)) = claim_key(&parsed) else {
            continue;
        };
        let Some(held) = settled_at(records, &file, line) else {
            continue;
        };
        let accepted = distinct.iter().any(|d| {
            d.walk == walk
                && d.decision == "registered_distinct"
                && d.record.as_deref() == Some(held.id.as_str())
                && d.at
                    .as_ref()
                    .is_some_and(|(f, l)| *f == file && l.abs_diff(line) <= LINE_WINDOW)
        });
        if accepted {
            continue;
        }
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_string();
        let dest_dir = walk_dir.join("ledger-refused");
        std::fs::create_dir_all(&dest_dir)
            .with_context(|| format!("create {}", dest_dir.display()))?;
        std::fs::rename(&path, dest_dir.join(&name))
            .with_context(|| format!("move {}", path.display()))?;
        out.push(Refused {
            walk: walk.to_string(),
            file: name,
            key,
            record: held.id.clone(),
            established_by_run: held.run.clone(),
        });
    }
    Ok(out)
}

/// The settled finding records for the files of a run's area, as
/// findings a run's `findings.json` carries: each is marked `carried`
/// with the record, the run that established it and the revision. A
/// record at a place where this run kept a finding of its own
/// (`kept`, each a file and line) is left out, and so is every stale
/// record: a carried finding says "an earlier run showed this and the
/// file has not changed since".
pub fn carried_findings(records: &[Record], area: &Area, kept: &[(String, u64)]) -> Vec<Value> {
    records
        .iter()
        .filter(|r| r.kind == Kind::Finding && r.settled() && area.contains(&r.file))
        .filter(|r| {
            !kept
                .iter()
                .any(|(f, l)| *f == r.file && l.abs_diff(r.line) <= LINE_WINDOW)
        })
        .map(|r| {
            let class = r.key.split("::").next().unwrap_or("unclassified");
            serde_json::json!({
                "id": r.key,
                "stable_id": r.key,
                "framing": [class],
                "location": { "file": r.file, "line_start": r.line },
                "title": r.claim,
                "summary": format!(
                    "{} Carried from run {}, which observed it by an executed run; the file \
                     has not changed since, so this run did not examine it again.",
                    r.claim, r.run
                ),
                "tier": r.tier.clone().unwrap_or_else(|| "INFO".to_string()),
                "carried": {
                    "from_run": r.run,
                    "record": r.id,
                    "evidence": r.evidence,
                    "commit": r.commit,
                },
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The staged copy a run with id `r1` hands its walks.
    const STAGED: &str = ".lyrik/state/runs/r1/ledger";
    use serde_json::json;
    use tempfile::tempdir;

    fn target_with(file: &str, content: &str) -> tempfile::TempDir {
        let tmp = tempdir().unwrap();
        let path = tmp.path().join(file);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
        tmp
    }

    fn run_body() -> Value {
        json!({
            "target_sha": "abc123",
            "findings": [
                {"stable_id": "auth::src/a.rs:10", "title": "no check before the write",
                 "framing": ["auth"], "location": {"file": "src/a.rs", "line_start": 10}},
                {"stable_id": "injection::src/a.rs:20", "title": "argument reaches a shell",
                 "framing": ["injection"], "location": {"file": "src/a.rs", "line_start": 20}}
            ],
            "reproductions": [
                {"stable_id": "auth::src/a.rs:10", "outcome": "reproduced", "agreement": true,
                 "evidence": "observed"},
                {"stable_id": "auth::src/a.rs:40", "outcome": "reproduced", "agreement": false,
                 "evidence": "observed"}
            ],
            "fixes": [
                {"stable_id": "auth::src/a.rs:10", "arms": [
                    {"arm": "original", "state": "pass", "basis": "executed"},
                    {"arm": "variant", "state": "inconclusive"},
                    {"arm": "relocation", "state": "not_run"}
                ]}
            ]
        })
    }

    fn rejections() -> Vec<Value> {
        vec![
            json!({"stable_id": "auth::src/a.rs:30", "title": "open handler", "reason": "the caller already holds the key",
                   "rule": 2, "location": {"file": "src/a.rs", "line_start": 30}}),
            json!({"stable_id": "auth::src/a.rs:40", "title": "missing bound", "reason": "the replay did not show it",
                   "rule": 8, "location": {"file": "src/a.rs", "line_start": 40}}),
        ]
    }

    /// A run's findings, rejections and arm results each become one
    /// record, with the evidence state the run earned.
    #[test]
    fn a_run_populates_the_ledger_from_findings_rejections_and_arm_results() {
        let tmp = target_with("src/a.rs", "fn a() {}\n");
        let records = records_from_run(tmp.path(), &run_body(), &rejections(), "r1");
        let by_key = |k: &str| records.iter().find(|r| r.key == k).unwrap();
        assert_eq!(records.len(), 5);
        // Reproduced, replayed and traced into the code: observed. Read
        // only: reasoned.
        assert_eq!(by_key("auth::src/a.rs:10").evidence, Evidence::Observed);
        assert_eq!(by_key("auth::src/a.rs:10").kind, Kind::Finding);
        assert_eq!(
            by_key("injection::src/a.rs:20").evidence,
            Evidence::Reasoned
        );
        // A judgment rejection is reasoned; a replay rejection whose
        // trace shows the code ran is observed.
        assert_eq!(by_key("auth::src/a.rs:30").evidence, Evidence::Reasoned);
        assert_eq!(by_key("auth::src/a.rs:40").evidence, Evidence::Observed);
        assert_eq!(by_key("auth::src/a.rs:40").kind, Kind::Rejection);
        // Only the arm that ran and gave a result.
        let arm = by_key("auth::src/a.rs:10#original");
        assert_eq!(arm.kind, Kind::ArmResult);
        assert_eq!(arm.evidence, Evidence::Observed);
        assert!(!records.iter().any(|r| r.key.ends_with("#variant")));
        for r in &records {
            assert_eq!(r.commit.as_deref(), Some("abc123"));
            assert_eq!(r.run, "r1");
            assert_eq!(r.file, "src/a.rs");
            assert_eq!(r.file_sha256, file_sha256(tmp.path(), "src/a.rs"));
            assert_eq!(r.id, record_id(r.kind, &r.key));
        }
        assert_eq!(
            upsert(&ledger_dir(tmp.path()), tmp.path(), &records).unwrap(),
            5
        );
        assert_eq!(load(&ledger_dir(tmp.path()), tmp.path()).unwrap().len(), 5);
        // Writing the same records again changes nothing.
        assert_eq!(
            upsert(&ledger_dir(tmp.path()), tmp.path(), &records).unwrap(),
            0
        );
    }

    /// A reproduction that agreed without a trace of cited code
    /// running is a check that passed: the finding is
    /// `static_confirmed`, and so is a replay rejection with no trace.
    /// Neither settles its claim.
    #[test]
    fn an_agreed_reproduction_with_no_trace_is_static_confirmed_and_settles_nothing() {
        let tmp = target_with("src/a.rs", "fn a() {}\n");
        let mut body = run_body();
        body["reproductions"] = json!([
            {"stable_id": "auth::src/a.rs:10", "outcome": "reproduced", "agreement": true,
             "evidence": "static_confirmed"},
            {"stable_id": "auth::src/a.rs:40", "outcome": "reproduced", "agreement": false,
             "evidence": "static_confirmed"},
            // Written before evidence was recorded: no claim to it.
            {"stable_id": "injection::src/a.rs:20", "outcome": "reproduced", "agreement": true}
        ]);
        let records = records_from_run(tmp.path(), &body, &rejections(), "r1");
        let by_key = |k: &str| records.iter().find(|r| r.key == k).unwrap();
        for key in ["auth::src/a.rs:10", "auth::src/a.rs:40"] {
            assert_eq!(by_key(key).evidence, Evidence::StaticConfirmed, "{key}");
            assert!(!by_key(key).traced && !by_key(key).settled(), "{key}");
        }
        assert_eq!(
            by_key("injection::src/a.rs:20").evidence,
            Evidence::Reasoned
        );
        assert_eq!(
            serde_json::to_value(by_key("auth::src/a.rs:10")).unwrap()["evidence"],
            "static_confirmed"
        );
    }

    /// A finding or rejection stored as `observed` before traces were
    /// taken has nothing behind the word. Reading the ledger rewrites
    /// it, on disk too, so the next reader of the file sees the same.
    /// A patch check that ran is observed as it was.
    #[test]
    fn a_stored_observed_record_with_no_trace_is_rewritten_when_the_ledger_is_read() {
        let tmp = target_with("src/a.rs", "fn a() {}\n");
        let mut records = records_from_run(tmp.path(), &run_body(), &rejections(), "r1");
        // As an earlier build wrote them.
        for r in &mut records {
            r.traced = false;
        }
        upsert(&ledger_dir(tmp.path()), tmp.path(), &records).unwrap();
        let on_disk = |id: &str| -> Value {
            serde_json::from_str(
                &std::fs::read_to_string(ledger_dir(tmp.path()).join(format!("{id}.json")))
                    .unwrap(),
            )
            .unwrap()
        };
        let finding = record_id(Kind::Finding, "auth::src/a.rs:10");
        assert_eq!(on_disk(&finding)["evidence"], "observed");

        let loaded = load(&ledger_dir(tmp.path()), tmp.path()).unwrap();
        let by_key = |k: &str| loaded.iter().find(|r| r.key == k).unwrap();
        assert_eq!(
            by_key("auth::src/a.rs:10").evidence,
            Evidence::StaticConfirmed
        );
        assert!(!by_key("auth::src/a.rs:10").settled());
        assert_eq!(
            by_key("auth::src/a.rs:40").evidence,
            Evidence::StaticConfirmed
        );
        assert_eq!(on_disk(&finding)["evidence"], "static_confirmed");
        let arm = by_key("auth::src/a.rs:10#original");
        assert_eq!(arm.evidence, Evidence::Observed);
        // A traced one stands.
        let traced = records_from_run(tmp.path(), &run_body(), &rejections(), "r2");
        upsert(&ledger_dir(tmp.path()), tmp.path(), &traced).unwrap();
        let again = load(&ledger_dir(tmp.path()), tmp.path()).unwrap();
        let finding = again.iter().find(|r| r.key == "auth::src/a.rs:10").unwrap();
        assert_eq!(finding.evidence, Evidence::Observed);
        assert!(finding.traced && finding.settled());
    }

    /// A record is plain data about the target: its fields are the
    /// claim, where, at which revision and file content, the evidence
    /// state and the run. No field names a model, a provider, a walk
    /// or a harness.
    #[test]
    fn a_record_carries_no_model_or_harness_field() {
        let tmp = target_with("src/a.rs", "x\n");
        let records = records_from_run(tmp.path(), &run_body(), &rejections(), "r1");
        for r in &records {
            let v = serde_json::to_value(r).unwrap();
            let keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
            for k in &keys {
                assert!(
                    [
                        "id",
                        "kind",
                        "key",
                        "claim",
                        "file",
                        "line",
                        "commit",
                        "file_sha256",
                        "evidence",
                        "run",
                        "stale",
                        "tier",
                        "traced"
                    ]
                    .contains(k),
                    "{k}"
                );
            }
            let text = v.to_string().to_lowercase();
            for word in ["model", "provider", "harness", "walk", "prompt", "token"] {
                assert!(!text.contains(word), "{word} in {text}");
            }
        }
        // An unknown field is not a record.
        let extra = r#"{"id":"x","kind":"finding","key":"k","claim":"c","file":"f","line":1,
                        "evidence":"observed","run":"r","model":"m"}"#;
        assert!(serde_json::from_str::<Record>(extra).is_err());
    }

    fn stage(walk_dir: &Path, name: &str, finding: &Value) {
        let dir = walk_dir.join("findings");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(name), finding.to_string()).unwrap();
    }

    /// A staged finding that repeats a claim the ledger holds as
    /// observed is refused, with a pointer to the record and the run
    /// it came from. One that repeats a reasoned record is kept.
    #[test]
    fn a_check_that_duplicates_an_observed_record_is_refused_with_a_pointer() {
        let tmp = target_with("src/a.rs", "fn a() {}\n");
        let records = records_from_run(tmp.path(), &run_body(), &rejections(), "r1");
        upsert(&ledger_dir(tmp.path()), tmp.path(), &records).unwrap();
        let ledger = load(&ledger_dir(tmp.path()), tmp.path()).unwrap();

        let walk_dir = tmp.path().join("staging/sink-walk");
        stage(
            &walk_dir,
            "finding-001.json",
            &json!({"stable_id": "auth::src/a.rs:10", "framing": ["auth"], "title": "again",
                    "location": {"file": "src/a.rs", "line_start": 10}}),
        );
        stage(
            &walk_dir,
            "finding-002.json",
            &json!({"stable_id": "injection::src/a.rs:20", "framing": ["injection"], "title": "again",
                    "location": {"file": "src/a.rs", "line_start": 20}}),
        );
        stage(
            &walk_dir,
            "finding-003.json",
            &json!({"framing": ["auth"], "title": "the replay-rejected one, no stable_id",
                    "location": {"file": "src/a.rs", "line_start": 40}}),
        );
        stage(
            &walk_dir,
            "finding-004.json",
            &json!({"stable_id": "auth::src/a.rs:99", "framing": ["auth"], "title": "new",
                    "location": {"file": "src/a.rs", "line_start": 99}}),
        );

        let refused = refuse_duplicates(&walk_dir, "sink-walk", &ledger, &[]).unwrap();
        assert_eq!(refused.len(), 2, "{refused:?}");
        assert_eq!(refused[0].file, "finding-001.json");
        assert_eq!(refused[0].key, "auth::src/a.rs:10");
        assert_eq!(
            refused[0].record,
            record_id(Kind::Finding, "auth::src/a.rs:10")
        );
        assert_eq!(refused[0].established_by_run, "r1");
        // The observed rejection settles its claim too.
        assert_eq!(refused[1].file, "finding-003.json");
        assert_eq!(
            refused[1].record,
            record_id(Kind::Rejection, "auth::src/a.rs:40")
        );
        // The refused files left findings/; the reasoned and the new one stayed.
        let left: Vec<String> = std::fs::read_dir(walk_dir.join("findings"))
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(left.len(), 2);
        assert!(left.contains(&"finding-002.json".to_string()));
        assert!(left.contains(&"finding-004.json".to_string()));
        assert!(walk_dir.join("ledger-refused/finding-001.json").is_file());
    }

    fn claim(walk_dir: &Path, name: &str, body: &Value) {
        let dir = walk_dir.join("claims");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(name), body.to_string()).unwrap();
    }

    fn decision(walk_dir: &Path, stem: &str) -> Value {
        serde_json::from_str(
            &std::fs::read_to_string(walk_dir.join(format!("claims/{stem}.decision.json")))
                .unwrap(),
        )
        .unwrap()
    }

    /// A walk registers a claim before it works on it. One the ledger
    /// already holds as observed is refused there and then, with the
    /// record and its run; a new one, and one the ledger only reasoned,
    /// are registered. Each answer carries the ledger for the claim's
    /// file. A claim is answered once.
    #[test]
    fn registering_a_settled_claim_is_refused_before_any_work() {
        let tmp = target_with("src/a.rs", "fn a() {}\n");
        std::fs::write(tmp.path().join("src/b.rs"), "fn b() {}\n").unwrap();
        let records = records_from_run(tmp.path(), &run_body(), &rejections(), "r1");
        upsert(&ledger_dir(tmp.path()), tmp.path(), &records).unwrap();
        let ledger = load(&ledger_dir(tmp.path()), tmp.path()).unwrap();
        let walk_dir = tmp.path().join("staging/fuzz-walk");

        claim(
            &walk_dir,
            "claim-001.json",
            &json!({"class": "auth", "file": "src/a.rs", "line": 10}),
        );
        claim(
            &walk_dir,
            "claim-002.json",
            &json!({"class": "injection", "file": "src/a.rs", "line": 20}),
        );
        claim(
            &walk_dir,
            "claim-003.json",
            &json!({"framing": ["auth"], "location": {"file": "src/b.rs", "line_start": 3}}),
        );
        claim(&walk_dir, "claim-004.json", &json!({"file": "src/a.rs"}));

        let answers = answer_claims(&walk_dir, "fuzz-walk", &ledger, STAGED).unwrap();
        assert_eq!(answers.len(), 4);
        assert_eq!(answers[0].decision, "refused");
        assert_eq!(answers[0].key, "auth::src/a.rs:10");
        assert_eq!(
            answers[0].record.as_deref(),
            Some(record_id(Kind::Finding, "auth::src/a.rs:10").as_str())
        );
        assert_eq!(answers[0].established_by_run.as_deref(), Some("r1"));
        assert_eq!(
            answers[1].decision, "registered",
            "a reasoned record blocks nothing"
        );
        assert_eq!(answers[2].decision, "registered");
        assert_eq!(
            answers[3].decision, "refused",
            "a claim that names no line is not registered"
        );

        let refused = decision(&walk_dir, "claim-001");
        assert_eq!(refused["decision"], "refused");
        assert_eq!(refused["established_by_run"], "r1");
        assert_eq!(
            refused["record_path"],
            format!(
                "{STAGED}/{}.json",
                record_id(Kind::Finding, "auth::src/a.rs:10")
            )
        );
        // The answer is the hand-off for the claim's file: every record
        // for src/a.rs, none for another file.
        assert_eq!(refused["records_for_file"].as_array().unwrap().len(), 5);
        let registered = decision(&walk_dir, "claim-003");
        assert_eq!(registered["decision"], "registered");
        assert!(
            registered["records_for_file"]
                .as_array()
                .unwrap()
                .is_empty()
        );

        // Answered once: a second pass has nothing to do.
        assert!(
            answer_claims(&walk_dir, "fuzz-walk", &ledger, STAGED)
                .unwrap()
                .is_empty()
        );
    }

    /// The class a walk gives a claim does not matter: the same place,
    /// within the line window, is the same claim. The refusal quotes
    /// the record. A walk that names the record and says how its claim
    /// differs is registered as distinct, and its finding is then left
    /// alone at aggregation; one that does not is refused there too.
    #[test]
    fn a_claim_at_a_settled_place_is_refused_whatever_class_it_names() {
        let tmp = target_with("src/a.rs", "fn a() {}\n");
        let records = records_from_run(tmp.path(), &run_body(), &rejections(), "r1");
        upsert(&ledger_dir(tmp.path()), tmp.path(), &records).unwrap();
        let ledger = load(&ledger_dir(tmp.path()), tmp.path()).unwrap();
        let settled = record_id(Kind::Finding, "auth::src/a.rs:10");
        let walk_dir = tmp.path().join("staging/sink-walk");

        // Another class, same line; another class, two lines off; three
        // lines off is another place.
        claim(
            &walk_dir,
            "claim-001.json",
            &json!({"class": "missing_bounds_check", "file": "src/a.rs", "line": 10}),
        );
        claim(
            &walk_dir,
            "claim-002.json",
            &json!({"class": "unbounded_alloc", "file": "src/a.rs", "line": 12}),
        );
        claim(
            &walk_dir,
            "claim-003.json",
            &json!({"class": "unbounded_alloc", "file": "src/a.rs", "line": 13}),
        );
        // Naming the record without saying how, and naming another
        // record, are not enough.
        claim(
            &walk_dir,
            "claim-004.json",
            &json!({"class": "race", "file": "src/a.rs", "line": 10, "differs_from": settled}),
        );
        claim(
            &walk_dir,
            "claim-005.json",
            &json!({"class": "race", "file": "src/a.rs", "line": 10, "differs_from": "0000000000000000", "how": "x"}),
        );
        // Naming it and saying how: accepted.
        claim(
            &walk_dir,
            "claim-006.json",
            &json!({"class": "race", "file": "src/a.rs", "line": 11,
            "differs_from": settled, "how": "The settled record is the missing check; this is two writers to the same slot."}),
        );
        let answers = answer_claims(&walk_dir, "sink-walk", &ledger, STAGED).unwrap();
        let got: Vec<&str> = answers.iter().map(|a| a.decision).collect();
        assert_eq!(
            got,
            [
                "refused",
                "refused",
                "registered",
                "refused",
                "refused",
                "registered_distinct"
            ]
        );
        assert_eq!(LINE_WINDOW, 2);
        for a in &answers[..2] {
            assert_eq!(a.record.as_deref(), Some(settled.as_str()));
            assert_eq!(a.established_by_run.as_deref(), Some("r1"));
        }
        let refused = decision(&walk_dir, "claim-001");
        assert_eq!(refused["record_key"], "auth::src/a.rs:10");
        assert_eq!(refused["record_claim"], "no check before the write");
        assert!(
            refused["if_yours_is_a_different_defect"]
                .as_str()
                .unwrap()
                .contains("differs_from")
        );
        let distinct = decision(&walk_dir, "claim-006");
        assert_eq!(distinct["decision"], "registered_distinct");
        assert_eq!(distinct["differs_from"], settled);
        assert!(answers[5].how.as_deref().unwrap().contains("two writers"));

        // At aggregation: the finding registered as distinct stays; one
        // under another class with no such claim is refused.
        stage(
            &walk_dir,
            "finding-001.json",
            &json!({"stable_id": "race::src/a.rs:11", "framing": ["race"],
            "title": "two writers", "location": {"file": "src/a.rs", "line_start": 11}}),
        );
        let kept = refuse_duplicates(&walk_dir, "sink-walk", &ledger, &answers).unwrap();
        assert!(kept.is_empty(), "{kept:?}");
        let other = tmp.path().join("staging/fuzz-walk");
        stage(
            &other,
            "finding-001.json",
            &json!({"stable_id": "unbounded_alloc::src/a.rs:9", "framing": ["unbounded_alloc"],
            "title": "same defect, other name", "location": {"file": "src/a.rs", "line_start": 9}}),
        );
        let refused = refuse_duplicates(&other, "fuzz-walk", &ledger, &answers).unwrap();
        assert_eq!(
            refused.len(),
            1,
            "another walk's distinct claim does not cover this one"
        );
        assert_eq!(refused[0].record, settled);
    }

    /// The ledger that decides is the one in the inputs directory. A
    /// settled record written into a run's staged copy, or into a
    /// `.lyrik/ledger/` the assessed tree holds, is not loaded, so it
    /// settles nothing; the staged copy holds what the runner staged.
    #[test]
    fn only_the_inputs_ledger_settles_a_place() {
        let tmp = target_with("src/a.rs", "fn a() {}\n");
        let inputs = tempfile::tempdir().unwrap();
        let records = records_from_run(tmp.path(), &run_body(), &[], "r1");
        assert!(records.iter().any(|r| r.settled()), "{records:?}");
        // Records forged where the tree or a run can write.
        let run_dir = tmp.path().join(".lyrik/state/runs/r2");
        super::stage(&records, &run_dir).unwrap();
        for r in &records {
            write_record(&tmp.path().join(".lyrik/ledger"), r).unwrap();
        }
        let ledger = load(&ledger_dir(inputs.path()), tmp.path()).unwrap();
        assert!(ledger.is_empty());
        assert!(settled_at(&ledger, "src/a.rs", 10).is_none());
        // Written by the runner into the inputs directory, they settle.
        upsert(&ledger_dir(inputs.path()), tmp.path(), &records).unwrap();
        let ledger = load(&ledger_dir(inputs.path()), tmp.path()).unwrap();
        assert!(settled_at(&ledger, "src/a.rs", 10).is_some());
        // The staged copy is the records, one file each.
        for r in &records {
            assert!(
                staged_dir(&run_dir)
                    .join(format!("{}.json", r.id))
                    .is_file()
            );
        }
    }

    /// A run's output carries what earlier runs observed in its scope
    /// while the file is unchanged, marked with the run that
    /// established it. Reasoned records, records outside the scope,
    /// stale records and places this run kept a finding at are not
    /// carried, and a carried finding does not become a new record.
    #[test]
    fn settled_findings_in_scope_are_carried_and_stale_ones_are_not() {
        let tmp = target_with("src/a.rs", "fn a() {}\n");
        std::fs::create_dir_all(tmp.path().join("lib")).unwrap();
        std::fs::write(tmp.path().join("lib/z.rs"), "fn z() {}\n").unwrap();
        let mut body = run_body();
        body["findings"][0]["tier"] = json!("HIGH");
        body["findings"].as_array_mut().unwrap().push(json!({
            "stable_id": "auth::lib/z.rs:1", "title": "outside", "framing": ["auth"],
            "location": {"file": "lib/z.rs", "line_start": 1}
        }));
        body["reproductions"].as_array_mut().unwrap().push(json!(
            {"stable_id": "auth::lib/z.rs:1", "outcome": "reproduced", "agreement": true,
                 "evidence": "observed"}
        ));
        upsert(
            &ledger_dir(tmp.path()),
            tmp.path(),
            &records_from_run(tmp.path(), &body, &[], "r1"),
        )
        .unwrap();
        let ledger = load(&ledger_dir(tmp.path()), tmp.path()).unwrap();
        let area = Area::from_config(&json!({"scope": {"include": ["src/**"]}}));

        let carried = carried_findings(&ledger, &area, &[]);
        assert_eq!(carried.len(), 1, "{carried:?}");
        let c = &carried[0];
        assert_eq!(c["stable_id"], "auth::src/a.rs:10");
        assert_eq!(c["framing"], json!(["auth"]));
        assert_eq!(c["location"], json!({"file": "src/a.rs", "line_start": 10}));
        assert_eq!(c["tier"], "HIGH");
        assert_eq!(c["carried"]["from_run"], "r1");
        assert_eq!(c["carried"]["evidence"], "observed");
        assert_eq!(c["carried"]["commit"], "abc123");
        assert_eq!(
            c["carried"]["record"],
            record_id(Kind::Finding, "auth::src/a.rs:10")
        );
        assert!(
            c["summary"]
                .as_str()
                .unwrap()
                .contains("Carried from run r1")
        );

        // This run kept a finding of its own there: not carried as well.
        assert!(carried_findings(&ledger, &area, &[("src/a.rs".into(), 11)]).is_empty());
        // No scope: the one outside comes too.
        assert_eq!(carried_findings(&ledger, &Area::default(), &[]).len(), 2);
        // A carried finding in a later run's output writes no record.
        let later = json!({"target_sha": "abc123", "findings": [c.clone()]});
        assert!(records_from_run(tmp.path(), &later, &[], "r2").is_empty());

        // The file changes: nothing is carried.
        std::fs::write(tmp.path().join("src/a.rs"), "fn a() { check(); }\n").unwrap();
        let ledger = load(&ledger_dir(tmp.path()), tmp.path()).unwrap();
        assert!(carried_findings(&ledger, &area, &[]).is_empty());
    }

    /// A walk gets full records only for the files of its area, and an
    /// index line for everything else, which it can read by id.
    #[test]
    fn a_walk_is_handed_full_records_for_its_area_and_an_index_of_the_rest() {
        let tmp = target_with("src/a.rs", "fn a() {}\n");
        std::fs::create_dir_all(tmp.path().join("lib")).unwrap();
        std::fs::write(tmp.path().join("lib/z.rs"), "fn z() {}\n").unwrap();
        let mut body = run_body();
        body["findings"].as_array_mut().unwrap().push(json!({
            "stable_id": "auth::lib/z.rs:1", "title": "outside the area", "framing": ["auth"],
            "location": {"file": "lib/z.rs", "line_start": 1}
        }));
        let records = records_from_run(tmp.path(), &body, &[], "r1");
        upsert(&ledger_dir(tmp.path()), tmp.path(), &records).unwrap();
        let ledger = load(&ledger_dir(tmp.path()), tmp.path()).unwrap();

        let area = Area::from_config(&json!({"scope": {"include": ["src/**"], "exclude": []}}));
        assert!(area.contains("src/a.rs"));
        assert!(area.contains("src/deep/er/b.rs"));
        assert!(!area.contains("lib/z.rs"));
        let handed = for_walk(&ledger, &area, STAGED);
        let full: Vec<&str> = handed["area"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["key"].as_str().unwrap())
            .collect();
        assert!(full.contains(&"auth::src/a.rs:10"));
        assert!(!full.contains(&"auth::lib/z.rs:1"));
        assert!(
            handed["area"][0].get("claim").is_some(),
            "area records are whole"
        );
        let index = handed["index"].as_array().unwrap();
        assert_eq!(index.len(), 1);
        let line = index[0].as_object().unwrap();
        assert_eq!(line["key"], "auth::lib/z.rs:1");
        assert_eq!(line["evidence"], "reasoned");
        assert_eq!(line["stale"], false);
        let mut keys: Vec<&str> = line.keys().map(String::as_str).collect();
        keys.sort();
        assert_eq!(
            keys,
            ["evidence", "id", "key", "stale"],
            "an index line is compact"
        );
        // The id is the file to read the whole record from.
        let id = line["id"].as_str().unwrap();
        assert!(ledger_dir(tmp.path()).join(format!("{id}.json")).is_file());
        assert_eq!(handed["read_a_record_at"], format!("{STAGED}/<id>.json"));

        // Patterns: a bare name matches in any directory; exclude wins;
        // no include means everything.
        let sh =
            Area::from_config(&json!({"scope": {"include": ["*.sh"], "exclude": ["vendor/**"]}}));
        assert!(sh.contains("a.sh"));
        assert!(sh.contains("tools/b.sh"));
        assert!(!sh.contains("vendor/c.sh"));
        assert!(!sh.contains("a.rs"));
        assert!(Area::default().contains("anything/at/all"));
    }

    /// When the file changes, every record established against the old
    /// content is marked stale on disk and stops blocking.
    #[test]
    fn a_record_whose_file_changed_is_stale_and_blocks_nothing() {
        let tmp = target_with("src/a.rs", "fn a() {}\n");
        let records = records_from_run(tmp.path(), &run_body(), &rejections(), "r1");
        upsert(&ledger_dir(tmp.path()), tmp.path(), &records).unwrap();
        assert!(
            load(&ledger_dir(tmp.path()), tmp.path())
                .unwrap()
                .iter()
                .all(|r| !r.stale)
        );

        std::fs::write(tmp.path().join("src/a.rs"), "fn a() { check(); }\n").unwrap();
        let ledger = load(&ledger_dir(tmp.path()), tmp.path()).unwrap();
        assert!(ledger.iter().all(|r| r.stale));
        assert!(ledger.iter().all(|r| !r.settled()));
        // The mark is on disk.
        let id = record_id(Kind::Finding, "auth::src/a.rs:10");
        let on_disk: Record = serde_json::from_str(
            &std::fs::read_to_string(ledger_dir(tmp.path()).join(format!("{id}.json"))).unwrap(),
        )
        .unwrap();
        assert!(on_disk.stale);

        let walk_dir = tmp.path().join("staging/sink-walk");
        stage(
            &walk_dir,
            "finding-001.json",
            &json!({"stable_id": "auth::src/a.rs:10", "framing": ["auth"], "title": "again",
                    "location": {"file": "src/a.rs", "line_start": 10}}),
        );
        assert!(
            refuse_duplicates(&walk_dir, "sink-walk", &ledger, &[])
                .unwrap()
                .is_empty()
        );
        let handed = for_walk(&ledger, &Area::default(), STAGED);
        assert!(handed["area"].as_array().unwrap().is_empty());
        let index = handed["index"].as_array().unwrap();
        assert_eq!(index.len(), 5);
        assert!(index.iter().all(|line| line["stale"] == true));
        // Registering the same claim is no longer refused either.
        claim(
            &walk_dir,
            "claim-001.json",
            &json!({"class": "auth", "file": "src/a.rs", "line": 10}),
        );
        let answers = answer_claims(&walk_dir, "sink-walk", &ledger, STAGED).unwrap();
        assert_eq!(answers[0].decision, "registered");
        assert!(
            decision(&walk_dir, "claim-001")["records_for_file"]
                .as_array()
                .unwrap()
                .is_empty()
        );

        // The file put back: the records stand again.
        std::fs::write(tmp.path().join("src/a.rs"), "fn a() {}\n").unwrap();
        assert!(
            load(&ledger_dir(tmp.path()), tmp.path())
                .unwrap()
                .iter()
                .all(|r| !r.stale)
        );
    }

    /// What was observed is not overwritten by a later run that only
    /// read the code; a later observation replaces a reasoned record.
    #[test]
    fn a_reasoned_record_does_not_replace_an_observed_one() {
        let tmp = target_with("src/a.rs", "fn a() {}\n");
        let first = records_from_run(tmp.path(), &run_body(), &[], "r1");
        upsert(&ledger_dir(tmp.path()), tmp.path(), &first).unwrap();
        let mut later = run_body();
        later["reproductions"] = json!([
            {"stable_id": "injection::src/a.rs:20", "outcome": "reproduced", "agreement": true,
                 "evidence": "observed"}
        ]);
        later["fixes"] = json!([]);
        let second = records_from_run(tmp.path(), &later, &[], "r2");
        upsert(&ledger_dir(tmp.path()), tmp.path(), &second).unwrap();
        let ledger = load(&ledger_dir(tmp.path()), tmp.path()).unwrap();
        let by_key = |k: &str| ledger.iter().find(|r| r.key == k).unwrap();
        // r2 only read this one: r1's observation stands.
        assert_eq!(by_key("auth::src/a.rs:10").run, "r1");
        assert_eq!(by_key("auth::src/a.rs:10").evidence, Evidence::Observed);
        // r2 observed this one: it replaces r1's reasoned record.
        assert_eq!(by_key("injection::src/a.rs:20").run, "r2");
        assert_eq!(
            by_key("injection::src/a.rs:20").evidence,
            Evidence::Observed
        );
    }

    #[test]
    fn a_path_that_leaves_the_target_has_no_hash() {
        let tmp = target_with("src/a.rs", "x");
        assert!(file_sha256(tmp.path(), "src/a.rs").is_some());
        assert!(file_sha256(tmp.path(), "../outside").is_none());
        assert!(file_sha256(tmp.path(), "/etc/hostname").is_none());
        assert!(file_sha256(tmp.path(), "src/missing.rs").is_none());
    }

    /// Each registered claim ends with a staged record or as dropped: with
    /// the walk's reason, or the runner's where it gave none. The runner
    /// asks only about the ones with neither.
    #[test]
    fn a_claim_with_no_finding_is_recorded_as_dropped() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("sink-walk");
        for sub in ["claims", "findings"] {
            std::fs::create_dir_all(dir.join(sub)).unwrap();
        }
        let write = |p: &str, v: Value| std::fs::write(dir.join(p), v.to_string()).unwrap();
        for (n, class, line) in [
            (1, "auth", 10),
            (2, "auth", 50),
            (3, "auth", 90),
            (4, "xss", 200),
            (5, "auth", 300),
        ] {
            write(
                &format!("claims/claim-00{n}.json"),
                json!({"class": class, "file": "a.js", "line": line}),
            );
        }
        write(
            "claims/claim-005.decision.json",
            json!({"decision": "refused"}),
        );
        write(
            "claims/claim-002.dropped.json",
            json!({"reason": "a.js:48 checks the caller"}),
        );
        // One at the first claim's place under another class, one that
        // moved eight lines from the third.
        for (n, class, line) in [(1, "idor", 11), (2, "auth", 98)] {
            write(
                &format!("findings/finding-00{n}.json"),
                json!({
                    "stable_id": format!("{class}::a.js:{line}"), "framing": [class],
                    "location": {"file": "a.js", "line_start": line}
                }),
            );
        }
        let dropped = dropped_claims(&dir, "sink-walk", None, "none given");
        let got: Vec<(&str, &str, &str)> = dropped
            .iter()
            .map(|d| (d.claim.as_str(), d.by, d.reason.as_str()))
            .collect();
        assert_eq!(
            got,
            [
                ("claim-002.json", "walk", "a.js:48 checks the caller"),
                ("claim-004.json", "runner", "none given"),
            ]
        );
        // The record of a drop is not itself a claim to answer.
        let answered = answer_claims(&dir, "sink-walk", &[], "ledger").unwrap();
        assert_eq!(answered.len(), 4);
    }

    /// A listed site found to have a defect filed elsewhere keeps its own
    /// place; one in the same function, or no site, stays a repeat.
    #[test]
    fn a_repeat_at_a_site_outside_the_named_function_keeps_its_place() {
        let dir = tempfile::tempdir().unwrap();
        let (target, staging) = (dir.path().join("t"), dir.path().join("staging"));
        std::fs::create_dir_all(&target).unwrap();
        std::fs::create_dir_all(staging.join("review/findings")).unwrap();
        std::fs::write(target.join("a.h"), "struct s {\n\tchar *key;\n};\n").unwrap();
        std::fs::write(
            target.join("a.c"),
            "int same(void)\n{\n\tint a;\n\treturn 1;\n}\n",
        )
        .unwrap();
        let named = json!({"id": "auth::a.c:4", "stable_id": "auth::a.c:4", "framing": ["auth"],
            "location": {"file": "a.c", "line_start": 4}, "title": "reuse", "summary": "Not compared."});
        std::fs::write(
            staging.join("review/findings/finding-001.json"),
            named.to_string(),
        )
        .unwrap();
        let claim = |n: u32, file: &str, line: u64| DroppedClaim {
            walk: "review".to_string(),
            claim: format!("claim-{n:03}.json"),
            class: "auth".to_string(),
            file: file.to_string(),
            line,
            reason: "The key is one such field.".to_string(),
            by: "walk",
            defeated_by: None,
            same_as: Some("auth::a.c:4".to_string()),
        };
        let all = vec![claim(1, "a.h", 2), claim(2, "a.c", 3), claim(3, "a.h", 1)];
        let site = |_: &str, line: u64| line != 1;
        let (dropped, apart) = keep_places(&target, &staging, "review", all, &site).unwrap();
        assert_eq!(dropped.iter().map(|d| d.line).collect::<Vec<_>>(), [3, 1]);
        assert_eq!(apart.len(), 1);
        let path = staging.join("review/findings/finding-place-claim-001.json");
        let f: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        assert_eq!(f["stable_id"], "auth::a.h:2");
        assert_eq!(f["location"]["quote"], "char *key;");
        assert_eq!(f["summary"], "The key is one such field. Not compared.");
        assert_eq!(f["related"], json!(["auth::a.c:4"]));
    }

    /// A claim is dropped only by a line of the target that carries the
    /// quote, or by the staged finding it repeats. Any other is asked about
    /// once and then staged as an unproven finding with the walk's reason.
    #[test]
    fn a_claim_no_line_defeats_ends_as_an_unproven_finding() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("t");
        std::fs::create_dir_all(&target).unwrap();
        let src: Vec<String> = (1..=100).map(|n| format!("  call_{n}(x);")).collect();
        std::fs::write(target.join("a.js"), src.join("\n")).unwrap();
        std::fs::write(tmp.path().join("outside.js"), "guard();").unwrap();
        let staging = tmp.path().join("staging");
        let dir = staging.join("sink-walk");
        for d in [dir.join("claims"), staging.join("chain-walk/findings")] {
            std::fs::create_dir_all(d).unwrap();
        }
        let write = |p: &str, v: Value| std::fs::write(dir.join(p), v.to_string()).unwrap();
        let drop = |n: u64, v: Value| write(&format!("claims/claim-00{n}.dropped.json"), v);
        for (n, line) in [
            (1, 10),
            (2, 20),
            (3, 30),
            (4, 40),
            (5, 50),
            (6, 60),
            (7, 900),
            (8, 80),
        ] {
            write(
                &format!("claims/claim-00{n}.json"),
                json!({"class": "sql_injection", "file": "a.js", "line": line}),
            );
        }
        let cite = |file: &str, line: u64, quote: &str| json!({"file": file, "line": line, "quote": quote});
        drop(
            1,
            json!({"reason": "escaped", "defeated_by": cite("a.js", 9, "call_9(x);")}),
        );
        drop(2, json!({"reason": "the validator is an outside library"}));
        drop(
            3,
            json!({"reason": "guarded", "defeated_by": cite("a.js", 9, "call_8(x);")}),
        );
        drop(
            4,
            json!({"reason": "wrong line", "same_as": "auth::a.js:70"}),
        );
        drop(
            5,
            json!({"reason": "guarded", "defeated_by": cite("../outside.js", 1, "guard();")}),
        );
        std::fs::write(
            staging.join("chain-walk/findings/finding-001.json"),
            json!({"stable_id": "auth::a.js:70", "framing": ["auth"],
                   "location": {"file": "a.js", "line_start": 70}})
            .to_string(),
        )
        .unwrap();

        let ask = open_claims_prompt(&target, &dir, "sink-walk", "r1").unwrap();
        for open in ["002", "003", "005", "006", "007", "008"] {
            assert!(ask.contains(&format!("`claim-{open}`")), "{open}: {ask}");
        }
        for ended in ["`claim-001`", "`claim-004`"] {
            assert!(!ask.contains(ended), "{ended}: {ask}");
        }

        let settled = |_: &str, line: u64| line == 80;
        let (dropped, unproven) =
            end_open_claims(&target, &dir, "sink-walk", &settled, "none given").unwrap();
        let lines = |ds: &[DroppedClaim]| ds.iter().map(|d| d.line).collect::<Vec<_>>();
        assert_eq!(lines(&dropped), [10, 40, 900, 80]);
        assert_eq!(dropped[0].defeated_by.as_deref(), Some("a.js:9"));
        assert_eq!(dropped[1].same_as.as_deref(), Some("auth::a.js:70"));
        assert_eq!(lines(&unproven), [20, 30, 50, 60]);
        let mut f = super::super::lyrik_walks::read_staged_json(
            &dir.join("findings/finding-unproven-claim-002.json"),
        )
        .unwrap();
        assert_eq!(f["stable_id"], "sql_injection::a.js:20");
        assert_eq!(f["location"]["quote"], "call_20(x);");
        stamp_unproven(&mut f);
        assert_eq!(f["confidence"], "low");
        assert_eq!(f["unproven"], "the validator is an outside library");
        clear_unproven(&mut f);
        assert!(f.get("confidence").is_none() && f.get("unproven").is_none());
        assert_eq!(
            open_claims_prompt(&target, &dir, "sink-walk", "r1").map(|a| a.contains("claim-002")),
            Some(false)
        );
    }
}
