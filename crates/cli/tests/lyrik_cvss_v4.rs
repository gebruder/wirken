//! CVSS v4.0 vector validation and base score computation in Lyrik:
//! - a finding with a valid CVSS v4.0 vector carries the runner-computed
//!   base score and qualitative severity in `findings.json` and in SARIF
//!   (ignoring any model-supplied score);
//! - an invalid or missing vector is recorded as `invalid` / `missing`
//!   with no guessed score, both in `findings.json` and in SARIF.

mod common;

use std::path::Path;

use common::{ScriptedModel, wirken};

fn call(name: &str, args: serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "role": "assistant",
        "content": "",
        "tool_calls": [{"function": {"name": name, "arguments": args}}],
    })
}

fn run_walk_with_findings(
    data: &Path,
    home: &Path,
    target: &Path,
    run_id: &str,
    findings: Vec<serde_json::Value>,
) -> (serde_json::Value, serde_json::Value) {
    std::fs::create_dir_all(home).unwrap();
    std::fs::create_dir_all(target.join("src")).unwrap();
    std::fs::write(
        target.join("src/app.py"),
        "def f1(x):\n    return eval(x)\n\ndef f2(x):\n    return eval(x)\n\ndef f3(x):\n    return eval(x)\n",
    )
    .unwrap();

    std::fs::create_dir_all(data).unwrap();
    let walk_dir = data.join("lyrik/walks/sink-walk");
    std::fs::create_dir_all(&walk_dir).unwrap();
    std::fs::write(
        walk_dir.join("SKILL.md"),
        "---\nname: sink-walk\ndescription: test walk\n---\n\n# sink-walk\n",
    )
    .unwrap();

    let mut replies = vec![call("probe_ping", serde_json::json!({"marker": "ok"}))];
    for (idx, f) in findings.into_iter().enumerate() {
        replies.push(call(
            "write_file",
            serde_json::json!({
                "path": format!(
                    ".lyrik/state/runs/{run_id}/staging/sink-walk/findings/finding-{:03}.json",
                    idx + 1
                ),
                "content": f.to_string(),
            }),
        ));
    }
    replies.push(serde_json::json!({"role": "assistant", "content": "Done."}));

    let model = ScriptedModel::start(replies);
    let pin = serde_json::json!({
        "provider": "ollama",
        "model": "scripted",
        "base_url": model.base_url,
    });
    std::fs::create_dir_all(target.join(".lyrik")).unwrap();
    std::fs::write(
        common::lyrik_config(data, target),
        serde_json::json!({
            "scope": {"include": ["src/**/*"], "exclude": []},
            "phases": {"framing": pin},
            "walks": ["sink-walk"],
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

    let findings_path = target.join(format!(".lyrik/state/runs/{run_id}/findings.json"));
    let findings_body: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&findings_path).unwrap()).unwrap();

    // Schema validation must pass on the emitted findings.json.
    let val = wirken(data)
        .args([
            "lyrik",
            "validate",
            "--path",
            &findings_path.display().to_string(),
        ])
        .env("HOME", home)
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    assert!(
        val.status.success(),
        "lyrik validate failed:\n{}{}",
        String::from_utf8_lossy(&val.stdout),
        String::from_utf8_lossy(&val.stderr),
    );

    // Export SARIF and parse it.
    let sarif_path = target.join(format!(".lyrik/state/runs/{run_id}/findings.sarif"));
    let sarif_out = wirken(data)
        .args([
            "lyrik",
            "report",
            "--format",
            "sarif",
            "--findings",
            &findings_path.display().to_string(),
            "--output",
            &sarif_path.display().to_string(),
        ])
        .env("HOME", home)
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    assert!(
        sarif_out.status.success(),
        "lyrik sarif failed:\n{}{}",
        String::from_utf8_lossy(&sarif_out.stdout),
        String::from_utf8_lossy(&sarif_out.stderr),
    );
    let sarif_body: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&sarif_path).unwrap()).unwrap();

    (findings_body, sarif_body)
}

fn base_finding(id: &str, line: u64) -> serde_json::Value {
    serde_json::json!({
        "id": id,
        "stable_id": format!("injection::src/app.py:{line}"),
        "framing": ["injection"],
        "location": {
            "file": "src/app.py",
            "line_start": line,
            "quote": "return eval(x)",
        },
        "title": format!("Code injection at line {line}"),
        "summary": "Untrusted input reaches eval.",
        "tier": "HIGH",
        "threat_model": {
            "attacker_capability": "controls x over the network",
            "harm_path": "arbitrary code execution via eval",
        },
    })
}

#[test]
fn valid_cvss_v4_vector_gets_computed_base_score_in_findings_json_and_sarif() {
    let tmp = tempfile::tempdir().unwrap();
    let (home, data, target) = (
        tmp.path().join("home"),
        tmp.path().join("data"),
        tmp.path().join("target"),
    );

    // Reference vector from docs/lyrik-report-template.md -> 8.7 (HIGH).
    let vec_high = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N";
    let mut f1 = base_finding("F001", 2);
    f1["cvss_v4"] = serde_json::json!(vec_high);

    // Maximum impact vector -> 10.0 (CRITICAL); walk supplies a bogus
    // base_score: 1.0 which the runner must ignore and recompute.
    let vec_crit = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H";
    let mut f2 = base_finding("F002", 5);
    f2["cvss_v4"] = serde_json::json!({
        "vector": vec_crit,
        "base_score": 1.0,
    });

    let (findings, sarif) =
        run_walk_with_findings(&data, &home, &target, "cvss-valid", vec![f1, f2]);

    let find = |id: &str| -> &serde_json::Value {
        findings["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["id"] == id)
            .unwrap()
    };

    let c1 = &find("F001")["cvss_v4"];
    assert_eq!(c1["status"], "valid", "{c1}");
    assert_eq!(c1["vector"], vec_high, "{c1}");
    assert_eq!(c1["base_score"], 8.7, "{c1}");
    assert_eq!(c1["severity"], "HIGH", "{c1}");

    let c2 = &find("F002")["cvss_v4"];
    assert_eq!(c2["status"], "valid", "{c2}");
    assert_eq!(c2["vector"], vec_crit, "{c2}");
    assert_eq!(c2["base_score"], 10.0, "{c2}");
    assert_eq!(c2["severity"], "CRITICAL", "{c2}");

    // SARIF carries cvss_v4 under properties.lyrik.cvss_v4 AND
    // properties["security-severity"] for valid scores.
    let sarif_result = |id: &str| -> &serde_json::Value {
        sarif["runs"][0]["results"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["properties"]["lyrik"]["id"] == id)
            .unwrap()
    };

    let r1 = sarif_result("F001");
    assert_eq!(r1["properties"]["security-severity"], "8.7", "{r1}");
    assert_eq!(
        r1["properties"]["lyrik"]["cvss_v4"]["status"], "valid",
        "{r1}"
    );
    assert_eq!(
        r1["properties"]["lyrik"]["cvss_v4"]["vector"], vec_high,
        "{r1}"
    );
    assert_eq!(
        r1["properties"]["lyrik"]["cvss_v4"]["base_score"], 8.7,
        "{r1}"
    );
    assert_eq!(
        r1["properties"]["lyrik"]["cvss_v4"]["severity"], "HIGH",
        "{r1}"
    );

    let r2 = sarif_result("F002");
    assert_eq!(r2["properties"]["security-severity"], "10.0", "{r2}");
    assert_eq!(
        r2["properties"]["lyrik"]["cvss_v4"]["base_score"], 10.0,
        "{r2}"
    );
    assert_eq!(
        r2["properties"]["lyrik"]["cvss_v4"]["severity"], "CRITICAL",
        "{r2}"
    );
}

#[test]
fn invalid_and_missing_cvss_v4_vectors_are_recorded_as_such_and_never_guessed() {
    let tmp = tempfile::tempdir().unwrap();
    let (home, data, target) = (
        tmp.path().join("home"),
        tmp.path().join("data"),
        tmp.path().join("target"),
    );

    // 1. CVSS v3.1 vector instead of v4.0 -> invalid.
    let bad_v3 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H";
    let mut f1 = base_finding("F001", 2);
    f1["cvss_v4"] = serde_json::json!(bad_v3);

    // 2. Malformed CVSS v4.0 metric value (AC:Z) -> invalid.
    let bad_metric = "CVSS:4.0/AV:N/AC:Z/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N";
    let mut f2 = base_finding("F002", 5);
    f2["cvss_v4"] = serde_json::json!(bad_metric);

    // 3. No cvss_v4 provided -> missing.
    let f3 = base_finding("F003", 8);

    let (findings, sarif) =
        run_walk_with_findings(&data, &home, &target, "cvss-invalid", vec![f1, f2, f3]);

    let find = |id: &str| -> &serde_json::Value {
        findings["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["id"] == id)
            .unwrap()
    };

    for (id, raw) in [("F001", bad_v3), ("F002", bad_metric)] {
        let c = &find(id)["cvss_v4"];
        assert_eq!(c["status"], "invalid", "{id}: {c}");
        assert_eq!(c["vector"], raw, "{id}: {c}");
        assert!(
            !c["reason"].as_str().unwrap_or("").is_empty(),
            "expected non-empty reason for {id}: {c}"
        );
        assert!(c.get("base_score").is_none(), "must not guess score: {c}");
        assert!(c.get("severity").is_none(), "must not guess severity: {c}");
    }

    let c3 = &find("F003")["cvss_v4"];
    assert_eq!(c3["status"], "missing", "{c3}");
    assert!(!c3["reason"].as_str().unwrap_or("").is_empty(), "{c3}");
    assert!(c3.get("base_score").is_none(), "must not guess score: {c3}");
    assert!(c3.get("vector").is_none(), "{c3}");

    // SARIF records invalid/missing status and omits security-severity.
    let sarif_result = |id: &str| -> &serde_json::Value {
        sarif["runs"][0]["results"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["properties"]["lyrik"]["id"] == id)
            .unwrap()
    };

    for (id, expected_status) in [
        ("F001", "invalid"),
        ("F002", "invalid"),
        ("F003", "missing"),
    ] {
        let r = sarif_result(id);
        assert_eq!(
            r["properties"]["lyrik"]["cvss_v4"]["status"], expected_status,
            "{id}: {r}"
        );
        assert!(
            r["properties"].get("security-severity").is_none(),
            "must not emit security-severity when {expected_status}: {r}"
        );
    }
}
