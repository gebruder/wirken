//! CVSS v4.0 vector validation and base score computation for Lyrik
//! findings.
//!
//! Each walk derives a CVSS v4.0 vector string from its own evidence
//! and writes it under `cvss_v4` on the staged finding. The runner
//! never trusts a model-supplied score and never guesses a vector when
//! one is missing or malformed: it validates the vector strictly
//! against the FIRST CVSS v4.0 specification, computes the CVSS-B base
//! score and qualitative severity rating itself, and records invalid
//! or missing vectors explicitly.

use serde::{Deserialize, Serialize};

/// Mandatory CVSS v4.0 Base metric keys in canonical specification order.
const BASE_KEYS: [&str; 11] = [
    "AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA",
];

/// Canonical `cvss_v4` record stamped onto each finding in
/// `findings.json` and carried into SARIF output.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CvssV4Record {
    /// `"valid"`, `"invalid"`, or `"missing"`.
    pub status: String,
    /// The CVSS v4.0 vector string (present when `status == "valid"`,
    /// and carrying the raw rejected vector string when
    /// `status == "invalid"` and a string was supplied).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vector: Option<String>,
    /// Runner-computed CVSS v4.0 Base score (0.0..=10.0, rounded to 1
    /// decimal place). Present only when `status == "valid"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_score: Option<f64>,
    /// Qualitative severity rating corresponding to `base_score`:
    /// `NONE`, `LOW`, `MEDIUM`, `HIGH`, or `CRITICAL`. Present only
    /// when `status == "valid"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<String>,
    /// Why the vector is missing or invalid. Absent when
    /// `status == "valid"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl CvssV4Record {
    pub fn missing(reason: impl Into<String>) -> Self {
        Self {
            status: "missing".to_string(),
            vector: None,
            base_score: None,
            severity: None,
            reason: Some(reason.into()),
        }
    }

    pub fn invalid(raw: Option<String>, reason: impl Into<String>) -> Self {
        Self {
            status: "invalid".to_string(),
            vector: raw,
            base_score: None,
            severity: None,
            reason: Some(reason.into()),
        }
    }
}

fn severity_label(s: cvss::Severity) -> &'static str {
    match s {
        cvss::Severity::None => "NONE",
        cvss::Severity::Low => "LOW",
        cvss::Severity::Medium => "MEDIUM",
        cvss::Severity::High => "HIGH",
        cvss::Severity::Critical => "CRITICAL",
    }
}

/// Strictly validate `raw` as a CVSS v4.0 vector and compute its CVSS-B
/// Base score and qualitative severity rating.
pub fn parse_and_score(raw: &str) -> std::result::Result<CvssV4Record, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("CVSS v4.0 vector is blank".to_string());
    }
    if !trimmed.starts_with("CVSS:4.0/") {
        return Err(format!(
            "expected a CVSS:4.0/ vector prefix, got {:?}",
            trimmed.split('/').next().unwrap_or(trimmed)
        ));
    }

    // Parse full vector strictly with RustSec's CVSS v4.0 parser.
    let parsed: cvss::v4::Vector = trimmed
        .parse()
        .map_err(|e: cvss::Error| format!("invalid CVSS v4.0 vector: {e}"))?;

    // Collect and verify all 11 mandatory Base metric segments are present
    // without duplicates, then compute the pure Base (CVSS-B) score.
    let mut base_segments: [Option<&str>; 11] = [None; 11];
    for seg in trimmed.split('/').skip(1) {
        let Some((key, _val)) = seg.split_once(':') else {
            return Err(format!("malformed CVSS v4.0 metric segment {seg:?}"));
        };
        if let Some(idx) = BASE_KEYS.iter().position(|k| *k == key) {
            if base_segments[idx].is_some() {
                return Err(format!("duplicate CVSS v4.0 base metric {key}"));
            }
            base_segments[idx] = Some(seg);
        }
    }
    let missing_keys: Vec<&str> = BASE_KEYS
        .iter()
        .enumerate()
        .filter_map(|(i, k)| base_segments[i].is_none().then_some(*k))
        .collect();
    if !missing_keys.is_empty() {
        return Err(format!(
            "missing mandatory CVSS v4.0 base metric(s): {}",
            missing_keys.join(", ")
        ));
    }

    let score = if parsed.nomenclature() == cvss::v4::Nomenclature::CvssB {
        parsed.score()
    } else {
        // Vector also carries Threat/Environmental/Supplemental metrics:
        // recompute the pure CVSS-B Base score from the 11 Base metrics.
        let mut base_vec = String::from("CVSS:4.0");
        for seg in base_segments.into_iter().flatten() {
            base_vec.push('/');
            base_vec.push_str(seg);
        }
        let base_only: cvss::v4::Vector = base_vec
            .parse()
            .map_err(|e: cvss::Error| format!("invalid CVSS v4.0 base metrics: {e}"))?;
        base_only.score()
    };

    let base_score = score.clone().value();
    let severity = severity_label(score.severity()).to_string();
    Ok(CvssV4Record {
        status: "valid".to_string(),
        vector: Some(trimmed.to_string()),
        base_score: Some(base_score),
        severity: Some(severity),
        reason: None,
    })
}

/// Evaluate a staged finding's `cvss_v4` field (either a vector string,
/// an object carrying `"vector"`, or absent/null). Any model-supplied
/// `base_score` or `severity` is ignored and recomputed by the runner.
pub fn evaluate_value(input: Option<&serde_json::Value>) -> CvssV4Record {
    match input {
        None | Some(serde_json::Value::Null) => {
            CvssV4Record::missing("no CVSS v4.0 vector provided by the walk")
        }
        Some(serde_json::Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return CvssV4Record::missing("blank CVSS v4.0 vector");
            }
            match parse_and_score(trimmed) {
                Ok(rec) => rec,
                Err(reason) => CvssV4Record::invalid(Some(trimmed.to_string()), reason),
            }
        }
        Some(serde_json::Value::Object(obj)) => match obj.get("vector") {
            None | Some(serde_json::Value::Null) => {
                CvssV4Record::missing("cvss_v4 object has no vector field")
            }
            Some(serde_json::Value::String(s)) => {
                let trimmed = s.trim();
                if trimmed.is_empty() {
                    return CvssV4Record::missing("blank CVSS v4.0 vector");
                }
                match parse_and_score(trimmed) {
                    Ok(rec) => rec,
                    Err(reason) => CvssV4Record::invalid(Some(trimmed.to_string()), reason),
                }
            }
            Some(_) => CvssV4Record::invalid(None, "cvss_v4.vector must be a string"),
        },
        Some(_) => CvssV4Record::invalid(
            None,
            "cvss_v4 must be a CVSS v4.0 vector string or an object with a vector field",
        ),
    }
}

/// Validate and stamp `cvss_v4` onto a staged finding JSON object.
pub fn stamp_finding(finding: &mut serde_json::Value) -> CvssV4Record {
    let record = evaluate_value(finding.get("cvss_v4"));
    if let Some(obj) = finding.as_object_mut()
        && let Ok(val) = serde_json::to_value(&record)
    {
        obj.insert("cvss_v4".to_string(), val);
    }
    record
}

/// Pick the surviving `cvss_v4` record when deduplicating findings at
/// the same location across walks: highest valid `base_score` wins;
/// otherwise prefer `invalid` over `missing` so a malformed vector is
/// never hidden.
pub fn merge_records(records: &[&serde_json::Value]) -> Option<serde_json::Value> {
    let mut best_valid: Option<(f64, &serde_json::Value)> = None;
    let mut first_invalid: Option<&serde_json::Value> = None;
    let mut first_missing: Option<&serde_json::Value> = None;
    for r in records {
        match r.get("status").and_then(serde_json::Value::as_str) {
            Some("valid") => {
                let score = r
                    .get("base_score")
                    .and_then(serde_json::Value::as_f64)
                    .unwrap_or(-1.0);
                if best_valid.is_none_or(|(best, _)| score > best) {
                    best_valid = Some((score, *r));
                }
            }
            Some("invalid") if first_invalid.is_none() => first_invalid = Some(*r),
            Some("missing") if first_missing.is_none() => first_missing = Some(*r),
            _ => {}
        }
    }
    best_valid
        .map(|(_, v)| v.clone())
        .or_else(|| first_invalid.cloned())
        .or_else(|| first_missing.cloned())
}

/// Schema validator check for a finding's `cvss_v4` object in
/// `findings.json`.
pub fn validate_record(value: &serde_json::Value) -> std::result::Result<(), String> {
    let obj = value
        .as_object()
        .ok_or_else(|| "cvss_v4 must be a JSON object".to_string())?;
    let status = obj
        .get("status")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| {
            "cvss_v4.status must be \"valid\", \"invalid\", or \"missing\"".to_string()
        })?;
    match status {
        "valid" => {
            let vec = obj
                .get("vector")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| {
                    "cvss_v4.vector must be a string when status is valid".to_string()
                })?;
            let expected = parse_and_score(vec)?;
            let score = obj
                .get("base_score")
                .and_then(serde_json::Value::as_f64)
                .ok_or_else(|| {
                    "cvss_v4.base_score must be a number in 0.0..=10.0 when status is valid"
                        .to_string()
                })?;
            let exp_score = expected.base_score.unwrap_or(-1.0);
            if (score - exp_score).abs() > 1e-6 {
                return Err(format!(
                    "cvss_v4.base_score {score} does not match computed score {exp_score} for {vec}"
                ));
            }
            let sev = obj
                .get("severity")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| {
                    "cvss_v4.severity must be a string when status is valid".to_string()
                })?;
            if expected.severity.as_deref() != Some(sev) {
                return Err(format!(
                    "cvss_v4.severity {sev:?} does not match computed severity {:?}",
                    expected.severity
                ));
            }
            Ok(())
        }
        "invalid" | "missing" => {
            if obj.contains_key("base_score") {
                return Err(format!(
                    "cvss_v4.base_score must be absent when status is {status}"
                ));
            }
            if obj.contains_key("severity") {
                return Err(format!(
                    "cvss_v4.severity must be absent when status is {status}"
                ));
            }
            let reason = obj.get("reason").and_then(serde_json::Value::as_str);
            if reason.is_none_or(|r| r.trim().is_empty()) {
                return Err(format!(
                    "cvss_v4.reason must be a non-empty string when status is {status}"
                ));
            }
            Ok(())
        }
        other => Err(format!(
            "cvss_v4.status must be \"valid\", \"invalid\", or \"missing\", got {other:?}"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn official_first_cvss_v4_base_vectors_score_accurately() {
        let cases = [
            // Report template reference vector -> 8.7 (HIGH).
            (
                "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
                8.7,
                "HIGH",
            ),
            // Full vulnerable + subsequent impact -> 10.0 (CRITICAL).
            (
                "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H",
                10.0,
                "CRITICAL",
            ),
            // Full vulnerable impact, no subsequent impact -> 9.3 (CRITICAL).
            (
                "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
                9.3,
                "CRITICAL",
            ),
            // Zero impact -> 0.0 (NONE).
            (
                "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N",
                0.0,
                "NONE",
            ),
            // Local, low complexity, no privs, low confidentiality -> 5.1 (MEDIUM).
            (
                "CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N",
                5.1,
                "MEDIUM",
            ),
        ];
        for (vec, expected_score, expected_sev) in cases {
            let rec = parse_and_score(vec).unwrap_or_else(|e| panic!("{vec}: {e}"));
            assert_eq!(rec.status, "valid");
            assert_eq!(rec.vector.as_deref(), Some(vec));
            assert_eq!(rec.base_score, Some(expected_score), "{vec}");
            assert_eq!(rec.severity.as_deref(), Some(expected_sev), "{vec}");
            assert!(validate_record(&serde_json::to_value(&rec).unwrap()).is_ok());
        }
    }

    #[test]
    fn vector_with_threat_metric_still_computes_base_score() {
        let with_threat = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N/E:U";
        let rec = parse_and_score(with_threat).unwrap();
        assert_eq!(rec.base_score, Some(8.7));
        assert_eq!(rec.severity.as_deref(), Some("HIGH"));
    }

    #[test]
    fn invalid_and_missing_vectors_are_rejected_without_guessing() {
        for bad in [
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "CVSS:4.0/AV:N/AC:Z/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
            "CVSS:4.0/AV:N/AC:L",
            "not-a-vector",
        ] {
            let rec = evaluate_value(Some(&serde_json::json!(bad)));
            assert_eq!(rec.status, "invalid", "{bad}: {rec:?}");
            assert!(rec.base_score.is_none());
            assert!(rec.severity.is_none());
            assert!(rec.reason.as_deref().is_some_and(|r| !r.is_empty()));
            assert!(validate_record(&serde_json::to_value(&rec).unwrap()).is_ok());
        }

        let missing = evaluate_value(None);
        assert_eq!(missing.status, "missing");
        assert!(missing.base_score.is_none());
        assert!(missing.vector.is_none());
        assert!(validate_record(&serde_json::to_value(&missing).unwrap()).is_ok());
    }

    #[test]
    fn model_supplied_score_is_ignored_and_recomputed() {
        let mut finding = serde_json::json!({
            "cvss_v4": {
                "vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
                "base_score": 2.0,
                "severity": "LOW",
            }
        });
        let rec = stamp_finding(&mut finding);
        assert_eq!(rec.status, "valid");
        assert_eq!(rec.base_score, Some(8.7));
        assert_eq!(rec.severity.as_deref(), Some("HIGH"));
        assert_eq!(finding["cvss_v4"]["base_score"], 8.7);
    }
}
