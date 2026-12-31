//! SARIF 2.1.0 emitter for Lyrik findings.json.
//!
//! Type-driven structural validity: structs mirror the SARIF spec
//! field-for-field. A document that serializes is structurally valid.
//! GitHub Code Scanning ingest is the authoritative validator at
//! fixture-upload time.
//!
//! Emits per-finding results, the nine framing rules, the
//! rung+deferral pair, the property template, and the lyrik-specific
//! properties bag. SARIF-native `fixes[]` for patch_localized lands
//! later.
//!
//! Dependency floor: `serde` + `serde_json` only.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::Path;

use super::lyrik_brocards::{RULES, Rejection, sarif_rule_id};

const SARIF_SCHEMA_URL: &str = "https://json.schemastore.org/sarif-2.1.0-rtm.5.json";
const SARIF_VERSION: &str = "2.1.0";
const LYRIK_INFO_URI: &str = "https://lyrik.wirken.ai";

/// Nine framings, the analytic-class rules. Stable across runs.
const FRAMINGS: &[(&str, &str, &str)] = &[
    (
        "auth",
        "AuthFraming",
        "Authentication and authorization: missing checks, broken authorization, replay, session fixation, identity confusion.",
    ),
    (
        "crypto",
        "CryptoFraming",
        "Cryptographic primitive misuse: nonce reuse, non-constant-time compare, malleable signature verification, KDF misuse, AEAD AAD misuse, downgrade.",
    ),
    (
        "injection",
        "InjectionFraming",
        "Classical injection: SQL, shell, command, log.",
    ),
    (
        "deserialization",
        "DeserializationFraming",
        "Untrusted-data deserialization across pickle, JSON, YAML, MessagePack, etc.",
    ),
    (
        "memory_safety",
        "MemorySafetyFraming",
        "Memory-safety bugs: out-of-bounds, use-after-free, integer overflow into bounds calculation.",
    ),
    (
        "secrets",
        "SecretsFraming",
        "Credential leakage: serialization, logging, environment exposure, storage hygiene.",
    ),
    (
        "supply_chain",
        "SupplyChainFraming",
        "Supply chain compromise paths: dependency, build, signing anchor, plugin/skill load.",
    ),
    (
        "race_condition",
        "RaceConditionFraming",
        "Concurrency-related findings: TOCTOU, lock-elision, atomicity gap on shared state.",
    ),
    (
        "prompt_injection",
        "PromptInjectionFraming",
        "Untrusted text reaching model context: system-prompt content, tool-output amplification, retrieval payload trust, cross-tool prompt-relay.",
    ),
];

// ===========================================================================
// Input: Lyrik findings.json schema (subset we consume).
// Every optional field tolerates absence, so a findings.json written
// before a schema addition still reads rather than failing the emit.
// ===========================================================================

#[derive(Debug, Deserialize)]
struct LyrikReport {
    run_id: String,
    #[serde(default)]
    findings: Vec<Finding>,
    #[serde(default)]
    concentration: Option<Concentration>,
    /// Provenance the runner records at run start.
    #[serde(default)]
    target_sha: Option<String>,
    #[serde(default)]
    target_dirty: Option<bool>,
    #[serde(default)]
    audit_log_ref: Option<String>,
    /// The run's funnel, carried as-is into the run properties.
    #[serde(default)]
    funnel: Option<serde_json::Value>,
    /// One entry per walk of a per-walk run, with `completed`: whether
    /// its turn ended on its own. Absent for the single call.
    #[serde(default)]
    walk_summary: Vec<serde_json::Value>,
    /// Candidates a brocard rule rejected. Each becomes a SARIF result
    /// suppressed as external.
    #[serde(default)]
    rejected_candidates: Vec<Rejection>,
}

#[derive(Debug, Deserialize)]
struct Concentration {
    #[serde(default)]
    concentration_index_top_5: Option<f64>,
}

#[derive(Debug, Deserialize)]
struct Finding {
    id: String,
    stable_id: String,
    #[serde(default)]
    stream: Option<String>,
    #[serde(default)]
    framing: Vec<String>,
    #[serde(default)]
    detection_source: Option<String>,
    location: Location,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    summary: Option<String>,
    #[serde(default)]
    tier: Option<String>,
    #[serde(default)]
    grade: Option<f64>,
    /// `low` on a finding marked `unproven`.
    #[serde(default)]
    confidence: Option<String>,
    /// What the walk did not show of a finding it could not rule out.
    #[serde(default)]
    unproven: Option<String>,
    /// What the runner added to the impact, and the trace behind it.
    #[serde(default)]
    impact_trace: Option<serde_json::Value>,
    /// The finding the runner found this one beside.
    #[serde(default)]
    variant_of: Option<String>,
    /// The findings of the same defect at other places.
    #[serde(default)]
    related: Vec<String>,
    #[serde(default)]
    rung: Option<RungInput>,
    #[serde(default)]
    deferral: Option<DeferralInput>,
    #[serde(default)]
    property_template: Option<PropertyTemplate>,
    #[serde(default)]
    scoring_passes: Vec<serde_json::Value>,
    #[serde(default)]
    gate_routed: Option<GateRouted>,
    #[serde(default)]
    dedup_match: Option<DedupMatch>,
    #[serde(default)]
    patch_localized: Option<PatchLocalized>,
    /// Set on a finding carried from the ledger: the run that
    /// established it and the record.
    #[serde(default)]
    carried: Option<serde_json::Value>,
    /// Runner-validated CVSS v4.0 vector and computed base score, or
    /// explicit `invalid`/`missing` status.
    #[serde(default)]
    cvss_v4: Option<super::lyrik_cvss::CvssV4Record>,
}

#[derive(Debug, Deserialize, Clone)]
struct PatchLocalized {
    #[serde(default)]
    hunks: Vec<Hunk>,
    #[serde(default)]
    validates_property: Option<bool>,
}

#[derive(Debug, Deserialize, Clone)]
struct Hunk {
    uri: String,
    #[serde(rename = "startLine")]
    start_line: u32,
    #[serde(rename = "endLine")]
    end_line: u32,
    #[serde(default, rename = "insertedContent")]
    inserted_content: Option<String>,
}

#[derive(Debug, Deserialize)]
struct Location {
    file: String,
    line_start: u32,
    #[serde(default)]
    line_end: Option<u32>,
}

/// Either a numeric rung (1-6), a name string, or an object with both.
/// Tolerates the absent-field case (default to suspicion).
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum RungInput {
    Number(u8),
    Name(String),
    Object {
        #[serde(default)]
        name: Option<String>,
        #[serde(default)]
        number: Option<u8>,
    },
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum DeferralInput {
    Name(String),
    Object {
        #[serde(default)]
        reason: Option<String>,
    },
}

#[derive(Debug, Deserialize, Serialize, Clone)]
struct PropertyTemplate {
    #[serde(default)]
    proposition: Option<String>,
    #[serde(default)]
    slots: Option<serde_json::Value>,
    #[serde(default)]
    witness: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct GateRouted {
    #[serde(default)]
    gate: Option<String>,
    #[serde(default)]
    tag: Option<String>,
}

#[derive(Debug, Deserialize)]
struct DedupMatch {
    #[serde(default)]
    tier_used: Option<String>,
    #[serde(default)]
    prior_path: Option<String>,
}

// ===========================================================================
// Output: SARIF 2.1.0.
// ===========================================================================

#[derive(Debug, Serialize)]
pub struct Sarif {
    #[serde(rename = "$schema")]
    schema: &'static str,
    version: &'static str,
    runs: Vec<SarifRun>,
}

#[derive(Debug, Serialize)]
struct SarifRun {
    tool: Tool,
    #[serde(rename = "automationDetails")]
    automation_details: AutomationDetails,
    invocations: Vec<Invocation>,
    results: Vec<SarifResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    properties: Option<serde_json::Value>,
}

#[derive(Debug, Serialize)]
struct Tool {
    driver: Driver,
}

#[derive(Debug, Serialize)]
struct Driver {
    name: &'static str,
    version: String,
    #[serde(rename = "informationUri")]
    information_uri: &'static str,
    rules: Vec<Rule>,
}

#[derive(Debug, Serialize)]
struct Rule {
    id: String,
    name: String,
    #[serde(rename = "shortDescription")]
    short_description: Text,
    #[serde(rename = "fullDescription")]
    full_description: Text,
    #[serde(rename = "defaultConfiguration")]
    default_configuration: DefaultConfig,
    properties: serde_json::Value,
}

#[derive(Debug, Serialize)]
struct Text {
    text: String,
}

#[derive(Debug, Serialize)]
struct DefaultConfig {
    level: Level,
}

#[derive(Debug, Serialize, Clone, Copy)]
#[serde(rename_all = "lowercase")]
enum Level {
    Error,
    Warning,
    Note,
}

#[derive(Debug, Serialize)]
struct AutomationDetails {
    id: String,
}

#[derive(Debug, Serialize)]
struct Invocation {
    #[serde(rename = "executionSuccessful")]
    execution_successful: bool,
    properties: serde_json::Value,
}

#[derive(Debug, Serialize)]
struct SarifResult {
    #[serde(rename = "ruleId")]
    rule_id: String,
    level: Level,
    message: Text,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    locations: Vec<SarifLocation>,
    #[serde(rename = "partialFingerprints")]
    partial_fingerprints: serde_json::Value,
    properties: serde_json::Value,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    fixes: Vec<Fix>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    suppressions: Vec<Suppression>,
}

#[derive(Debug, Serialize)]
struct Suppression {
    kind: &'static str,
    justification: String,
}

#[derive(Debug, Serialize)]
struct Fix {
    description: Text,
    #[serde(rename = "artifactChanges")]
    artifact_changes: Vec<ArtifactChange>,
}

#[derive(Debug, Serialize)]
struct ArtifactChange {
    #[serde(rename = "artifactLocation")]
    artifact_location: ArtifactLocation,
    replacements: Vec<Replacement>,
}

#[derive(Debug, Serialize)]
struct Replacement {
    #[serde(rename = "deletedRegion")]
    deleted_region: Region,
    #[serde(rename = "insertedContent")]
    inserted_content: Text,
}

#[derive(Debug, Serialize)]
struct SarifLocation {
    #[serde(rename = "physicalLocation")]
    physical_location: PhysicalLocation,
}

#[derive(Debug, Serialize)]
struct PhysicalLocation {
    #[serde(rename = "artifactLocation")]
    artifact_location: ArtifactLocation,
    region: Region,
}

#[derive(Debug, Serialize)]
struct ArtifactLocation {
    uri: String,
    #[serde(rename = "uriBaseId")]
    uri_base_id: &'static str,
}

#[derive(Debug, Serialize)]
struct Region {
    #[serde(rename = "startLine")]
    start_line: u32,
    #[serde(rename = "endLine")]
    end_line: u32,
}

// ===========================================================================
// Conversion
// ===========================================================================

/// Read a Lyrik findings.json from `findings_path`, build the SARIF
/// document. Pure: does not touch the filesystem beyond reading the
/// input.
pub fn build_sarif(findings_path: &Path, driver_version: &str) -> Result<Sarif> {
    let body = std::fs::read_to_string(findings_path)
        .with_context(|| format!("read {}", findings_path.display()))?;
    let report: LyrikReport = serde_json::from_str(&body)
        .with_context(|| format!("parse findings.json at {}", findings_path.display()))?;

    let rules = build_rules(&report.findings);
    let results: Vec<SarifResult> = report
        .findings
        .iter()
        .map(|f| build_result(f, &report.run_id))
        .chain(
            report
                .rejected_candidates
                .iter()
                .map(build_rejection_result),
        )
        .collect();

    let invocation_props = serde_json::json!({
        "lyrik": {
            "audit_log_ref": report.audit_log_ref,
            "concentration_index_top_5": report
                .concentration
                .as_ref()
                .and_then(|c| c.concentration_index_top_5),
            "target_sha": report.target_sha,
            "target_dirty": report.target_dirty,
        }
    });

    Ok(Sarif {
        schema: SARIF_SCHEMA_URL,
        version: SARIF_VERSION,
        runs: vec![SarifRun {
            tool: Tool {
                driver: Driver {
                    name: "lyrik",
                    version: driver_version.to_string(),
                    information_uri: LYRIK_INFO_URI,
                    rules,
                },
            },
            automation_details: AutomationDetails {
                id: format!("lyrik/run/{}", report.run_id),
            },
            invocations: vec![Invocation {
                // Every walk's turn ended on its own: none was stopped
                // at the round limit or the cost ceiling, and none
                // failed. The single call has no walk summary; its
                // report exists because the call returned.
                execution_successful: report
                    .walk_summary
                    .iter()
                    .all(|w| w.get("completed").and_then(|c| c.as_bool()) == Some(true)),
                properties: invocation_props,
            }],
            results,
            properties: report
                .funnel
                .map(|funnel| serde_json::json!({ "lyrik": { "funnel": funnel } })),
        }],
    })
}

fn build_rules(findings: &[Finding]) -> Vec<Rule> {
    let rule = |framing: &str, name: String, description: String| Rule {
        id: format!("lyrik.framing.{framing}"),
        name,
        short_description: Text {
            text: description_short(framing),
        },
        full_description: Text { text: description },
        default_configuration: DefaultConfig {
            level: Level::Warning,
        },
        properties: serde_json::json!({ "lyrik_framing": framing }),
    };
    let named = FRAMINGS.iter().map(|(framing, name, description)| {
        rule(framing, name.to_string(), description.to_string())
    });
    // A class outside the nine above gets a rule of its own, so every
    // result's ruleId is defined in the run.
    let mut others: Vec<&str> = findings
        .iter()
        .filter_map(|f| f.framing.first().map(String::as_str))
        .filter(|c| !FRAMINGS.iter().any(|(known, _, _)| known == c))
        .collect();
    others.sort_unstable();
    others.dedup();
    let other_rules = others.into_iter().map(|class| {
        let name: String = class
            .split('_')
            .map(|w| {
                let mut c = w.chars();
                c.next()
                    .map(|f| f.to_ascii_uppercase().to_string() + c.as_str())
                    .unwrap_or_default()
            })
            .collect::<String>()
            + "Framing";
        rule(class, name, format!("Findings of class {class}."))
    });
    let framing_rules = named.chain(other_rules);
    let brocard_rules = RULES.iter().enumerate().map(|(i, (name, statement))| {
        let rule = (i + 1) as u8;
        Rule {
            id: sarif_rule_id(rule),
            name: (*name).to_string(),
            short_description: Text {
                text: format!("Brocard rule {rule}: {name}."),
            },
            full_description: Text {
                text: (*statement).to_string(),
            },
            default_configuration: DefaultConfig { level: Level::Note },
            properties: serde_json::json!({ "lyrik_brocard": rule }),
        }
    });
    framing_rules.chain(brocard_rules).collect()
}

fn description_short(framing: &str) -> String {
    format!("Findings produced by the {framing} framing pass.")
}

fn build_result(f: &Finding, run_id: &str) -> SarifResult {
    let primary_framing = f.framing.first().map(String::as_str).unwrap_or("auth");
    let rule_id = format!("lyrik.framing.{primary_framing}");

    let level = level_for_tier(f.tier.as_deref());

    let title = f.title.clone().unwrap_or_else(|| f.id.clone());
    let message_text = match (f.title.clone(), f.summary.clone()) {
        (Some(t), Some(s)) => format!("{t}\n\n{s}"),
        (Some(t), None) => t,
        (None, Some(s)) => s,
        (None, None) => f.id.clone(),
    };

    let line_end = f.location.line_end.unwrap_or(f.location.line_start);

    let (rung_name, rung_number) = resolve_rung(f.rung.as_ref());
    let deferral_reason = resolve_deferral(f.deferral.as_ref(), f.gate_routed.as_ref());

    let mut lyrik_props = serde_json::json!({
        "run_id": run_id,
        "stable_id": f.stable_id,
        "id": f.id,
        "framing": f.framing,
        "stream": f.stream,
        "detection_source": f.detection_source,
        "tier": f.tier,
        "grade": f.grade,
        "carried": f.carried,
        "title": title,
        "scoring_passes": f.scoring_passes.len(),
        "rung": { "name": rung_name, "number": rung_number },
        "deferral": { "reason": deferral_reason },
        "property_template": f.property_template,
        "regression_match": f.dedup_match.as_ref().map(|d| serde_json::json!({
            "tier_used": d.tier_used,
            "prior_path": d.prior_path,
        })),
        "gate_routed": f.gate_routed.as_ref().map(|g| serde_json::json!({
            "gate": g.gate,
            "tag": g.tag,
        })),
        "patch_localized": f.patch_localized.as_ref().map(|p| serde_json::json!({
            "hunks": p.hunks.iter().map(|h| serde_json::json!({
                "uri": h.uri,
                "startLine": h.start_line,
                "endLine": h.end_line,
            })).collect::<Vec<_>>(),
            "validates_property": p.validates_property,
        })),
    });
    if let Some(why) = &f.unproven {
        lyrik_props["confidence"] = serde_json::json!(f.confidence);
        lyrik_props["unproven"] = serde_json::json!(why);
    }
    if let Some(trace) = &f.impact_trace {
        lyrik_props["impact_trace"] = trace.clone();
    }
    if let Some(parent) = &f.variant_of {
        lyrik_props["variant_of"] = serde_json::json!(parent);
    }
    if !f.related.is_empty() {
        lyrik_props["related"] = serde_json::json!(f.related);
    }
    let mut top_props = serde_json::Map::new();
    if let Some(cvss) = &f.cvss_v4 {
        if let Some(obj) = lyrik_props.as_object_mut()
            && let Ok(v) = serde_json::to_value(cvss)
        {
            obj.insert("cvss_v4".to_string(), v);
        }
        // Standard SARIF / GitHub Code Scanning numeric severity is
        // emitted only when the runner validated the vector and
        // computed a base score; never guessed for invalid/missing.
        if cvss.status == "valid"
            && let Some(score) = cvss.base_score
        {
            top_props.insert(
                "security-severity".to_string(),
                serde_json::json!(format!("{score:.1}")),
            );
        }
    }
    top_props.insert("lyrik".to_string(), lyrik_props);
    let properties = serde_json::Value::Object(top_props);

    let fixes = build_fixes(f.patch_localized.as_ref(), f.property_template.as_ref());

    let partial_fingerprints = serde_json::json!({
        "lyrik/finding_stable_id/v1": f.stable_id,
    });

    SarifResult {
        rule_id,
        level,
        message: Text { text: message_text },
        locations: vec![SarifLocation {
            physical_location: PhysicalLocation {
                artifact_location: ArtifactLocation {
                    uri: f.location.file.clone(),
                    uri_base_id: "%SRCROOT%",
                },
                region: Region {
                    start_line: f.location.line_start,
                    end_line: line_end,
                },
            },
        }],
        partial_fingerprints,
        properties,
        fixes,
        suppressions: Vec::new(),
    }
}

/// One rejected candidate as a suppressed SARIF result. The reason is
/// the justification; the rule, walk and gate sit under `properties`.
fn build_rejection_result(r: &Rejection) -> SarifResult {
    let locations = r
        .location
        .as_ref()
        .map(|loc| {
            vec![SarifLocation {
                physical_location: PhysicalLocation {
                    artifact_location: ArtifactLocation {
                        uri: loc.file.clone(),
                        uri_base_id: "%SRCROOT%",
                    },
                    region: Region {
                        start_line: loc.line_start,
                        end_line: loc.line_start,
                    },
                },
            }]
        })
        .unwrap_or_default();

    let partial_fingerprints = match &r.stable_id {
        Some(id) => serde_json::json!({ "lyrik/rejection_stable_id/v1": id }),
        None => serde_json::json!({}),
    };

    SarifResult {
        rule_id: sarif_rule_id(r.rule),
        level: Level::Note,
        message: Text {
            text: r
                .title
                .clone()
                .map_or_else(|| r.reason.clone(), |t| format!("{t}\n\n{}", r.reason)),
        },
        locations,
        partial_fingerprints,
        properties: serde_json::json!({
            "lyrik": {
                "rejection": {
                    "rule": r.rule,
                    "walk": r.walk,
                    "stable_id": r.stable_id,
                    "applied_by": r.applied_by,
                }
            }
        }),
        fixes: Vec::new(),
        suppressions: vec![Suppression {
            kind: "external",
            justification: r.reason.clone(),
        }],
    }
}

/// Build SARIF-native `fixes[]` from the patch_localized hunks.
/// Lyrik is diagnostic-only: the suggested replacement text is included
/// when the input carries it; otherwise the replacement spans the
/// deleted region with empty inserted content. The fix description
/// names the property the patch validates, when known.
fn build_fixes(patch: Option<&PatchLocalized>, template: Option<&PropertyTemplate>) -> Vec<Fix> {
    let Some(p) = patch else {
        return Vec::new();
    };
    if p.hunks.is_empty() {
        return Vec::new();
    }
    let description_text = match template.and_then(|t| t.proposition.as_deref()) {
        Some(prop) => format!(
            "Patch localizes the diff to the property's line range. Validates property: {prop}"
        ),
        None => "Patch localizes the diff to the property's line range.".to_string(),
    };
    let artifact_changes = p
        .hunks
        .iter()
        .map(|h| ArtifactChange {
            artifact_location: ArtifactLocation {
                uri: h.uri.clone(),
                uri_base_id: "%SRCROOT%",
            },
            replacements: vec![Replacement {
                deleted_region: Region {
                    start_line: h.start_line,
                    end_line: h.end_line,
                },
                inserted_content: Text {
                    text: h.inserted_content.clone().unwrap_or_default(),
                },
            }],
        })
        .collect();
    vec![Fix {
        description: Text {
            text: description_text,
        },
        artifact_changes,
    }]
}

fn level_for_tier(tier: Option<&str>) -> Level {
    match tier.unwrap_or("") {
        "CRITICAL" | "HIGH" => Level::Error,
        "MEDIUM" => Level::Warning,
        _ => Level::Note,
    }
}

fn resolve_rung(rung: Option<&RungInput>) -> (&'static str, u8) {
    let (name, number) = match rung {
        Some(RungInput::Number(n)) => (rung_name_for_number(*n), *n),
        Some(RungInput::Name(n)) => (rung_name_static(n), rung_number_for_name(n)),
        Some(RungInput::Object { name, number }) => {
            let n = name.as_deref().unwrap_or("suspicion");
            let num = number.unwrap_or_else(|| rung_number_for_name(n));
            (rung_name_static(n), num)
        }
        None => ("suspicion", 1),
    };
    (name, number)
}

fn rung_name_for_number(n: u8) -> &'static str {
    match n {
        1 => "suspicion",
        2 => "static_corroboration",
        3 => "property_violated",
        4 => "root_cause_explained",
        5 => "variant_observed",
        6 => "patch_localized",
        _ => "suspicion",
    }
}

fn rung_number_for_name(name: &str) -> u8 {
    match name {
        "suspicion" => 1,
        "static_corroboration" => 2,
        "property_violated" => 3,
        "root_cause_explained" => 4,
        "variant_observed" => 5,
        "patch_localized" => 6,
        _ => 1,
    }
}

fn rung_name_static(name: &str) -> &'static str {
    match name {
        "suspicion" => "suspicion",
        "static_corroboration" => "static_corroboration",
        "property_violated" => "property_violated",
        "root_cause_explained" => "root_cause_explained",
        "variant_observed" => "variant_observed",
        "patch_localized" => "patch_localized",
        _ => "suspicion",
    }
}

fn resolve_deferral(
    deferral: Option<&DeferralInput>,
    gate_routed: Option<&GateRouted>,
) -> Option<&'static str> {
    let from_field = deferral.and_then(|d| match d {
        DeferralInput::Name(n) => Some(n.as_str()),
        DeferralInput::Object { reason } => reason.as_deref(),
    });
    let from_gate = gate_routed.and_then(|g| {
        g.tag.as_deref().or(match g.gate.as_deref() {
            Some("scope_bound") => Some("scope_bound"),
            _ => None,
        })
    });
    match from_field.or(from_gate)? {
        "scope_bound" => Some("scope_bound"),
        "rubric_clarification" => Some("rubric_clarification"),
        "rubric_silent" => Some("rubric_silent"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn empty_findings_produces_minimal_valid_sarif() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("findings.json");
        std::fs::write(
            &path,
            r#"{"run_id":"r","produced_at":"2026-05-03T00:00:00Z","findings":[]}"#,
        )
        .unwrap();
        let sarif = build_sarif(&path, "0.0.0").unwrap();
        assert_eq!(sarif.version, SARIF_VERSION);
        assert_eq!(sarif.runs.len(), 1);
        assert_eq!(sarif.runs[0].results.len(), 0);
        assert_eq!(
            sarif.runs[0].tool.driver.rules.len(),
            FRAMINGS.len() + RULES.len()
        );
    }

    /// `executionSuccessful` is said of a run whose walks all ended
    /// their turns. A walk stopped at the round limit or at the cost
    /// ceiling, or one whose turn failed, makes it false.
    #[test]
    fn execution_successful_is_false_when_a_walk_stopped_short() {
        let successful = |walk_summary: &str| -> bool {
            let tmp = TempDir::new().unwrap();
            let path = tmp.path().join("findings.json");
            std::fs::write(
                &path,
                format!(
                    r#"{{"run_id":"r","produced_at":"2026-05-03T00:00:00Z","findings":[]{walk_summary}}}"#
                ),
            )
            .unwrap();
            let sarif = serde_json::to_value(build_sarif(&path, "0.0.0").unwrap()).unwrap();
            sarif["runs"][0]["invocations"][0]["executionSuccessful"]
                .as_bool()
                .unwrap()
        };
        assert!(successful(
            r#","walk_summary":[{"walk":"sink-walk","completed":true},{"walk":"chain-walk","completed":true}]"#
        ));
        assert!(!successful(
            r#","walk_summary":[{"walk":"sink-walk","completed":false,"incomplete_at_tool_rounds":20},{"walk":"chain-walk","completed":true}]"#
        ));
        assert!(!successful(
            r#","walk_summary":[{"walk":"sink-walk","completed":false,"stopped_at_cost_ceiling":true}]"#
        ));
        // The single call writes no walk summary: its report exists
        // because the call returned.
        assert!(successful(""));
    }

    #[test]
    fn finding_with_rung_and_deferral_round_trips() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("findings.json");
        std::fs::write(
            &path,
            r#"{
                "run_id": "run-001",
                "produced_at": "2026-05-03T00:00:00Z",
                "findings": [{
                    "id": "A1",
                    "stable_id": "scope::file.c:100:fn",
                    "stream": "regression",
                    "framing": ["auth", "memory_safety"],
                    "detection_source": "model_reasoning",
                    "location": {"file": "file.c", "line_start": 100, "line_end": 110, "function": "fn"},
                    "title": "Stack overflow",
                    "tier": "CRITICAL",
                    "grade": 0.5,
                    "rung": "patch_localized",
                    "deferral": null,
                    "property_template": {
                        "proposition": "every <write to X> must be preceded by <bound check on Y>",
                        "slots": {"X": "memcpy at 100", "Y": "len <= 96"},
                        "witness": {"call_path": ["fn", "memcpy at 100"]}
                    }
                }]
            }"#,
        )
        .unwrap();
        let sarif = build_sarif(&path, "0.0.0").unwrap();
        let r = &sarif.runs[0].results[0];
        assert_eq!(r.rule_id, "lyrik.framing.auth");
        assert!(matches!(r.level, Level::Error));
        let props = serde_json::to_value(&r.properties).unwrap();
        assert_eq!(props["lyrik"]["rung"]["name"], "patch_localized");
        assert_eq!(props["lyrik"]["rung"]["number"], 6);
        assert!(props["lyrik"]["deferral"]["reason"].is_null());
        assert_eq!(
            props["lyrik"]["property_template"]["proposition"],
            "every <write to X> must be preceded by <bound check on Y>"
        );
    }

    #[test]
    fn gate_routed_finding_pulls_deferral_from_gate_tag() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("findings.json");
        std::fs::write(
            &path,
            r#"{
                "run_id": "run-001",
                "produced_at": "2026-05-03T00:00:00Z",
                "findings": [{
                    "id": "A6",
                    "stable_id": "scope::file.c:1620:fn",
                    "framing": ["auth", "crypto"],
                    "location": {"file": "file.c", "line_start": 1620},
                    "gate_routed": {"gate": "scoring_disagreement", "tag": "rubric_clarification"}
                }]
            }"#,
        )
        .unwrap();
        let sarif = build_sarif(&path, "0.0.0").unwrap();
        let r = &sarif.runs[0].results[0];
        let props = serde_json::to_value(&r.properties).unwrap();
        assert_eq!(props["lyrik"]["deferral"]["reason"], "rubric_clarification");
        assert_eq!(props["lyrik"]["rung"]["name"], "suspicion");
    }

    #[test]
    fn missing_rung_defaults_to_suspicion() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("findings.json");
        std::fs::write(
            &path,
            r#"{
                "run_id": "r",
                "produced_at": "2026-05-03T00:00:00Z",
                "findings": [{
                    "id": "X1",
                    "stable_id": "s",
                    "framing": ["injection"],
                    "location": {"file": "x.py", "line_start": 1}
                }]
            }"#,
        )
        .unwrap();
        let sarif = build_sarif(&path, "0.0.0").unwrap();
        let props = serde_json::to_value(&sarif.runs[0].results[0].properties).unwrap();
        assert_eq!(props["lyrik"]["rung"]["name"], "suspicion");
        assert_eq!(props["lyrik"]["rung"]["number"], 1);
    }

    #[test]
    fn patch_localized_emits_sarif_fixes_and_properties_bag() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("findings.json");
        std::fs::write(
            &path,
            r#"{
                "run_id": "r",
                "produced_at": "2026-05-03T00:00:00Z",
                "findings": [{
                    "id": "A1",
                    "stable_id": "s",
                    "framing": ["auth"],
                    "location": {"file": "file.c", "line_start": 1158, "line_end": 1163},
                    "rung": "patch_localized",
                    "property_template": {
                        "proposition": "every <write to X> must be preceded by <bound check on Y>"
                    },
                    "patch_localized": {
                        "hunks": [
                            {"uri": "file.c", "startLine": 1158, "endLine": 1163, "insertedContent": "if (oa->oa_length > sizeof(rpchdr) - 8) return FALSE;\n"}
                        ],
                        "validates_property": true
                    }
                }]
            }"#,
        )
        .unwrap();
        let sarif = build_sarif(&path, "0.0.0").unwrap();
        let r = &sarif.runs[0].results[0];
        assert_eq!(r.fixes.len(), 1, "one fix expected");
        let fix = &r.fixes[0];
        assert!(
            fix.description.text.contains("Validates property"),
            "fix description must reference the validated property"
        );
        assert_eq!(fix.artifact_changes.len(), 1);
        let change = &fix.artifact_changes[0];
        assert_eq!(change.artifact_location.uri, "file.c");
        assert_eq!(change.replacements[0].deleted_region.start_line, 1158);
        assert_eq!(change.replacements[0].deleted_region.end_line, 1163);
        assert!(
            change.replacements[0]
                .inserted_content
                .text
                .contains("oa_length")
        );
        let props = serde_json::to_value(&r.properties).unwrap();
        assert_eq!(
            props["lyrik"]["patch_localized"]["validates_property"],
            true
        );
        assert_eq!(
            props["lyrik"]["patch_localized"]["hunks"][0]["startLine"],
            1158
        );
    }

    #[test]
    fn no_patch_localized_emits_no_fixes_array() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("findings.json");
        std::fs::write(
            &path,
            r#"{
                "run_id": "r",
                "produced_at": "2026-05-03T00:00:00Z",
                "findings": [{
                    "id": "X",
                    "stable_id": "s",
                    "framing": ["injection"],
                    "location": {"file": "x.py", "line_start": 1}
                }]
            }"#,
        )
        .unwrap();
        let sarif = build_sarif(&path, "0.0.0").unwrap();
        // serializing a SARIF result with empty fixes should drop the field
        let v = serde_json::to_value(&sarif.runs[0].results[0]).unwrap();
        assert!(
            v.get("fixes").is_none(),
            "fixes should be absent when no patch_localized is present"
        );
    }

    #[test]
    fn rejected_candidate_becomes_external_suppression() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("findings.json");
        std::fs::write(
            &path,
            r#"{
                "run_id":"r",
                "produced_at":"2026-05-03T00:00:00Z",
                "findings":[],
                "rejected_candidates":[{
                    "rule":1,
                    "walk":"sink-walk",
                    "stable_id":"sid-9",
                    "location":{"file":"src/a.rs","line_start":12},
                    "reason":"no attacker capability stated",
                    "applied_by":"brocard_structural"
                }]
            }"#,
        )
        .unwrap();
        let sarif = serde_json::to_value(build_sarif(&path, "test").unwrap()).unwrap();
        let result = &sarif["runs"][0]["results"][0];
        assert_eq!(result["ruleId"], "lyrik.brocard.1");
        assert_eq!(result["level"], "note");
        assert_eq!(result["suppressions"][0]["kind"], "external");
        assert_eq!(
            result["suppressions"][0]["justification"],
            "no attacker capability stated"
        );
        assert_eq!(
            result["properties"]["lyrik"]["rejection"]["applied_by"],
            "brocard_structural"
        );
        assert_eq!(
            result["locations"][0]["physicalLocation"]["region"]["startLine"],
            12
        );
        let rules = sarif["runs"][0]["tool"]["driver"]["rules"]
            .as_array()
            .unwrap();
        assert!(rules.iter().any(|r| r["id"] == "lyrik.brocard.7"));
        assert!(rules.iter().any(|r| r["id"] == "lyrik.brocard.8"));
    }

    #[test]
    fn kept_finding_carries_no_suppressions_key() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("findings.json");
        std::fs::write(
            &path,
            r#"{"run_id":"r","produced_at":"2026-05-03T00:00:00Z","findings":[{
                "id":"f1","stable_id":"sid-1","framing":["auth"],
                "location":{"file":"src/a.rs","line_start":3},
                "title":"t","summary":"s","tier":"HIGH"}]}"#,
        )
        .unwrap();
        let sarif = serde_json::to_value(build_sarif(&path, "test").unwrap()).unwrap();
        assert!(sarif["runs"][0]["results"][0].get("suppressions").is_none());
    }

    #[test]
    fn brocard_rules_are_numbered_one_to_eight() {
        let ids: Vec<String> = (1..=RULES.len() as u8).map(sarif_rule_id).collect();
        assert_eq!(ids.first().unwrap(), "lyrik.brocard.1");
        assert_eq!(ids.last().unwrap(), "lyrik.brocard.8");
    }

    #[test]
    fn structurally_valid_sarif_serializes_to_required_top_level_keys() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("findings.json");
        std::fs::write(
            &path,
            r#"{"run_id":"r","produced_at":"2026-05-03T00:00:00Z","findings":[]}"#,
        )
        .unwrap();
        let sarif = build_sarif(&path, "0.0.0").unwrap();
        let v = serde_json::to_value(&sarif).unwrap();
        assert!(v.get("$schema").is_some());
        assert!(v.get("version").is_some());
        assert!(v.get("runs").is_some());
        let run = &v["runs"][0];
        assert!(run.get("tool").is_some());
        assert!(run.get("results").is_some());
        assert!(run.get("automationDetails").is_some());
        assert!(run.get("invocations").is_some());
    }
}
