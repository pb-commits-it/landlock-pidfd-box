use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use crate::diff::{DiffCategory, DiffFinding, PolicyDiffReport, MAX_DIFF_FINDINGS};
use crate::json::{to_canonical_json, JsonValue};
use crate::sanitize::escape_display;

pub const SARIF_SCHEMA_URI: &str = "https://json.schemastore.org/sarif-2.1.0.json";
pub const SARIF_VERSION: &str = "2.1.0";

/// RFC 3986 percent-encodes a path into a SARIF relative URI reference.
///
/// Strips a leading `/` only when `strip_leading_slash` is `true` (paired with `POLICYROOT`).
/// Backslashes (`\`) are never treated as path separators and are always percent-encoded as `%5C`.
/// Every byte outside unreserved RFC 3986 (`A-Za-z0-9-._~`) and `/` is percent-encoded as
/// uppercase `%XX`.
pub fn encode_sarif_uri_reference(path: &str, strip_leading_slash: bool) -> String {
    let input = if strip_leading_slash {
        path.strip_prefix('/').unwrap_or(path)
    } else {
        path
    };
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        let keep = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'/');
        if keep {
            out.push(b as char);
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// Escapes message text for SARIF 2.1.0 plain `message.text`: renders hazardous Unicode
/// codepoints visibly, doubles `{` / `}` braces per SARIF section 3.11.5, and backslash-escapes
/// `\`, `[`, and `]` per SARIF section 3.11.6 so untrusted content cannot forge embedded links.
pub fn escape_sarif_message_text(text: &str) -> String {
    escape_sarif_message_text_inner(text, false)
}

fn escape_sarif_message_text_inner(text: &str, skip_bracket_and_backslash_escape: bool) -> String {
    let safe = escape_display(text);
    let mut out = String::with_capacity(safe.len());
    for ch in safe.chars() {
        match ch {
            '{' => out.push_str("{{"),
            '}' => out.push_str("}}"),
            '\\' if !skip_bracket_and_backslash_escape => out.push_str("\\\\"),
            '[' if !skip_bracket_and_backslash_escape => out.push_str("\\["),
            ']' if !skip_bracket_and_backslash_escape => out.push_str("\\]"),
            other => out.push(other),
        }
    }
    out
}

#[cfg(feature = "mutants")]
#[derive(Debug, Default, Clone, Copy)]
pub struct SarifMutants {
    pub skip_bracket_and_backslash_escape: bool,
}

#[cfg(feature = "mutants")]
pub fn escape_sarif_message_text_with_mutants(text: &str, mutants: SarifMutants) -> String {
    escape_sarif_message_text_inner(text, mutants.skip_bracket_and_backslash_escape)
}

fn logical_location_kind(cat: DiffCategory) -> &'static str {
    match cat {
        DiffCategory::Fs => "filesystemRule",
        DiffCategory::Net => "networkRule",
        DiffCategory::Scope => "scopeRule",
        DiffCategory::Exec => "execTarget",
        DiffCategory::Abi | DiffCategory::Env | DiffCategory::Limits => "policyField",
    }
}

fn rule_short_description(rule_id: &str) -> &'static str {
    match rule_id {
        "LLB-DIFF-FS-ACCESS" => "Filesystem effective access rights changed between policies",
        "LLB-DIFF-NET-MODE" => "Network confinement mode changed along TCP restriction lattice",
        "LLB-DIFF-NET-PORT" => "Allowed TCP bind or connect port list changed",
        "LLB-DIFF-SCOPE" => "Landlock ABI v6 domain scope isolation flag changed",
        "LLB-DIFF-ABI-MODE" => "Landlock ABI negotiation strictness mode changed",
        "LLB-DIFF-MIN-ABI" => "Policy minimum Landlock ABI floor changed",
        "LLB-DIFF-FS-ABI" => "Policy filesystem ABI target changed",
        "LLB-DIFF-ABI-NEGOTIATION" => {
            "Landlock ABI negotiation failed under requested simulated kernel ABI"
        }
        "LLB-DIFF-ENV-FLAG" => "Environment isolation or opt-in flag changed",
        "LLB-DIFF-ENV-VAR" => "Explicit environment variable entry changed",
        "LLB-DIFF-LIMIT" => "Numeric execution or resource limit changed",
        "LLB-DIFF-LIMIT-BOOL" => "Boolean execution hardening limit changed",
        "LLB-DIFF-EXEC-CHANGED" => "Executable path, argv, or working directory changed",
        _ => "Sandbox policy difference detected",
    }
}

fn artifact_location_for_candidate(candidate_path: &str) -> JsonValue {
    let mut loc = BTreeMap::new();
    if candidate_path.starts_with('/') {
        loc.insert(
            "uri".into(),
            JsonValue::Str(encode_sarif_uri_reference(candidate_path, true)),
        );
        loc.insert("uriBaseId".into(), JsonValue::Str("POLICYROOT".into()));
    } else {
        loc.insert(
            "uri".into(),
            JsonValue::Str(encode_sarif_uri_reference(candidate_path, false)),
        );
    }
    JsonValue::Object(loc)
}

fn finding_to_sarif_result(
    finding: &DiffFinding,
    candidate_path: &str,
    skip_bracket_and_backslash_escape: bool,
) -> JsonValue {
    let mut res = BTreeMap::new();
    res.insert("ruleId".into(), JsonValue::Str(finding.rule_id.into()));
    res.insert(
        "level".into(),
        JsonValue::Str(finding.severity.as_str().into()),
    );

    // Plain message.text only (message.markdown intentionally omitted).
    let mut msg = BTreeMap::new();
    msg.insert(
        "text".into(),
        JsonValue::Str(escape_sarif_message_text_inner(
            &finding.message,
            skip_bracket_and_backslash_escape,
        )),
    );
    res.insert("message".into(), JsonValue::Object(msg));

    // Deterministic unkeyed SHA-256 deduplication fingerprint.
    let mut fps = BTreeMap::new();
    fps.insert(
        "policyDiffFindingSha256/v1".into(),
        JsonValue::Str(finding.fingerprint_sha256.clone()),
    );
    res.insert("partialFingerprints".into(), JsonValue::Object(fps));

    let mut phys = BTreeMap::new();
    phys.insert(
        "artifactLocation".into(),
        artifact_location_for_candidate(candidate_path),
    );

    let safe_subject = escape_display(&finding.subject);
    let mut logical = BTreeMap::new();
    logical.insert("name".into(), JsonValue::Str(safe_subject.clone()));
    logical.insert(
        "fullyQualifiedName".into(),
        JsonValue::Str(format!("{}:{safe_subject}", finding.category.as_str())),
    );
    logical.insert(
        "kind".into(),
        JsonValue::Str(logical_location_kind(finding.category).into()),
    );

    let mut loc_entry = BTreeMap::new();
    loc_entry.insert("physicalLocation".into(), JsonValue::Object(phys));
    loc_entry.insert(
        "logicalLocations".into(),
        JsonValue::Array(vec![JsonValue::Object(logical)]),
    );
    res.insert(
        "locations".into(),
        JsonValue::Array(vec![JsonValue::Object(loc_entry)]),
    );

    let mut props = BTreeMap::new();
    props.insert(
        "category".into(),
        JsonValue::Str(finding.category.as_str().into()),
    );
    props.insert(
        "direction".into(),
        JsonValue::Str(finding.direction.as_str().into()),
    );
    props.insert(
        "before".into(),
        JsonValue::Str(escape_display(&finding.before)),
    );
    props.insert(
        "after".into(),
        JsonValue::Str(escape_display(&finding.after)),
    );
    res.insert("properties".into(), JsonValue::Object(props));

    JsonValue::Object(res)
}

pub fn render_diff_sarif_value(
    report: &PolicyDiffReport,
    base_label: &str,
    candidate_path: &str,
) -> JsonValue {
    render_diff_sarif_value_inner(report, base_label, candidate_path, false)
}

fn render_diff_sarif_value_inner(
    report: &PolicyDiffReport,
    base_label: &str,
    candidate_path: &str,
    skip_bracket_and_backslash_escape: bool,
) -> JsonValue {
    let mut rule_ids: BTreeSet<&'static str> = BTreeSet::new();
    for f in &report.findings {
        rule_ids.insert(f.rule_id);
    }

    let rules: Vec<JsonValue> = rule_ids
        .into_iter()
        .map(|id| {
            let mut desc = BTreeMap::new();
            desc.insert(
                "text".into(),
                JsonValue::Str(rule_short_description(id).into()),
            );
            let mut r = BTreeMap::new();
            r.insert("id".into(), JsonValue::Str(id.into()));
            r.insert("shortDescription".into(), JsonValue::Object(desc));
            JsonValue::Object(r)
        })
        .collect();

    let mut driver = BTreeMap::new();
    driver.insert("name".into(), JsonValue::Str("landlock-pidfd-box".into()));
    driver.insert(
        "version".into(),
        JsonValue::Str(env!("CARGO_PKG_VERSION").into()),
    );
    driver.insert(
        "informationUri".into(),
        JsonValue::Str("https://github.com/pb-commits-it/landlock-pidfd-box".into()),
    );
    driver.insert("rules".into(), JsonValue::Array(rules));

    let mut tool = BTreeMap::new();
    tool.insert("driver".into(), JsonValue::Object(driver));

    // Description-only originalUriBaseIds entry per SARIF section 3.14.14.
    let mut pr_desc = BTreeMap::new();
    pr_desc.insert(
        "text".into(),
        JsonValue::Str(
            "Host filesystem root referenced by sandbox policy paths and artifact URIs".into(),
        ),
    );
    let mut pr_entry = BTreeMap::new();
    pr_entry.insert("description".into(), JsonValue::Object(pr_desc));
    let mut orig_bases = BTreeMap::new();
    orig_bases.insert("POLICYROOT".into(), JsonValue::Object(pr_entry));

    let results: Vec<JsonValue> = report
        .findings
        .iter()
        .map(|f| finding_to_sarif_result(f, candidate_path, skip_bracket_and_backslash_escape))
        .collect();

    let mut invocation = BTreeMap::new();
    invocation.insert(
        "executionSuccessful".into(),
        JsonValue::Bool(!report.truncated),
    );
    if report.truncated {
        let mut notif_desc = BTreeMap::new();
        notif_desc.insert("id".into(), JsonValue::Str("LLB-DIFF-TRUNCATED".into()));
        let mut notif_msg = BTreeMap::new();
        notif_msg.insert(
            "text".into(),
            JsonValue::Str(escape_sarif_message_text(&format!(
                "Policy diff findings truncated at cap {MAX_DIFF_FINDINGS}: total {} findings, {} omitted; fail-closed widening gate triggered",
                report.total_findings, report.omitted_findings
            ))),
        );
        let mut notif = BTreeMap::new();
        notif.insert("descriptor".into(), JsonValue::Object(notif_desc));
        notif.insert("level".into(), JsonValue::Str("error".into()));
        notif.insert("message".into(), JsonValue::Object(notif_msg));
        invocation.insert(
            "toolExecutionNotifications".into(),
            JsonValue::Array(vec![JsonValue::Object(notif)]),
        );
    }

    let mut run_props = BTreeMap::new();
    run_props.insert(
        "basePolicy".into(),
        JsonValue::Str(escape_display(base_label)),
    );
    run_props.insert(
        "candidatePolicy".into(),
        JsonValue::Str(escape_display(candidate_path)),
    );
    run_props.insert(
        "simulatedKernelAbi".into(),
        JsonValue::Int(report.simulated_kernel_abi as i64),
    );
    run_props.insert(
        "totalFindings".into(),
        JsonValue::Int(report.total_findings as i64),
    );
    run_props.insert(
        "widenedCount".into(),
        JsonValue::Int(report.widened_count as i64),
    );
    run_props.insert(
        "tightenedCount".into(),
        JsonValue::Int(report.tightened_count as i64),
    );
    run_props.insert(
        "changedCount".into(),
        JsonValue::Int(report.changed_count as i64),
    );
    run_props.insert("truncated".into(), JsonValue::Bool(report.truncated));
    run_props.insert(
        "omittedFindings".into(),
        JsonValue::Int(report.omitted_findings as i64),
    );

    let mut run = BTreeMap::new();
    run.insert("tool".into(), JsonValue::Object(tool));
    run.insert("originalUriBaseIds".into(), JsonValue::Object(orig_bases));
    run.insert("results".into(), JsonValue::Array(results));
    run.insert(
        "invocations".into(),
        JsonValue::Array(vec![JsonValue::Object(invocation)]),
    );
    run.insert("properties".into(), JsonValue::Object(run_props));

    let mut root = BTreeMap::new();
    root.insert("$schema".into(), JsonValue::Str(SARIF_SCHEMA_URI.into()));
    root.insert("version".into(), JsonValue::Str(SARIF_VERSION.into()));
    root.insert(
        "runs".into(),
        JsonValue::Array(vec![JsonValue::Object(run)]),
    );
    JsonValue::Object(root)
}

pub fn render_diff_sarif(
    report: &PolicyDiffReport,
    base_label: &str,
    candidate_path: &str,
) -> String {
    to_canonical_json(&render_diff_sarif_value(report, base_label, candidate_path))
}

#[cfg(feature = "mutants")]
pub fn render_diff_sarif_with_mutants(
    report: &PolicyDiffReport,
    base_label: &str,
    candidate_path: &str,
    mutants: SarifMutants,
) -> String {
    to_canonical_json(&render_diff_sarif_value_inner(
        report,
        base_label,
        candidate_path,
        mutants.skip_bracket_and_backslash_escape,
    ))
}
