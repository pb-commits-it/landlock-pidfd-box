#![forbid(unsafe_code)]

#[cfg(all(feature = "mutants", not(debug_assertions)))]
compile_error!(
    "feature \"mutants\" is strictly for debug-mode discriminator tests and is forbidden in release builds"
);

pub mod abi;
pub mod adversarial;
pub mod diff;
pub mod explain;
pub mod hash;
pub mod json;
pub mod lifecycle;
pub mod oracle;
pub mod policy;
pub mod sanitize;
pub mod sarif;
pub mod svg;

pub use abi::{
    negotiate, AbiError, AbiFeature, AbiFeatureEntry, AbiFeatureMatrix, AbiFeatureSupport,
    AbiProbeStatus, AbiProbeSummary, DegradationDiagnostic, DegradationSeverity, DowngradeEntry,
    ErrataDiagnostics, NegotiatedFsRule, NegotiatedNetRule, NegotiatedPlan, FS_REFER, FS_TRUNCATE,
    MAX_SUPPORTED_ABI, NET_BIND_TCP, NET_CONNECT_TCP, REQUIRED_FS_MASK, SCOPE_ABSTRACT_UNIX_SOCKET,
    SCOPE_SIGNAL,
};
pub use adversarial::{run_policy_fuzz_corpus, FuzzReport, MAX_FUZZ_CASES, MAX_FUZZ_INPUT_BYTES};
pub use diff::{
    diff_policies, DiffCategory, DiffDirection, DiffFinding, DiffSeverity, PolicyDiffReport,
    MAX_DIFF_FINDINGS,
};
pub use explain::{
    explain_access, AccessExplanation, ExplainError, ExplainFsRight, ExplainQuery,
    ExplainTargetKind, ExplainVerdict, MatchedFsRule,
};
pub use hash::{sha256_bytes, sha256_hex};
pub use json::{parse_json, parse_json_with_limits, to_canonical_json, JsonValue, ParseError};
pub use lifecycle::{
    signal_name, ChildRusage, ChildStage, ChildStageError, EscalationEvent, EscalationKind,
    ExitAttribution, LifecycleError, LifecycleOutcome, LifecycleState, PidfdLifecycle,
    StdioCapture, MAX_ESCALATION_EVENTS,
};
pub use oracle::{decide, evaluate_plan, FsRight, NetRight, OracleVerdict, ProbeOp, ScopeRight};
pub use policy::{
    compile, preset_dir_mask, preset_file_mask, preset_safe_char_dev_mask, AbiMode, AccessPreset,
    CompiledPolicy, ExecSpec, FsRuleSpec, LimitsSpec, NetMode, NetSpec, PolicyError, PolicySpec,
    ScopeSpec, SAFE_CHAR_DEVICES,
};
pub use sanitize::{
    escape_display, escape_json_hazardous, escape_markdown_inline, escape_xml_attr,
    escape_xml_text, is_hazardous_codepoint, markdown_code_fence, render_diff_markdown,
    render_markdown_code_span,
};
pub use sarif::{
    encode_sarif_uri_reference, escape_sarif_message_text, render_diff_sarif,
    render_diff_sarif_value, SARIF_SCHEMA_URI, SARIF_VERSION,
};
pub use svg::{
    render_confinement_surface_svg, render_policy_diff_svg, render_policy_diff_svg_with_limit,
    validate_svg_xss_safe, SvgError, MAX_LABEL_CHARS, MAX_SVG_BYTES, MAX_SVG_ROWS,
};

#[cfg(feature = "mutants")]
pub use abi::{negotiate_with_mutants, AbiMutants};
#[cfg(feature = "mutants")]
pub use diff::{diff_policies_with_mutants, DiffMutants};
#[cfg(feature = "mutants")]
pub use explain::{explain_access_with_mutants, ExplainMutants};
#[cfg(feature = "mutants")]
pub use policy::{compile_with_mutants, PolicyMutants};
#[cfg(feature = "mutants")]
pub use sanitize::{
    escape_json_with_mutants, markdown_code_fence_with_mutants, render_diff_markdown_with_mutants,
    MarkdownMutants, SanitizeMutants,
};
#[cfg(feature = "mutants")]
pub use sarif::{
    escape_sarif_message_text_with_mutants, render_diff_sarif_with_mutants, SarifMutants,
};
#[cfg(feature = "mutants")]
pub use svg::{validate_svg_xss_safe_with_mutants, SvgMutants};
