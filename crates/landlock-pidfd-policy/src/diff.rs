use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use crate::abi::{kernel_fs_mask, negotiate, MAX_SUPPORTED_ABI, REQUIRED_FS_MASK};
use crate::explain::ExplainTargetKind;
use crate::hash::sha256_hex;
use crate::json::{to_canonical_json, JsonValue};
use crate::policy::{
    is_safe_char_device_path, is_same_or_ancestor, AbiMode, CompiledPolicy, NetMode,
};

pub const MAX_DIFF_FINDINGS: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DiffDirection {
    Widened,
    Changed,
    Tightened,
}

impl DiffDirection {
    pub fn as_str(self) -> &'static str {
        match self {
            DiffDirection::Widened => "widened",
            DiffDirection::Changed => "changed",
            DiffDirection::Tightened => "tightened",
        }
    }

    fn sort_rank(self) -> u8 {
        match self {
            DiffDirection::Widened => 0,
            DiffDirection::Changed => 1,
            DiffDirection::Tightened => 2,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DiffSeverity {
    Error,
    Warning,
    Note,
}

impl DiffSeverity {
    pub fn as_str(self) -> &'static str {
        match self {
            DiffSeverity::Error => "error",
            DiffSeverity::Warning => "warning",
            DiffSeverity::Note => "note",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DiffCategory {
    Fs,
    Net,
    Scope,
    Abi,
    Env,
    Limits,
    Exec,
}

impl DiffCategory {
    pub fn as_str(self) -> &'static str {
        match self {
            DiffCategory::Fs => "fs",
            DiffCategory::Net => "net",
            DiffCategory::Scope => "scope",
            DiffCategory::Abi => "abi",
            DiffCategory::Env => "env",
            DiffCategory::Limits => "limits",
            DiffCategory::Exec => "exec",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffFinding {
    pub rule_id: &'static str,
    pub category: DiffCategory,
    pub direction: DiffDirection,
    pub severity: DiffSeverity,
    pub subject: String,
    pub before: String,
    pub after: String,
    pub message: String,
    pub fingerprint_sha256: String,
}

impl DiffFinding {
    fn new(
        rule_id: &'static str,
        category: DiffCategory,
        direction: DiffDirection,
        severity: DiffSeverity,
        subject: String,
        before_after: (String, String),
        message: String,
    ) -> Self {
        let (before, after) = before_after;
        let fingerprint_sha256 =
            finding_fingerprint(rule_id, direction.as_str(), &subject, &before, &after);
        Self {
            rule_id,
            category,
            direction,
            severity,
            subject,
            before,
            after,
            message,
            fingerprint_sha256,
        }
    }

    pub fn to_json_value(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("rule_id".into(), JsonValue::Str(self.rule_id.into()));
        m.insert(
            "category".into(),
            JsonValue::Str(self.category.as_str().into()),
        );
        m.insert(
            "direction".into(),
            JsonValue::Str(self.direction.as_str().into()),
        );
        m.insert(
            "severity".into(),
            JsonValue::Str(self.severity.as_str().into()),
        );
        m.insert("subject".into(), JsonValue::Str(self.subject.clone()));
        m.insert("before".into(), JsonValue::Str(self.before.clone()));
        m.insert("after".into(), JsonValue::Str(self.after.clone()));
        m.insert("message".into(), JsonValue::Str(self.message.clone()));
        m.insert(
            "fingerprint_sha256".into(),
            JsonValue::Str(self.fingerprint_sha256.clone()),
        );
        JsonValue::Object(m)
    }
}

fn finding_fingerprint(
    rule_id: &str,
    direction: &str,
    subject: &str,
    before: &str,
    after: &str,
) -> String {
    let mut buf = Vec::new();
    for part in [rule_id, direction, subject, before, after] {
        buf.extend_from_slice(&(part.len() as u64).to_le_bytes());
        buf.extend_from_slice(part.as_bytes());
    }
    sha256_hex(&buf)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyDiffReport {
    pub simulated_kernel_abi: u32,
    pub findings: Vec<DiffFinding>,
    pub total_findings: usize,
    pub widened_count: usize,
    pub tightened_count: usize,
    pub changed_count: usize,
    pub truncated: bool,
    pub omitted_findings: usize,
}

impl PolicyDiffReport {
    pub fn has_widenings(&self) -> bool {
        self.widened_count > 0
    }

    pub fn fails_widen_gate(&self) -> bool {
        self.widened_count > 0 || self.truncated
    }

    pub fn to_json_value(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "simulated_kernel_abi".into(),
            JsonValue::Int(self.simulated_kernel_abi as i64),
        );
        m.insert(
            "total_findings".into(),
            JsonValue::Int(self.total_findings as i64),
        );
        m.insert(
            "widened_count".into(),
            JsonValue::Int(self.widened_count as i64),
        );
        m.insert(
            "tightened_count".into(),
            JsonValue::Int(self.tightened_count as i64),
        );
        m.insert(
            "changed_count".into(),
            JsonValue::Int(self.changed_count as i64),
        );
        m.insert("truncated".into(), JsonValue::Bool(self.truncated));
        m.insert(
            "omitted_findings".into(),
            JsonValue::Int(self.omitted_findings as i64),
        );
        m.insert(
            "findings".into(),
            JsonValue::Array(self.findings.iter().map(|f| f.to_json_value()).collect()),
        );
        JsonValue::Object(m)
    }

    pub fn to_canonical_json(&self) -> String {
        to_canonical_json(&self.to_json_value())
    }
}

#[cfg(feature = "mutants")]
#[derive(Debug, Default, Clone, Copy)]
pub struct DiffMutants {
    pub ignore_net_mode_lattice: bool,
    pub ignore_abi_and_limits_widening: bool,
    pub fail_open_on_truncation: bool,
}

pub fn diff_policies(
    base: &CompiledPolicy,
    candidate: &CompiledPolicy,
    kernel_abi: Option<u32>,
) -> PolicyDiffReport {
    diff_policies_inner(base, candidate, kernel_abi, false, false, false)
}

#[cfg(feature = "mutants")]
pub fn diff_policies_with_mutants(
    base: &CompiledPolicy,
    candidate: &CompiledPolicy,
    kernel_abi: Option<u32>,
    mutants: DiffMutants,
) -> PolicyDiffReport {
    diff_policies_inner(
        base,
        candidate,
        kernel_abi,
        mutants.ignore_net_mode_lattice,
        mutants.ignore_abi_and_limits_widening,
        mutants.fail_open_on_truncation,
    )
}

fn net_mode_rank(mode: NetMode) -> u8 {
    match mode {
        NetMode::DenyAllTcp => 0,
        NetMode::AllowlistTcp => 1,
        NetMode::Unrestricted => 2,
    }
}

fn effective_fs_mask(policy: &CompiledPolicy, path: &str, kind: ExplainTargetKind) -> u64 {
    let unhandled = REQUIRED_FS_MASK & !kernel_fs_mask(policy.fs_abi);
    let mut granted = 0u64;
    for r in &policy.fs_rules {
        if is_same_or_ancestor(&r.path, path) {
            granted |= if r.is_safe_char_device {
                r.safe_char_dev_access
            } else {
                match kind {
                    ExplainTargetKind::Directory => r.dir_access,
                    ExplainTargetKind::RegularFile => r.file_access,
                    ExplainTargetKind::SafeCharDevice => r.safe_char_dev_access,
                }
            };
        }
    }
    granted | unhandled
}

fn format_fs_rights(mask: u64) -> String {
    const NAMES: [(u64, &str); 15] = [
        (1 << 0, "execute"),
        (1 << 1, "write_file"),
        (1 << 2, "read_file"),
        (1 << 3, "read_dir"),
        (1 << 4, "remove_dir"),
        (1 << 5, "remove_file"),
        (1 << 6, "make_char"),
        (1 << 7, "make_dir"),
        (1 << 8, "make_reg"),
        (1 << 9, "make_sock"),
        (1 << 10, "make_fifo"),
        (1 << 11, "make_block"),
        (1 << 12, "make_sym"),
        (1 << 13, "refer"),
        (1 << 14, "truncate"),
    ];
    let mut out = Vec::new();
    for (bit, name) in NAMES {
        if (mask & bit) != 0 {
            out.push(name);
        }
    }
    out.join(",")
}

fn diff_policies_inner(
    base: &CompiledPolicy,
    candidate: &CompiledPolicy,
    kernel_abi: Option<u32>,
    ignore_net_mode_lattice: bool,
    ignore_abi_and_limits_widening: bool,
    fail_open_on_truncation: bool,
) -> PolicyDiffReport {
    let mut findings: Vec<DiffFinding> = Vec::new();

    // 1. Network mode lattice & ports.
    let base_net_rank = net_mode_rank(base.net_mode);
    let cand_net_rank = net_mode_rank(candidate.net_mode);
    if !ignore_net_mode_lattice && cand_net_rank != base_net_rank {
        let (dir, sev, verb) = if cand_net_rank > base_net_rank {
            (DiffDirection::Widened, DiffSeverity::Error, "widened")
        } else {
            (DiffDirection::Tightened, DiffSeverity::Note, "tightened")
        };
        findings.push(DiffFinding::new(
            "LLB-DIFF-NET-MODE",
            DiffCategory::Net,
            dir,
            sev,
            "net.mode".into(),
            (
                base.net_mode.as_str().into(),
                candidate.net_mode.as_str().into(),
            ),
            format!(
                "Network mode {verb} from {} to {}",
                base.net_mode.as_str(),
                candidate.net_mode.as_str()
            ),
        ));
    }

    let compare_ports =
        |findings: &mut Vec<DiffFinding>, label: &str, base_ports: &[u16], cand_ports: &[u16]| {
            let bset: BTreeSet<u16> = base_ports.iter().copied().collect();
            let cset: BTreeSet<u16> = cand_ports.iter().copied().collect();
            for &p in cset.difference(&bset) {
                findings.push(DiffFinding::new(
                    "LLB-DIFF-NET-PORT",
                    DiffCategory::Net,
                    DiffDirection::Widened,
                    DiffSeverity::Error,
                    format!("{label}:{p}"),
                    ("absent".into(), format!("{p}")),
                    format!("TCP port {p} added to {label}"),
                ));
            }
            for &p in bset.difference(&cset) {
                findings.push(DiffFinding::new(
                    "LLB-DIFF-NET-PORT",
                    DiffCategory::Net,
                    DiffDirection::Tightened,
                    DiffSeverity::Note,
                    format!("{label}:{p}"),
                    (format!("{p}"), "absent".into()),
                    format!("TCP port {p} removed from {label}"),
                ));
            }
        };

    match (base.net_mode, candidate.net_mode) {
        (NetMode::AllowlistTcp, NetMode::AllowlistTcp)
        | (NetMode::DenyAllTcp, NetMode::AllowlistTcp)
        | (NetMode::AllowlistTcp, NetMode::DenyAllTcp) => {
            compare_ports(
                &mut findings,
                "net.bind_ports",
                &base.bind_ports,
                &candidate.bind_ports,
            );
            compare_ports(
                &mut findings,
                "net.connect_ports",
                &base.connect_ports,
                &candidate.connect_ports,
            );
        }
        _ => {}
    }

    // 2. Scope flags (true -> false widens).
    for (name, bval, cval) in [
        (
            "scope.abstract_unix_socket",
            base.scope.abstract_unix_socket,
            candidate.scope.abstract_unix_socket,
        ),
        ("scope.signal", base.scope.signal, candidate.scope.signal),
    ] {
        if bval != cval {
            if bval && !cval {
                if !ignore_abi_and_limits_widening {
                    findings.push(DiffFinding::new(
                        "LLB-DIFF-SCOPE",
                        DiffCategory::Scope,
                        DiffDirection::Widened,
                        DiffSeverity::Error,
                        name.into(),
                        ("true".into(), "false".into()),
                        format!("{name} relaxed from true to false"),
                    ));
                }
            } else {
                findings.push(DiffFinding::new(
                    "LLB-DIFF-SCOPE",
                    DiffCategory::Scope,
                    DiffDirection::Tightened,
                    DiffSeverity::Note,
                    name.into(),
                    ("false".into(), "true".into()),
                    format!("{name} tightened from false to true"),
                ));
            }
        }
    }

    // 3. ABI semantics: abi_mode, min_abi, fs_abi.
    if base.abi_mode != candidate.abi_mode {
        match (base.abi_mode, candidate.abi_mode) {
            (AbiMode::Strict, AbiMode::BestEffort) => {
                if !ignore_abi_and_limits_widening {
                    findings.push(DiffFinding::new(
                        "LLB-DIFF-ABI-MODE",
                        DiffCategory::Abi,
                        DiffDirection::Widened,
                        DiffSeverity::Error,
                        "abi_mode".into(),
                        ("strict".into(), "best_effort".into()),
                        "abi_mode widened from strict to best_effort".into(),
                    ));
                }
            }
            (AbiMode::BestEffort, AbiMode::Strict) => {
                findings.push(DiffFinding::new(
                    "LLB-DIFF-ABI-MODE",
                    DiffCategory::Abi,
                    DiffDirection::Tightened,
                    DiffSeverity::Note,
                    "abi_mode".into(),
                    ("best_effort".into(), "strict".into()),
                    "abi_mode tightened from best_effort to strict".into(),
                ));
            }
            _ => {}
        }
    }

    let fmt_opt_u32 = |v: Option<u32>| v.map_or_else(|| "null".into(), |n| n.to_string());
    let base_min_floor = base.min_abi.unwrap_or(1);
    let cand_min_floor = candidate.min_abi.unwrap_or(1);
    match cand_min_floor.cmp(&base_min_floor) {
        Ordering::Less => {
            if !ignore_abi_and_limits_widening {
                findings.push(DiffFinding::new(
                    "LLB-DIFF-MIN-ABI",
                    DiffCategory::Abi,
                    DiffDirection::Widened,
                    DiffSeverity::Error,
                    "min_abi".into(),
                    (fmt_opt_u32(base.min_abi), fmt_opt_u32(candidate.min_abi)),
                    format!(
                        "Effective min_abi floor decreased from {base_min_floor} to {cand_min_floor}"
                    ),
                ));
            }
        }
        Ordering::Greater => {
            findings.push(DiffFinding::new(
                "LLB-DIFF-MIN-ABI",
                DiffCategory::Abi,
                DiffDirection::Tightened,
                DiffSeverity::Note,
                "min_abi".into(),
                (fmt_opt_u32(base.min_abi), fmt_opt_u32(candidate.min_abi)),
                format!(
                    "Effective min_abi floor increased from {base_min_floor} to {cand_min_floor}"
                ),
            ));
        }
        Ordering::Equal if base.min_abi != candidate.min_abi => {
            findings.push(DiffFinding::new(
                "LLB-DIFF-MIN-ABI",
                DiffCategory::Abi,
                DiffDirection::Changed,
                DiffSeverity::Note,
                "min_abi".into(),
                (fmt_opt_u32(base.min_abi), fmt_opt_u32(candidate.min_abi)),
                format!(
                    "min_abi representation changed from {} to {} with identical effective floor 1",
                    fmt_opt_u32(base.min_abi),
                    fmt_opt_u32(candidate.min_abi)
                ),
            ));
        }
        Ordering::Equal => {}
    }

    match candidate.fs_abi.cmp(&base.fs_abi) {
        Ordering::Less => {
            if !ignore_abi_and_limits_widening {
                findings.push(DiffFinding::new(
                    "LLB-DIFF-FS-ABI",
                    DiffCategory::Abi,
                    DiffDirection::Widened,
                    DiffSeverity::Error,
                    "fs_abi".into(),
                    (base.fs_abi.to_string(), candidate.fs_abi.to_string()),
                    format!(
                        "fs_abi decreased from {} to {} (drops higher-ABI FS rights from handled_access_fs)",
                        base.fs_abi, candidate.fs_abi
                    ),
                ));
            }
        }
        Ordering::Greater => {
            findings.push(DiffFinding::new(
                "LLB-DIFF-FS-ABI",
                DiffCategory::Abi,
                DiffDirection::Tightened,
                DiffSeverity::Note,
                "fs_abi".into(),
                (base.fs_abi.to_string(), candidate.fs_abi.to_string()),
                format!(
                    "fs_abi increased from {} to {}",
                    base.fs_abi, candidate.fs_abi
                ),
            ));
        }
        Ordering::Equal => {}
    }

    // Optional explicit --kernel-abi negotiation diagnostic (never aborts structural diff).
    let simulated_kernel_abi = kernel_abi.unwrap_or(MAX_SUPPORTED_ABI);
    if let Some(k) = kernel_abi {
        let base_neg = negotiate(base, k);
        let cand_neg = negotiate(candidate, k);
        match (base_neg, cand_neg) {
            (Ok(_), Err(ce)) => {
                findings.push(DiffFinding::new(
                    "LLB-DIFF-ABI-NEGOTIATION",
                    DiffCategory::Abi,
                    DiffDirection::Changed,
                    DiffSeverity::Error,
                    "abi.negotiation".into(),
                    (format!("ok@abi{k}"), format!("err@abi{k}: {ce}")),
                    format!(
                        "Candidate policy fails Landlock negotiation at --kernel-abi {k} where base succeeded: {ce}"
                    ),
                ));
            }
            (Err(be), Err(ce)) => {
                findings.push(DiffFinding::new(
                    "LLB-DIFF-ABI-NEGOTIATION",
                    DiffCategory::Abi,
                    DiffDirection::Changed,
                    DiffSeverity::Warning,
                    "abi.negotiation".into(),
                    (format!("err@abi{k}: {be}"), format!("err@abi{k}: {ce}")),
                    format!(
                        "Both base and candidate fail Landlock negotiation at --kernel-abi {k}"
                    ),
                ));
            }
            (Err(be), Ok(_)) => {
                findings.push(DiffFinding::new(
                    "LLB-DIFF-ABI-NEGOTIATION",
                    DiffCategory::Abi,
                    DiffDirection::Changed,
                    DiffSeverity::Warning,
                    "abi.negotiation".into(),
                    (format!("err@abi{k}: {be}"), format!("ok@abi{k}")),
                    format!(
                        "Base failed Landlock negotiation at --kernel-abi {k} while candidate succeeded"
                    ),
                ));
            }
            (Ok(_), Ok(_)) => {}
        }
    }

    // 4. Environment flags and keys.
    let check_bool_widen = |findings: &mut Vec<DiffFinding>,
                            rule_id: &'static str,
                            cat: DiffCategory,
                            subject: &str,
                            bval: bool,
                            cval: bool,
                            widen_when_true: bool,
                            suppress_widen: bool| {
        if bval == cval {
            return;
        }
        let is_widen = if widen_when_true {
            !bval && cval
        } else {
            bval && !cval
        };
        if is_widen {
            if !suppress_widen {
                findings.push(DiffFinding::new(
                    rule_id,
                    cat,
                    DiffDirection::Widened,
                    DiffSeverity::Error,
                    subject.into(),
                    (bval.to_string(), cval.to_string()),
                    format!("{subject} widened from {bval} to {cval}"),
                ));
            }
        } else {
            findings.push(DiffFinding::new(
                rule_id,
                cat,
                DiffDirection::Tightened,
                DiffSeverity::Note,
                subject.into(),
                (bval.to_string(), cval.to_string()),
                format!("{subject} tightened from {bval} to {cval}"),
            ));
        }
    };

    check_bool_widen(
        &mut findings,
        "LLB-DIFF-ENV-FLAG",
        DiffCategory::Env,
        "exec.clear_env",
        base.exec.clear_env,
        candidate.exec.clear_env,
        false,
        ignore_abi_and_limits_widening,
    );
    check_bool_widen(
        &mut findings,
        "LLB-DIFF-ENV-FLAG",
        DiffCategory::Env,
        "exec.allow_ld_env",
        base.exec.allow_ld_env,
        candidate.exec.allow_ld_env,
        true,
        ignore_abi_and_limits_widening,
    );
    check_bool_widen(
        &mut findings,
        "LLB-DIFF-ENV-FLAG",
        DiffCategory::Env,
        "exec.allow_ipc_env",
        base.exec.allow_ipc_env,
        candidate.exec.allow_ipc_env,
        true,
        ignore_abi_and_limits_widening,
    );

    let env_keys: BTreeSet<&str> = base
        .exec
        .env
        .keys()
        .chain(candidate.exec.env.keys())
        .map(String::as_str)
        .collect();
    for k in env_keys {
        match (base.exec.env.get(k), candidate.exec.env.get(k)) {
            (None, Some(cv)) => {
                findings.push(DiffFinding::new(
                    "LLB-DIFF-ENV-VAR",
                    DiffCategory::Env,
                    DiffDirection::Widened,
                    DiffSeverity::Error,
                    format!("exec.env.{k}"),
                    ("absent".into(), cv.clone()),
                    format!("Environment variable {k} added to exec.env"),
                ));
            }
            (Some(bv), None) => {
                findings.push(DiffFinding::new(
                    "LLB-DIFF-ENV-VAR",
                    DiffCategory::Env,
                    DiffDirection::Tightened,
                    DiffSeverity::Note,
                    format!("exec.env.{k}"),
                    (bv.clone(), "absent".into()),
                    format!("Environment variable {k} removed from exec.env"),
                ));
            }
            (Some(bv), Some(cv)) if bv != cv => {
                findings.push(DiffFinding::new(
                    "LLB-DIFF-ENV-VAR",
                    DiffCategory::Env,
                    DiffDirection::Changed,
                    DiffSeverity::Warning,
                    format!("exec.env.{k}"),
                    (bv.clone(), cv.clone()),
                    format!("Environment variable {k} value changed"),
                ));
            }
            _ => {}
        }
    }

    // 5. All 11 LimitsSpec fields.
    let bl = &base.limits;
    let cl = &candidate.limits;
    let num_limits: [(&str, u64, u64); 8] = [
        ("limits.timeout_ms", bl.timeout_ms, cl.timeout_ms),
        ("limits.kill_grace_ms", bl.kill_grace_ms, cl.kill_grace_ms),
        (
            "limits.max_stdout_bytes",
            bl.max_stdout_bytes as u64,
            cl.max_stdout_bytes as u64,
        ),
        (
            "limits.max_stderr_bytes",
            bl.max_stderr_bytes as u64,
            cl.max_stderr_bytes as u64,
        ),
        (
            "limits.rlimit_as_bytes",
            bl.rlimit_as_bytes,
            cl.rlimit_as_bytes,
        ),
        (
            "limits.rlimit_cpu_secs",
            bl.rlimit_cpu_secs,
            cl.rlimit_cpu_secs,
        ),
        (
            "limits.rlimit_fsize_bytes",
            bl.rlimit_fsize_bytes,
            cl.rlimit_fsize_bytes,
        ),
        ("limits.rlimit_nofile", bl.rlimit_nofile, cl.rlimit_nofile),
    ];
    for (name, bv, cv) in num_limits {
        match cv.cmp(&bv) {
            Ordering::Greater => {
                if !ignore_abi_and_limits_widening {
                    findings.push(DiffFinding::new(
                        "LLB-DIFF-LIMIT",
                        DiffCategory::Limits,
                        DiffDirection::Widened,
                        DiffSeverity::Error,
                        name.into(),
                        (bv.to_string(), cv.to_string()),
                        format!("{name} increased from {bv} to {cv}"),
                    ));
                }
            }
            Ordering::Less => {
                findings.push(DiffFinding::new(
                    "LLB-DIFF-LIMIT",
                    DiffCategory::Limits,
                    DiffDirection::Tightened,
                    DiffSeverity::Note,
                    name.into(),
                    (bv.to_string(), cv.to_string()),
                    format!("{name} decreased from {bv} to {cv}"),
                ));
            }
            Ordering::Equal => {}
        }
    }

    check_bool_widen(
        &mut findings,
        "LLB-DIFF-LIMIT-BOOL",
        DiffCategory::Limits,
        "limits.isolate_pgid",
        bl.isolate_pgid,
        cl.isolate_pgid,
        false,
        ignore_abi_and_limits_widening,
    );
    check_bool_widen(
        &mut findings,
        "LLB-DIFF-LIMIT-BOOL",
        DiffCategory::Limits,
        "limits.disable_core_dumps",
        bl.disable_core_dumps,
        cl.disable_core_dumps,
        false,
        ignore_abi_and_limits_widening,
    );
    check_bool_widen(
        &mut findings,
        "LLB-DIFF-LIMIT-BOOL",
        DiffCategory::Limits,
        "limits.allow_clone3_enosys_fallback",
        bl.allow_clone3_enosys_fallback,
        cl.allow_clone3_enosys_fallback,
        true,
        ignore_abi_and_limits_widening,
    );

    // 6. Filesystem union-path effective access across Directory, RegularFile, SafeCharDevice.
    let fs_paths: BTreeSet<&str> = base
        .fs_rules
        .iter()
        .chain(candidate.fs_rules.iter())
        .map(|r| r.path.as_str())
        .collect();
    for path in fs_paths {
        let kinds: &[ExplainTargetKind] = if is_safe_char_device_path(path) {
            &[ExplainTargetKind::SafeCharDevice]
        } else {
            &[ExplainTargetKind::Directory, ExplainTargetKind::RegularFile]
        };
        for &kind in kinds {
            let eff_b = effective_fs_mask(base, path, kind);
            let eff_c = effective_fs_mask(candidate, path, kind);
            let gained = eff_c & !eff_b;
            let removed = eff_b & !eff_c;
            if gained != 0 {
                findings.push(DiffFinding::new(
                    "LLB-DIFF-FS-ACCESS",
                    DiffCategory::Fs,
                    DiffDirection::Widened,
                    DiffSeverity::Error,
                    format!("{path} ({})", kind.as_str()),
                    (format!("0x{eff_b:04X}"), format!("0x{eff_c:04X}")),
                    format!(
                        "Effective {} access at {path} gained rights 0x{gained:04X} ({})",
                        kind.as_str(),
                        format_fs_rights(gained)
                    ),
                ));
            }
            if removed != 0 {
                findings.push(DiffFinding::new(
                    "LLB-DIFF-FS-ACCESS",
                    DiffCategory::Fs,
                    DiffDirection::Tightened,
                    DiffSeverity::Note,
                    format!("{path} ({})", kind.as_str()),
                    (format!("0x{eff_b:04X}"), format!("0x{eff_c:04X}")),
                    format!(
                        "Effective {} access at {path} removed rights 0x{removed:04X} ({})",
                        kind.as_str(),
                        format_fs_rights(removed)
                    ),
                ));
            }
        }
    }

    // 7. Executable target drift (always reported as Changed / Warning).
    if base.exec.path != candidate.exec.path {
        findings.push(DiffFinding::new(
            "LLB-DIFF-EXEC-CHANGED",
            DiffCategory::Exec,
            DiffDirection::Changed,
            DiffSeverity::Warning,
            "exec.path".into(),
            (base.exec.path.clone(), candidate.exec.path.clone()),
            format!(
                "exec.path changed from {} to {}",
                base.exec.path, candidate.exec.path
            ),
        ));
    }
    if base.exec.argv != candidate.exec.argv {
        let b_argv = base.exec.argv.join(" ");
        let c_argv = candidate.exec.argv.join(" ");
        findings.push(DiffFinding::new(
            "LLB-DIFF-EXEC-CHANGED",
            DiffCategory::Exec,
            DiffDirection::Changed,
            DiffSeverity::Warning,
            "exec.argv".into(),
            (b_argv.clone(), c_argv.clone()),
            format!("exec.argv changed from [{b_argv}] to [{c_argv}]"),
        ));
    }
    if base.exec.cwd != candidate.exec.cwd {
        findings.push(DiffFinding::new(
            "LLB-DIFF-EXEC-CHANGED",
            DiffCategory::Exec,
            DiffDirection::Changed,
            DiffSeverity::Warning,
            "exec.cwd".into(),
            (base.exec.cwd.clone(), candidate.exec.cwd.clone()),
            format!(
                "exec.cwd changed from {} to {}",
                base.exec.cwd, candidate.exec.cwd
            ),
        ));
    }

    // Deterministic sort keeping Widened findings first.
    findings.sort_by(|a, b| {
        a.direction
            .sort_rank()
            .cmp(&b.direction.sort_rank())
            .then_with(|| a.category.cmp(&b.category))
            .then_with(|| a.subject.cmp(&b.subject))
            .then_with(|| a.rule_id.cmp(b.rule_id))
    });

    if fail_open_on_truncation && findings.len() > MAX_DIFF_FINDINGS {
        findings.truncate(MAX_DIFF_FINDINGS);
        let widened_count = findings
            .iter()
            .filter(|f| f.direction == DiffDirection::Widened)
            .count();
        let tightened_count = findings
            .iter()
            .filter(|f| f.direction == DiffDirection::Tightened)
            .count();
        let changed_count = findings
            .iter()
            .filter(|f| f.direction == DiffDirection::Changed)
            .count();
        return PolicyDiffReport {
            simulated_kernel_abi,
            total_findings: findings.len(),
            findings,
            widened_count,
            tightened_count,
            changed_count,
            truncated: false,
            omitted_findings: 0,
        };
    }

    // Compute exact full counts BEFORE truncating at MAX_DIFF_FINDINGS (fail-closed).
    let total_findings = findings.len();
    let widened_count = findings
        .iter()
        .filter(|f| f.direction == DiffDirection::Widened)
        .count();
    let tightened_count = findings
        .iter()
        .filter(|f| f.direction == DiffDirection::Tightened)
        .count();
    let changed_count = findings
        .iter()
        .filter(|f| f.direction == DiffDirection::Changed)
        .count();

    let (truncated, omitted_findings) = if total_findings > MAX_DIFF_FINDINGS {
        findings.truncate(MAX_DIFF_FINDINGS);
        (true, total_findings - MAX_DIFF_FINDINGS)
    } else {
        (false, 0)
    };

    PolicyDiffReport {
        simulated_kernel_abi,
        findings,
        total_findings,
        widened_count,
        tightened_count,
        changed_count,
        truncated,
        omitted_findings,
    }
}
