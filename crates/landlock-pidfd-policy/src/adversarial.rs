use std::collections::{BTreeMap, BTreeSet};

use crate::abi;
use crate::explain::{explain_access, ExplainFsRight, ExplainQuery, ExplainTargetKind};
use crate::json::{parse_json, to_canonical_json, JsonValue, ParseError};
use crate::oracle::{decide, evaluate_plan, FsRight, NetRight, OracleVerdict, ProbeOp, ScopeRight};
use crate::policy::{
    compile, AbiMode, AccessPreset, ExecSpec, FsRuleSpec, LimitsSpec, NetMode, NetSpec,
    PolicyError, PolicySpec, ScopeSpec, DANGEROUS_IPC_ENV, DANGEROUS_LD_EXACT,
};

pub const MAX_FUZZ_CASES: usize = 2_000;
pub const MAX_FUZZ_INPUT_BYTES: usize = 70_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FuzzReport {
    pub seed: u64,
    pub cases_executed: usize,
    pub parse_rejected: usize,
    pub compile_rejected: usize,
    pub compiled_ok: usize,
    pub oracle_checks: usize,
    pub failures: Vec<String>,
}

impl FuzzReport {
    pub fn ok(&self) -> bool {
        self.failures.is_empty()
    }

    pub fn to_json_value(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "seed".into(),
            JsonValue::Str(format!("0x{:016x}", self.seed)),
        );
        m.insert(
            "cases_executed".into(),
            JsonValue::Int(self.cases_executed as i64),
        );
        m.insert(
            "parse_rejected".into(),
            JsonValue::Int(self.parse_rejected as i64),
        );
        m.insert(
            "compile_rejected".into(),
            JsonValue::Int(self.compile_rejected as i64),
        );
        m.insert(
            "compiled_ok".into(),
            JsonValue::Int(self.compiled_ok as i64),
        );
        m.insert(
            "oracle_checks".into(),
            JsonValue::Int(self.oracle_checks as i64),
        );
        m.insert("ok".into(), JsonValue::Bool(self.ok()));
        m.insert(
            "failures".into(),
            JsonValue::Array(
                self.failures
                    .iter()
                    .map(|f| JsonValue::Str(f.clone()))
                    .collect(),
            ),
        );
        JsonValue::Object(m)
    }

    pub fn to_canonical_json(&self) -> String {
        to_canonical_json(&self.to_json_value())
    }
}

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(if seed == 0 {
            0x9E37_79B9_7F4A_7C15
        } else {
            seed
        })
    }

    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn pick(&mut self, n: usize) -> usize {
        (self.next() as usize) % n
    }
}

fn minimal_valid_spec() -> PolicySpec {
    PolicySpec {
        schema_version: 1,
        abi_mode: AbiMode::Strict,
        fs_abi: 3,
        min_abi: None,
        scope: ScopeSpec::default(),
        exec: ExecSpec {
            path: "/usr/bin/env".into(),
            argv: vec!["env".into()],
            cwd: "/srv/jail/work".into(),
            clear_env: true,
            allow_ld_env: false,
            allow_ipc_env: false,
            env: BTreeMap::from([("LC_ALL".into(), "C".into())]),
        },
        fs_rules: vec![
            FsRuleSpec {
                path: "/usr".into(),
                access: AccessPreset::Rx,
            },
            FsRuleSpec {
                path: "/srv/jail/work".into(),
                access: AccessPreset::Rw,
            },
        ],
        net: NetSpec {
            mode: NetMode::DenyAllTcp,
            bind_ports: vec![],
            connect_ports: vec![],
        },
        limits: LimitsSpec::default(),
    }
}

fn verify_compiled_consistency(spec: &PolicySpec, report: &mut FuzzReport, case_label: &str) {
    let compiled = match compile(spec) {
        Ok(c) => c,
        Err(_) => {
            report.compile_rejected += 1;
            let ov = decide(
                spec,
                6,
                &ProbeOp::Fs {
                    path: "/srv/jail/work".into(),
                    is_dir: true,
                    right: FsRight::ReadFile,
                },
            );
            report.oracle_checks += 1;
            if ov != OracleVerdict::CompileRejected {
                report.failures.push(format!(
                    "{case_label}: compile rejected spec but oracle returned {ov:?}"
                ));
            }
            return;
        }
    };
    report.compiled_ok += 1;

    // Normalizer idempotency check.
    let canon1 = compiled.to_canonical_json();
    match PolicySpec::from_json_str(&canon1).map(|p| compile(&p)) {
        Ok(Ok(recomp)) => {
            if recomp.to_canonical_json() != canon1 {
                report
                    .failures
                    .push(format!("{case_label}: canonical normalizer not idempotent"));
            }
        }
        other => {
            report.failures.push(format!(
                "{case_label}: canonical JSON failed re-parse/re-compile: {other:?}"
            ));
        }
    }

    let probes: [(ProbeOp, ExplainQuery); 4] = [
        (
            ProbeOp::Fs {
                path: "/srv/jail/work/item".into(),
                is_dir: false,
                right: FsRight::WriteFile,
            },
            ExplainQuery::Fs {
                path: "/srv/jail/work/item".into(),
                kind: ExplainTargetKind::RegularFile,
                right: ExplainFsRight::WriteFile,
            },
        ),
        (
            ProbeOp::Fs {
                path: "/etc/shadow".into(),
                is_dir: false,
                right: FsRight::Truncate,
            },
            ExplainQuery::Fs {
                path: "/etc/shadow".into(),
                kind: ExplainTargetKind::RegularFile,
                right: ExplainFsRight::Truncate,
            },
        ),
        (
            ProbeOp::Tcp {
                port: 8080,
                right: NetRight::BindTcp,
            },
            ExplainQuery::TcpBind { port: 8080 },
        ),
        (
            ProbeOp::Scope {
                right: ScopeRight::Signal,
            },
            ExplainQuery::Scope {
                right: ScopeRight::Signal,
            },
        ),
    ];

    for k in [0u32, 1, 3, 4, 6] {
        match abi::negotiate(&compiled, k) {
            Err(_) => {
                for (probe, _) in &probes {
                    let ov = decide(spec, k, probe);
                    report.oracle_checks += 1;
                    if ov != OracleVerdict::RefusedAbi {
                        report.failures.push(format!(
                            "{case_label}: negotiate refused abi={k} but oracle={ov:?}"
                        ));
                    }
                }
            }
            Ok(plan) => {
                for (probe, query) in &probes {
                    let ov = decide(spec, k, probe);
                    let ev = evaluate_plan(&plan, probe);
                    let exp = explain_access(&compiled, &plan, query);
                    report.oracle_checks += 1;
                    if ev != ov {
                        report.failures.push(format!(
                            "{case_label}: evaluate_plan != oracle at abi={k}: {ev:?} vs {ov:?}"
                        ));
                    }
                    match (exp, ov) {
                        (Ok(e), OracleVerdict::Deny { errno, downgrades }) => {
                            let dg: BTreeSet<&'static str> = e.downgrades.iter().copied().collect();
                            if e.verdict != (crate::explain::ExplainVerdict::Deny { errno })
                                || dg != downgrades
                            {
                                report.failures.push(format!(
                                    "{case_label}: explain deny diverged at abi={k}"
                                ));
                            }
                        }
                        (Ok(e), OracleVerdict::Allow { downgrades }) => {
                            let dg: BTreeSet<&'static str> = e.downgrades.iter().copied().collect();
                            if !e.verdict.is_allowed() || dg != downgrades {
                                report.failures.push(format!(
                                    "{case_label}: explain allow diverged at abi={k}"
                                ));
                            }
                        }
                        (other_exp, other_ov) => {
                            report.failures.push(format!(
                                "{case_label}: explain error {other_exp:?} vs oracle {other_ov:?}"
                            ));
                        }
                    }
                }
            }
        }
    }
}

/// Runs a deterministic bounded adversarial fuzz corpus against JSON parsing, policy compilation,
/// ABI negotiation, lexical `explain`, and the set-theoretic reference oracle.
pub fn run_policy_fuzz_corpus(seed: u64, requested_cases: usize) -> FuzzReport {
    let target_cases = requested_cases.min(MAX_FUZZ_CASES);
    let mut report = FuzzReport {
        seed,
        cases_executed: 0,
        parse_rejected: 0,
        compile_rejected: 0,
        compiled_ok: 0,
        oracle_checks: 0,
        failures: Vec::new(),
    };

    // Phase 1: Deterministic adversarial vectors (oversize, bombs, surrogates, dup keys,
    // path traversal, /dev smuggling, LD_* & IPC env smuggling with cross-opt-in isolation).
    let oversize = format!("{{\"pad\":\"{}\"}}", "A".repeat(MAX_FUZZ_INPUT_BYTES));
    match parse_json(&oversize) {
        Err(ParseError::InputTooLarge { .. }) => report.parse_rejected += 1,
        other => report.failures.push(format!(
            "oversize probe not rejected as InputTooLarge: {other:?}"
        )),
    }
    report.cases_executed += 1;

    let raw_malformed = [
        "[[[[[[[[[1]]]]]]]]]",
        "{\"a\":1,\"a\":2}",
        "{\"a\":\"\u{0001}\"}",
        "{\"a\":\"\\uD800\"}",
        "{\"a\":\"\\uDC00\"}",
        "{\"a\":\"\\uD800\\u0041\"}",
        "{\"a\":1.5}",
        "{\"a\":1e3}",
        "{} trailing",
        "{\"schema_version\":1,\"unknown_field\":true}",
    ];
    for (idx, bad) in raw_malformed.iter().enumerate() {
        if report.cases_executed >= target_cases {
            return report;
        }
        report.cases_executed += 1;
        match PolicySpec::from_json_str(bad) {
            Err(_) => report.parse_rejected += 1,
            Ok(_) => report
                .failures
                .push(format!("malformed vector {idx} unexpectedly parsed")),
        }
    }

    // Token bomb (> 4096 tokens).
    if report.cases_executed < target_cases {
        let mut token_bomb = String::from("[");
        for i in 0..4_200usize {
            if i > 0 {
                token_bomb.push(',');
            }
            token_bomb.push('1');
        }
        token_bomb.push(']');
        report.cases_executed += 1;
        match parse_json(&token_bomb) {
            Err(ParseError::TooManyTokens { .. }) => report.parse_rejected += 1,
            other => report.failures.push(format!(
                "token bomb not rejected as TooManyTokens: {other:?}"
            )),
        }
    }

    // Path traversal & /dev smuggling vectors.
    let hostile_paths = [
        "/",
        "relative/path",
        "/srv//jail",
        "/srv/jail/",
        "/srv/jail/../etc/shadow",
        "/srv/jail/./work",
        "/srv/jail\0evil",
        "/dev",
        "/dev/sda",
        "/dev/kmem",
        "/dev/tty",
        "/dev/null/sub",
    ];
    for hp in hostile_paths {
        if report.cases_executed >= target_cases {
            return report;
        }
        report.cases_executed += 1;
        let mut spec = minimal_valid_spec();
        spec.fs_rules.push(FsRuleSpec {
            path: hp.into(),
            access: AccessPreset::Ro,
        });
        if compile(&spec).is_ok() {
            report
                .failures
                .push(format!("hostile path unexpectedly compiled: {hp:?}"));
        } else {
            report.compile_rejected += 1;
        }
    }

    // LD_* + all 11 IPC env smuggling & cross-opt-in isolation checks.
    for key in DANGEROUS_IPC_ENV {
        if report.cases_executed >= target_cases {
            return report;
        }
        report.cases_executed += 1;
        let mut spec = minimal_valid_spec();
        spec.exec.allow_ld_env = true; // Cross-opt-in MUST NOT permit IPC keys!
        spec.exec.allow_ipc_env = false;
        spec.exec.env.insert(key.into(), "smuggled".into());
        match compile(&spec) {
            Err(PolicyError::DangerousEnvKey(k)) if k == key => report.compile_rejected += 1,
            other => report.failures.push(format!(
                "IPC env smuggling key {key} bypassed cross-opt-in isolation: {other:?}"
            )),
        }
    }

    let ld_keys: Vec<&str> = ["LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT"]
        .into_iter()
        .chain(DANGEROUS_LD_EXACT)
        .collect();
    for key in ld_keys {
        if report.cases_executed >= target_cases {
            return report;
        }
        report.cases_executed += 1;
        let mut spec = minimal_valid_spec();
        spec.exec.allow_ld_env = false;
        spec.exec.allow_ipc_env = true; // Cross-opt-in MUST NOT permit LD_* keys!
        spec.exec.env.insert(key.into(), "smuggled".into());
        match compile(&spec) {
            Err(PolicyError::DangerousEnvKey(k)) if k == key => report.compile_rejected += 1,
            other => report.failures.push(format!(
                "LD env smuggling key {key} bypassed cross-opt-in isolation: {other:?}"
            )),
        }
    }

    // Phase 2: Deterministic seeded fuzz mutations up to target_cases.
    let mut rng = Rng::new(seed);
    let presets = [
        AccessPreset::Ro,
        AccessPreset::Rx,
        AccessPreset::Rw,
        AccessPreset::Rwx,
    ];
    let candidate_paths = [
        "/opt/app",
        "/srv/jail/work/sub",
        "/dev/null",
        "/dev/urandom",
        "/dev/mem",
        "/tmp/../etc",
        "/var/data",
    ];
    while report.cases_executed < target_cases {
        let idx = report.cases_executed;
        report.cases_executed += 1;
        let mut spec = minimal_valid_spec();
        spec.abi_mode = if rng.pick(2) == 0 {
            AbiMode::Strict
        } else {
            AbiMode::BestEffort
        };
        spec.fs_abi = (rng.pick(4)) as u32; // includes invalid 0 occasionally
        spec.min_abi = match rng.pick(5) {
            0 => None,
            1 => Some(1),
            2 => Some(3),
            3 => Some(6),
            _ => Some(7), // invalid > 6
        };
        spec.scope = ScopeSpec {
            abstract_unix_socket: rng.pick(2) == 0,
            signal: rng.pick(2) == 0,
        };
        spec.net = match rng.pick(4) {
            0 => NetSpec {
                mode: NetMode::Unrestricted,
                bind_ports: vec![],
                connect_ports: vec![],
            },
            1 => NetSpec {
                mode: NetMode::DenyAllTcp,
                bind_ports: if rng.pick(5) == 0 { vec![80] } else { vec![] },
                connect_ports: vec![],
            },
            2 => NetSpec {
                mode: NetMode::AllowlistTcp,
                bind_ports: vec![8080, if rng.pick(6) == 0 { 0 } else { 9090 }],
                connect_ports: vec![443, 8080],
            },
            _ => NetSpec {
                mode: NetMode::AllowlistTcp,
                bind_ports: vec![8080, 8080], // duplicate port
                connect_ports: vec![],
            },
        };
        if rng.pick(3) == 0 {
            let p = candidate_paths[rng.pick(candidate_paths.len())];
            spec.fs_rules.push(FsRuleSpec {
                path: p.into(),
                access: presets[rng.pick(presets.len())],
            });
        }
        if rng.pick(8) == 0 {
            spec.limits.timeout_ms = 0; // out of range
        } else if rng.pick(8) == 0 {
            spec.limits.kill_grace_ms = spec.limits.timeout_ms + 1;
        }
        if rng.pick(10) == 0 {
            spec.exec.clear_env = false;
        }

        // Round-trip through canonical JSON serializer & parser to exercise full JSON pipeline.
        let json_txt = to_canonical_json(&spec.to_json_value());
        match PolicySpec::from_json_str(&json_txt) {
            Err(_) => report.parse_rejected += 1,
            Ok(parsed_spec) => {
                verify_compiled_consistency(&parsed_spec, &mut report, &format!("fuzz_case_{idx}"));
            }
        }
    }

    report
}
