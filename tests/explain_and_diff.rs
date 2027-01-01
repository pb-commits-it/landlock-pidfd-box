#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use landlock_pidfd_policy::{
    abi, decide, diff_policies, encode_sarif_uri_reference, escape_sarif_message_text,
    evaluate_plan, explain_access, is_hazardous_codepoint, parse_json, parse_json_with_limits,
    policy, render_diff_sarif, sha256_hex, to_canonical_json, AbiMode, AccessPreset, DiffCategory,
    DiffDirection, DiffSeverity, ExecSpec, ExplainError, ExplainFsRight, ExplainQuery,
    ExplainTargetKind, ExplainVerdict, FsRight, FsRuleSpec, JsonValue, LimitsSpec, NetMode,
    NetRight, NetSpec, OracleVerdict, PolicySpec, ProbeOp, ScopeRight, ScopeSpec,
    MAX_DIFF_FINDINGS, SARIF_SCHEMA_URI, SARIF_VERSION,
};

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct ScratchDir {
    path: PathBuf,
}

impl ScratchDir {
    fn new(tag: &str) -> Self {
        let base = std::env::var_os("CARGO_TARGET_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target"))
            .join("ed");
        fs::create_dir_all(&base).unwrap();
        let id = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = base.join(format!("{tag}_{}_{id}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        Self { path: dir }
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn box_bin() -> &'static str {
    env!("CARGO_BIN_EXE_landlock-pidfd-box")
}

fn base_spec() -> PolicySpec {
    PolicySpec {
        schema_version: 1,
        abi_mode: AbiMode::Strict,
        fs_abi: 3,
        min_abi: Some(4),
        scope: ScopeSpec {
            abstract_unix_socket: true,
            signal: true,
        },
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
            mode: NetMode::AllowlistTcp,
            bind_ports: vec![8080],
            connect_ports: vec![443],
        },
        limits: LimitsSpec::default(),
    }
}

fn pct_encode_bytes(bytes: &[u8]) -> String {
    let mut out = String::new();
    for &b in bytes {
        let _ = write!(out, "%{b:02X}");
    }
    out
}

#[test]
fn sha256_matches_nist_fips_180_4_vectors() {
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
    let million_a = vec![b'a'; 1_000_000];
    assert_eq!(
        sha256_hex(&million_a),
        "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
    );
}

#[test]
fn canonical_normalizer_is_permutation_invariant_and_idempotent() {
    let mut spec_a = base_spec();
    spec_a.fs_rules = vec![
        FsRuleSpec {
            path: "/srv/jail/work".into(),
            access: AccessPreset::Rw,
        },
        FsRuleSpec {
            path: "/dev/null".into(),
            access: AccessPreset::Rw,
        },
        FsRuleSpec {
            path: "/usr".into(),
            access: AccessPreset::Rx,
        },
    ];
    spec_a.net.bind_ports = vec![9000, 8080, 8443];
    spec_a.net.connect_ports = vec![5432, 443];

    let mut spec_b = spec_a.clone();
    spec_b.fs_rules.reverse();
    spec_b.net.bind_ports.reverse();
    spec_b.net.connect_ports.reverse();

    let comp_a = policy::compile(&spec_a).unwrap();
    let comp_b = policy::compile(&spec_b).unwrap();
    assert_eq!(comp_a.to_canonical_json(), comp_b.to_canonical_json());
    assert_eq!(spec_a.normalize().unwrap(), spec_b.normalize().unwrap());

    // Idempotency: parsing canonical output and re-normalizing produces byte-identical JSON.
    let reparsed = PolicySpec::from_json_str(&comp_a.to_canonical_json()).unwrap();
    let recompiled = policy::compile(&reparsed).unwrap();
    assert_eq!(recompiled.to_canonical_json(), comp_a.to_canonical_json());
    assert_eq!(recompiled.fs_rules[0].path, "/usr");
    assert_eq!(recompiled.fs_rules[1].path, "/dev/null");
    assert_eq!(recompiled.fs_rules[2].path, "/srv/jail/work");
    assert_eq!(recompiled.bind_ports, vec![8080, 8443, 9000]);
    assert_eq!(recompiled.connect_ports, vec![443, 5432]);
}

#[test]
fn explain_disambiguates_all_six_verdict_variants_and_rejects_non_canonical() {
    let mut s = base_spec();
    s.abi_mode = AbiMode::BestEffort;
    s.min_abi = Some(1);
    s.fs_abi = 1;
    let c_fs1 = policy::compile(&s).unwrap();
    let p_k6_fs1 = abi::negotiate(&c_fs1, 6).unwrap();

    // 1. AllowUnhandledByPolicyFsAbi: kernel is ABI 6, policy fs_abi=1 drops Truncate.
    let exp_pol_fs = explain_access(
        &c_fs1,
        &p_k6_fs1,
        &ExplainQuery::Fs {
            path: "/etc/passwd".into(),
            kind: ExplainTargetKind::RegularFile,
            right: ExplainFsRight::Truncate,
        },
    )
    .unwrap();
    assert_eq!(exp_pol_fs.evaluation_mode, "lexical");
    assert_eq!(
        exp_pol_fs.verdict,
        ExplainVerdict::AllowUnhandledByPolicyFsAbi {
            policy_fs_abi: 1,
            required_fs_abi: 3,
        }
    );

    // 2. AllowUnhandledByKernelAbi: kernel ABI 2 lacks Truncate (requires 3) & TCP (requires 4).
    let mut s_fs3 = base_spec();
    s_fs3.abi_mode = AbiMode::BestEffort;
    s_fs3.min_abi = Some(1);
    let c_fs3 = policy::compile(&s_fs3).unwrap();
    let p_k2 = abi::negotiate(&c_fs3, 2).unwrap();
    let exp_kern_fs = explain_access(
        &c_fs3,
        &p_k2,
        &ExplainQuery::Fs {
            path: "/etc/passwd".into(),
            kind: ExplainTargetKind::RegularFile,
            right: ExplainFsRight::Truncate,
        },
    )
    .unwrap();
    assert_eq!(
        exp_kern_fs.verdict,
        ExplainVerdict::AllowUnhandledByKernelAbi {
            required_abi: 3,
            detected_abi: 2,
        }
    );
    let exp_kern_tcp =
        explain_access(&c_fs3, &p_k2, &ExplainQuery::TcpBind { port: 9999 }).unwrap();
    assert_eq!(
        exp_kern_tcp.verdict,
        ExplainVerdict::AllowUnhandledByKernelAbi {
            required_abi: 4,
            detected_abi: 2,
        }
    );
    assert!(exp_kern_tcp.notes.iter().any(|n| n.contains("MPTCP")));

    // 3. AllowUnhandledByEngine: IoctlDev (ABI v5, 0x8000) never handled by engine.
    let p_k6 = abi::negotiate(&c_fs3, 6).unwrap();
    let exp_ioctl = explain_access(
        &c_fs3,
        &p_k6,
        &ExplainQuery::Fs {
            path: "/dev/null".into(),
            kind: ExplainTargetKind::SafeCharDevice,
            right: ExplainFsRight::IoctlDev,
        },
    )
    .unwrap();
    assert_eq!(
        exp_ioctl.verdict,
        ExplainVerdict::AllowUnhandledByEngine {
            feature: "LANDLOCK_ACCESS_FS_IOCTL_DEV",
        }
    );

    // 4. AllowUnscoped: unrestricted net and scope.signal == false.
    let mut s_unscoped = base_spec();
    s_unscoped.net = NetSpec {
        mode: NetMode::Unrestricted,
        bind_ports: vec![],
        connect_ports: vec![],
    };
    s_unscoped.scope.signal = false;
    let c_unscoped = policy::compile(&s_unscoped).unwrap();
    let p_unscoped = abi::negotiate(&c_unscoped, 6).unwrap();
    assert!(matches!(
        explain_access(
            &c_unscoped,
            &p_unscoped,
            &ExplainQuery::TcpConnect { port: 80 }
        )
        .unwrap()
        .verdict,
        ExplainVerdict::AllowUnscoped { .. }
    ));
    assert!(matches!(
        explain_access(
            &c_unscoped,
            &p_unscoped,
            &ExplainQuery::Scope {
                right: ScopeRight::Signal
            }
        )
        .unwrap()
        .verdict,
        ExplainVerdict::AllowUnscoped { .. }
    ));

    // 5. Allow and 6. Deny { errno }.
    let exp_allow = explain_access(
        &c_fs3,
        &p_k6,
        &ExplainQuery::Fs {
            path: "/srv/jail/work/file.txt".into(),
            kind: ExplainTargetKind::RegularFile,
            right: ExplainFsRight::WriteFile,
        },
    )
    .unwrap();
    assert_eq!(exp_allow.verdict, ExplainVerdict::Allow);
    assert_eq!(exp_allow.matched_rules.len(), 1);
    assert!(exp_allow.matched_rules[0].grants_requested_right);

    let exp_deny_fs = explain_access(
        &c_fs3,
        &p_k6,
        &ExplainQuery::Fs {
            path: "/srv/jail/work/file.txt".into(),
            kind: ExplainTargetKind::RegularFile,
            right: ExplainFsRight::Execute,
        },
    )
    .unwrap();
    assert_eq!(exp_deny_fs.verdict, ExplainVerdict::Deny { errno: 13 });

    let exp_deny_scope = explain_access(
        &c_fs3,
        &p_k6,
        &ExplainQuery::Scope {
            right: ScopeRight::Signal,
        },
    )
    .unwrap();
    assert_eq!(exp_deny_scope.verdict, ExplainVerdict::Deny { errno: 1 });

    // Non-canonical paths and port 0 rejected.
    for bad_path in ["/", "relative/path", "/tmp//a", "/tmp/../etc", "/tmp/a/"] {
        assert!(matches!(
            explain_access(
                &c_fs3,
                &p_k6,
                &ExplainQuery::Fs {
                    path: bad_path.into(),
                    kind: ExplainTargetKind::RegularFile,
                    right: ExplainFsRight::ReadFile,
                }
            ),
            Err(ExplainError::NonCanonicalPath(_))
        ));
    }
    assert_eq!(
        explain_access(&c_fs3, &p_k6, &ExplainQuery::TcpBind { port: 0 }),
        Err(ExplainError::InvalidPort(0))
    );
}

#[test]
fn explain_10000_case_seeded_differential_matches_oracle_and_evaluate_plan() {
    struct XorShift64(u64);
    impl XorShift64 {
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

    let mut rng = XorShift64(0x9E37_79B9_7F4A_7C15);
    let paths = [
        "/usr",
        "/usr/bin",
        "/srv/jail",
        "/srv/jail/work",
        "/srv/jail/work/sub",
        "/etc/secret",
        "/dev/null",
        "/dev/zero",
    ];
    let presets = [
        AccessPreset::Ro,
        AccessPreset::Rx,
        AccessPreset::Rw,
        AccessPreset::Rwx,
    ];
    let fs_rights = [
        FsRight::Execute,
        FsRight::WriteFile,
        FsRight::ReadFile,
        FsRight::ReadDir,
        FsRight::RemoveDir,
        FsRight::RemoveFile,
        FsRight::MakeDir,
        FsRight::MakeReg,
        FsRight::MakeSym,
        FsRight::Refer,
        FsRight::Truncate,
    ];

    let mut compile_rejected = 0usize;
    let mut refused_abi = 0usize;
    let mut explained = 0usize;

    for case_idx in 0..10_000usize {
        let abi_mode = if rng.pick(2) == 0 {
            AbiMode::Strict
        } else {
            AbiMode::BestEffort
        };
        let fs_abi = (rng.pick(3) + 1) as u32;
        let min_abi = match rng.pick(4) {
            0 => None,
            1 => Some(1),
            2 => Some(3),
            _ => Some(6),
        };
        let net_mode = match rng.pick(3) {
            0 => NetMode::Unrestricted,
            1 => NetMode::DenyAllTcp,
            _ => NetMode::AllowlistTcp,
        };
        let (bind_ports, connect_ports) = if net_mode == NetMode::AllowlistTcp {
            let b = if rng.pick(2) == 0 {
                vec![8080]
            } else {
                vec![8080, 9090]
            };
            let c = if rng.pick(2) == 0 {
                vec![443]
            } else {
                vec![443, 8080]
            };
            (b, c)
        } else {
            (vec![], vec![])
        };

        let mut fs_rules = vec![
            FsRuleSpec {
                path: "/usr".into(),
                access: AccessPreset::Rx,
            },
            FsRuleSpec {
                path: "/srv/jail/work".into(),
                access: presets[rng.pick(presets.len())],
            },
        ];
        if rng.pick(3) == 0 {
            fs_rules.push(FsRuleSpec {
                path: "/dev/null".into(),
                access: presets[rng.pick(presets.len())],
            });
        }
        // Inject occasional invalid rule to exercise CompileRejected path.
        if rng.pick(12) == 0 {
            fs_rules.push(FsRuleSpec {
                path: "/srv/jail/work/sub".into(),
                access: AccessPreset::Ro,
            });
        }

        let spec = PolicySpec {
            schema_version: 1,
            abi_mode,
            fs_abi,
            min_abi,
            scope: ScopeSpec {
                abstract_unix_socket: rng.pick(2) == 0,
                signal: rng.pick(2) == 0,
            },
            exec: ExecSpec {
                path: "/usr/bin/env".into(),
                argv: vec!["env".into()],
                cwd: "/srv/jail/work".into(),
                clear_env: true,
                allow_ld_env: false,
                allow_ipc_env: false,
                env: BTreeMap::new(),
            },
            fs_rules,
            net: NetSpec {
                mode: net_mode,
                bind_ports,
                connect_ports,
            },
            limits: LimitsSpec::default(),
        };

        let kernel_abi = rng.pick(8) as u32;
        let (probe, query) = match rng.pick(3) {
            0 => {
                let p = paths[rng.pick(paths.len())].to_string();
                let is_dir = rng.pick(2) == 0;
                let r = fs_rights[rng.pick(fs_rights.len())];
                let kind = if is_dir {
                    ExplainTargetKind::Directory
                } else {
                    ExplainTargetKind::RegularFile
                };
                (
                    ProbeOp::Fs {
                        path: p.clone(),
                        is_dir,
                        right: r,
                    },
                    ExplainQuery::Fs {
                        path: p,
                        kind,
                        right: ExplainFsRight::from_oracle(r),
                    },
                )
            }
            1 => {
                let port = [80u16, 443, 8080, 9090][rng.pick(4)];
                if rng.pick(2) == 0 {
                    (
                        ProbeOp::Tcp {
                            port,
                            right: NetRight::BindTcp,
                        },
                        ExplainQuery::TcpBind { port },
                    )
                } else {
                    (
                        ProbeOp::Tcp {
                            port,
                            right: NetRight::ConnectTcp,
                        },
                        ExplainQuery::TcpConnect { port },
                    )
                }
            }
            _ => {
                let right = if rng.pick(2) == 0 {
                    ScopeRight::AbstractUnixSocket
                } else {
                    ScopeRight::Signal
                };
                (ProbeOp::Scope { right }, ExplainQuery::Scope { right })
            }
        };

        let oracle_v = decide(&spec, kernel_abi, &probe);
        match policy::compile(&spec) {
            Err(_) => {
                assert_eq!(
                    oracle_v,
                    OracleVerdict::CompileRejected,
                    "case {case_idx} compile mismatch"
                );
                compile_rejected += 1;
            }
            Ok(compiled) => match abi::negotiate(&compiled, kernel_abi) {
                Err(_) => {
                    assert_eq!(
                        oracle_v,
                        OracleVerdict::RefusedAbi,
                        "case {case_idx} abi refusal mismatch"
                    );
                    refused_abi += 1;
                }
                Ok(plan) => {
                    let eval_v = evaluate_plan(&plan, &probe);
                    assert_eq!(eval_v, oracle_v, "case {case_idx} evaluate_plan mismatch");
                    let exp = explain_access(&compiled, &plan, &query).unwrap();
                    let exp_dgs: BTreeSet<&'static str> = exp.downgrades.iter().copied().collect();
                    match oracle_v {
                        OracleVerdict::Deny { errno, downgrades } => {
                            assert_eq!(
                                exp.verdict,
                                ExplainVerdict::Deny { errno },
                                "case {case_idx} explain deny mismatch"
                            );
                            assert_eq!(exp_dgs, downgrades, "case {case_idx} downgrade mismatch");
                        }
                        OracleVerdict::Allow { downgrades } => {
                            assert!(
                                exp.verdict.is_allowed(),
                                "case {case_idx} explain allow mismatch: {:?}",
                                exp.verdict
                            );
                            assert_eq!(exp_dgs, downgrades, "case {case_idx} downgrade mismatch");
                        }
                        other => panic!("unexpected oracle verdict {other:?}"),
                    }
                    explained += 1;
                }
            },
        }
    }

    assert_eq!(compile_rejected + refused_abi + explained, 10_000);
    assert!(compile_rejected > 100);
    assert!(refused_abi > 500);
    assert!(explained > 3_000);
}

#[test]
fn diff_normative_widening_table_covers_every_compiled_policy_field() {
    let base = policy::compile(&base_spec()).unwrap();

    // Helper checking that a candidate triggers at least one expected (Category, Direction, subject prefix).
    let assert_diff =
        |cand_spec: &PolicySpec, cat: DiffCategory, dir: DiffDirection, subj_prefix: &str| {
            let cand = policy::compile(cand_spec).unwrap();
            let rep = diff_policies(&base, &cand, None);
            assert!(
                rep.findings.iter().any(|f| f.category == cat
                    && f.direction == dir
                    && f.subject.starts_with(subj_prefix)),
                "missing finding ({cat:?}, {dir:?}, {subj_prefix}) in {:?}",
                rep.findings
            );
            if dir == DiffDirection::Widened {
                assert!(rep.widened_count >= 1);
                assert!(rep.fails_widen_gate());
            }
        };

    // 1. net.mode lattice: allowlist_tcp -> unrestricted widens; allowlist_tcp -> deny_all_tcp tightens.
    let mut s = base_spec();
    s.net = NetSpec {
        mode: NetMode::Unrestricted,
        bind_ports: vec![],
        connect_ports: vec![],
    };
    assert_diff(&s, DiffCategory::Net, DiffDirection::Widened, "net.mode");

    let mut s = base_spec();
    s.net = NetSpec {
        mode: NetMode::DenyAllTcp,
        bind_ports: vec![],
        connect_ports: vec![],
    };
    assert_diff(&s, DiffCategory::Net, DiffDirection::Tightened, "net.mode");

    // deny_all_tcp -> unrestricted widens even with empty port lists on both sides!
    let mut deny_spec = base_spec();
    deny_spec.net = NetSpec {
        mode: NetMode::DenyAllTcp,
        bind_ports: vec![],
        connect_ports: vec![],
    };
    let mut unres_spec = base_spec();
    unres_spec.net = NetSpec {
        mode: NetMode::Unrestricted,
        bind_ports: vec![],
        connect_ports: vec![],
    };
    let rep_du = diff_policies(
        &policy::compile(&deny_spec).unwrap(),
        &policy::compile(&unres_spec).unwrap(),
        None,
    );
    assert!(rep_du.fails_widen_gate());
    assert_eq!(rep_du.widened_count, 1);

    // 2. Ports added/removed.
    let mut s = base_spec();
    s.net.bind_ports.push(9090);
    assert_diff(
        &s,
        DiffCategory::Net,
        DiffDirection::Widened,
        "net.bind_ports:9090",
    );
    let mut s = base_spec();
    s.net.connect_ports.push(5432);
    assert_diff(
        &s,
        DiffCategory::Net,
        DiffDirection::Widened,
        "net.connect_ports:5432",
    );

    // 3. Scope flags.
    let mut s = base_spec();
    s.scope.abstract_unix_socket = false;
    assert_diff(
        &s,
        DiffCategory::Scope,
        DiffDirection::Widened,
        "scope.abstract_unix_socket",
    );
    let mut s = base_spec();
    s.scope.signal = false;
    assert_diff(
        &s,
        DiffCategory::Scope,
        DiffDirection::Widened,
        "scope.signal",
    );

    // 4. ABI semantics: abi_mode, min_abi (incl. None <-> Some(1)), fs_abi.
    let mut s = base_spec();
    s.abi_mode = AbiMode::BestEffort;
    assert_diff(&s, DiffCategory::Abi, DiffDirection::Widened, "abi_mode");
    let mut s = base_spec();
    s.min_abi = Some(2);
    assert_diff(&s, DiffCategory::Abi, DiffDirection::Widened, "min_abi");
    let mut s = base_spec();
    s.min_abi = None;
    assert_diff(&s, DiffCategory::Abi, DiffDirection::Widened, "min_abi");
    let mut s = base_spec();
    s.fs_abi = 1;
    assert_diff(&s, DiffCategory::Abi, DiffDirection::Widened, "fs_abi");
    // Lowering fs_abi from 3 to 1 also widens effective FS access (unhandled Refer/Truncate)!
    assert_diff(
        &s,
        DiffCategory::Fs,
        DiffDirection::Widened,
        "/srv/jail/work",
    );

    let mut min_none = base_spec();
    min_none.min_abi = None;
    let mut min_one = base_spec();
    min_one.min_abi = Some(1);
    let rep_min_eq = diff_policies(
        &policy::compile(&min_none).unwrap(),
        &policy::compile(&min_one).unwrap(),
        None,
    );
    assert_eq!(rep_min_eq.widened_count, 0);
    assert_eq!(rep_min_eq.changed_count, 1);
    assert_eq!(rep_min_eq.findings[0].severity, DiffSeverity::Note);

    // 5. Env flags and keys.
    let mut s = base_spec();
    s.exec.allow_ld_env = true;
    assert_diff(
        &s,
        DiffCategory::Env,
        DiffDirection::Widened,
        "exec.allow_ld_env",
    );
    let mut s = base_spec();
    s.exec.allow_ipc_env = true;
    assert_diff(
        &s,
        DiffCategory::Env,
        DiffDirection::Widened,
        "exec.allow_ipc_env",
    );
    let mut s = base_spec();
    s.exec.env.insert("EXTRA".into(), "1".into());
    assert_diff(
        &s,
        DiffCategory::Env,
        DiffDirection::Widened,
        "exec.env.EXTRA",
    );
    let mut s = base_spec();
    s.exec.env.insert("LC_ALL".into(), "POSIX".into());
    assert_diff(
        &s,
        DiffCategory::Env,
        DiffDirection::Changed,
        "exec.env.LC_ALL",
    );

    // clear_env true -> false (simulated directly on CompiledPolicy).
    let mut cand_ce = base.clone();
    cand_ce.exec.clear_env = false;
    let rep_ce = diff_policies(&base, &cand_ce, None);
    assert!(rep_ce
        .findings
        .iter()
        .any(|f| f.subject == "exec.clear_env" && f.direction == DiffDirection::Widened));

    // 6. All 11 LimitsSpec fields.
    type LimitMutator = fn(&mut PolicySpec);
    let limit_mutations: [(&str, LimitMutator); 11] = [
        ("limits.timeout_ms", |p| p.limits.timeout_ms = 10_000),
        ("limits.kill_grace_ms", |p| p.limits.kill_grace_ms = 500),
        ("limits.max_stdout_bytes", |p| {
            p.limits.max_stdout_bytes = 2 * 1024 * 1024
        }),
        ("limits.max_stderr_bytes", |p| {
            p.limits.max_stderr_bytes = 2 * 1024 * 1024
        }),
        ("limits.rlimit_as_bytes", |p| {
            p.limits.rlimit_as_bytes = 512 * 1024 * 1024
        }),
        ("limits.rlimit_cpu_secs", |p| p.limits.rlimit_cpu_secs = 20),
        ("limits.rlimit_fsize_bytes", |p| {
            p.limits.rlimit_fsize_bytes = 32 * 1024 * 1024
        }),
        ("limits.rlimit_nofile", |p| p.limits.rlimit_nofile = 128),
        ("limits.isolate_pgid", |p| p.limits.isolate_pgid = false),
        ("limits.disable_core_dumps", |p| {
            p.limits.disable_core_dumps = false
        }),
        ("limits.allow_clone3_enosys_fallback", |p| {
            p.limits.allow_clone3_enosys_fallback = true
        }),
    ];
    for (subj, mutate) in limit_mutations {
        let mut s = base_spec();
        mutate(&mut s);
        assert_diff(&s, DiffCategory::Limits, DiffDirection::Widened, subj);
    }

    // 7. FS union-path effective access (dir, file, and safe char device).
    let mut s = base_spec();
    s.fs_rules[1].access = AccessPreset::Rwx;
    s.fs_rules.push(FsRuleSpec {
        path: "/dev/null".into(),
        access: AccessPreset::Rw,
    });
    assert_diff(
        &s,
        DiffCategory::Fs,
        DiffDirection::Widened,
        "/srv/jail/work (dir)",
    );
    assert_diff(
        &s,
        DiffCategory::Fs,
        DiffDirection::Widened,
        "/srv/jail/work (file)",
    );
    assert_diff(
        &s,
        DiffCategory::Fs,
        DiffDirection::Widened,
        "/dev/null (chardev)",
    );

    // 8. Exec target drift (path, argv, cwd).
    let mut s = base_spec();
    s.exec.path = "/usr/bin/id".into();
    s.exec.argv = vec!["id".into(), "-u".into()];
    s.exec.cwd = "/usr".into();
    assert_diff(&s, DiffCategory::Exec, DiffDirection::Changed, "exec.path");
    assert_diff(&s, DiffCategory::Exec, DiffDirection::Changed, "exec.argv");
    assert_diff(&s, DiffCategory::Exec, DiffDirection::Changed, "exec.cwd");
}

#[test]
fn diff_is_host_abi_independent_and_reports_negotiation_errors_as_abi_findings() {
    let base = policy::compile(&base_spec()).unwrap();
    let mut cand_s = base_spec();
    cand_s.net.bind_ports.push(9090);
    cand_s.scope.signal = false;
    let cand = policy::compile(&cand_s).unwrap();

    // Even when simulated --kernel-abi is 3 (below TCP ABI 4 & Scope ABI 6), structural
    // widenings are NOT dropped, AND negotiation failures are reported as Abi findings!
    let rep_abi3 = diff_policies(&base, &cand, Some(3));
    assert_eq!(rep_abi3.simulated_kernel_abi, 3);
    assert!(rep_abi3
        .findings
        .iter()
        .any(|f| f.subject == "net.bind_ports:9090" && f.direction == DiffDirection::Widened));
    assert!(rep_abi3
        .findings
        .iter()
        .any(|f| f.subject == "scope.signal" && f.direction == DiffDirection::Widened));
    assert!(rep_abi3
        .findings
        .iter()
        .any(|f| f.rule_id == "LLB-DIFF-ABI-NEGOTIATION" && f.category == DiffCategory::Abi));

    // When base succeeds at ABI 4 (best_effort) and candidate fails (strict), severity is Error.
    let mut base_be = base_spec();
    base_be.abi_mode = AbiMode::BestEffort;
    base_be.min_abi = Some(1);
    let mut cand_strict = base_spec();
    cand_strict.abi_mode = AbiMode::Strict;
    cand_strict.min_abi = Some(6);
    let rep_err = diff_policies(
        &policy::compile(&base_be).unwrap(),
        &policy::compile(&cand_strict).unwrap(),
        Some(4),
    );
    let neg_f = rep_err
        .findings
        .iter()
        .find(|f| f.rule_id == "LLB-DIFF-ABI-NEGOTIATION")
        .unwrap();
    assert_eq!(neg_f.severity, DiffSeverity::Error);
}

#[test]
fn diff_truncation_past_512_fails_closed_with_pre_truncation_counts_and_sarif_notification() {
    // Construct two policies with 128 disjoint non-overlapping FS paths each -> 256 paths * 2 kinds
    // (dir + file) = 512 FS findings, plus env/limit findings -> > 530 total findings!
    let mut base_s = base_spec();
    base_s.fs_rules = vec![
        FsRuleSpec {
            path: "/usr".into(),
            access: AccessPreset::Rx,
        },
        FsRuleSpec {
            path: "/srv/jail/work".into(),
            access: AccessPreset::Rw,
        },
    ];
    for idx in 0..126usize {
        base_s.fs_rules.push(FsRuleSpec {
            path: format!("/opt/base_only_{idx:03}"),
            access: AccessPreset::Ro,
        });
    }

    let mut cand_s = base_spec();
    cand_s.fs_rules = vec![
        FsRuleSpec {
            path: "/usr".into(),
            access: AccessPreset::Rx,
        },
        FsRuleSpec {
            path: "/srv/jail/work".into(),
            access: AccessPreset::Rw,
        },
    ];
    for idx in 0..126usize {
        cand_s.fs_rules.push(FsRuleSpec {
            path: format!("/opt/cand_only_{idx:03}"),
            access: AccessPreset::Ro,
        });
    }
    for idx in 0..30usize {
        cand_s
            .exec
            .env
            .insert(format!("ENV_ADDED_{idx:02}"), "v".into());
    }

    let base_c = policy::compile(&base_s).unwrap();
    let cand_c = policy::compile(&cand_s).unwrap();
    let rep = diff_policies(&base_c, &cand_c, None);

    assert!(rep.total_findings > MAX_DIFF_FINDINGS);
    assert_eq!(rep.findings.len(), MAX_DIFF_FINDINGS);
    assert!(rep.truncated);
    assert_eq!(rep.omitted_findings, rep.total_findings - MAX_DIFF_FINDINGS);
    assert_eq!(
        rep.widened_count + rep.tightened_count + rep.changed_count,
        rep.total_findings
    );
    assert!(rep.fails_widen_gate());

    // SARIF emits run-level toolExecutionNotifications error entry LLB-DIFF-TRUNCATED.
    let sarif_str = render_diff_sarif(&rep, "/etc/base.json", "/etc/cand.json");
    let sarif = parse_json_with_limits(&sarif_str, 2 * 1024 * 1024, 16, 100_000).unwrap();
    let run = sarif
        .as_object()
        .unwrap()
        .get("runs")
        .unwrap()
        .as_array()
        .unwrap()[0]
        .as_object()
        .unwrap();
    let inv = run.get("invocations").unwrap().as_array().unwrap()[0]
        .as_object()
        .unwrap();
    assert_eq!(
        inv.get("executionSuccessful").and_then(JsonValue::as_bool),
        Some(false)
    );
    let notifs = inv
        .get("toolExecutionNotifications")
        .unwrap()
        .as_array()
        .unwrap();
    assert_eq!(notifs.len(), 1);
    assert_eq!(
        notifs[0]
            .as_object()
            .unwrap()
            .get("descriptor")
            .unwrap()
            .as_object()
            .unwrap()
            .get("id")
            .and_then(JsonValue::as_str),
        Some("LLB-DIFF-TRUNCATED")
    );
}

#[test]
fn sarif_strict_compliance_locations_relative_vs_absolute_uri_braces_bidi_fingerprints() {
    // 1. RFC 3986 URI percent-encoding including special chars, backslash, and multi-byte UTF-8
    //    computed programmatically so zero raw percent-hex tokens appear in source.
    let raw_abs = "/srv/a:b\\c%20d e?f#g[h]i/\u{E0041}";
    let encoded_abs = encode_sarif_uri_reference(raw_abs, true);
    let expected_tag_pct = pct_encode_bytes("\u{E0041}".as_bytes());
    let expected_abs = format!("srv/a%3Ab%5Cc%2520d%20e%3Ff%23g%5Bh%5Di/{expected_tag_pct}");
    assert_eq!(encoded_abs, expected_abs);

    let encoded_rel = encode_sarif_uri_reference("policies/a:b\\c.json", false);
    assert_eq!(encoded_rel, "policies/a%3Ab%5Cc.json");

    // 2. SARIF section 3.11.5 brace doubling + section 3.11.6 bracket/backslash escaping
    //    + hazardous codepoint sanitization.
    let msg = escape_sarif_message_text("path {0} has \u{202E}bidi and }brace");
    assert_eq!(msg, "path {{0}} has \\\\u202ebidi and }}brace");
    assert!(!msg.chars().any(is_hazardous_codepoint));

    // 3. Full SARIF document on both absolute and relative candidate paths.
    let base_c = policy::compile(&base_spec()).unwrap();
    let mut cand_s = base_spec();
    cand_s
        .exec
        .env
        .insert("BRACE_VAL".into(), "{0}\u{202E}".into());
    cand_s.net.bind_ports.push(9090);
    let cand_c = policy::compile(&cand_s).unwrap();
    let rep = diff_policies(&base_c, &cand_c, None);

    let abs_sarif_txt = render_diff_sarif(&rep, "/etc/base.json", "/etc/pol:1\\cand.json");
    assert!(
        !abs_sarif_txt
            .trim_end_matches('\n')
            .chars()
            .any(is_hazardous_codepoint),
        "SARIF JSON must not contain raw hazardous codepoints"
    );
    let abs_doc = parse_json_with_limits(&abs_sarif_txt, 2 * 1024 * 1024, 16, 100_000).unwrap();
    let root = abs_doc.as_object().unwrap();
    assert_eq!(
        root.get("$schema").and_then(JsonValue::as_str),
        Some(SARIF_SCHEMA_URI)
    );
    assert_eq!(
        root.get("version").and_then(JsonValue::as_str),
        Some(SARIF_VERSION)
    );
    let run = root.get("runs").unwrap().as_array().unwrap()[0]
        .as_object()
        .unwrap();
    // originalUriBaseIds.POLICYROOT is description-only (no bare relative uri).
    let policy_root = run
        .get("originalUriBaseIds")
        .unwrap()
        .as_object()
        .unwrap()
        .get("POLICYROOT")
        .unwrap()
        .as_object()
        .unwrap();
    assert!(!policy_root.contains_key("uri"));
    assert!(policy_root.contains_key("description"));

    let results = run.get("results").unwrap().as_array().unwrap();
    assert!(!results.is_empty());
    for r in results {
        let ro = r.as_object().unwrap();
        let m_obj = ro.get("message").unwrap().as_object().unwrap();
        assert!(m_obj.contains_key("text"));
        assert!(!m_obj.contains_key("markdown"));
        let fp = ro
            .get("partialFingerprints")
            .unwrap()
            .as_object()
            .unwrap()
            .get("policyDiffFindingSha256/v1")
            .and_then(JsonValue::as_str)
            .unwrap();
        assert_eq!(fp.len(), 64);

        let locs = ro.get("locations").unwrap().as_array().unwrap();
        assert_eq!(locs.len(), 1);
        let loc0 = locs[0].as_object().unwrap();
        let art = loc0
            .get("physicalLocation")
            .unwrap()
            .as_object()
            .unwrap()
            .get("artifactLocation")
            .unwrap()
            .as_object()
            .unwrap();
        assert_eq!(
            art.get("uri").and_then(JsonValue::as_str),
            Some("etc/pol%3A1%5Ccand.json")
        );
        assert_eq!(
            art.get("uriBaseId").and_then(JsonValue::as_str),
            Some("POLICYROOT")
        );
        let llocs = loc0.get("logicalLocations").unwrap().as_array().unwrap();
        assert_eq!(llocs.len(), 1);
    }

    // Relative candidate path omits uriBaseId instead of mis-anchoring under POLICYROOT.
    let rel_sarif_txt = render_diff_sarif(&rep, "policies/base.json", "policies/cand.json");
    let rel_doc = parse_json_with_limits(&rel_sarif_txt, 2 * 1024 * 1024, 16, 100_000).unwrap();
    let rel_res0 = rel_doc
        .as_object()
        .unwrap()
        .get("runs")
        .unwrap()
        .as_array()
        .unwrap()[0]
        .as_object()
        .unwrap()
        .get("results")
        .unwrap()
        .as_array()
        .unwrap()[0]
        .as_object()
        .unwrap();
    let rel_art = rel_res0.get("locations").unwrap().as_array().unwrap()[0]
        .as_object()
        .unwrap()
        .get("physicalLocation")
        .unwrap()
        .as_object()
        .unwrap()
        .get("artifactLocation")
        .unwrap()
        .as_object()
        .unwrap();
    assert_eq!(
        rel_art.get("uri").and_then(JsonValue::as_str),
        Some("policies/cand.json")
    );
    assert!(!rel_art.contains_key("uriBaseId"));

    // Determinism across repeated renders.
    assert_eq!(
        abs_sarif_txt,
        render_diff_sarif(&rep, "/etc/base.json", "/etc/pol:1\\cand.json")
    );
}

fn has_unescaped_sarif_bracket(s: &str) -> bool {
    let mut bs_run = 0usize;
    for ch in s.chars() {
        if ch == '\\' {
            bs_run += 1;
        } else {
            if matches!(ch, '[' | ']') && bs_run % 2 == 0 {
                return true;
            }
            bs_run = 0;
        }
    }
    false
}

#[test]
fn sarif_message_text_escapes_brackets_and_backslashes_preventing_embedded_links() {
    // Direct helper check: backslash before bracket must not unescape the bracket.
    let direct = escape_sarif_message_text("\\[click](https://evil.example/p)");
    assert_eq!(direct, "\\\\\\[click\\](https://evil.example/p)");
    assert!(!has_unescaped_sarif_bracket(&direct));

    // Hostile exec.argv and hostile fs_rules path containing [text](uri) link syntax.
    let base_c = policy::compile(&base_spec()).unwrap();
    let mut cand_s = base_spec();
    cand_s.exec.argv = vec![
        "python3".into(),
        "click](https://evil.example/p) [".into(),
        "\\tail".into(),
    ];
    cand_s.fs_rules.push(FsRuleSpec {
        path: "/opt/[x](y)/a\\b".into(),
        access: AccessPreset::Ro,
    });
    let cand_c = policy::compile(&cand_s).unwrap();
    let rep = diff_policies(&base_c, &cand_c, None);

    let sarif_txt = render_diff_sarif(&rep, "/etc/base.json", "/etc/cand.json");
    let doc = parse_json_with_limits(&sarif_txt, 2 * 1024 * 1024, 16, 100_000).unwrap();
    let results = doc
        .as_object()
        .unwrap()
        .get("runs")
        .unwrap()
        .as_array()
        .unwrap()[0]
        .as_object()
        .unwrap()
        .get("results")
        .unwrap()
        .as_array()
        .unwrap();
    assert!(!results.is_empty());

    let mut saw_argv_finding = false;
    let mut saw_fs_bracket_finding = false;
    for r in results {
        let txt = r
            .as_object()
            .unwrap()
            .get("message")
            .unwrap()
            .as_object()
            .unwrap()
            .get("text")
            .and_then(JsonValue::as_str)
            .unwrap();
        assert!(
            !has_unescaped_sarif_bracket(txt),
            "SARIF message.text contains unescaped bracket enabling embedded link injection: {txt}"
        );
        assert!(!txt.contains("[python3 click](https://evil.example/p)"));
        assert!(!txt.contains("[x](y)"));
        if txt.contains("exec.argv changed") {
            saw_argv_finding = true;
            assert!(txt.contains("\\[python3 click\\](https://evil.example/p) \\[ \\\\tail\\]"));
        }
        if txt.contains("\\[x\\](y)/a\\\\b") {
            saw_fs_bracket_finding = true;
        }
    }
    assert!(
        saw_argv_finding,
        "expected exec.argv finding in SARIF results"
    );
    assert!(
        saw_fs_bracket_finding,
        "expected hostile fs_rules bracket finding in SARIF results"
    );
}

#[test]
fn cli_check_canonicalization_and_explain_exit_codes_0_3_64() {
    let dir = ScratchDir::new("cli_check_explain");
    let mut s1 = base_spec();
    s1.fs_rules = vec![
        FsRuleSpec {
            path: "/srv/jail/work".into(),
            access: AccessPreset::Rw,
        },
        FsRuleSpec {
            path: "/usr".into(),
            access: AccessPreset::Rx,
        },
    ];
    let mut s2 = s1.clone();
    s2.fs_rules.reverse();

    let p1 = dir.path.join("p1.json");
    let p2 = dir.path.join("p2.json");
    fs::write(&p1, to_canonical_json(&s1.to_json_value())).unwrap();
    fs::write(&p2, to_canonical_json(&s2.to_json_value())).unwrap();

    let out1 = Command::new(box_bin())
        .args(["check", p1.to_str().unwrap()])
        .output()
        .unwrap();
    let out2 = Command::new(box_bin())
        .args(["check", p2.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(out1.status.code(), Some(0));
    assert_eq!(out2.status.code(), Some(0));
    assert_eq!(
        out1.stdout, out2.stdout,
        "check must emit byte-identical canonical JSON regardless of input rule ordering"
    );

    // explain --assert-verdict allow matches -> exit 0.
    let exp_ok = Command::new(box_bin())
        .args([
            "explain",
            p1.to_str().unwrap(),
            "--kernel-abi",
            "6",
            "--fs",
            "/srv/jail/work/out.txt",
            "--right",
            "write_file",
            "--kind",
            "file",
            "--assert-verdict",
            "allow",
        ])
        .output()
        .unwrap();
    assert_eq!(exp_ok.status.code(), Some(0));

    // explain --assert-verdict deny mismatches -> exit 3 (still emits valid JSON).
    let exp_mis = Command::new(box_bin())
        .args([
            "explain",
            p1.to_str().unwrap(),
            "--kernel-abi",
            "6",
            "--fs",
            "/srv/jail/work/out.txt",
            "--right",
            "write_file",
            "--kind",
            "file",
            "--assert-verdict",
            "deny",
        ])
        .output()
        .unwrap();
    assert_eq!(exp_mis.status.code(), Some(3));
    assert!(parse_json(&String::from_utf8(exp_mis.stdout).unwrap()).is_ok());

    // Non-canonical path -> exit 64.
    let exp_bad = Command::new(box_bin())
        .args([
            "explain",
            p1.to_str().unwrap(),
            "--kernel-abi",
            "6",
            "--fs",
            "/srv/jail/../etc/passwd",
            "--right",
            "read_file",
        ])
        .output()
        .unwrap();
    assert_eq!(exp_bad.status.code(), Some(64));

    // Strict mode on ABI 3 -> exit 67.
    let exp_abi = Command::new(box_bin())
        .args([
            "explain",
            p1.to_str().unwrap(),
            "--strict",
            "--kernel-abi",
            "3",
            "--tcp-bind",
            "8080",
        ])
        .output()
        .unwrap();
    assert_eq!(exp_abi.status.code(), Some(67));
}

#[test]
fn cli_diff_json_and_sarif_fail_on_widen_exit_codes_0_2() {
    let dir = ScratchDir::new("cli_diff");
    let base_p = dir.path.join("base.json");
    let tight_p = dir.path.join("tight.json");
    let wide_p = dir.path.join("wide.json");

    let base_s = base_spec();
    let mut tight_s = base_spec();
    tight_s.net = NetSpec {
        mode: NetMode::DenyAllTcp,
        bind_ports: vec![],
        connect_ports: vec![],
    };
    let mut wide_s = base_spec();
    wide_s.net.bind_ports.push(9999);

    fs::write(&base_p, to_canonical_json(&base_s.to_json_value())).unwrap();
    fs::write(&tight_p, to_canonical_json(&tight_s.to_json_value())).unwrap();
    fs::write(&wide_p, to_canonical_json(&wide_s.to_json_value())).unwrap();

    // Tightening with --fail-on-widen -> exit 0.
    let out_t = Command::new(box_bin())
        .args([
            "diff",
            "--base",
            base_p.to_str().unwrap(),
            "--candidate",
            tight_p.to_str().unwrap(),
            "--fail-on-widen",
        ])
        .output()
        .unwrap();
    assert_eq!(out_t.status.code(), Some(0));
    let tight_doc = parse_json(&String::from_utf8(out_t.stdout).unwrap()).unwrap();
    assert_eq!(
        tight_doc
            .as_object()
            .unwrap()
            .get("widened_count")
            .and_then(JsonValue::as_i64),
        Some(0)
    );

    // Widening with --fail-on-widen -> exit 2 (SARIF format).
    let out_w = Command::new(box_bin())
        .args([
            "diff",
            "--base",
            base_p.to_str().unwrap(),
            "--candidate",
            wide_p.to_str().unwrap(),
            "--format",
            "sarif",
            "--fail-on-widen",
        ])
        .output()
        .unwrap();
    assert_eq!(out_w.status.code(), Some(2));
    let sarif_doc = parse_json_with_limits(
        &String::from_utf8(out_w.stdout).unwrap(),
        2 * 1024 * 1024,
        16,
        100_000,
    )
    .unwrap();
    assert_eq!(
        sarif_doc
            .as_object()
            .unwrap()
            .get("version")
            .and_then(JsonValue::as_str),
        Some("2.1.0")
    );
}

#[cfg(feature = "mutants")]
mod discriminators {
    use super::*;
    use landlock_pidfd_policy::{
        diff_policies_with_mutants, explain_access_with_mutants, DiffMutants, ExplainMutants,
    };

    #[test]
    fn mutant_diff_ignores_net_mode_lattice() {
        let mut deny_s = base_spec();
        deny_s.net = NetSpec {
            mode: NetMode::DenyAllTcp,
            bind_ports: vec![],
            connect_ports: vec![],
        };
        let mut unres_s = base_spec();
        unres_s.net = NetSpec {
            mode: NetMode::Unrestricted,
            bind_ports: vec![],
            connect_ports: vec![],
        };
        let b = policy::compile(&deny_s).unwrap();
        let c = policy::compile(&unres_s).unwrap();

        let prod = diff_policies(&b, &c, None);
        assert!(prod.fails_widen_gate());
        assert_eq!(prod.widened_count, 1);

        let mutated = diff_policies_with_mutants(
            &b,
            &c,
            None,
            DiffMutants {
                ignore_net_mode_lattice: true,
                ..DiffMutants::default()
            },
        );
        assert!(
            !mutated.fails_widen_gate(),
            "ignore_net_mode_lattice mutant must miss deny_all_tcp -> unrestricted widening"
        );
    }

    #[test]
    fn mutant_diff_ignores_abi_env_and_limits_relaxation() {
        let b = policy::compile(&base_spec()).unwrap();
        let mut relaxed = base_spec();
        relaxed.abi_mode = AbiMode::BestEffort;
        relaxed.min_abi = Some(1);
        relaxed.scope.signal = false;
        relaxed.limits.isolate_pgid = false;
        relaxed.limits.rlimit_as_bytes = 512 * 1024 * 1024;
        relaxed.exec.allow_ipc_env = true;
        let c = policy::compile(&relaxed).unwrap();

        let prod = diff_policies(&b, &c, None);
        assert!(prod.widened_count >= 6);
        assert!(prod.fails_widen_gate());

        let mutated = diff_policies_with_mutants(
            &b,
            &c,
            None,
            DiffMutants {
                ignore_abi_and_limits_widening: true,
                ..DiffMutants::default()
            },
        );
        assert_eq!(
            mutated.widened_count, 0,
            "ignore_abi_and_limits_widening mutant must fail to detect abi/scope/env/limits widenings"
        );
        assert!(!mutated.fails_widen_gate());
    }

    #[test]
    fn mutant_diff_truncation_fail_open_and_explain_unhandled_fs_abi() {
        // Part 1: Tightened-only overflow (>512 findings, widened_count == 0).
        let mut b = policy::compile(&base_spec()).unwrap();
        let c = policy::compile(&base_spec()).unwrap();
        for idx in 0..550usize {
            b.exec
                .env
                .insert(format!("REMOVED_KEY_{idx:04}"), "old".into());
        }
        let prod = diff_policies(&b, &c, None);
        assert_eq!(prod.widened_count, 0);
        assert!(prod.truncated);
        assert_eq!(prod.total_findings, 550);
        assert_eq!(prod.omitted_findings, 38);
        assert!(
            prod.fails_widen_gate(),
            "production diff MUST fail closed on >512 truncation even when widened_count == 0"
        );

        let mutated_diff = diff_policies_with_mutants(
            &b,
            &c,
            None,
            DiffMutants {
                fail_open_on_truncation: true,
                ..DiffMutants::default()
            },
        );
        assert!(
            !mutated_diff.truncated && !mutated_diff.fails_widen_gate(),
            "fail_open_on_truncation mutant must silently drop overflow and return false"
        );

        // Part 2: Explain unhandled policy fs_abi=1 for Truncate on kernel ABI 6.
        let mut s_fs1 = base_spec();
        s_fs1.abi_mode = AbiMode::BestEffort;
        s_fs1.min_abi = Some(1);
        s_fs1.fs_abi = 1;
        let c_fs1 = policy::compile(&s_fs1).unwrap();
        let plan_k6 = abi::negotiate(&c_fs1, 6).unwrap();
        let q = ExplainQuery::Fs {
            path: "/etc/victim".into(),
            kind: ExplainTargetKind::RegularFile,
            right: ExplainFsRight::Truncate,
        };
        let prod_exp = explain_access(&c_fs1, &plan_k6, &q).unwrap();
        assert_eq!(
            prod_exp.verdict,
            ExplainVerdict::AllowUnhandledByPolicyFsAbi {
                policy_fs_abi: 1,
                required_fs_abi: 3,
            }
        );
        let mut_exp = explain_access_with_mutants(
            &c_fs1,
            &plan_k6,
            &q,
            ExplainMutants {
                ignore_unhandled_fs_abi: true,
            },
        )
        .unwrap();
        assert_eq!(
            mut_exp.verdict,
            ExplainVerdict::Deny { errno: 13 },
            "ignore_unhandled_fs_abi mutant must falsely report Deny for unhandled Truncate"
        );
    }

    #[test]
    fn mutant_sarif_unescaped_brackets_allows_embedded_link_injection() {
        use landlock_pidfd_policy::{render_diff_sarif_with_mutants, SarifMutants};

        let base_c = policy::compile(&base_spec()).unwrap();
        let mut cand_s = base_spec();
        cand_s.exec.argv = vec!["python3".into(), "click](https://evil.example/p) [".into()];
        let cand_c = policy::compile(&cand_s).unwrap();
        let rep = diff_policies(&base_c, &cand_c, None);

        let prod_sarif = render_diff_sarif(&rep, "/etc/base.json", "/etc/cand.json");
        let prod_doc = parse_json_with_limits(&prod_sarif, 2 * 1024 * 1024, 16, 100_000).unwrap();
        let prod_msg = prod_doc
            .as_object()
            .unwrap()
            .get("runs")
            .unwrap()
            .as_array()
            .unwrap()[0]
            .as_object()
            .unwrap()
            .get("results")
            .unwrap()
            .as_array()
            .unwrap()[0]
            .as_object()
            .unwrap()
            .get("message")
            .unwrap()
            .as_object()
            .unwrap()
            .get("text")
            .and_then(JsonValue::as_str)
            .unwrap();
        assert!(!has_unescaped_sarif_bracket(prod_msg));

        let mut_sarif = render_diff_sarif_with_mutants(
            &rep,
            "/etc/base.json",
            "/etc/cand.json",
            SarifMutants {
                skip_bracket_and_backslash_escape: true,
            },
        );
        let mut_doc = parse_json_with_limits(&mut_sarif, 2 * 1024 * 1024, 16, 100_000).unwrap();
        let mut_msg = mut_doc
            .as_object()
            .unwrap()
            .get("runs")
            .unwrap()
            .as_array()
            .unwrap()[0]
            .as_object()
            .unwrap()
            .get("results")
            .unwrap()
            .as_array()
            .unwrap()[0]
            .as_object()
            .unwrap()
            .get("message")
            .unwrap()
            .as_object()
            .unwrap()
            .get("text")
            .and_then(JsonValue::as_str)
            .unwrap();
        assert!(
            has_unescaped_sarif_bracket(mut_msg)
                && mut_msg.contains("[python3 click](https://evil.example/p)"),
            "skip_bracket_and_backslash_escape mutant must emit unescaped SARIF embedded link: {mut_msg}"
        );
    }
}
