#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use landlock_pidfd_policy::{
    abi, decide, evaluate_plan, parse_json, parse_json_with_limits, policy, preset_dir_mask,
    preset_file_mask, preset_safe_char_dev_mask, to_canonical_json, AbiError, AbiMode,
    AccessPreset, ExecSpec, FsRight, FsRuleSpec, JsonValue, LimitsSpec, NetMode, NetRight, NetSpec,
    OracleVerdict, ParseError, PolicyError, PolicySpec, ProbeOp, ScopeRight, ScopeSpec,
};

fn load_fixtures() -> JsonValue {
    let raw = include_str!("fixtures.json");
    parse_json_with_limits(raw, 256 * 1024, 16, 32_768)
        .expect("tests/fixtures.json must parse as strict RFC 8259 JSON with 0 duplicate keys")
}

fn find_fixture<'a>(root: &'a JsonValue, id: &str) -> &'a BTreeMap<String, JsonValue> {
    root.as_object()
        .unwrap()
        .get("fixtures")
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .find_map(|item| {
            let obj = item.as_object()?;
            if obj.get("id")?.as_str()? == id {
                Some(obj)
            } else {
                None
            }
        })
        .unwrap_or_else(|| panic!("fixture {id} missing from tests/fixtures.json"))
}

fn base_valid_spec() -> PolicySpec {
    PolicySpec {
        schema_version: 1,
        abi_mode: AbiMode::Strict,
        fs_abi: 3,
        min_abi: None,
        scope: ScopeSpec {
            abstract_unix_socket: false,
            signal: false,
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
            mode: NetMode::Unrestricted,
            bind_ports: Vec::new(),
            connect_ports: Vec::new(),
        },
        limits: LimitsSpec::default(),
    }
}

#[test]
fn json_parser_bounds() {
    let fixtures = load_fixtures();
    let fx_json = find_fixture(&fixtures, "json_parser_bounds");
    let cases = fx_json.get("cases").unwrap().as_array().unwrap();

    let dup_key_raw = cases[0]
        .as_object()
        .unwrap()
        .get("raw_json")
        .unwrap()
        .as_str()
        .unwrap();
    assert!(matches!(
        parse_json(dup_key_raw),
        Err(ParseError::DuplicateKey { key }) if key == "abi_mode"
    ));

    let unknown_field_raw = cases[1]
        .as_object()
        .unwrap()
        .get("raw_json")
        .unwrap()
        .as_str()
        .unwrap();
    assert!(matches!(
        PolicySpec::from_json_str(unknown_field_raw),
        Err(ParseError::UnknownField { field }) if field == "unknown_flag"
    ));

    // 65,537 bytes exceeds 65,536 byte cap.
    let big = format!("{{\"a\":\"{}\"}}", "x".repeat(65_537));
    assert!(matches!(
        parse_json(&big),
        Err(ParseError::InputTooLarge { max: 65_536, .. })
    ));

    // 9 nested objects exceeds depth 8.
    let deep = "{\"a\":{\"a\":{\"a\":{\"a\":{\"a\":{\"a\":{\"a\":{\"a\":{\"a\":1}}}}}}}}}";
    assert!(matches!(
        parse_json(deep),
        Err(ParseError::NestingTooDeep { max: 8 })
    ));

    // Extra RFC 8259 strictness checks: float, control char, trailing token, canonical output.
    assert!(matches!(
        parse_json("{\"v\":1.5}"),
        Err(ParseError::NonIntegerNumber { .. })
    ));
    assert!(matches!(
        parse_json("{\"v\":\"a\nb\"}"),
        Err(ParseError::ControlCharInString { byte: 0x0a })
    ));
    assert!(matches!(
        parse_json("{} []"),
        Err(ParseError::TrailingTokens { .. })
    ));

    let canon = to_canonical_json(&parse_json("{\"b\":2,\"a\":\"x\\ny\"}").unwrap());
    assert_eq!(canon, "{\"a\":\"x\\ny\",\"b\":2}\n");
}

#[test]
fn compile_path_traversal() {
    let fixtures = load_fixtures();
    let fx_trav = find_fixture(&fixtures, "compile_path_traversal");
    let spec = PolicySpec::from_json_value(fx_trav.get("input_policy").unwrap()).unwrap();
    assert!(matches!(
        policy::compile(&spec),
        Err(PolicyError::NonCanonicalPath(_))
    ));
    assert_eq!(
        decide(
            &spec,
            6,
            &ProbeOp::Fs {
                path: "/usr/bin/env".into(),
                is_dir: false,
                right: FsRight::Execute,
            }
        ),
        OracleVerdict::CompileRejected
    );

    let extra = fx_trav
        .get("additional_invalid_paths")
        .unwrap()
        .as_array()
        .unwrap();
    for item in extra {
        let bad_path = item.as_str().unwrap();
        let mut s = base_valid_spec();
        s.fs_rules[1].path = bad_path.to_string();
        if bad_path == "/" {
            assert_eq!(policy::compile(&s), Err(PolicyError::RootPathForbidden));
        } else {
            assert!(matches!(
                policy::compile(&s),
                Err(PolicyError::NonCanonicalPath(_))
            ));
        }
        assert_eq!(
            decide(
                &s,
                6,
                &ProbeOp::Fs {
                    path: "/usr/bin/env".into(),
                    is_dir: false,
                    right: FsRight::ReadFile,
                }
            ),
            OracleVerdict::CompileRejected
        );
    }
}

#[test]
fn shadowing_duplicates_and_dev_rules() {
    let fixtures = load_fixtures();
    let fx_shadow = find_fixture(&fixtures, "policy_shadowing_and_duplicates");
    let exp = fx_shadow.get("expected").unwrap().as_object().unwrap();
    let expected_widened = exp.get("widened_bits_dec").unwrap().as_i64().unwrap() as u64;
    assert_eq!(expected_widened, 0x71B2);

    // AncestorWidensChild: rw /srv/jail/work above ro /srv/jail/work/secrets.
    let mut widened_spec = base_valid_spec();
    widened_spec.fs_rules.push(FsRuleSpec {
        path: "/srv/jail/work/secrets".into(),
        access: AccessPreset::Ro,
    });
    assert_eq!(
        policy::compile(&widened_spec),
        Err(PolicyError::AncestorWidensChild {
            ancestor: "/srv/jail/work".into(),
            child: "/srv/jail/work/secrets".into(),
            widened_bits: 0x71B2,
        })
    );
    assert_eq!(
        decide(
            &widened_spec,
            6,
            &ProbeOp::Fs {
                path: "/srv/jail/work/secrets/key".into(),
                is_dir: false,
                right: FsRight::WriteFile,
            }
        ),
        OracleVerdict::CompileRejected
    );

    // Non-colliding prefix: /srv/jail/work vs /srv/jail/workshop MUST compile Ok.
    let mut sibling_spec = base_valid_spec();
    sibling_spec.fs_rules.push(FsRuleSpec {
        path: "/srv/jail/workshop".into(),
        access: AccessPreset::Ro,
    });
    let compiled = policy::compile(&sibling_spec).expect("/work and /workshop must not collide");
    let plan = abi::negotiate(&compiled, 6).unwrap();
    let probe = ProbeOp::Fs {
        path: "/srv/jail/workshop/file".into(),
        is_dir: false,
        right: FsRight::WriteFile,
    };
    assert_eq!(
        evaluate_plan(&plan, &probe),
        decide(&sibling_spec, 6, &probe)
    );
    assert!(matches!(
        evaluate_plan(&plan, &probe),
        OracleVerdict::Deny { errno: 13, .. }
    ));

    // DuplicatePath.
    let mut dup_spec = base_valid_spec();
    dup_spec.fs_rules.push(FsRuleSpec {
        path: "/usr".into(),
        access: AccessPreset::Ro,
    });
    assert_eq!(
        policy::compile(&dup_spec),
        Err(PolicyError::DuplicatePath("/usr".into()))
    );

    // RedundantChildRule.
    let mut red_spec = base_valid_spec();
    red_spec.fs_rules.push(FsRuleSpec {
        path: "/srv/jail/work/sub".into(),
        access: AccessPreset::Rw,
    });
    assert_eq!(
        policy::compile(&red_spec),
        Err(PolicyError::RedundantChildRule {
            ancestor: "/srv/jail/work".into(),
            child: "/srv/jail/work/sub".into(),
        })
    );

    // Verifier rejects directory/non-allowlisted rules at or beneath /dev while allowing
    // the 5 SafeCharDevice rules (/dev/null, /dev/zero, /dev/full, /dev/random, /dev/urandom).
    for forbidden in ["/dev", "/dev/pts", "/dev/tty", "/dev/shm", "/dev/bus/usb"] {
        let mut s = base_valid_spec();
        s.fs_rules.push(FsRuleSpec {
            path: forbidden.into(),
            access: AccessPreset::Rw,
        });
        assert_eq!(
            policy::compile(&s),
            Err(PolicyError::DevPathForbidden {
                path: forbidden.into()
            }),
            "verifier must reject {forbidden}"
        );
        assert_eq!(
            decide(
                &s,
                6,
                &ProbeOp::Fs {
                    path: forbidden.into(),
                    is_dir: true,
                    right: FsRight::ReadDir,
                }
            ),
            OracleVerdict::CompileRejected
        );
    }
    for safe_dev in [
        "/dev/null",
        "/dev/zero",
        "/dev/full",
        "/dev/random",
        "/dev/urandom",
    ] {
        let mut s = base_valid_spec();
        s.fs_rules.push(FsRuleSpec {
            path: safe_dev.into(),
            access: AccessPreset::Rw,
        });
        let c =
            policy::compile(&s).unwrap_or_else(|e| panic!("verifier must allow {safe_dev}: {e}"));
        let p = abi::negotiate(&c, 6).unwrap();
        let write_probe = ProbeOp::Fs {
            path: safe_dev.into(),
            is_dir: false,
            right: FsRight::WriteFile,
        };
        let exec_probe = ProbeOp::Fs {
            path: safe_dev.into(),
            is_dir: false,
            right: FsRight::Execute,
        };
        assert_eq!(evaluate_plan(&p, &write_probe), decide(&s, 6, &write_probe));
        assert!(matches!(
            evaluate_plan(&p, &write_probe),
            OracleVerdict::Allow { .. }
        ));
        assert!(matches!(
            evaluate_plan(&p, &exec_probe),
            OracleVerdict::Deny { errno: 13, .. }
        ));
    }
}

#[test]
fn exec_and_cwd_coverage() {
    // exec.path under rw (non-exec).
    let mut s = base_valid_spec();
    s.exec.path = "/srv/jail/work/tool".into();
    s.fs_rules = vec![FsRuleSpec {
        path: "/srv/jail/work".into(),
        access: AccessPreset::Rw,
    }];
    assert!(matches!(
        policy::compile(&s),
        Err(PolicyError::ExecNotAllowed { .. })
    ));

    // cwd unlisted.
    let mut s2 = base_valid_spec();
    s2.exec.cwd = "/tmp/unlisted".into();
    s2.fs_rules = vec![FsRuleSpec {
        path: "/usr".into(),
        access: AccessPreset::Rx,
    }];
    assert!(matches!(
        policy::compile(&s2),
        Err(PolicyError::CwdNotAllowed { .. })
    ));

    // /bin/sh when only /usr is listed (strict lexical coverage).
    let mut s3 = base_valid_spec();
    s3.exec.path = "/bin/sh".into();
    assert!(matches!(
        policy::compile(&s3),
        Err(PolicyError::ExecNotAllowed { .. })
    ));
}

#[test]
fn env_hygiene() {
    // clear_env=false rejected.
    let mut s = base_valid_spec();
    s.exec.clear_env = false;
    assert_eq!(
        policy::compile(&s),
        Err(PolicyError::HostEnvInheritanceForbidden)
    );

    // LD_PRELOAD rejected when allow_ld_env=false.
    let mut s2 = base_valid_spec();
    s2.exec
        .env
        .insert("LD_PRELOAD".into(), "/srv/jail/work/inject.so".into());
    assert_eq!(
        policy::compile(&s2),
        Err(PolicyError::DangerousEnvKey("LD_PRELOAD".into()))
    );

    // IPC-discovery env vars rejected when allow_ipc_env=false.
    for ipc_key in [
        "DBUS_SESSION_BUS_ADDRESS",
        "SSH_AUTH_SOCK",
        "XDG_RUNTIME_DIR",
        "DOCKER_HOST",
    ] {
        let mut s3 = base_valid_spec();
        s3.exec.env.insert(ipc_key.into(), "/run/user/1000".into());
        assert_eq!(
            policy::compile(&s3),
            Err(PolicyError::DangerousEnvKey(ipc_key.into()))
        );
    }
}

#[test]
fn caps_and_port_zero() {
    // port 0 forbidden.
    let mut s = base_valid_spec();
    s.net = NetSpec {
        mode: NetMode::AllowlistTcp,
        bind_ports: vec![0],
        connect_ports: vec![],
    };
    assert_eq!(policy::compile(&s), Err(PolicyError::PortZeroForbidden));

    // 129 FS rules exceeds cap.
    let mut s2 = base_valid_spec();
    for i in 0..127 {
        s2.fs_rules.push(FsRuleSpec {
            path: format!("/opt/r{i}"),
            access: AccessPreset::Ro,
        });
    }
    assert_eq!(s2.fs_rules.len(), 129);
    assert!(matches!(
        policy::compile(&s2),
        Err(PolicyError::TooManyFsRules {
            count: 129,
            max: 128
        })
    ));

    // 65 net ports exceeds cap.
    let mut s3 = base_valid_spec();
    s3.net = NetSpec {
        mode: NetMode::AllowlistTcp,
        bind_ports: (1..=33).collect(),
        connect_ports: (1..=32).collect(),
    };
    assert!(matches!(
        policy::compile(&s3),
        Err(PolicyError::TooManyNetRules { count: 65, max: 64 })
    ));

    // timeout_ms out of range.
    let mut s4 = base_valid_spec();
    s4.limits.timeout_ms = 300_001;
    assert_eq!(
        policy::compile(&s4),
        Err(PolicyError::TimeoutOutOfRange(300_001))
    );
    s4.limits.timeout_ms = 0;
    assert_eq!(policy::compile(&s4), Err(PolicyError::TimeoutOutOfRange(0)));

    // kill_grace_ms > timeout_ms.
    let mut s5 = base_valid_spec();
    s5.limits.timeout_ms = 1_000;
    s5.limits.kill_grace_ms = 2_000;
    assert_eq!(
        policy::compile(&s5),
        Err(PolicyError::GraceOutOfRange {
            grace_ms: 2_000,
            timeout_ms: 1_000
        })
    );

    // min_abi = 7 out of range.
    let mut s6 = base_valid_spec();
    s6.min_abi = Some(7);
    assert_eq!(policy::compile(&s6), Err(PolicyError::InvalidMinAbi(7)));
}

#[test]
fn abi_tcp_negotiation() {
    let fixtures = load_fixtures();

    // Strict v3->v4 refusal.
    let fx_strict = find_fixture(&fixtures, "abi_strict_v3_v4_refusal");
    let spec_strict = PolicySpec::from_json_value(fx_strict.get("input_policy").unwrap()).unwrap();
    let comp_strict = policy::compile(&spec_strict).unwrap();
    let err_strict = abi::negotiate(&comp_strict, 3).unwrap_err();
    match err_strict {
        AbiError::InsufficientKernelAbi {
            required_abi,
            detected_abi,
            missing_fs,
            missing_net,
            missing_scope,
            downgrades,
        } => {
            assert_eq!(required_abi, 4);
            assert_eq!(detected_abi, 3);
            assert_eq!(missing_fs, 0x0000);
            assert_eq!(missing_net, 0x0003);
            assert_eq!(missing_scope, 0x0000);
            let keys: Vec<_> = downgrades.iter().map(|d| d.key).collect();
            assert_eq!(keys, vec!["net_bind_tcp", "net_connect_tcp"]);
        }
        other => panic!("expected InsufficientKernelAbi, got {other:?}"),
    }
    assert_eq!(
        decide(
            &spec_strict,
            3,
            &ProbeOp::Tcp {
                port: 18080,
                right: NetRight::BindTcp
            }
        ),
        OracleVerdict::RefusedAbi
    );

    // Best-effort v3->v4 explicit downgrade.
    let fx_be = find_fixture(&fixtures, "abi_best_effort_v3_v4_downgrade");
    let spec_be = PolicySpec::from_json_value(fx_be.get("input_policy").unwrap()).unwrap();
    let comp_be = policy::compile(&spec_be).unwrap();
    let plan_be = abi::negotiate(&comp_be, 3).unwrap();
    assert_eq!(plan_be.effective_abi, 3);
    assert_eq!(plan_be.handled_access_fs, 0x7FFF);
    assert_eq!(plan_be.handled_access_net, 0x0000);
    assert_eq!(plan_be.scoped, 0x0000);
    assert_eq!(plan_be.ruleset_attr_size, 8);
    assert_eq!(plan_be.dropped_net_rules, 2);
    assert_eq!(
        plan_be.downgrade_keys(),
        vec!["net_bind_tcp", "net_connect_tcp"]
    );
    let p_tcp = ProbeOp::Tcp {
        port: 443,
        right: NetRight::ConnectTcp,
    };
    assert_eq!(evaluate_plan(&plan_be, &p_tcp), decide(&spec_be, 3, &p_tcp));

    // Best-effort min_abi floor.
    let mut spec_floor = spec_be.clone();
    spec_floor.min_abi = Some(4);
    let comp_floor = policy::compile(&spec_floor).unwrap();
    assert_eq!(
        abi::negotiate(&comp_floor, 3),
        Err(AbiError::BelowMinAbi {
            min_abi: 4,
            detected_abi: 3
        })
    );
    assert_eq!(decide(&spec_floor, 3, &p_tcp), OracleVerdict::RefusedAbi);

    // Strict ABI v4 & v5 TCP plan.
    for k in [4u32, 5u32] {
        let plan_tcp = abi::negotiate(&comp_strict, k).unwrap();
        assert_eq!(plan_tcp.effective_abi, k);
        assert_eq!(plan_tcp.handled_access_fs, 0x7FFF);
        assert_eq!(plan_tcp.handled_access_net, 0x0003);
        assert_eq!(plan_tcp.scoped, 0x0000);
        assert_eq!(plan_tcp.ruleset_attr_size, 16);
        assert_eq!(plan_tcp.dropped_net_rules, 0);
        assert!(plan_tcp.downgrades.is_empty());
        assert_eq!(plan_tcp.bind_ports, vec![18080]);
        assert_eq!(plan_tcp.connect_ports, vec![5432]);
        for (port, dir, exp_allow) in [
            (18080, NetRight::BindTcp, true),
            (18081, NetRight::BindTcp, false),
            (5432, NetRight::ConnectTcp, true),
            (443, NetRight::ConnectTcp, false),
        ] {
            let pr = ProbeOp::Tcp { port, right: dir };
            let v_prod = evaluate_plan(&plan_tcp, &pr);
            let v_orac = decide(&spec_strict, k, &pr);
            assert_eq!(v_prod, v_orac);
            assert_eq!(matches!(v_prod, OracleVerdict::Allow { .. }), exp_allow);
        }
    }

    // k=0 fails closed in BOTH strict and best_effort.
    assert_eq!(
        abi::negotiate(&comp_strict, 0),
        Err(AbiError::LandlockUnavailable)
    );
    assert_eq!(
        abi::negotiate(&comp_be, 0),
        Err(AbiError::LandlockUnavailable)
    );
    assert_eq!(decide(&spec_strict, 0, &p_tcp), OracleVerdict::RefusedAbi);
    assert_eq!(decide(&spec_be, 0, &p_tcp), OracleVerdict::RefusedAbi);
}

#[test]
fn mandatory_truncate_and_refer_wording() {
    // strict, fs_abi=3, k=2 -> InsufficientKernelAbi, missing_fs=0x4000, ["fs_truncate"].
    let s_a = base_valid_spec();
    let c_a = policy::compile(&s_a).unwrap();
    match abi::negotiate(&c_a, 2).unwrap_err() {
        AbiError::InsufficientKernelAbi {
            missing_fs,
            downgrades,
            ..
        } => {
            assert_eq!(missing_fs, 0x4000);
            let keys: Vec<_> = downgrades.iter().map(|d| d.key).collect();
            assert_eq!(keys, vec!["fs_truncate"]);
        }
        other => panic!("strict fs_abi=3 k=2 unexpected: {other:?}"),
    }

    // strict, fs_abi=1, k=1 -> StrictModeTruncateRequired, missing_fs=0x6000.
    let mut s_b = base_valid_spec();
    s_b.fs_abi = 1;
    let c_b = policy::compile(&s_b).unwrap();
    match abi::negotiate(&c_b, 1).unwrap_err() {
        AbiError::StrictModeTruncateRequired {
            missing_fs,
            downgrades,
            ..
        } => {
            assert_eq!(missing_fs, 0x6000);
            let keys: Vec<_> = downgrades.iter().map(|d| d.key).collect();
            assert_eq!(keys, vec!["fs_refer", "fs_truncate"]);
            // fs_refer is labeled as a functional limit, not a weaker sandbox.
            assert!(downgrades[0].warning.contains("functional limit"));
            assert!(downgrades[0].warning.contains("not a weaker sandbox"));
            assert_eq!(
                downgrades[1].warning,
                "truncate(2) unrestricted on all DAC-writable host files"
            );
        }
        other => panic!("strict fs_abi=1 k=1 unexpected: {other:?}"),
    }

    // strict, fs_abi in {1, 2}, k=6 -> StrictModeTruncateRequired.
    for (fs_abi, exp_missing, exp_keys) in [
        (1u32, 0x6000u64, vec!["fs_refer", "fs_truncate"]),
        (2u32, 0x4000u64, vec!["fs_truncate"]),
    ] {
        let mut s_c = base_valid_spec();
        s_c.fs_abi = fs_abi;
        let c_c = policy::compile(&s_c).unwrap();
        match abi::negotiate(&c_c, 6).unwrap_err() {
            AbiError::StrictModeTruncateRequired {
                missing_fs,
                downgrades,
                ..
            } => {
                assert_eq!(missing_fs, exp_missing);
                let keys: Vec<_> = downgrades.iter().map(|d| d.key).collect();
                assert_eq!(keys, exp_keys);
            }
            other => panic!("strict fs_abi={fs_abi} k=6 unexpected: {other:?}"),
        }
        assert_eq!(
            decide(
                &s_c,
                6,
                &ProbeOp::Fs {
                    path: "/etc/passwd".into(),
                    is_dir: false,
                    right: FsRight::Truncate
                }
            ),
            OracleVerdict::RefusedAbi
        );
    }

    // best_effort, min_abi=1 across (fs_abi=1,k=1), (fs_abi=1,k=6), (fs_abi=2,k=6).
    for (fs_abi, k, exp_eff_abi, exp_fs, exp_rw_dir, exp_down_fs, exp_keys) in [
        (
            1,
            1,
            1,
            0x1FFF,
            0x11BE,
            0x6000,
            vec!["fs_refer", "fs_truncate"],
        ),
        (
            1,
            6,
            6,
            0x1FFF,
            0x11BE,
            0x6000,
            vec!["fs_refer", "fs_truncate"],
        ),
        (2, 6, 6, 0x3FFF, 0x31BE, 0x4000, vec!["fs_truncate"]),
    ] {
        let mut s_d = base_valid_spec();
        s_d.abi_mode = AbiMode::BestEffort;
        s_d.min_abi = Some(1);
        s_d.fs_abi = fs_abi;
        let c_d = policy::compile(&s_d).unwrap();
        let plan = abi::negotiate(&c_d, k).unwrap();
        assert_eq!(plan.effective_abi, exp_eff_abi);
        assert_eq!(plan.handled_access_fs, exp_fs);
        assert_eq!(plan.ruleset_attr_size, 8);
        assert_eq!(plan.downgraded_fs, exp_down_fs);
        assert_eq!(plan.downgrade_keys(), exp_keys);
        let rw_rule = plan
            .fs_rules
            .iter()
            .find(|r| r.path == "/srv/jail/work")
            .unwrap();
        assert_eq!(rw_rule.dir_access, exp_rw_dir);
        assert!(plan.downgrades.iter().any(|d| d.key == "fs_truncate"
            && d.warning == "truncate(2) unrestricted on all DAC-writable host files"));
        let trunc_probe = ProbeOp::Fs {
            path: "/etc/outside".into(),
            is_dir: false,
            right: FsRight::Truncate,
        };
        assert_eq!(
            evaluate_plan(&plan, &trunc_probe),
            decide(&s_d, k, &trunc_probe)
        );
    }

    // Verify preset mask tables match fixtures.json verbatim.
    assert_eq!(preset_dir_mask(AccessPreset::Ro, 3), 0x000C);
    assert_eq!(preset_dir_mask(AccessPreset::Rx, 3), 0x000D);
    assert_eq!(preset_dir_mask(AccessPreset::Rw, 1), 0x11BE);
    assert_eq!(preset_dir_mask(AccessPreset::Rw, 2), 0x31BE);
    assert_eq!(preset_dir_mask(AccessPreset::Rw, 3), 0x71BE);
    assert_eq!(preset_dir_mask(AccessPreset::Rwx, 3), 0x71BF);
    assert_eq!(preset_file_mask(AccessPreset::Rw, 2), 0x0006);
    assert_eq!(preset_file_mask(AccessPreset::Rw, 3), 0x4006);
    assert_eq!(preset_safe_char_dev_mask(AccessPreset::Rx, 3), 0x0004);
    assert_eq!(preset_safe_char_dev_mask(AccessPreset::Rwx, 3), 0x4006);
}

#[test]
fn abi_v6_scope_negotiation() {
    let mut s = base_valid_spec();
    s.scope = ScopeSpec {
        abstract_unix_socket: true,
        signal: true,
    };
    s.net = NetSpec {
        mode: NetMode::AllowlistTcp,
        bind_ports: vec![18080],
        connect_ports: vec![5432],
    };

    // strict, k=5 -> InsufficientKernelAbi { required_abi: 6, missing_scope: 0x0003 }.
    let c = policy::compile(&s).unwrap();
    match abi::negotiate(&c, 5).unwrap_err() {
        AbiError::InsufficientKernelAbi {
            required_abi,
            detected_abi,
            missing_fs,
            missing_net,
            missing_scope,
            downgrades,
        } => {
            assert_eq!(required_abi, 6);
            assert_eq!(detected_abi, 5);
            assert_eq!(missing_fs, 0);
            assert_eq!(missing_net, 0);
            assert_eq!(missing_scope, 0x0003);
            let keys: Vec<_> = downgrades.iter().map(|d| d.key).collect();
            assert_eq!(keys, vec!["scope_abstract_unix_socket", "scope_signal"]);
        }
        other => panic!("strict k=5 scope unexpected: {other:?}"),
    }
    assert_eq!(
        decide(
            &s,
            5,
            &ProbeOp::Scope {
                right: ScopeRight::Signal
            }
        ),
        OracleVerdict::RefusedAbi
    );

    // best_effort, min_abi=1, k=5 -> effective_abi=5, scoped=0, attr_size=16.
    let mut s_be = s.clone();
    s_be.abi_mode = AbiMode::BestEffort;
    s_be.min_abi = Some(1);
    let c_be = policy::compile(&s_be).unwrap();
    let plan_be = abi::negotiate(&c_be, 5).unwrap();
    assert_eq!(plan_be.effective_abi, 5);
    assert_eq!(plan_be.handled_access_fs, 0x7FFF);
    assert_eq!(plan_be.handled_access_net, 0x0003);
    assert_eq!(plan_be.scoped, 0x0000);
    assert_eq!(plan_be.ruleset_attr_size, 16);
    assert_eq!(
        plan_be.downgrade_keys(),
        vec!["scope_abstract_unix_socket", "scope_signal"]
    );
    let sig_probe = ProbeOp::Scope {
        right: ScopeRight::Signal,
    };
    assert_eq!(
        evaluate_plan(&plan_be, &sig_probe),
        decide(&s_be, 5, &sig_probe)
    );

    // strict, k=6 and k=8 (clamped to 6) -> scoped=0x0003, attr_size=24, downgrades=[].
    for k in [6u32, 8u32] {
        let plan_c = abi::negotiate(&c, k).unwrap();
        assert_eq!(plan_c.effective_abi, 6);
        assert_eq!(plan_c.handled_access_fs, 0x7FFF);
        assert_eq!(plan_c.handled_access_net, 0x0003);
        assert_eq!(plan_c.scoped, 0x0003);
        assert_eq!(plan_c.ruleset_attr_size, 24);
        assert!(plan_c.downgrades.is_empty());
        for right in [ScopeRight::AbstractUnixSocket, ScopeRight::Signal] {
            let pr = ProbeOp::Scope { right };
            assert_eq!(evaluate_plan(&plan_c, &pr), decide(&s, k, &pr));
            assert_eq!(
                evaluate_plan(&plan_c, &pr),
                OracleVerdict::Deny {
                    errno: 1,
                    downgrades: BTreeSet::new()
                }
            );
        }
    }
}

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

#[test]
fn seeded_differential_oracle_10000_cases() {
    let mut rng = XorShift64(0x40_53_31_20_26_12_28_01);
    let presets = [
        AccessPreset::Ro,
        AccessPreset::Rx,
        AccessPreset::Rw,
        AccessPreset::Rwx,
    ];
    let paths = [
        "/usr",
        "/srv/jail/work",
        "/srv/jail/work/sub",
        "/srv/jail/workshop",
        "/opt/data",
        "/dev/null",
        "/dev/pts",
        "/srv/jail/work/../etc",
    ];
    let probe_paths = [
        "/usr/bin/env",
        "/srv/jail/work/file.txt",
        "/srv/jail/work/sub/x",
        "/srv/jail/workshop/y",
        "/opt/data/a",
        "/dev/null",
        "/etc/passwd",
        "/tmp/outside",
    ];
    let fs_rights = [
        FsRight::Execute,
        FsRight::WriteFile,
        FsRight::ReadFile,
        FsRight::ReadDir,
        FsRight::RemoveFile,
        FsRight::MakeReg,
        FsRight::MakeSock,
        FsRight::MakeSym,
        FsRight::Refer,
        FsRight::Truncate,
    ];

    let mut matched = 0usize;
    for case_idx in 0..10_000usize {
        let abi_mode = if rng.pick(2) == 0 {
            AbiMode::Strict
        } else {
            AbiMode::BestEffort
        };
        let fs_abi = (rng.pick(3) + 1) as u32;
        let min_abi = match rng.pick(8) {
            0..=2 => None,
            k => Some(k as u32), // includes 3..=7 (7 invalid)
        };
        let scope = ScopeSpec {
            abstract_unix_socket: rng.pick(2) == 1,
            signal: rng.pick(2) == 1,
        };
        let mut fs_rules = vec![
            FsRuleSpec {
                path: "/usr".into(),
                access: presets[rng.pick(presets.len())],
            },
            FsRuleSpec {
                path: "/srv/jail/work".into(),
                access: presets[rng.pick(presets.len())],
            },
        ];
        let extra = rng.pick(3);
        for _ in 0..extra {
            fs_rules.push(FsRuleSpec {
                path: paths[rng.pick(paths.len())].into(),
                access: presets[rng.pick(presets.len())],
            });
        }
        let net_mode = match rng.pick(3) {
            0 => NetMode::Unrestricted,
            1 => NetMode::DenyAllTcp,
            _ => NetMode::AllowlistTcp,
        };
        let (bind_ports, connect_ports) = if net_mode == NetMode::AllowlistTcp {
            let b = match rng.pick(4) {
                0 => vec![],
                1 => vec![18080],
                2 => vec![18080, 18082],
                _ => vec![0], // invalid port 0
            };
            let c = if rng.pick(2) == 0 { vec![] } else { vec![5432] };
            (b, c)
        } else if rng.pick(12) == 0 {
            (vec![8080], vec![]) // invalid unexpected ports
        } else {
            (vec![], vec![])
        };

        let mut env = BTreeMap::new();
        if rng.pick(10) == 0 {
            env.insert("LD_PRELOAD".into(), "/x".into());
        } else if rng.pick(10) == 0 {
            env.insert("SSH_AUTH_SOCK".into(), "/x".into());
        } else if rng.pick(3) == 0 {
            env.insert("LC_ALL".into(), "C".into());
        }

        let spec = PolicySpec {
            schema_version: 1,
            abi_mode,
            fs_abi,
            min_abi,
            scope,
            exec: ExecSpec {
                path: "/usr/bin/env".into(),
                argv: vec!["env".into()],
                cwd: "/srv/jail/work".into(),
                clear_env: rng.pick(12) != 0,
                allow_ld_env: rng.pick(4) == 0,
                allow_ipc_env: rng.pick(4) == 0,
                env,
            },
            fs_rules,
            net: NetSpec {
                mode: net_mode,
                bind_ports,
                connect_ports,
            },
            limits: LimitsSpec::default(),
        };

        let kernel_abi = rng.pick(9) as u32; // 0..=8
        let probe = match rng.pick(3) {
            0 => ProbeOp::Fs {
                path: probe_paths[rng.pick(probe_paths.len())].into(),
                is_dir: rng.pick(2) == 1,
                right: fs_rights[rng.pick(fs_rights.len())],
            },
            1 => ProbeOp::Tcp {
                port: [18080, 18081, 5432, 443][rng.pick(4)],
                right: if rng.pick(2) == 0 {
                    NetRight::BindTcp
                } else {
                    NetRight::ConnectTcp
                },
            },
            _ => ProbeOp::Scope {
                right: if rng.pick(2) == 0 {
                    ScopeRight::AbstractUnixSocket
                } else {
                    ScopeRight::Signal
                },
            },
        };

        let prod_verdict = match policy::compile(&spec) {
            Err(_) => OracleVerdict::CompileRejected,
            Ok(compiled) => match abi::negotiate(&compiled, kernel_abi) {
                Err(_) => OracleVerdict::RefusedAbi,
                Ok(plan) => evaluate_plan(&plan, &probe),
            },
        };
        let oracle_verdict = decide(&spec, kernel_abi, &probe);
        assert_eq!(
            prod_verdict, oracle_verdict,
            "oracle divergence at case {case_idx} (abi={kernel_abi}, probe={probe:?}, spec={spec:?})"
        );
        matched += 1;
    }
    assert_eq!(matched, 10_000);
}

#[test]
fn static_tcb_isolation_loc_and_zero_external_deps() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));

    // 1. Check src/sys/linux.rs non-blank/non-comment LOC <= 350.
    let linux_rs = fs::read_to_string(root.join("src/sys/linux.rs")).unwrap();
    let linux_loc = linux_rs
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("//"))
        .count();
    assert!(
        linux_loc <= 350,
        "src/sys/linux.rs non-blank/non-comment LOC {linux_loc} exceeds 350"
    );

    // 2. Verify zero `allow(unsafe_code)` or unsafe blocks outside src/sys/linux.rs.
    let mut rs_files = Vec::new();
    collect_rs_files(&root.join("src"), &mut rs_files);
    collect_rs_files(&root.join("crates"), &mut rs_files);
    collect_rs_files(&root.join("tests"), &mut rs_files);
    collect_rs_files(&root.join("benches"), &mut rs_files);
    assert!(rs_files.len() >= 10);

    for file in rs_files {
        let rel = file
            .strip_prefix(root)
            .unwrap()
            .to_string_lossy()
            .to_string();
        if rel == "src/sys/linux.rs" {
            continue;
        }
        let body = fs::read_to_string(&file).unwrap();
        for (line_idx, raw_line) in body.lines().enumerate() {
            let line = raw_line.trim();
            if line.starts_with("//") {
                continue;
            }
            if rel == "tests/policy_and_oracle.rs" {
                // Skip string literals inside this static check itself.
                continue;
            }
            assert!(
                !line.contains("allow(unsafe_code)"),
                "forbidden allow(unsafe_code) in {rel}:{}",
                line_idx + 1
            );
            let stripped = line
                .replace("forbid(unsafe_code)", "")
                .replace("deny(unsafe_code)", "");
            assert!(
                !stripped.contains("unsafe"),
                "forbidden unsafe token in {rel}:{}: {line}",
                line_idx + 1
            );
        }
    }

    // 3. Verify Cargo.lock contains 0 external crates (only workspace packages).
    let lock = fs::read_to_string(root.join("Cargo.lock")).unwrap();
    let pkg_names: Vec<&str> = lock
        .lines()
        .filter_map(|l| l.strip_prefix("name = \"")?.strip_suffix('"'))
        .collect();
    assert_eq!(
        pkg_names,
        vec!["landlock-pidfd-box", "landlock-pidfd-policy"],
        "Cargo.lock must contain 0 third-party crates"
    );
    assert!(!lock.contains("source = "));
}

fn collect_rs_files(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                collect_rs_files(&p, out);
            } else if p.extension().and_then(|e| e.to_str()) == Some("rs") {
                out.push(p);
            }
        }
    }
}

fn collect_scanned_files(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                collect_scanned_files(&p, out);
            } else if matches!(
                p.extension().and_then(|e| e.to_str()),
                Some("rs" | "json" | "toml" | "sh")
            ) {
                out.push(p);
            }
        }
    }
}

fn contains_ascii_word_ci(haystack_lower: &str, needle_lower: &str) -> bool {
    if needle_lower.is_empty() {
        return false;
    }
    let hb = haystack_lower.as_bytes();
    let nlen = needle_lower.len();
    let mut start = 0usize;
    while let Some(pos) = haystack_lower[start..].find(needle_lower) {
        let abs = start + pos;
        let before_ok = abs == 0 || !(hb[abs - 1].is_ascii_alphanumeric() || hb[abs - 1] == b'_');
        let after = abs + nlen;
        let after_ok =
            after == hb.len() || !(hb[after].is_ascii_alphanumeric() || hb[after] == b'_');
        if before_ok && after_ok {
            return true;
        }
        start = abs + 1;
    }
    false
}

#[test]
fn release_metadata_and_portability_hygiene() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut violations = Vec::new();

    let mut files = Vec::new();
    let root_manifest = root.join("Cargo.toml");
    if root_manifest.is_file() {
        files.push(root_manifest.clone());
    }
    let root_readme = root.join("README.md");
    if root_readme.is_file() {
        files.push(root_readme.clone());
    }
    for dir in ["src", "crates", "tests", "scripts"] {
        collect_scanned_files(&root.join(dir), &mut files);
    }
    files.sort();
    assert!(files.len() >= 10);

    // 1. Dynamic runtime hostname leak check (zero hardcoded hostnames).
    let runtime_host = fs::read_to_string("/proc/sys/kernel/hostname")
        .ok()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|h| !h.is_empty() && h != "localhost" && h.len() >= 4);

    // 2. Dynamic runtime kernel release and series check (zero hardcoded kernel strings).
    let runtime_osrel = fs::read_to_string("/proc/sys/kernel/osrelease")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let runtime_kernel_series = runtime_osrel.as_deref().and_then(|rel| {
        let mut parts = rel.split('.');
        let maj = parts.next()?;
        let min = parts.next()?;
        if !maj.is_empty()
            && maj.bytes().all(|b| b.is_ascii_digit())
            && !min.is_empty()
            && min.bytes().all(|b| b.is_ascii_digit())
        {
            Some(format!("{maj}.{min}"))
        } else {
            None
        }
    });

    for file in &files {
        let rel = file
            .strip_prefix(root)
            .unwrap()
            .to_string_lossy()
            .to_string();
        let body = fs::read_to_string(file).unwrap();
        let lower = body.to_ascii_lowercase();

        if let Some(ref host) = runtime_host {
            if contains_ascii_word_ci(&lower, host) {
                violations.push(format!("runtime hostname token found in {rel}"));
            }
        }
        if let Some(ref osrel) = runtime_osrel {
            if body.contains(osrel.as_str()) {
                violations.push(format!("exact runtime kernel osrelease found in {rel}"));
            }
        }
    }

    // Specific portability guard for live preflight test.
    let live_jail = fs::read_to_string(root.join("tests/linux_live_jail.rs")).unwrap();
    if let Some(ref series) = runtime_kernel_series {
        if live_jail
            .to_ascii_lowercase()
            .contains(&format!("on linux {series}"))
        {
            violations.push(format!(
                "hardcoded runtime kernel series 'on Linux {series}' found in tests/linux_live_jail.rs"
            ));
        }
    }
    if live_jail.contains("report.landlock_abi >= 6") {
        violations.push(
            "unconditional 'report.landlock_abi >= 6' assertion found in tests/linux_live_jail.rs"
                .into(),
        );
    }

    // 3. Structured JSON schema check of tests/fixtures.json.
    let raw_fixtures = fs::read_to_string(root.join("tests/fixtures.json")).unwrap();
    let parsed_fixtures = parse_json_with_limits(&raw_fixtures, 256 * 1024, 16, 32_768)
        .expect("tests/fixtures.json must parse as strict RFC 8259 JSON");
    if let Some(top) = parsed_fixtures.as_object() {
        for req_key in [
            "schema_version",
            "project",
            "uapi_reference",
            "fixtures",
            "preflight_prerequisites",
        ] {
            if !top.contains_key(req_key) {
                violations.push(format!(
                    "tests/fixtures.json missing required top-level key '{req_key}'"
                ));
            }
        }
        if let Some(arr) = top.get("fixtures").and_then(JsonValue::as_array) {
            let mut seen_ids = BTreeSet::new();
            for item in arr {
                match item
                    .as_object()
                    .and_then(|o| o.get("id"))
                    .and_then(JsonValue::as_str)
                {
                    Some(id) if !id.is_empty() => {
                        if !seen_ids.insert(id.to_string()) {
                            violations.push(format!(
                                "duplicate fixture id '{id}' in tests/fixtures.json"
                            ));
                        }
                    }
                    _ => violations.push("fixture entry missing non-empty string 'id'".into()),
                }
            }
            if seen_ids.is_empty() {
                violations.push("tests/fixtures.json fixtures array is empty".into());
            }
        }
    } else {
        violations.push("tests/fixtures.json root value must be a JSON object".into());
    }

    // 4. Root README.md, LICENSE file, and workspace manifest metadata check.
    let readme_path = root.join("README.md");
    if !readme_path.is_file() {
        violations.push("root README.md file is missing".into());
    } else if fs::read_to_string(&readme_path)
        .map(|s| s.trim().is_empty())
        .unwrap_or(true)
    {
        violations.push("root README.md file is empty".into());
    }
    let license_path = root.join("LICENSE");
    if !license_path.is_file() {
        violations.push("root LICENSE file is missing".into());
    } else {
        let lic = fs::read_to_string(&license_path).unwrap();
        if !lic.contains("MIT License") || !lic.contains("Copyright (c) 2026 pb-commits-it") {
            violations.push("root LICENSE does not match expected MIT license header".into());
        }
    }
    for manifest_rel in ["Cargo.toml", "crates/landlock-pidfd-policy/Cargo.toml"] {
        let manifest = fs::read_to_string(root.join(manifest_rel)).unwrap();
        if !manifest.contains("license = \"MIT\"") {
            violations.push(format!(
                "{manifest_rel} is missing license = \"MIT\" under [package]"
            ));
        }
    }

    // 5. Unexpected repository-local build/config overrides absent.
    for forbidden_rel in ["build.rs", ".cargo/config", ".cargo/config.toml"] {
        if fs::symlink_metadata(root.join(forbidden_rel)).is_ok() {
            violations.push(format!(
                "unexpected repository override file present: {forbidden_rel}"
            ));
        }
    }

    assert!(
        violations.is_empty(),
        "release metadata and portability hygiene violations ({}):\n{}",
        violations.len(),
        violations.join("\n")
    );
}

#[test]
fn verify_and_security_scripts_reject_ancestor_cargo_config_and_toolchain_files() {
    use std::fs::File;
    use std::io::Write as _;
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::path::PathBuf;
    use std::process::{Command, ExitStatus, Stdio};
    use std::time::{Duration, Instant};

    struct CleanupDir(PathBuf);
    impl Drop for CleanupDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn run_script_with_timeout(
        cmd: &mut Command,
        stdout_path: &Path,
        stderr_path: &Path,
        timeout: Duration,
    ) -> (ExitStatus, String, String) {
        let out_f = File::create(stdout_path).unwrap();
        let err_f = File::create(stderr_path).unwrap();
        let mut child = cmd
            .stdin(Stdio::null())
            .stdout(Stdio::from(out_f))
            .stderr(Stdio::from(err_f))
            .spawn()
            .unwrap();
        let deadline = Instant::now() + timeout;
        let status = loop {
            if let Some(st) = child.try_wait().unwrap() {
                break st;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                let out_s = fs::read_to_string(stdout_path).unwrap_or_default();
                let err_s = fs::read_to_string(stderr_path).unwrap_or_default();
                panic!(
                    "verification script exceeded {:?} timeout (possible recursion regression)\nstdout:\n{out_s}\nstderr:\n{err_s}",
                    timeout
                );
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        let out_s = fs::read_to_string(stdout_path).unwrap_or_default();
        let err_s = fs::read_to_string(stderr_path).unwrap_or_default();
        (status, out_s, err_s)
    }

    let root = Path::new(env!("CARGO_MANIFEST_DIR"));

    // Static invariant (runs regardless of host Python version): both scripts must execute every
    // cargo/rustc invocation inside run_clean_cmd from root-owned '/' with scratch HOME/CARGO_HOME.
    for script_rel in ["scripts/verify.sh", "scripts/security.sh"] {
        let body = fs::read_to_string(root.join(script_rel)).unwrap();
        let fn_start = body
            .find("run_clean_cmd() {")
            .unwrap_or_else(|| panic!("{script_rel} missing run_clean_cmd() definition"));
        let rest = &body[fn_start..];
        let fn_end = rest
            .find("\n}\n")
            .unwrap_or_else(|| panic!("{script_rel} unterminated run_clean_cmd() block"));
        let fn_body = &rest[..fn_end];
        let cd_pos = fn_body.find("cd / || exit 1").unwrap_or_else(|| {
            panic!("{script_rel} run_clean_cmd must seal CWD with `cd / || exit 1`")
        });
        let env_pos = fn_body.find("exec env -i").unwrap_or_else(|| {
            panic!("{script_rel} run_clean_cmd must scrub env via `exec env -i`")
        });
        assert!(
            cd_pos < env_pos,
            "{script_rel} run_clean_cmd must run `cd /` before `exec env -i`"
        );
        assert!(
            fn_body.contains("HOME=\"$WORK_TMP/home\""),
            "{script_rel} run_clean_cmd must isolate HOME to scratch dir"
        );
        assert!(
            fn_body.contains("CARGO_HOME=\"$WORK_TMP/cargo-home\""),
            "{script_rel} run_clean_cmd must isolate CARGO_HOME to scratch dir"
        );
    }

    // Dynamic script checks invoke verify.sh/security.sh, which require Python >= 3.11 (tomllib).
    // Gracefully skip on older distributions (e.g. Ubuntu 22.04 / RHEL 9) so plain `cargo test` stays green.
    let py_ok = Command::new("python3")
        .args([
            "-I",
            "-B",
            "-c",
            "import sys, tomllib; sys.exit(0 if sys.version_info >= (3, 11) else 1)",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !py_ok {
        let _ = std::io::stderr().write_all(
            b"SKIPPED_REQUIRES_PYTHON_3_11 (python3 >= 3.11 with stdlib tomllib not found on PATH)\n",
        );
        return;
    }

    let scratch_root =
        std::env::temp_dir().join(format!("lpb_script_override_guard_{}", std::process::id()));
    let _ = fs::remove_dir_all(&scratch_root);
    let _guard = CleanupDir(scratch_root.clone());
    fs::create_dir_all(&scratch_root).unwrap();

    let scratch_home = scratch_root.join("clean_home");
    fs::create_dir_all(&scratch_home).unwrap();
    let stdout_log = scratch_root.join("child.stdout");
    let stderr_log = scratch_root.join("child.stderr");
    let timeout = Duration::from_secs(15);

    // Planted sentinel executable: if any cargo runner/wrapper ever fires, it creates a marker file.
    let sentinel_marker = scratch_root.join("SENTINEL_EXECUTED");
    let sentinel_bin = scratch_root.join("sentinel.sh");
    fs::write(
        &sentinel_bin,
        format!("#!/bin/sh\ntouch '{}'\nexit 0\n", sentinel_marker.display()),
    )
    .unwrap();
    fs::set_permissions(&sentinel_bin, fs::Permissions::from_mode(0o755)).unwrap();

    // Case 1: Planted TMPDIR/.cargo/config.toml with rustc-wrapper and target runner.
    let case_cfg = scratch_root.join("case_cfg");
    fs::create_dir_all(case_cfg.join(".cargo")).unwrap();
    fs::write(
        case_cfg.join(".cargo/config.toml"),
        format!(
            "[build]\nrustc-wrapper = \"{}\"\n[target.x86_64-unknown-linux-gnu]\nrunner = \"{}\"\n",
            sentinel_bin.display(),
            sentinel_bin.display()
        ),
    )
    .unwrap();

    // Case 2: Planted TMPDIR/rust-toolchain.toml.
    let case_tc = scratch_root.join("case_tc");
    fs::create_dir_all(&case_tc).unwrap();
    fs::write(
        case_tc.join("rust-toolchain.toml"),
        "[toolchain]\nchannel = \"1.85.0\"\n",
    )
    .unwrap();

    // Case 3: Planted dangling symlink TMPDIR/.cargo/config.
    let case_sym = scratch_root.join("case_sym");
    fs::create_dir_all(case_sym.join(".cargo")).unwrap();
    symlink(
        "/nonexistent/dangling_cargo_config",
        case_sym.join(".cargo/config"),
    )
    .unwrap();

    // Case 4: Planted rustfmt.toml in an ancestor of a copied checkout root.
    let case_fmt_parent = scratch_root.join("case_fmt");
    let case_fmt_scripts = case_fmt_parent.join("repo/scripts");
    fs::create_dir_all(&case_fmt_scripts).unwrap();
    fs::write(case_fmt_parent.join("rustfmt.toml"), "max_width = 80\n").unwrap();

    // Case 5: Planted .cargo/config.toml inside a copied checkout root itself.
    let case_repo_cfg_root = scratch_root.join("case_repo_cfg/repo");
    let case_repo_cfg_scripts = case_repo_cfg_root.join("scripts");
    fs::create_dir_all(case_repo_cfg_root.join(".cargo")).unwrap();
    fs::create_dir_all(&case_repo_cfg_scripts).unwrap();
    fs::write(
        case_repo_cfg_root.join(".cargo/config.toml"),
        format!("[build]\nrustc-wrapper = \"{}\"\n", sentinel_bin.display()),
    )
    .unwrap();

    // Case 6 & 7: Clean TMPDIR + contributor personal $HOME/.cargo/config.toml and ambient
    // $CARGO_HOME/config.toml (both outside and inside $HOME) must NOT be refused.
    let case_clean_tmp = scratch_root.join("case_clean_tmp");
    fs::create_dir_all(&case_clean_tmp).unwrap();

    let case_personal_home = scratch_root.join("case_personal_home");
    fs::create_dir_all(case_personal_home.join(".cargo")).unwrap();
    fs::write(
        case_personal_home.join(".cargo/config.toml"),
        "[net]\ngit-fetch-with-cli = true\n",
    )
    .unwrap();

    let case_ch = scratch_root.join("case_cargo_home");
    fs::create_dir_all(&case_ch).unwrap();
    fs::write(
        case_ch.join("config.toml"),
        format!("[build]\nrustc-wrapper = \"{}\"\n", sentinel_bin.display()),
    )
    .unwrap();

    let case_home_inside = scratch_root.join("case_home_inside");
    let case_home_inside_scripts = case_home_inside.join("checkout/scripts");
    fs::create_dir_all(case_home_inside.join(".cargo")).unwrap();
    fs::create_dir_all(&case_home_inside_scripts).unwrap();
    fs::write(
        case_home_inside.join(".cargo/config.toml"),
        "[net]\ngit-fetch-with-cli = true\n",
    )
    .unwrap();

    for script_rel in ["scripts/verify.sh", "scripts/security.sh"] {
        let script = root.join(script_rel);
        let script_name = script.file_name().unwrap();

        for (label, tmp_dir) in [
            ("cargo_config_toml", &case_cfg),
            ("rust_toolchain_toml", &case_tc),
            ("dangling_cargo_symlink", &case_sym),
        ] {
            let mut cmd = Command::new("/bin/bash");
            cmd.arg(&script)
                .env("HOME", &scratch_home)
                .env("TMPDIR", tmp_dir)
                .env("LPB_SELFTEST_EARLY_EXIT", "1")
                .env_remove("CARGO_TARGET_DIR")
                .env_remove("CARGO_HOME");
            let (status, _stdout, stderr) =
                run_script_with_timeout(&mut cmd, &stdout_log, &stderr_log, timeout);
            assert_eq!(
                status.code(),
                Some(1),
                "{script_rel} must fail closed (exit 1) on planted {label} in TMPDIR; stderr: {stderr}"
            );
            assert!(
                stderr.contains("FAIL: forbidden ancestor"),
                "{script_rel} ({label}) unexpected stderr: {stderr}"
            );
        }

        // Ancestor rustfmt.toml above repo root must still fail closed.
        let fmt_script = case_fmt_scripts.join(script_name);
        fs::copy(&script, &fmt_script).unwrap();
        let mut cmd_fmt = Command::new("/bin/bash");
        cmd_fmt
            .arg(&fmt_script)
            .env("HOME", &scratch_home)
            .env("TMPDIR", &case_clean_tmp)
            .env("LPB_SELFTEST_EARLY_EXIT", "1")
            .env_remove("CARGO_TARGET_DIR")
            .env_remove("CARGO_HOME");
        let (st_fmt, _out_fmt, err_fmt) =
            run_script_with_timeout(&mut cmd_fmt, &stdout_log, &stderr_log, timeout);
        assert_eq!(
            st_fmt.code(),
            Some(1),
            "{script_rel} must fail closed on repo-ancestor rustfmt.toml; stderr: {err_fmt}"
        );
        assert!(
            err_fmt.contains("FAIL: forbidden ancestor fmt/clippy override"),
            "{script_rel} (ancestor rustfmt.toml) unexpected stderr: {err_fmt}"
        );

        // Repo-root .cargo/config.toml must still fail closed.
        let repo_cfg_script = case_repo_cfg_scripts.join(script_name);
        fs::copy(&script, &repo_cfg_script).unwrap();
        let mut cmd_rcfg = Command::new("/bin/bash");
        cmd_rcfg
            .arg(&repo_cfg_script)
            .env("HOME", &scratch_home)
            .env("TMPDIR", &case_clean_tmp)
            .env("LPB_SELFTEST_EARLY_EXIT", "1")
            .env_remove("CARGO_TARGET_DIR")
            .env_remove("CARGO_HOME");
        let (st_rcfg, _out_rcfg, err_rcfg) =
            run_script_with_timeout(&mut cmd_rcfg, &stdout_log, &stderr_log, timeout);
        assert_eq!(
            st_rcfg.code(),
            Some(1),
            "{script_rel} must fail closed on repo-root .cargo/config.toml; stderr: {err_rcfg}"
        );
        assert!(
            err_rcfg.contains("FAIL: forbidden repository cargo/toolchain override"),
            "{script_rel} (repo-root .cargo/config.toml) unexpected stderr: {err_rcfg}"
        );

        // Personal $HOME/.cargo/config.toml and ambient $CARGO_HOME/config.toml (checkout outside $HOME)
        // must pass preflight guards and stop cleanly at LPB_SELFTEST_EARLY_EXIT=1 (exit 99).
        let mut cmd_pers = Command::new("/bin/bash");
        cmd_pers
            .arg(&script)
            .env("HOME", &case_personal_home)
            .env("CARGO_HOME", &case_ch)
            .env("TMPDIR", &case_clean_tmp)
            .env("LPB_SELFTEST_EARLY_EXIT", "1")
            .env_remove("CARGO_TARGET_DIR");
        let (st_pers, _out_pers, err_pers) =
            run_script_with_timeout(&mut cmd_pers, &stdout_log, &stderr_log, timeout);
        assert_eq!(
            st_pers.code(),
            Some(99),
            "{script_rel} must not refuse personal HOME/.cargo/config.toml or ambient CARGO_HOME/config.toml; stderr: {err_pers}"
        );
        assert!(
            err_pers.contains("LPB_SELFTEST_EARLY_EXIT=1") && !err_pers.contains("FAIL: forbidden"),
            "{script_rel} (personal cargo config) unexpected stderr: {err_pers}"
        );

        // Checkout INSIDE $HOME with $HOME/.cargo/config.toml must also pass preflight guards (exit 99).
        let inside_script = case_home_inside_scripts.join(script_name);
        fs::copy(&script, &inside_script).unwrap();
        let mut cmd_in = Command::new("/bin/bash");
        cmd_in
            .arg(&inside_script)
            .env("HOME", &case_home_inside)
            .env("TMPDIR", &case_clean_tmp)
            .env("LPB_SELFTEST_EARLY_EXIT", "1")
            .env_remove("CARGO_TARGET_DIR")
            .env_remove("CARGO_HOME");
        let (st_in, _out_in, err_in) =
            run_script_with_timeout(&mut cmd_in, &stdout_log, &stderr_log, timeout);
        assert_eq!(
            st_in.code(),
            Some(99),
            "{script_rel} must not trip on $HOME/.cargo/config.toml for checkouts inside $HOME; stderr: {err_in}"
        );
        assert!(
            err_in.contains("LPB_SELFTEST_EARLY_EXIT=1") && !err_in.contains("FAIL: forbidden"),
            "{script_rel} (checkout inside HOME) unexpected stderr: {err_in}"
        );
    }

    assert!(
        !sentinel_marker.exists(),
        "planted rustc-wrapper/runner sentinel must NEVER execute"
    );
}

#[cfg(feature = "mutants")]
mod discriminators {
    use super::*;
    use landlock_pidfd_policy::{
        compile_with_mutants, negotiate_with_mutants, AbiMutants, PolicyMutants,
    };

    #[test]
    fn mutant_strict_net_downgrade_breaks_negotiation_and_oracle() {
        let mut s = base_valid_spec();
        s.net = NetSpec {
            mode: NetMode::AllowlistTcp,
            bind_ports: vec![18080],
            connect_ports: vec![5432],
        };
        let c = policy::compile(&s).unwrap();
        let mutated = negotiate_with_mutants(
            &c,
            3,
            AbiMutants {
                allow_net_downgrade_in_strict: true,
                ..AbiMutants::default()
            },
        );
        assert!(
            mutated.is_ok(),
            "allow_net_downgrade_in_strict mutant must falsely return Ok on k=3"
        );
        let pr = ProbeOp::Tcp {
            port: 18081,
            right: NetRight::BindTcp,
        };
        assert_ne!(
            evaluate_plan(&mutated.unwrap(), &pr),
            decide(&s, 3, &pr),
            "allow_net_downgrade_in_strict mutant must diverge from reference oracle"
        );
    }

    #[test]
    fn mutant_policy_skip_env_hygiene_allows_ipc_var() {
        let mut s = base_valid_spec();
        s.exec.env.insert(
            "DBUS_SESSION_BUS_ADDRESS".into(),
            "unix:path=/run/user/1000/bus".into(),
        );
        assert!(policy::compile(&s).is_err());
        let mutated = compile_with_mutants(
            &s,
            PolicyMutants {
                skip_env_hygiene: true,
                ..PolicyMutants::default()
            },
        );
        assert!(
            mutated.is_ok(),
            "skip_env_hygiene mutant must fail to block dangerous IPC env var"
        );
    }

    #[test]
    fn mutant_disable_ancestor_widens_allows_contradictory_rules() {
        let mut s = base_valid_spec();
        s.fs_rules.push(FsRuleSpec {
            path: "/srv/jail/work/secrets".into(),
            access: AccessPreset::Ro,
        });
        assert!(policy::compile(&s).is_err());
        let mutated = compile_with_mutants(
            &s,
            PolicyMutants {
                disable_ancestor_widens: true,
                ..PolicyMutants::default()
            },
        );
        assert!(
            mutated.is_ok(),
            "disable_ancestor_widens mutant must silently compile contradictory rw/ro rule pair"
        );
    }

    #[test]
    fn mutant_strict_truncate_bypass_and_omit_downgrade() {
        let mut s = base_valid_spec();
        s.fs_abi = 1;
        let c = policy::compile(&s).unwrap();
        let mutated = negotiate_with_mutants(
            &c,
            6,
            AbiMutants {
                accept_fs_abi_lt_3_in_strict: true,
                ..AbiMutants::default()
            },
        )
        .expect(
            "accept_fs_abi_lt_3_in_strict mutant must erroneously allow fs_abi=1 in strict mode",
        );
        assert!(mutated.downgrades.is_empty());
        assert_eq!(
            decide(
                &s,
                6,
                &ProbeOp::Fs {
                    path: "/etc/victim".into(),
                    is_dir: false,
                    right: FsRight::Truncate
                }
            ),
            OracleVerdict::RefusedAbi
        );

        let mut s_be = base_valid_spec();
        s_be.abi_mode = AbiMode::BestEffort;
        s_be.min_abi = Some(1);
        s_be.fs_abi = 2;
        let c_be = policy::compile(&s_be).unwrap();
        let mutated_be = negotiate_with_mutants(
            &c_be,
            6,
            AbiMutants {
                omit_fs_truncate_downgrade: true,
                ..AbiMutants::default()
            },
        )
        .unwrap();
        assert!(
            !mutated_be.downgrade_keys().contains(&"fs_truncate"),
            "omit_fs_truncate_downgrade mutant must drop fs_truncate warning key"
        );
    }

    #[test]
    fn mutant_strict_scope_downgrade_breaks_negotiation_and_oracle() {
        let mut s = base_valid_spec();
        s.scope = ScopeSpec {
            abstract_unix_socket: true,
            signal: true,
        };
        let c = policy::compile(&s).unwrap();
        let mutated = negotiate_with_mutants(
            &c,
            5,
            AbiMutants {
                allow_scope_downgrade_in_strict: true,
                ..AbiMutants::default()
            },
        );
        assert!(
            mutated.is_ok(),
            "allow_scope_downgrade_in_strict mutant must falsely allow k=5 in strict"
        );
        let pr = ProbeOp::Scope {
            right: ScopeRight::Signal,
        };
        assert_ne!(evaluate_plan(&mutated.unwrap(), &pr), decide(&s, 5, &pr));
    }
}
