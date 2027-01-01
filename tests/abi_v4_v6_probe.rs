#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::io::Write;
use std::process::{Command, Stdio};

use landlock_pidfd_box::runner::probe_host_abi;
use landlock_pidfd_box::{build_ruleset, MockSysOps, MockSyscall};
use landlock_pidfd_policy::{
    abi, escape_display, is_hazardous_codepoint, parse_json, policy, to_canonical_json, AbiError,
    AbiFeature, AbiFeatureMatrix, AbiFeatureSupport, AbiMode, AbiProbeStatus, AbiProbeSummary,
    AccessPreset, DegradationSeverity, ErrataDiagnostics, ExecSpec, FsRuleSpec, JsonValue,
    LimitsSpec, NetMode, NetSpec, PolicySpec, ScopeSpec, NET_BIND_TCP, NET_CONNECT_TCP,
};

fn box_bin() -> &'static str {
    env!("CARGO_BIN_EXE_landlock-pidfd-box")
}

fn sample_dual_port_policy(abi_mode: AbiMode, fs_abi: u32) -> PolicySpec {
    PolicySpec {
        schema_version: 1,
        abi_mode,
        fs_abi,
        min_abi: None,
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
            mode: NetMode::AllowlistTcp,
            bind_ports: vec![8080, 9000],
            connect_ports: vec![443, 8080],
        },
        limits: LimitsSpec::default(),
    }
}

#[test]
fn abi_feature_matrix_v0_through_v7_and_ioctl_dev_unhandled() {
    for abi_ver in 0u32..=7 {
        let matrix = AbiFeatureMatrix::for_abi(abi_ver);
        assert_eq!(matrix.detected_abi, abi_ver);
        assert_eq!(matrix.effective_abi, abi_ver.min(abi::MAX_SUPPORTED_ABI));
        assert_eq!(matrix.features.len(), 7);

        let by_feat = |target: AbiFeature| {
            matrix
                .features
                .iter()
                .find(|entry| entry.feature == target)
                .unwrap()
        };

        assert_eq!(
            by_feat(AbiFeature::FsBasic).support,
            if abi_ver >= 1 {
                AbiFeatureSupport::Supported
            } else {
                AbiFeatureSupport::UnsupportedByKernel
            }
        );
        assert_eq!(
            by_feat(AbiFeature::FsRefer).support,
            if abi_ver >= 2 {
                AbiFeatureSupport::Supported
            } else {
                AbiFeatureSupport::UnsupportedByKernel
            }
        );
        assert_eq!(
            by_feat(AbiFeature::FsTruncate).support,
            if abi_ver >= 3 {
                AbiFeatureSupport::Supported
            } else {
                AbiFeatureSupport::UnsupportedByKernel
            }
        );
        let net_entry = by_feat(AbiFeature::NetTcp);
        assert_eq!(
            net_entry.support,
            if abi_ver >= 4 {
                AbiFeatureSupport::Supported
            } else {
                AbiFeatureSupport::UnsupportedByKernel
            }
        );
        assert!(net_entry.note.contains("IPPROTO_TCP"));
        assert!(net_entry.note.contains("MPTCP"));
        assert!(net_entry.note.contains("SCTP"));

        let ioctl_entry = by_feat(AbiFeature::FsIoctlDev);
        assert_eq!(
            ioctl_entry.support,
            if abi_ver >= 5 {
                AbiFeatureSupport::KernelSupportedEngineUnhandled
            } else {
                AbiFeatureSupport::UnsupportedByKernel
            }
        );
        assert!(ioctl_entry.note.contains("/dev"));

        assert_eq!(
            by_feat(AbiFeature::ScopeAbstractUnixSocket).support,
            if abi_ver >= 6 {
                AbiFeatureSupport::Supported
            } else {
                AbiFeatureSupport::UnsupportedByKernel
            }
        );
        assert_eq!(
            by_feat(AbiFeature::ScopeSignal).support,
            if abi_ver >= 6 {
                AbiFeatureSupport::Supported
            } else {
                AbiFeatureSupport::UnsupportedByKernel
            }
        );
    }
}

#[test]
fn errata_diagnostics_bits_0_1_and_unknown_passthrough() {
    let unsup = ErrataDiagnostics::from_probe(6, None);
    assert_eq!(unsup.raw_mask, None);
    assert_eq!(unsup.abi4_tcp_family_erratum_patched, None);
    assert_eq!(unsup.abi6_scope_signal_erratum_patched, None);
    assert_eq!(unsup.unknown_errata_bits, 0);
    assert!(!unsup.notes.is_empty());

    let none_patched = ErrataDiagnostics::from_probe(6, Some(0));
    assert_eq!(none_patched.abi4_tcp_family_erratum_patched, Some(false));
    assert_eq!(none_patched.abi6_scope_signal_erratum_patched, Some(false));
    assert_eq!(none_patched.unknown_errata_bits, 0);
    assert!(none_patched.notes.iter().any(|n| n.contains("Advisory")));

    let bit0_only = ErrataDiagnostics::from_probe(6, Some(0x1));
    assert_eq!(bit0_only.abi4_tcp_family_erratum_patched, Some(true));
    assert_eq!(bit0_only.abi6_scope_signal_erratum_patched, Some(false));

    let both_plus_extra = ErrataDiagnostics::from_probe(6, Some(0x103));
    assert_eq!(both_plus_extra.abi4_tcp_family_erratum_patched, Some(true));
    assert_eq!(
        both_plus_extra.abi6_scope_signal_erratum_patched,
        Some(true)
    );
    assert_eq!(both_plus_extra.unknown_errata_bits, 0x100);
    let summary = AbiProbeSummary::from_values(6, Some(0x103));
    assert_eq!(summary.errata_probe_status, AbiProbeStatus::Ok);
    let parsed = parse_json(&summary.to_canonical_json()).unwrap();
    let obj = parsed.as_object().unwrap();
    assert_eq!(
        obj.get("unknown_errata_bits").and_then(JsonValue::as_str),
        Some("0x100")
    );
    assert_eq!(
        obj.get("errata_probe_status").and_then(JsonValue::as_str),
        Some("ok")
    );
}

#[test]
fn merged_net_rules_deduplicate_dual_direction_port_into_single_syscall() {
    let spec = sample_dual_port_policy(AbiMode::Strict, 3);
    let compiled = policy::compile(&spec).unwrap();
    let plan = abi::negotiate(&compiled, 6).unwrap();

    assert_eq!(plan.net_rules().len(), 3);
    assert_eq!(plan.net_rules()[0].port, 443);
    assert_eq!(plan.net_rules()[0].allowed_access, NET_CONNECT_TCP);
    assert_eq!(plan.net_rules()[1].port, 8080);
    assert_eq!(
        plan.net_rules()[1].allowed_access,
        NET_BIND_TCP | NET_CONNECT_TCP
    );
    assert_eq!(plan.net_rules()[2].port, 9000);
    assert_eq!(plan.net_rules()[2].allowed_access, NET_BIND_TCP);

    let mock = MockSysOps::new(6, true);
    let _ruleset = build_ruleset(&mock, &plan).unwrap();
    let net_calls: Vec<(u64, u64)> = mock
        .trace()
        .into_iter()
        .filter_map(|ev| match ev {
            MockSyscall::AddNetRule {
                allowed_access,
                port,
            } => Some((port, allowed_access)),
            _ => None,
        })
        .collect();
    assert_eq!(
        net_calls,
        vec![
            (443, NET_CONNECT_TCP),
            (8080, NET_BIND_TCP | NET_CONNECT_TCP),
            (9000, NET_BIND_TCP),
        ],
        "dual-direction port 8080 must emit exactly one merged LANDLOCK_RULE_NET_PORT syscall"
    );

    let parsed = parse_json(&plan.to_canonical_json()).unwrap();
    let net_rules_json = parsed
        .as_object()
        .unwrap()
        .get("net_rules")
        .and_then(JsonValue::as_array)
        .unwrap();
    assert_eq!(net_rules_json.len(), 3);
}

#[test]
fn degradation_diagnostics_on_best_effort_plan_and_strict_abi_error() {
    let be_spec = sample_dual_port_policy(AbiMode::BestEffort, 3);
    let be_compiled = policy::compile(&be_spec).unwrap();
    let plan_v1 = abi::negotiate(&be_compiled, 1).unwrap();
    let diags = plan_v1.degradation_diagnostics();
    assert_eq!(diags.len(), 6);

    let refer = diags.iter().find(|d| d.key == "fs_refer").unwrap();
    assert_eq!(refer.severity, DegradationSeverity::Info);
    assert!(!refer.security_impact);
    assert_eq!(refer.required_abi, 2);

    let trunc = diags.iter().find(|d| d.key == "fs_truncate").unwrap();
    assert_eq!(trunc.severity, DegradationSeverity::Critical);
    assert!(trunc.security_impact);
    assert_eq!(trunc.required_abi, 3);

    let unix_scope = diags
        .iter()
        .find(|d| d.key == "scope_abstract_unix_socket")
        .unwrap();
    assert_eq!(unix_scope.severity, DegradationSeverity::Warning);
    assert_eq!(unix_scope.required_abi, 6);

    let sig_scope = diags.iter().find(|d| d.key == "scope_signal").unwrap();
    assert_eq!(sig_scope.severity, DegradationSeverity::Critical);
    assert_eq!(sig_scope.required_abi, 6);

    let parsed = parse_json(&plan_v1.to_canonical_json()).unwrap();
    let diag_arr = parsed
        .as_object()
        .unwrap()
        .get("degradation_diagnostics")
        .and_then(JsonValue::as_array)
        .unwrap();
    assert_eq!(diag_arr.len(), 6);

    let strict_spec = sample_dual_port_policy(AbiMode::Strict, 3);
    let strict_compiled = policy::compile(&strict_spec).unwrap();
    let err_v3 = abi::negotiate(&strict_compiled, 3).unwrap_err();
    let err_diags = err_v3.degradation_diagnostics();
    assert_eq!(err_diags.len(), 4);
    assert!(err_diags.iter().any(|d| d.key == "net_bind_tcp"));
    assert!(err_diags.iter().any(|d| d.key == "scope_signal"));

    let unavail = AbiError::LandlockUnavailable.degradation_diagnostics();
    assert_eq!(unavail.len(), 1);
    assert_eq!(unavail[0].key, "landlock_unavailable");
    assert_eq!(unavail[0].severity, DegradationSeverity::Critical);

    let below = AbiError::BelowMinAbi {
        min_abi: 6,
        detected_abi: 3,
    }
    .degradation_diagnostics();
    assert_eq!(below.len(), 1);
    assert_eq!(below[0].key, "below_min_abi");
    assert_eq!(below[0].required_abi, 6);
}

#[test]
fn hazardous_codepoint_json_roundtrip_and_display_escaping() {
    let samples = [
        '\u{0000}',
        '\u{001F}',
        '\u{007F}',
        '\u{0085}',
        '\u{009F}',
        '\u{00AD}',
        '\u{061C}',
        '\u{180E}',
        '\u{200B}',
        '\u{200D}',
        '\u{200E}',
        '\u{2028}',
        '\u{2029}',
        '\u{202E}',
        '\u{2060}',
        '\u{2066}',
        '\u{206F}',
        '\u{FDD0}',
        '\u{FDEF}',
        '\u{FEFF}',
        '\u{FFF9}',
        '\u{FFFE}',
        '\u{FFFF}',
        '\u{1FFFE}',
        '\u{E0001}',
        '\u{E0041}',
    ];
    for ch in samples {
        assert!(
            is_hazardous_codepoint(ch),
            "expected U+{:X} to be hazardous",
            ch as u32
        );
    }
    for safe_ch in ['a', 'Z', '0', '/', '-', '_', '.', ' ', 'é', '中'] {
        assert!(
            !is_hazardous_codepoint(safe_ch),
            "expected U+{:X} to be non-hazardous",
            safe_ch as u32
        );
    }

    let payload = "pre\u{202E}a\u{200B}b\u{007F}\u{2028}\u{FEFF}\u{E0041}post";
    let encoded = to_canonical_json(&JsonValue::Str(payload.into()));
    assert!(encoded.contains("\\u202e"));
    assert!(encoded.contains("\\u200b"));
    assert!(encoded.contains("\\u007f"));
    assert!(encoded.contains("\\u2028"));
    assert!(encoded.contains("\\ufeff"));
    assert!(encoded.contains("\\udb40\\udc41"));
    assert!(
        !encoded
            .trim_end_matches('\n')
            .chars()
            .any(is_hazardous_codepoint),
        "canonical JSON must not emit raw hazardous codepoints: {encoded:?}"
    );
    let roundtrip = parse_json(&encoded).unwrap();
    assert_eq!(roundtrip, JsonValue::Str(payload.into()));

    let displayed = escape_display(payload);
    assert!(displayed.contains("\\u202e"));
    assert!(displayed.contains("\\u200b"));
    assert!(displayed.contains("\\u007f"));
    assert!(displayed.contains("\\u{e0041}"));
    assert!(!displayed.chars().any(is_hazardous_codepoint));
}

#[test]
fn live_host_probe_abi_and_errata_matches_cli() {
    let live = probe_host_abi();
    assert!(live.detected_abi >= 1, "host Landlock ABI should be >= 1");

    let out = Command::new(box_bin()).arg("probe").output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    let txt = String::from_utf8(out.stdout).unwrap();
    let parsed = parse_json(&txt).unwrap();
    let obj = parsed.as_object().unwrap();
    assert_eq!(
        obj.get("detected_abi").and_then(JsonValue::as_i64),
        Some(live.detected_abi as i64)
    );
    assert_eq!(
        obj.get("errata_probe_status").and_then(JsonValue::as_str),
        Some(live.errata_probe_status.as_str())
    );
    assert!(obj.contains_key("feature_matrix"));
    assert!(obj.contains_key("errata_notes"));

    let sim = Command::new(box_bin())
        .args(["probe", "--kernel-abi", "6"])
        .output()
        .unwrap();
    assert_eq!(sim.status.code(), Some(0));
    let sim_txt = String::from_utf8(sim.stdout).unwrap();
    let sim_parsed = parse_json(&sim_txt).unwrap();
    let sim_obj = sim_parsed.as_object().unwrap();
    assert_eq!(
        sim_obj.get("detected_abi").and_then(JsonValue::as_i64),
        Some(6)
    );
    assert_eq!(
        sim_obj
            .get("errata_probe_status")
            .and_then(JsonValue::as_str),
        Some("unsupported")
    );

    let bad = Command::new(box_bin())
        .args(["probe", "--kernel-abi", "not_a_number"])
        .output()
        .unwrap();
    assert_eq!(bad.status.code(), Some(64));
}

#[test]
fn cli_error_json_sanitizes_hazardous_input_and_plan_emits_additive_fields() {
    let hostile_sub = "bad\u{202E}\u{200B}\u{007F}cmd";
    let err_out = Command::new(box_bin()).arg(hostile_sub).output().unwrap();
    assert_eq!(err_out.status.code(), Some(64));
    let stderr_txt = String::from_utf8(err_out.stderr).unwrap();
    assert!(
        !stderr_txt
            .trim_end_matches('\n')
            .chars()
            .any(is_hazardous_codepoint),
        "CLI error JSON must not emit raw hazardous chars: {stderr_txt:?}"
    );
    let parsed_err = parse_json(&stderr_txt).unwrap();
    let msg = parsed_err
        .as_object()
        .unwrap()
        .get("message")
        .and_then(JsonValue::as_str)
        .unwrap();
    assert!(
        !msg.chars().any(is_hazardous_codepoint),
        "decoded CLI error message must remain display-sanitized: {msg:?}"
    );

    let spec = sample_dual_port_policy(AbiMode::Strict, 3);
    let spec_json = to_canonical_json(&spec.to_json_value());
    let mut child = Command::new(box_bin())
        .args(["plan", "-", "--kernel-abi", "6"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(spec_json.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    let plan_txt = String::from_utf8(out.stdout).unwrap();
    let plan_val = parse_json(&plan_txt).unwrap();
    let plan_obj = plan_val.as_object().unwrap();
    assert!(plan_obj.contains_key("net_rules"));
    assert!(plan_obj.contains_key("degradation_diagnostics"));
}

#[cfg(feature = "mutants")]
mod discriminators {
    use super::*;
    use landlock_pidfd_policy::{
        escape_json_with_mutants, negotiate_with_mutants, AbiMutants, SanitizeMutants,
    };

    #[test]
    fn mutant_merged_net_rule_drops_connect_bit() {
        let spec = sample_dual_port_policy(AbiMode::Strict, 3);
        let compiled = policy::compile(&spec).unwrap();

        let prod_plan = abi::negotiate(&compiled, 6).unwrap();
        let prod_8080 = prod_plan
            .net_rules()
            .iter()
            .find(|r| r.port == 8080)
            .unwrap();
        assert_eq!(prod_8080.allowed_access, NET_BIND_TCP | NET_CONNECT_TCP);

        let mut_plan = negotiate_with_mutants(
            &compiled,
            6,
            AbiMutants {
                drop_merged_net_connect_bit: true,
                ..AbiMutants::default()
            },
        )
        .unwrap();
        let mut_8080 = mut_plan
            .net_rules()
            .iter()
            .find(|r| r.port == 8080)
            .unwrap();
        assert_eq!(
            mut_8080.allowed_access, NET_BIND_TCP,
            "drop_merged_net_connect_bit mutant must strip NET_CONNECT_TCP from dual-direction port 8080"
        );
        assert_ne!(mut_8080.allowed_access, prod_8080.allowed_access);

        let mock = MockSysOps::new(6, true);
        let _ruleset = build_ruleset(&mock, &mut_plan).unwrap();
        assert!(mock.trace().contains(&MockSyscall::AddNetRule {
            allowed_access: NET_BIND_TCP,
            port: 8080,
        }));
    }

    #[test]
    fn mutant_json_escape_skips_bidi_and_invisible_scalars() {
        let payload = "x\u{202E}y\u{200B}z\u{007F}\u{E0041}";
        let prod = to_canonical_json(&JsonValue::Str(payload.into()));
        assert!(!prod
            .trim_end_matches('\n')
            .chars()
            .any(is_hazardous_codepoint));

        let mutated = escape_json_with_mutants(
            payload,
            SanitizeMutants {
                skip_hazardous_json_escape: true,
            },
        );
        assert!(
            mutated.chars().any(is_hazardous_codepoint),
            "skip_hazardous_json_escape mutant must leak raw BiDi/invisible/Tag scalars: {mutated:?}"
        );
        assert!(mutated.contains('\u{202E}'));
        assert!(mutated.contains('\u{200B}'));
        assert!(mutated.contains('\u{E0041}'));
    }
}
