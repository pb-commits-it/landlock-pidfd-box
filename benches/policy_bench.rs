#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::hint::black_box;
use std::time::Instant;

use landlock_pidfd_policy::{
    abi, diff_policies, explain_access, policy, render_confinement_surface_svg, render_diff_sarif,
    render_policy_diff_svg, to_canonical_json, AbiMode, AccessPreset, ExecSpec, ExplainFsRight,
    ExplainQuery, ExplainTargetKind, FsRuleSpec, LimitsSpec, NetMode, NetSpec, PolicySpec,
    ScopeSpec,
};

fn build_sample_specs() -> (PolicySpec, PolicySpec) {
    let base = PolicySpec {
        schema_version: 1,
        abi_mode: AbiMode::Strict,
        fs_abi: 3,
        min_abi: Some(4),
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
            FsRuleSpec {
                path: "/dev/null".into(),
                access: AccessPreset::Rw,
            },
        ],
        net: NetSpec {
            mode: NetMode::AllowlistTcp,
            bind_ports: vec![8080],
            connect_ports: vec![443, 8080],
        },
        limits: LimitsSpec::default(),
    };
    let mut cand = base.clone();
    cand.net.bind_ports.push(9090);
    cand.fs_rules.push(FsRuleSpec {
        path: "/opt/data".into(),
        access: AccessPreset::Ro,
    });
    cand.exec.env.insert("APP_MODE".into(), "bench".into());
    (base, cand)
}

fn run_bench<F: FnMut()>(name: &str, iters: usize, mut f: F) -> u128 {
    // Warmup
    for _ in 0..iters.min(5) {
        f();
    }
    let start = Instant::now();
    for _ in 0..iters {
        f();
    }
    let total_us = start.elapsed().as_micros();
    let mean_us = total_us as f64 / (iters.max(1) as f64);
    println!("bench {name:<32} iters={iters:<5} total_us={total_us:<10} mean_us={mean_us:.2}");
    total_us
}

fn main() {
    let quick = std::env::args().any(|a| a == "--quick");
    let default_iters = if quick { 20 } else { 200 };
    let iters: usize = std::env::var("BENCH_ITERS")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(default_iters);

    let (base_spec, cand_spec) = build_sample_specs();
    let base_json = to_canonical_json(&base_spec.to_json_value());
    let base_compiled = policy::compile(&base_spec).unwrap();
    let cand_compiled = policy::compile(&cand_spec).unwrap();
    let plan_v6 = abi::negotiate(&base_compiled, 6).unwrap();
    let query = ExplainQuery::Fs {
        path: "/srv/jail/work/out.txt".into(),
        kind: ExplainTargetKind::RegularFile,
        right: ExplainFsRight::WriteFile,
    };
    let diff_report = diff_policies(&base_compiled, &cand_compiled, None);

    let mut total_all_us = 0u128;
    total_all_us += run_bench("json_parse_and_compile", iters, || {
        let parsed = PolicySpec::from_json_str(black_box(&base_json)).unwrap();
        let compiled = policy::compile(black_box(&parsed)).unwrap();
        black_box(compiled);
    });

    total_all_us += run_bench("abi_negotiate_v1_to_v6", iters, || {
        for abi_ver in 1u32..=6 {
            let res = abi::negotiate(black_box(&base_compiled), abi_ver);
            black_box(res).ok();
        }
    });

    total_all_us += run_bench("explain_effective_access", iters, || {
        let exp = explain_access(
            black_box(&base_compiled),
            black_box(&plan_v6),
            black_box(&query),
        )
        .unwrap();
        black_box(exp);
    });

    total_all_us += run_bench("policy_diff_and_sarif", iters, || {
        let rep = diff_policies(black_box(&base_compiled), black_box(&cand_compiled), None);
        let sarif = render_diff_sarif(&rep, "/etc/base.json", "/etc/cand.json");
        black_box(sarif);
    });

    total_all_us += run_bench("svg_surface_and_diff_plates", iters, || {
        let s1 =
            render_confinement_surface_svg(black_box(&base_compiled), black_box(&plan_v6)).unwrap();
        let s2 = render_policy_diff_svg(black_box(&diff_report), "base.json", "cand.json").unwrap();
        black_box((s1, s2));
    });

    println!(
        "bench_summary quick={quick} iters={iters} total_ms={:.2}",
        total_all_us as f64 / 1000.0
    );
}
