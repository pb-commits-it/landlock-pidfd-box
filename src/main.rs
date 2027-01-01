#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::{self, Read, Write};
use std::path::Path;
use std::process::ExitCode;

use landlock_pidfd_box::probe_suite::run_adversarial_probe_suite;
use landlock_pidfd_box::runner::{
    pin_path_no_symlinks, preflight, probe_host_abi_checked, run_jailed, JailError, PinnedKind,
};
use landlock_pidfd_box::sys::linux::probe_landlock_abi;
use landlock_pidfd_box::sys::{LinuxSysOps, SysOps};
use landlock_pidfd_policy::{
    abi, diff_policies, escape_display, explain_access, policy, render_confinement_surface_svg,
    render_diff_markdown, render_diff_sarif, render_policy_diff_svg, to_canonical_json, AbiMode,
    AbiProbeSummary, ExplainFsRight, ExplainQuery, ExplainTargetKind, JsonValue, PolicySpec,
    ScopeRight,
};

fn write_stdout(s: &str) {
    let mut out = io::stdout().lock();
    let _ = out.write_all(s.as_bytes());
    let _ = out.flush();
}

fn write_stderr(s: &str) {
    let mut err = io::stderr().lock();
    let _ = err.write_all(s.as_bytes());
    let _ = err.flush();
}

fn emit_error_json(code: i32, kind: &str, message: &str) -> ExitCode {
    let mut m = BTreeMap::new();
    m.insert("error".into(), JsonValue::Str(kind.into()));
    m.insert("exit_code".into(), JsonValue::Int(code as i64));
    m.insert("message".into(), JsonValue::Str(escape_display(message)));
    write_stderr(&to_canonical_json(&JsonValue::Object(m)));
    ExitCode::from(code as u8)
}

fn usage_text() -> &'static str {
    "Usage:\n  landlock-pidfd-box check <spec.json | ->\n  landlock-pidfd-box plan <spec.json | -> [--strict] [--kernel-abi <N>]\n  landlock-pidfd-box probe [--kernel-abi <N>]\n  landlock-pidfd-box explain <spec.json | -> [--strict] [--kernel-abi <N>] (--fs <path> --right <right> [--kind dir|file|chardev] | --tcp-bind <port> | --tcp-connect <port> | --scope <abstract_unix|signal>) [--assert-verdict allow|deny]\n  landlock-pidfd-box diff --base <path> --candidate <path> [--format json|sarif|markdown] [--fail-on-widen] [--kernel-abi <N>]\n  landlock-pidfd-box render surface <spec.json | -> [--strict] [--kernel-abi <N>] [--out <file.svg>]\n  landlock-pidfd-box render diff --base <a.json> --candidate <b.json> [--kernel-abi <N>] [--out <file.svg>]\n  landlock-pidfd-box audit --work-dir <path>\n  landlock-pidfd-box preflight --work-dir <path>\n  landlock-pidfd-box exec <spec.json | -> [--strict]\n"
}

type CliErr = (i32, &'static str, String);

struct SpecArgs {
    path: String,
    force_strict: bool,
    kernel_abi: Option<u32>,
}

fn read_spec_input(path: &str) -> Result<String, CliErr> {
    let mut buf = Vec::new();
    if path == "-" {
        io::stdin()
            .take(65_537)
            .read_to_end(&mut buf)
            .map_err(|e| (64, "io_error", format!("failed reading stdin: {e}")))?;
        String::from_utf8(buf).map_err(|_| (64, "parse_error", "stdin is not valid UTF-8".into()))
    } else {
        let file = fs::File::open(path)
            .map_err(|e| (64, "io_error", format!("failed reading '{path}': {e}")))?;
        file.take(65_537)
            .read_to_end(&mut buf)
            .map_err(|e| (64, "io_error", format!("failed reading '{path}': {e}")))?;
        String::from_utf8(buf)
            .map_err(|_| (64, "parse_error", format!("'{path}' is not valid UTF-8")))
    }
}

fn parse_args() -> Result<Vec<String>, CliErr> {
    let mut out = Vec::new();
    for (idx, os_arg) in env::args_os().enumerate() {
        match os_arg.to_str() {
            Some(s) => out.push(s.to_string()),
            None => {
                return Err((
                    64,
                    "invalid_utf8_arg",
                    format!("CLI argument at index {idx} is not valid UTF-8"),
                ));
            }
        }
    }
    Ok(out)
}

fn run_cli() -> ExitCode {
    let args = match parse_args() {
        Ok(a) => a,
        Err((code, kind, msg)) => return emit_error_json(code, kind, &msg),
    };

    if args.len() < 2 {
        write_stderr(usage_text());
        return ExitCode::from(64);
    }

    match args[1].as_str() {
        "-h" | "--help" => {
            write_stdout(usage_text());
            ExitCode::SUCCESS
        }
        "-V" | "--version" => {
            write_stdout(concat!(
                "landlock-pidfd-box ",
                env!("CARGO_PKG_VERSION"),
                "\n"
            ));
            ExitCode::SUCCESS
        }
        "check" => cmd_check(&args[2..]),
        "plan" => cmd_plan(&args[2..]),
        "probe" => cmd_probe(&args[2..]),
        "explain" => cmd_explain(&args[2..]),
        "diff" => cmd_diff(&args[2..]),
        "render" => cmd_render(&args[2..]),
        "audit" => cmd_audit(&args[2..]),
        "preflight" => cmd_preflight(&args[2..]),
        "exec" => cmd_exec(&args[2..]),
        other => emit_error_json(
            64,
            "unknown_subcommand",
            &format!("unknown subcommand: {other}"),
        ),
    }
}

fn parse_spec_arg(
    rest: &[String],
    allow_strict: bool,
    allow_kernel_abi: bool,
) -> Result<SpecArgs, CliErr> {
    let mut spec_path: Option<String> = None;
    let mut force_strict = false;
    let mut kernel_abi: Option<u32> = None;
    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--strict" if allow_strict => {
                force_strict = true;
                i += 1;
            }
            "--spec" => {
                i += 1;
                let p = rest
                    .get(i)
                    .ok_or((64, "usage_error", "--spec requires a path".into()))?;
                spec_path = Some(p.clone());
                i += 1;
            }
            "--kernel-abi" if allow_kernel_abi => {
                i += 1;
                let raw = rest.get(i).ok_or((
                    64,
                    "usage_error",
                    "--kernel-abi requires an integer".into(),
                ))?;
                let v = raw.parse::<u32>().map_err(|_| {
                    (
                        64,
                        "usage_error",
                        format!("invalid --kernel-abi integer: {raw}"),
                    )
                })?;
                kernel_abi = Some(v);
                i += 1;
            }
            flag if flag.starts_with("--") => {
                return Err((64, "usage_error", format!("unknown option: {flag}")));
            }
            pos => {
                if spec_path.is_some() {
                    return Err((
                        64,
                        "usage_error",
                        format!("unexpected extra argument: {pos}"),
                    ));
                }
                spec_path = Some(pos.to_string());
                i += 1;
            }
        }
    }
    let path = spec_path.ok_or((64, "usage_error", "missing <spec.json | -> argument".into()))?;
    Ok(SpecArgs {
        path,
        force_strict,
        kernel_abi,
    })
}

fn load_and_compile(
    path: &str,
    force_strict: bool,
) -> Result<(PolicySpec, landlock_pidfd_policy::CompiledPolicy), ExitCode> {
    let raw = match read_spec_input(path) {
        Ok(s) => s,
        Err((c, k, m)) => return Err(emit_error_json(c, k, &m)),
    };
    let mut spec = match PolicySpec::from_json_str(&raw) {
        Ok(s) => s,
        Err(e) => return Err(emit_error_json(64, "parse_error", &e.to_string())),
    };
    if force_strict {
        spec.abi_mode = AbiMode::Strict;
    }
    let compiled = match policy::compile(&spec) {
        Ok(c) => c,
        Err(e) => return Err(emit_error_json(65, "policy_error", &e.to_string())),
    };
    Ok((spec, compiled))
}

fn cmd_check(rest: &[String]) -> ExitCode {
    let parsed = match parse_spec_arg(rest, false, false) {
        Ok(v) => v,
        Err((c, k, m)) => return emit_error_json(c, k, &m),
    };
    let (_, compiled) = match load_and_compile(&parsed.path, false) {
        Ok(v) => v,
        Err(ec) => return ec,
    };
    write_stdout(&compiled.to_canonical_json());
    ExitCode::SUCCESS
}

fn cmd_plan(rest: &[String]) -> ExitCode {
    let parsed = match parse_spec_arg(rest, true, true) {
        Ok(v) => v,
        Err((c, k, m)) => return emit_error_json(c, k, &m),
    };
    let (_, compiled) = match load_and_compile(&parsed.path, parsed.force_strict) {
        Ok(v) => v,
        Err(ec) => return ec,
    };
    let k = match parsed.kernel_abi {
        Some(v) => v,
        None => match probe_landlock_abi() {
            Ok(v) => v,
            Err(e) => {
                return emit_error_json(
                    67,
                    "abi_probe_failed",
                    &format!("failed probing Landlock ABI (errno {e})"),
                );
            }
        },
    };
    match abi::negotiate(&compiled, k) {
        Ok(plan) => {
            write_stdout(&plan.to_canonical_json());
            ExitCode::SUCCESS
        }
        Err(e) => emit_error_json(67, "abi_error", &e.to_string()),
    }
}

fn cmd_probe(rest: &[String]) -> ExitCode {
    let mut kernel_abi: Option<u32> = None;
    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--kernel-abi" => {
                i += 1;
                let Some(raw) = rest.get(i) else {
                    return emit_error_json(64, "usage_error", "--kernel-abi requires an integer");
                };
                let Ok(v) = raw.parse::<u32>() else {
                    return emit_error_json(
                        64,
                        "usage_error",
                        &format!("invalid --kernel-abi integer: {raw}"),
                    );
                };
                kernel_abi = Some(v);
                i += 1;
            }
            other => {
                return emit_error_json(
                    64,
                    "usage_error",
                    &format!("unexpected probe argument: {other}"),
                );
            }
        }
    }
    let summary = match kernel_abi {
        Some(n) => AbiProbeSummary::from_values(n, None),
        None => match probe_host_abi_checked() {
            Ok(s) => s,
            Err(e) => {
                return emit_error_json(
                    67,
                    "abi_probe_failed",
                    &format!("failed probing Landlock ABI/errata (errno {e})"),
                );
            }
        },
    };
    write_stdout(&summary.to_canonical_json());
    ExitCode::SUCCESS
}

fn cmd_explain(rest: &[String]) -> ExitCode {
    let mut spec_path: Option<String> = None;
    let mut force_strict = false;
    let mut kernel_abi: Option<u32> = None;
    let mut fs_path: Option<String> = None;
    let mut fs_right: Option<ExplainFsRight> = None;
    let mut fs_kind = ExplainTargetKind::RegularFile;
    let mut fs_kind_set = false;
    let mut tcp_bind: Option<u16> = None;
    let mut tcp_connect: Option<u16> = None;
    let mut scope_right: Option<ScopeRight> = None;
    let mut assert_verdict: Option<&'static str> = None;

    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--strict" => {
                force_strict = true;
                i += 1;
            }
            "--spec" => {
                i += 1;
                let Some(p) = rest.get(i) else {
                    return emit_error_json(64, "usage_error", "--spec requires a path");
                };
                spec_path = Some(p.clone());
                i += 1;
            }
            "--kernel-abi" => {
                i += 1;
                let Some(raw) = rest.get(i) else {
                    return emit_error_json(64, "usage_error", "--kernel-abi requires an integer");
                };
                let Ok(v) = raw.parse::<u32>() else {
                    return emit_error_json(
                        64,
                        "usage_error",
                        &format!("invalid --kernel-abi integer: {raw}"),
                    );
                };
                kernel_abi = Some(v);
                i += 1;
            }
            "--fs" => {
                i += 1;
                let Some(p) = rest.get(i) else {
                    return emit_error_json(64, "usage_error", "--fs requires a canonical path");
                };
                fs_path = Some(p.clone());
                i += 1;
            }
            "--right" => {
                i += 1;
                let Some(r) = rest.get(i) else {
                    return emit_error_json(64, "usage_error", "--right requires an FS right name");
                };
                let Some(parsed_r) = ExplainFsRight::from_name(r) else {
                    return emit_error_json(
                        64,
                        "usage_error",
                        &format!("unknown --right value: {r}"),
                    );
                };
                fs_right = Some(parsed_r);
                i += 1;
            }
            "--kind" => {
                i += 1;
                let Some(k) = rest.get(i) else {
                    return emit_error_json(64, "usage_error", "--kind requires dir|file|chardev");
                };
                let Some(parsed_k) = ExplainTargetKind::from_name(k) else {
                    return emit_error_json(
                        64,
                        "usage_error",
                        &format!("unknown --kind value: {k} (expected dir|file|chardev)"),
                    );
                };
                fs_kind = parsed_k;
                fs_kind_set = true;
                i += 1;
            }
            "--tcp-bind" => {
                i += 1;
                let Some(raw) = rest.get(i) else {
                    return emit_error_json(64, "usage_error", "--tcp-bind requires a port");
                };
                let Ok(port) = raw.parse::<u16>() else {
                    return emit_error_json(
                        64,
                        "usage_error",
                        &format!("invalid --tcp-bind port: {raw}"),
                    );
                };
                tcp_bind = Some(port);
                i += 1;
            }
            "--tcp-connect" => {
                i += 1;
                let Some(raw) = rest.get(i) else {
                    return emit_error_json(64, "usage_error", "--tcp-connect requires a port");
                };
                let Ok(port) = raw.parse::<u16>() else {
                    return emit_error_json(
                        64,
                        "usage_error",
                        &format!("invalid --tcp-connect port: {raw}"),
                    );
                };
                tcp_connect = Some(port);
                i += 1;
            }
            "--scope" => {
                i += 1;
                let Some(raw) = rest.get(i) else {
                    return emit_error_json(
                        64,
                        "usage_error",
                        "--scope requires abstract_unix|signal",
                    );
                };
                scope_right = match raw.as_str() {
                    "abstract_unix" | "abstract_unix_socket" => {
                        Some(ScopeRight::AbstractUnixSocket)
                    }
                    "signal" => Some(ScopeRight::Signal),
                    _ => {
                        return emit_error_json(
                            64,
                            "usage_error",
                            &format!("unknown --scope value: {raw}"),
                        );
                    }
                };
                i += 1;
            }
            "--assert-verdict" => {
                i += 1;
                let Some(raw) = rest.get(i) else {
                    return emit_error_json(
                        64,
                        "usage_error",
                        "--assert-verdict requires allow|deny",
                    );
                };
                assert_verdict = match raw.as_str() {
                    "allow" => Some("allow"),
                    "deny" => Some("deny"),
                    _ => {
                        return emit_error_json(
                            64,
                            "usage_error",
                            &format!("invalid --assert-verdict value: {raw} (expected allow|deny)"),
                        );
                    }
                };
                i += 1;
            }
            flag if flag.starts_with("--") => {
                return emit_error_json(64, "usage_error", &format!("unknown option: {flag}"));
            }
            pos => {
                if spec_path.is_some() {
                    return emit_error_json(
                        64,
                        "usage_error",
                        &format!("unexpected extra argument: {pos}"),
                    );
                }
                spec_path = Some(pos.to_string());
                i += 1;
            }
        }
    }

    let Some(path) = spec_path else {
        return emit_error_json(64, "usage_error", "missing <spec.json | -> argument");
    };

    let modes_count = usize::from(fs_path.is_some())
        + usize::from(tcp_bind.is_some())
        + usize::from(tcp_connect.is_some())
        + usize::from(scope_right.is_some());
    if modes_count != 1 {
        return emit_error_json(
            64,
            "usage_error",
            "explain requires exactly one of --fs, --tcp-bind, --tcp-connect, or --scope",
        );
    }

    let query = if let Some(p) = fs_path {
        let Some(r) = fs_right else {
            return emit_error_json(64, "usage_error", "--fs requires --right <right>");
        };
        ExplainQuery::Fs {
            path: p,
            kind: fs_kind,
            right: r,
        }
    } else {
        if fs_right.is_some() || fs_kind_set {
            return emit_error_json(
                64,
                "usage_error",
                "--right and --kind are only valid with --fs",
            );
        }
        if let Some(port) = tcp_bind {
            ExplainQuery::TcpBind { port }
        } else if let Some(port) = tcp_connect {
            ExplainQuery::TcpConnect { port }
        } else if let Some(right) = scope_right {
            ExplainQuery::Scope { right }
        } else {
            return emit_error_json(64, "usage_error", "missing explain query");
        }
    };

    let (_, compiled) = match load_and_compile(&path, force_strict) {
        Ok(v) => v,
        Err(ec) => return ec,
    };
    let k = match kernel_abi {
        Some(v) => v,
        None => match probe_landlock_abi() {
            Ok(v) => v,
            Err(e) => {
                return emit_error_json(
                    67,
                    "abi_probe_failed",
                    &format!("failed probing Landlock ABI (errno {e})"),
                );
            }
        },
    };
    let plan = match abi::negotiate(&compiled, k) {
        Ok(p) => p,
        Err(e) => return emit_error_json(67, "abi_error", &e.to_string()),
    };
    let explanation = match explain_access(&compiled, &plan, &query) {
        Ok(exp) => exp,
        Err(e) => return emit_error_json(64, "explain_error", &e.to_string()),
    };
    write_stdout(&explanation.to_canonical_json());
    if let Some(expected_class) = assert_verdict {
        if explanation.verdict.verdict_class() != expected_class {
            return ExitCode::from(3);
        }
    }
    ExitCode::SUCCESS
}

fn cmd_diff(rest: &[String]) -> ExitCode {
    let mut base_path: Option<String> = None;
    let mut cand_path: Option<String> = None;
    let mut format = "json";
    let mut fail_on_widen = false;
    let mut kernel_abi: Option<u32> = None;

    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--base" => {
                i += 1;
                let Some(p) = rest.get(i) else {
                    return emit_error_json(64, "usage_error", "--base requires a path");
                };
                base_path = Some(p.clone());
                i += 1;
            }
            "--candidate" => {
                i += 1;
                let Some(p) = rest.get(i) else {
                    return emit_error_json(64, "usage_error", "--candidate requires a path");
                };
                cand_path = Some(p.clone());
                i += 1;
            }
            "--format" => {
                i += 1;
                let Some(fmt) = rest.get(i) else {
                    return emit_error_json(
                        64,
                        "usage_error",
                        "--format requires json|sarif|markdown",
                    );
                };
                format = match fmt.as_str() {
                    "json" => "json",
                    "sarif" => "sarif",
                    "markdown" => "markdown",
                    other => {
                        return emit_error_json(
                            64,
                            "usage_error",
                            &format!(
                                "unsupported --format: {other} (expected json|sarif|markdown)"
                            ),
                        );
                    }
                };
                i += 1;
            }
            "--fail-on-widen" => {
                fail_on_widen = true;
                i += 1;
            }
            "--kernel-abi" => {
                i += 1;
                let Some(raw) = rest.get(i) else {
                    return emit_error_json(64, "usage_error", "--kernel-abi requires an integer");
                };
                let Ok(v) = raw.parse::<u32>() else {
                    return emit_error_json(
                        64,
                        "usage_error",
                        &format!("invalid --kernel-abi integer: {raw}"),
                    );
                };
                kernel_abi = Some(v);
                i += 1;
            }
            other => {
                return emit_error_json(
                    64,
                    "usage_error",
                    &format!("unexpected diff argument: {other}"),
                );
            }
        }
    }

    let (Some(bp), Some(cp)) = (base_path, cand_path) else {
        return emit_error_json(
            64,
            "usage_error",
            "diff requires both --base <path> and --candidate <path>",
        );
    };
    if bp == "-" && cp == "-" {
        return emit_error_json(
            64,
            "usage_error",
            "--base and --candidate cannot both read from stdin '-'",
        );
    }

    let (_, base_compiled) = match load_and_compile(&bp, false) {
        Ok(v) => v,
        Err(ec) => return ec,
    };
    let (_, cand_compiled) = match load_and_compile(&cp, false) {
        Ok(v) => v,
        Err(ec) => return ec,
    };

    let report = diff_policies(&base_compiled, &cand_compiled, kernel_abi);
    match format {
        "sarif" => write_stdout(&render_diff_sarif(&report, &bp, &cp)),
        "markdown" => write_stdout(&render_diff_markdown(&report, &bp, &cp)),
        _ => write_stdout(&report.to_canonical_json()),
    }
    if fail_on_widen && report.fails_widen_gate() {
        ExitCode::from(2)
    } else {
        ExitCode::SUCCESS
    }
}

fn write_svg_output(svg: &str, out_path: Option<&str>) -> ExitCode {
    if let Some(p) = out_path {
        if let Err(e) = fs::write(p, svg) {
            return emit_error_json(
                68,
                "svg_write_error",
                &format!("failed writing SVG to '{p}': {e}"),
            );
        }
    } else {
        write_stdout(svg);
    }
    ExitCode::SUCCESS
}

fn cmd_render(rest: &[String]) -> ExitCode {
    let Some(sub) = rest.first() else {
        return emit_error_json(
            64,
            "usage_error",
            "render requires subcommand: surface | diff",
        );
    };
    match sub.as_str() {
        "surface" => cmd_render_surface(&rest[1..]),
        "diff" => cmd_render_diff(&rest[1..]),
        other => emit_error_json(
            64,
            "usage_error",
            &format!("unknown render subcommand: {other} (expected surface|diff)"),
        ),
    }
}

fn cmd_render_surface(rest: &[String]) -> ExitCode {
    let mut spec_path: Option<String> = None;
    let mut force_strict = false;
    let mut kernel_abi: Option<u32> = None;
    let mut out_path: Option<String> = None;
    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--strict" => {
                force_strict = true;
                i += 1;
            }
            "--spec" => {
                i += 1;
                let Some(p) = rest.get(i) else {
                    return emit_error_json(64, "usage_error", "--spec requires a path");
                };
                spec_path = Some(p.clone());
                i += 1;
            }
            "--kernel-abi" => {
                i += 1;
                let Some(raw) = rest.get(i) else {
                    return emit_error_json(64, "usage_error", "--kernel-abi requires an integer");
                };
                let Ok(v) = raw.parse::<u32>() else {
                    return emit_error_json(
                        64,
                        "usage_error",
                        &format!("invalid --kernel-abi integer: {raw}"),
                    );
                };
                kernel_abi = Some(v);
                i += 1;
            }
            "--out" => {
                i += 1;
                let Some(p) = rest.get(i) else {
                    return emit_error_json(64, "usage_error", "--out requires a file path");
                };
                out_path = Some(p.clone());
                i += 1;
            }
            flag if flag.starts_with("--") => {
                return emit_error_json(64, "usage_error", &format!("unknown option: {flag}"));
            }
            pos => {
                if spec_path.is_some() {
                    return emit_error_json(
                        64,
                        "usage_error",
                        &format!("unexpected extra argument: {pos}"),
                    );
                }
                spec_path = Some(pos.to_string());
                i += 1;
            }
        }
    }
    let Some(path) = spec_path else {
        return emit_error_json(64, "usage_error", "render surface requires <spec.json | ->");
    };
    let (_, compiled) = match load_and_compile(&path, force_strict) {
        Ok(v) => v,
        Err(ec) => return ec,
    };
    let k = match kernel_abi {
        Some(v) => v,
        None => match probe_landlock_abi() {
            Ok(v) => v,
            Err(e) => {
                return emit_error_json(
                    67,
                    "abi_probe_failed",
                    &format!("failed probing Landlock ABI (errno {e})"),
                );
            }
        },
    };
    let plan = match abi::negotiate(&compiled, k) {
        Ok(p) => p,
        Err(e) => return emit_error_json(67, "abi_error", &e.to_string()),
    };
    match render_confinement_surface_svg(&compiled, &plan) {
        Ok(svg) => write_svg_output(&svg, out_path.as_deref()),
        Err(e) => emit_error_json(68, "svg_error", &e.to_string()),
    }
}

fn cmd_render_diff(rest: &[String]) -> ExitCode {
    let mut base_path: Option<String> = None;
    let mut cand_path: Option<String> = None;
    let mut kernel_abi: Option<u32> = None;
    let mut out_path: Option<String> = None;
    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--base" => {
                i += 1;
                let Some(p) = rest.get(i) else {
                    return emit_error_json(64, "usage_error", "--base requires a path");
                };
                base_path = Some(p.clone());
                i += 1;
            }
            "--candidate" => {
                i += 1;
                let Some(p) = rest.get(i) else {
                    return emit_error_json(64, "usage_error", "--candidate requires a path");
                };
                cand_path = Some(p.clone());
                i += 1;
            }
            "--kernel-abi" => {
                i += 1;
                let Some(raw) = rest.get(i) else {
                    return emit_error_json(64, "usage_error", "--kernel-abi requires an integer");
                };
                let Ok(v) = raw.parse::<u32>() else {
                    return emit_error_json(
                        64,
                        "usage_error",
                        &format!("invalid --kernel-abi integer: {raw}"),
                    );
                };
                kernel_abi = Some(v);
                i += 1;
            }
            "--out" => {
                i += 1;
                let Some(p) = rest.get(i) else {
                    return emit_error_json(64, "usage_error", "--out requires a file path");
                };
                out_path = Some(p.clone());
                i += 1;
            }
            other => {
                return emit_error_json(
                    64,
                    "usage_error",
                    &format!("unexpected render diff argument: {other}"),
                );
            }
        }
    }
    let (Some(bp), Some(cp)) = (base_path, cand_path) else {
        return emit_error_json(
            64,
            "usage_error",
            "render diff requires both --base <path> and --candidate <path>",
        );
    };
    if bp == "-" && cp == "-" {
        return emit_error_json(
            64,
            "usage_error",
            "--base and --candidate cannot both read from stdin '-'",
        );
    }
    let (_, base_compiled) = match load_and_compile(&bp, false) {
        Ok(v) => v,
        Err(ec) => return ec,
    };
    let (_, cand_compiled) = match load_and_compile(&cp, false) {
        Ok(v) => v,
        Err(ec) => return ec,
    };
    let report = diff_policies(&base_compiled, &cand_compiled, kernel_abi);
    match render_policy_diff_svg(&report, &bp, &cp) {
        Ok(svg) => write_svg_output(&svg, out_path.as_deref()),
        Err(e) => emit_error_json(68, "svg_error", &e.to_string()),
    }
}

fn cmd_audit(rest: &[String]) -> ExitCode {
    let mut work_dir: Option<String> = None;
    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--work-dir" => {
                i += 1;
                let Some(p) = rest.get(i) else {
                    return emit_error_json(64, "usage_error", "--work-dir requires a path");
                };
                work_dir = Some(p.clone());
                i += 1;
            }
            other => {
                return emit_error_json(
                    64,
                    "usage_error",
                    &format!("unexpected audit argument: {other}"),
                );
            }
        }
    }
    let Some(wd) = work_dir else {
        return emit_error_json(64, "usage_error", "audit requires --work-dir <path>");
    };

    // Split bad --work-dir (exit 64) from missing host Landlock support (exit 69).
    if let Err(e) = policy::validate_canonical_path(&wd) {
        return emit_error_json(
            64,
            "invalid_work_dir",
            &format!("invalid --work-dir '{wd}': {e}"),
        );
    }
    let sys = LinuxSysOps::new();
    match pin_path_no_symlinks(&sys, &wd) {
        Ok((fd, PinnedKind::Directory)) => {
            sys.close_fd(fd);
        }
        Ok((fd, _)) => {
            sys.close_fd(fd);
            return emit_error_json(
                64,
                "invalid_work_dir",
                &format!("--work-dir '{wd}' is not a directory"),
            );
        }
        Err(e) => {
            return emit_error_json(
                64,
                "invalid_work_dir",
                &format!("failed pinning --work-dir '{wd}': {e}"),
            );
        }
    }
    let probe_file = Path::new(&wd).join(format!(".llb_audit_writable_{}", std::process::id()));
    match fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&probe_file)
    {
        Ok(_) => {
            let _ = fs::remove_file(&probe_file);
        }
        Err(e) => {
            return emit_error_json(
                64,
                "invalid_work_dir",
                &format!("--work-dir '{wd}' is not writable: {e}"),
            );
        }
    }

    match probe_landlock_abi() {
        Ok(0) => {
            return emit_error_json(
                69,
                "landlock_unavailable",
                "Landlock LSM unavailable on host kernel (abi=0)",
            );
        }
        Err(e) => {
            return emit_error_json(
                69,
                "landlock_unavailable",
                &format!("failed probing Landlock ABI on host (errno {e})"),
            );
        }
        Ok(_) => {}
    }

    let report = run_adversarial_probe_suite(&wd);
    write_stdout(&report.to_canonical_json());
    if report.all_passed() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn cmd_preflight(rest: &[String]) -> ExitCode {
    let mut work_dir: Option<String> = None;
    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--work-dir" => {
                i += 1;
                let Some(p) = rest.get(i) else {
                    return emit_error_json(64, "usage_error", "--work-dir requires a path");
                };
                work_dir = Some(p.clone());
                i += 1;
            }
            other => {
                return emit_error_json(
                    64,
                    "usage_error",
                    &format!("unexpected preflight argument: {other}"),
                );
            }
        }
    }
    let Some(wd) = work_dir else {
        return emit_error_json(64, "usage_error", "preflight requires --work-dir <path>");
    };
    let report = preflight(&wd);
    write_stdout(&report.to_canonical_json());
    ExitCode::from(report.exit_code() as u8)
}

fn cmd_exec(rest: &[String]) -> ExitCode {
    let parsed = match parse_spec_arg(rest, true, false) {
        Ok(v) => v,
        Err((c, k, m)) => return emit_error_json(c, k, &m),
    };
    let (_, compiled) = match load_and_compile(&parsed.path, parsed.force_strict) {
        Ok(v) => v,
        Err(ec) => return ec,
    };
    match run_jailed(&compiled) {
        Ok(summary) => {
            write_stdout(&summary.to_canonical_json());
            ExitCode::from(summary.exit_code as u8)
        }
        Err(e) => {
            let code = e.exit_code();
            let kind = match &e {
                JailError::Parse(_) => "parse_error",
                JailError::Policy(_) => "policy_error",
                JailError::Pin(_) => "pin_error",
                JailError::Abi(_) => "abi_error",
                _ => "jail_error",
            };
            emit_error_json(code, kind, &e.to_string())
        }
    }
}

fn main() -> ExitCode {
    run_cli()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spec_file_read_is_capped_for_unbounded_device() {
        let raw = read_spec_input("/dev/zero").unwrap();
        assert_eq!(raw.len(), 65_537);
        assert!(PolicySpec::from_json_str(&raw).is_err());
    }
}
