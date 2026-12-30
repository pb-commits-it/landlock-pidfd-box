#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::{self, Read, Write};
use std::process::ExitCode;

use landlock_pidfd_box::runner::{preflight, run_jailed, JailError};
use landlock_pidfd_box::sys::linux::probe_landlock_abi;
use landlock_pidfd_policy::{abi, policy, to_canonical_json, AbiMode, JsonValue, PolicySpec};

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
    m.insert("message".into(), JsonValue::Str(message.into()));
    write_stderr(&to_canonical_json(&JsonValue::Object(m)));
    ExitCode::from(code as u8)
}

fn usage_text() -> &'static str {
    "Usage:\n  landlock-pidfd-box check <spec.json | ->\n  landlock-pidfd-box plan <spec.json | -> [--strict] [--kernel-abi <N>]\n  landlock-pidfd-box preflight --work-dir <path>\n  landlock-pidfd-box exec <spec.json | -> [--strict]\n"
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
    let (spec, _) = match load_and_compile(&parsed.path, false) {
        Ok(v) => v,
        Err(ec) => return ec,
    };
    write_stdout(&to_canonical_json(&spec.to_json_value()));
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
    fn l5_spec_file_read_is_capped_for_unbounded_device() {
        let raw = read_spec_input("/dev/zero").unwrap();
        assert_eq!(raw.len(), 65_537);
        assert!(PolicySpec::from_json_str(&raw).is_err());
    }
}
