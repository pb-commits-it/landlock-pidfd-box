#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use landlock_pidfd_box::{
    probe_landlock_abi, run_adversarial_probe_suite, run_adversarial_probe_suite_with_config,
    ProbeOutcome,
};
use landlock_pidfd_policy::{parse_json, run_policy_fuzz_corpus, JsonValue, MAX_FUZZ_CASES};

static ADV_SEQ: AtomicU64 = AtomicU64::new(1);

struct AuditTempDir {
    path: PathBuf,
}

impl AuditTempDir {
    fn new(tag: &str) -> Self {
        let base = std::env::var_os("CARGO_TARGET_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target"))
            .join("adv");
        fs::create_dir_all(&base).unwrap();
        let canon = fs::canonicalize(&base).unwrap();
        let id = ADV_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = canon.join(format!("{tag}_{}_{id}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        Self { path: dir }
    }

    fn str(&self) -> String {
        self.path.to_string_lossy().into_owned()
    }
}

impl Drop for AuditTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn box_bin() -> &'static str {
    env!("CARGO_BIN_EXE_landlock-pidfd-box")
}

#[test]
fn bounded_policy_fuzz_corpus_runs_clean_and_clamps_to_max_cases() {
    let rep = run_policy_fuzz_corpus(0x1234_5678_9ABC_DEF0, MAX_FUZZ_CASES + 500);
    assert!(rep.ok(), "fuzz failures: {:?}", rep.failures);
    assert_eq!(rep.cases_executed, MAX_FUZZ_CASES);
    assert!(rep.parse_rejected >= 10);
    assert!(rep.compile_rejected >= 25);
    assert!(rep.compiled_ok >= 100);
    assert!(rep.oracle_checks >= 500);
    let parsed = parse_json(&rep.to_canonical_json()).unwrap();
    assert_eq!(
        parsed
            .as_object()
            .unwrap()
            .get("ok")
            .and_then(JsonValue::as_bool),
        Some(true)
    );
}

#[test]
fn live_adversarial_probe_suite_all_seven_pass_zero_skipped_on_abi_ge_6() {
    let wd = AuditTempDir::new("suite_all7");
    let host_abi = probe_landlock_abi().unwrap_or(0);
    let report = run_adversarial_probe_suite_with_config(
        &wd.str(),
        host_abi,
        "/usr/bin/python3",
        Some(Path::new(box_bin())),
    );
    assert_eq!(report.cases.len(), 7);
    assert!(report.all_passed(), "suite failures: {:?}", report.cases);
    assert_eq!(report.failed, 0);
    if host_abi >= 6 {
        assert_eq!(
            report.skipped, 0,
            "ABI >= 6 host must run all 7 probes with 0 skipped: {:?}",
            report.cases
        );
        assert_eq!(report.passed, 7);
        for c in &report.cases {
            assert_eq!(
                c.outcome,
                ProbeOutcome::Pass,
                "case {} did not Pass: {:?}",
                c.id,
                c
            );
        }
        // Verify MPTCP informational note is emitted by ADV-TCP-V4.
        let tcp = report.cases.iter().find(|c| c.id == "ADV-TCP-V4").unwrap();
        assert!(tcp.notes.iter().any(|n| n.contains("IPPROTO_MPTCP")));
    }
}

#[test]
fn probe_suite_reports_abi_skip_diagnostics_below_abi_4_and_6() {
    let wd = AuditTempDir::new("abi_skips");
    let rep_abi3 = run_adversarial_probe_suite_with_config(
        &wd.str(),
        3,
        "/usr/bin/python3",
        Some(Path::new(box_bin())),
    );
    assert_eq!(rep_abi3.failed, 0);
    let tcp = rep_abi3
        .cases
        .iter()
        .find(|c| c.id == "ADV-TCP-V4")
        .unwrap();
    assert_eq!(tcp.outcome, ProbeOutcome::Skipped);
    assert_eq!(tcp.reason.as_deref(), Some("requires_abi_4"));

    let scope = rep_abi3
        .cases
        .iter()
        .find(|c| c.id == "ADV-SCOPE-V6")
        .unwrap();
    assert_eq!(scope.outcome, ProbeOutcome::Skipped);
    assert_eq!(scope.reason.as_deref(), Some("requires_abi_6"));
}

#[test]
fn probe_suite_reports_missing_python_driver_cleanly_as_skipped() {
    let wd = AuditTempDir::new("no_py");
    let rep = run_adversarial_probe_suite_with_config(
        &wd.str(),
        6,
        "/nonexistent/missing_python3_driver",
        None,
    );
    assert!(!rep.driver_available);
    assert_eq!(rep.failed, 0);
    // ADV-JSON-FUZZ and ADV-SYMLINK-RACE do not depend on python3 and still Pass.
    assert_eq!(
        rep.cases
            .iter()
            .find(|c| c.id == "ADV-JSON-FUZZ")
            .unwrap()
            .outcome,
        ProbeOutcome::Pass
    );
    assert_eq!(
        rep.cases
            .iter()
            .find(|c| c.id == "ADV-SYMLINK-RACE")
            .unwrap()
            .outcome,
        ProbeOutcome::Pass
    );
    for py_id in [
        "ADV-PATH-TRAVERSAL",
        "ADV-FD-LEAK",
        "ADV-ENV-SMUGGLE",
        "ADV-TCP-V4",
        "ADV-SCOPE-V6",
    ] {
        let c = rep.cases.iter().find(|x| x.id == py_id).unwrap();
        assert_eq!(c.outcome, ProbeOutcome::Skipped);
        assert_eq!(c.reason.as_deref(), Some("python3_unavailable"));
    }
}

#[test]
fn library_entrypoint_run_adversarial_probe_suite_succeeds() {
    let wd = AuditTempDir::new("lib_entry");
    let rep = run_adversarial_probe_suite(&wd.str());
    assert_eq!(rep.cases.len(), 7);
    assert!(rep.all_passed(), "failures: {:?}", rep.cases);
    let json = rep.to_canonical_json();
    let parsed = parse_json(&json).unwrap();
    let cases = parsed
        .as_object()
        .unwrap()
        .get("cases")
        .and_then(JsonValue::as_array)
        .unwrap();
    assert_eq!(cases.len(), 7);
}

#[test]
fn cli_audit_exits_0_with_all_pass_json_and_exits_64_on_bad_work_dir() {
    let wd = AuditTempDir::new("cli_audit");
    let out = Command::new(box_bin())
        .args(["audit", "--work-dir", &wd.str()])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let doc = parse_json(&String::from_utf8(out.stdout).unwrap()).unwrap();
    let obj = doc.as_object().unwrap();
    assert_eq!(obj.get("failed").and_then(JsonValue::as_i64), Some(0));
    let cases = obj.get("cases").and_then(JsonValue::as_array).unwrap();
    assert_eq!(cases.len(), 7);
    if probe_landlock_abi().unwrap_or(0) >= 6 {
        for c in cases {
            assert_eq!(
                c.as_object()
                    .unwrap()
                    .get("outcome")
                    .and_then(JsonValue::as_str),
                Some("Pass")
            );
        }
    }

    // Bad / non-canonical / missing --work-dir -> exit 64 (not 69).
    let bad_rel = Command::new(box_bin())
        .args(["audit", "--work-dir", "relative/dir"])
        .output()
        .unwrap();
    assert_eq!(bad_rel.status.code(), Some(64));

    let bad_missing = Command::new(box_bin())
        .args(["audit", "--work-dir", "/nonexistent/audit_work_dir_12345"])
        .output()
        .unwrap();
    assert_eq!(bad_missing.status.code(), Some(64));

    let missing_flag = Command::new(box_bin()).arg("audit").output().unwrap();
    assert_eq!(missing_flag.status.code(), Some(64));
}

#[cfg(feature = "mutants")]
mod discriminators {
    use super::*;
    use landlock_pidfd_box::{
        run_fd_leak_in_process_probe_with_mutants, run_symlink_race_probe_with_mutants,
        RunnerMutants,
    };

    #[test]
    fn mutant_symlink_race_probe_catches_drop_o_nofollow() {
        let wd = AuditTempDir::new("mut_symrace");
        let prod = run_symlink_race_probe_with_mutants(&wd.str(), RunnerMutants::default());
        assert_eq!(
            prod.outcome,
            ProbeOutcome::Pass,
            "production symlink race probe must Pass: {:?}",
            prod
        );

        let mutated = run_symlink_race_probe_with_mutants(
            &wd.str(),
            RunnerMutants {
                drop_o_nofollow: true,
                ..RunnerMutants::default()
            },
        );
        assert_eq!(
            mutated.outcome,
            ProbeOutcome::Fail,
            "drop_o_nofollow mutant must be caught as Fail by ADV-SYMLINK-RACE: {:?}",
            mutated
        );
    }

    #[test]
    fn mutant_fd_leak_probe_catches_omit_close_range_on_fd_200() {
        if std::env::var_os("LLB_IN_FD200_SUBPROCESS").is_some() {
            let wd = AuditTempDir::new("mut_fd200_inner");
            let prod =
                run_fd_leak_in_process_probe_with_mutants(&wd.str(), RunnerMutants::default());
            assert_eq!(
                prod.outcome,
                ProbeOutcome::Pass,
                "production close_range must close inherited non-CLOEXEC fd 200: {:?}",
                prod
            );

            let mutated = run_fd_leak_in_process_probe_with_mutants(
                &wd.str(),
                RunnerMutants {
                    omit_close_range: true,
                    ..RunnerMutants::default()
                },
            );
            assert_eq!(
                mutated.outcome,
                ProbeOutcome::Fail,
                "omit_close_range mutant must leak fd 200 and report Fail: {:?}",
                mutated
            );
            return;
        }

        // Re-exec this exact test binary via Python with non-CLOEXEC secret file on high FD 200.
        let wd = AuditTempDir::new("mut_fd200_outer");
        let secret = wd.path.join("secret_fd200.txt");
        fs::write(&secret, "HIGH_FD_200_LEAK_SENTINEL").unwrap();
        let self_exe = std::env::current_exe().unwrap();
        let helper = r#"
import os, sys
secret_path, exe_path = sys.argv[1], sys.argv[2]
raw_fd = os.open(secret_path, os.O_RDONLY)
os.dup2(raw_fd, 200)
os.set_inheritable(200, True)
if raw_fd != 200:
    os.close(raw_fd)
os.execv(exe_path, [exe_path, "--exact", "discriminators::mutant_fd_leak_probe_catches_omit_close_range_on_fd_200", "--nocapture"])
"#;
        let out = Command::new("/usr/bin/python3")
            .args([
                "-I",
                "-S",
                "-c",
                helper,
                &secret.to_string_lossy(),
                &self_exe.to_string_lossy(),
            ])
            .env("LLB_IN_FD200_SUBPROCESS", "1")
            .output()
            .unwrap();
        let inner_stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success(),
            "FD 200 subprocess discriminator failed (rc={:?}):\nstdout={inner_stdout}\nstderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            inner_stdout.contains("test result: ok. 1 passed; 0 failed;"),
            "FD 200 inner subprocess must execute 1 passing test, got:\n{inner_stdout}"
        );
    }
}
