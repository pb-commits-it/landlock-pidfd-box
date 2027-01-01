#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::ffi::CStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use landlock_pidfd_box::sys::uapi::*;
use landlock_pidfd_box::sys::SpawnedChild;
use landlock_pidfd_box::{
    run_jailed, run_with_sys, ChildSpawnOptions, FdMeta, MockPollAction, MockSysOps, SysFd, SysOps,
};
use landlock_pidfd_policy::{
    parse_json, policy, AbiMode, AccessPreset, CompiledPolicy, EscalationKind, ExecSpec,
    FsRuleSpec, JsonValue, LifecycleOutcome, LimitsSpec, NetMode, NetSpec, PidfdLifecycle,
    PolicySpec, ScopeSpec, MAX_ESCALATION_EVENTS,
};

static TEL_SEQ: AtomicU64 = AtomicU64::new(1);

struct TelemetryTempDir {
    path: PathBuf,
}

impl TelemetryTempDir {
    fn new(tag: &str) -> Self {
        let base = std::env::var_os("CARGO_TARGET_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target"))
            .join("tel");
        fs::create_dir_all(&base).unwrap();
        let canon = fs::canonicalize(&base).unwrap();
        let id = TEL_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = canon.join(format!("{tag}_{}_{id}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        Self { path: dir }
    }

    fn str(&self) -> String {
        self.path.to_str().unwrap().to_string()
    }
}

impl Drop for TelemetryTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn live_py_policy(
    cwd: &str,
    script: &str,
    timeout_ms: u64,
    kill_grace_ms: u64,
    max_stdout_bytes: usize,
) -> CompiledPolicy {
    let spec = PolicySpec {
        schema_version: 1,
        abi_mode: AbiMode::Strict,
        fs_abi: 3,
        min_abi: None,
        scope: ScopeSpec {
            abstract_unix_socket: false,
            signal: false,
        },
        exec: ExecSpec {
            path: "/usr/bin/python3".into(),
            argv: vec![
                "python3".into(),
                "-I".into(),
                "-S".into(),
                "-c".into(),
                script.into(),
            ],
            cwd: cwd.into(),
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
                path: cwd.into(),
                access: AccessPreset::Rw,
            },
        ],
        net: NetSpec {
            mode: NetMode::Unrestricted,
            bind_ports: vec![],
            connect_ports: vec![],
        },
        limits: LimitsSpec {
            timeout_ms,
            kill_grace_ms,
            isolate_pgid: true,
            max_stdout_bytes,
            ..LimitsSpec::default()
        },
    };
    policy::compile(&spec).unwrap()
}

fn mock_policy(timeout_ms: u64, kill_grace_ms: u64, max_stdout_bytes: usize) -> CompiledPolicy {
    let spec = PolicySpec {
        schema_version: 1,
        abi_mode: AbiMode::Strict,
        fs_abi: 3,
        min_abi: None,
        scope: ScopeSpec::default(),
        exec: ExecSpec {
            path: "/usr/bin/sleep".into(),
            argv: vec!["sleep".into(), "1".into()],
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
            bind_ports: vec![],
            connect_ports: vec![],
        },
        limits: LimitsSpec {
            timeout_ms,
            kill_grace_ms,
            isolate_pgid: true,
            max_stdout_bytes,
            ..LimitsSpec::default()
        },
    };
    policy::compile(&spec).unwrap()
}

#[test]
fn live_atomic_pidfd_rusage_captures_cpu_rss_page_faults_and_zero_zombies() {
    let wd = TelemetryTempDir::new("rusage");
    // Burn modest user CPU and touch several megabytes of anonymous memory.
    let script = r#"
buf = bytearray(4 * 1024 * 1024)
for i in range(0, len(buf), 4096):
    buf[i] = (i // 4096) & 0xFF
acc = 0
for i in range(400_000):
    acc = (acc + (i * 3)) & 0xFFFF_FFFF
print(acc)
"#;
    let pol = live_py_policy(&wd.str(), script, 10_000, 0, 65_536);
    let summary = run_jailed(&pol).unwrap();

    assert_eq!(summary.exit_code, 0);
    assert_eq!(summary.outcome, LifecycleOutcome::Exited(0));
    assert_eq!(summary.attribution.category, "normal_exit");
    assert_eq!(summary.attribution.si_code, CLD_EXITED);
    assert_eq!(summary.attribution.si_status, 0);
    assert!(!summary.attribution.core_dumped);
    assert!(!summary.attribution.timed_out);
    assert!(
        summary.rusage.max_rss_kib > 0,
        "expected non-zero max_rss_kib: {:?}",
        summary.rusage
    );
    assert!(
        summary.rusage.minor_page_faults > 0,
        "expected non-zero minor_page_faults: {:?}",
        summary.rusage
    );
    assert!(
        summary.rusage.user_time_us > 0,
        "expected non-zero user_time_us: {:?}",
        summary.rusage
    );
    assert!(
        !Path::new(&format!("/proc/{}", summary.child_pid)).exists(),
        "zombie /proc/{} remained after reap",
        summary.child_pid
    );

    // Verify all 6 additive telemetry JSON keys are emitted cleanly.
    let parsed = parse_json(&summary.to_canonical_json()).unwrap();
    let obj = parsed.as_object().unwrap();
    for key in [
        "wall_time_ms",
        "stdout_observed_total_bytes",
        "stderr_observed_total_bytes",
        "rusage",
        "attribution",
        "escalation_trace",
    ] {
        assert!(obj.contains_key(key), "missing telemetry key {key}");
    }
    let ru_obj = obj.get("rusage").unwrap().as_object().unwrap();
    assert!(
        ru_obj
            .get("max_rss_kib")
            .and_then(JsonValue::as_i64)
            .unwrap()
            > 0
    );
}

#[test]
fn mock_cld_dumped_and_live_signals_sigterm_sigkill_sigxcpu_attribution() {
    // 1. Deterministic CLD_DUMPED verification via MockSysOps (no host core_pattern variance).
    let pol_m = mock_policy(2_000, 0, 65_536);
    let mut mock = MockSysOps::new(6, true);
    mock.waitid_result = Ok(SigInfo {
        si_code: CLD_DUMPED,
        si_pid: mock.child_pid,
        si_status: 6, // SIGABRT
        ..SigInfo::default()
    });
    mock.rusage_result = RUsage {
        ru_utime: TimeVal {
            tv_sec: 0,
            tv_usec: 12_500,
        },
        ru_maxrss: 8_192,
        ru_minflt: 120,
        ..RUsage::default()
    };
    mock.push_poll(MockPollAction::Ready {
        advance_to_ms: 1,
        ready: vec![(mock.err_r_num, POLLIN | POLLHUP)],
    });
    mock.push_read(mock.err_r_num, Ok(vec![]));
    mock.push_poll(MockPollAction::Ready {
        advance_to_ms: 42,
        ready: vec![(mock.pidfd_num, POLLIN)],
    });
    let sum_m = run_with_sys(&mock, &pol_m).unwrap();
    assert_eq!(sum_m.exit_code, 128 + 6);
    assert_eq!(sum_m.outcome, LifecycleOutcome::Signaled(6));
    assert_eq!(sum_m.attribution.category, "signaled_core_dumped");
    assert_eq!(sum_m.attribution.si_code, CLD_DUMPED);
    assert_eq!(sum_m.attribution.signal, Some(6));
    assert_eq!(sum_m.attribution.signal_name, Some("SIGABRT"));
    assert!(sum_m.attribution.core_dumped);
    assert_eq!(sum_m.wall_time_ms, 42);
    assert_eq!(sum_m.rusage.user_time_us, 12_500);
    assert_eq!(sum_m.rusage.max_rss_kib, 8_192);

    // 2. Live non-dumping self-signals (SIGTERM and SIGKILL) -> CLD_KILLED, core_dumped == false.
    let wd = TelemetryTempDir::new("signals");
    for (sig, sig_str) in [(SIGTERM, "SIGTERM"), (SIGKILL, "SIGKILL")] {
        let script = format!("import os, signal; os.kill(os.getpid(), {sig})");
        let pol = live_py_policy(&wd.str(), &script, 5_000, 0, 65_536);
        let sum = run_jailed(&pol).unwrap();
        assert_eq!(sum.exit_code, 128 + sig);
        assert_eq!(sum.outcome, LifecycleOutcome::Signaled(sig));
        assert_eq!(sum.attribution.si_code, CLD_KILLED);
        assert_eq!(sum.attribution.signal_name, Some(sig_str));
        assert!(!sum.attribution.core_dumped);
        assert_eq!(sum.attribution.category, "signaled");
    }

    // 3. Live SIGXCPU: default action on Linux dumps core, so pipe core_pattern hosts report
    //    CLD_DUMPED even with RLIMIT_CORE=0 while file-pattern hosts report CLD_KILLED.
    //    Accept either CLD_KILLED or CLD_DUMPED and assert attribution matches si_code.
    let script_xcpu = format!("import os; os.kill(os.getpid(), {SIGXCPU})");
    let pol_xcpu = live_py_policy(&wd.str(), &script_xcpu, 5_000, 0, 65_536);
    let sum_xcpu = run_jailed(&pol_xcpu).unwrap();
    assert_eq!(sum_xcpu.exit_code, 128 + SIGXCPU);
    assert_eq!(sum_xcpu.outcome, LifecycleOutcome::Signaled(SIGXCPU));
    assert_eq!(sum_xcpu.attribution.signal_name, Some("SIGXCPU"));
    assert!(
        sum_xcpu.attribution.si_code == CLD_KILLED || sum_xcpu.attribution.si_code == CLD_DUMPED,
        "expected CLD_KILLED or CLD_DUMPED for SIGXCPU, got {}",
        sum_xcpu.attribution.si_code
    );
    assert_eq!(
        sum_xcpu.attribution.core_dumped,
        sum_xcpu.attribution.si_code == CLD_DUMPED
    );
}

#[test]
fn escalation_trace_records_sigterm_then_sigkill_ordering_and_zero_post_reap() {
    // 1. Deterministic mock escalation trace: GraceTermDirect -> GraceTermGroup -> HardKillDirect -> HardKillGroup.
    let pol_m = mock_policy(200, 50, 65_536);
    let mut mock = MockSysOps::new(6, true);
    mock.waitid_result = Ok(SigInfo {
        si_code: CLD_KILLED,
        si_pid: mock.child_pid,
        si_status: SIGKILL,
        ..SigInfo::default()
    });
    mock.push_poll(MockPollAction::Ready {
        advance_to_ms: 1,
        ready: vec![(mock.err_r_num, POLLIN | POLLHUP)],
    });
    mock.push_read(mock.err_r_num, Ok(vec![]));
    mock.push_poll(MockPollAction::Timeout { advance_to_ms: 200 });
    mock.push_poll(MockPollAction::Timeout { advance_to_ms: 250 });

    let sum_m = run_with_sys(&mock, &pol_m).unwrap();
    assert_eq!(sum_m.exit_code, 124);
    assert_eq!(sum_m.post_reap_signal_attempts, 0);
    assert_eq!(sum_m.attribution.category, "timed_out_hard_kill");
    assert!(sum_m.attribution.timed_out);

    let kinds: Vec<EscalationKind> = sum_m.escalation_trace.iter().map(|e| e.kind).collect();
    assert_eq!(
        kinds,
        vec![
            EscalationKind::GraceTermDirect,
            EscalationKind::GraceTermGroup,
            EscalationKind::HardKillDirect,
            EscalationKind::HardKillGroup,
        ]
    );
    assert_eq!(sum_m.escalation_trace[0].signal, SIGTERM);
    assert_eq!(sum_m.escalation_trace[0].elapsed_ms, 200);
    assert_eq!(sum_m.escalation_trace[2].signal, SIGKILL);
    assert_eq!(sum_m.escalation_trace[2].elapsed_ms, 250);

    // 2. Live child ignoring SIGTERM escalates cleanly to SIGKILL.
    let wd = TelemetryTempDir::new("escalate");
    let script = r#"
import signal, time
signal.signal(signal.SIGTERM, signal.SIG_IGN)
time.sleep(5)
"#;
    let pol_live = live_py_policy(&wd.str(), script, 1_000, 150, 65_536);
    let sum_live = run_jailed(&pol_live).unwrap();
    assert_eq!(sum_live.exit_code, 124);
    assert_eq!(sum_live.post_reap_signal_attempts, 0);
    assert_eq!(sum_live.attribution.category, "timed_out_hard_kill");
    assert!(sum_live
        .escalation_trace
        .iter()
        .any(|e| e.kind == EscalationKind::GraceTermDirect && e.signal == SIGTERM));
    assert!(sum_live
        .escalation_trace
        .iter()
        .any(|e| e.kind == EscalationKind::HardKillDirect && e.signal == SIGKILL));
}

#[test]
fn grace_window_sigterm_trap_exit_0_attributes_timed_out_grace_exit() {
    let wd = TelemetryTempDir::new("grace_exit");
    let script = r#"
import os, signal, time
def on_term(_sig, _frm):
    os._exit(0)
signal.signal(signal.SIGTERM, on_term)
time.sleep(5)
"#;
    let pol = live_py_policy(&wd.str(), script, 1_000, 400, 65_536);
    let sum = run_jailed(&pol).unwrap();
    assert_eq!(sum.exit_code, 124);
    assert_eq!(
        sum.outcome,
        LifecycleOutcome::TimedOut {
            reaped_si_code: CLD_EXITED,
            reaped_si_status: 0,
        }
    );
    assert_eq!(sum.attribution.category, "timed_out_grace_exit");
    assert_eq!(sum.attribution.si_code, CLD_EXITED);
    assert_eq!(sum.attribution.si_status, 0);
    assert!(sum.attribution.timed_out);
    assert_eq!(sum.attribution.signal, None);
}

#[test]
fn observed_stdio_total_bytes_exceeds_truncation_cap_mock_and_live() {
    // 1. Live test: write 32 KiB to stdout with cap 1024 B.
    let wd = TelemetryTempDir::new("stdio_obs");
    let script = "import os; os.write(1, b'X' * 32768); os.write(2, b'E' * 2048)";
    let pol = live_py_policy(&wd.str(), script, 5_000, 0, 1_024);
    let sum = run_jailed(&pol).unwrap();
    assert_eq!(sum.exit_code, 0);
    assert_eq!(sum.stdout.len(), 1_024);
    assert!(sum.stdout_truncated);
    assert_eq!(sum.stdout_observed_total_bytes, 32_768);
    assert_eq!(sum.stderr.len(), 2_048);
    assert!(!sum.stderr_truncated);
    assert_eq!(sum.stderr_observed_total_bytes, 2_048);

    // 2. Mock test: 2048 bytes read against 256 byte cap.
    let pol_m = mock_policy(2_000, 0, 256);
    let mock = MockSysOps::new(6, true);
    mock.push_poll(MockPollAction::Ready {
        advance_to_ms: 1,
        ready: vec![(mock.err_r_num, POLLIN | POLLHUP)],
    });
    mock.push_read(mock.err_r_num, Ok(vec![]));
    mock.push_poll(MockPollAction::Ready {
        advance_to_ms: 5,
        ready: vec![(mock.stdout_r_num, POLLIN)],
    });
    mock.push_read(mock.stdout_r_num, Ok(vec![b'Z'; 2_048]));
    mock.push_poll(MockPollAction::Ready {
        advance_to_ms: 10,
        ready: vec![(mock.pidfd_num, POLLIN)],
    });
    let sum_m = run_with_sys(&mock, &pol_m).unwrap();
    assert_eq!(sum_m.stdout.len(), 256);
    assert!(sum_m.stdout_truncated);
    assert_eq!(sum_m.stdout_observed_total_bytes, 2_048);
}

#[test]
fn escalation_trace_bounded_at_16_and_defaulted_waitid_rusage_returns_enosys() {
    let mut lc = PidfdLifecycle::new(0, 1_000, 100);
    for i in 0..MAX_ESCALATION_EVENTS {
        assert!(lc.record_escalation(i as u64, EscalationKind::GraceTermDirect, SIGTERM, None));
    }
    assert!(!lc.record_escalation(99, EscalationKind::HardKillDirect, SIGKILL, None));
    assert_eq!(lc.escalation_trace().len(), MAX_ESCALATION_EVENTS);

    // Minimal SysOps implementation omitting waitid_pidfd_with_rusage -> MUST return Err(ENOSYS),
    // never silent all-zero rusage.
    struct MinimalSys;
    impl SysOps for MinimalSys {
        fn probe_landlock_abi(&self) -> Result<u32, i32> {
            Ok(6)
        }
        fn supports_pidfd_signal_pgroup(&self) -> bool {
            false
        }
        fn landlock_create_ruleset(
            &self,
            _attr: &LandlockRulesetAttr,
            _size: usize,
        ) -> Result<SysFd, i32> {
            Err(ENOSYS)
        }
        fn landlock_add_path_rule(
            &self,
            _ruleset: &SysFd,
            _attr: &LandlockPathBeneathAttr,
        ) -> Result<(), i32> {
            Err(ENOSYS)
        }
        fn landlock_add_net_rule(
            &self,
            _ruleset: &SysFd,
            _attr: &LandlockNetPortAttr,
        ) -> Result<(), i32> {
            Err(ENOSYS)
        }
        fn openat_path(
            &self,
            _dirfd: Option<&SysFd>,
            _name: &CStr,
            _flags: i32,
        ) -> Result<SysFd, i32> {
            Err(ENOSYS)
        }
        fn inspect_fd_meta(&self, fd: SysFd) -> (SysFd, Result<FdMeta, i32>) {
            (fd, Err(ENOSYS))
        }
        fn check_sigchld_disposition(&self) -> Result<(), i32> {
            Err(ENOSYS)
        }
        fn spawn_jailed(
            &self,
            _policy: &CompiledPolicy,
            _ruleset: SysFd,
            _cwd: SysFd,
            _opts: ChildSpawnOptions,
        ) -> Result<SpawnedChild, i32> {
            Err(ENOSYS)
        }
        fn poll(&self, _fds: &mut [PollFd], _timeout_ms: i32) -> Result<usize, i32> {
            Err(ENOSYS)
        }
        fn read_nonblock(&self, _fd: &SysFd, _buf: &mut [u8]) -> Result<usize, i32> {
            Err(ENOSYS)
        }
        fn pidfd_send_signal(&self, _pidfd: &SysFd, _sig: i32, _flags: u32) -> Result<(), i32> {
            Err(ENOSYS)
        }
        fn kill_pid(&self, _pid: i32, _sig: i32) -> Result<(), i32> {
            Err(ENOSYS)
        }
        fn kill_pgid(&self, _pgid: i32, _sig: i32) -> Result<(), i32> {
            Err(ENOSYS)
        }
        fn waitid_pidfd(&self, _pidfd: &SysFd) -> Result<SigInfo, i32> {
            Ok(SigInfo::default())
        }
        fn close_fd(&self, _fd: SysFd) {}
        fn now_ms(&self) -> u64 {
            0
        }
    }

    let min_sys = MinimalSys;
    assert_eq!(
        min_sys.waitid_pidfd_with_rusage(&SysFd::Mock(5)),
        Err(ENOSYS)
    );
}

#[cfg(feature = "mutants")]
mod discriminators {
    use super::*;
    use landlock_pidfd_box::{run_jailed_with_mutants, run_with_sys_and_mutants, RunnerMutants};
    use landlock_pidfd_policy::ChildRusage;

    #[test]
    fn mutant_zero_rusage_on_reap_loses_child_telemetry() {
        // Part 1: Deterministic mock discriminator.
        let pol_m = mock_policy(2_000, 0, 65_536);
        let setup_mock = || {
            let mut m = MockSysOps::new(6, true);
            m.rusage_result = RUsage {
                ru_utime: TimeVal {
                    tv_sec: 1,
                    tv_usec: 250_000,
                },
                ru_maxrss: 16_384,
                ru_minflt: 300,
                ..RUsage::default()
            };
            m.push_poll(MockPollAction::Ready {
                advance_to_ms: 1,
                ready: vec![(m.err_r_num, POLLIN | POLLHUP)],
            });
            m.push_read(m.err_r_num, Ok(vec![]));
            m.push_poll(MockPollAction::Ready {
                advance_to_ms: 15,
                ready: vec![(m.pidfd_num, POLLIN)],
            });
            m
        };
        let prod_m = run_with_sys(&setup_mock(), &pol_m).unwrap();
        assert_eq!(prod_m.rusage.user_time_us, 1_250_000);
        assert_eq!(prod_m.rusage.max_rss_kib, 16_384);

        let mut_m = run_with_sys_and_mutants(
            &setup_mock(),
            &pol_m,
            RunnerMutants {
                zero_rusage_on_reap: true,
                ..RunnerMutants::default()
            },
        )
        .unwrap();
        assert_eq!(
            mut_m.rusage,
            ChildRusage::default(),
            "zero_rusage_on_reap mutant must drop rusage in mock run"
        );

        // Part 2: Live CPU-burning child discriminator.
        let wd = TelemetryTempDir::new("mut_rusage");
        let script = "acc = 0\nfor i in range(300_000): acc += i\nprint(acc)";
        let pol_live = live_py_policy(&wd.str(), script, 10_000, 0, 65_536);

        let prod_live = run_jailed(&pol_live).unwrap();
        assert!(prod_live.rusage.max_rss_kib > 0);
        assert!(prod_live.rusage.user_time_us > 0);

        let mut_live = run_jailed_with_mutants(
            &pol_live,
            RunnerMutants {
                zero_rusage_on_reap: true,
                ..RunnerMutants::default()
            },
        )
        .unwrap();
        assert_eq!(
            mut_live.rusage,
            ChildRusage::default(),
            "zero_rusage_on_reap mutant must lose live child rusage telemetry"
        );
    }
}
