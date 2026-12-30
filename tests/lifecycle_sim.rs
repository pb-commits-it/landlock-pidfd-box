#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use landlock_pidfd_box::sys::uapi::*;
use landlock_pidfd_box::{
    evaluate_fallback_gate_read, parse_kernel_ge_6_9, pin_path_no_symlinks, run_with_sys,
    FallbackGateAction, FdMeta, JailError, MockPollAction, MockSysOps, MockSyscall, PinError,
    PinnedKind,
};
use landlock_pidfd_policy::{
    policy, AbiMode, AccessPreset, ChildStage, ChildStageError, CompiledPolicy, ExecSpec,
    FsRuleSpec, LifecycleError, LifecycleOutcome, LifecycleState, LimitsSpec, NetMode, NetSpec,
    PidfdLifecycle, PolicySpec, ScopeSpec,
};

fn mock_policy(
    timeout_ms: u64,
    kill_grace_ms: u64,
    isolate_pgid: bool,
    net_mode: NetMode,
    scope: ScopeSpec,
) -> CompiledPolicy {
    let (bind_ports, connect_ports) = if net_mode == NetMode::AllowlistTcp {
        (vec![18080], vec![5432])
    } else {
        (vec![], vec![])
    };
    let spec = PolicySpec {
        schema_version: 1,
        abi_mode: AbiMode::Strict,
        fs_abi: 3,
        min_abi: None,
        scope,
        exec: ExecSpec {
            path: "/usr/bin/sleep".into(),
            argv: vec!["sleep".into(), "60".into()],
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
            mode: net_mode,
            bind_ports,
            connect_ports,
        },
        limits: LimitsSpec {
            timeout_ms,
            kill_grace_ms,
            isolate_pgid,
            max_stdout_bytes: 65_536,
            ..LimitsSpec::default()
        },
    };
    policy::compile(&spec).unwrap()
}

#[test]
fn at14_fx10_timeout_direct_then_group_linux_lt_6_9() {
    let pol = mock_policy(
        200,
        0,
        true,
        NetMode::Unrestricted,
        ScopeSpec {
            abstract_unix_socket: true,
            signal: true,
        },
    );
    let mut mock = MockSysOps::new(6, false);
    mock.set_killed(SIGKILL);
    mock.push_poll(MockPollAction::Ready {
        advance_to_ms: 1,
        ready: vec![(mock.err_r_num, POLLIN | POLLHUP)],
    });
    mock.push_read(mock.err_r_num, Ok(vec![]));
    mock.push_poll(MockPollAction::Eintr { advance_to_ms: 95 });
    mock.push_poll(MockPollAction::Timeout { advance_to_ms: 200 });

    let summary = run_with_sys(&mock, &pol).unwrap();
    assert_eq!(
        summary.state_transitions,
        vec![
            LifecycleState::Starting,
            LifecycleState::Running,
            LifecycleState::KillSignaled,
            LifecycleState::Reaped,
        ]
    );
    assert_eq!(
        summary.outcome,
        LifecycleOutcome::TimedOut {
            reaped_si_code: CLD_KILLED,
            reaped_si_status: SIGKILL,
        }
    );
    assert_eq!(summary.exit_code, 124);
    assert_eq!(summary.post_reap_signal_attempts, 0);

    let trace = mock.trace();
    // Verify monotonic remaining_ms=105 after EINTR at t=95ms.
    assert!(trace.contains(&MockSyscall::Poll { timeout_ms: 105 }));

    // Verify exact NB1 order: direct pidfd_send_signal(5, 9, 0) FIRST, then kill(-42107, 9), then waitid, then close(5).
    let pos_direct = trace
        .iter()
        .position(|e| {
            *e == MockSyscall::PidfdSendSignal {
                pidfd: 5,
                sig: SIGKILL,
                flags: 0,
            }
        })
        .expect("missing direct pidfd_send_signal(5, SIGKILL, 0)");
    let pos_group = trace
        .iter()
        .position(|e| {
            *e == MockSyscall::KillPgid {
                pgid: 42107,
                sig: SIGKILL,
            }
        })
        .expect("missing kill(-42107, SIGKILL)");
    let pos_wait = trace
        .iter()
        .position(|e| *e == MockSyscall::WaitidPidfd { pidfd: 5 })
        .expect("missing waitid");
    let pos_close = trace
        .iter()
        .position(|e| *e == MockSyscall::CloseFd { fd: 5 })
        .expect("missing close(pidfd=5)");
    assert!(
        pos_direct < pos_group,
        "direct pidfd signal MUST precede group signal"
    );
    assert!(pos_group < pos_wait, "group signal MUST precede waitid");
    assert!(pos_wait < pos_close, "waitid MUST precede close(pidfd)");
}

#[test]
fn at14_fx10_timeout_direct_then_group_linux_ge_6_9() {
    let pol = mock_policy(
        200,
        0,
        true,
        NetMode::Unrestricted,
        ScopeSpec {
            abstract_unix_socket: true,
            signal: true,
        },
    );
    let mut mock = MockSysOps::new(8, true);
    mock.set_killed(SIGKILL);
    mock.push_poll(MockPollAction::Ready {
        advance_to_ms: 1,
        ready: vec![(mock.err_r_num, POLLIN | POLLHUP)],
    });
    mock.push_read(mock.err_r_num, Ok(vec![]));
    mock.push_poll(MockPollAction::Eintr { advance_to_ms: 95 });
    mock.push_poll(MockPollAction::Timeout { advance_to_ms: 200 });

    let summary = run_with_sys(&mock, &pol).unwrap();
    assert_eq!(summary.exit_code, 124);

    let trace = mock.trace();
    let pos_direct = trace
        .iter()
        .position(|e| {
            *e == MockSyscall::PidfdSendSignal {
                pidfd: 5,
                sig: SIGKILL,
                flags: 0,
            }
        })
        .expect("NB1: direct pidfd_send_signal(5, SIGKILL, 0) MUST run first on Linux >= 6.9");
    let pos_group = trace
        .iter()
        .position(|e| {
            *e == MockSyscall::PidfdSendSignal {
                pidfd: 5,
                sig: SIGKILL,
                flags: PIDFD_SIGNAL_PROCESS_GROUP,
            }
        })
        .expect("missing PIDFD_SIGNAL_PROCESS_GROUP on Linux >= 6.9");
    let pos_wait = trace
        .iter()
        .position(|e| *e == MockSyscall::WaitidPidfd { pidfd: 5 })
        .unwrap();
    assert!(pos_direct < pos_group);
    assert!(pos_group < pos_wait);
}

#[test]
fn at14_fx10_grace_window_direct_then_group() {
    let pol = mock_policy(
        200,
        50,
        true,
        NetMode::Unrestricted,
        ScopeSpec {
            abstract_unix_socket: true,
            signal: true,
        },
    );
    let mut mock = MockSysOps::new(8, true);
    mock.set_killed(SIGKILL);
    mock.push_poll(MockPollAction::Ready {
        advance_to_ms: 1,
        ready: vec![(mock.err_r_num, POLLIN | POLLHUP)],
    });
    mock.push_read(mock.err_r_num, Ok(vec![]));
    mock.push_poll(MockPollAction::Timeout { advance_to_ms: 200 });
    mock.push_poll(MockPollAction::Timeout { advance_to_ms: 250 });

    let summary = run_with_sys(&mock, &pol).unwrap();
    assert_eq!(
        summary.state_transitions,
        vec![
            LifecycleState::Starting,
            LifecycleState::Running,
            LifecycleState::GraceSignaled,
            LifecycleState::KillSignaled,
            LifecycleState::Reaped,
        ]
    );
    let trace = mock.trace();
    let t_dir = trace
        .iter()
        .position(|e| {
            *e == MockSyscall::PidfdSendSignal {
                pidfd: 5,
                sig: SIGTERM,
                flags: 0,
            }
        })
        .expect("NB1 grace direct SIGTERM missing");
    let t_grp = trace
        .iter()
        .position(|e| {
            *e == MockSyscall::PidfdSendSignal {
                pidfd: 5,
                sig: SIGTERM,
                flags: PIDFD_SIGNAL_PROCESS_GROUP,
            }
        })
        .expect("grace group SIGTERM missing");
    let k_dir = trace
        .iter()
        .position(|e| {
            *e == MockSyscall::PidfdSendSignal {
                pidfd: 5,
                sig: SIGKILL,
                flags: 0,
            }
        })
        .expect("kill direct SIGKILL missing");
    assert!(t_dir < t_grp && t_grp < k_dir);
}

#[test]
fn at14_fx11_boundary_exit_race_and_post_reap_forbidden() {
    let pol = mock_policy(
        200,
        0,
        true,
        NetMode::Unrestricted,
        ScopeSpec {
            abstract_unix_socket: true,
            signal: true,
        },
    );
    let mock = MockSysOps::new(6, true);
    mock.push_poll(MockPollAction::Ready {
        advance_to_ms: 1,
        ready: vec![(mock.err_r_num, POLLIN | POLLHUP)],
    });
    mock.push_read(mock.err_r_num, Ok(vec![]));
    mock.push_poll(MockPollAction::Timeout { advance_to_ms: 200 });

    let summary = run_with_sys(&mock, &pol).unwrap();
    assert_eq!(
        summary.outcome,
        LifecycleOutcome::TimedOut {
            reaped_si_code: CLD_EXITED,
            reaped_si_status: 0,
        }
    );
    assert_eq!(summary.exit_code, 124);
    assert_eq!(
        summary.state_transitions,
        vec![
            LifecycleState::Starting,
            LifecycleState::Running,
            LifecycleState::KillSignaled,
            LifecycleState::Reaped,
        ]
    );

    // Direct state-machine invariant check: signaling after Reaped is forbidden.
    let mut sm = PidfdLifecycle::new(0, 200, 0);
    sm.on_exec_confirmed().unwrap();
    sm.enter_kill().unwrap();
    sm.on_reaped().unwrap();
    assert_eq!(
        sm.check_can_signal(),
        Err(LifecycleError::PostReapSignalForbidden)
    );
    assert_eq!(sm.post_reap_signal_attempts(), 1);
}

#[test]
fn at14_fx18_all_subcases_a_through_g() {
    let pol = mock_policy(
        200,
        0,
        true,
        NetMode::Unrestricted,
        ScopeSpec {
            abstract_unix_socket: true,
            signal: true,
        },
    );

    // FX-18a: 256 KiB stdout with 64 KiB cap -> 65536 captured, stdout_truncated=true, exit 0.
    let m_a = MockSysOps::new(6, true);
    m_a.push_poll(MockPollAction::Ready {
        advance_to_ms: 1,
        ready: vec![(m_a.err_r_num, POLLIN | POLLHUP)],
    });
    m_a.push_read(m_a.err_r_num, Ok(vec![]));
    m_a.push_poll(MockPollAction::Ready {
        advance_to_ms: 5,
        ready: vec![(m_a.stdout_r_num, POLLIN)],
    });
    m_a.push_read(m_a.stdout_r_num, Ok(vec![b'A'; 262_144]));
    m_a.push_read(m_a.stdout_r_num, Ok(vec![]));
    m_a.push_poll(MockPollAction::Ready {
        advance_to_ms: 10,
        ready: vec![(m_a.pidfd_num, POLLIN)],
    });
    let sum_a = run_with_sys(&m_a, &pol).unwrap();
    assert_eq!(sum_a.stdout.len(), 65_536);
    assert!(sum_a.stdout_truncated);
    assert_eq!(sum_a.exit_code, 0);

    // FX-18b & FX-18c: simultaneous err_r + pidfd in Starting -> reads err_r BEFORE waitid -> exit 68.
    let m_bc = MockSysOps::new(6, true);
    let payload = ChildStageError {
        stage: 5,
        errno: EPERM,
        detail: 0,
        reserved: 0,
    }
    .to_le_bytes()
    .to_vec();
    m_bc.push_poll(MockPollAction::Ready {
        advance_to_ms: 1,
        ready: vec![(m_bc.pidfd_num, POLLIN), (m_bc.err_r_num, POLLIN | POLLHUP)],
    });
    m_bc.push_read(m_bc.err_r_num, Ok(payload));
    let err_bc = run_with_sys(&m_bc, &pol).unwrap_err();
    assert_eq!(err_bc.exit_code(), 68);
    assert_eq!(
        err_bc,
        JailError::ChildSetupFailed {
            stage: ChildStage::RestrictSelf,
            stage_raw: 5,
            errno: EPERM,
            detail: 0,
        }
    );
    let tr_bc = m_bc.trace();
    let pos_read_err = tr_bc
        .iter()
        .position(|e| *e == MockSyscall::Read { fd: m_bc.err_r_num })
        .unwrap();
    let pos_wait = tr_bc
        .iter()
        .position(|e| *e == MockSyscall::WaitidPidfd { pidfd: 5 })
        .unwrap();
    assert!(pos_read_err < pos_wait);

    // FX-18d: waitid returns ECHILD -> ChildAlreadyReapedEchild (exit 68).
    let mut m_d = MockSysOps::new(6, true);
    m_d.waitid_result = Err(ECHILD);
    m_d.push_poll(MockPollAction::Ready {
        advance_to_ms: 1,
        ready: vec![(m_d.err_r_num, POLLIN | POLLHUP)],
    });
    m_d.push_read(m_d.err_r_num, Ok(vec![]));
    m_d.push_poll(MockPollAction::Ready {
        advance_to_ms: 5,
        ready: vec![(m_d.pidfd_num, POLLIN)],
    });
    let err_d = run_with_sys(&m_d, &pol).unwrap_err();
    assert_eq!(err_d, JailError::ChildAlreadyReapedEchild);
    assert_eq!(err_d.exit_code(), 68);

    // FX-18e: clone3 ENOSYS fallback gate-pipe EOF -> _exit(126) without execve.
    assert_eq!(
        evaluate_fallback_gate_read(&[Err(EINTR), Ok(0)]),
        FallbackGateAction::Exit126WithoutExecve
    );
    assert_eq!(
        evaluate_fallback_gate_read(&[Err(EPERM)]),
        FallbackGateAction::Exit126WithoutExecve
    );
    assert_eq!(
        evaluate_fallback_gate_read(&[Err(EINTR), Ok(1)]),
        FallbackGateAction::ProceedToStage1
    );

    // FX-18f: ruleset_attr_size exact 8 / 16 / 24 / 24 across (net, scope) combinations.
    let size_cases = [
        (NetMode::Unrestricted, false, false, 8usize),
        (NetMode::AllowlistTcp, false, false, 16usize),
        (NetMode::Unrestricted, true, true, 24usize),
        (NetMode::AllowlistTcp, true, true, 24usize),
    ];
    for (nm, abs_u, sig_s, exp_sz) in size_cases {
        let p = mock_policy(
            200,
            0,
            true,
            nm,
            ScopeSpec {
                abstract_unix_socket: abs_u,
                signal: sig_s,
            },
        );
        let m = MockSysOps::new(6, true);
        m.push_poll(MockPollAction::Ready {
            advance_to_ms: 1,
            ready: vec![(m.err_r_num, POLLIN | POLLHUP)],
        });
        m.push_read(m.err_r_num, Ok(vec![]));
        m.push_poll(MockPollAction::Ready {
            advance_to_ms: 2,
            ready: vec![(m.pidfd_num, POLLIN)],
        });
        let _ = run_with_sys(&m, &p).unwrap();
        let create = m
            .trace()
            .into_iter()
            .find_map(|ev| match ev {
                MockSyscall::CreateRuleset { size, .. } => Some(size),
                _ => None,
            })
            .unwrap();
        assert_eq!(create, exp_sz, "ruleset_attr_size mismatch for {nm:?}");
    }

    // FX-18g (NB1): group signal returns ESRCH on BOTH Linux < 6.9 and Linux >= 6.9 -> non-fatal TimedOut (124).
    for ge_6_9 in [false, true] {
        let mut m_g = MockSysOps::new(8, ge_6_9);
        m_g.group_signal_result = Err(ESRCH);
        m_g.waitid_result = Ok(SigInfo {
            si_code: CLD_KILLED,
            si_pid: 42107,
            si_status: SIGKILL,
            ..SigInfo::default()
        });
        m_g.push_poll(MockPollAction::Ready {
            advance_to_ms: 1,
            ready: vec![(m_g.err_r_num, POLLIN | POLLHUP)],
        });
        m_g.push_read(m_g.err_r_num, Ok(vec![]));
        m_g.push_poll(MockPollAction::Timeout { advance_to_ms: 200 });

        let sum_g = run_with_sys(&m_g, &pol).unwrap();
        assert_eq!(sum_g.exit_code, 124);
        assert_eq!(
            sum_g.outcome,
            LifecycleOutcome::TimedOut {
                reaped_si_code: CLD_KILLED,
                reaped_si_status: SIGKILL,
            }
        );
        let tr = m_g.trace();
        assert!(tr.contains(&MockSyscall::PidfdSendSignal {
            pidfd: 5,
            sig: SIGKILL,
            flags: 0,
        }));
    }
}

#[test]
fn at14_signalfd_supervisor_sigterm_direct_then_group() {
    let pol = mock_policy(
        5000,
        500,
        true,
        NetMode::Unrestricted,
        ScopeSpec {
            abstract_unix_socket: true,
            signal: true,
        },
    );
    let mut m = MockSysOps::new(8, true);
    m.set_killed(SIGKILL);
    m.push_poll(MockPollAction::Ready {
        advance_to_ms: 1,
        ready: vec![(m.err_r_num, POLLIN | POLLHUP)],
    });
    m.push_read(m.err_r_num, Ok(vec![]));
    m.push_poll(MockPollAction::Ready {
        advance_to_ms: 50,
        ready: vec![(m.signal_fd_num, POLLIN)],
    });
    let mut sfd_info = vec![0u8; 128];
    sfd_info[0..4].copy_from_slice(&(SIGTERM as u32).to_ne_bytes());
    m.push_read(m.signal_fd_num, Ok(sfd_info));

    let sum = run_with_sys(&m, &pol).unwrap();
    assert_eq!(sum.exit_code, 128 + SIGTERM);
    assert_eq!(
        sum.outcome,
        LifecycleOutcome::InterruptedBySignal {
            supervisor_sig: SIGTERM,
            reaped_si_code: CLD_KILLED,
            reaped_si_status: SIGKILL,
        }
    );
    let tr = m.trace();
    let d_pos = tr
        .iter()
        .position(|e| {
            *e == MockSyscall::PidfdSendSignal {
                pidfd: 5,
                sig: SIGKILL,
                flags: 0,
            }
        })
        .unwrap();
    let g_pos = tr
        .iter()
        .position(|e| {
            *e == MockSyscall::PidfdSendSignal {
                pidfd: 5,
                sig: SIGKILL,
                flags: PIDFD_SIGNAL_PROCESS_GROUP,
            }
        })
        .unwrap();
    assert!(d_pos < g_pos);
}

#[test]
fn f1_f6_pin_dev_dir_rejected_and_spoofed_rdev_rejected() {
    // Kernel version parser check for Linux >= 6.9 PIDFD_SIGNAL_PROCESS_GROUP gating.
    assert!(parse_kernel_ge_6_9("8.0.0-1-generic"));
    assert!(parse_kernel_ge_6_9("6.12.1"));
    assert!(parse_kernel_ge_6_9("6.9.0-rc1"));
    assert!(parse_kernel_ge_6_9("6.9.0"));
    assert!(!parse_kernel_ge_6_9("6.8.12-generic"));
    assert!(!parse_kernel_ge_6_9("5.15.0"));
    assert!(!parse_kernel_ge_6_9(""));

    // F6: Valid /dev/null with st_rdev 1:3 -> SafeCharDevice.
    let mut m_ok = MockSysOps::new(8, true);
    m_ok.meta_override = Some(FdMeta {
        mode: S_IFCHR | 0o666,
        rdev: 0x0103, // major 1, minor 3
        uid: 0,
    });
    let (_fd, kind) = pin_path_no_symlinks(&m_ok, "/dev/null").unwrap();
    assert_eq!(kind, PinnedKind::SafeCharDevice);

    // F6: Spoofed /dev/null with st_rdev 5:0 (/dev/tty) -> UnsupportedFileType!
    let mut m_spoof = MockSysOps::new(8, true);
    m_spoof.meta_override = Some(FdMeta {
        mode: S_IFCHR | 0o666,
        rdev: 0x0500, // major 5, minor 0
        uid: 0,
    });
    assert!(matches!(
        pin_path_no_symlinks(&m_spoof, "/dev/null"),
        Err(PinError::UnsupportedFileType { .. })
    ));

    // F1 defense-in-depth at pin time: directory under /dev rejected.
    let m_dir = MockSysOps::new(8, true);
    assert_eq!(
        pin_path_no_symlinks(&m_dir, "/dev/pts").unwrap_err(),
        PinError::DevDirectoryForbidden {
            path: "/dev/pts".into()
        }
    );
}

trait MockMutExt {
    fn set_killed(&mut self, sig: i32);
}

impl MockMutExt for MockSysOps {
    fn set_killed(&mut self, sig: i32) {
        self.waitid_result = Ok(SigInfo {
            si_code: CLD_KILLED,
            si_pid: self.child_pid,
            si_status: sig,
            ..SigInfo::default()
        });
    }
}

#[cfg(feature = "mutants")]
mod discriminators {
    use super::*;
    use landlock_pidfd_box::{run_with_sys_and_mutants, RunnerMutants};

    #[test]
    fn d7_reap_before_signal_rejected_by_state_machine() {
        let pol = mock_policy(
            200,
            0,
            true,
            NetMode::Unrestricted,
            ScopeSpec {
                abstract_unix_socket: true,
                signal: true,
            },
        );
        let mut m = MockSysOps::new(6, true);
        m.set_killed(SIGKILL);
        m.push_poll(MockPollAction::Ready {
            advance_to_ms: 1,
            ready: vec![(m.err_r_num, POLLIN | POLLHUP)],
        });
        m.push_read(m.err_r_num, Ok(vec![]));
        m.push_poll(MockPollAction::Timeout { advance_to_ms: 200 });

        let res = run_with_sys_and_mutants(
            &m,
            &pol,
            RunnerMutants {
                reap_before_signal: true,
                ..RunnerMutants::default()
            },
        );
        assert_eq!(res.unwrap_err(), JailError::PostReapSignalRejected);
    }

    #[test]
    fn d9_undersized_ruleset_attr_caught_by_mock_sysops() {
        let pol = mock_policy(
            200,
            0,
            true,
            NetMode::AllowlistTcp,
            ScopeSpec {
                abstract_unix_socket: true,
                signal: true,
            },
        );
        let m = MockSysOps::new(6, true);
        m.push_poll(MockPollAction::Ready {
            advance_to_ms: 1,
            ready: vec![(m.err_r_num, POLLIN | POLLHUP)],
        });
        m.push_read(m.err_r_num, Ok(vec![]));
        m.push_poll(MockPollAction::Ready {
            advance_to_ms: 2,
            ready: vec![(m.pidfd_num, POLLIN)],
        });
        let _ = run_with_sys_and_mutants(
            &m,
            &pol,
            RunnerMutants {
                undersize_ruleset_attr: true,
                ..RunnerMutants::default()
            },
        )
        .unwrap();
        let sz = m
            .trace()
            .into_iter()
            .find_map(|e| match e {
                MockSyscall::CreateRuleset { size, .. } => Some(size),
                _ => None,
            })
            .unwrap();
        assert_eq!(sz, 16, "D9 mutant must pass undersized 16 instead of 24");
        assert_ne!(sz, 24);
    }

    #[test]
    fn d12_drop_direct_pidfd_signal_breaks_fx10_order_in_mock() {
        let pol = mock_policy(
            200,
            0,
            true,
            NetMode::Unrestricted,
            ScopeSpec {
                abstract_unix_socket: true,
                signal: true,
            },
        );
        let mut m = MockSysOps::new(8, true);
        m.group_signal_result = Err(ESRCH);
        m.set_killed(SIGKILL);
        m.push_poll(MockPollAction::Ready {
            advance_to_ms: 1,
            ready: vec![(m.err_r_num, POLLIN | POLLHUP)],
        });
        m.push_read(m.err_r_num, Ok(vec![]));
        m.push_poll(MockPollAction::Timeout { advance_to_ms: 200 });

        let _ = run_with_sys_and_mutants(
            &m,
            &pol,
            RunnerMutants {
                drop_direct_pidfd_signal: true,
                ..RunnerMutants::default()
            },
        )
        .unwrap();
        let has_direct = m.trace().contains(&MockSyscall::PidfdSendSignal {
            pidfd: 5,
            sig: SIGKILL,
            flags: 0,
        });
        assert!(
            !has_direct,
            "D12 mutant must omit direct pidfd_send_signal(5, SIGKILL, 0)"
        );
    }
}
