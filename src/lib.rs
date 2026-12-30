#![deny(unsafe_code)]

pub mod runner;
pub mod sys;

pub use landlock_pidfd_policy as policy_crate;
pub use runner::{
    build_ruleset, pin_path_no_symlinks, preflight, probe_same_uid_ipc_endpoints, run_jailed,
    run_with_sys, JailError, PinError, PinnedKind, PreflightCheck, PreflightReport, RunSummary,
};
pub use sys::{
    evaluate_fallback_gate_read, parse_kernel_ge_6_9, ChildSpawnOptions, FallbackGateAction,
    FdMeta, LinuxSysOps, MockPollAction, MockSysOps, MockSyscall, SysFd, SysOps,
};

#[cfg(feature = "mutants")]
pub use runner::{
    build_ruleset_with_mutants, pin_path_with_mutants, run_jailed_with_mutants,
    run_with_sys_and_mutants, RunnerMutants,
};
