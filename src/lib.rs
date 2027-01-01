#![deny(unsafe_code)]

#[cfg(all(feature = "mutants", not(debug_assertions)))]
compile_error!(
    "feature \"mutants\" is strictly for debug-mode discriminator tests and is forbidden in release builds"
);

pub mod probe_suite;
pub mod runner;
pub mod sys;

pub use landlock_pidfd_policy as policy_crate;
pub use probe_suite::{
    run_adversarial_probe_suite, run_adversarial_probe_suite_with_config, ProbeCaseResult,
    ProbeOutcome, ProbeSuiteReport,
};
pub use runner::{
    build_ruleset, pin_path_no_symlinks, preflight, probe_host_abi, probe_host_abi_checked,
    probe_same_uid_ipc_endpoints, run_jailed, run_with_sys, rusage_to_child_rusage, JailError,
    PinError, PinnedKind, PreflightCheck, PreflightReport, RunSummary,
};
pub use sys::{
    evaluate_fallback_gate_read, parse_kernel_ge_6_9, probe_landlock_abi, probe_landlock_errata,
    ChildSpawnOptions, FallbackGateAction, FdMeta, LinuxSysOps, MockPollAction, MockSysOps,
    MockSyscall, SysFd, SysOps,
};

#[cfg(feature = "mutants")]
pub use probe_suite::{
    run_fd_leak_in_process_probe_with_mutants, run_symlink_race_probe_with_mutants,
};
#[cfg(feature = "mutants")]
pub use runner::{
    build_ruleset_with_mutants, pin_path_with_mutants, run_jailed_with_mutants,
    run_with_sys_and_mutants, RunnerMutants,
};
