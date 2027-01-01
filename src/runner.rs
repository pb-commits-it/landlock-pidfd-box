#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::ffi::CString;
use std::fmt;
use std::os::unix::net::UnixStream;
use std::path::Path;

use landlock_pidfd_policy::{
    abi, policy, to_canonical_json, AbiError, AbiProbeSummary, ChildRusage, ChildStage,
    ChildStageError, CompiledPolicy, EscalationEvent, EscalationKind, ExitAttribution, JsonValue,
    LifecycleOutcome, LifecycleState, NegotiatedPlan, ParseError, PidfdLifecycle, PolicyError,
    StdioCapture,
};

use crate::sys::linux;
use crate::sys::uapi::*;
use crate::sys::{ChildSpawnOptions, LinuxSysOps, SpawnedChild, SysFd, SysOps};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinnedKind {
    Directory,
    RegularFile,
    SafeCharDevice,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PinError {
    SymlinkOrNonDirComponent {
        path: String,
        component: String,
        component_index: usize,
        errno: i32,
    },
    SymlinkTarget {
        path: String,
    },
    UnsupportedFileType {
        path: String,
        mode: u32,
    },
    DevDirectoryForbidden {
        path: String,
    },
    NotDirectory {
        path: String,
    },
    OpenFailed {
        path: String,
        errno: i32,
    },
    MetadataFailed {
        path: String,
        errno: i32,
    },
}

impl fmt::Display for PinError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PinError::SymlinkOrNonDirComponent {
                path,
                component,
                component_index,
                errno,
            } => write!(
                f,
                "symlink or non-directory intermediate component '{component}' (index {component_index}) in '{path}' (errno {errno})"
            ),
            PinError::SymlinkTarget { path } => {
                write!(f, "trailing symlink target forbidden: '{path}'")
            }
            PinError::UnsupportedFileType { path, mode } => {
                write!(f, "unsupported file type 0o{mode:o} at '{path}'")
            }
            PinError::DevDirectoryForbidden { path } => {
                write!(f, "directory pinning under /dev forbidden: '{path}'")
            }
            PinError::NotDirectory { path } => write!(f, "expected directory at '{path}'"),
            PinError::OpenFailed { path, errno } => {
                write!(f, "failed to pin '{path}' (errno {errno})")
            }
            PinError::MetadataFailed { path, errno } => {
                write!(f, "failed to inspect metadata for '{path}' (errno {errno})")
            }
        }
    }
}

impl std::error::Error for PinError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JailError {
    Parse(ParseError),
    Policy(PolicyError),
    Pin(PinError),
    Abi(AbiError),
    Clone3Unsupported,
    BadSigchldDisposition,
    RulesetFailed {
        op: &'static str,
        errno: i32,
    },
    SpawnFailed {
        errno: i32,
    },
    ChildSetupFailed {
        stage: ChildStage,
        stage_raw: u32,
        errno: i32,
        detail: u32,
    },
    ChildAlreadyReapedEchild,
    SupervisorSyscallFailed {
        op: &'static str,
        errno: i32,
    },
    PostReapSignalRejected,
}

impl JailError {
    pub fn exit_code(&self) -> i32 {
        match self {
            JailError::Parse(_) => 64,
            JailError::Policy(_) => 65,
            JailError::Pin(_) => 66,
            JailError::Abi(_) => 67,
            JailError::Clone3Unsupported
            | JailError::BadSigchldDisposition
            | JailError::RulesetFailed { .. }
            | JailError::SpawnFailed { .. }
            | JailError::ChildSetupFailed { .. }
            | JailError::ChildAlreadyReapedEchild
            | JailError::SupervisorSyscallFailed { .. }
            | JailError::PostReapSignalRejected => 68,
        }
    }
}

impl fmt::Display for JailError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            JailError::Parse(e) => write!(f, "parse error: {e}"),
            JailError::Policy(e) => write!(f, "policy error: {e}"),
            JailError::Pin(e) => write!(f, "pin error: {e}"),
            JailError::Abi(e) => write!(f, "abi error: {e}"),
            JailError::Clone3Unsupported => {
                write!(
                    f,
                    "clone3(CLONE_PIDFD) returned ENOSYS and fallback is disabled"
                )
            }
            JailError::BadSigchldDisposition => {
                write!(f, "SIGCHLD is SIG_IGN or SA_NOCLDWAIT; refusing racy reap")
            }
            JailError::RulesetFailed { op, errno } => {
                write!(
                    f,
                    "Landlock ruleset operation '{op}' failed (errno {errno})"
                )
            }
            JailError::SpawnFailed { errno } => {
                write!(f, "failed to spawn child via clone3 (errno {errno})")
            }
            JailError::ChildSetupFailed {
                stage,
                stage_raw,
                errno,
                detail,
            } => write!(
                f,
                "child pre-exec stage {stage_raw} ({}) failed with errno {errno} (detail {detail})",
                stage.as_str()
            ),
            JailError::ChildAlreadyReapedEchild => {
                write!(
                    f,
                    "waitid(P_PIDFD) returned ECHILD: child was unexpectedly reaped"
                )
            }
            JailError::SupervisorSyscallFailed { op, errno } => {
                write!(f, "supervisor syscall '{op}' failed (errno {errno})")
            }
            JailError::PostReapSignalRejected => {
                write!(
                    f,
                    "post-reap signal attempt rejected by PidfdLifecycle state machine"
                )
            }
        }
    }
}

impl std::error::Error for JailError {}

impl From<ParseError> for JailError {
    fn from(e: ParseError) -> Self {
        JailError::Parse(e)
    }
}
impl From<PolicyError> for JailError {
    fn from(e: PolicyError) -> Self {
        JailError::Policy(e)
    }
}
impl From<PinError> for JailError {
    fn from(e: PinError) -> Self {
        JailError::Pin(e)
    }
}
impl From<AbiError> for JailError {
    fn from(e: AbiError) -> Self {
        JailError::Abi(e)
    }
}

pub fn rusage_to_child_rusage(ru: &RUsage) -> ChildRusage {
    let tv_to_us = |tv: TimeVal| -> u64 {
        let sec = tv.tv_sec.max(0) as u64;
        let usec = tv.tv_usec.max(0) as u64;
        sec.saturating_mul(1_000_000).saturating_add(usec)
    };
    ChildRusage {
        user_time_us: tv_to_us(ru.ru_utime),
        system_time_us: tv_to_us(ru.ru_stime),
        max_rss_kib: ru.ru_maxrss.max(0) as u64,
        minor_page_faults: ru.ru_minflt.max(0) as u64,
        major_page_faults: ru.ru_majflt.max(0) as u64,
        inblock: ru.ru_inblock.max(0) as u64,
        oublock: ru.ru_oublock.max(0) as u64,
        voluntary_ctxt_switches: ru.ru_nvcsw.max(0) as u64,
        involuntary_ctxt_switches: ru.ru_nivcsw.max(0) as u64,
    }
}

#[derive(Debug, Clone)]
pub struct RunSummary {
    pub child_pid: i32,
    pub outcome: LifecycleOutcome,
    pub exit_code: i32,
    pub plan: NegotiatedPlan,
    pub state_transitions: Vec<LifecycleState>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    pub stdout_observed_total_bytes: usize,
    pub stderr_observed_total_bytes: usize,
    pub wall_time_ms: u64,
    pub rusage: ChildRusage,
    pub attribution: ExitAttribution,
    pub escalation_trace: Vec<EscalationEvent>,
    pub post_reap_signal_attempts: usize,
}

impl RunSummary {
    pub fn to_canonical_json(&self) -> String {
        let mut m = BTreeMap::new();
        m.insert("child_pid".into(), JsonValue::Int(self.child_pid as i64));
        m.insert("exit_code".into(), JsonValue::Int(self.exit_code as i64));
        let outcome_str = match self.outcome {
            LifecycleOutcome::Exited(_) => "Exited",
            LifecycleOutcome::Signaled(_) => "Signaled",
            LifecycleOutcome::TimedOut { .. } => "TimedOut",
            LifecycleOutcome::InterruptedBySignal { .. } => "InterruptedBySignal",
        };
        m.insert("outcome".into(), JsonValue::Str(outcome_str.into()));
        m.insert(
            "reaped_si_code".into(),
            JsonValue::Int(self.attribution.si_code as i64),
        );
        m.insert(
            "reaped_si_status".into(),
            JsonValue::Int(self.attribution.si_status as i64),
        );
        m.insert(
            "wall_time_ms".into(),
            JsonValue::Int(self.wall_time_ms.min(i64::MAX as u64) as i64),
        );
        m.insert(
            "stdout_bytes".into(),
            JsonValue::Int(self.stdout.len() as i64),
        );
        m.insert(
            "stderr_bytes".into(),
            JsonValue::Int(self.stderr.len() as i64),
        );
        m.insert(
            "stdout_observed_total_bytes".into(),
            JsonValue::Int(self.stdout_observed_total_bytes as i64),
        );
        m.insert(
            "stderr_observed_total_bytes".into(),
            JsonValue::Int(self.stderr_observed_total_bytes as i64),
        );
        m.insert(
            "stdout_truncated".into(),
            JsonValue::Bool(self.stdout_truncated),
        );
        m.insert(
            "stderr_truncated".into(),
            JsonValue::Bool(self.stderr_truncated),
        );
        m.insert(
            "stdout_utf8".into(),
            JsonValue::Str(String::from_utf8_lossy(&self.stdout).into_owned()),
        );
        m.insert(
            "stderr_utf8".into(),
            JsonValue::Str(String::from_utf8_lossy(&self.stderr).into_owned()),
        );
        m.insert(
            "state_transitions".into(),
            JsonValue::Array(
                self.state_transitions
                    .iter()
                    .map(|s| JsonValue::Str(s.as_str().into()))
                    .collect(),
            ),
        );
        m.insert("rusage".into(), self.rusage.to_json_value());
        m.insert("attribution".into(), self.attribution.to_json_value());
        m.insert(
            "escalation_trace".into(),
            JsonValue::Array(
                self.escalation_trace
                    .iter()
                    .map(|ev| ev.to_json_value())
                    .collect(),
            ),
        );
        m.insert("plan".into(), self.plan.to_json_value());
        to_canonical_json(&JsonValue::Object(m))
    }
}

#[cfg(feature = "mutants")]
#[derive(Debug, Default, Clone, Copy)]
pub struct RunnerMutants {
    pub omit_no_new_privs: bool,
    pub drop_o_nofollow: bool,
    pub drop_s_iflnk_branch: bool,
    pub drop_file_bitmasking: bool,
    pub omit_close_range: bool,
    pub reap_before_signal: bool,
    pub undersize_ruleset_attr: bool,
    pub clear_truncate_handled_bit: bool,
    pub zero_scoped: bool,
    pub drop_direct_pidfd_signal: bool,
    pub unbounded_drain_pipe: bool,
    pub zero_rusage_on_reap: bool,
}

#[derive(Debug, Default, Clone, Copy)]
struct InternalFaults {
    #[cfg(feature = "mutants")]
    omit_no_new_privs: bool,
    drop_o_nofollow: bool,
    drop_s_iflnk_branch: bool,
    drop_file_bitmasking: bool,
    #[cfg(feature = "mutants")]
    omit_close_range: bool,
    reap_before_signal: bool,
    undersize_ruleset_attr: bool,
    clear_truncate_handled_bit: bool,
    zero_scoped: bool,
    drop_direct_pidfd_signal: bool,
    #[cfg(feature = "mutants")]
    unbounded_drain_pipe: bool,
    zero_rusage_on_reap: bool,
}

#[cfg(feature = "mutants")]
impl From<RunnerMutants> for InternalFaults {
    fn from(m: RunnerMutants) -> Self {
        Self {
            omit_no_new_privs: m.omit_no_new_privs,
            drop_o_nofollow: m.drop_o_nofollow,
            drop_s_iflnk_branch: m.drop_s_iflnk_branch,
            drop_file_bitmasking: m.drop_file_bitmasking,
            omit_close_range: m.omit_close_range,
            reap_before_signal: m.reap_before_signal,
            undersize_ruleset_attr: m.undersize_ruleset_attr,
            clear_truncate_handled_bit: m.clear_truncate_handled_bit,
            zero_scoped: m.zero_scoped,
            drop_direct_pidfd_signal: m.drop_direct_pidfd_signal,
            unbounded_drain_pipe: m.unbounded_drain_pipe,
            zero_rusage_on_reap: m.zero_rusage_on_reap,
        }
    }
}

pub fn pin_path_no_symlinks(sys: &dyn SysOps, path: &str) -> Result<(SysFd, PinnedKind), PinError> {
    pin_path_inner(sys, path, InternalFaults::default())
}

#[cfg(feature = "mutants")]
pub fn pin_path_with_mutants(
    sys: &dyn SysOps,
    path: &str,
    mutants: RunnerMutants,
) -> Result<(SysFd, PinnedKind), PinError> {
    pin_path_inner(sys, path, mutants.into())
}

fn pin_path_inner(
    sys: &dyn SysOps,
    path: &str,
    faults: InternalFaults,
) -> Result<(SysFd, PinnedKind), PinError> {
    let comps: Vec<&str> = path
        .strip_prefix('/')
        .map(|s| s.split('/').collect())
        .unwrap_or_default();
    if comps.is_empty()
        || comps
            .iter()
            .any(|c| c.is_empty() || *c == "." || *c == "..")
    {
        return Err(PinError::OpenFailed {
            path: path.to_string(),
            errno: EINVAL,
        });
    }

    let root_c = CString::new("/").map_err(|_| PinError::OpenFailed {
        path: path.to_string(),
        errno: EINVAL,
    })?;
    let mut cur = sys
        .openat_path(None, &root_c, O_PATH | O_DIRECTORY | O_CLOEXEC)
        .map_err(|errno| PinError::OpenFailed {
            path: path.to_string(),
            errno,
        })?;

    let nofollow = if faults.drop_o_nofollow {
        0
    } else {
        O_NOFOLLOW
    };
    let last_idx = comps.len() - 1;
    for (idx, comp) in comps[..last_idx].iter().enumerate() {
        let comp_c = CString::new(*comp).map_err(|_| PinError::OpenFailed {
            path: path.to_string(),
            errno: EINVAL,
        })?;
        let next = sys.openat_path(
            Some(&cur),
            &comp_c,
            O_PATH | nofollow | O_DIRECTORY | O_CLOEXEC,
        );
        sys.close_fd(cur);
        match next {
            Ok(fd) => cur = fd,
            Err(e) if e == ENOTDIR || e == ELOOP => {
                return Err(PinError::SymlinkOrNonDirComponent {
                    path: path.to_string(),
                    component: (*comp).to_string(),
                    component_index: idx + 1,
                    errno: e,
                });
            }
            Err(errno) => {
                return Err(PinError::OpenFailed {
                    path: path.to_string(),
                    errno,
                });
            }
        }
    }

    let leaf_c = CString::new(comps[last_idx]).map_err(|_| PinError::OpenFailed {
        path: path.to_string(),
        errno: EINVAL,
    })?;
    let leaf_res = sys.openat_path(Some(&cur), &leaf_c, O_PATH | nofollow | O_CLOEXEC);
    sys.close_fd(cur);
    let leaf = leaf_res.map_err(|errno| PinError::OpenFailed {
        path: path.to_string(),
        errno,
    })?;

    let (leaf, meta_res) = sys.inspect_fd_meta(leaf);
    let meta = match meta_res {
        Ok(m) => m,
        Err(errno) => {
            sys.close_fd(leaf);
            return Err(PinError::MetadataFailed {
                path: path.to_string(),
                errno,
            });
        }
    };
    let file_type = meta.mode & S_IFMT;

    if !faults.drop_s_iflnk_branch && file_type == S_IFLNK {
        sys.close_fd(leaf);
        return Err(PinError::SymlinkTarget {
            path: path.to_string(),
        });
    }
    if file_type == S_IFDIR {
        if policy::is_dev_tree_path(path) {
            sys.close_fd(leaf);
            return Err(PinError::DevDirectoryForbidden {
                path: path.to_string(),
            });
        }
        return Ok((leaf, PinnedKind::Directory));
    }
    if file_type == S_IFREG {
        return Ok((leaf, PinnedKind::RegularFile));
    }
    if file_type == S_IFCHR {
        // Validate both canonical path AND st_rdev major:minor (1:3, 1:5, 1:7, 1:8, 1:9).
        if let Some((exp_maj, exp_min)) = policy::safe_char_device_rdev(path) {
            if dev_major(meta.rdev) == exp_maj && dev_minor(meta.rdev) == exp_min {
                return Ok((leaf, PinnedKind::SafeCharDevice));
            }
        }
    }

    sys.close_fd(leaf);
    Err(PinError::UnsupportedFileType {
        path: path.to_string(),
        mode: file_type,
    })
}

pub fn build_ruleset(sys: &dyn SysOps, plan: &NegotiatedPlan) -> Result<SysFd, JailError> {
    build_ruleset_inner(sys, plan, InternalFaults::default())
}

#[cfg(feature = "mutants")]
pub fn build_ruleset_with_mutants(
    sys: &dyn SysOps,
    plan: &NegotiatedPlan,
    mutants: RunnerMutants,
) -> Result<SysFd, JailError> {
    build_ruleset_inner(sys, plan, mutants.into())
}

fn build_ruleset_inner(
    sys: &dyn SysOps,
    plan: &NegotiatedPlan,
    faults: InternalFaults,
) -> Result<SysFd, JailError> {
    let handled_fs = if faults.clear_truncate_handled_bit {
        plan.handled_access_fs & !abi::FS_TRUNCATE
    } else {
        plan.handled_access_fs
    };
    let scoped = if faults.zero_scoped { 0 } else { plan.scoped };
    let attr = LandlockRulesetAttr {
        handled_access_fs: handled_fs,
        handled_access_net: plan.handled_access_net,
        scoped,
    };
    let attr_size = if faults.undersize_ruleset_attr {
        if plan.scoped != 0 {
            16
        } else if plan.handled_access_net != 0 {
            8
        } else {
            plan.ruleset_attr_size
        }
    } else if faults.zero_scoped {
        if plan.handled_access_net != 0 {
            16
        } else {
            8
        }
    } else {
        plan.ruleset_attr_size
    };

    let ruleset = sys
        .landlock_create_ruleset(&attr, attr_size)
        .map_err(|errno| JailError::RulesetFailed {
            op: "landlock_create_ruleset",
            errno,
        })?;

    for rule in &plan.fs_rules {
        let (pinned, kind) = pin_path_inner(sys, &rule.path, faults)?;
        let raw_allowed = match kind {
            PinnedKind::Directory => rule.dir_access,
            PinnedKind::RegularFile => {
                if faults.drop_file_bitmasking {
                    rule.dir_access
                } else {
                    rule.file_access
                }
            }
            PinnedKind::SafeCharDevice => rule.safe_char_dev_access,
        };
        let allowed = raw_allowed & handled_fs;
        let path_attr = LandlockPathBeneathAttr {
            allowed_access: allowed,
            parent_fd: pinned.raw_fd(),
        };
        let res = sys.landlock_add_path_rule(&ruleset, &path_attr);
        sys.close_fd(pinned);
        res.map_err(|errno| JailError::RulesetFailed {
            op: "landlock_add_rule(PATH_BENEATH)",
            errno,
        })?;
    }

    if plan.handled_access_net != 0 {
        for rule in plan.net_rules() {
            let nattr = LandlockNetPortAttr {
                allowed_access: rule.allowed_access,
                port: rule.port as u64,
            };
            sys.landlock_add_net_rule(&ruleset, &nattr)
                .map_err(|errno| JailError::RulesetFailed {
                    op: "landlock_add_rule(NET_PORT)",
                    errno,
                })?;
        }
    }

    Ok(ruleset)
}

pub fn probe_host_abi_checked() -> Result<AbiProbeSummary, i32> {
    let detected_abi = crate::sys::probe_landlock_abi()?;
    let errata_mask = if detected_abi > 0 {
        crate::sys::probe_landlock_errata()?
    } else {
        None
    };
    Ok(AbiProbeSummary::from_values(detected_abi, errata_mask))
}

pub fn probe_host_abi() -> AbiProbeSummary {
    probe_host_abi_checked().unwrap_or_else(|_| AbiProbeSummary::from_values(0, None))
}

pub fn run_jailed(policy: &CompiledPolicy) -> Result<RunSummary, JailError> {
    let sys = LinuxSysOps::new();
    run_with_sys(&sys, policy)
}

pub fn run_with_sys(sys: &dyn SysOps, policy: &CompiledPolicy) -> Result<RunSummary, JailError> {
    run_inner(sys, policy, InternalFaults::default())
}

#[cfg(feature = "mutants")]
pub fn run_jailed_with_mutants(
    policy: &CompiledPolicy,
    mutants: RunnerMutants,
) -> Result<RunSummary, JailError> {
    let sys = LinuxSysOps::new();
    run_inner(&sys, policy, mutants.into())
}

#[cfg(feature = "mutants")]
pub fn run_with_sys_and_mutants(
    sys: &dyn SysOps,
    policy: &CompiledPolicy,
    mutants: RunnerMutants,
) -> Result<RunSummary, JailError> {
    run_inner(sys, policy, mutants.into())
}

const DRAIN_BUF_BYTES: usize = 8192;
const POLL_TURN_MAX_READS: usize = 8;
const POLL_TURN_MAX_BYTES: usize = 65_536;
const POST_REAP_MAX_READS: usize = 16;
const POST_REAP_MAX_BYTES: usize = 131_072;
const POST_REAP_DRAIN_DEADLINE_MS: u64 = 25;

#[derive(Debug, Clone, Copy)]
struct DrainBudget {
    max_reads: usize,
    max_bytes: usize,
    deadline_ms: u64,
    close_on_finish: bool,
    #[cfg(feature = "mutants")]
    unbounded: bool,
}

fn poll_turn_budget(deadline_ms: u64, faults: InternalFaults) -> DrainBudget {
    #[cfg(not(feature = "mutants"))]
    let _ = faults;
    DrainBudget {
        max_reads: POLL_TURN_MAX_READS,
        max_bytes: POLL_TURN_MAX_BYTES,
        deadline_ms,
        close_on_finish: false,
        #[cfg(feature = "mutants")]
        unbounded: faults.unbounded_drain_pipe,
    }
}

fn post_reap_budget(now_ms: u64, faults: InternalFaults) -> DrainBudget {
    #[cfg(not(feature = "mutants"))]
    let _ = faults;
    DrainBudget {
        max_reads: POST_REAP_MAX_READS,
        max_bytes: POST_REAP_MAX_BYTES,
        deadline_ms: now_ms.saturating_add(POST_REAP_DRAIN_DEADLINE_MS),
        close_on_finish: true,
        #[cfg(feature = "mutants")]
        unbounded: faults.unbounded_drain_pipe,
    }
}

fn send_group_signal(sys: &dyn SysOps, pidfd: &SysFd, child_pid: i32, sig: i32) -> Option<i32> {
    let res = if sys.supports_pidfd_signal_pgroup() {
        match sys.pidfd_send_signal(pidfd, sig, PIDFD_SIGNAL_PROCESS_GROUP) {
            Ok(()) => Ok(()),
            Err(e) if e == ESRCH => Ok(()),
            Err(e) if e == EINVAL || e == ENOSYS || e == EOPNOTSUPP => {
                sys.kill_pgid(child_pid, sig)
            }
            Err(e) => Err(e),
        }
    } else {
        sys.kill_pgid(child_pid, sig)
    };
    match res {
        Ok(()) => None,
        Err(e) if e == ESRCH => None,
        Err(e) => Some(e),
    }
}

fn send_direct_then_group_signal(
    sys: &dyn SysOps,
    pidfd: &SysFd,
    child_pid: i32,
    sig: i32,
    isolate_pgid: bool,
    drop_direct_signal: bool,
) -> Result<Option<i32>, JailError> {
    // Always send direct pidfd_send_signal(pidfd, sig, NULL, 0) first on every kernel.
    if !drop_direct_signal {
        match sys.pidfd_send_signal(pidfd, sig, 0) {
            Ok(()) => {}
            Err(e) if e == ESRCH => {}
            Err(errno) => {
                return Err(JailError::SupervisorSyscallFailed {
                    op: "pidfd_send_signal(direct)",
                    errno,
                });
            }
        }
    }
    // Then, when isolate_pgid is set and strictly before reaping, signal the process
    // group (falling back to kill(-pgid) on EINVAL/ENOSYS/EOPNOTSUPP). Treat ESRCH as Ok and
    // record any non-ESRCH group error instead of aborting before waitid.
    let group_err = if isolate_pgid {
        send_group_signal(sys, pidfd, child_pid, sig)
    } else {
        None
    };
    Ok(group_err)
}

fn drain_pipe(
    sys: &dyn SysOps,
    fd_opt: &mut Option<SysFd>,
    cap: &mut StdioCapture,
    budget: DrainBudget,
) {
    let mut buf = [0u8; DRAIN_BUF_BYTES];
    let mut hit_eof = false;
    let mut reads = 0usize;
    let mut bytes = 0usize;
    let mut eintr_retries = 0usize;
    #[cfg(feature = "mutants")]
    let enforce_bounds = !budget.unbounded;
    #[cfg(not(feature = "mutants"))]
    let enforce_bounds = true;

    if let Some(fd) = fd_opt.as_ref() {
        loop {
            if enforce_bounds
                && (reads >= budget.max_reads
                    || bytes >= budget.max_bytes
                    || sys.now_ms() >= budget.deadline_ms)
            {
                break;
            }
            match sys.read_nonblock(fd, &mut buf) {
                Ok(0) => {
                    hit_eof = true;
                    break;
                }
                Ok(n) => {
                    cap.ingest(&buf[..n]);
                    reads += 1;
                    bytes = bytes.saturating_add(n);
                }
                Err(e) if e == EINTR => {
                    eintr_retries += 1;
                    if enforce_bounds && eintr_retries >= budget.max_reads {
                        break;
                    }
                    continue;
                }
                Err(e) if e == EAGAIN => break,
                Err(_) => {
                    hit_eof = true;
                    break;
                }
            }
        }
    }
    if hit_eof || budget.close_on_finish {
        if let Some(fd) = fd_opt.take() {
            sys.close_fd(fd);
        }
    }
}

struct SupervisedChild<'a> {
    sys: &'a dyn SysOps,
    child: SpawnedChild,
    isolate_pgid: bool,
    reaped: bool,
}

impl<'a> SupervisedChild<'a> {
    fn new(sys: &'a dyn SysOps, child: SpawnedChild, isolate_pgid: bool) -> Self {
        Self {
            sys,
            child,
            isolate_pgid,
            reaped: false,
        }
    }

    fn reap_and_close_pidfd(
        &mut self,
        lifecycle: &mut PidfdLifecycle,
    ) -> Result<(SigInfo, RUsage), JailError> {
        let pfd = self
            .child
            .pidfd
            .take()
            .ok_or(JailError::SupervisorSyscallFailed {
                op: "missing_pidfd",
                errno: EBADF,
            })?;
        let wres = self.sys.waitid_pidfd_with_rusage(&pfd);
        self.reaped = true;
        let _ = lifecycle.on_reaped();
        self.sys.close_fd(pfd);
        match wres {
            Ok((info, ru)) => Ok((info, ru)),
            Err(ECHILD) => Err(JailError::ChildAlreadyReapedEchild),
            Err(errno) => Err(JailError::SupervisorSyscallFailed {
                op: "waitid_pidfd",
                errno,
            }),
        }
    }
}

impl Drop for SupervisedChild<'_> {
    fn drop(&mut self) {
        if !self.reaped {
            if let Some(pfd) = self.child.pidfd.take() {
                // On every post-spawn error path before reap, send direct SIGKILL
                // (falling back to kill(child_pid, SIGKILL) while unreaped), optional group
                // SIGKILL, and reap via waitid(P_PIDFD, WEXITED) before closing pidfd.
                match self.sys.pidfd_send_signal(&pfd, SIGKILL, 0) {
                    Ok(()) => {}
                    Err(e) if e == ESRCH => {}
                    Err(_) => {
                        let _ = self.sys.kill_pid(self.child.child_pid, SIGKILL);
                    }
                }
                if self.isolate_pgid {
                    let _ = send_group_signal(self.sys, &pfd, self.child.child_pid, SIGKILL);
                }
                let _ = self.sys.waitid_pidfd(&pfd);
                self.reaped = true;
                self.sys.close_fd(pfd);
            }
        }
        if let Some(f) = self.child.err_r.take() {
            self.sys.close_fd(f);
        }
        if let Some(f) = self.child.stdout_r.take() {
            self.sys.close_fd(f);
        }
        if let Some(f) = self.child.stderr_r.take() {
            self.sys.close_fd(f);
        }
        if let Some(f) = self.child.signal_fd.take() {
            self.sys.close_fd(f);
        }
    }
}

fn read_err_pipe(sys: &dyn SysOps, fd: &SysFd, acc: &mut Vec<u8>) -> Result<bool, i32> {
    let mut tmp = [0u8; 16];
    loop {
        if acc.len() >= 16 {
            return Ok(true);
        }
        let need = 16 - acc.len();
        match sys.read_nonblock(fd, &mut tmp[..need]) {
            Ok(0) => return Ok(true),
            Ok(n) => acc.extend_from_slice(&tmp[..n]),
            Err(e) if e == EINTR => continue,
            Err(e) if e == EAGAIN => return Ok(false),
            Err(e) => return Err(e),
        }
    }
}

fn read_signalfd_signo(sys: &dyn SysOps, fd: &SysFd) -> Option<i32> {
    let mut buf = [0u8; 128];
    match sys.read_nonblock(fd, &mut buf) {
        Ok(n) if n >= 4 => Some(u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as i32),
        _ => None,
    }
}

fn run_inner(
    sys: &dyn SysOps,
    policy: &CompiledPolicy,
    faults: InternalFaults,
) -> Result<RunSummary, JailError> {
    let kernel_abi =
        sys.probe_landlock_abi()
            .map_err(|errno| JailError::SupervisorSyscallFailed {
                op: "probe_landlock_abi",
                errno,
            })?;
    let plan = abi::negotiate(policy, kernel_abi)?;
    let ruleset = build_ruleset_inner(sys, &plan, faults)?;

    let (cwd_fd, cwd_kind) = pin_path_inner(sys, &policy.exec.cwd, faults)?;
    if cwd_kind != PinnedKind::Directory {
        sys.close_fd(cwd_fd);
        sys.close_fd(ruleset);
        return Err(JailError::Pin(PinError::NotDirectory {
            path: policy.exec.cwd.clone(),
        }));
    }

    if sys.check_sigchld_disposition().is_err() {
        sys.close_fd(cwd_fd);
        sys.close_fd(ruleset);
        return Err(JailError::BadSigchldDisposition);
    }

    #[cfg(feature = "mutants")]
    let opts = ChildSpawnOptions {
        omit_no_new_privs: faults.omit_no_new_privs,
        omit_close_range: faults.omit_close_range,
    };
    #[cfg(not(feature = "mutants"))]
    let opts = ChildSpawnOptions::default();

    let spawned = match sys.spawn_jailed(policy, ruleset, cwd_fd, opts) {
        Ok(c) => c,
        Err(ENOSYS) => return Err(JailError::Clone3Unsupported),
        Err(errno) => return Err(JailError::SpawnFailed { errno }),
    };
    let mut sup = SupervisedChild::new(sys, spawned, policy.limits.isolate_pgid);

    let start_ms = sys.now_ms();
    let mut lifecycle = PidfdLifecycle::new(
        start_ms,
        policy.limits.timeout_ms,
        policy.limits.kill_grace_ms,
    );
    let mut stdout_cap = StdioCapture::new(policy.limits.max_stdout_bytes);
    let mut stderr_cap = StdioCapture::new(policy.limits.max_stderr_bytes);
    let mut err_buf: Vec<u8> = Vec::with_capacity(16);
    let mut entered_grace = false;
    let mut entered_kill = false;

    let (outcome, reaped_info, reaped_ru) = loop {
        let now = sys.now_ms();
        let rem = lifecycle.remaining_ms(now);

        let pidfd_raw = sup
            .child
            .pidfd
            .as_ref()
            .ok_or(JailError::SupervisorSyscallFailed {
                op: "missing_pidfd",
                errno: EBADF,
            })?
            .raw_fd();

        let mut pfds = Vec::with_capacity(5);
        pfds.push(PollFd {
            fd: pidfd_raw,
            events: POLLIN,
            revents: 0,
        });
        if let Some(ref f) = sup.child.err_r {
            pfds.push(PollFd {
                fd: f.raw_fd(),
                events: POLLIN,
                revents: 0,
            });
        }
        if let Some(ref f) = sup.child.stdout_r {
            pfds.push(PollFd {
                fd: f.raw_fd(),
                events: POLLIN,
                revents: 0,
            });
        }
        if let Some(ref f) = sup.child.stderr_r {
            pfds.push(PollFd {
                fd: f.raw_fd(),
                events: POLLIN,
                revents: 0,
            });
        }
        if let Some(ref f) = sup.child.signal_fd {
            pfds.push(PollFd {
                fd: f.raw_fd(),
                events: POLLIN,
                revents: 0,
            });
        }

        let ready_n = match sys.poll(&mut pfds, rem) {
            Ok(n) => n,
            Err(EINTR) => continue,
            Err(errno) => {
                return Err(JailError::SupervisorSyscallFailed { op: "poll", errno });
            }
        };

        let revents_of = |target_fd: i32| -> i16 {
            pfds.iter()
                .find(|p| p.fd == target_fd)
                .map_or(0, |p| p.revents)
        };

        // 1. Starting priority: inspect err_r BEFORE pidfd whenever both are ready in same tick.
        if lifecycle.state() == LifecycleState::Starting {
            let err_ready = sup
                .child
                .err_r
                .as_ref()
                .is_some_and(|f| (revents_of(f.raw_fd()) & (POLLIN | POLLHUP | POLLERR)) != 0);
            if err_ready {
                let done = if let Some(ref ef) = sup.child.err_r {
                    read_err_pipe(sys, ef, &mut err_buf).map_err(|errno| {
                        JailError::SupervisorSyscallFailed {
                            op: "read_err_pipe",
                            errno,
                        }
                    })?
                } else {
                    true
                };
                if done {
                    if let Some(ef) = sup.child.err_r.take() {
                        sys.close_fd(ef);
                    }
                    if err_buf.is_empty() {
                        let _ = lifecycle.on_exec_confirmed();
                    } else if err_buf.len() >= 16 {
                        let mut raw16 = [0u8; 16];
                        raw16.copy_from_slice(&err_buf[..16]);
                        let cse = ChildStageError::from_le_bytes(raw16);
                        if sup.child.pidfd.is_some() {
                            if let Err(JailError::ChildAlreadyReapedEchild) =
                                sup.reap_and_close_pidfd(&mut lifecycle)
                            {
                                return Err(JailError::ChildAlreadyReapedEchild);
                            }
                        }
                        return Err(JailError::ChildSetupFailed {
                            stage: ChildStage::from_u32(cse.stage),
                            stage_raw: cse.stage,
                            errno: cse.errno,
                            detail: cse.detail,
                        });
                    }
                }
            }
        }

        // 2. Bounded, deadline-aware stdio drain per poll turn so the supervisor always
        //    regains control to check pidfd, signalfd (Ctrl-C), and the wall-clock deadline.
        let turn_budget = poll_turn_budget(lifecycle.deadline_ms(), faults);
        if sup
            .child
            .stdout_r
            .as_ref()
            .is_some_and(|f| (revents_of(f.raw_fd()) & (POLLIN | POLLHUP | POLLERR)) != 0)
        {
            drain_pipe(sys, &mut sup.child.stdout_r, &mut stdout_cap, turn_budget);
        }
        if sup
            .child
            .stderr_r
            .as_ref()
            .is_some_and(|f| (revents_of(f.raw_fd()) & (POLLIN | POLLHUP | POLLERR)) != 0)
        {
            drain_pipe(sys, &mut sup.child.stderr_r, &mut stderr_cap, turn_budget);
        }

        // 3. Check if child exited via pidfd POLLIN (after err_r check in Starting).
        if (revents_of(pidfd_raw) & (POLLIN | POLLHUP | POLLERR)) != 0 {
            // If still in Starting with an unread err_r, check err_r one last time before reaping.
            if lifecycle.state() == LifecycleState::Starting {
                if let Some(ef) = sup.child.err_r.take() {
                    let _ = read_err_pipe(sys, &ef, &mut err_buf);
                    sys.close_fd(ef);
                    if err_buf.len() >= 16 {
                        let mut raw16 = [0u8; 16];
                        raw16.copy_from_slice(&err_buf[..16]);
                        let cse = ChildStageError::from_le_bytes(raw16);
                        if sup.child.pidfd.is_some() {
                            let _ = sup.reap_and_close_pidfd(&mut lifecycle);
                        }
                        return Err(JailError::ChildSetupFailed {
                            stage: ChildStage::from_u32(cse.stage),
                            stage_raw: cse.stage,
                            errno: cse.errno,
                            detail: cse.detail,
                        });
                    }
                    let _ = lifecycle.on_exec_confirmed();
                }
            }
            // Preserve whether the timeout grace window had already been entered.
            let in_grace = lifecycle.state() == LifecycleState::GraceSignaled;
            // When isolate_pgid is enabled, kill any remaining in-group descendants strictly
            // before waitid while the unreaped zombie still pins child_pid (ESRCH non-fatal).
            if policy.limits.isolate_pgid {
                lifecycle
                    .check_can_signal()
                    .map_err(|_| JailError::PostReapSignalRejected)?;
                let pfd = sup
                    .child
                    .pidfd
                    .as_ref()
                    .ok_or(JailError::SupervisorSyscallFailed {
                        op: "missing_pidfd",
                        errno: EBADF,
                    })?;
                let grp_err = send_group_signal(sys, pfd, sup.child.child_pid, SIGKILL);
                lifecycle.record_escalation(
                    sys.now_ms().saturating_sub(start_ms),
                    EscalationKind::NormalExitGroupCleanup,
                    SIGKILL,
                    grp_err,
                );
            }
            let wres = sup.reap_and_close_pidfd(&mut lifecycle);
            let pr_budget = post_reap_budget(sys.now_ms(), faults);
            drain_pipe(sys, &mut sup.child.stdout_r, &mut stdout_cap, pr_budget);
            drain_pipe(sys, &mut sup.child.stderr_r, &mut stderr_cap, pr_budget);
            let (info, ru) = wres?;
            let out = if in_grace {
                LifecycleOutcome::TimedOut {
                    reaped_si_code: info.si_code,
                    reaped_si_status: info.si_status,
                }
            } else if info.si_code == CLD_EXITED {
                LifecycleOutcome::Exited(info.si_status)
            } else {
                LifecycleOutcome::Signaled(info.si_status)
            };
            break (out, info, ru);
        }

        // 4. Check supervisor signalfd (SIGINT / SIGTERM / SIGHUP).
        let sup_sig = sup
            .child
            .signal_fd
            .as_ref()
            .filter(|f| (revents_of(f.raw_fd()) & POLLIN) != 0)
            .and_then(|f| read_signalfd_signo(sys, f));

        let timed_out = ready_n == 0 || sys.now_ms() >= lifecycle.deadline_ms();
        if sup_sig.is_none() && !timed_out {
            continue;
        }

        // Grace window (only on timeout expiry while Running, not on supervisor termination signal).
        if sup_sig.is_none() && lifecycle.should_enter_grace() {
            lifecycle
                .check_can_signal()
                .map_err(|_| JailError::PostReapSignalRejected)?;
            let pfd = sup
                .child
                .pidfd
                .as_ref()
                .ok_or(JailError::SupervisorSyscallFailed {
                    op: "missing_pidfd",
                    errno: EBADF,
                })?;
            let ev_ms = sys.now_ms().saturating_sub(start_ms);
            let group_err = send_direct_then_group_signal(
                sys,
                pfd,
                sup.child.child_pid,
                SIGTERM,
                policy.limits.isolate_pgid,
                faults.drop_direct_pidfd_signal,
            )?;
            if !faults.drop_direct_pidfd_signal {
                lifecycle.record_escalation(ev_ms, EscalationKind::GraceTermDirect, SIGTERM, None);
            }
            if policy.limits.isolate_pgid {
                lifecycle.record_escalation(
                    ev_ms,
                    EscalationKind::GraceTermGroup,
                    SIGTERM,
                    group_err,
                );
            }
            entered_grace = true;
            let _ = lifecycle.enter_grace(sys.now_ms());
            continue;
        }

        // Hard SIGKILL + reap path (keep pidfd in `sup` across signaling so Drop guards errors).
        let (info, ru) = if faults.reap_before_signal {
            // Fault injection: reap before signaling -> violates state machine invariant!
            let wres = sup.reap_and_close_pidfd(&mut lifecycle);
            if lifecycle.check_can_signal().is_err() {
                return Err(JailError::PostReapSignalRejected);
            }
            wres?
        } else {
            lifecycle
                .check_can_signal()
                .map_err(|_| JailError::PostReapSignalRejected)?;
            let pfd = sup
                .child
                .pidfd
                .as_ref()
                .ok_or(JailError::SupervisorSyscallFailed {
                    op: "missing_pidfd",
                    errno: EBADF,
                })?;
            let ev_ms = sys.now_ms().saturating_sub(start_ms);
            let group_err = send_direct_then_group_signal(
                sys,
                pfd,
                sup.child.child_pid,
                SIGKILL,
                policy.limits.isolate_pgid,
                faults.drop_direct_pidfd_signal,
            )?;
            let (dir_kind, grp_kind) = if sup_sig.is_some() {
                (
                    EscalationKind::SupervisorInterruptKillDirect,
                    EscalationKind::SupervisorInterruptKillGroup,
                )
            } else {
                (
                    EscalationKind::HardKillDirect,
                    EscalationKind::HardKillGroup,
                )
            };
            if !faults.drop_direct_pidfd_signal {
                lifecycle.record_escalation(ev_ms, dir_kind, SIGKILL, None);
            }
            if policy.limits.isolate_pgid {
                lifecycle.record_escalation(ev_ms, grp_kind, SIGKILL, group_err);
            }
            entered_kill = true;
            let _ = lifecycle.enter_kill();
            let wres = sup.reap_and_close_pidfd(&mut lifecycle);
            let pr_budget = post_reap_budget(sys.now_ms(), faults);
            drain_pipe(sys, &mut sup.child.stdout_r, &mut stdout_cap, pr_budget);
            drain_pipe(sys, &mut sup.child.stderr_r, &mut stderr_cap, pr_budget);
            wres?
        };

        let out = match sup_sig {
            Some(sig) => LifecycleOutcome::InterruptedBySignal {
                supervisor_sig: sig,
                reaped_si_code: info.si_code,
                reaped_si_status: info.si_status,
            },
            None => LifecycleOutcome::TimedOut {
                reaped_si_code: info.si_code,
                reaped_si_status: info.si_status,
            },
        };
        break (out, info, ru);
    };

    let wall_time_ms = sys.now_ms().saturating_sub(start_ms);
    let rusage = if faults.zero_rusage_on_reap {
        ChildRusage::default()
    } else {
        rusage_to_child_rusage(&reaped_ru)
    };
    let attribution =
        ExitAttribution::from_outcome(outcome, reaped_info.si_code, entered_grace, entered_kill);
    let child_pid = sup.child.child_pid;
    drop(sup);

    Ok(RunSummary {
        child_pid,
        outcome,
        exit_code: outcome.exit_code(),
        plan,
        state_transitions: lifecycle.transitions().to_vec(),
        stdout: stdout_cap.bytes,
        stderr: stderr_cap.bytes,
        stdout_truncated: stdout_cap.truncated,
        stderr_truncated: stderr_cap.truncated,
        stdout_observed_total_bytes: stdout_cap.total_seen,
        stderr_observed_total_bytes: stderr_cap.total_seen,
        wall_time_ms,
        rusage,
        attribution,
        escalation_trace: lifecycle.escalation_trace().to_vec(),
        post_reap_signal_attempts: lifecycle.post_reap_signal_attempts(),
    })
}

#[derive(Debug, Clone)]
pub struct PreflightCheck {
    pub id: &'static str,
    pub name: &'static str,
    pub severity: &'static str,
    pub ok: bool,
    pub detail: String,
    pub warning_code: Option<&'static str>,
}

#[derive(Debug, Clone)]
pub struct PreflightReport {
    pub passed_required: bool,
    pub landlock_abi: u32,
    pub checks: Vec<PreflightCheck>,
}

impl PreflightReport {
    pub fn exit_code(&self) -> i32 {
        if self.passed_required {
            0
        } else {
            69
        }
    }

    pub fn to_canonical_json(&self) -> String {
        let mut root = BTreeMap::new();
        root.insert(
            "passed_required".into(),
            JsonValue::Bool(self.passed_required),
        );
        root.insert(
            "landlock_abi".into(),
            JsonValue::Int(self.landlock_abi as i64),
        );
        root.insert("exit_code".into(), JsonValue::Int(self.exit_code() as i64));
        let arr = self
            .checks
            .iter()
            .map(|c| {
                let mut cm = BTreeMap::new();
                cm.insert("id".into(), JsonValue::Str(c.id.into()));
                cm.insert("name".into(), JsonValue::Str(c.name.into()));
                cm.insert("severity".into(), JsonValue::Str(c.severity.into()));
                cm.insert("ok".into(), JsonValue::Bool(c.ok));
                cm.insert("detail".into(), JsonValue::Str(c.detail.clone()));
                if let Some(wc) = c.warning_code {
                    cm.insert("warning_code".into(), JsonValue::Str(wc.into()));
                }
                JsonValue::Object(cm)
            })
            .collect();
        root.insert("checks".into(), JsonValue::Array(arr));
        to_canonical_json(&JsonValue::Object(root))
    }
}

fn parse_cap_eff(status_text: &str) -> Option<u64> {
    for line in status_text.lines() {
        if let Some(rest) = line.strip_prefix("CapEff:") {
            return u64::from_str_radix(rest.trim(), 16).ok();
        }
    }
    None
}

pub fn preflight(work_dir: &str) -> PreflightReport {
    let sys = LinuxSysOps::new();
    let mut checks = Vec::with_capacity(8);

    // PF-01: Linux x86_64 or aarch64.
    let pf01_ok = cfg!(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ));
    checks.push(PreflightCheck {
        id: "PF-01",
        name: "linux_verified_arch",
        severity: "required",
        ok: pf01_ok,
        detail: format!(
            "os={} arch={}",
            std::env::consts::OS,
            std::env::consts::ARCH
        ),
        warning_code: None,
    });

    // PF-02: Unprivileged UID & CapEff bit 21 (CAP_SYS_ADMIN) == 0.
    let (uid, euid, pid) = linux::get_uid_euid_pid();
    let cap_eff = std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| parse_cap_eff(&s));
    let has_cap_sys_admin = cap_eff.is_none_or(|c| ((c >> 21) & 1) != 0);
    let pf02_ok = uid != 0 && euid != 0 && !has_cap_sys_admin;
    checks.push(PreflightCheck {
        id: "PF-02",
        name: "unprivileged_uid_no_cap_sys_admin",
        severity: "required",
        ok: pf02_ok,
        detail: format!(
            "uid={uid} euid={euid} cap_eff={}",
            cap_eff.map_or_else(|| "unknown".into(), |c| format!("0x{c:016x}"))
        ),
        warning_code: None,
    });

    // PF-03: Landlock LSM active & ABI >= 1.
    let landlock_abi = linux::probe_landlock_abi().unwrap_or(0);
    let lsm_text = std::fs::read_to_string("/sys/kernel/security/lsm").unwrap_or_default();
    let lsm_has_landlock = lsm_text
        .trim()
        .split(',')
        .any(|item| item.trim() == "landlock");
    let pf03_ok = landlock_abi >= 1 && lsm_has_landlock;
    checks.push(PreflightCheck {
        id: "PF-03",
        name: "landlock_lsm_active",
        severity: "required",
        ok: pf03_ok,
        detail: format!("abi={landlock_abi} lsm={}", lsm_text.trim()),
        warning_code: None,
    });

    // PF-04: PR_GET_NO_NEW_PRIVS >= 0.
    let nnp = linux::prctl_get_no_new_privs();
    let pf04_ok = nnp.is_ok();
    checks.push(PreflightCheck {
        id: "PF-04",
        name: "pr_set_no_new_privs",
        severity: "required",
        ok: pf04_ok,
        detail: match nnp {
            Ok(v) => format!("PR_GET_NO_NEW_PRIVS={v}"),
            Err(e) => format!("errno={e}"),
        },
        warning_code: None,
    });

    // PF-05: pidfd_open + close_range + clone3(CLONE_PIDFD) + waitid(P_PIDFD).
    let pf05_res: Result<(), (&'static str, i32)> = (|| {
        let _self_pfd = linux::pidfd_open_raw(pid).map_err(|e| ("pidfd_open", e))?;
        linux::close_range_raw(u32::MAX - 1, u32::MAX, CLOSE_RANGE_CLOEXEC)
            .map_err(|e| ("close_range", e))?;
        let (_cpid, cpfd) = linux::clone3_probe_exit0().map_err(|e| ("clone3", e))?;
        use std::os::fd::AsRawFd;
        linux::waitid_pidfd_raw(cpfd.as_raw_fd()).map_err(|e| ("waitid_pidfd", e))?;
        Ok(())
    })();
    checks.push(PreflightCheck {
        id: "PF-05",
        name: "pidfd_and_clone3",
        severity: "required",
        ok: pf05_res.is_ok(),
        detail: match pf05_res {
            Ok(()) => "pidfd_open,close_range,clone3,waitid_pidfd=ok".into(),
            Err((op, e)) => format!("{op} failed errno={e}"),
        },
        warning_code: None,
    });

    // PF-06: Local ext4 filesystem on work_dir (reject overlayfs/NFS/FUSE).
    let wd_cstr = CString::new(work_dir).ok();
    let magic_res = wd_cstr
        .as_deref()
        .ok_or(EINVAL)
        .and_then(linux::statfs_magic);
    let pf06_ok = matches!(magic_res, Ok(m) if m == EXT4_SUPER_MAGIC);
    checks.push(PreflightCheck {
        id: "PF-06",
        name: "local_ext4_filesystem",
        severity: "required",
        ok: pf06_ok,
        detail: match magic_res {
            Ok(m) if m == EXT4_SUPER_MAGIC => format!("f_type=0x{m:X} (ext4)"),
            Ok(m) if m == OVERLAYFS_SUPER_MAGIC => {
                format!("f_type=0x{m:X} (overlayfs rejected; pass local ext4 --work-dir)")
            }
            Ok(m) if m == NFS_SUPER_MAGIC => {
                format!("f_type=0x{m:X} (nfs rejected; pass local ext4 --work-dir)")
            }
            Ok(m) if m == FUSE_SUPER_MAGIC => {
                format!("f_type=0x{m:X} (fuse rejected; pass local ext4 --work-dir)")
            }
            Ok(m) => format!("f_type=0x{m:X} (expected 0xEF53 ext4; pass local ext4 --work-dir)"),
            Err(e) => format!("statfs failed errno={e}"),
        },
        warning_code: None,
    });

    // PF-07: Symlink-free writable work_dir owned by current UID.
    let pf07_res: Result<String, String> = (|| {
        policy::validate_canonical_path(work_dir).map_err(|e| e.to_string())?;
        let (fd, kind) = pin_path_no_symlinks(&sys, work_dir).map_err(|e| e.to_string())?;
        let (fd, meta_res) = sys.inspect_fd_meta(fd);
        sys.close_fd(fd);
        if kind != PinnedKind::Directory {
            return Err("work_dir is not a directory".into());
        }
        let meta = meta_res.map_err(|e| format!("metadata errno={e}"))?;
        if meta.uid != euid {
            return Err(format!("work_dir uid {} != euid {euid}", meta.uid));
        }
        let probe_file = Path::new(work_dir).join(format!(".landlock_pidfd_pf07_{pid}"));
        std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&probe_file)
            .map_err(|e| format!("not writable: {e}"))?;
        let _ = std::fs::remove_file(&probe_file);
        Ok(format!("pinned symlink-free writable dir uid={}", meta.uid))
    })();
    checks.push(PreflightCheck {
        id: "PF-07",
        name: "symlink_free_work_dir",
        severity: "required",
        ok: pf07_res.is_ok(),
        detail: match pf07_res {
            Ok(s) => s,
            Err(e) => e,
        },
        warning_code: None,
    });

    // PF-08: Warning-only advisory probe of same-UID pathname AF_UNIX IPC endpoints.
    let reachable = probe_same_uid_ipc_endpoints(uid);
    checks.push(PreflightCheck {
        id: "PF-08",
        name: "same_uid_pathname_af_unix_ipc_endpoints",
        severity: "warning_only",
        ok: reachable.is_empty(),
        detail: if reachable.is_empty() {
            "no standard same-UID pathname AF_UNIX IPC sockets detected".into()
        } else {
            format!(
                "reachable same-UID pathname AF_UNIX sockets (unmediated by Landlock v1-v6): {}",
                reachable.join(", ")
            )
        },
        warning_code: if reachable.is_empty() {
            None
        } else {
            Some("WARN_SAME_UID_IPC_ENDPOINTS")
        },
    });

    let passed_required = checks
        .iter()
        .filter(|c| c.severity == "required")
        .all(|c| c.ok);

    PreflightReport {
        passed_required,
        landlock_abi,
        checks,
    }
}

pub fn probe_same_uid_ipc_endpoints(uid: u32) -> Vec<String> {
    let mut candidates = Vec::new();
    if let Ok(xdg) = std::env::var("XDG_RUNTIME_DIR") {
        if !xdg.is_empty() {
            candidates.push(format!("{xdg}/bus"));
            candidates.push(format!("{xdg}/systemd/private"));
        }
    }
    if let Ok(ssh) = std::env::var("SSH_AUTH_SOCK") {
        if !ssh.is_empty() {
            candidates.push(ssh);
        }
    }
    candidates.push(format!("/run/user/{uid}/bus"));
    candidates.push("/var/run/docker.sock".to_string());

    let mut seen = Vec::new();
    let mut reachable = Vec::new();
    for p in candidates {
        if seen.contains(&p) {
            continue;
        }
        seen.push(p.clone());
        if Path::new(&p).exists() && UnixStream::connect(&p).is_ok() {
            reachable.push(p);
        }
    }
    reachable
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::ffi::CStr;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Mutex;
    use std::time::{Duration, Instant};

    use landlock_pidfd_policy::{
        AbiMode, AccessPreset, ExecSpec, FsRuleSpec, LimitsSpec, NetMode, NetSpec, PolicySpec,
        ScopeSpec,
    };

    use crate::sys::{FdMeta, MockPollAction, MockSysOps, MockSyscall, SpawnedChild};

    static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(1);
    // Serialize live pipe-flood tests to reduce pipe-buffer and timer jitter across test threads.
    static LIVE_FLOOD_LOCK: Mutex<()> = Mutex::new(());

    struct UnitTempDir {
        path: PathBuf,
    }

    impl UnitTempDir {
        fn new(tag: &str) -> Self {
            let base = std::env::var_os("CARGO_TARGET_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target"))
                .join("u");
            fs::create_dir_all(&base).unwrap();
            let canon = fs::canonicalize(&base).unwrap();
            let id = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
            let dir = canon.join(format!("{tag}_{}_{id}", std::process::id()));
            fs::create_dir_all(&dir).unwrap();
            Self { path: dir }
        }

        fn str(&self) -> String {
            self.path.to_str().unwrap().to_string()
        }
    }

    impl Drop for UnitTempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn unit_mock_policy(timeout_ms: u64, kill_grace_ms: u64, isolate_pgid: bool) -> CompiledPolicy {
        let spec = PolicySpec {
            schema_version: 1,
            abi_mode: AbiMode::Strict,
            fs_abi: 3,
            min_abi: None,
            scope: ScopeSpec {
                abstract_unix_socket: true,
                signal: true,
            },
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
                mode: NetMode::Unrestricted,
                bind_ports: vec![],
                connect_ports: vec![],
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

    fn unit_live_py_policy(
        cwd: &str,
        script: &str,
        timeout_ms: u64,
        kill_grace_ms: u64,
        isolate_pgid: bool,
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
                isolate_pgid,
                max_stdout_bytes: 65_536,
                ..LimitsSpec::default()
            },
        };
        policy::compile(&spec).unwrap()
    }

    /// Mock SysOps whose stdout_r NEVER returns EAGAIN or EOF while time advances on every read.
    struct FloodingMockSys {
        child_pid: i32,
        pidfd_num: i32,
        err_r_num: i32,
        stdout_r_num: i32,
        stderr_r_num: i32,
        signal_fd_num: i32,
        ms_per_read: u64,
        max_reads_before_abort: usize,
        inject_sigint_on_poll: Option<usize>,
        inject_poll_errno: Option<i32>,
        state: RefCell<FloodState>,
    }

    struct FloodState {
        now_ms: u64,
        next_fd: i32,
        poll_count: usize,
        stdout_reads: usize,
        err_closed: bool,
        hit_read_cap: bool,
        trace: Vec<MockSyscall>,
    }

    impl FloodingMockSys {
        fn new(ms_per_read: u64, max_reads_before_abort: usize) -> Self {
            Self {
                child_pid: 42107,
                pidfd_num: 5,
                err_r_num: 6,
                stdout_r_num: 7,
                stderr_r_num: 8,
                signal_fd_num: 9,
                ms_per_read,
                max_reads_before_abort,
                inject_sigint_on_poll: None,
                inject_poll_errno: None,
                state: RefCell::new(FloodState {
                    now_ms: 0,
                    next_fd: 100,
                    poll_count: 0,
                    stdout_reads: 0,
                    err_closed: false,
                    hit_read_cap: false,
                    trace: Vec::new(),
                }),
            }
        }
    }

    impl SysOps for FloodingMockSys {
        fn probe_landlock_abi(&self) -> Result<u32, i32> {
            Ok(8)
        }
        fn supports_pidfd_signal_pgroup(&self) -> bool {
            true
        }
        fn landlock_create_ruleset(
            &self,
            attr: &LandlockRulesetAttr,
            size: usize,
        ) -> Result<SysFd, i32> {
            let mut st = self.state.borrow_mut();
            st.trace
                .push(MockSyscall::CreateRuleset { attr: *attr, size });
            let fd = st.next_fd;
            st.next_fd += 1;
            Ok(SysFd::Mock(fd))
        }
        fn landlock_add_path_rule(
            &self,
            _ruleset: &SysFd,
            attr: &LandlockPathBeneathAttr,
        ) -> Result<(), i32> {
            let allowed_access = attr.allowed_access;
            self.state
                .borrow_mut()
                .trace
                .push(MockSyscall::AddPathRule { allowed_access });
            Ok(())
        }
        fn landlock_add_net_rule(
            &self,
            _ruleset: &SysFd,
            attr: &LandlockNetPortAttr,
        ) -> Result<(), i32> {
            self.state.borrow_mut().trace.push(MockSyscall::AddNetRule {
                allowed_access: attr.allowed_access,
                port: attr.port,
            });
            Ok(())
        }
        fn openat_path(
            &self,
            _dirfd: Option<&SysFd>,
            _name: &CStr,
            _flags: i32,
        ) -> Result<SysFd, i32> {
            let mut st = self.state.borrow_mut();
            let fd = st.next_fd;
            st.next_fd += 1;
            Ok(SysFd::Mock(fd))
        }
        fn inspect_fd_meta(&self, fd: SysFd) -> (SysFd, Result<FdMeta, i32>) {
            (
                fd,
                Ok(FdMeta {
                    mode: S_IFDIR | 0o755,
                    rdev: 0,
                    uid: 1000,
                }),
            )
        }
        fn check_sigchld_disposition(&self) -> Result<(), i32> {
            Ok(())
        }
        fn spawn_jailed(
            &self,
            _policy: &CompiledPolicy,
            _ruleset: SysFd,
            _cwd: SysFd,
            _opts: ChildSpawnOptions,
        ) -> Result<SpawnedChild, i32> {
            self.state
                .borrow_mut()
                .trace
                .push(MockSyscall::Clone3Pidfd {
                    child_pid: self.child_pid,
                    pidfd: self.pidfd_num,
                });
            Ok(SpawnedChild::new_mock(
                self.child_pid,
                self.pidfd_num,
                self.err_r_num,
                self.stdout_r_num,
                self.stderr_r_num,
                self.signal_fd_num,
            ))
        }
        fn poll(&self, fds: &mut [PollFd], timeout_ms: i32) -> Result<usize, i32> {
            let mut st = self.state.borrow_mut();
            st.poll_count += 1;
            st.trace.push(MockSyscall::Poll { timeout_ms });
            for p in fds.iter_mut() {
                p.revents = 0;
            }
            if !st.err_closed {
                st.now_ms += 1;
                for p in fds.iter_mut() {
                    if p.fd == self.err_r_num {
                        p.revents = POLLIN | POLLHUP;
                    }
                }
                return Ok(1);
            }
            if let Some(errno) = self.inject_poll_errno {
                return Err(errno);
            }
            st.now_ms += 1;
            let mut ready = 0usize;
            for p in fds.iter_mut() {
                if p.fd == self.stdout_r_num {
                    p.revents = POLLIN;
                    ready += 1;
                }
                if self.inject_sigint_on_poll == Some(st.poll_count) && p.fd == self.signal_fd_num {
                    p.revents = POLLIN;
                    ready += 1;
                }
            }
            Ok(ready)
        }
        fn read_nonblock(&self, fd: &SysFd, buf: &mut [u8]) -> Result<usize, i32> {
            let raw = fd.raw_fd();
            let mut st = self.state.borrow_mut();
            st.trace.push(MockSyscall::Read { fd: raw });
            if raw == self.err_r_num {
                st.err_closed = true;
                return Ok(0);
            }
            if raw == self.signal_fd_num {
                if buf.len() >= 4 {
                    buf[0..4].copy_from_slice(&(SIGINT as u32).to_ne_bytes());
                    return Ok(128.min(buf.len()));
                }
                return Err(EAGAIN);
            }
            if raw == self.stdout_r_num {
                st.stdout_reads += 1;
                st.now_ms = st.now_ms.saturating_add(self.ms_per_read);
                if st.stdout_reads > self.max_reads_before_abort {
                    st.hit_read_cap = true;
                    return Err(EAGAIN);
                }
                buf.fill(b'F');
                return Ok(buf.len());
            }
            Err(EAGAIN)
        }
        fn pidfd_send_signal(&self, pidfd: &SysFd, sig: i32, flags: u32) -> Result<(), i32> {
            self.state
                .borrow_mut()
                .trace
                .push(MockSyscall::PidfdSendSignal {
                    pidfd: pidfd.raw_fd(),
                    sig,
                    flags,
                });
            Ok(())
        }
        fn kill_pid(&self, pid: i32, sig: i32) -> Result<(), i32> {
            self.state
                .borrow_mut()
                .trace
                .push(MockSyscall::KillPid { pid, sig });
            Ok(())
        }
        fn kill_pgid(&self, pgid: i32, sig: i32) -> Result<(), i32> {
            self.state
                .borrow_mut()
                .trace
                .push(MockSyscall::KillPgid { pgid, sig });
            Ok(())
        }
        fn waitid_pidfd(&self, pidfd: &SysFd) -> Result<SigInfo, i32> {
            self.state
                .borrow_mut()
                .trace
                .push(MockSyscall::WaitidPidfd {
                    pidfd: pidfd.raw_fd(),
                });
            Ok(SigInfo {
                si_code: CLD_KILLED,
                si_pid: self.child_pid,
                si_status: SIGKILL,
                ..SigInfo::default()
            })
        }
        fn waitid_pidfd_with_rusage(&self, pidfd: &SysFd) -> Result<(SigInfo, RUsage), i32> {
            self.waitid_pidfd(pidfd).map(|i| (i, RUsage::default()))
        }
        fn close_fd(&self, fd: SysFd) {
            self.state
                .borrow_mut()
                .trace
                .push(MockSyscall::CloseFd { fd: fd.raw_fd() });
        }
        fn now_ms(&self) -> u64 {
            self.state.borrow().now_ms
        }
    }

    #[test]
    fn mock_continuous_stdout_flood_respects_deadline_and_returns_124() {
        let pol = unit_mock_policy(200, 0, true);
        let mock = FloodingMockSys::new(5, 200);
        let sum = run_with_sys(&mock, &pol).unwrap();
        let st = mock.state.borrow();
        assert!(
            !st.hit_read_cap,
            "drain_pipe was NOT bounded (hit safety cap of {} reads!)",
            mock.max_reads_before_abort
        );
        assert_eq!(sum.exit_code, 124);
        assert_eq!(
            sum.outcome,
            LifecycleOutcome::TimedOut {
                reaped_si_code: CLD_KILLED,
                reaped_si_status: SIGKILL,
            }
        );
        assert!(sum.stdout_truncated);
        assert!(
            st.poll_count >= 3,
            "drain_pipe must yield back to poll loop between turns (poll_count={})",
            st.poll_count
        );
        assert!(
            st.stdout_reads <= 80,
            "stdout reads must be bounded (got {})",
            st.stdout_reads
        );
    }

    #[test]
    fn mock_continuous_stdout_flood_does_not_starve_signalfd() {
        let pol = unit_mock_policy(5000, 0, true);
        let mut mock = FloodingMockSys::new(1, 200);
        mock.inject_sigint_on_poll = Some(3);
        let sum = run_with_sys(&mock, &pol).unwrap();
        let st = mock.state.borrow();
        assert!(
            !st.hit_read_cap,
            "continuous stdout flood starved signalfd!"
        );
        assert_eq!(sum.exit_code, 128 + SIGINT);
        assert_eq!(
            sum.outcome,
            LifecycleOutcome::InterruptedBySignal {
                supervisor_sig: SIGINT,
                reaped_si_code: CLD_KILLED,
                reaped_si_status: SIGKILL,
            }
        );
    }

    #[cfg(feature = "mutants")]
    struct ObservingState {
        stdout_r_fd: Option<i32>,
        pidfd_fd: Option<i32>,
        sentinel_observed: bool,
        reaped: bool,
        cur_turn_reads: usize,
        cur_turn_bytes: usize,
        max_poll_turn_stdout_reads: usize,
        max_poll_turn_stdout_bytes: usize,
        paced_reads: usize,
    }

    #[cfg(feature = "mutants")]
    struct ObservingLinuxSys {
        inner: LinuxSysOps,
        ready_sentinel: Option<PathBuf>,
        pace_per_read_ms: u64,
        max_paced_reads: usize,
        state: RefCell<ObservingState>,
    }

    #[cfg(feature = "mutants")]
    impl ObservingLinuxSys {
        fn new(
            ready_sentinel: Option<PathBuf>,
            pace_per_read_ms: u64,
            max_paced_reads: usize,
        ) -> Self {
            Self {
                inner: LinuxSysOps::new(),
                ready_sentinel,
                pace_per_read_ms,
                max_paced_reads,
                state: RefCell::new(ObservingState {
                    stdout_r_fd: None,
                    pidfd_fd: None,
                    sentinel_observed: false,
                    reaped: false,
                    cur_turn_reads: 0,
                    cur_turn_bytes: 0,
                    max_poll_turn_stdout_reads: 0,
                    max_poll_turn_stdout_bytes: 0,
                    paced_reads: 0,
                }),
            }
        }

        fn max_poll_turn_stdout_reads(&self) -> usize {
            self.state.borrow().max_poll_turn_stdout_reads
        }

        fn max_poll_turn_stdout_bytes(&self) -> usize {
            self.state.borrow().max_poll_turn_stdout_bytes
        }
    }

    #[cfg(feature = "mutants")]
    impl SysOps for ObservingLinuxSys {
        fn probe_landlock_abi(&self) -> Result<u32, i32> {
            self.inner.probe_landlock_abi()
        }

        fn supports_pidfd_signal_pgroup(&self) -> bool {
            self.inner.supports_pidfd_signal_pgroup()
        }

        fn landlock_create_ruleset(
            &self,
            attr: &LandlockRulesetAttr,
            size: usize,
        ) -> Result<SysFd, i32> {
            self.inner.landlock_create_ruleset(attr, size)
        }

        fn landlock_add_path_rule(
            &self,
            ruleset: &SysFd,
            attr: &LandlockPathBeneathAttr,
        ) -> Result<(), i32> {
            self.inner.landlock_add_path_rule(ruleset, attr)
        }

        fn landlock_add_net_rule(
            &self,
            ruleset: &SysFd,
            attr: &LandlockNetPortAttr,
        ) -> Result<(), i32> {
            self.inner.landlock_add_net_rule(ruleset, attr)
        }

        fn openat_path(
            &self,
            dirfd: Option<&SysFd>,
            name: &CStr,
            flags: i32,
        ) -> Result<SysFd, i32> {
            self.inner.openat_path(dirfd, name, flags)
        }

        fn inspect_fd_meta(&self, fd: SysFd) -> (SysFd, Result<FdMeta, i32>) {
            self.inner.inspect_fd_meta(fd)
        }

        fn check_sigchld_disposition(&self) -> Result<(), i32> {
            self.inner.check_sigchld_disposition()
        }

        fn spawn_jailed(
            &self,
            policy: &CompiledPolicy,
            ruleset: SysFd,
            cwd: SysFd,
            opts: ChildSpawnOptions,
        ) -> Result<SpawnedChild, i32> {
            let child = self.inner.spawn_jailed(policy, ruleset, cwd, opts)?;
            let mut st = self.state.borrow_mut();
            st.stdout_r_fd = child.stdout_r.as_ref().map(SysFd::raw_fd);
            st.pidfd_fd = child.pidfd.as_ref().map(SysFd::raw_fd);
            Ok(child)
        }

        fn poll(&self, fds: &mut [PollFd], timeout_ms: i32) -> Result<usize, i32> {
            {
                let mut st = self.state.borrow_mut();
                st.cur_turn_reads = 0;
                st.cur_turn_bytes = 0;
            }
            let n = self.inner.poll(fds, timeout_ms)?;
            if let Some(ref sentinel) = self.ready_sentinel {
                let (stdout_fd, pidfd_fd, already_observed) = {
                    let st = self.state.borrow();
                    (st.stdout_r_fd, st.pidfd_fd, st.sentinel_observed)
                };
                let stdout_readable = stdout_fd.is_some_and(|sfd| {
                    fds.iter().any(|p| p.fd == sfd && (p.revents & POLLIN) != 0)
                });
                if !already_observed && stdout_readable {
                    let deadline = Instant::now() + Duration::from_millis(500);
                    while !sentinel.exists() && Instant::now() < deadline {
                        if let Some(pfd) = pidfd_fd {
                            let mut probe = [PollFd {
                                fd: pfd,
                                events: POLLIN,
                                revents: 0,
                            }];
                            if self.inner.poll(&mut probe, 0).is_ok_and(|r| r > 0)
                                && (probe[0].revents & (POLLIN | POLLHUP | POLLERR)) != 0
                            {
                                break;
                            }
                        }
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    self.state.borrow_mut().sentinel_observed = true;
                }
            }
            Ok(n)
        }

        fn read_nonblock(&self, fd: &SysFd, buf: &mut [u8]) -> Result<usize, i32> {
            let res = self.inner.read_nonblock(fd, buf);
            if let Ok(n) = res {
                if n > 0 {
                    let should_pace = {
                        let mut st = self.state.borrow_mut();
                        if Some(fd.raw_fd()) == st.stdout_r_fd && !st.reaped {
                            st.cur_turn_reads += 1;
                            st.cur_turn_bytes = st.cur_turn_bytes.saturating_add(n);
                            if st.cur_turn_reads > st.max_poll_turn_stdout_reads {
                                st.max_poll_turn_stdout_reads = st.cur_turn_reads;
                            }
                            if st.cur_turn_bytes > st.max_poll_turn_stdout_bytes {
                                st.max_poll_turn_stdout_bytes = st.cur_turn_bytes;
                            }
                            if self.pace_per_read_ms > 0 && st.paced_reads < self.max_paced_reads {
                                st.paced_reads += 1;
                                true
                            } else {
                                false
                            }
                        } else {
                            false
                        }
                    };
                    if should_pace {
                        std::thread::sleep(Duration::from_millis(self.pace_per_read_ms));
                    }
                }
            }
            res
        }

        fn pidfd_send_signal(&self, pidfd: &SysFd, sig: i32, flags: u32) -> Result<(), i32> {
            self.inner.pidfd_send_signal(pidfd, sig, flags)
        }

        fn kill_pid(&self, pid: i32, sig: i32) -> Result<(), i32> {
            self.inner.kill_pid(pid, sig)
        }

        fn kill_pgid(&self, pgid: i32, sig: i32) -> Result<(), i32> {
            self.inner.kill_pgid(pgid, sig)
        }

        fn waitid_pidfd(&self, pidfd: &SysFd) -> Result<SigInfo, i32> {
            self.state.borrow_mut().reaped = true;
            self.inner.waitid_pidfd(pidfd)
        }

        fn waitid_pidfd_with_rusage(&self, pidfd: &SysFd) -> Result<(SigInfo, RUsage), i32> {
            self.state.borrow_mut().reaped = true;
            self.inner.waitid_pidfd_with_rusage(pidfd)
        }

        fn close_fd(&self, fd: SysFd) {
            self.inner.close_fd(fd);
        }

        fn now_ms(&self) -> u64 {
            self.inner.now_ms()
        }
    }

    fn build_deterministic_flood_policy(
        wd: &UnitTempDir,
        timeout_ms: u64,
        alarm_secs: u32,
    ) -> (CompiledPolicy, PathBuf) {
        let bin_dir = wd.path.join("bin");
        let state_dir = wd.path.join("state");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&state_dir).unwrap();
        let ready_sentinel = state_dir.join("pipe_full");

        let src_path = wd.path.join("flood.c");
        let bin_path = bin_dir.join("flood");
        let c_src = r#"
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <unistd.h>

static char buf[65536];

static int write_all_blocking(int fd, const char *p, size_t n) {
    size_t off = 0;
    while (off < n) {
        ssize_t w = write(fd, p + off, n - off);
        if (w > 0) {
            off += (size_t)w;
        } else if (w < 0 && errno == EINTR) {
            continue;
        } else {
            return -1;
        }
    }
    return 0;
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    for (size_t i = 0; i < sizeof(buf); i++) buf[i] = 'A';
    (void)fcntl(1, 1031, 262144);
    int actual = fcntl(1, 1032);
    size_t cap = (actual > 0) ? (size_t)actual : 65536u;
    if (cap > 262144u) cap = 262144u;
    size_t filled = 0;
    while (filled < cap) {
        size_t chunk = cap - filled;
        if (chunk > sizeof(buf)) chunk = sizeof(buf);
        if (write_all_blocking(1, buf, chunk) != 0) _exit(0);
        filled += chunk;
    }
    int fd = open("pipe_full.tmp", O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) _exit(2);
    ssize_t sw = write(fd, "1", 1);
    close(fd);
    if (sw != 1 || rename("pipe_full.tmp", "pipe_full") != 0) _exit(2);
    alarm(ALARM_SECS);
    for (;;) {
        ssize_t w = write(1, buf, sizeof(buf));
        if (w == 0 || (w < 0 && errno != EINTR)) _exit(0);
    }
}
"#;
        if fs::write(&src_path, c_src).is_ok()
            && std::process::Command::new("/usr/bin/cc")
                .args([
                    "-O2",
                    &format!("-DALARM_SECS={alarm_secs}"),
                    src_path.to_str().unwrap(),
                    "-o",
                    bin_path.to_str().unwrap(),
                ])
                .status()
                .is_ok_and(|s| s.success())
        {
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
                    path: bin_path.to_str().unwrap().to_string(),
                    argv: vec!["flood".into()],
                    cwd: state_dir.to_str().unwrap().to_string(),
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
                        path: bin_dir.to_str().unwrap().to_string(),
                        access: AccessPreset::Rx,
                    },
                    FsRuleSpec {
                        path: state_dir.to_str().unwrap().to_string(),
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
                    kill_grace_ms: 0,
                    isolate_pgid: true,
                    max_stdout_bytes: 65_536,
                    ..LimitsSpec::default()
                },
            };
            return (policy::compile(&spec).unwrap(), ready_sentinel);
        }
        // Fallback if /usr/bin/cc is unavailable on host.
        let py_script = format!(
            "ALARM_SECS = {alarm_secs}\n{}",
            r#"
import fcntl, os, signal
signal.signal(signal.SIGPIPE, signal.SIG_IGN)
buf = b"A" * 65536
try:
    fcntl.fcntl(1, 1031, 262144)
except OSError:
    pass
try:
    actual = fcntl.fcntl(1, 1032)
except OSError:
    actual = 65536
cap = min(actual if actual > 0 else 65536, 262144)
filled = 0
while filled < cap:
    chunk = buf[:min(len(buf), cap - filled)]
    view = memoryview(chunk)
    off = 0
    while off < len(view):
        try:
            w = os.write(1, view[off:])
        except InterruptedError:
            continue
        except OSError:
            os._exit(0)
        if w <= 0:
            os._exit(0)
        off += w
    filled += len(chunk)
with open("pipe_full.tmp", "wb") as f:
    f.write(b"1")
os.replace("pipe_full.tmp", "pipe_full")
signal.alarm(ALARM_SECS)
while True:
    try:
        w = os.write(1, buf)
    except InterruptedError:
        continue
    except OSError:
        os._exit(0)
    if w <= 0:
        os._exit(0)
"#
        );
        (
            unit_live_py_policy(state_dir.to_str().unwrap(), &py_script, timeout_ms, 0, true),
            ready_sentinel,
        )
    }

    #[test]
    fn live_continuous_stdout_flood_times_out_124() {
        let _guard = LIVE_FLOOD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let wd = UnitTempDir::new("stdout_flood");
        // Verify run_jailed enforces the 200 ms timeout promptly against a single-process
        // blocking writer that continuously floods stdout, capping captured bytes at 64 KiB.
        let (pol, _ready_sentinel) = build_deterministic_flood_policy(&wd, 200, 3);
        let t0 = Instant::now();
        let sum = run_jailed(&pol).unwrap();
        let elapsed_ms = t0.elapsed().as_millis();
        assert_eq!(sum.exit_code, 124);
        assert_eq!(
            sum.outcome,
            LifecycleOutcome::TimedOut {
                reaped_si_code: CLD_KILLED,
                reaped_si_status: SIGKILL,
            }
        );
        assert_eq!(sum.stdout.len(), 65_536);
        assert!(sum.stdout_truncated);
        assert!(
            elapsed_ms <= 500,
            "continuous stdout flood starved timeout (elapsed {elapsed_ms} ms > 500 ms)"
        );
        assert!(
            !Path::new(&format!("/proc/{}", sum.child_pid)).exists(),
            "zombie /proc/{} remained",
            sum.child_pid
        );
    }

    #[test]
    fn live_post_reap_setsid_writer_does_not_hang() {
        let _guard = LIVE_FLOOD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let wd = UnitTempDir::new("postreap_exit");
        let script = r#"
import fcntl, os, signal
r_fd, w_fd = os.pipe()
pid = os.fork()
if pid == 0:
    os.close(r_fd)
    os.setsid()
    signal.alarm(2)
    signal.signal(signal.SIGPIPE, signal.SIG_IGN)
    try:
        fcntl.fcntl(1, 1031, 262144)
    except OSError:
        pass
    prime = b"B" * 32768
    buf = b"B" * 65536
    # Prime the pipe before letting the direct child exit so post-reap drain hits active output.
    try:
        os.write(1, prime)
    except OSError:
        os._exit(0)
    os.write(w_fd, b"1")
    os.close(w_fd)
    while True:
        try:
            w = os.write(1, buf)
        except InterruptedError:
            continue
        except OSError:
            os._exit(0)
        if w <= 0:
            os._exit(0)
os.close(w_fd)
assert os.read(r_fd, 1) == b"1"
os.close(r_fd)
os._exit(0)
"#;
        let pol = unit_live_py_policy(&wd.str(), script, 1000, 0, true);
        let t0 = Instant::now();
        let sum = run_jailed(&pol).unwrap();
        let elapsed_ms = t0.elapsed().as_millis();
        assert_eq!(sum.exit_code, 0);
        assert_eq!(sum.outcome, LifecycleOutcome::Exited(0));
        assert!(
            elapsed_ms <= 500,
            "post-reap setsid writer hung supervisor (elapsed {elapsed_ms} ms > 500 ms)"
        );
    }

    #[test]
    fn mock_grace_window_exit_0_and_sigterm_report_timed_out_124() {
        let pol = unit_mock_policy(200, 50, true);

        // Subcase 1: child catches SIGTERM during grace window and exits 0 -> MUST be TimedOut (124).
        let m0 = MockSysOps::new(8, true);
        m0.push_poll(MockPollAction::Ready {
            advance_to_ms: 1,
            ready: vec![(m0.err_r_num, POLLIN | POLLHUP)],
        });
        m0.push_read(m0.err_r_num, Ok(vec![]));
        m0.push_poll(MockPollAction::Timeout { advance_to_ms: 200 });
        m0.push_poll(MockPollAction::Ready {
            advance_to_ms: 220,
            ready: vec![(m0.pidfd_num, POLLIN)],
        });
        let s0 = run_with_sys(&m0, &pol).unwrap();
        assert_eq!(s0.exit_code, 124);
        assert_eq!(
            s0.outcome,
            LifecycleOutcome::TimedOut {
                reaped_si_code: CLD_EXITED,
                reaped_si_status: 0,
            }
        );
        assert_eq!(
            s0.state_transitions,
            vec![
                LifecycleState::Starting,
                LifecycleState::Running,
                LifecycleState::GraceSignaled,
                LifecycleState::Reaped,
            ]
        );

        // Subcase 2: child dies from grace SIGTERM -> MUST be TimedOut (124), NOT 143.
        let mut m1 = MockSysOps::new(8, true);
        m1.waitid_result = Ok(SigInfo {
            si_code: CLD_KILLED,
            si_pid: m1.child_pid,
            si_status: SIGTERM,
            ..SigInfo::default()
        });
        m1.push_poll(MockPollAction::Ready {
            advance_to_ms: 1,
            ready: vec![(m1.err_r_num, POLLIN | POLLHUP)],
        });
        m1.push_read(m1.err_r_num, Ok(vec![]));
        m1.push_poll(MockPollAction::Timeout { advance_to_ms: 200 });
        m1.push_poll(MockPollAction::Ready {
            advance_to_ms: 215,
            ready: vec![(m1.pidfd_num, POLLIN)],
        });
        let s1 = run_with_sys(&m1, &pol).unwrap();
        assert_eq!(s1.exit_code, 124);
        assert_eq!(
            s1.outcome,
            LifecycleOutcome::TimedOut {
                reaped_si_code: CLD_KILLED,
                reaped_si_status: SIGTERM,
            }
        );
    }

    #[test]
    fn live_grace_window_child_traps_sigterm_exits_0_reports_124() {
        let wd = UnitTempDir::new("grace_window");
        let script = r#"
import os, signal, time
def on_term(_sig, _frm):
    os._exit(0)
signal.signal(signal.SIGTERM, on_term)
time.sleep(5)
"#;
        let pol = unit_live_py_policy(&wd.str(), script, 1000, 400, true);
        let sum = run_jailed(&pol).unwrap();
        assert_eq!(sum.exit_code, 124);
        assert_eq!(
            sum.outcome,
            LifecycleOutcome::TimedOut {
                reaped_si_code: CLD_EXITED,
                reaped_si_status: 0,
            }
        );
        assert_eq!(
            sum.state_transitions,
            vec![
                LifecycleState::Starting,
                LifecycleState::Running,
                LifecycleState::GraceSignaled,
                LifecycleState::Reaped,
            ]
        );
    }

    #[test]
    fn mock_post_spawn_poll_error_kills_and_reaps_child() {
        let pol = unit_mock_policy(200, 0, true);
        let mut mock = FloodingMockSys::new(1, 200);
        mock.inject_poll_errno = Some(12); // ENOMEM
        let err = run_with_sys(&mock, &pol).unwrap_err();
        assert_eq!(
            err,
            JailError::SupervisorSyscallFailed {
                op: "poll",
                errno: 12,
            }
        );
        let tr = &mock.state.borrow().trace;
        let p_dir = tr
            .iter()
            .position(|e| {
                *e == MockSyscall::PidfdSendSignal {
                    pidfd: 5,
                    sig: SIGKILL,
                    flags: 0,
                }
            })
            .expect("missing direct SIGKILL on poll error");
        let p_grp = tr
            .iter()
            .position(|e| {
                *e == MockSyscall::PidfdSendSignal {
                    pidfd: 5,
                    sig: SIGKILL,
                    flags: PIDFD_SIGNAL_PROCESS_GROUP,
                }
            })
            .expect("missing group SIGKILL on poll error");
        let p_wait = tr
            .iter()
            .position(|e| *e == MockSyscall::WaitidPidfd { pidfd: 5 })
            .expect("missing waitid reap on poll error");
        let p_close = tr
            .iter()
            .position(|e| *e == MockSyscall::CloseFd { fd: 5 })
            .expect("missing close(pidfd) on poll error");
        assert!(p_dir < p_grp && p_grp < p_wait && p_wait < p_close);
    }

    #[test]
    fn mock_post_spawn_read_err_pipe_error_kills_and_reaps_child() {
        let pol = unit_mock_policy(200, 0, true);
        let mock = MockSysOps::new(8, true);
        mock.push_poll(MockPollAction::Ready {
            advance_to_ms: 1,
            ready: vec![(mock.err_r_num, POLLIN)],
        });
        mock.push_read(mock.err_r_num, Err(5)); // EIO
        let err = run_with_sys(&mock, &pol).unwrap_err();
        assert_eq!(
            err,
            JailError::SupervisorSyscallFailed {
                op: "read_err_pipe",
                errno: 5,
            }
        );
        let tr = mock.trace();
        let p_dir = tr
            .iter()
            .position(|e| {
                *e == MockSyscall::PidfdSendSignal {
                    pidfd: 5,
                    sig: SIGKILL,
                    flags: 0,
                }
            })
            .expect("missing direct SIGKILL on read_err_pipe error");
        let p_wait = tr
            .iter()
            .position(|e| *e == MockSyscall::WaitidPidfd { pidfd: 5 })
            .expect("missing waitid reap on read_err_pipe error");
        assert!(p_dir < p_wait);
    }

    #[test]
    fn mock_normal_exit_signals_group_before_waitid_when_isolate_pgid() {
        let pol_iso = unit_mock_policy(200, 0, true);
        let mut m = MockSysOps::new(8, true);
        m.group_signal_result = Err(ESRCH);
        m.push_poll(MockPollAction::Ready {
            advance_to_ms: 1,
            ready: vec![(m.err_r_num, POLLIN | POLLHUP)],
        });
        m.push_read(m.err_r_num, Ok(vec![]));
        m.push_poll(MockPollAction::Ready {
            advance_to_ms: 10,
            ready: vec![(m.pidfd_num, POLLIN)],
        });
        let sum = run_with_sys(&m, &pol_iso).unwrap();
        assert_eq!(sum.exit_code, 0);
        let tr = m.trace();
        let p_grp = tr
            .iter()
            .position(|e| {
                *e == MockSyscall::PidfdSendSignal {
                    pidfd: 5,
                    sig: SIGKILL,
                    flags: PIDFD_SIGNAL_PROCESS_GROUP,
                }
            })
            .expect("normal exit with isolate_pgid must send group SIGKILL");
        let p_wait = tr
            .iter()
            .position(|e| *e == MockSyscall::WaitidPidfd { pidfd: 5 })
            .unwrap();
        let p_close = tr
            .iter()
            .position(|e| *e == MockSyscall::CloseFd { fd: 5 })
            .unwrap();
        assert!(p_grp < p_wait && p_wait < p_close);

        // When isolate_pgid=false, no group signal is sent on normal exit.
        let pol_no_iso = unit_mock_policy(200, 0, false);
        let m2 = MockSysOps::new(8, true);
        m2.push_poll(MockPollAction::Ready {
            advance_to_ms: 1,
            ready: vec![(m2.err_r_num, POLLIN | POLLHUP)],
        });
        m2.push_read(m2.err_r_num, Ok(vec![]));
        m2.push_poll(MockPollAction::Ready {
            advance_to_ms: 10,
            ready: vec![(m2.pidfd_num, POLLIN)],
        });
        let sum2 = run_with_sys(&m2, &pol_no_iso).unwrap();
        assert_eq!(sum2.exit_code, 0);
        assert!(
            !m2.trace().iter().any(|e| matches!(
                e,
                MockSyscall::PidfdSendSignal { .. } | MockSyscall::KillPgid { .. }
            )),
            "isolate_pgid=false must not send group signal on normal exit"
        );
    }

    #[test]
    fn live_normal_exit_kills_in_group_descendant() {
        let wd = UnitTempDir::new("pgid_desc");
        let pid_file = wd.path.join("desc.pid");
        let script = format!(
            r#"
import os, signal, time
r_fd, w_fd = os.pipe()
pid = os.fork()
if pid == 0:
    os.close(r_fd)
    os.close(1)
    os.close(2)
    signal.alarm(5)
    with open({:?}, "w") as f:
        f.write(str(os.getpid()))
    os.write(w_fd, b"1")
    os.close(w_fd)
    time.sleep(5)
    os._exit(0)
os.close(w_fd)
assert os.read(r_fd, 1) == b"1"
os.close(r_fd)
os._exit(0)
"#,
            pid_file.to_str().unwrap()
        );
        let pol = unit_live_py_policy(&wd.str(), &script, 1000, 0, true);
        let sum = run_jailed(&pol).unwrap();
        assert_eq!(sum.exit_code, 0);
        assert_eq!(sum.outcome, LifecycleOutcome::Exited(0));

        let desc_pid: i32 = fs::read_to_string(&pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let proc_path = PathBuf::from(format!("/proc/{desc_pid}"));
        let deadline = Instant::now() + Duration::from_millis(400);
        while proc_path.exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            !proc_path.exists(),
            "in-group descendant /proc/{desc_pid} survived normal exit!"
        );
    }

    #[test]
    fn live_post_reap_setsid_writer_on_timeout_does_not_hang() {
        let _guard = LIVE_FLOOD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let wd = UnitTempDir::new("postreap_to");
        let script = r#"
import fcntl, os, signal, time
r_fd, w_fd = os.pipe()
pid = os.fork()
if pid == 0:
    os.close(r_fd)
    os.setsid()
    signal.alarm(2)
    signal.signal(signal.SIGPIPE, signal.SIG_IGN)
    try:
        fcntl.fcntl(1, 1031, 262144)
    except OSError:
        pass
    prime = b"C" * 32768
    buf = b"C" * 65536
    try:
        os.write(1, prime)
    except OSError:
        os._exit(0)
    os.write(w_fd, b"1")
    os.close(w_fd)
    while True:
        try:
            w = os.write(1, buf)
        except InterruptedError:
            continue
        except OSError:
            os._exit(0)
        if w <= 0:
            os._exit(0)
os.close(w_fd)
assert os.read(r_fd, 1) == b"1"
os.close(r_fd)
time.sleep(5)
"#;
        let pol = unit_live_py_policy(&wd.str(), script, 200, 0, true);
        let t0 = Instant::now();
        let sum = run_jailed(&pol).unwrap();
        let elapsed_ms = t0.elapsed().as_millis();
        assert_eq!(sum.exit_code, 124);
        assert_eq!(
            sum.outcome,
            LifecycleOutcome::TimedOut {
                reaped_si_code: CLD_KILLED,
                reaped_si_status: SIGKILL,
            }
        );
        assert!(
            elapsed_ms <= 600,
            "post-reap setsid writer on timeout hung supervisor (elapsed {elapsed_ms} ms > 600 ms)"
        );
    }

    #[test]
    fn mock_direct_signal_eperm_falls_back_to_kill_pid_and_reaps() {
        // Test both hard-kill path (kill_grace_ms=0) and grace-SIGTERM path (kill_grace_ms=50).
        for grace_ms in [0u64, 50u64] {
            let pol = unit_mock_policy(200, grace_ms, true);
            let mut m = MockSysOps::new(8, true);
            m.direct_signal_result = Err(EPERM);
            m.push_poll(MockPollAction::Ready {
                advance_to_ms: 1,
                ready: vec![(m.err_r_num, POLLIN | POLLHUP)],
            });
            m.push_read(m.err_r_num, Ok(vec![]));
            m.push_poll(MockPollAction::Timeout { advance_to_ms: 200 });

            let err = run_with_sys(&m, &pol).unwrap_err();
            assert_eq!(
                err,
                JailError::SupervisorSyscallFailed {
                    op: "pidfd_send_signal(direct)",
                    errno: EPERM,
                }
            );
            let tr = m.trace();
            let p_kill_pid = tr
                .iter()
                .position(|e| {
                    *e == MockSyscall::KillPid {
                        pid: 42107,
                        sig: SIGKILL,
                    }
                })
                .expect("fallback kill(child_pid, SIGKILL) missing when pidfd_send_signal returns EPERM");
            let p_grp = tr
                .iter()
                .position(|e| {
                    *e == MockSyscall::PidfdSendSignal {
                        pidfd: 5,
                        sig: SIGKILL,
                        flags: PIDFD_SIGNAL_PROCESS_GROUP,
                    }
                })
                .expect("group SIGKILL missing on direct signal failure");
            let p_wait = tr
                .iter()
                .position(|e| *e == MockSyscall::WaitidPidfd { pidfd: 5 })
                .expect("waitid reap missing on direct signal failure");
            let p_close = tr
                .iter()
                .position(|e| *e == MockSyscall::CloseFd { fd: 5 })
                .expect("close(pidfd) missing on direct signal failure");
            assert!(p_kill_pid < p_grp && p_grp < p_wait && p_wait < p_close);
        }
    }

    #[test]
    fn mock_group_signal_einval_falls_back_to_kill_pgid_and_non_esrch_still_reaps() {
        let pol = unit_mock_policy(200, 0, true);

        // Subcase 1: PIDFD_SIGNAL_PROCESS_GROUP returns EINVAL -> falls back to kill(-pgid, SIGKILL).
        let mut m1 = MockSysOps::new(8, true);
        m1.group_signal_result = Err(EINVAL);
        m1.set_kill_pgid_result(Ok(()));
        m1.waitid_result = Ok(SigInfo {
            si_code: CLD_KILLED,
            si_pid: 42107,
            si_status: SIGKILL,
            ..SigInfo::default()
        });
        m1.push_poll(MockPollAction::Ready {
            advance_to_ms: 1,
            ready: vec![(m1.err_r_num, POLLIN | POLLHUP)],
        });
        m1.push_read(m1.err_r_num, Ok(vec![]));
        m1.push_poll(MockPollAction::Timeout { advance_to_ms: 200 });
        let s1 = run_with_sys(&m1, &pol).unwrap();
        assert_eq!(s1.exit_code, 124);
        let tr1 = m1.trace();
        let p_pg_pfd = tr1
            .iter()
            .position(|e| {
                *e == MockSyscall::PidfdSendSignal {
                    pidfd: 5,
                    sig: SIGKILL,
                    flags: PIDFD_SIGNAL_PROCESS_GROUP,
                }
            })
            .unwrap();
        let p_pg_kill = tr1
            .iter()
            .position(|e| {
                *e == MockSyscall::KillPgid {
                    pgid: 42107,
                    sig: SIGKILL,
                }
            })
            .expect("EINVAL on PIDFD_SIGNAL_PROCESS_GROUP must fall back to kill(-pgid)");
        let p_wait = tr1
            .iter()
            .position(|e| *e == MockSyscall::WaitidPidfd { pidfd: 5 })
            .unwrap();
        assert!(p_pg_pfd < p_pg_kill && p_pg_kill < p_wait);

        // Subcase 2: group signal returns non-ESRCH error (EPERM) -> still reaps and returns TimedOut (124).
        let mut m2 = MockSysOps::new(8, true);
        m2.group_signal_result = Err(EPERM);
        m2.waitid_result = Ok(SigInfo {
            si_code: CLD_KILLED,
            si_pid: 42107,
            si_status: SIGKILL,
            ..SigInfo::default()
        });
        m2.push_poll(MockPollAction::Ready {
            advance_to_ms: 1,
            ready: vec![(m2.err_r_num, POLLIN | POLLHUP)],
        });
        m2.push_read(m2.err_r_num, Ok(vec![]));
        m2.push_poll(MockPollAction::Timeout { advance_to_ms: 200 });
        let s2 = run_with_sys(&m2, &pol).unwrap();
        assert_eq!(s2.exit_code, 124);
        assert!(m2.trace().contains(&MockSyscall::WaitidPidfd { pidfd: 5 }));

        // Subcase 3: MockPollAction::Error triggers post-spawn guard kill+reap via MockSysOps.
        let m3 = MockSysOps::new(8, true);
        m3.push_poll(MockPollAction::Ready {
            advance_to_ms: 1,
            ready: vec![(m3.err_r_num, POLLIN | POLLHUP)],
        });
        m3.push_read(m3.err_r_num, Ok(vec![]));
        m3.push_poll(MockPollAction::Error {
            advance_to_ms: 50,
            errno: 12,
        });
        let err3 = run_with_sys(&m3, &pol).unwrap_err();
        assert_eq!(
            err3,
            JailError::SupervisorSyscallFailed {
                op: "poll",
                errno: 12,
            }
        );
        let tr3 = m3.trace();
        let d3 = tr3
            .iter()
            .position(|e| {
                *e == MockSyscall::PidfdSendSignal {
                    pidfd: 5,
                    sig: SIGKILL,
                    flags: 0,
                }
            })
            .unwrap();
        let w3 = tr3
            .iter()
            .position(|e| *e == MockSyscall::WaitidPidfd { pidfd: 5 })
            .unwrap();
        assert!(d3 < w3);
    }

    #[test]
    fn linux_wrappers_validate_bounds_and_reject_mock_fds() {
        let attr = LandlockRulesetAttr::default();
        assert_eq!(
            linux::landlock_create_ruleset(&attr, 0).unwrap_err(),
            EINVAL
        );
        assert_eq!(
            linux::landlock_create_ruleset(&attr, 25).unwrap_err(),
            EINVAL
        );

        assert_eq!(linux::kill_pgid_raw(0, SIGKILL), Err(EINVAL));
        assert_eq!(linux::kill_pgid_raw(-1, SIGKILL), Err(EINVAL));
        assert_eq!(linux::kill_pgid_raw(i32::MIN, SIGKILL), Err(EINVAL));
        assert_eq!(linux::kill_pid_raw(0, SIGKILL), Err(EINVAL));
        assert_eq!(linux::kill_pid_raw(-5, SIGKILL), Err(EINVAL));

        let sys = LinuxSysOps::new();
        let mut buf = [0u8; 8];
        assert_eq!(sys.read_nonblock(&SysFd::Mock(0), &mut buf), Err(EBADF));
        assert_eq!(
            sys.pidfd_send_signal(&SysFd::Mock(5), SIGKILL, 0),
            Err(EBADF)
        );
        assert_eq!(sys.waitid_pidfd(&SysFd::Mock(5)), Err(EBADF));
        assert_eq!(sys.waitid_pidfd_with_rusage(&SysFd::Mock(5)), Err(EBADF));

        // Defense in depth: pin_path_no_symlinks rejects traversal/empty components directly.
        let mock = MockSysOps::new(8, true);
        for bad in ["/tmp/../etc", "/tmp/./a", "/tmp//a", "relative/path", "/"] {
            assert!(
                matches!(
                    pin_path_no_symlinks(&mock, bad),
                    Err(PinError::OpenFailed { errno: EINVAL, .. })
                ),
                "walker must reject {bad:?}"
            );
        }
    }

    #[cfg(feature = "mutants")]
    #[test]
    fn mutant_unbounded_drain_pipe_starves_timeout_mock_and_live() {
        // Part 1: Mock discriminator — unbounded_drain_pipe hits safety read cap instead of yielding to poll.
        let pol_m = unit_mock_policy(200, 0, true);
        let mock = FloodingMockSys::new(5, 200);
        let _ = run_with_sys_and_mutants(
            &mock,
            &pol_m,
            RunnerMutants {
                unbounded_drain_pipe: true,
                ..RunnerMutants::default()
            },
        );
        assert!(
            mock.state.borrow().hit_read_cap,
            "mock mutant: unbounded_drain_pipe mutant must fail to bound reads"
        );

        // Parts 2 & 3: Live discriminator using real LinuxSysOps via ObservingLinuxSys with a
        // pre-filled 256 KiB kernel pipe readiness barrier and deterministic 35 ms read pacing to
        // eliminate OS-scheduler EAGAIN races.
        let _guard = LIVE_FLOOD_LOCK.lock().unwrap_or_else(|e| e.into_inner());

        // Part 2: Live bounded control (unbounded_drain_pipe: false).
        let wd_ctrl = UnitTempDir::new("drain_ctrl");
        let (pol_ctrl, sentinel_ctrl) = build_deterministic_flood_policy(&wd_ctrl, 250, 1);
        let obs_ctrl = ObservingLinuxSys::new(Some(sentinel_ctrl), 35, 35);
        let t_ctrl = Instant::now();
        let sum_ctrl =
            run_with_sys_and_mutants(&obs_ctrl, &pol_ctrl, RunnerMutants::default()).unwrap();
        let elapsed_ctrl = t_ctrl.elapsed().as_millis();
        assert!(
            obs_ctrl.max_poll_turn_stdout_reads() >= 1,
            "bounded control should observe at least one stdout read"
        );
        assert!(
            obs_ctrl.max_poll_turn_stdout_reads() <= POLL_TURN_MAX_READS,
            "bounded control exceeded POLL_TURN_MAX_READS (got {})",
            obs_ctrl.max_poll_turn_stdout_reads()
        );
        assert!(
            obs_ctrl.max_poll_turn_stdout_bytes() <= POLL_TURN_MAX_BYTES,
            "bounded control exceeded POLL_TURN_MAX_BYTES (got {})",
            obs_ctrl.max_poll_turn_stdout_bytes()
        );
        assert_eq!(sum_ctrl.exit_code, 124);
        assert_eq!(
            sum_ctrl.outcome,
            LifecycleOutcome::TimedOut {
                reaped_si_code: CLD_KILLED,
                reaped_si_status: SIGKILL,
            }
        );
        assert!(
            elapsed_ctrl < 750,
            "bounded control must enforce timeout promptly (got {elapsed_ctrl} ms)"
        );

        // Part 3: Live unbounded mutant (unbounded_drain_pipe: true).
        let wd_mut = UnitTempDir::new("drain_mut");
        let (pol_mut, sentinel_mut) = build_deterministic_flood_policy(&wd_mut, 250, 1);
        let obs_mut = ObservingLinuxSys::new(Some(sentinel_mut), 35, 35);
        let t_mut = Instant::now();
        let sum_mut = run_with_sys_and_mutants(
            &obs_mut,
            &pol_mut,
            RunnerMutants {
                unbounded_drain_pipe: true,
                ..RunnerMutants::default()
            },
        )
        .unwrap();
        let elapsed_mut = t_mut.elapsed().as_millis();
        assert!(
            obs_mut.max_poll_turn_stdout_reads() >= 32,
            "unbounded mutant must violate single-turn read cap (got {})",
            obs_mut.max_poll_turn_stdout_reads()
        );
        assert!(
            obs_mut.max_poll_turn_stdout_bytes() >= 262_144,
            "unbounded mutant must violate single-turn byte cap (got {})",
            obs_mut.max_poll_turn_stdout_bytes()
        );
        assert!(
            elapsed_mut >= 900,
            "unbounded mutant must starve timeout past 250ms until alarm(1) (got {elapsed_mut} ms)"
        );
        assert_eq!(sum_mut.exit_code, 124);
        assert_eq!(
            sum_mut.outcome,
            LifecycleOutcome::TimedOut {
                reaped_si_code: CLD_KILLED,
                reaped_si_status: 14, // SIGALRM, NOT SIGKILL (9)
            }
        );
    }
}
