use std::collections::BTreeMap;
use std::fmt;

use crate::json::JsonValue;

pub const MAX_ESCALATION_EVENTS: usize = 16;

const CLD_EXITED_CODE: i32 = 1;
const CLD_DUMPED_CODE: i32 = 3;

pub fn signal_name(sig: i32) -> Option<&'static str> {
    match sig {
        1 => Some("SIGHUP"),
        2 => Some("SIGINT"),
        3 => Some("SIGQUIT"),
        4 => Some("SIGILL"),
        5 => Some("SIGTRAP"),
        6 => Some("SIGABRT"),
        7 => Some("SIGBUS"),
        8 => Some("SIGFPE"),
        9 => Some("SIGKILL"),
        10 => Some("SIGUSR1"),
        11 => Some("SIGSEGV"),
        12 => Some("SIGUSR2"),
        13 => Some("SIGPIPE"),
        14 => Some("SIGALRM"),
        15 => Some("SIGTERM"),
        17 => Some("SIGCHLD"),
        18 => Some("SIGCONT"),
        19 => Some("SIGSTOP"),
        24 => Some("SIGXCPU"),
        25 => Some("SIGXFSZ"),
        31 => Some("SIGSYS"),
        _ => None,
    }
}

/// Child resource usage captured atomically via 5-argument Linux `waitid(P_PIDFD, ..., &rusage)`.
///
/// Note: kernel `rusage` accounts for the direct child and its waited descendants; descendants
/// that escape into a separate session via `setsid` and outlive the direct child are excluded.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ChildRusage {
    pub user_time_us: u64,
    pub system_time_us: u64,
    pub max_rss_kib: u64,
    pub minor_page_faults: u64,
    pub major_page_faults: u64,
    pub inblock: u64,
    pub oublock: u64,
    pub voluntary_ctxt_switches: u64,
    pub involuntary_ctxt_switches: u64,
}

impl ChildRusage {
    pub fn to_json_value(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "user_time_us".into(),
            JsonValue::Int(self.user_time_us.min(i64::MAX as u64) as i64),
        );
        m.insert(
            "system_time_us".into(),
            JsonValue::Int(self.system_time_us.min(i64::MAX as u64) as i64),
        );
        m.insert(
            "max_rss_kib".into(),
            JsonValue::Int(self.max_rss_kib.min(i64::MAX as u64) as i64),
        );
        m.insert(
            "minor_page_faults".into(),
            JsonValue::Int(self.minor_page_faults.min(i64::MAX as u64) as i64),
        );
        m.insert(
            "major_page_faults".into(),
            JsonValue::Int(self.major_page_faults.min(i64::MAX as u64) as i64),
        );
        m.insert(
            "inblock".into(),
            JsonValue::Int(self.inblock.min(i64::MAX as u64) as i64),
        );
        m.insert(
            "oublock".into(),
            JsonValue::Int(self.oublock.min(i64::MAX as u64) as i64),
        );
        m.insert(
            "voluntary_ctxt_switches".into(),
            JsonValue::Int(self.voluntary_ctxt_switches.min(i64::MAX as u64) as i64),
        );
        m.insert(
            "involuntary_ctxt_switches".into(),
            JsonValue::Int(self.involuntary_ctxt_switches.min(i64::MAX as u64) as i64),
        );
        JsonValue::Object(m)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EscalationKind {
    GraceTermDirect,
    GraceTermGroup,
    HardKillDirect,
    HardKillGroup,
    NormalExitGroupCleanup,
    SupervisorInterruptKillDirect,
    SupervisorInterruptKillGroup,
}

impl EscalationKind {
    pub fn as_str(self) -> &'static str {
        match self {
            EscalationKind::GraceTermDirect => "grace_term_direct",
            EscalationKind::GraceTermGroup => "grace_term_group",
            EscalationKind::HardKillDirect => "hard_kill_direct",
            EscalationKind::HardKillGroup => "hard_kill_group",
            EscalationKind::NormalExitGroupCleanup => "normal_exit_group_cleanup",
            EscalationKind::SupervisorInterruptKillDirect => "supervisor_interrupt_kill_direct",
            EscalationKind::SupervisorInterruptKillGroup => "supervisor_interrupt_kill_group",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EscalationEvent {
    pub elapsed_ms: u64,
    pub kind: EscalationKind,
    pub signal: i32,
    pub signal_name: Option<&'static str>,
    pub errno: Option<i32>,
}

impl EscalationEvent {
    pub fn to_json_value(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "elapsed_ms".into(),
            JsonValue::Int(self.elapsed_ms.min(i64::MAX as u64) as i64),
        );
        m.insert("kind".into(), JsonValue::Str(self.kind.as_str().into()));
        m.insert("signal".into(), JsonValue::Int(self.signal as i64));
        m.insert(
            "signal_name".into(),
            match self.signal_name {
                Some(n) => JsonValue::Str(n.into()),
                None => JsonValue::Null,
            },
        );
        m.insert(
            "errno".into(),
            match self.errno {
                Some(e) => JsonValue::Int(e as i64),
                None => JsonValue::Null,
            },
        );
        JsonValue::Object(m)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExitAttribution {
    pub category: &'static str,
    pub si_code: i32,
    pub si_status: i32,
    pub signal: Option<i32>,
    pub signal_name: Option<&'static str>,
    pub core_dumped: bool,
    pub supervisor_signal: Option<i32>,
    pub supervisor_signal_name: Option<&'static str>,
    pub timed_out: bool,
}

impl ExitAttribution {
    pub fn from_outcome(
        outcome: LifecycleOutcome,
        reaped_si_code: i32,
        entered_grace: bool,
        entered_kill: bool,
    ) -> Self {
        let core_dumped = reaped_si_code == CLD_DUMPED_CODE;
        match outcome {
            LifecycleOutcome::Exited(code) => Self {
                category: if code == 0 {
                    "normal_exit"
                } else {
                    "nonzero_exit"
                },
                si_code: CLD_EXITED_CODE,
                si_status: code,
                signal: None,
                signal_name: None,
                core_dumped: false,
                supervisor_signal: None,
                supervisor_signal_name: None,
                timed_out: false,
            },
            LifecycleOutcome::Signaled(sig) => Self {
                category: if core_dumped {
                    "signaled_core_dumped"
                } else {
                    "signaled"
                },
                si_code: reaped_si_code,
                si_status: sig,
                signal: Some(sig),
                signal_name: signal_name(sig),
                core_dumped,
                supervisor_signal: None,
                supervisor_signal_name: None,
                timed_out: false,
            },
            LifecycleOutcome::TimedOut {
                reaped_si_code: code,
                reaped_si_status: status,
            } => {
                let cd = code == CLD_DUMPED_CODE;
                let (category, sig) = if code == CLD_EXITED_CODE {
                    ("timed_out_grace_exit", None)
                } else if entered_grace && !entered_kill {
                    ("timed_out_grace_signaled", Some(status))
                } else {
                    ("timed_out_hard_kill", Some(status))
                };
                Self {
                    category,
                    si_code: code,
                    si_status: status,
                    signal: sig,
                    signal_name: sig.and_then(signal_name),
                    core_dumped: cd,
                    supervisor_signal: None,
                    supervisor_signal_name: None,
                    timed_out: true,
                }
            }
            LifecycleOutcome::InterruptedBySignal {
                supervisor_sig,
                reaped_si_code: code,
                reaped_si_status: status,
            } => {
                let sig = if code == CLD_EXITED_CODE {
                    None
                } else {
                    Some(status)
                };
                Self {
                    category: "interrupted_by_supervisor_signal",
                    si_code: code,
                    si_status: status,
                    signal: sig,
                    signal_name: sig.and_then(signal_name),
                    core_dumped: code == CLD_DUMPED_CODE,
                    supervisor_signal: Some(supervisor_sig),
                    supervisor_signal_name: signal_name(supervisor_sig),
                    timed_out: false,
                }
            }
        }
    }

    pub fn to_json_value(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("category".into(), JsonValue::Str(self.category.into()));
        m.insert("si_code".into(), JsonValue::Int(self.si_code as i64));
        m.insert("si_status".into(), JsonValue::Int(self.si_status as i64));
        m.insert(
            "signal".into(),
            match self.signal {
                Some(s) => JsonValue::Int(s as i64),
                None => JsonValue::Null,
            },
        );
        m.insert(
            "signal_name".into(),
            match self.signal_name {
                Some(n) => JsonValue::Str(n.into()),
                None => JsonValue::Null,
            },
        );
        m.insert("core_dumped".into(), JsonValue::Bool(self.core_dumped));
        m.insert(
            "supervisor_signal".into(),
            match self.supervisor_signal {
                Some(s) => JsonValue::Int(s as i64),
                None => JsonValue::Null,
            },
        );
        m.insert(
            "supervisor_signal_name".into(),
            match self.supervisor_signal_name {
                Some(n) => JsonValue::Str(n.into()),
                None => JsonValue::Null,
            },
        );
        m.insert("timed_out".into(), JsonValue::Bool(self.timed_out));
        JsonValue::Object(m)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LifecycleState {
    Starting,
    Running,
    GraceSignaled,
    KillSignaled,
    Reaped,
}

impl LifecycleState {
    pub fn as_str(self) -> &'static str {
        match self {
            LifecycleState::Starting => "Starting",
            LifecycleState::Running => "Running",
            LifecycleState::GraceSignaled => "GraceSignaled",
            LifecycleState::KillSignaled => "KillSignaled",
            LifecycleState::Reaped => "Reaped",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChildStage {
    SignalAndPgid,
    Chdir,
    StdioDup,
    NoNewPrivs,
    RestrictSelf,
    CloseRange,
    Prlimit,
    Execve,
    Unknown(u32),
}

impl ChildStage {
    pub fn from_u32(v: u32) -> Self {
        match v {
            1 => ChildStage::SignalAndPgid,
            2 => ChildStage::Chdir,
            3 => ChildStage::StdioDup,
            4 => ChildStage::NoNewPrivs,
            5 => ChildStage::RestrictSelf,
            6 => ChildStage::CloseRange,
            7 => ChildStage::Prlimit,
            8 => ChildStage::Execve,
            other => ChildStage::Unknown(other),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            ChildStage::SignalAndPgid => "SignalAndPgid",
            ChildStage::Chdir => "Chdir",
            ChildStage::StdioDup => "StdioDup",
            ChildStage::NoNewPrivs => "NoNewPrivs",
            ChildStage::RestrictSelf => "RestrictSelf",
            ChildStage::CloseRange => "CloseRange",
            ChildStage::Prlimit => "Prlimit",
            ChildStage::Execve => "Execve",
            ChildStage::Unknown(_) => "Unknown",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChildStageError {
    pub stage: u32,
    pub errno: i32,
    pub detail: u32,
    pub reserved: u32,
}

impl ChildStageError {
    pub fn to_le_bytes(self) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[0..4].copy_from_slice(&self.stage.to_le_bytes());
        out[4..8].copy_from_slice(&self.errno.to_le_bytes());
        out[8..12].copy_from_slice(&self.detail.to_le_bytes());
        out[12..16].copy_from_slice(&self.reserved.to_le_bytes());
        out
    }

    pub fn from_le_bytes(b: [u8; 16]) -> Self {
        Self {
            stage: u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            errno: i32::from_le_bytes([b[4], b[5], b[6], b[7]]),
            detail: u32::from_le_bytes([b[8], b[9], b[10], b[11]]),
            reserved: u32::from_le_bytes([b[12], b[13], b[14], b[15]]),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LifecycleOutcome {
    Exited(i32),
    Signaled(i32),
    TimedOut {
        reaped_si_code: i32,
        reaped_si_status: i32,
    },
    InterruptedBySignal {
        supervisor_sig: i32,
        reaped_si_code: i32,
        reaped_si_status: i32,
    },
}

impl LifecycleOutcome {
    pub fn exit_code(self) -> i32 {
        match self {
            LifecycleOutcome::Exited(0) => 0,
            LifecycleOutcome::Exited(_) => 1,
            LifecycleOutcome::Signaled(sig) => 128 + sig,
            LifecycleOutcome::TimedOut { .. } => 124,
            LifecycleOutcome::InterruptedBySignal { supervisor_sig, .. } => 128 + supervisor_sig,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LifecycleError {
    InvalidTransition {
        from: LifecycleState,
        to: LifecycleState,
    },
    PostReapSignalForbidden,
}

impl fmt::Display for LifecycleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LifecycleError::InvalidTransition { from, to } => {
                write!(f, "invalid lifecycle transition {:?} -> {:?}", from, to)
            }
            LifecycleError::PostReapSignalForbidden => {
                write!(
                    f,
                    "post-reap signal rejected by PidfdLifecycle state machine"
                )
            }
        }
    }
}

impl std::error::Error for LifecycleError {}

#[derive(Debug, Clone)]
pub struct PidfdLifecycle {
    state: LifecycleState,
    transitions: Vec<LifecycleState>,
    deadline_ms: u64,
    kill_grace_ms: u64,
    post_reap_signal_attempts: usize,
    escalation_trace: Vec<EscalationEvent>,
}

impl PidfdLifecycle {
    pub fn new(start_ms: u64, timeout_ms: u64, kill_grace_ms: u64) -> Self {
        Self {
            state: LifecycleState::Starting,
            transitions: vec![LifecycleState::Starting],
            deadline_ms: start_ms.saturating_add(timeout_ms),
            kill_grace_ms,
            post_reap_signal_attempts: 0,
            escalation_trace: Vec::new(),
        }
    }

    pub fn record_escalation(
        &mut self,
        elapsed_ms: u64,
        kind: EscalationKind,
        signal: i32,
        errno: Option<i32>,
    ) -> bool {
        if self.escalation_trace.len() >= MAX_ESCALATION_EVENTS {
            return false;
        }
        self.escalation_trace.push(EscalationEvent {
            elapsed_ms,
            kind,
            signal,
            signal_name: signal_name(signal),
            errno,
        });
        true
    }

    pub fn escalation_trace(&self) -> &[EscalationEvent] {
        &self.escalation_trace
    }

    pub fn state(&self) -> LifecycleState {
        self.state
    }

    pub fn transitions(&self) -> &[LifecycleState] {
        &self.transitions
    }

    pub fn deadline_ms(&self) -> u64 {
        self.deadline_ms
    }

    pub fn remaining_ms(&self, now_ms: u64) -> i32 {
        let rem = self.deadline_ms.saturating_sub(now_ms);
        i32::try_from(rem).unwrap_or(i32::MAX)
    }

    pub fn on_exec_confirmed(&mut self) -> Result<(), LifecycleError> {
        if self.state != LifecycleState::Starting {
            return Err(LifecycleError::InvalidTransition {
                from: self.state,
                to: LifecycleState::Running,
            });
        }
        self.state = LifecycleState::Running;
        self.transitions.push(LifecycleState::Running);
        Ok(())
    }

    pub fn should_enter_grace(&self) -> bool {
        self.state == LifecycleState::Running && self.kill_grace_ms > 0
    }

    pub fn enter_grace(&mut self, now_ms: u64) -> Result<(), LifecycleError> {
        if self.state != LifecycleState::Running {
            return Err(LifecycleError::InvalidTransition {
                from: self.state,
                to: LifecycleState::GraceSignaled,
            });
        }
        self.state = LifecycleState::GraceSignaled;
        self.transitions.push(LifecycleState::GraceSignaled);
        self.deadline_ms = now_ms.saturating_add(self.kill_grace_ms);
        Ok(())
    }

    pub fn enter_kill(&mut self) -> Result<(), LifecycleError> {
        match self.state {
            LifecycleState::Starting | LifecycleState::Running | LifecycleState::GraceSignaled => {
                self.state = LifecycleState::KillSignaled;
                self.transitions.push(LifecycleState::KillSignaled);
                Ok(())
            }
            LifecycleState::KillSignaled | LifecycleState::Reaped => {
                Err(LifecycleError::InvalidTransition {
                    from: self.state,
                    to: LifecycleState::KillSignaled,
                })
            }
        }
    }

    pub fn check_can_signal(&mut self) -> Result<(), LifecycleError> {
        if self.state == LifecycleState::Reaped {
            self.post_reap_signal_attempts += 1;
            return Err(LifecycleError::PostReapSignalForbidden);
        }
        Ok(())
    }

    pub fn on_reaped(&mut self) -> Result<(), LifecycleError> {
        if self.state == LifecycleState::Reaped {
            return Err(LifecycleError::InvalidTransition {
                from: LifecycleState::Reaped,
                to: LifecycleState::Reaped,
            });
        }
        self.state = LifecycleState::Reaped;
        self.transitions.push(LifecycleState::Reaped);
        Ok(())
    }

    pub fn post_reap_signal_attempts(&self) -> usize {
        self.post_reap_signal_attempts
    }
}

#[derive(Debug, Clone)]
pub struct StdioCapture {
    pub bytes: Vec<u8>,
    pub max_bytes: usize,
    pub total_seen: usize,
    pub truncated: bool,
}

impl StdioCapture {
    pub fn new(max_bytes: usize) -> Self {
        Self {
            bytes: Vec::new(),
            max_bytes,
            total_seen: 0,
            truncated: false,
        }
    }

    pub fn ingest(&mut self, chunk: &[u8]) {
        self.total_seen = self.total_seen.saturating_add(chunk.len());
        let avail = self.max_bytes.saturating_sub(self.bytes.len());
        if avail >= chunk.len() {
            self.bytes.extend_from_slice(chunk);
        } else {
            if avail > 0 {
                self.bytes.extend_from_slice(&chunk[..avail]);
            }
            self.truncated = true;
        }
    }
}
