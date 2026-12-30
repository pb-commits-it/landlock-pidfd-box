use std::fmt;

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
}

impl PidfdLifecycle {
    pub fn new(start_ms: u64, timeout_ms: u64, kill_grace_ms: u64) -> Self {
        Self {
            state: LifecycleState::Starting,
            transitions: vec![LifecycleState::Starting],
            deadline_ms: start_ms.saturating_add(timeout_ms),
            kill_grace_ms,
            post_reap_signal_attempts: 0,
        }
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
