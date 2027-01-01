pub mod linux;
pub mod uapi;

use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};
use std::ffi::{c_char, CStr, CString};
use std::fs::File;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::time::Instant;

use landlock_pidfd_policy::CompiledPolicy;

use crate::sys::linux::SignalMaskGuard;
use crate::sys::uapi::*;

#[derive(Debug)]
pub enum SysFd {
    Real(OwnedFd),
    Mock(i32),
}

impl SysFd {
    pub fn raw_fd(&self) -> i32 {
        match self {
            SysFd::Real(f) => f.as_raw_fd(),
            SysFd::Mock(n) => *n,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FdMeta {
    pub mode: u32,
    pub rdev: u64,
    pub uid: u32,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ChildSpawnOptions {
    #[cfg(feature = "mutants")]
    pub omit_no_new_privs: bool,
    #[cfg(feature = "mutants")]
    pub omit_close_range: bool,
}

pub struct SpawnedChild {
    pub child_pid: i32,
    pub pidfd: Option<SysFd>,
    pub err_r: Option<SysFd>,
    pub stdout_r: Option<SysFd>,
    pub stderr_r: Option<SysFd>,
    pub signal_fd: Option<SysFd>,
    _sig_guard: Option<SignalMaskGuard>,
}

#[cfg(test)]
impl SpawnedChild {
    pub(crate) fn new_mock(
        child_pid: i32,
        pidfd: i32,
        err_r: i32,
        stdout_r: i32,
        stderr_r: i32,
        signal_fd: i32,
    ) -> Self {
        Self {
            child_pid,
            pidfd: Some(SysFd::Mock(pidfd)),
            err_r: Some(SysFd::Mock(err_r)),
            stdout_r: Some(SysFd::Mock(stdout_r)),
            stderr_r: Some(SysFd::Mock(stderr_r)),
            signal_fd: Some(SysFd::Mock(signal_fd)),
            _sig_guard: None,
        }
    }
}

/// Models the child gate-pipe read loop used in the opt-in `clone3` ENOSYS fallback.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FallbackGateAction {
    ProceedToStage1,
    Exit126WithoutExecve,
}

pub fn evaluate_fallback_gate_read(reads: &[Result<usize, i32>]) -> FallbackGateAction {
    for &r in reads {
        match r {
            Ok(1) => return FallbackGateAction::ProceedToStage1,
            Ok(0) => return FallbackGateAction::Exit126WithoutExecve,
            Err(e) if e == EINTR => continue,
            _ => return FallbackGateAction::Exit126WithoutExecve,
        }
    }
    FallbackGateAction::Exit126WithoutExecve
}

pub fn probe_landlock_abi() -> Result<u32, i32> {
    match linux::landlock_ruleset_query(LANDLOCK_CREATE_RULESET_VERSION) {
        Ok(v) => Ok(v),
        Err(e) if e == ENOSYS || e == EOPNOTSUPP => Ok(0),
        Err(e) => Err(e),
    }
}

pub fn probe_landlock_errata() -> Result<Option<u32>, i32> {
    match linux::landlock_ruleset_query(LANDLOCK_CREATE_RULESET_ERRATA) {
        Ok(mask) => Ok(Some(mask)),
        Err(e) if e == ENOSYS || e == EOPNOTSUPP || e == EINVAL => Ok(None),
        Err(e) => Err(e),
    }
}

pub fn parse_kernel_ge_6_9(osrelease: &str) -> bool {
    let mut parts = osrelease.trim().split('.');
    let major = parts
        .next()
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0);
    let minor = parts
        .next()
        .map(|s| {
            let digits: String = s.chars().take_while(|c| c.is_ascii_digit()).collect();
            digits.parse::<u32>().unwrap_or(0)
        })
        .unwrap_or(0);
    (major, minor) >= (6, 9)
}

pub trait SysOps {
    fn probe_landlock_abi(&self) -> Result<u32, i32>;
    fn supports_pidfd_signal_pgroup(&self) -> bool;
    fn landlock_create_ruleset(
        &self,
        attr: &LandlockRulesetAttr,
        size: usize,
    ) -> Result<SysFd, i32>;
    fn landlock_add_path_rule(
        &self,
        ruleset: &SysFd,
        attr: &LandlockPathBeneathAttr,
    ) -> Result<(), i32>;
    fn landlock_add_net_rule(&self, ruleset: &SysFd, attr: &LandlockNetPortAttr)
        -> Result<(), i32>;
    fn openat_path(&self, dirfd: Option<&SysFd>, name: &CStr, flags: i32) -> Result<SysFd, i32>;
    fn inspect_fd_meta(&self, fd: SysFd) -> (SysFd, Result<FdMeta, i32>);
    fn check_sigchld_disposition(&self) -> Result<(), i32>;
    fn spawn_jailed(
        &self,
        policy: &CompiledPolicy,
        ruleset: SysFd,
        cwd: SysFd,
        opts: ChildSpawnOptions,
    ) -> Result<SpawnedChild, i32>;
    fn poll(&self, fds: &mut [PollFd], timeout_ms: i32) -> Result<usize, i32>;
    fn read_nonblock(&self, fd: &SysFd, buf: &mut [u8]) -> Result<usize, i32>;
    fn pidfd_send_signal(&self, pidfd: &SysFd, sig: i32, flags: u32) -> Result<(), i32>;
    fn kill_pid(&self, pid: i32, sig: i32) -> Result<(), i32>;
    fn kill_pgid(&self, pgid: i32, sig: i32) -> Result<(), i32>;
    fn waitid_pidfd(&self, pidfd: &SysFd) -> Result<SigInfo, i32>;
    fn waitid_pidfd_with_rusage(&self, _pidfd: &SysFd) -> Result<(SigInfo, RUsage), i32> {
        Err(ENOSYS)
    }
    fn close_fd(&self, fd: SysFd);
    fn now_ms(&self) -> u64;
}

pub struct LinuxSysOps {
    epoch: Instant,
    ge_6_9: bool,
}

impl Default for LinuxSysOps {
    fn default() -> Self {
        Self::new()
    }
}

impl LinuxSysOps {
    pub fn new() -> Self {
        let osrel = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
        Self {
            epoch: Instant::now(),
            ge_6_9: parse_kernel_ge_6_9(&osrel),
        }
    }
}

fn real_raw_fd(fd: &SysFd) -> Result<i32, i32> {
    match fd {
        SysFd::Real(owned) => Ok(owned.as_raw_fd()),
        SysFd::Mock(_) => Err(EBADF),
    }
}

impl SysOps for LinuxSysOps {
    fn probe_landlock_abi(&self) -> Result<u32, i32> {
        linux::probe_landlock_abi()
    }

    fn supports_pidfd_signal_pgroup(&self) -> bool {
        self.ge_6_9
    }

    fn landlock_create_ruleset(
        &self,
        attr: &LandlockRulesetAttr,
        size: usize,
    ) -> Result<SysFd, i32> {
        linux::landlock_create_ruleset(attr, size).map(SysFd::Real)
    }

    fn landlock_add_path_rule(
        &self,
        ruleset: &SysFd,
        attr: &LandlockPathBeneathAttr,
    ) -> Result<(), i32> {
        linux::landlock_add_path_rule(real_raw_fd(ruleset)?, attr)
    }

    fn landlock_add_net_rule(
        &self,
        ruleset: &SysFd,
        attr: &LandlockNetPortAttr,
    ) -> Result<(), i32> {
        linux::landlock_add_net_rule(real_raw_fd(ruleset)?, attr)
    }

    fn openat_path(&self, dirfd: Option<&SysFd>, name: &CStr, flags: i32) -> Result<SysFd, i32> {
        let dfd = match dirfd {
            Some(fd) => real_raw_fd(fd)?,
            None => AT_FDCWD,
        };
        linux::openat_fd(dfd, name, flags).map(SysFd::Real)
    }

    fn inspect_fd_meta(&self, fd: SysFd) -> (SysFd, Result<FdMeta, i32>) {
        match fd {
            SysFd::Real(owned) => {
                let file = File::from(owned);
                let res = file
                    .metadata()
                    .map(|m| FdMeta {
                        mode: m.mode(),
                        rdev: m.rdev(),
                        uid: m.uid(),
                    })
                    .map_err(|e| e.raw_os_error().unwrap_or(EINVAL));
                let owned = OwnedFd::from(file);
                (SysFd::Real(owned), res)
            }
            SysFd::Mock(n) => (SysFd::Mock(n), Err(EBADF)),
        }
    }

    fn check_sigchld_disposition(&self) -> Result<(), i32> {
        linux::check_sigchld_ok()
    }

    fn spawn_jailed(
        &self,
        policy: &CompiledPolicy,
        ruleset: SysFd,
        cwd: SysFd,
        opts: ChildSpawnOptions,
    ) -> Result<SpawnedChild, i32> {
        let SysFd::Real(ruleset_fd) = ruleset else {
            return Err(EBADF);
        };
        let SysFd::Real(cwd_fd) = cwd else {
            return Err(EBADF);
        };
        let ruleset_fd = linux::normalize_fd_ge_3(ruleset_fd)?;
        let cwd_fd = linux::normalize_fd_ge_3(cwd_fd)?;

        let (err_r, err_w) = linux::pipe2_cloexec()?;
        let err_w = linux::normalize_fd_ge_3(err_w)?;
        let (stdout_r, stdout_w) = linux::pipe2_cloexec()?;
        let stdout_w = linux::normalize_fd_ge_3(stdout_w)?;
        let (stderr_r, stderr_w) = linux::pipe2_cloexec()?;
        let stderr_w = linux::normalize_fd_ge_3(stderr_w)?;

        let dev_null = CString::new("/dev/null").map_err(|_| EINVAL)?;
        let stdin_fd = linux::openat_fd(AT_FDCWD, &dev_null, O_RDONLY | O_CLOEXEC)?;
        let stdin_fd = linux::normalize_fd_ge_3(stdin_fd)?;

        linux::set_nonblock(err_r.as_raw_fd())?;
        linux::set_nonblock(stdout_r.as_raw_fd())?;
        linux::set_nonblock(stderr_r.as_raw_fd())?;

        // Prepare owned NUL-terminated strings and pointer arrays before clone3.
        let exec_cstr = CString::new(policy.exec.path.as_str()).map_err(|_| EINVAL)?;
        let mut argv_cstrs = Vec::with_capacity(policy.exec.argv.len());
        for a in &policy.exec.argv {
            argv_cstrs.push(CString::new(a.as_str()).map_err(|_| EINVAL)?);
        }
        let mut argv_ptrs: Vec<*const c_char> = argv_cstrs.iter().map(|s| s.as_ptr()).collect();
        argv_ptrs.push(std::ptr::null());

        let mut envp_cstrs = Vec::with_capacity(policy.exec.env.len());
        for (k, v) in &policy.exec.env {
            envp_cstrs.push(CString::new(format!("{k}={v}")).map_err(|_| EINVAL)?);
        }
        let mut envp_ptrs: Vec<*const c_char> = envp_cstrs.iter().map(|s| s.as_ptr()).collect();
        envp_ptrs.push(std::ptr::null());

        #[cfg(feature = "mutants")]
        let (omit_no_new_privs, omit_close_range) = (opts.omit_no_new_privs, opts.omit_close_range);
        #[cfg(not(feature = "mutants"))]
        let (omit_no_new_privs, omit_close_range) = {
            let _ = opts;
            (false, false)
        };

        let params = ChildExecParams {
            ruleset_fd: ruleset_fd.as_raw_fd(),
            cwd_fd: cwd_fd.as_raw_fd(),
            stdin_fd: stdin_fd.as_raw_fd(),
            stdout_w: stdout_w.as_raw_fd(),
            stderr_w: stderr_w.as_raw_fd(),
            err_w: err_w.as_raw_fd(),
            isolate_pgid: policy.limits.isolate_pgid,
            disable_core_dumps: policy.limits.disable_core_dumps,
            rlimit_fsize: policy.limits.rlimit_fsize_bytes,
            rlimit_cpu: policy.limits.rlimit_cpu_secs,
            rlimit_as: policy.limits.rlimit_as_bytes,
            rlimit_nofile: policy.limits.rlimit_nofile,
            exec_path: exec_cstr.as_ptr(),
            argv_ptrs: argv_ptrs.as_ptr(),
            envp_ptrs: envp_ptrs.as_ptr(),
            omit_no_new_privs,
            omit_close_range,
        };

        let spawned =
            linux::spawn_jailed_with_signalfd(&params, policy.limits.allow_clone3_enosys_fallback);

        // Explicitly drop child-only descriptors in parent and keep CStrings alive past spawn.
        drop((exec_cstr, argv_cstrs, argv_ptrs, envp_cstrs, envp_ptrs));
        drop((ruleset_fd, cwd_fd, stdin_fd, stdout_w, stderr_w, err_w));

        let (child_pid, pidfd, signal_fd, sig_guard) = spawned?;
        Ok(SpawnedChild {
            child_pid,
            pidfd: Some(SysFd::Real(pidfd)),
            err_r: Some(SysFd::Real(err_r)),
            stdout_r: Some(SysFd::Real(stdout_r)),
            stderr_r: Some(SysFd::Real(stderr_r)),
            signal_fd: Some(SysFd::Real(signal_fd)),
            _sig_guard: Some(sig_guard),
        })
    }

    fn poll(&self, fds: &mut [PollFd], timeout_ms: i32) -> Result<usize, i32> {
        linux::poll_raw(fds, timeout_ms)
    }

    fn read_nonblock(&self, fd: &SysFd, buf: &mut [u8]) -> Result<usize, i32> {
        linux::read_raw(real_raw_fd(fd)?, buf)
    }

    fn pidfd_send_signal(&self, pidfd: &SysFd, sig: i32, flags: u32) -> Result<(), i32> {
        linux::pidfd_send_signal_raw(real_raw_fd(pidfd)?, sig, flags)
    }

    fn kill_pid(&self, pid: i32, sig: i32) -> Result<(), i32> {
        linux::kill_pid_raw(pid, sig)
    }

    fn kill_pgid(&self, pgid: i32, sig: i32) -> Result<(), i32> {
        linux::kill_pgid_raw(pgid, sig)
    }

    fn waitid_pidfd(&self, pidfd: &SysFd) -> Result<SigInfo, i32> {
        linux::waitid_pidfd_raw(real_raw_fd(pidfd)?).map(|(info, _)| info)
    }

    fn waitid_pidfd_with_rusage(&self, pidfd: &SysFd) -> Result<(SigInfo, RUsage), i32> {
        linux::waitid_pidfd_raw(real_raw_fd(pidfd)?)
    }

    fn close_fd(&self, fd: SysFd) {
        drop(fd);
    }

    fn now_ms(&self) -> u64 {
        self.epoch.elapsed().as_millis() as u64
    }
}

/// Recorded syscall event for deterministic mock-SysOps lifecycle and ruleset verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MockSyscall {
    CreateRuleset {
        attr: LandlockRulesetAttr,
        size: usize,
    },
    AddPathRule {
        allowed_access: u64,
    },
    AddNetRule {
        allowed_access: u64,
        port: u64,
    },
    Clone3Pidfd {
        child_pid: i32,
        pidfd: i32,
    },
    Poll {
        timeout_ms: i32,
    },
    Read {
        fd: i32,
    },
    PidfdSendSignal {
        pidfd: i32,
        sig: i32,
        flags: u32,
    },
    KillPid {
        pid: i32,
        sig: i32,
    },
    KillPgid {
        pgid: i32,
        sig: i32,
    },
    WaitidPidfd {
        pidfd: i32,
    },
    CloseFd {
        fd: i32,
    },
}

#[derive(Debug, Clone)]
pub enum MockPollAction {
    Eintr {
        advance_to_ms: u64,
    },
    Error {
        advance_to_ms: u64,
        errno: i32,
    },
    Timeout {
        advance_to_ms: u64,
    },
    Ready {
        advance_to_ms: u64,
        ready: Vec<(i32, i16)>,
    },
}

pub struct MockSysOps {
    pub kernel_abi: u32,
    pub linux_ge_6_9: bool,
    pub child_pid: i32,
    pub pidfd_num: i32,
    pub err_r_num: i32,
    pub stdout_r_num: i32,
    pub stderr_r_num: i32,
    pub signal_fd_num: i32,
    pub sigchld_ok: bool,
    pub spawn_err: Option<i32>,
    pub direct_signal_result: Result<(), i32>,
    pub group_signal_result: Result<(), i32>,
    pub waitid_result: Result<SigInfo, i32>,
    pub rusage_result: RUsage,
    pub meta_override: Option<FdMeta>,
    state: RefCell<MockState>,
}

struct MockState {
    now_ms: u64,
    next_fd: i32,
    poll_queue: VecDeque<MockPollAction>,
    read_queues: BTreeMap<i32, VecDeque<Result<Vec<u8>, i32>>>,
    kill_pgid_override: Option<Result<(), i32>>,
    trace: Vec<MockSyscall>,
}

impl MockSysOps {
    pub fn new(kernel_abi: u32, linux_ge_6_9: bool) -> Self {
        Self {
            kernel_abi,
            linux_ge_6_9,
            child_pid: 42107,
            pidfd_num: 5,
            err_r_num: 6,
            stdout_r_num: 7,
            stderr_r_num: 8,
            signal_fd_num: 9,
            sigchld_ok: true,
            spawn_err: None,
            direct_signal_result: Ok(()),
            group_signal_result: Ok(()),
            waitid_result: Ok(SigInfo {
                si_code: CLD_EXITED,
                si_pid: 42107,
                si_status: 0,
                ..SigInfo::default()
            }),
            rusage_result: RUsage::default(),
            meta_override: None,
            state: RefCell::new(MockState {
                now_ms: 0,
                next_fd: 100,
                poll_queue: VecDeque::new(),
                read_queues: BTreeMap::new(),
                kill_pgid_override: None,
                trace: Vec::new(),
            }),
        }
    }

    pub fn push_poll(&self, action: MockPollAction) {
        self.state.borrow_mut().poll_queue.push_back(action);
    }

    pub fn push_read(&self, fd: i32, data: Result<Vec<u8>, i32>) {
        self.state
            .borrow_mut()
            .read_queues
            .entry(fd)
            .or_default()
            .push_back(data);
    }

    pub fn trace(&self) -> Vec<MockSyscall> {
        self.state.borrow().trace.clone()
    }

    #[cfg(test)]
    pub(crate) fn set_kill_pgid_result(&self, res: Result<(), i32>) {
        self.state.borrow_mut().kill_pgid_override = Some(res);
    }
}

impl SysOps for MockSysOps {
    fn probe_landlock_abi(&self) -> Result<u32, i32> {
        Ok(self.kernel_abi)
    }

    fn supports_pidfd_signal_pgroup(&self) -> bool {
        self.linux_ge_6_9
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
        let allowed = attr.allowed_access;
        self.state
            .borrow_mut()
            .trace
            .push(MockSyscall::AddPathRule {
                allowed_access: allowed,
            });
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

    fn openat_path(&self, _dirfd: Option<&SysFd>, _name: &CStr, _flags: i32) -> Result<SysFd, i32> {
        let mut st = self.state.borrow_mut();
        let fd = st.next_fd;
        st.next_fd += 1;
        Ok(SysFd::Mock(fd))
    }

    fn inspect_fd_meta(&self, fd: SysFd) -> (SysFd, Result<FdMeta, i32>) {
        let meta = self.meta_override.unwrap_or(FdMeta {
            mode: S_IFDIR | 0o755,
            rdev: 0,
            uid: 1000,
        });
        (fd, Ok(meta))
    }

    fn check_sigchld_disposition(&self) -> Result<(), i32> {
        if self.sigchld_ok {
            Ok(())
        } else {
            Err(EINVAL)
        }
    }

    fn spawn_jailed(
        &self,
        _policy: &CompiledPolicy,
        _ruleset: SysFd,
        _cwd: SysFd,
        _opts: ChildSpawnOptions,
    ) -> Result<SpawnedChild, i32> {
        if let Some(e) = self.spawn_err {
            return Err(e);
        }
        self.state
            .borrow_mut()
            .trace
            .push(MockSyscall::Clone3Pidfd {
                child_pid: self.child_pid,
                pidfd: self.pidfd_num,
            });
        Ok(SpawnedChild {
            child_pid: self.child_pid,
            pidfd: Some(SysFd::Mock(self.pidfd_num)),
            err_r: Some(SysFd::Mock(self.err_r_num)),
            stdout_r: Some(SysFd::Mock(self.stdout_r_num)),
            stderr_r: Some(SysFd::Mock(self.stderr_r_num)),
            signal_fd: Some(SysFd::Mock(self.signal_fd_num)),
            _sig_guard: None,
        })
    }

    fn poll(&self, fds: &mut [PollFd], timeout_ms: i32) -> Result<usize, i32> {
        let mut st = self.state.borrow_mut();
        st.trace.push(MockSyscall::Poll { timeout_ms });
        for p in fds.iter_mut() {
            p.revents = 0;
        }
        match st.poll_queue.pop_front() {
            Some(MockPollAction::Eintr { advance_to_ms }) => {
                st.now_ms = advance_to_ms;
                Err(EINTR)
            }
            Some(MockPollAction::Error {
                advance_to_ms,
                errno,
            }) => {
                st.now_ms = advance_to_ms;
                Err(errno)
            }
            Some(MockPollAction::Timeout { advance_to_ms }) => {
                st.now_ms = advance_to_ms;
                Ok(0)
            }
            Some(MockPollAction::Ready {
                advance_to_ms,
                ready,
            }) => {
                st.now_ms = advance_to_ms;
                let mut count = 0usize;
                for (rfd, rev) in ready {
                    for p in fds.iter_mut() {
                        if p.fd == rfd {
                            p.revents |= rev;
                            count += 1;
                        }
                    }
                }
                Ok(count)
            }
            None => Ok(0),
        }
    }

    fn read_nonblock(&self, fd: &SysFd, buf: &mut [u8]) -> Result<usize, i32> {
        let raw = fd.raw_fd();
        let mut st = self.state.borrow_mut();
        st.trace.push(MockSyscall::Read { fd: raw });
        let Some(q) = st.read_queues.get_mut(&raw) else {
            return Err(EAGAIN);
        };
        match q.pop_front() {
            Some(Ok(chunk)) => {
                let n = chunk.len().min(buf.len());
                buf[..n].copy_from_slice(&chunk[..n]);
                if chunk.len() > n {
                    q.push_front(Ok(chunk[n..].to_vec()));
                }
                Ok(n)
            }
            Some(Err(e)) => Err(e),
            None => Err(EAGAIN),
        }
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
        if flags == 0 {
            self.direct_signal_result
        } else {
            self.group_signal_result
        }
    }

    fn kill_pid(&self, pid: i32, sig: i32) -> Result<(), i32> {
        self.state
            .borrow_mut()
            .trace
            .push(MockSyscall::KillPid { pid, sig });
        Ok(())
    }

    fn kill_pgid(&self, pgid: i32, sig: i32) -> Result<(), i32> {
        let mut st = self.state.borrow_mut();
        st.trace.push(MockSyscall::KillPgid { pgid, sig });
        st.kill_pgid_override.unwrap_or(self.group_signal_result)
    }

    fn waitid_pidfd(&self, pidfd: &SysFd) -> Result<SigInfo, i32> {
        self.state
            .borrow_mut()
            .trace
            .push(MockSyscall::WaitidPidfd {
                pidfd: pidfd.raw_fd(),
            });
        self.waitid_result
    }

    fn waitid_pidfd_with_rusage(&self, pidfd: &SysFd) -> Result<(SigInfo, RUsage), i32> {
        self.state
            .borrow_mut()
            .trace
            .push(MockSyscall::WaitidPidfd {
                pidfd: pidfd.raw_fd(),
            });
        self.waitid_result.map(|info| (info, self.rusage_result))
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
