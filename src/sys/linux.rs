#![allow(unsafe_code)]
#![deny(unsafe_op_in_unsafe_fn)]

use std::ffi::{c_char, c_int, c_long, c_uint, c_ulong, c_void, CStr};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::ptr::{null, null_mut};

use landlock_pidfd_policy::ChildStageError;

use crate::sys::uapi::*;

unsafe extern "C" {
    fn syscall(num: c_long, ...) -> c_long;
    fn openat(dirfd: c_int, path: *const c_char, flags: c_int, ...) -> c_int;
    fn close(fd: c_int) -> c_int;
    fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;
    fn pipe2(fds: *mut c_int, flags: c_int) -> c_int;
    fn dup3(oldfd: c_int, newfd: c_int, flags: c_int) -> c_int;
    fn fchdir(fd: c_int) -> c_int;
    fn setpgid(pid: c_int, pgid: c_int) -> c_int;
    fn execve(p: *const c_char, a: *const *const c_char, e: *const *const c_char) -> c_int;
    fn _exit(status: c_int) -> !;
    fn read(fd: c_int, buf: *mut c_void, count: usize) -> isize;
    fn write(fd: c_int, buf: *const c_void, count: usize) -> isize;
    fn poll(fds: *mut PollFd, nfds: c_ulong, timeout: c_int) -> c_int;
    fn waitpid(pid: c_int, status: *mut c_int, options: c_int) -> c_int;
    fn kill(pid: c_int, sig: c_int) -> c_int;
    fn prctl(option: c_int, ...) -> c_int;
    fn prlimit64(pid: c_int, res: c_int, new: *const RLimit64, old: *mut RLimit64) -> c_int;
    fn fork() -> c_int;
    fn sigaction(sig: c_int, act: *const SigAction, oldact: *mut SigAction) -> c_int;
    fn pthread_sigmask(how: c_int, set: *const SigSet, oldset: *mut SigSet) -> c_int;
    fn sigprocmask(how: c_int, set: *const SigSet, oldset: *mut SigSet) -> c_int;
    fn signalfd(fd: c_int, mask: *const SigSet, flags: c_int) -> c_int;
    fn statfs(path: *const c_char, buf: *mut StatFsBuf) -> c_int;
    fn getuid() -> c_uint;
    fn geteuid() -> c_uint;
    fn getpid() -> c_int;
    fn __errno_location() -> *mut c_int;
}

fn errno_now() -> i32 {
    io::Error::last_os_error().raw_os_error().unwrap_or(EINVAL)
}

unsafe fn child_errno() -> i32 {
    // SAFETY: `__errno_location` returns a valid thread-local errno pointer.
    unsafe { *__errno_location() }
}

fn ok_long(rc: c_long) -> Result<c_long, i32> {
    if rc < 0 {
        Err(errno_now())
    } else {
        Ok(rc)
    }
}

fn own_fd(fd: c_int) -> Result<OwnedFd, i32> {
    ok_long(fd as c_long)?;
    // SAFETY: `fd >= 0` is a newly created descriptor exclusively owned here.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

pub use crate::sys::{probe_landlock_abi, probe_landlock_errata};

pub(crate) fn landlock_ruleset_query(flag: u32) -> Result<u32, i32> {
    let f = flag as c_ulong;
    // SAFETY: Query flag passes NULL attr and size 0 per Landlock UAPI.
    ok_long(unsafe { syscall(SYS_LANDLOCK_CREATE_RULESET, null::<c_void>(), 0usize, f) })
        .map(|v| v as u32)
}

pub(crate) fn landlock_create_ruleset(a: &LandlockRulesetAttr, sz: usize) -> Result<OwnedFd, i32> {
    if sz == 0 || sz > core::mem::size_of::<LandlockRulesetAttr>() {
        return Err(EINVAL);
    }
    let p = a as *const LandlockRulesetAttr;
    // SAFETY: `a` is 24-byte `LandlockRulesetAttr` and `1 <= sz <= 24` is validated above.
    own_fd(unsafe { syscall(SYS_LANDLOCK_CREATE_RULESET, p, sz, 0 as c_ulong) } as c_int)
}

unsafe fn landlock_add_rule_unchecked(rfd: RawFd, rt: u32, ptr: *const c_void) -> Result<(), i32> {
    let (a, b, z) = (rfd as c_long, rt as c_long, 0 as c_ulong);
    // SAFETY: Caller passes the exact UAPI struct pointer matching `rt`.
    ok_long(unsafe { syscall(SYS_LANDLOCK_ADD_RULE, a, b, ptr, z) }).map(|_| ())
}

pub(crate) fn landlock_add_path_rule(rfd: RawFd, a: &LandlockPathBeneathAttr) -> Result<(), i32> {
    let p = core::ptr::from_ref(a).cast();
    // SAFETY: `a` is UAPI-verified 12-byte packed `LandlockPathBeneathAttr` for `PATH_BENEATH`.
    unsafe { landlock_add_rule_unchecked(rfd, LANDLOCK_RULE_PATH_BENEATH, p) }
}

pub(crate) fn landlock_add_net_rule(rfd: RawFd, a: &LandlockNetPortAttr) -> Result<(), i32> {
    let p = core::ptr::from_ref(a).cast();
    // SAFETY: `a` is UAPI-verified 16-byte `LandlockNetPortAttr` for `NET_PORT`.
    unsafe { landlock_add_rule_unchecked(rfd, LANDLOCK_RULE_NET_PORT, p) }
}

pub(crate) fn openat_fd(dirfd: RawFd, name: &CStr, flags: i32) -> Result<OwnedFd, i32> {
    // SAFETY: `name` is NUL-terminated for the duration of `openat`.
    own_fd(unsafe { openat(dirfd, name.as_ptr(), flags, 0 as c_uint) })
}

pub(crate) fn pipe2_cloexec() -> Result<(OwnedFd, OwnedFd), i32> {
    let mut fds = [-1 as c_int; 2];
    // SAFETY: `fds` points to two writable `c_int` slots; `pipe2` initializes both on success.
    ok_long(unsafe { pipe2(fds.as_mut_ptr(), O_CLOEXEC) } as c_long)?;
    // SAFETY: `pipe2` succeeded, so `fds[0]` and `fds[1]` are distinct newly owned descriptors.
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

pub(crate) fn normalize_fd_ge_3(fd: OwnedFd) -> Result<OwnedFd, i32> {
    if fd.as_raw_fd() >= 3 {
        return Ok(fd);
    }
    // SAFETY: `F_DUPFD_CLOEXEC` duplicates valid `fd` onto a descriptor `>= 3`.
    own_fd(unsafe { fcntl(fd.as_raw_fd(), F_DUPFD_CLOEXEC, 3 as c_int) })
}

pub(crate) fn set_nonblock(fd: RawFd) -> Result<(), i32> {
    // SAFETY: `fd` is a valid open descriptor owned by the caller.
    let fl = ok_long(unsafe { fcntl(fd, F_GETFL) } as c_long)? as c_int;
    // SAFETY: `fd` is a valid open descriptor and `fl | O_NONBLOCK` is a valid file status bitmask.
    ok_long(unsafe { fcntl(fd, F_SETFL, fl | O_NONBLOCK) } as c_long).map(|_| ())
}

pub(crate) fn read_raw(fd: RawFd, buf: &mut [u8]) -> Result<usize, i32> {
    // SAFETY: `buf` is valid for `buf.len()` writable bytes.
    ok_long(unsafe { read(fd, buf.as_mut_ptr().cast(), buf.len()) } as c_long).map(|n| n as usize)
}

pub(crate) fn poll_raw(fds: &mut [PollFd], timeout_ms: i32) -> Result<usize, i32> {
    // SAFETY: `fds` is a valid mutable slice of 8-byte `PollFd` structs.
    let rc = unsafe { poll(fds.as_mut_ptr(), fds.len() as c_ulong, timeout_ms) };
    ok_long(rc as c_long).map(|n| n as usize)
}

pub(crate) fn pidfd_open_raw(pid: i32) -> Result<OwnedFd, i32> {
    // SAFETY: `pidfd_open` opens an `O_CLOEXEC` pidfd for existing `pid`.
    own_fd(unsafe { syscall(SYS_PIDFD_OPEN, pid as c_long, 0 as c_ulong) } as c_int)
}

pub(crate) fn close_range_raw(first: u32, last: u32, flags: u32) -> Result<(), i32> {
    let (a, b, c) = (first as c_ulong, last as c_ulong, flags as c_ulong);
    // SAFETY: `close_range` marks `[first, last]` with `flags` (e.g., `CLOSE_RANGE_CLOEXEC`).
    ok_long(unsafe { syscall(SYS_CLOSE_RANGE, a, b, c) }).map(|_| ())
}

pub(crate) fn pidfd_send_signal_raw(pidfd: RawFd, sig: i32, flags: u32) -> Result<(), i32> {
    let (p, s, f) = (pidfd as c_long, sig as c_long, flags as c_ulong);
    // SAFETY: NULL siginfo delivers standard signal `sig` to `pidfd` per UAPI.
    ok_long(unsafe { syscall(SYS_PIDFD_SEND_SIGNAL, p, s, null::<c_void>(), f) }).map(|_| ())
}

fn kill_checked(id: i32, neg: bool, sig: i32) -> Result<(), i32> {
    if id <= 0 {
        return Err(EINVAL);
    }
    let target = if neg { -id } else { id };
    // SAFETY: `id > 0` targets direct PID or non-overflowing negative PGID strictly before reaping.
    ok_long(unsafe { kill(target, sig) } as c_long).map(|_| ())
}

pub(crate) fn kill_pgid_raw(pgid: i32, sig: i32) -> Result<(), i32> {
    kill_checked(pgid, true, sig)
}

pub(crate) fn kill_pid_raw(pid: i32, sig: i32) -> Result<(), i32> {
    kill_checked(pid, false, sig)
}

pub(crate) fn waitid_pidfd_raw(pidfd: RawFd) -> Result<(SigInfo, RUsage), i32> {
    let (mut info, mut ru) = (SigInfo::default(), RUsage::default());
    let (t, id, o) = (P_PIDFD as c_ulong, pidfd as c_ulong, WEXITED as c_long);
    let (ip, rp) = (&mut info as *mut SigInfo, &mut ru as *mut RUsage);
    // SAFETY: 5-arg `waitid` writes UAPI-verified 128-byte `SigInfo` and 144-byte `RUsage`.
    while unsafe { syscall(SYS_WAITID, t, id, ip, o, rp) } < 0 {
        let e = errno_now();
        if e != EINTR {
            return Err(e);
        }
    }
    Ok((info, ru))
}

pub(crate) fn check_sigchld_ok() -> Result<(), i32> {
    let mut act = SigAction::default();
    // SAFETY: Queries `SIGCHLD` disposition into 152-byte `SigAction`.
    ok_long(unsafe { sigaction(SIGCHLD, null(), &mut act) } as c_long)?;
    if act.sa_handler == SIG_IGN || (act.sa_flags & SA_NOCLDWAIT) != 0 {
        return Err(EINVAL);
    }
    Ok(())
}

pub(crate) struct SignalMaskGuard {
    orig: SigSet,
}

impl Drop for SignalMaskGuard {
    fn drop(&mut self) {
        // SAFETY: Restores the calling thread's original signal mask saved before spawn.
        let _ = unsafe { pthread_sigmask(SIG_SETMASK, &self.orig, null_mut()) };
    }
}

macro_rules! child_try {
    ($err_w:expr, $stage:expr, $detail:expr, $call:expr) => {
        if $call < 0 {
            child_fail($err_w, $stage, child_errno(), $detail)
        }
    };
}

unsafe fn child_fail(err_w: RawFd, stage: u32, errno: i32, detail: u32) -> ! {
    let b = ChildStageError {
        stage,
        errno,
        detail,
        reserved: 0,
    }
    .to_le_bytes();
    let mut off = 0usize;
    while off < b.len() {
        // SAFETY: Stack-local `b`; raw `write` is async-signal-safe and `off < b.len()`.
        let n = unsafe { write(err_w, b.as_ptr().add(off).cast(), b.len() - off) };
        if n > 0 {
            off += n as usize;
        // SAFETY: `__errno_location` is async-signal-safe in the post-fork child.
        } else if unsafe { child_errno() } != EINTR {
            break;
        }
    }
    // SAFETY: `_exit` is async-signal-safe and terminates the child immediately.
    unsafe { _exit(126) }
}

unsafe fn child_pre_exec(p: &ChildExecParams) -> ! {
    let (dfl, empty) = (SigAction::default(), SigSet::empty());
    // SAFETY: Stages 1–8 execute strictly async-signal-safe raw syscalls; zero heap/locks/panics.
    unsafe {
        for s in 1..=31 {
            if s != SIGKILL && s != SIGSTOP {
                let _ = sigaction(s, &dfl, null_mut());
            }
        }
        child_try!(p.err_w, 1, 1, sigprocmask(SIG_SETMASK, &empty, null_mut()));
        if p.isolate_pgid {
            child_try!(p.err_w, 1, 2, setpgid(0, 0));
        }
        child_try!(p.err_w, 2, 0, fchdir(p.cwd_fd));
        let _ = close(p.cwd_fd);
        let io_fds = [(p.stdin_fd, 0), (p.stdout_w, 1), (p.stderr_w, 2)];
        for (i, (src, dst)) in io_fds.into_iter().enumerate() {
            child_try!(p.err_w, 3, i as u32, dup3(src, dst, 0));
        }
        if !p.omit_no_new_privs {
            let (one, z) = (1 as c_ulong, 0 as c_ulong);
            child_try!(p.err_w, 4, 0, prctl(PR_SET_NO_NEW_PRIVS, one, z, z, z));
        }
        let rfd = p.ruleset_fd as c_long;
        let rc = syscall(SYS_LANDLOCK_RESTRICT_SELF, rfd, 0 as c_ulong);
        child_try!(p.err_w, 5, 0, rc);
        let _ = close(p.ruleset_fd);
        if !p.omit_close_range {
            let u = |v: u32| v as c_ulong;
            let rc = syscall(SYS_CLOSE_RANGE, u(3), u(u32::MAX), u(CLOSE_RANGE_CLOEXEC));
            child_try!(p.err_w, 6, 0, rc);
        }
        let rlims = [
            (RLIMIT_CORE, p.disable_core_dumps.then_some(0u64)),
            (RLIMIT_FSIZE, Some(p.rlimit_fsize)),
            (RLIMIT_CPU, Some(p.rlimit_cpu)),
            (RLIMIT_AS, Some(p.rlimit_as)),
            (RLIMIT_NOFILE, Some(p.rlimit_nofile)),
        ];
        for (res, opt_v) in rlims {
            if let Some(v) = opt_v {
                let rl = RLimit64 {
                    rlim_cur: v,
                    rlim_max: v,
                };
                child_try!(p.err_w, 7, res as u32, prlimit64(0, res, &rl, null_mut()));
            }
        }
        execve(p.exec_path, p.argv_ptrs, p.envp_ptrs);
        child_fail(p.err_w, 8, child_errno(), 0)
    }
}

fn clone3_pidfd_args(pfd_raw: &mut c_int) -> CloneArgs {
    CloneArgs {
        flags: CLONE_PIDFD,
        pidfd: (pfd_raw as *mut c_int) as u64,
        exit_signal: SIGCHLD as u64,
        ..CloneArgs::default()
    }
}

pub(crate) fn clone3_probe_exit0() -> Result<(i32, OwnedFd), i32> {
    let (mut pfd_raw, sz) = (-1 as c_int, core::mem::size_of::<CloneArgs>());
    let mut args = clone3_pidfd_args(&mut pfd_raw);
    // SAFETY: Minimal probe child calls `_exit(0)` immediately; parent receives `pidfd`.
    let rc = unsafe { syscall(SYS_CLONE3, &mut args as *mut CloneArgs, sz) };
    if rc == 0 {
        // SAFETY: Probe child terminates immediately via async-signal-safe `_exit(0)`.
        unsafe { _exit(0) }
    }
    ok_long(rc)?;
    Ok((rc as i32, own_fd(pfd_raw)?))
}

fn spawn_via_clone3_or_fallback(p: &ChildExecParams, fb: bool) -> Result<(i32, OwnedFd), i32> {
    let (mut pfd_raw, sz) = (-1 as c_int, core::mem::size_of::<CloneArgs>());
    let mut args = clone3_pidfd_args(&mut pfd_raw);
    // SAFETY: 88-byte `CloneArgs` (`stack == 0`) forks atomically with `CLONE_PIDFD`; child diverges.
    let rc = unsafe { syscall(SYS_CLONE3, &mut args as *mut CloneArgs, sz) };
    if rc == 0 {
        // SAFETY: Caller blocked all signals; `p` pointers remain valid in copy-on-write child image.
        unsafe { child_pre_exec(p) }
    }
    if rc > 0 {
        return Ok((rc as i32, own_fd(pfd_raw)?));
    }
    let err = errno_now();
    if err != ENOSYS || !fb {
        return Err(err);
    }
    let (gate_r, gate_w) = pipe2_cloexec()?;
    let (gr, gw) = (gate_r.as_raw_fd(), gate_w.as_raw_fd());
    // SAFETY: Opt-in ENOSYS fallback `fork`; child awaits 1-byte gate token and `_exit(126)` on EOF.
    let fpid = ok_long(unsafe { fork() } as c_long)? as i32;
    if fpid == 0 {
        // SAFETY: Signals are blocked; strictly async-signal-safe `close`/`read`/`_exit` before `child_pre_exec`.
        unsafe {
            let _ = close(gw);
            let mut tok = 0u8;
            loop {
                let n = read(gr, (&mut tok as *mut u8).cast(), 1);
                if n == 1 {
                    let _ = close(gr);
                    child_pre_exec(p)
                }
                if n == 0 || child_errno() != EINTR {
                    _exit(126)
                }
            }
        }
    }
    drop(gate_r);
    let res = (|| -> Result<OwnedFd, i32> {
        let pidfd = pidfd_open_raw(fpid)?;
        let tok = [1u8];
        // SAFETY: Writes 1-byte go-token to `gate_w` only after `pidfd` is valid.
        while unsafe { write(gw, tok.as_ptr().cast(), 1) } != 1 {
            let e = errno_now();
            if e != EINTR {
                return Err(e);
            }
        }
        Ok(pidfd)
    })();
    match res {
        Ok(pidfd) => Ok((fpid, pidfd)),
        Err(e) => {
            drop(gate_w);
            // SAFETY: Reaps fallback child `fpid` after closing gate pipe so it exits 126 with no zombie.
            while unsafe { waitpid(fpid, null_mut(), 0) } < 0 && errno_now() == EINTR {}
            Err(e)
        }
    }
}

pub(crate) fn spawn_jailed_with_signalfd(
    p: &ChildExecParams,
    allow_enosys_fallback: bool,
) -> Result<(i32, OwnedFd, OwnedFd, SignalMaskGuard), i32> {
    let mut sm = SigSet::empty();
    for sig in [SIGINT, SIGTERM, SIGHUP] {
        sm.add(sig);
    }
    // SAFETY: `sm` is a valid 128-byte `SigSet`; creates non-blocking CLOEXEC `signalfd`.
    let sfd = own_fd(unsafe { signalfd(-1, &sm, SFD_NONBLOCK | SFD_CLOEXEC) })?;
    let (all, mut orig) = (SigSet::full(), SigSet::empty());
    // SAFETY: Blocks all signals across `clone3` and saves the prior thread mask into `orig`.
    let rc = unsafe { pthread_sigmask(SIG_SETMASK, &all, &mut orig) };
    if rc != 0 {
        return Err(rc);
    }
    let guard = SignalMaskGuard { orig };
    let supervise_mask = orig.union_with(sm);
    let spawned = spawn_via_clone3_or_fallback(p, allow_enosys_fallback);
    // SAFETY: Keeps SIGINT/SIGTERM/SIGHUP blocked for signalfd while restoring other signals.
    let _ = unsafe { pthread_sigmask(SIG_SETMASK, &supervise_mask, null_mut()) };
    let (pid, pidfd) = spawned?;
    Ok((pid, pidfd, sfd, guard))
}

pub(crate) fn get_uid_euid_pid() -> (u32, u32, i32) {
    // SAFETY: Standard POSIX getters take no pointers and cannot fail.
    unsafe { (getuid(), geteuid(), getpid()) }
}

pub(crate) fn prctl_get_no_new_privs() -> Result<i32, i32> {
    let z = 0 as c_ulong;
    // SAFETY: Variadic `prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0)` queries thread state with zero pointers.
    ok_long(unsafe { prctl(PR_GET_NO_NEW_PRIVS, z, z, z, z) } as c_long).map(|v| v as i32)
}

pub(crate) fn statfs_magic(path: &CStr) -> Result<i64, i32> {
    let mut buf = StatFsBuf::default();
    // SAFETY: `path` is NUL-terminated; `buf` is a 256-byte zeroed `StatFsBuf`.
    ok_long(unsafe { statfs(path.as_ptr(), &mut buf) } as c_long).map(|_| buf.f_type)
}
