#![forbid(unsafe_code)]

#[cfg(not(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
compile_error!("landlock-pidfd-box live Linux runner supports only Linux x86_64 and aarch64");

use core::mem::{align_of, offset_of, size_of};

// Unified Linux syscall numbers identical on x86_64 and aarch64.
pub const SYS_PIDFD_SEND_SIGNAL: i64 = 424;
pub const SYS_PIDFD_OPEN: i64 = 434;
pub const SYS_CLONE3: i64 = 435;
pub const SYS_CLOSE_RANGE: i64 = 436;
pub const SYS_LANDLOCK_CREATE_RULESET: i64 = 444;
pub const SYS_LANDLOCK_ADD_RULE: i64 = 445;
pub const SYS_LANDLOCK_RESTRICT_SELF: i64 = 446;

// Architecture-specific Linux waitid syscall number (5-arg waitid with rusage).
#[cfg(target_arch = "x86_64")]
pub const SYS_WAITID: i64 = 247;
#[cfg(target_arch = "aarch64")]
pub const SYS_WAITID: i64 = 95;

// Landlock UAPI constants.
pub const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1;
pub const LANDLOCK_CREATE_RULESET_ERRATA: u32 = 2;
pub const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;
pub const LANDLOCK_RULE_NET_PORT: u32 = 2;

// prctl, clone3, pidfd, waitid, close_range constants.
pub const PR_SET_NO_NEW_PRIVS: i32 = 38;
pub const PR_GET_NO_NEW_PRIVS: i32 = 39;
pub const CLONE_PIDFD: u64 = 0x1000;
pub const PIDFD_SIGNAL_PROCESS_GROUP: u32 = 4;
pub const P_PIDFD: u32 = 3;
pub const WEXITED: i32 = 4;
pub const CLD_EXITED: i32 = 1;
pub const CLD_KILLED: i32 = 2;
pub const CLD_DUMPED: i32 = 3;
pub const CLOSE_RANGE_CLOEXEC: u32 = 4;

// Errno values.
pub const EPERM: i32 = 1;
pub const ESRCH: i32 = 3;
pub const EINTR: i32 = 4;
pub const EBADF: i32 = 9;
pub const ECHILD: i32 = 10;
pub const EAGAIN: i32 = 11;
pub const EACCES: i32 = 13;
pub const ENOTDIR: i32 = 20;
pub const EINVAL: i32 = 22;
pub const ENOSYS: i32 = 38;
pub const ELOOP: i32 = 40;
pub const EOPNOTSUPP: i32 = 95;

// Signals and sigaction/sigprocmask/signalfd constants.
pub const SIGHUP: i32 = 1;
pub const SIGINT: i32 = 2;
pub const SIGKILL: i32 = 9;
pub const SIGPIPE: i32 = 13;
pub const SIGTERM: i32 = 15;
pub const SIGCHLD: i32 = 17;
pub const SIGSTOP: i32 = 19;
pub const SIGXCPU: i32 = 24;
pub const SIG_DFL: usize = 0;
pub const SIG_IGN: usize = 1;
pub const SA_NOCLDWAIT: i32 = 0x2;
pub const SIG_SETMASK: i32 = 2;
pub const SFD_NONBLOCK: i32 = 0x800;
pub const SFD_CLOEXEC: i32 = 0x80000;

// fcntl / openat / poll / rlimit / statfs constants.
pub const AT_FDCWD: i32 = -100;
pub const O_RDONLY: i32 = 0;
pub const O_NONBLOCK: i32 = 0x800;
pub const O_CLOEXEC: i32 = 0x80000;
pub const O_PATH: i32 = 0x200000;

#[cfg(target_arch = "x86_64")]
pub const O_DIRECTORY: i32 = 0x10000;
#[cfg(target_arch = "x86_64")]
pub const O_NOFOLLOW: i32 = 0x20000;

#[cfg(target_arch = "aarch64")]
pub const O_DIRECTORY: i32 = 0x4000;
#[cfg(target_arch = "aarch64")]
pub const O_NOFOLLOW: i32 = 0x8000;

pub const F_GETFL: i32 = 3;
pub const F_SETFL: i32 = 4;
pub const F_DUPFD_CLOEXEC: i32 = 1030;

pub const POLLIN: i16 = 0x0001;
pub const POLLERR: i16 = 0x0008;
pub const POLLHUP: i16 = 0x0010;

pub const RLIMIT_CPU: i32 = 0;
pub const RLIMIT_FSIZE: i32 = 1;
pub const RLIMIT_CORE: i32 = 4;
pub const RLIMIT_NOFILE: i32 = 7;
pub const RLIMIT_AS: i32 = 9;

pub const EXT4_SUPER_MAGIC: i64 = 0xEF53;
pub const OVERLAYFS_SUPER_MAGIC: i64 = 0x794C_7630;
pub const NFS_SUPER_MAGIC: i64 = 0x6969;
pub const FUSE_SUPER_MAGIC: i64 = 0x6573_5546;

pub const S_IFMT: u32 = 0o170000;
pub const S_IFCHR: u32 = 0o020000;
pub const S_IFDIR: u32 = 0o040000;
pub const S_IFREG: u32 = 0o100000;
pub const S_IFLNK: u32 = 0o120000;

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LandlockRulesetAttr {
    pub handled_access_fs: u64,
    pub handled_access_net: u64,
    pub scoped: u64,
}

#[repr(C, packed)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LandlockPathBeneathAttr {
    pub allowed_access: u64,
    pub parent_fd: i32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LandlockNetPortAttr {
    pub allowed_access: u64,
    pub port: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CloneArgs {
    pub flags: u64,
    pub pidfd: u64,
    pub child_tid: u64,
    pub parent_tid: u64,
    pub exit_signal: u64,
    pub stack: u64,
    pub stack_size: u64,
    pub tls: u64,
    pub set_tid: u64,
    pub set_tid_size: u64,
    pub cgroup: u64,
}

#[repr(C, align(8))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SigInfo {
    pub si_signo: i32,
    pub si_errno: i32,
    pub si_code: i32,
    pub _pad0: i32,
    pub si_pid: i32,
    pub si_uid: u32,
    pub si_status: i32,
    pub _pad_tail: [u8; 100],
}

impl Default for SigInfo {
    fn default() -> Self {
        Self {
            si_signo: 0,
            si_errno: 0,
            si_code: 0,
            _pad0: 0,
            si_pid: 0,
            si_uid: 0,
            si_status: 0,
            _pad_tail: [0u8; 100],
        }
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PollFd {
    pub fd: i32,
    pub events: i16,
    pub revents: i16,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RLimit64 {
    pub rlim_cur: u64,
    pub rlim_max: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SigSet {
    pub val: [u64; 16],
}

impl SigSet {
    pub fn empty() -> Self {
        Self::default()
    }

    pub fn full() -> Self {
        Self {
            val: [u64::MAX; 16],
        }
    }

    pub fn add(&mut self, sig: i32) {
        if sig > 0 && sig <= 64 {
            let bit = (sig - 1) as u32;
            self.val[0] |= 1u64 << bit;
        }
    }

    pub fn union_with(self, other: Self) -> Self {
        let mut out = self;
        for i in 0..16 {
            out.val[i] |= other.val[i];
        }
        out
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SigAction {
    pub sa_handler: usize,
    pub sa_mask: SigSet,
    pub sa_flags: i32,
    pub _pad: i32,
    pub sa_restorer: usize,
}

impl Default for SigAction {
    fn default() -> Self {
        Self {
            sa_handler: SIG_DFL,
            sa_mask: SigSet::empty(),
            sa_flags: 0,
            _pad: 0,
            sa_restorer: 0,
        }
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TimeVal {
    pub tv_sec: i64,
    pub tv_usec: i64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RUsage {
    pub ru_utime: TimeVal,
    pub ru_stime: TimeVal,
    pub ru_maxrss: i64,
    pub ru_ixrss: i64,
    pub ru_idrss: i64,
    pub ru_isrss: i64,
    pub ru_minflt: i64,
    pub ru_majflt: i64,
    pub ru_nswap: i64,
    pub ru_inblock: i64,
    pub ru_oublock: i64,
    pub ru_msgsnd: i64,
    pub ru_msgrcv: i64,
    pub ru_nsignals: i64,
    pub ru_nvcsw: i64,
    pub ru_nivcsw: i64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct StatFsBuf {
    pub f_type: i64,
    pub _rest: [u64; 31],
}

/// Linux `major(st_rdev)` matching `<sys/sysmacros.h>`.
pub const fn dev_major(rdev: u64) -> u32 {
    (((rdev >> 8) & 0xfff) | ((rdev >> 32) & !0xfff)) as u32
}

/// Linux `minor(st_rdev)` matching `<sys/sysmacros.h>`.
pub const fn dev_minor(rdev: u64) -> u32 {
    ((rdev & 0xff) | ((rdev >> 12) & !0xff)) as u32
}

/// Parent-prepared parameters passed into the async-signal-safe post-`clone3` child sequence.
pub(crate) struct ChildExecParams {
    pub ruleset_fd: i32,
    pub cwd_fd: i32,
    pub stdin_fd: i32,
    pub stdout_w: i32,
    pub stderr_w: i32,
    pub err_w: i32,
    pub isolate_pgid: bool,
    pub disable_core_dumps: bool,
    pub rlimit_fsize: u64,
    pub rlimit_cpu: u64,
    pub rlimit_as: u64,
    pub rlimit_nofile: u64,
    pub exec_path: *const std::ffi::c_char,
    pub argv_ptrs: *const *const std::ffi::c_char,
    pub envp_ptrs: *const *const std::ffi::c_char,
    pub omit_no_new_privs: bool,
    pub omit_close_range: bool,
}

// Compile-time UAPI binary layout assertions.
const _: () = {
    assert!(size_of::<LandlockRulesetAttr>() == 24);
    assert!(align_of::<LandlockRulesetAttr>() == 8);
    assert!(offset_of!(LandlockRulesetAttr, handled_access_fs) == 0);
    assert!(offset_of!(LandlockRulesetAttr, handled_access_net) == 8);
    assert!(offset_of!(LandlockRulesetAttr, scoped) == 16);

    assert!(size_of::<LandlockPathBeneathAttr>() == 12);
    assert!(align_of::<LandlockPathBeneathAttr>() == 1);
    assert!(offset_of!(LandlockPathBeneathAttr, allowed_access) == 0);
    assert!(offset_of!(LandlockPathBeneathAttr, parent_fd) == 8);

    assert!(size_of::<LandlockNetPortAttr>() == 16);
    assert!(align_of::<LandlockNetPortAttr>() == 8);
    assert!(offset_of!(LandlockNetPortAttr, allowed_access) == 0);
    assert!(offset_of!(LandlockNetPortAttr, port) == 8);

    assert!(size_of::<CloneArgs>() == 88);
    assert!(align_of::<CloneArgs>() == 8);

    assert!(size_of::<SigInfo>() == 128);
    assert!(align_of::<SigInfo>() == 8);
    assert!(offset_of!(SigInfo, si_signo) == 0);
    assert!(offset_of!(SigInfo, si_errno) == 4);
    assert!(offset_of!(SigInfo, si_code) == 8);
    assert!(offset_of!(SigInfo, si_pid) == 16);
    assert!(offset_of!(SigInfo, si_uid) == 20);
    assert!(offset_of!(SigInfo, si_status) == 24);

    assert!(size_of::<PollFd>() == 8);
    assert!(align_of::<PollFd>() == 4);

    assert!(size_of::<RLimit64>() == 16);
    assert!(size_of::<SigSet>() == 128);
    assert!(size_of::<SigAction>() == 152);
    assert!(offset_of!(SigAction, sa_handler) == 0);
    assert!(offset_of!(SigAction, sa_mask) == 8);
    assert!(offset_of!(SigAction, sa_flags) == 136);

    assert!(size_of::<TimeVal>() == 16);
    assert!(align_of::<TimeVal>() == 8);
    assert!(offset_of!(TimeVal, tv_sec) == 0);
    assert!(offset_of!(TimeVal, tv_usec) == 8);

    assert!(size_of::<RUsage>() == 144);
    assert!(align_of::<RUsage>() == 8);
    assert!(offset_of!(RUsage, ru_utime) == 0);
    assert!(offset_of!(RUsage, ru_stime) == 16);
    assert!(offset_of!(RUsage, ru_maxrss) == 32);
    assert!(offset_of!(RUsage, ru_minflt) == 64);
    assert!(offset_of!(RUsage, ru_majflt) == 72);
    assert!(offset_of!(RUsage, ru_inblock) == 88);
    assert!(offset_of!(RUsage, ru_oublock) == 96);
    assert!(offset_of!(RUsage, ru_nvcsw) == 128);
    assert!(offset_of!(RUsage, ru_nivcsw) == 136);
};
