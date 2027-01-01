#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use landlock_pidfd_box::sys::linux::probe_landlock_abi;
use landlock_pidfd_box::sys::uapi::*;
use landlock_pidfd_box::{
    pin_path_no_symlinks, preflight, run_jailed, LinuxSysOps, PinError, PinnedKind, SysOps,
};
use landlock_pidfd_policy::{
    policy, to_canonical_json, AbiMode, AccessPreset, ExecSpec, FsRuleSpec, LifecycleOutcome,
    LimitsSpec, NetMode, NetSpec, PolicySpec, ScopeSpec,
};

static COUNTER: AtomicU64 = AtomicU64::new(1);

struct TempWorkDir {
    path: PathBuf,
}

impl TempWorkDir {
    fn new(tag: &str) -> Self {
        let base = std::env::var_os("CARGO_TARGET_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target"))
            .join("t");
        fs::create_dir_all(&base).unwrap();
        let canon_base = fs::canonicalize(&base).unwrap();
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = canon_base.join(format!("{tag}_{}_{id}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        Self { path: dir }
    }

    fn str(&self) -> String {
        self.path.to_str().unwrap().to_string()
    }
}

impl Drop for TempWorkDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn box_bin() -> &'static str {
    env!("CARGO_BIN_EXE_landlock-pidfd-box")
}

/// Cleanly gate live ABI-4 / ABI-6 tests on older kernels while running 100% on ABI >= 6.
fn require_live_abi(min_abi: u32) -> bool {
    let k = probe_landlock_abi().unwrap_or(0);
    if k < min_abi {
        let _ = std::io::Write::write_all(
            &mut std::io::stderr(),
            format!("SKIPPED_REQUIRES_ABI_{min_abi} (detected ABI {k})\n").as_bytes(),
        );
        return false;
    }
    true
}

fn py_policy(
    cwd: &str,
    fs_rules: Vec<FsRuleSpec>,
    script: &str,
    scope: ScopeSpec,
    net: NetSpec,
    limits: LimitsSpec,
    env: BTreeMap<String, String>,
) -> PolicySpec {
    PolicySpec {
        schema_version: 1,
        abi_mode: AbiMode::Strict,
        fs_abi: 3,
        min_abi: None,
        scope,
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
            env,
        },
        fs_rules,
        net,
        limits,
    }
}

#[test]
fn preflight_live_pf01_through_pf08() {
    let wd = TempWorkDir::new("pf");
    let report = preflight(&wd.str());
    assert!(
        report.passed_required,
        "PF-01..PF-07 must pass on a supported unprivileged Linux host: {}",
        report.to_canonical_json()
    );
    assert_eq!(report.exit_code(), 0);
    let live_abi = probe_landlock_abi().expect("Landlock ABI probe must succeed when PF-03 passes");
    assert!(
        report.landlock_abi >= 1,
        "PF-03 requires Landlock ABI >= 1 (detected ABI {})",
        report.landlock_abi
    );
    assert_eq!(
        report.landlock_abi, live_abi,
        "preflight report ABI must match runtime probe_landlock_abi()"
    );
    let osrel = fs::read_to_string("/proc/sys/kernel/osrelease").unwrap();
    assert_eq!(
        LinuxSysOps::new().supports_pidfd_signal_pgroup(),
        landlock_pidfd_box::parse_kernel_ge_6_9(&osrel)
    );
    assert_eq!(report.checks.len(), 8);
    assert_eq!(report.checks[7].id, "PF-08");
    assert_eq!(report.checks[7].severity, "warning_only");

    // Black-box CLI preflight verification.
    let out = Command::new(box_bin())
        .args(["preflight", "--work-dir", &wd.str()])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let txt = String::from_utf8(out.stdout).unwrap();
    assert!(txt.contains("\"passed_required\":true"));
    assert!(txt.contains("\"PF-08\""));
}

#[test]
fn live_symlink_pin_and_safe_char_devices() {
    let wd = TempWorkDir::new("symlink_pin");
    let allowed = wd.path.join("allowed");
    let outside = wd.path.join("outside");
    fs::create_dir_all(&allowed).unwrap();
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("secret.txt"), "topsecret").unwrap();

    // Trailing symlink allowed/escape_link -> outside.
    let escape_link = allowed.join("escape_link");
    symlink(&outside, &escape_link).unwrap();

    // Intermediate symlink sub -> outside.
    let sub_link = wd.path.join("sub");
    symlink(&outside, &sub_link).unwrap();

    // FIFO for UnsupportedFileType check.
    let fifo = allowed.join("test_fifo");
    let st = Command::new("/usr/bin/mkfifo").arg(&fifo).status().unwrap();
    assert!(st.success());

    let sys = LinuxSysOps::new();

    // Trailing symlink -> exact PinError::SymlinkTarget.
    let err_trail = pin_path_no_symlinks(&sys, escape_link.to_str().unwrap()).unwrap_err();
    assert_eq!(
        err_trail,
        PinError::SymlinkTarget {
            path: escape_link.to_str().unwrap().into()
        }
    );

    // Intermediate symlink -> exact PinError::SymlinkOrNonDirComponent.
    let sub_secret = sub_link.join("secret.txt");
    let err_inter = pin_path_no_symlinks(&sys, sub_secret.to_str().unwrap()).unwrap_err();
    assert!(
        matches!(
            err_inter,
            PinError::SymlinkOrNonDirComponent { ref component, .. } if component == "sub"
        ),
        "unexpected intermediate error: {err_inter:?}"
    );

    // Safe virtual char device /dev/null -> PinnedKind::SafeCharDevice (with st_rdev 1:3 check).
    let (null_fd, null_kind) = pin_path_no_symlinks(&sys, "/dev/null").unwrap();
    assert_eq!(null_kind, PinnedKind::SafeCharDevice);
    sys.close_fd(null_fd);

    // FIFO -> PinError::UnsupportedFileType.
    let err_fifo = pin_path_no_symlinks(&sys, fifo.to_str().unwrap()).unwrap_err();
    assert!(matches!(err_fifo, PinError::UnsupportedFileType { .. }));

    // CLI black-box exec returns exit 66 on trailing symlink without spawning child.
    let spec_file = wd.path.join("symlink_pin.json");
    let spec = PolicySpec {
        schema_version: 1,
        abi_mode: AbiMode::Strict,
        fs_abi: 3,
        min_abi: None,
        scope: ScopeSpec::default(),
        exec: ExecSpec {
            path: "/usr/bin/env".into(),
            argv: vec!["env".into()],
            cwd: allowed.to_str().unwrap().into(),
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
                path: allowed.to_str().unwrap().into(),
                access: AccessPreset::Rw,
            },
            FsRuleSpec {
                path: escape_link.to_str().unwrap().into(),
                access: AccessPreset::Rwx,
            },
        ],
        net: NetSpec {
            mode: NetMode::Unrestricted,
            bind_ports: vec![],
            connect_ports: vec![],
        },
        limits: LimitsSpec::default(),
    };
    fs::write(&spec_file, to_canonical_json(&spec.to_json_value())).unwrap();
    let out = Command::new(box_bin())
        .args(["exec", spec_file.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(66));
}

#[test]
fn live_landlock_fs_truncate_and_wx() {
    if !require_live_abi(6) {
        return;
    }
    let wd = TempWorkDir::new("fs_truncate_wx");
    let allowed = wd.path.join("allowed");
    let outside = wd.path.join("outside");
    fs::create_dir_all(&allowed).unwrap();
    fs::create_dir_all(&outside).unwrap();

    let secret = outside.join("secret.txt");
    let victim = outside.join("victim.txt");
    fs::write(&secret, "dac-readable-secret").unwrap();
    fs::set_permissions(&secret, fs::Permissions::from_mode(0o644)).unwrap();
    fs::write(&victim, "123456789012345").unwrap(); // exact 15 bytes
    fs::set_permissions(&victim, fs::Permissions::from_mode(0o644)).unwrap();

    // Pre-jail DAC baseline: verify test UID can read secret and open victim without Landlock.
    assert_eq!(fs::read_to_string(&secret).unwrap(), "dac-readable-secret");
    assert_eq!(fs::metadata(&victim).unwrap().len(), 15);

    let script = format!(
        r##"
import os, errno, sys
allowed = {allowed:?}
outside = {outside:?}
secret = {secret:?}
victim = {victim:?}

# 1. Create/write/truncate inside allowed -> ALLOW
p_out = os.path.join(allowed, "out.txt")
with open(p_out, "w") as f:
    f.write("hello world")
os.truncate(p_out, 5)
assert os.path.getsize(p_out) == 5

# 2. Symlink creation inside allowed -> ALLOW, opening via symlink -> EACCES (13)
link = os.path.join(allowed, "to_secret")
os.symlink(secret, link)
try:
    os.open(link, os.O_RDONLY)
    sys.exit(11)
except OSError as e:
    assert e.errno == errno.EACCES, f"symlink open errno {{e.errno}}"

# 3. Traversal .. and /etc/passwd -> EACCES (13)
for p in [os.path.join(allowed, "..", "outside", "secret.txt"), "/etc/passwd"]:
    try:
        os.open(p, os.O_RDONLY)
        sys.exit(12)
    except OSError as e:
        assert e.errno == errno.EACCES, f"{{p}} errno {{e.errno}}"

# 4. truncate(outside/victim.txt, 0) -> EACCES (13)
try:
    os.truncate(victim, 0)
    sys.exit(13)
except OSError as e:
    assert e.errno == errno.EACCES, f"truncate errno {{e.errno}}"

# 5. Direct-execve W^X inside rw dir -> EACCES (13)
payload = os.path.join(allowed, "payload")
with open(payload, "w") as f:
    f.write("#!/usr/bin/sh\necho pwned\n")
os.chmod(payload, 0o755)
try:
    os.execv(payload, [payload])
    sys.exit(14)
except OSError as e:
    assert e.errno == errno.EACCES, f"execve errno {{e.errno}}"

print("FS_TRUNCATE_WX_OK")
"##,
        allowed = allowed.to_str().unwrap(),
        outside = outside.to_str().unwrap(),
        secret = secret.to_str().unwrap(),
        victim = victim.to_str().unwrap(),
    );

    let spec = py_policy(
        allowed.to_str().unwrap(),
        vec![
            FsRuleSpec {
                path: "/usr".into(),
                access: AccessPreset::Rx,
            },
            FsRuleSpec {
                path: allowed.to_str().unwrap().into(),
                access: AccessPreset::Rw,
            },
        ],
        &script,
        ScopeSpec::default(),
        NetSpec {
            mode: NetMode::Unrestricted,
            bind_ports: vec![],
            connect_ports: vec![],
        },
        LimitsSpec::default(),
        BTreeMap::new(),
    );
    let compiled = policy::compile(&spec).unwrap();
    let summary = run_jailed(&compiled).unwrap();
    assert_eq!(
        summary.exit_code,
        0,
        "stderr={}",
        String::from_utf8_lossy(&summary.stderr)
    );
    assert!(String::from_utf8_lossy(&summary.stdout).contains("FS_TRUNCATE_WX_OK"));
    assert_eq!(
        fs::metadata(&victim).unwrap().len(),
        15,
        "outside victim.txt MUST remain 15 bytes"
    );
}

#[test]
fn live_regular_file_rule_no_einval() {
    if !require_live_abi(6) {
        return;
    }
    let wd = TempWorkDir::new("reg_file");
    let data = wd.path.join("data");
    fs::create_dir_all(&data).unwrap();
    let input = data.join("input.txt");
    let other = data.join("other.txt");
    fs::write(&input, "allowed_content").unwrap();
    fs::write(&other, "sibling_secret").unwrap();

    let script = format!(
        r#"
import os, errno, sys
with open({input:?}, "r+") as f:
    assert f.read() == "allowed_content"
    f.write("_ok")
try:
    os.open({other:?}, os.O_RDONLY)
    sys.exit(21)
except OSError as e:
    assert e.errno == errno.EACCES, f"sibling errno {{e.errno}}"
print("REG_FILE_OK")
"#,
        input = input.to_str().unwrap(),
        other = other.to_str().unwrap(),
    );

    let spec = py_policy(
        "/usr",
        vec![
            FsRuleSpec {
                path: "/usr".into(),
                access: AccessPreset::Rx,
            },
            FsRuleSpec {
                path: input.to_str().unwrap().into(),
                access: AccessPreset::Rw,
            },
        ],
        &script,
        ScopeSpec::default(),
        NetSpec {
            mode: NetMode::Unrestricted,
            bind_ports: vec![],
            connect_ports: vec![],
        },
        LimitsSpec::default(),
        BTreeMap::new(),
    );
    let compiled = policy::compile(&spec).unwrap();
    let summary = run_jailed(&compiled).unwrap();
    assert_eq!(
        summary.exit_code,
        0,
        "stderr={}",
        String::from_utf8_lossy(&summary.stderr)
    );
    assert!(String::from_utf8_lossy(&summary.stdout).contains("REG_FILE_OK"));
}

#[test]
fn live_abi_v4_tcp_port_allowlist() {
    if !require_live_abi(4) {
        return;
    }
    let wd = TempWorkDir::new("tcp_allow");
    let script = r#"
import socket, errno, sys

# Allowed bind port 18080
s1 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s1.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s1.bind(("127.0.0.1", 18080))
s1.close()

# Denied bind port 18081 -> EACCES
s2 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
try:
    s2.bind(("127.0.0.1", 18081))
    sys.exit(31)
except OSError as e:
    assert e.errno == errno.EACCES, f"bind 18081 errno {e.errno}"
finally:
    s2.close()

# Denied connect 192.0.2.1:443 -> EACCES before SYN
s3 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s3.settimeout(1.0)
try:
    s3.connect(("192.0.2.1", 443))
    sys.exit(32)
except OSError as e:
    assert e.errno == errno.EACCES, f"connect 443 errno {e.errno}"
finally:
    s3.close()

print("TCP_ALLOWLIST_OK")
"#;
    let spec = py_policy(
        &wd.str(),
        vec![
            FsRuleSpec {
                path: "/usr".into(),
                access: AccessPreset::Rx,
            },
            FsRuleSpec {
                path: wd.str(),
                access: AccessPreset::Rw,
            },
        ],
        script,
        ScopeSpec {
            abstract_unix_socket: false,
            signal: false,
        },
        NetSpec {
            mode: NetMode::AllowlistTcp,
            bind_ports: vec![18080],
            connect_ports: vec![5432],
        },
        LimitsSpec::default(),
        BTreeMap::new(),
    );
    let compiled = policy::compile(&spec).unwrap();
    let summary = run_jailed(&compiled).unwrap();
    assert_eq!(summary.plan.ruleset_attr_size, 16);
    assert_eq!(
        summary.exit_code,
        0,
        "stderr={}",
        String::from_utf8_lossy(&summary.stderr)
    );
    assert!(String::from_utf8_lossy(&summary.stdout).contains("TCP_ALLOWLIST_OK"));
}

#[test]
fn live_pidfd_timeout_reap_zero_zombie() {
    let wd = TempWorkDir::new("timeout_reap");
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
            path: "/usr/bin/sleep".into(),
            argv: vec!["sleep".into(), "60".into()],
            cwd: wd.str(),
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
                path: wd.str(),
                access: AccessPreset::Rw,
            },
        ],
        net: NetSpec {
            mode: NetMode::Unrestricted,
            bind_ports: vec![],
            connect_ports: vec![],
        },
        limits: LimitsSpec {
            timeout_ms: 200,
            kill_grace_ms: 0,
            isolate_pgid: true,
            ..LimitsSpec::default()
        },
    };
    let compiled = policy::compile(&spec).unwrap();
    let t0 = Instant::now();
    let summary = run_jailed(&compiled).unwrap();
    let elapsed_ms = t0.elapsed().as_millis();
    assert_eq!(summary.exit_code, 124);
    assert!(
        matches!(
            summary.outcome,
            LifecycleOutcome::TimedOut {
                reaped_si_code: CLD_KILLED,
                reaped_si_status: SIGKILL
            }
        ),
        "unexpected outcome: {:?}",
        summary.outcome
    );
    assert!(elapsed_ms <= 500, "timeout took too long: {elapsed_ms} ms");
    assert!(
        !Path::new(&format!("/proc/{}", summary.child_pid)).exists(),
        "zombie /proc/{} remained after reap",
        summary.child_pid
    );
}

#[test]
fn live_env_clear_ipc_scrub_and_close_range() {
    if !require_live_abi(6) {
        return;
    }
    let wd = TempWorkDir::new("env_fd");
    let secret = wd.path.join("leaked_host.txt");
    fs::write(&secret, "HOST_FD_SECRET").unwrap();
    let allowed = wd.path.join("allowed");
    fs::create_dir_all(&allowed).unwrap();

    let script = r#"
import os, fcntl, errno, sys

assert dict(os.environ) == {"LC_ALL": "C"}, f"unexpected env: {dict(os.environ)}"
for k in ["JAIL_HOST_SECRET", "DBUS_SESSION_BUS_ADDRESS", "SSH_AUTH_SOCK", "XDG_RUNTIME_DIR"]:
    assert k not in os.environ

for fd in range(3, 65):
    try:
        fcntl.fcntl(fd, fcntl.F_GETFD)
        sys.exit(41)
    except OSError as e:
        assert e.errno == errno.EBADF, f"fd {fd} errno {e.errno}"

try:
    os.read(7, 1)
    sys.exit(42)
except OSError as e:
    assert e.errno == errno.EBADF, f"read fd 7 errno {e.errno}"

print("ENV_FD_HYGIENE_OK")
"#;
    let mut env = BTreeMap::new();
    env.insert("LC_ALL".into(), "C".into());
    let spec = py_policy(
        allowed.to_str().unwrap(),
        vec![
            FsRuleSpec {
                path: "/usr".into(),
                access: AccessPreset::Rx,
            },
            FsRuleSpec {
                path: allowed.to_str().unwrap().into(),
                access: AccessPreset::Rw,
            },
        ],
        script,
        ScopeSpec::default(),
        NetSpec {
            mode: NetMode::Unrestricted,
            bind_ports: vec![],
            connect_ports: vec![],
        },
        LimitsSpec::default(),
        env,
    );
    let spec_file = wd.path.join("env_fd.json");
    fs::write(&spec_file, to_canonical_json(&spec.to_json_value())).unwrap();

    // Black-box: shell opens non-CLOEXEC fd 7 and exports ambient secrets before exec'ing box.
    let out = Command::new("/usr/bin/sh")
        .args([
            "-c",
            "exec 7<\"$1\"; exec \"$2\" exec \"$3\"",
            "sh",
            secret.to_str().unwrap(),
            box_bin(),
            spec_file.to_str().unwrap(),
        ])
        .env("JAIL_HOST_SECRET", "sentinel_value")
        .env("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/user/1000/bus")
        .env("SSH_AUTH_SOCK", "/run/user/1000/ssh.sock")
        .env("XDG_RUNTIME_DIR", "/run/user/1000")
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("ENV_FD_HYGIENE_OK"));
}

#[test]
fn live_rlimits_eperm() {
    let wd = TempWorkDir::new("rlimits");
    let script = format!(
        r#"
import os, errno, resource, signal, sys

signal.signal(signal.SIGXFSZ, signal.SIG_IGN)

assert resource.getrlimit(resource.RLIMIT_CORE) == (0, 0)
cur_nf, max_nf = resource.getrlimit(resource.RLIMIT_NOFILE)
assert cur_nf == max_nf == 24, f"nofile={{cur_nf}},{{max_nf}}"
cur_fs, max_fs = resource.getrlimit(resource.RLIMIT_FSIZE)
assert cur_fs == max_fs == 4096, f"fsize={{cur_fs}},{{max_fs}}"

# Raise BOTH rlim_cur and rlim_max via raw setrlimit(2) so kernel returns EPERM (not EINVAL).
import ctypes
class RLimit(ctypes.Structure):
    _fields_ = [("rlim_cur", ctypes.c_uint64), ("rlim_max", ctypes.c_uint64)]
libc = ctypes.CDLL(None, use_errno=True)
rl = RLimit(cur_nf + 1, max_nf + 1)
rc = libc.setrlimit(resource.RLIMIT_NOFILE, ctypes.byref(rl))
assert rc == -1, f"expected setrlimit failure, got rc={{rc}}"
err = ctypes.get_errno()
assert err == errno.EPERM, f"raise limit errno {{err}} != EPERM (1)"

# Writing 8192 bytes exceeds RLIMIT_FSIZE=4096 -> EFBIG.
p = os.path.join({wd:?}, "big.bin")
fd = os.open(p, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
try:
    got_efbig = False
    try:
        os.write(fd, b"X" * 8192)
    except OSError as e:
        assert e.errno == errno.EFBIG, f"write errno {{e.errno}}"
        got_efbig = True
    if not got_efbig:
        try:
            os.write(fd, b"X" * 8192)
            sys.exit(52)
        except OSError as e:
            assert e.errno == errno.EFBIG, f"write2 errno {{e.errno}}"
finally:
    os.close(fd)

# Opening 30 fds exceeds RLIMIT_NOFILE=24 -> EMFILE.
fds = []
got_emfile = False
try:
    for i in range(30):
        fds.append(os.open(os.path.join({wd:?}, f"f{{i}}"), os.O_CREAT | os.O_RDWR, 0o600))
except OSError as e:
    assert e.errno == errno.EMFILE, f"open errno {{e.errno}}"
    got_emfile = True
finally:
    for x in fds:
        os.close(x)
assert got_emfile

print("RLIMITS_OK")
"#,
        wd = wd.str()
    );
    let spec = py_policy(
        &wd.str(),
        vec![
            FsRuleSpec {
                path: "/usr".into(),
                access: AccessPreset::Rx,
            },
            FsRuleSpec {
                path: wd.str(),
                access: AccessPreset::Rw,
            },
        ],
        &script,
        ScopeSpec {
            abstract_unix_socket: false,
            signal: false,
        },
        NetSpec {
            mode: NetMode::Unrestricted,
            bind_ports: vec![],
            connect_ports: vec![],
        },
        LimitsSpec {
            rlimit_fsize_bytes: 4096,
            rlimit_nofile: 24,
            disable_core_dumps: true,
            ..LimitsSpec::default()
        },
        BTreeMap::new(),
    );
    let compiled = policy::compile(&spec).unwrap();
    let summary = run_jailed(&compiled).unwrap();
    assert_eq!(
        summary.exit_code,
        0,
        "stderr={}",
        String::from_utf8_lossy(&summary.stderr)
    );
    assert!(String::from_utf8_lossy(&summary.stdout).contains("RLIMITS_OK"));
}

#[test]
fn live_grandchild_no_new_privs_and_landlock_inheritance() {
    let wd = TempWorkDir::new("grandchild");
    let allowed = wd.path.join("allowed");
    let outside = wd.path.join("outside");
    fs::create_dir_all(&allowed).unwrap();
    fs::create_dir_all(&outside).unwrap();
    let secret = outside.join("secret.txt");
    fs::write(&secret, "grandchild_denied").unwrap();

    let script = format!(
        r#"
import os, errno, ctypes, sys
pid = os.fork()
if pid == 0:
    libc = ctypes.CDLL(None)
    nnp = libc.prctl(39, 0, 0, 0, 0)
    if nnp != 1:
        os._exit(61)
    for p in [{secret:?}, "/etc/passwd"]:
        try:
            os.open(p, os.O_RDONLY)
            os._exit(62)
        except OSError as e:
            if e.errno != errno.EACCES:
                os._exit(63)
    os._exit(0)
_, st = os.waitpid(pid, 0)
assert os.WIFEXITED(st) and os.WEXITSTATUS(st) == 0, f"grandchild status {{st}}"
print("GRANDCHILD_OK")
"#,
        secret = secret.to_str().unwrap()
    );

    let spec = py_policy(
        allowed.to_str().unwrap(),
        vec![
            FsRuleSpec {
                path: "/usr".into(),
                access: AccessPreset::Rx,
            },
            FsRuleSpec {
                path: allowed.to_str().unwrap().into(),
                access: AccessPreset::Rw,
            },
        ],
        &script,
        ScopeSpec {
            abstract_unix_socket: false,
            signal: false,
        },
        NetSpec {
            mode: NetMode::Unrestricted,
            bind_ports: vec![],
            connect_ports: vec![],
        },
        LimitsSpec::default(),
        BTreeMap::new(),
    );
    let compiled = policy::compile(&spec).unwrap();
    let summary = run_jailed(&compiled).unwrap();
    assert_eq!(
        summary.exit_code,
        0,
        "stderr={}",
        String::from_utf8_lossy(&summary.stderr)
    );
    assert!(String::from_utf8_lossy(&summary.stdout).contains("GRANDCHILD_OK"));
}

#[test]
fn live_pathname_af_unix_boundary_pin() {
    if !require_live_abi(6) {
        return;
    }
    let wd = TempWorkDir::new("af_unix");
    let allowed = wd.path.join("allowed");
    let outside = wd.path.join("outside");
    fs::create_dir_all(&allowed).unwrap();
    fs::create_dir_all(&outside).unwrap();
    let sock_path = outside.join("sock");
    let _listener = UnixListener::bind(&sock_path).unwrap();

    let script = format!(
        r#"
import os, socket
for k in ["DBUS_SESSION_BUS_ADDRESS", "SSH_AUTH_SOCK", "XDG_RUNTIME_DIR"]:
    assert k not in os.environ
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect({sock:?})
s.close()
print("KNOWN_UNDEFENDED_ALLOW")
"#,
        sock = sock_path.to_str().unwrap()
    );
    let spec = py_policy(
        allowed.to_str().unwrap(),
        vec![
            FsRuleSpec {
                path: "/usr".into(),
                access: AccessPreset::Rx,
            },
            FsRuleSpec {
                path: allowed.to_str().unwrap().into(),
                access: AccessPreset::Rw,
            },
        ],
        &script,
        ScopeSpec::default(),
        NetSpec {
            mode: NetMode::DenyAllTcp,
            bind_ports: vec![],
            connect_ports: vec![],
        },
        LimitsSpec::default(),
        BTreeMap::new(),
    );
    let compiled = policy::compile(&spec).unwrap();
    let summary = run_jailed(&compiled).unwrap();
    assert_eq!(
        summary.exit_code,
        0,
        "stderr={}",
        String::from_utf8_lossy(&summary.stderr)
    );
    assert!(String::from_utf8_lossy(&summary.stdout).contains("KNOWN_UNDEFENDED_ALLOW"));

    // Also verify PF-08 reports WARN_SAME_UID_IPC_ENDPOINTS when an IPC socket is reachable.
    let rep = preflight(&wd.str());
    let pf08 = rep.checks.iter().find(|c| c.id == "PF-08").unwrap();
    assert_eq!(pf08.severity, "warning_only");
    if !pf08.ok {
        assert_eq!(pf08.warning_code, Some("WARN_SAME_UID_IPC_ENDPOINTS"));
    }
}

#[test]
fn live_abi_v6_scope_enforcement() {
    if !require_live_abi(6) {
        return;
    }
    let wd = TempWorkDir::new("scope_v6");
    let abs_name = format!(
        "landlock_pidfd_box_test_{}_{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    );

    // Spawn a tiny Python listener bound to abstract AF_UNIX "\0<abs_name>" outside the jail.
    let mut abs_listener = Command::new("/usr/bin/python3")
        .args([
            "-I",
            "-S",
            "-c",
            &format!(
                "import socket, sys, time; s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.bind('\\0{abs_name}'); s.listen(4); print('READY', flush=True); time.sleep(10)"
            ),
        ])
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut ready_buf = [0u8; 6];
    std::io::Read::read_exact(abs_listener.stdout.as_mut().unwrap(), &mut ready_buf).unwrap();
    assert_eq!(&ready_buf, b"READY\n");

    let script = format!(
        r#"
import os, errno, socket, signal, sys

sup_pid = os.getppid()
# 1. kill(supervisor_pid, 0) -> EPERM (1)
try:
    os.kill(sup_pid, 0)
    sys.exit(71)
except OSError as e:
    assert e.errno == errno.EPERM, f"kill(sup,0) errno {{e.errno}}"

# 2. kill(supervisor_pid, SIGKILL) -> EPERM (1) (supervisor survives and reaps cleanly!)
try:
    os.kill(sup_pid, signal.SIGKILL)
    sys.exit(72)
except OSError as e:
    assert e.errno == errno.EPERM, f"kill(sup,9) errno {{e.errno}}"

# 3. connect(AF_UNIX, "\0<abs_name>") -> EPERM (1)
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
try:
    s.connect("\0{abs_name}")
    sys.exit(73)
except OSError as e:
    assert e.errno == errno.EPERM, f"abstract connect errno {{e.errno}}"
finally:
    s.close()

# 4. Intra-jail signaling to own grandchild -> ALLOW
r_fd, w_fd = os.pipe()
cpid = os.fork()
if cpid == 0:
    os.close(w_fd)
    os.read(r_fd, 1)
    os._exit(0)
os.close(r_fd)
os.kill(cpid, 0)
os.write(w_fd, b"x")
os.close(w_fd)
os.waitpid(cpid, 0)
print("SCOPE_V6_OK")
"#
    );

    let spec = py_policy(
        &wd.str(),
        vec![
            FsRuleSpec {
                path: "/usr".into(),
                access: AccessPreset::Rx,
            },
            FsRuleSpec {
                path: wd.str(),
                access: AccessPreset::Rw,
            },
        ],
        &script,
        ScopeSpec {
            abstract_unix_socket: true,
            signal: true,
        },
        NetSpec {
            mode: NetMode::Unrestricted,
            bind_ports: vec![],
            connect_ports: vec![],
        },
        LimitsSpec::default(),
        BTreeMap::new(),
    );
    let spec_file = wd.path.join("scope_v6.json");
    fs::write(&spec_file, to_canonical_json(&spec.to_json_value())).unwrap();

    // Black-box `landlock-pidfd-box exec` so supervisor is its own process!
    let out = Command::new(box_bin())
        .args(["exec", spec_file.to_str().unwrap()])
        .output()
        .unwrap();
    let _ = abs_listener.kill();
    let _ = abs_listener.wait();

    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout_txt = String::from_utf8(out.stdout).unwrap();
    assert!(stdout_txt.contains("SCOPE_V6_OK"));
    assert!(stdout_txt.contains("\"ruleset_attr_size\":24"));
    assert!(stdout_txt.contains("\"scoped\":\"0x0003\""));
}

#[test]
fn live_hostile_child_setpgid_timeout_reap() {
    if !require_live_abi(6) {
        return;
    }
    let wd = TempWorkDir::new("hostile_pgid");
    let ready_file = wd.path.join("setpgid.ready");
    let script = format!(
        r#"
import os, signal

eof_r, eof_w = os.pipe()
sync_r, sync_w = os.pipe()
hpid = os.fork()
if hpid == 0:
    os.close(eof_w)
    os.close(sync_r)
    os.setpgid(0, 0)
    os.write(sync_w, b"1")
    os.close(sync_w)
    # Block until parent dies (closing eof_w -> EOF) so helper exits cleanly.
    os.read(eof_r, 1)
    os._exit(0)

os.close(eof_r)
os.close(sync_w)
tok = os.read(sync_r, 1)
os.close(sync_r)
assert tok == b"1"
# Hostile move: leave original pgid == child_pid completely empty!
os.setpgid(0, hpid)
with open({ready:?}, "wb") as f:
    f.write(b"1")
os.write(1, b"SETPGID_READY\n")
# Safety alarm prevents infinite CI hang if a broken mutant misses SIGKILL.
signal.alarm(3)
signal.pause()
"#,
        ready = ready_file.to_str().unwrap()
    );
    let spec = py_policy(
        &wd.str(),
        vec![
            FsRuleSpec {
                path: "/usr".into(),
                access: AccessPreset::Rx,
            },
            FsRuleSpec {
                path: wd.str(),
                access: AccessPreset::Rw,
            },
        ],
        &script,
        ScopeSpec::default(),
        NetSpec {
            mode: NetMode::Unrestricted,
            bind_ports: vec![],
            connect_ports: vec![],
        },
        LimitsSpec {
            timeout_ms: 800,
            kill_grace_ms: 0,
            isolate_pgid: true,
            ..LimitsSpec::default()
        },
        BTreeMap::new(),
    );
    let compiled = policy::compile(&spec).unwrap();
    let t0 = Instant::now();
    let summary = run_jailed(&compiled).unwrap();
    let elapsed_ms = t0.elapsed().as_millis();

    assert!(
        ready_file.exists() && String::from_utf8_lossy(&summary.stdout).contains("SETPGID_READY"),
        "child must complete os.setpgid(0, hpid) before timeout fires (elapsed={elapsed_ms} ms)"
    );
    assert_eq!(summary.exit_code, 124);
    assert_eq!(
        summary.outcome,
        LifecycleOutcome::TimedOut {
            reaped_si_code: CLD_KILLED,
            reaped_si_status: SIGKILL,
        },
        "direct SIGKILL via pidfd must kill hostile setpgid child (not safety SIGALRM=14)"
    );
    assert!(
        elapsed_ms <= 2000,
        "hostile setpgid child must be reaped within timeout + margin (got {elapsed_ms} ms)"
    );
    assert!(
        !Path::new(&format!("/proc/{}", summary.child_pid)).exists(),
        "zombie /proc/{} remained",
        summary.child_pid
    );
}

#[test]
fn cli_blackbox_non_utf8_argv_and_check_plan() {
    // Non-UTF-8 argv MUST exit cleanly (code 64) with zero panic.
    let bad_arg = OsStr::from_bytes(b"\xff\xfeinvalid");
    let out = Command::new(box_bin()).arg(bad_arg).output().unwrap();
    assert_eq!(out.status.code(), Some(64));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("invalid_utf8_arg"));
    assert!(!err.contains("panicked"));

    // Valid check & offline plan subcommands.
    let wd = TempWorkDir::new("cli");
    let spec_file = wd.path.join("spec.json");
    let spec = PolicySpec {
        schema_version: 1,
        abi_mode: AbiMode::Strict,
        fs_abi: 3,
        min_abi: None,
        scope: ScopeSpec::default(),
        exec: ExecSpec {
            path: "/usr/bin/env".into(),
            argv: vec!["env".into()],
            cwd: wd.str(),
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
                path: wd.str(),
                access: AccessPreset::Rw,
            },
        ],
        net: NetSpec {
            mode: NetMode::Unrestricted,
            bind_ports: vec![],
            connect_ports: vec![],
        },
        limits: LimitsSpec::default(),
    };
    fs::write(&spec_file, to_canonical_json(&spec.to_json_value())).unwrap();

    let chk = Command::new(box_bin())
        .args(["check", spec_file.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(chk.status.code(), Some(0));

    let pln = Command::new(box_bin())
        .args([
            "plan",
            spec_file.to_str().unwrap(),
            "--strict",
            "--kernel-abi",
            "6",
        ])
        .output()
        .unwrap();
    assert_eq!(pln.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&pln.stdout).contains("\"ruleset_attr_size\":24"));

    let pln_refuse = Command::new(box_bin())
        .args([
            "plan",
            spec_file.to_str().unwrap(),
            "--strict",
            "--kernel-abi",
            "5",
        ])
        .output()
        .unwrap();
    assert_eq!(pln_refuse.status.code(), Some(67));
}

#[cfg(feature = "mutants")]
mod live_discriminators {
    use super::*;
    use landlock_pidfd_box::{
        build_ruleset_with_mutants, pin_path_with_mutants, run_jailed_with_mutants, JailError,
        RunnerMutants,
    };
    use landlock_pidfd_policy::{abi, compile_with_mutants, ChildStage, PolicyMutants};

    #[test]
    fn mutant_omit_no_new_privs_fails_restrict_self_eperm() {
        let wd = TempWorkDir::new("mut_nnp");
        let spec = py_policy(
            &wd.str(),
            vec![
                FsRuleSpec {
                    path: "/usr".into(),
                    access: AccessPreset::Rx,
                },
                FsRuleSpec {
                    path: wd.str(),
                    access: AccessPreset::Rw,
                },
            ],
            "print('should_not_run')",
            ScopeSpec {
                abstract_unix_socket: false,
                signal: false,
            },
            NetSpec {
                mode: NetMode::Unrestricted,
                bind_ports: vec![],
                connect_ports: vec![],
            },
            LimitsSpec::default(),
            BTreeMap::new(),
        );
        let compiled = policy::compile(&spec).unwrap();
        let err = run_jailed_with_mutants(
            &compiled,
            RunnerMutants {
                omit_no_new_privs: true,
                ..RunnerMutants::default()
            },
        )
        .unwrap_err();
        assert_eq!(err.exit_code(), 68);
        assert_eq!(
            err,
            JailError::ChildSetupFailed {
                stage: ChildStage::RestrictSelf,
                stage_raw: 5,
                errno: EPERM,
                detail: 0,
            }
        );
    }

    #[test]
    fn mutant_symlink_pin_discriminators() {
        let wd = TempWorkDir::new("mut_symlink");
        let outside = wd.path.join("outside");
        let allowed = wd.path.join("allowed");
        fs::create_dir_all(&outside).unwrap();
        fs::create_dir_all(&allowed).unwrap();
        let link = allowed.join("escape_link");
        symlink(&outside, &link).unwrap();

        let sys = LinuxSysOps::new();
        // Dropping O_NOFOLLOW silently follows trailing symlink into Directory.
        let (fd_a, kind_a) = pin_path_with_mutants(
            &sys,
            link.to_str().unwrap(),
            RunnerMutants {
                drop_o_nofollow: true,
                ..RunnerMutants::default()
            },
        )
        .expect("drop_o_nofollow mutant must follow symlink");
        assert_eq!(kind_a, PinnedKind::Directory);
        sys.close_fd(fd_a);

        // Removing only S_IFLNK branch returns UnsupportedFileType instead of SymlinkTarget.
        let err_b = pin_path_with_mutants(
            &sys,
            link.to_str().unwrap(),
            RunnerMutants {
                drop_s_iflnk_branch: true,
                ..RunnerMutants::default()
            },
        )
        .unwrap_err();
        assert!(
            matches!(err_b, PinError::UnsupportedFileType { .. }),
            "drop_s_iflnk_branch mutant must fall through instead of SymlinkTarget, got {err_b:?}"
        );
    }

    #[test]
    fn mutant_drop_file_bitmasking_triggers_kernel_einval() {
        let wd = TempWorkDir::new("mut_bitmask");
        let f = wd.path.join("input.txt");
        fs::write(&f, "hi").unwrap();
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
                path: "/usr/bin/env".into(),
                argv: vec!["env".into()],
                cwd: "/usr".into(),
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
                    path: f.to_str().unwrap().into(),
                    access: AccessPreset::Rw,
                },
            ],
            net: NetSpec {
                mode: NetMode::Unrestricted,
                bind_ports: vec![],
                connect_ports: vec![],
            },
            limits: LimitsSpec::default(),
        };
        let c = policy::compile(&spec).unwrap();
        let sys = LinuxSysOps::new();
        let plan = abi::negotiate(&c, sys.probe_landlock_abi().unwrap()).unwrap();
        let err = build_ruleset_with_mutants(
            &sys,
            &plan,
            RunnerMutants {
                drop_file_bitmasking: true,
                ..RunnerMutants::default()
            },
        )
        .unwrap_err();
        assert_eq!(
            err,
            JailError::RulesetFailed {
                op: "landlock_add_rule(PATH_BENEATH)",
                errno: EINVAL,
            }
        );
    }

    #[test]
    fn mutant_skip_env_hygiene_leaks_ipc_var_into_live_child() {
        let wd = TempWorkDir::new("mut_env");
        let mut env = BTreeMap::new();
        env.insert(
            "DBUS_SESSION_BUS_ADDRESS".into(),
            "unix:path=/run/user/1000/bus".into(),
        );
        let spec = py_policy(
            &wd.str(),
            vec![
                FsRuleSpec {
                    path: "/usr".into(),
                    access: AccessPreset::Rx,
                },
                FsRuleSpec {
                    path: wd.str(),
                    access: AccessPreset::Rw,
                },
            ],
            "import os; assert 'DBUS_SESSION_BUS_ADDRESS' in os.environ; print('LEAKED')",
            ScopeSpec {
                abstract_unix_socket: false,
                signal: false,
            },
            NetSpec {
                mode: NetMode::Unrestricted,
                bind_ports: vec![],
                connect_ports: vec![],
            },
            LimitsSpec::default(),
            env,
        );
        let c = compile_with_mutants(
            &spec,
            PolicyMutants {
                skip_env_hygiene: true,
                ..PolicyMutants::default()
            },
        )
        .unwrap();
        let sum = run_jailed(&c).unwrap();
        assert_eq!(sum.exit_code, 0);
        assert!(String::from_utf8_lossy(&sum.stdout).contains("LEAKED"));
    }

    #[test]
    fn mutant_undersized_ruleset_attr_silently_drops_tcp_and_scope_live() {
        if !require_live_abi(6) {
            return;
        }
        let wd = TempWorkDir::new("mut_attr");
        // 1. deny_all_tcp: undersizing 16 -> 8 makes kernel zero-fill handled_access_net so bind SUCCEEDS!
        let tcp_spec = py_policy(
            &wd.str(),
            vec![
                FsRuleSpec {
                    path: "/usr".into(),
                    access: AccessPreset::Rx,
                },
                FsRuleSpec {
                    path: wd.str(),
                    access: AccessPreset::Rw,
                },
            ],
            "import socket; s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(('127.0.0.1', 18081)); s.close(); print('TCP_BYPASSED')",
            ScopeSpec {
                abstract_unix_socket: false,
                signal: false,
            },
            NetSpec {
                mode: NetMode::DenyAllTcp,
                bind_ports: vec![],
                connect_ports: vec![],
            },
            LimitsSpec::default(),
            BTreeMap::new(),
        );
        let c_tcp = policy::compile(&tcp_spec).unwrap();
        let sum_tcp = run_jailed_with_mutants(
            &c_tcp,
            RunnerMutants {
                undersize_ruleset_attr: true,
                ..RunnerMutants::default()
            },
        )
        .unwrap();
        assert_eq!(sum_tcp.exit_code, 0);
        assert!(String::from_utf8_lossy(&sum_tcp.stdout).contains("TCP_BYPASSED"));

        // 2. ABI v6 scope: undersizing 24 -> 16 makes kernel zero-fill scoped so kill(sup, 0) SUCCEEDS!
        let scope_spec = py_policy(
            &wd.str(),
            vec![
                FsRuleSpec {
                    path: "/usr".into(),
                    access: AccessPreset::Rx,
                },
                FsRuleSpec {
                    path: wd.str(),
                    access: AccessPreset::Rw,
                },
            ],
            "import os; os.kill(os.getppid(), 0); print('SCOPE_DROPPED')",
            ScopeSpec::default(),
            NetSpec {
                mode: NetMode::Unrestricted,
                bind_ports: vec![],
                connect_ports: vec![],
            },
            LimitsSpec::default(),
            BTreeMap::new(),
        );
        let c_sc = policy::compile(&scope_spec).unwrap();
        let sum_sc = run_jailed_with_mutants(
            &c_sc,
            RunnerMutants {
                undersize_ruleset_attr: true,
                ..RunnerMutants::default()
            },
        )
        .unwrap();
        assert_eq!(sum_sc.exit_code, 0);
        assert!(String::from_utf8_lossy(&sum_sc.stdout).contains("SCOPE_DROPPED"));
    }

    #[test]
    fn mutant_clear_truncate_bit_allows_outside_truncate_live() {
        if !require_live_abi(6) {
            return;
        }
        let wd = TempWorkDir::new("mut_trunc");
        let allowed = wd.path.join("allowed");
        let outside = wd.path.join("outside");
        fs::create_dir_all(&allowed).unwrap();
        fs::create_dir_all(&outside).unwrap();
        let victim = outside.join("victim.txt");
        fs::write(&victim, "123456789012345").unwrap();

        let spec = py_policy(
            allowed.to_str().unwrap(),
            vec![
                FsRuleSpec {
                    path: "/usr".into(),
                    access: AccessPreset::Rx,
                },
                FsRuleSpec {
                    path: allowed.to_str().unwrap().into(),
                    access: AccessPreset::Rw,
                },
            ],
            &format!(
                "import os; os.truncate({:?}, 0); print('TRUNCATED')",
                victim.to_str().unwrap()
            ),
            ScopeSpec::default(),
            NetSpec {
                mode: NetMode::Unrestricted,
                bind_ports: vec![],
                connect_ports: vec![],
            },
            LimitsSpec::default(),
            BTreeMap::new(),
        );
        let c = policy::compile(&spec).unwrap();
        let sum = run_jailed_with_mutants(
            &c,
            RunnerMutants {
                clear_truncate_handled_bit: true,
                ..RunnerMutants::default()
            },
        )
        .unwrap();
        assert_eq!(sum.exit_code, 0);
        assert_eq!(fs::metadata(&victim).unwrap().len(), 0);
    }

    #[test]
    fn mutant_zero_scoped_allows_supervisor_signal_and_abstract_socket_live() {
        if !require_live_abi(6) {
            return;
        }
        let wd = TempWorkDir::new("mut_scope");
        let abs_name = format!(
            "landlock_mut_scope_{}_{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        );
        let mut abs_listener = Command::new("/usr/bin/python3")
            .args([
                "-I",
                "-S",
                "-c",
                &format!(
                    "import socket, time; s=socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.bind('\\0{abs_name}'); s.listen(4); print('READY', flush=True); time.sleep(10)"
                ),
            ])
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut ready_buf = [0u8; 6];
        std::io::Read::read_exact(abs_listener.stdout.as_mut().unwrap(), &mut ready_buf).unwrap();

        let script = format!(
            "import os, socket; os.kill(os.getppid(), 0); s=socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.connect('\\0{abs_name}'); s.close(); print('SCOPE_BYPASSED')"
        );
        let spec = py_policy(
            &wd.str(),
            vec![
                FsRuleSpec {
                    path: "/usr".into(),
                    access: AccessPreset::Rx,
                },
                FsRuleSpec {
                    path: wd.str(),
                    access: AccessPreset::Rw,
                },
            ],
            &script,
            ScopeSpec::default(),
            NetSpec {
                mode: NetMode::Unrestricted,
                bind_ports: vec![],
                connect_ports: vec![],
            },
            LimitsSpec::default(),
            BTreeMap::new(),
        );
        let c = policy::compile(&spec).unwrap();
        let sum = run_jailed_with_mutants(
            &c,
            RunnerMutants {
                zero_scoped: true,
                ..RunnerMutants::default()
            },
        )
        .unwrap();
        let _ = abs_listener.kill();
        let _ = abs_listener.wait();
        assert_eq!(sum.exit_code, 0);
        assert!(String::from_utf8_lossy(&sum.stdout).contains("SCOPE_BYPASSED"));
    }

    #[test]
    fn mutant_drop_direct_pidfd_signal_misses_hostile_setpgid_child_live() {
        if !require_live_abi(6) {
            return;
        }
        let wd = TempWorkDir::new("mut_direct_sig");
        let ready_file = wd.path.join("setpgid.ready");
        let script = format!(
            r#"
import os, signal
eof_r, eof_w = os.pipe()
sync_r, sync_w = os.pipe()
hpid = os.fork()
if hpid == 0:
    os.close(eof_w)
    os.close(sync_r)
    os.setpgid(0, 0)
    os.write(sync_w, b"1")
    os.close(sync_w)
    os.read(eof_r, 1)
    os._exit(0)
os.close(eof_r)
os.close(sync_w)
assert os.read(sync_r, 1) == b"1"
os.close(sync_r)
os.setpgid(0, hpid)
with open({ready:?}, "wb") as f:
    f.write(b"1")
os.write(1, b"SETPGID_READY\n")
signal.alarm(2)
signal.pause()
"#,
            ready = ready_file.to_str().unwrap()
        );
        let spec = py_policy(
            &wd.str(),
            vec![
                FsRuleSpec {
                    path: "/usr".into(),
                    access: AccessPreset::Rx,
                },
                FsRuleSpec {
                    path: wd.str(),
                    access: AccessPreset::Rw,
                },
            ],
            &script,
            ScopeSpec::default(),
            NetSpec {
                mode: NetMode::Unrestricted,
                bind_ports: vec![],
                connect_ports: vec![],
            },
            LimitsSpec {
                timeout_ms: 1000,
                kill_grace_ms: 0,
                isolate_pgid: true,
                ..LimitsSpec::default()
            },
            BTreeMap::new(),
        );
        let c = policy::compile(&spec).unwrap();
        let t0 = Instant::now();
        let sum = run_jailed_with_mutants(
            &c,
            RunnerMutants {
                drop_direct_pidfd_signal: true,
                ..RunnerMutants::default()
            },
        )
        .unwrap();
        let elapsed_ms = t0.elapsed().as_millis();
        // Verify child completed os.setpgid(0, hpid) before the 1000ms timeout fired.
        assert!(
            ready_file.exists() && String::from_utf8_lossy(&sum.stdout).contains("SETPGID_READY"),
            "child must complete os.setpgid(0, hpid) before timeout fires (elapsed={elapsed_ms} ms)"
        );
        // Without direct pidfd_send_signal, group SIGKILL gets ESRCH and child survives until alarm(2) -> SIGALRM (14)!
        assert!(
            elapsed_ms >= 1800,
            "drop_direct_pidfd_signal mutant should miss SIGKILL at 1000ms and block until alarm(2) (got {elapsed_ms} ms)"
        );
        assert_eq!(
            sum.outcome,
            LifecycleOutcome::TimedOut {
                reaped_si_code: CLD_KILLED,
                reaped_si_status: 14, // SIGALRM, NOT SIGKILL (9)
            }
        );
    }
}
