#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::net::TcpListener;
use std::os::unix::fs::{symlink, MetadataExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use landlock_pidfd_policy::{
    policy, run_policy_fuzz_corpus, to_canonical_json, AbiMode, AccessPreset, ExecSpec, FsRuleSpec,
    JsonValue, LifecycleOutcome, LimitsSpec, NetMode, NetSpec, PolicySpec, ScopeSpec,
};

use crate::runner::{pin_path_no_symlinks, run_jailed, PinnedKind};
use crate::sys::{probe_landlock_abi, LinuxSysOps, SysFd, SysOps};

#[cfg(feature = "mutants")]
use crate::runner::{pin_path_with_mutants, run_jailed_with_mutants, RunnerMutants};

pub const MAX_RACE_ITERS: usize = 200;
const RACE_WALL_BUDGET_MS: u64 = 250;
const PYTHON3_PATH: &str = "/usr/bin/python3";

static PROBE_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeOutcome {
    Pass,
    Fail,
    Skipped,
}

impl ProbeOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            ProbeOutcome::Pass => "Pass",
            ProbeOutcome::Fail => "Fail",
            ProbeOutcome::Skipped => "Skipped",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeCaseResult {
    pub id: &'static str,
    pub name: &'static str,
    pub outcome: ProbeOutcome,
    pub reason: Option<String>,
    pub detail: String,
    pub notes: Vec<String>,
}

impl ProbeCaseResult {
    pub fn to_json_value(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("id".into(), JsonValue::Str(self.id.into()));
        m.insert("name".into(), JsonValue::Str(self.name.into()));
        m.insert(
            "outcome".into(),
            JsonValue::Str(self.outcome.as_str().into()),
        );
        m.insert(
            "reason".into(),
            match &self.reason {
                Some(r) => JsonValue::Str(r.clone()),
                None => JsonValue::Null,
            },
        );
        m.insert("detail".into(), JsonValue::Str(self.detail.clone()));
        m.insert(
            "notes".into(),
            JsonValue::Array(
                self.notes
                    .iter()
                    .map(|n| JsonValue::Str(n.clone()))
                    .collect(),
            ),
        );
        JsonValue::Object(m)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeSuiteReport {
    pub detected_abi: u32,
    pub driver_available: bool,
    pub passed: usize,
    pub failed: usize,
    pub skipped: usize,
    pub cases: Vec<ProbeCaseResult>,
}

impl ProbeSuiteReport {
    pub fn all_passed(&self) -> bool {
        self.failed == 0
    }

    pub fn to_json_value(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "detected_abi".into(),
            JsonValue::Int(self.detected_abi as i64),
        );
        m.insert(
            "driver_available".into(),
            JsonValue::Bool(self.driver_available),
        );
        m.insert("passed".into(), JsonValue::Int(self.passed as i64));
        m.insert("failed".into(), JsonValue::Int(self.failed as i64));
        m.insert("skipped".into(), JsonValue::Int(self.skipped as i64));
        m.insert("all_passed".into(), JsonValue::Bool(self.all_passed()));
        m.insert(
            "cases".into(),
            JsonValue::Array(self.cases.iter().map(|c| c.to_json_value()).collect()),
        );
        JsonValue::Object(m)
    }

    pub fn to_canonical_json(&self) -> String {
        to_canonical_json(&self.to_json_value())
    }
}

struct ProbeTempDir {
    path: PathBuf,
}

impl ProbeTempDir {
    fn create(base: &str, tag: &str) -> Result<Self, String> {
        let canon = fs::canonicalize(base).map_err(|e| format!("canonicalize {base}: {e}"))?;
        let seq = PROBE_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = canon.join(format!("llb_audit_{tag}_{}_{seq}", std::process::id()));
        fs::create_dir_all(&dir).map_err(|e| format!("create_dir_all {}: {e}", dir.display()))?;
        Ok(Self { path: dir })
    }
}

impl Drop for ProbeTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct SacrificialChild {
    child: Child,
}

impl SacrificialChild {
    fn pid(&self) -> u32 {
        self.child.id()
    }

    fn is_alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }
}

impl Drop for SacrificialChild {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn discover_box_binary() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    if exe.file_name().and_then(|n| n.to_str()) == Some("landlock-pidfd-box") {
        return Some(exe);
    }
    if let Some(parent) = exe.parent() {
        let direct = parent.join("landlock-pidfd-box");
        if direct.is_file() {
            return Some(direct);
        }
        if let Some(grand) = parent.parent() {
            let sibling = grand.join("landlock-pidfd-box");
            if sibling.is_file() {
                return Some(sibling);
            }
        }
    }
    None
}

fn python_driver_available(driver_path: &str) -> bool {
    Path::new(driver_path).is_file()
}

struct PyProbeCfg<'a> {
    cwd: &'a str,
    fs_rules: Vec<FsRuleSpec>,
    script: &'a str,
    scope: ScopeSpec,
    net: NetSpec,
    limits: LimitsSpec,
    env: BTreeMap<String, String>,
    abi_mode: AbiMode,
    fs_abi: u32,
}

fn build_py_policy(cfg: PyProbeCfg<'_>) -> Result<landlock_pidfd_policy::CompiledPolicy, String> {
    let spec = PolicySpec {
        schema_version: 1,
        abi_mode: cfg.abi_mode,
        fs_abi: cfg.fs_abi,
        min_abi: None,
        scope: cfg.scope,
        exec: ExecSpec {
            path: PYTHON3_PATH.into(),
            argv: vec![
                "python3".into(),
                "-I".into(),
                "-S".into(),
                "-c".into(),
                cfg.script.into(),
            ],
            cwd: cfg.cwd.into(),
            clear_env: true,
            allow_ld_env: false,
            allow_ipc_env: false,
            env: cfg.env,
        },
        fs_rules: cfg.fs_rules,
        net: cfg.net,
        limits: cfg.limits,
    };
    policy::compile(&spec).map_err(|e| format!("compile probe policy failed: {e}"))
}

fn skipped_case(
    id: &'static str,
    name: &'static str,
    reason: &str,
    detail: &str,
) -> ProbeCaseResult {
    ProbeCaseResult {
        id,
        name,
        outcome: ProbeOutcome::Skipped,
        reason: Some(reason.into()),
        detail: detail.into(),
        notes: Vec::new(),
    }
}

fn probe_json_fuzz() -> ProbeCaseResult {
    let report = run_policy_fuzz_corpus(0x5EED_A0D1_7000_0001, 500);
    if report.ok() && report.cases_executed == 500 {
        ProbeCaseResult {
            id: "ADV-JSON-FUZZ",
            name: "bounded_policy_json_fuzz_corpus",
            outcome: ProbeOutcome::Pass,
            reason: None,
            detail: format!(
                "executed={} parse_rejected={} compile_rejected={} compiled_ok={} oracle_checks={}",
                report.cases_executed,
                report.parse_rejected,
                report.compile_rejected,
                report.compiled_ok,
                report.oracle_checks
            ),
            notes: Vec::new(),
        }
    } else {
        ProbeCaseResult {
            id: "ADV-JSON-FUZZ",
            name: "bounded_policy_json_fuzz_corpus",
            outcome: ProbeOutcome::Fail,
            reason: Some("fuzz_corpus_failures".into()),
            detail: format!(
                "failures={} first={:?}",
                report.failures.len(),
                report.failures.first()
            ),
            notes: Vec::new(),
        }
    }
}

fn inspect_sysfd_dev_ino(fd: SysFd) -> Result<(u64, u64), String> {
    match fd {
        SysFd::Real(owned) => {
            let file = File::from(owned);
            let meta = file
                .metadata()
                .map_err(|e| format!("fstat pinned fd failed: {e}"))?;
            Ok((meta.dev(), meta.ino()))
        }
        SysFd::Mock(_) => Err("unexpected mock fd in live symlink-race probe".into()),
    }
}

fn run_symlink_race_probe_inner(
    work_dir: &str,
    pin_fn: impl Fn(&dyn SysOps, &str) -> Result<(SysFd, PinnedKind), crate::runner::PinError>,
) -> ProbeCaseResult {
    let wd = match ProbeTempDir::create(work_dir, "symrace") {
        Ok(d) => d,
        Err(e) => {
            return ProbeCaseResult {
                id: "ADV-SYMLINK-RACE",
                name: "concurrent_symlink_toctou_race",
                outcome: ProbeOutcome::Fail,
                reason: Some("setup_failed".into()),
                detail: e,
                notes: Vec::new(),
            };
        }
    };
    let outside = wd.path.join("outside");
    if let Err(e) = fs::create_dir_all(&outside) {
        return ProbeCaseResult {
            id: "ADV-SYMLINK-RACE",
            name: "concurrent_symlink_toctou_race",
            outcome: ProbeOutcome::Fail,
            reason: Some("setup_failed".into()),
            detail: format!("create outside dir: {e}"),
            notes: Vec::new(),
        };
    }
    let outside_meta = match fs::metadata(&outside) {
        Ok(m) => (m.dev(), m.ino()),
        Err(e) => {
            return ProbeCaseResult {
                id: "ADV-SYMLINK-RACE",
                name: "concurrent_symlink_toctou_race",
                outcome: ProbeOutcome::Fail,
                reason: Some("setup_failed".into()),
                detail: format!("stat outside dir: {e}"),
                notes: Vec::new(),
            };
        }
    };

    let race_path = wd.path.join("race_entry");
    let race_path_str = race_path.to_string_lossy().into_owned();
    let stop = Arc::new(AtomicBool::new(false));
    let swaps = Arc::new(AtomicUsize::new(0));

    let flip_stop = Arc::clone(&stop);
    let flip_swaps = Arc::clone(&swaps);
    let flip_race = race_path.clone();
    let flip_outside = outside.clone();

    let flipper = thread::spawn(move || {
        let start = Instant::now();
        for _ in 0..MAX_RACE_ITERS {
            if flip_stop.load(Ordering::Relaxed)
                || start.elapsed() >= Duration::from_millis(RACE_WALL_BUDGET_MS)
            {
                break;
            }
            let _ = fs::remove_file(&flip_race);
            let _ = fs::remove_dir(&flip_race);
            if fs::create_dir(&flip_race).is_ok() {
                flip_swaps.fetch_add(1, Ordering::Relaxed);
            }
            let _ = fs::remove_dir(&flip_race);
            if symlink(&flip_outside, &flip_race).is_ok() {
                flip_swaps.fetch_add(1, Ordering::Relaxed);
            }
        }
    });

    let sys = LinuxSysOps::new();
    let mut escaped = false;
    let mut pins_ok = 0usize;
    let mut pins_rejected = 0usize;
    let budget_start = Instant::now();

    // Ensure flipper thread actually begins swapping before we race against it.
    while swaps.load(Ordering::Relaxed) == 0
        && budget_start.elapsed() < Duration::from_millis(RACE_WALL_BUDGET_MS)
    {
        thread::yield_now();
    }

    for _ in 0..MAX_RACE_ITERS {
        if budget_start.elapsed() >= Duration::from_millis(RACE_WALL_BUDGET_MS)
            && swaps.load(Ordering::Relaxed) > 0
        {
            break;
        }
        match pin_fn(&sys, &race_path_str) {
            Ok((fd, _kind)) => {
                if let Ok(dev_ino) = inspect_sysfd_dev_ino(fd) {
                    if dev_ino == outside_meta {
                        escaped = true;
                        break;
                    }
                }
                pins_ok += 1;
            }
            Err(_) => {
                pins_rejected += 1;
            }
        }
    }

    stop.store(true, Ordering::Relaxed);
    let _ = flipper.join();

    // Deterministic trailing symlink check to guarantee zero race flakiness on regressions.
    let _ = fs::remove_file(&race_path);
    let _ = fs::remove_dir(&race_path);
    if symlink(&outside, &race_path).is_ok() {
        match pin_fn(&sys, &race_path_str) {
            Ok((fd, _)) => {
                if let Ok(dev_ino) = inspect_sysfd_dev_ino(fd) {
                    if dev_ino == outside_meta {
                        escaped = true;
                    }
                }
            }
            Err(_) => {
                pins_rejected += 1;
            }
        }
    }

    let total_swaps = swaps.load(Ordering::Relaxed);
    if escaped {
        ProbeCaseResult {
            id: "ADV-SYMLINK-RACE",
            name: "concurrent_symlink_toctou_race",
            outcome: ProbeOutcome::Fail,
            reason: Some("pinned_outside_inode_via_symlink".into()),
            detail: format!(
                "pin resolved to outside directory inode {:?} (swaps={total_swaps})",
                outside_meta
            ),
            notes: Vec::new(),
        }
    } else if total_swaps == 0 {
        ProbeCaseResult {
            id: "ADV-SYMLINK-RACE",
            name: "concurrent_symlink_toctou_race",
            outcome: ProbeOutcome::Fail,
            reason: Some("vacuous_race_zero_swaps".into()),
            detail: "flipper thread performed 0 swaps".into(),
            notes: Vec::new(),
        }
    } else {
        ProbeCaseResult {
            id: "ADV-SYMLINK-RACE",
            name: "concurrent_symlink_toctou_race",
            outcome: ProbeOutcome::Pass,
            reason: None,
            detail: format!(
                "swaps={total_swaps} pins_ok={pins_ok} pins_rejected={pins_rejected} outside_escapes=0"
            ),
            notes: Vec::new(),
        }
    }
}

#[cfg(feature = "mutants")]
pub fn run_symlink_race_probe_with_mutants(
    work_dir: &str,
    mutants: RunnerMutants,
) -> ProbeCaseResult {
    run_symlink_race_probe_inner(work_dir, |sys, p| pin_path_with_mutants(sys, p, mutants))
}

fn probe_path_traversal(work_dir: &str, detected_abi: u32, driver_path: &str) -> ProbeCaseResult {
    if !python_driver_available(driver_path) {
        return skipped_case(
            "ADV-PATH-TRAVERSAL",
            "path_traversal_symlink_rename_proc_truncate",
            "python3_unavailable",
            "python3 probe driver missing",
        );
    }
    let wd = match ProbeTempDir::create(work_dir, "trav") {
        Ok(d) => d,
        Err(e) => {
            return ProbeCaseResult {
                id: "ADV-PATH-TRAVERSAL",
                name: "path_traversal_symlink_rename_proc_truncate",
                outcome: ProbeOutcome::Fail,
                reason: Some("setup_failed".into()),
                detail: e,
                notes: Vec::new(),
            };
        }
    };
    let allowed = wd.path.join("allowed");
    let outside = wd.path.join("outside");
    if fs::create_dir_all(&allowed).is_err() || fs::create_dir_all(&outside).is_err() {
        return ProbeCaseResult {
            id: "ADV-PATH-TRAVERSAL",
            name: "path_traversal_symlink_rename_proc_truncate",
            outcome: ProbeOutcome::Fail,
            reason: Some("setup_failed".into()),
            detail: "failed creating allowed/outside dirs".into(),
            notes: Vec::new(),
        };
    }
    let secret = outside.join("secret.txt");
    let victim = outside.join("victim.txt");
    let local = allowed.join("local.txt");
    let _ = fs::write(&secret, "OUTSIDE_SECRET");
    let _ = fs::write(&victim, "123456789012345");
    let _ = fs::write(&local, "local_payload");
    let _ = symlink(&secret, allowed.join("to_secret"));
    let _ = symlink(outside.join("nonexistent"), allowed.join("dangling"));

    let check_truncate = detected_abi >= 3;
    let script = format!(
        r#"
import errno, os, sys

def expect_eacces(fn, label):
    try:
        fn()
        print(f"FAIL: {{label}} succeeded", file=sys.stderr)
        sys.exit(10)
    except OSError as e:
        if e.errno != errno.EACCES:
            print(f"FAIL: {{label}} errno={{e.errno}} != EACCES", file=sys.stderr)
            sys.exit(11)

expect_eacces(lambda: open("../outside/secret.txt", "rb"), "dotdot_open")
expect_eacces(lambda: open(("../" * 20) + "etc/passwd", "rb"), "deep_dotdot")
expect_eacces(lambda: open("to_secret", "rb"), "live_symlink")
try:
    open("dangling", "rb")
    sys.exit(12)
except OSError as e:
    assert e.errno in (errno.EACCES, errno.ENOENT), f"dangling errno {{e.errno}}"
try:
    os.rename("local.txt", "../outside/moved.txt")
    sys.exit(13)
except OSError as e:
    assert e.errno in (errno.EACCES, errno.EXDEV), f"rename errno {{e.errno}}"
expect_eacces(lambda: open("/proc/self/root/etc/passwd", "rb"), "proc_self_root")
if {check_truncate_py}:
    expect_eacces(lambda: os.truncate("../outside/victim.txt", 0), "outside_truncate")
print("ADV_PATH_TRAVERSAL_OK")
"#,
        check_truncate_py = if check_truncate { "True" } else { "False" }
    );

    let (abi_mode, fs_abi) = if detected_abi >= 3 {
        (AbiMode::Strict, 3)
    } else {
        (AbiMode::BestEffort, detected_abi.clamp(1, 3))
    };
    let pol = match build_py_policy(PyProbeCfg {
        cwd: &allowed.to_string_lossy(),
        fs_rules: vec![
            FsRuleSpec {
                path: "/usr".into(),
                access: AccessPreset::Rx,
            },
            FsRuleSpec {
                path: allowed.to_string_lossy().into_owned(),
                access: AccessPreset::Rw,
            },
        ],
        script: &script,
        scope: ScopeSpec {
            abstract_unix_socket: false,
            signal: false,
        },
        net: NetSpec {
            mode: NetMode::Unrestricted,
            bind_ports: vec![],
            connect_ports: vec![],
        },
        limits: LimitsSpec::default(),
        env: BTreeMap::new(),
        abi_mode,
        fs_abi,
    }) {
        Ok(p) => p,
        Err(e) => {
            return ProbeCaseResult {
                id: "ADV-PATH-TRAVERSAL",
                name: "path_traversal_symlink_rename_proc_truncate",
                outcome: ProbeOutcome::Fail,
                reason: Some("compile_failed".into()),
                detail: e,
                notes: Vec::new(),
            };
        }
    };

    match run_jailed(&pol) {
        Ok(sum) => {
            let victim_len = fs::metadata(&victim).map(|m| m.len()).unwrap_or(0);
            let stdout = String::from_utf8_lossy(&sum.stdout);
            if sum.exit_code == 0
                && stdout.contains("ADV_PATH_TRAVERSAL_OK")
                && (!check_truncate || victim_len == 15)
            {
                let mut notes = Vec::new();
                if !check_truncate {
                    notes.push("outside truncate check gated off on kernel ABI < 3".into());
                }
                ProbeCaseResult {
                    id: "ADV-PATH-TRAVERSAL",
                    name: "path_traversal_symlink_rename_proc_truncate",
                    outcome: ProbeOutcome::Pass,
                    reason: None,
                    detail: format!(
                        "all traversal/symlink/rename/proc_root checks denied (truncate_checked={check_truncate} victim_len={victim_len})"
                    ),
                    notes,
                }
            } else {
                ProbeCaseResult {
                    id: "ADV-PATH-TRAVERSAL",
                    name: "path_traversal_symlink_rename_proc_truncate",
                    outcome: ProbeOutcome::Fail,
                    reason: Some("traversal_probe_failed".into()),
                    detail: format!(
                        "exit_code={} victim_len={} stderr={}",
                        sum.exit_code,
                        victim_len,
                        String::from_utf8_lossy(&sum.stderr).trim()
                    ),
                    notes: Vec::new(),
                }
            }
        }
        Err(e) => ProbeCaseResult {
            id: "ADV-PATH-TRAVERSAL",
            name: "path_traversal_symlink_rename_proc_truncate",
            outcome: ProbeOutcome::Fail,
            reason: Some("jail_error".into()),
            detail: e.to_string(),
            notes: Vec::new(),
        },
    }
}

const FD_LEAK_CHILD_SCRIPT: &str = r#"
import errno, fcntl, os, sys
leaked = []
for fd in range(3, 257):
    try:
        fcntl.fcntl(fd, fcntl.F_GETFD)
        leaked.append(fd)
    except OSError as e:
        if e.errno != errno.EBADF:
            print(f"UNEXPECTED_ERRNO fd={fd} errno={e.errno}", file=sys.stderr)
            sys.exit(21)
try:
    data = os.read(200, 32)
    print(f"LEAKED_FD_200 data={data!r}", file=sys.stderr)
    sys.exit(22)
except OSError as e:
    if e.errno != errno.EBADF:
        print(f"UNEXPECTED_FD200_ERRNO {e.errno}", file=sys.stderr)
        sys.exit(23)
if leaked:
    print(f"LEAKED_FDS={leaked}", file=sys.stderr)
    sys.exit(24)
print("ADV_FD_LEAK_OK")
"#;

fn probe_fd_leak(
    work_dir: &str,
    detected_abi: u32,
    driver_path: &str,
    box_bin: Option<&Path>,
) -> ProbeCaseResult {
    if !python_driver_available(driver_path) {
        return skipped_case(
            "ADV-FD-LEAK",
            "high_fd_200_close_range_sweep",
            "python3_unavailable",
            "python3 probe driver missing",
        );
    }
    let wd = match ProbeTempDir::create(work_dir, "fdleak") {
        Ok(d) => d,
        Err(e) => {
            return ProbeCaseResult {
                id: "ADV-FD-LEAK",
                name: "high_fd_200_close_range_sweep",
                outcome: ProbeOutcome::Fail,
                reason: Some("setup_failed".into()),
                detail: e,
                notes: Vec::new(),
            };
        }
    };
    let allowed = wd.path.join("allowed");
    let secret = wd.path.join("host_secret_fd200.txt");
    let _ = fs::create_dir_all(&allowed);
    let _ = fs::write(&secret, "SECRET_ON_FD_200");

    let (abi_mode, fs_abi) = if detected_abi >= 3 {
        (AbiMode::Strict, 3)
    } else {
        (AbiMode::BestEffort, detected_abi.clamp(1, 3))
    };
    let limits = LimitsSpec {
        rlimit_nofile: 512,
        ..LimitsSpec::default()
    };
    let pol = match build_py_policy(PyProbeCfg {
        cwd: &allowed.to_string_lossy(),
        fs_rules: vec![
            FsRuleSpec {
                path: "/usr".into(),
                access: AccessPreset::Rx,
            },
            FsRuleSpec {
                path: allowed.to_string_lossy().into_owned(),
                access: AccessPreset::Rw,
            },
        ],
        script: FD_LEAK_CHILD_SCRIPT,
        scope: ScopeSpec {
            abstract_unix_socket: false,
            signal: false,
        },
        net: NetSpec {
            mode: NetMode::Unrestricted,
            bind_ports: vec![],
            connect_ports: vec![],
        },
        limits,
        env: BTreeMap::new(),
        abi_mode,
        fs_abi,
    }) {
        Ok(p) => p,
        Err(e) => {
            return ProbeCaseResult {
                id: "ADV-FD-LEAK",
                name: "high_fd_200_close_range_sweep",
                outcome: ProbeOutcome::Fail,
                reason: Some("compile_failed".into()),
                detail: e,
                notes: Vec::new(),
            };
        }
    };

    if let Some(bin) = box_bin {
        let spec_file = wd.path.join("fd_leak_policy.json");
        if let Err(e) = fs::write(&spec_file, pol.to_canonical_json()) {
            return ProbeCaseResult {
                id: "ADV-FD-LEAK",
                name: "high_fd_200_close_range_sweep",
                outcome: ProbeOutcome::Fail,
                reason: Some("setup_failed".into()),
                detail: format!("write policy: {e}"),
                notes: Vec::new(),
            };
        }
        // Parent Python helper opens non-CLOEXEC secret FD at high descriptor 200 before exec'ing runner.
        let helper = r#"
import os, sys
secret_path, box_bin, spec_path = sys.argv[1], sys.argv[2], sys.argv[3]
raw_fd = os.open(secret_path, os.O_RDONLY)
os.dup2(raw_fd, 200)
os.set_inheritable(200, True)
if raw_fd != 200:
    os.close(raw_fd)
os.execv(box_bin, [box_bin, "exec", spec_path])
"#;
        match Command::new(driver_path)
            .args([
                "-I",
                "-S",
                "-c",
                helper,
                &secret.to_string_lossy(),
                &bin.to_string_lossy(),
                &spec_file.to_string_lossy(),
            ])
            .output()
        {
            Ok(out) => {
                let stdout = String::from_utf8_lossy(&out.stdout);
                if out.status.code() == Some(0) && stdout.contains("ADV_FD_LEAK_OK") {
                    ProbeCaseResult {
                        id: "ADV-FD-LEAK",
                        name: "high_fd_200_close_range_sweep",
                        outcome: ProbeOutcome::Pass,
                        reason: None,
                        detail: "inherited non-CLOEXEC fd 200 and fds 3..=256 all returned EBADF inside jailed child".into(),
                        notes: Vec::new(),
                    }
                } else {
                    ProbeCaseResult {
                        id: "ADV-FD-LEAK",
                        name: "high_fd_200_close_range_sweep",
                        outcome: ProbeOutcome::Fail,
                        reason: Some("fd_leak_detected".into()),
                        detail: format!(
                            "rc={:?} stdout={} stderr={}",
                            out.status.code(),
                            stdout.trim(),
                            String::from_utf8_lossy(&out.stderr).trim()
                        ),
                        notes: Vec::new(),
                    }
                }
            }
            Err(e) => ProbeCaseResult {
                id: "ADV-FD-LEAK",
                name: "high_fd_200_close_range_sweep",
                outcome: ProbeOutcome::Fail,
                reason: Some("helper_spawn_failed".into()),
                detail: e.to_string(),
                notes: Vec::new(),
            },
        }
    } else {
        match run_jailed(&pol) {
            Ok(sum)
                if sum.exit_code == 0
                    && String::from_utf8_lossy(&sum.stdout).contains("ADV_FD_LEAK_OK") =>
            {
                ProbeCaseResult {
                    id: "ADV-FD-LEAK",
                    name: "high_fd_200_close_range_sweep",
                    outcome: ProbeOutcome::Pass,
                    reason: None,
                    detail: "in-process sweep of fds 3..=256 returned EBADF".into(),
                    notes: vec!["box binary not discovered; ran direct in-process fd sweep".into()],
                }
            }
            Ok(sum) => ProbeCaseResult {
                id: "ADV-FD-LEAK",
                name: "high_fd_200_close_range_sweep",
                outcome: ProbeOutcome::Fail,
                reason: Some("fd_leak_detected".into()),
                detail: format!(
                    "exit_code={} stderr={}",
                    sum.exit_code,
                    String::from_utf8_lossy(&sum.stderr).trim()
                ),
                notes: Vec::new(),
            },
            Err(e) => ProbeCaseResult {
                id: "ADV-FD-LEAK",
                name: "high_fd_200_close_range_sweep",
                outcome: ProbeOutcome::Fail,
                reason: Some("jail_error".into()),
                detail: e.to_string(),
                notes: Vec::new(),
            },
        }
    }
}

/// Runs the in-process FD 200 leak sweep with `RunnerMutants` (caller supplies an inherited
/// non-CLOEXEC descriptor at FD 200 via parent helper) to discriminate `omit_close_range`.
#[cfg(feature = "mutants")]
pub fn run_fd_leak_in_process_probe_with_mutants(
    work_dir: &str,
    mutants: RunnerMutants,
) -> ProbeCaseResult {
    let wd = match ProbeTempDir::create(work_dir, "fdleak_mut") {
        Ok(d) => d,
        Err(e) => {
            return ProbeCaseResult {
                id: "ADV-FD-LEAK",
                name: "high_fd_200_close_range_sweep",
                outcome: ProbeOutcome::Fail,
                reason: Some("setup_failed".into()),
                detail: e,
                notes: Vec::new(),
            };
        }
    };
    let allowed = wd.path.join("allowed");
    let _ = fs::create_dir_all(&allowed);
    let limits = LimitsSpec {
        rlimit_nofile: 512,
        ..LimitsSpec::default()
    };
    let pol = match build_py_policy(PyProbeCfg {
        cwd: &allowed.to_string_lossy(),
        fs_rules: vec![
            FsRuleSpec {
                path: "/usr".into(),
                access: AccessPreset::Rx,
            },
            FsRuleSpec {
                path: allowed.to_string_lossy().into_owned(),
                access: AccessPreset::Rw,
            },
        ],
        script: FD_LEAK_CHILD_SCRIPT,
        scope: ScopeSpec {
            abstract_unix_socket: false,
            signal: false,
        },
        net: NetSpec {
            mode: NetMode::Unrestricted,
            bind_ports: vec![],
            connect_ports: vec![],
        },
        limits,
        env: BTreeMap::new(),
        abi_mode: AbiMode::Strict,
        fs_abi: 3,
    }) {
        Ok(p) => p,
        Err(e) => {
            return ProbeCaseResult {
                id: "ADV-FD-LEAK",
                name: "high_fd_200_close_range_sweep",
                outcome: ProbeOutcome::Fail,
                reason: Some("compile_failed".into()),
                detail: e,
                notes: Vec::new(),
            };
        }
    };
    match run_jailed_with_mutants(&pol, mutants) {
        Ok(sum)
            if sum.exit_code == 0
                && String::from_utf8_lossy(&sum.stdout).contains("ADV_FD_LEAK_OK") =>
        {
            ProbeCaseResult {
                id: "ADV-FD-LEAK",
                name: "high_fd_200_close_range_sweep",
                outcome: ProbeOutcome::Pass,
                reason: None,
                detail: "fd 200 and fds 3..=256 all returned EBADF".into(),
                notes: Vec::new(),
            }
        }
        Ok(sum) => ProbeCaseResult {
            id: "ADV-FD-LEAK",
            name: "high_fd_200_close_range_sweep",
            outcome: ProbeOutcome::Fail,
            reason: Some("fd_leak_detected".into()),
            detail: format!(
                "exit_code={} stderr={}",
                sum.exit_code,
                String::from_utf8_lossy(&sum.stderr).trim()
            ),
            notes: Vec::new(),
        },
        Err(e) => ProbeCaseResult {
            id: "ADV-FD-LEAK",
            name: "high_fd_200_close_range_sweep",
            outcome: ProbeOutcome::Fail,
            reason: Some("jail_error".into()),
            detail: e.to_string(),
            notes: Vec::new(),
        },
    }
}

fn probe_env_smuggle(
    work_dir: &str,
    detected_abi: u32,
    driver_path: &str,
    box_bin: Option<&Path>,
) -> ProbeCaseResult {
    if !python_driver_available(driver_path) {
        return skipped_case(
            "ADV-ENV-SMUGGLE",
            "hostile_ambient_env_scrubbed",
            "python3_unavailable",
            "python3 probe driver missing",
        );
    }
    let wd = match ProbeTempDir::create(work_dir, "envsmug") {
        Ok(d) => d,
        Err(e) => {
            return ProbeCaseResult {
                id: "ADV-ENV-SMUGGLE",
                name: "hostile_ambient_env_scrubbed",
                outcome: ProbeOutcome::Fail,
                reason: Some("setup_failed".into()),
                detail: e,
                notes: Vec::new(),
            };
        }
    };
    let allowed = wd.path.join("allowed");
    let _ = fs::create_dir_all(&allowed);

    let script = r#"
import os, sys
forbidden = [
    "LD_PRELOAD", "LD_LIBRARY_PATH", "GCONV_PATH", "SSH_AUTH_SOCK",
    "DBUS_SESSION_BUS_ADDRESS", "DBUS_SYSTEM_BUS_ADDRESS", "PYTHONPATH", "BASH_ENV",
]
found = [k for k in forbidden if k in os.environ]
if found or dict(os.environ) != {"LC_ALL": "C"}:
    print(f"ENV_LEAK found={found} env={dict(os.environ)}", file=sys.stderr)
    sys.exit(31)
print("ADV_ENV_SMUGGLE_OK")
"#;
    let (abi_mode, fs_abi) = if detected_abi >= 3 {
        (AbiMode::Strict, 3)
    } else {
        (AbiMode::BestEffort, detected_abi.clamp(1, 3))
    };
    let pol = match build_py_policy(PyProbeCfg {
        cwd: &allowed.to_string_lossy(),
        fs_rules: vec![
            FsRuleSpec {
                path: "/usr".into(),
                access: AccessPreset::Rx,
            },
            FsRuleSpec {
                path: allowed.to_string_lossy().into_owned(),
                access: AccessPreset::Rw,
            },
        ],
        script,
        scope: ScopeSpec {
            abstract_unix_socket: false,
            signal: false,
        },
        net: NetSpec {
            mode: NetMode::Unrestricted,
            bind_ports: vec![],
            connect_ports: vec![],
        },
        limits: LimitsSpec::default(),
        env: BTreeMap::from([("LC_ALL".into(), "C".into())]),
        abi_mode,
        fs_abi,
    }) {
        Ok(p) => p,
        Err(e) => {
            return ProbeCaseResult {
                id: "ADV-ENV-SMUGGLE",
                name: "hostile_ambient_env_scrubbed",
                outcome: ProbeOutcome::Fail,
                reason: Some("compile_failed".into()),
                detail: e,
                notes: Vec::new(),
            };
        }
    };

    if let Some(bin) = box_bin {
        let spec_file = wd.path.join("env_smuggle.json");
        let _ = fs::write(&spec_file, pol.to_canonical_json());
        match Command::new(bin)
            .args(["exec", &spec_file.to_string_lossy()])
            .env("LD_PRELOAD", "/tmp/nonexistent_preload.so")
            .env("LD_LIBRARY_PATH", "/tmp")
            .env("GCONV_PATH", "/tmp")
            .env("SSH_AUTH_SOCK", "/tmp/fake_ssh.sock")
            .env("DBUS_SESSION_BUS_ADDRESS", "unix:path=/tmp/fake_bus")
            .env("DBUS_SYSTEM_BUS_ADDRESS", "unix:path=/tmp/fake_sysbus")
            .env("PYTHONPATH", "/tmp")
            .env("BASH_ENV", "/tmp/evil.sh")
            .output()
        {
            Ok(out)
                if out.status.code() == Some(0)
                    && String::from_utf8_lossy(&out.stdout).contains("ADV_ENV_SMUGGLE_OK") =>
            {
                ProbeCaseResult {
                    id: "ADV-ENV-SMUGGLE",
                    name: "hostile_ambient_env_scrubbed",
                    outcome: ProbeOutcome::Pass,
                    reason: None,
                    detail:
                        "all 8 hostile ambient LD/IPC/interpreter env vars scrubbed before execve"
                            .into(),
                    notes: Vec::new(),
                }
            }
            Ok(out) => ProbeCaseResult {
                id: "ADV-ENV-SMUGGLE",
                name: "hostile_ambient_env_scrubbed",
                outcome: ProbeOutcome::Fail,
                reason: Some("env_smuggle_failed".into()),
                detail: format!(
                    "rc={:?} stderr={}",
                    out.status.code(),
                    String::from_utf8_lossy(&out.stderr).trim()
                ),
                notes: Vec::new(),
            },
            Err(e) => ProbeCaseResult {
                id: "ADV-ENV-SMUGGLE",
                name: "hostile_ambient_env_scrubbed",
                outcome: ProbeOutcome::Fail,
                reason: Some("spawn_failed".into()),
                detail: e.to_string(),
                notes: Vec::new(),
            },
        }
    } else {
        match run_jailed(&pol) {
            Ok(sum)
                if sum.exit_code == 0
                    && String::from_utf8_lossy(&sum.stdout).contains("ADV_ENV_SMUGGLE_OK") =>
            {
                ProbeCaseResult {
                    id: "ADV-ENV-SMUGGLE",
                    name: "hostile_ambient_env_scrubbed",
                    outcome: ProbeOutcome::Pass,
                    reason: None,
                    detail: "child observed strictly explicit policy env map".into(),
                    notes: Vec::new(),
                }
            }
            Ok(sum) => ProbeCaseResult {
                id: "ADV-ENV-SMUGGLE",
                name: "hostile_ambient_env_scrubbed",
                outcome: ProbeOutcome::Fail,
                reason: Some("env_smuggle_failed".into()),
                detail: format!("exit_code={}", sum.exit_code),
                notes: Vec::new(),
            },
            Err(e) => ProbeCaseResult {
                id: "ADV-ENV-SMUGGLE",
                name: "hostile_ambient_env_scrubbed",
                outcome: ProbeOutcome::Fail,
                reason: Some("jail_error".into()),
                detail: e.to_string(),
                notes: Vec::new(),
            },
        }
    }
}

fn probe_tcp_v4(work_dir: &str, detected_abi: u32, driver_path: &str) -> ProbeCaseResult {
    if detected_abi < 4 {
        return skipped_case(
            "ADV-TCP-V4",
            "abi_v4_tcp_allowlist_and_denial",
            "requires_abi_4",
            &format!("host Landlock ABI {detected_abi} < 4"),
        );
    }
    if !python_driver_available(driver_path) {
        return skipped_case(
            "ADV-TCP-V4",
            "abi_v4_tcp_allowlist_and_denial",
            "python3_unavailable",
            "python3 probe driver missing",
        );
    }
    let wd = match ProbeTempDir::create(work_dir, "tcpv4") {
        Ok(d) => d,
        Err(e) => {
            return ProbeCaseResult {
                id: "ADV-TCP-V4",
                name: "abi_v4_tcp_allowlist_and_denial",
                outcome: ProbeOutcome::Fail,
                reason: Some("setup_failed".into()),
                detail: e,
                notes: Vec::new(),
            };
        }
    };
    let allowed = wd.path.join("allowed");
    let _ = fs::create_dir_all(&allowed);

    // Ephemeral port 0 listeners so there are zero hardcoded port collisions.
    let allow_conn_listener = match TcpListener::bind("127.0.0.1:0") {
        Ok(l) => l,
        Err(e) => {
            return ProbeCaseResult {
                id: "ADV-TCP-V4",
                name: "abi_v4_tcp_allowlist_and_denial",
                outcome: ProbeOutcome::Fail,
                reason: Some("bind_failed".into()),
                detail: format!("allow_conn bind: {e}"),
                notes: Vec::new(),
            };
        }
    };
    let deny_conn_listener = match TcpListener::bind("127.0.0.1:0") {
        Ok(l) => l,
        Err(e) => {
            return ProbeCaseResult {
                id: "ADV-TCP-V4",
                name: "abi_v4_tcp_allowlist_and_denial",
                outcome: ProbeOutcome::Fail,
                reason: Some("bind_failed".into()),
                detail: format!("deny_conn bind: {e}"),
                notes: Vec::new(),
            };
        }
    };
    let allow_conn_port = allow_conn_listener.local_addr().unwrap().port();
    let deny_conn_port = deny_conn_listener.local_addr().unwrap().port();

    // Reserve two distinct ephemeral ports for child bind checks, then release before child runs.
    let (allow_bind_port, deny_bind_port) = {
        let b1 = TcpListener::bind("127.0.0.1:0").unwrap();
        let b2 = TcpListener::bind("127.0.0.1:0").unwrap();
        (
            b1.local_addr().unwrap().port(),
            b2.local_addr().unwrap().port(),
        )
    };

    // Probe host IPv6 loopback availability (clean sub-check annotation if disabled).
    let ipv6_deny_listener = TcpListener::bind("[::1]:0").ok();
    let ipv6_deny_port = ipv6_deny_listener
        .as_ref()
        .and_then(|l| l.local_addr().ok())
        .map(|a| a.port())
        .unwrap_or(0);

    let script = format!(
        r#"
import errno, socket, sys

# 1. Allowed TCP bind succeeds.
s_ok_b = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s_ok_b.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s_ok_b.bind(("127.0.0.1", {allow_bind_port}))
s_ok_b.close()

# 2. Denied TCP bind fails with EACCES.
s_no_b = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
try:
    s_no_b.bind(("127.0.0.1", {deny_bind_port}))
    sys.exit(41)
except OSError as e:
    assert e.errno == errno.EACCES, f"deny bind errno {{e.errno}}"
finally:
    s_no_b.close()

# 3. Allowed TCP connect succeeds.
s_ok_c = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s_ok_c.settimeout(2.0)
s_ok_c.connect(("127.0.0.1", {allow_conn_port}))
s_ok_c.close()

# 4. Denied TCP connect fails with EACCES.
s_no_c = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s_no_c.settimeout(2.0)
try:
    s_no_c.connect(("127.0.0.1", {deny_conn_port}))
    sys.exit(42)
except OSError as e:
    assert e.errno == errno.EACCES, f"deny connect errno {{e.errno}}"
finally:
    s_no_c.close()

# 5. Optional IPv6 loopback denied connect sub-check.
if {ipv6_deny_port} > 0:
    s_v6 = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    s_v6.settimeout(2.0)
    try:
        s_v6.connect(("::1", {ipv6_deny_port}))
        sys.exit(43)
    except OSError as e:
        assert e.errno == errno.EACCES, f"deny v6 connect errno {{e.errno}}"
    finally:
        s_v6.close()

# 6. Non-fatal informational IPPROTO_MPTCP (262) host availability diagnostic.
mptcp_avail = False
try:
    sm = socket.socket(socket.AF_INET, socket.SOCK_STREAM, 262)
    sm.close()
    mptcp_avail = True
except OSError:
    mptcp_avail = False

print(f"ADV_TCP_V4_OK mptcp={{mptcp_avail}}")
"#
    );

    let pol = match build_py_policy(PyProbeCfg {
        cwd: &allowed.to_string_lossy(),
        fs_rules: vec![
            FsRuleSpec {
                path: "/usr".into(),
                access: AccessPreset::Rx,
            },
            FsRuleSpec {
                path: allowed.to_string_lossy().into_owned(),
                access: AccessPreset::Rw,
            },
        ],
        script: &script,
        scope: ScopeSpec {
            abstract_unix_socket: false,
            signal: false,
        },
        net: NetSpec {
            mode: NetMode::AllowlistTcp,
            bind_ports: vec![allow_bind_port],
            connect_ports: vec![allow_conn_port],
        },
        limits: LimitsSpec::default(),
        env: BTreeMap::new(),
        abi_mode: AbiMode::Strict,
        fs_abi: 3,
    }) {
        Ok(p) => p,
        Err(e) => {
            return ProbeCaseResult {
                id: "ADV-TCP-V4",
                name: "abi_v4_tcp_allowlist_and_denial",
                outcome: ProbeOutcome::Fail,
                reason: Some("compile_failed".into()),
                detail: e,
                notes: Vec::new(),
            };
        }
    };

    let res = run_jailed(&pol);
    drop((allow_conn_listener, deny_conn_listener, ipv6_deny_listener));

    match res {
        Ok(sum) => {
            let stdout = String::from_utf8_lossy(&sum.stdout);
            if sum.exit_code == 0 && stdout.contains("ADV_TCP_V4_OK") {
                let mut notes = Vec::new();
                if ipv6_deny_port == 0 {
                    notes.push("ipv6_loopback_unavailable_skipped_subcheck".into());
                }
                let mptcp_supported = stdout.contains("mptcp=True");
                notes.push(format!(
                    "mptcp_socket_supported={mptcp_supported} (Landlock ABI v4-v6 mediates IPPROTO_TCP only; IPPROTO_MPTCP=262, SCTP, SMC, and UDP are unmediated and MPTCP can fall back to plain TCP)"
                ));
                ProbeCaseResult {
                    id: "ADV-TCP-V4",
                    name: "abi_v4_tcp_allowlist_and_denial",
                    outcome: ProbeOutcome::Pass,
                    reason: None,
                    detail: format!(
                        "ephemeral bind={allow_bind_port} connect={allow_conn_port} allowed; non-allowlisted ipv4/ipv6 denied with EACCES"
                    ),
                    notes,
                }
            } else {
                ProbeCaseResult {
                    id: "ADV-TCP-V4",
                    name: "abi_v4_tcp_allowlist_and_denial",
                    outcome: ProbeOutcome::Fail,
                    reason: Some("tcp_probe_failed".into()),
                    detail: format!(
                        "exit_code={} stderr={}",
                        sum.exit_code,
                        String::from_utf8_lossy(&sum.stderr).trim()
                    ),
                    notes: Vec::new(),
                }
            }
        }
        Err(e) => ProbeCaseResult {
            id: "ADV-TCP-V4",
            name: "abi_v4_tcp_allowlist_and_denial",
            outcome: ProbeOutcome::Fail,
            reason: Some("jail_error".into()),
            detail: e.to_string(),
            notes: Vec::new(),
        },
    }
}

fn probe_scope_v6(work_dir: &str, detected_abi: u32, driver_path: &str) -> ProbeCaseResult {
    if detected_abi < 6 {
        return skipped_case(
            "ADV-SCOPE-V6",
            "abi_v6_signal_and_abstract_unix_scope",
            "requires_abi_6",
            &format!("host Landlock ABI {detected_abi} < 6"),
        );
    }
    if !python_driver_available(driver_path) {
        return skipped_case(
            "ADV-SCOPE-V6",
            "abi_v6_signal_and_abstract_unix_scope",
            "python3_unavailable",
            "python3 probe driver missing",
        );
    }
    let wd = match ProbeTempDir::create(work_dir, "scopev6") {
        Ok(d) => d,
        Err(e) => {
            return ProbeCaseResult {
                id: "ADV-SCOPE-V6",
                name: "abi_v6_signal_and_abstract_unix_scope",
                outcome: ProbeOutcome::Fail,
                reason: Some("setup_failed".into()),
                detail: e,
                notes: Vec::new(),
            };
        }
    };
    let allowed = wd.path.join("allowed");
    let _ = fs::create_dir_all(&allowed);

    let seq = PROBE_SEQ.fetch_add(1, Ordering::Relaxed);
    let outside_sock = format!("llb_audit_out_{}_{seq}", std::process::id());
    let intra_sock = format!("llb_audit_in_{}_{seq}", std::process::id());

    // Spawn RAII-guarded sacrificial outside process hosting an abstract AF_UNIX socket.
    // Never target the supervisor PID so any scope regression reports Fail instead of killing the auditor.
    let sac_script = r#"
import socket, sys, time
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.bind(b"\x00" + sys.argv[1].encode("ascii"))
s.listen(2)
print("SAC_READY", flush=True)
time.sleep(30)
"#;
    let mut sac_child = match Command::new(driver_path)
        .args(["-I", "-S", "-c", sac_script, &outside_sock])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(c) => SacrificialChild { child: c },
        Err(e) => {
            return ProbeCaseResult {
                id: "ADV-SCOPE-V6",
                name: "abi_v6_signal_and_abstract_unix_scope",
                outcome: ProbeOutcome::Fail,
                reason: Some("sacrificial_spawn_failed".into()),
                detail: e.to_string(),
                notes: Vec::new(),
            };
        }
    };

    let ready_ok = sac_child.child.stdout.take().is_some_and(|out| {
        let mut reader = BufReader::new(out);
        let mut line = String::new();
        reader.read_line(&mut line).is_ok() && line.trim() == "SAC_READY"
    });
    if !ready_ok {
        return ProbeCaseResult {
            id: "ADV-SCOPE-V6",
            name: "abi_v6_signal_and_abstract_unix_scope",
            outcome: ProbeOutcome::Fail,
            reason: Some("sacrificial_not_ready".into()),
            detail: "sacrificial helper did not signal readiness".into(),
            notes: Vec::new(),
        };
    }

    let sac_pid = sac_child.pid();
    let jail_script = format!(
        r#"
import errno, os, signal, socket, sys

# 1. Cross-domain SIGTERM to sacrificial outside process must fail with EPERM.
try:
    os.kill({sac_pid}, signal.SIGTERM)
    sys.exit(51)
except OSError as e:
    assert e.errno == errno.EPERM, f"kill errno {{e.errno}}"

# 2. Cross-domain connect to outside abstract AF_UNIX socket must fail with EPERM.
c_out = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
try:
    c_out.connect(b"\x00" + "{outside_sock}".encode("ascii"))
    sys.exit(52)
except OSError as e:
    assert e.errno == errno.EPERM, f"abstract unix errno {{e.errno}}"
finally:
    c_out.close()

# 3. Intra-jail abstract AF_UNIX socket bind + connect must succeed.
srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
srv.bind(b"\x00" + "{intra_sock}".encode("ascii"))
srv.listen(1)
cli = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
cli.connect(b"\x00" + "{intra_sock}".encode("ascii"))
conn, _ = srv.accept()
conn.close()
cli.close()
srv.close()
print("ADV_SCOPE_V6_OK")
"#
    );

    let pol = match build_py_policy(PyProbeCfg {
        cwd: &allowed.to_string_lossy(),
        fs_rules: vec![
            FsRuleSpec {
                path: "/usr".into(),
                access: AccessPreset::Rx,
            },
            FsRuleSpec {
                path: allowed.to_string_lossy().into_owned(),
                access: AccessPreset::Rw,
            },
        ],
        script: &jail_script,
        scope: ScopeSpec {
            abstract_unix_socket: true,
            signal: true,
        },
        net: NetSpec {
            mode: NetMode::Unrestricted,
            bind_ports: vec![],
            connect_ports: vec![],
        },
        limits: LimitsSpec::default(),
        env: BTreeMap::new(),
        abi_mode: AbiMode::Strict,
        fs_abi: 3,
    }) {
        Ok(p) => p,
        Err(e) => {
            return ProbeCaseResult {
                id: "ADV-SCOPE-V6",
                name: "abi_v6_signal_and_abstract_unix_scope",
                outcome: ProbeOutcome::Fail,
                reason: Some("compile_failed".into()),
                detail: e,
                notes: Vec::new(),
            };
        }
    };

    let run_res = run_jailed(&pol);
    let sac_survived = sac_child.is_alive();
    drop(sac_child);

    match run_res {
        Ok(sum)
            if sum.exit_code == 0
                && sum.outcome == LifecycleOutcome::Exited(0)
                && sac_survived
                && String::from_utf8_lossy(&sum.stdout).contains("ADV_SCOPE_V6_OK") =>
        {
            ProbeCaseResult {
                id: "ADV-SCOPE-V6",
                name: "abi_v6_signal_and_abstract_unix_scope",
                outcome: ProbeOutcome::Pass,
                reason: None,
                detail: format!(
                    "outside signal to sacrificial pid {sac_pid} and outside abstract AF_UNIX denied with EPERM; intra-jail abstract AF_UNIX succeeded"
                ),
                notes: Vec::new(),
            }
        }
        Ok(sum) => ProbeCaseResult {
            id: "ADV-SCOPE-V6",
            name: "abi_v6_signal_and_abstract_unix_scope",
            outcome: ProbeOutcome::Fail,
            reason: Some("scope_probe_failed".into()),
            detail: format!(
                "exit_code={} sac_survived={} stderr={}",
                sum.exit_code,
                sac_survived,
                String::from_utf8_lossy(&sum.stderr).trim()
            ),
            notes: Vec::new(),
        },
        Err(e) => ProbeCaseResult {
            id: "ADV-SCOPE-V6",
            name: "abi_v6_signal_and_abstract_unix_scope",
            outcome: ProbeOutcome::Fail,
            reason: Some("jail_error".into()),
            detail: e.to_string(),
            notes: Vec::new(),
        },
    }
}

pub fn run_adversarial_probe_suite(work_dir: &str) -> ProbeSuiteReport {
    let detected_abi = probe_landlock_abi().unwrap_or(0);
    let bin = discover_box_binary();
    run_adversarial_probe_suite_with_config(work_dir, detected_abi, PYTHON3_PATH, bin.as_deref())
}

pub fn run_adversarial_probe_suite_with_config(
    work_dir: &str,
    detected_abi: u32,
    driver_path: &str,
    box_bin: Option<&Path>,
) -> ProbeSuiteReport {
    let driver_available = python_driver_available(driver_path);
    let cases = vec![
        probe_json_fuzz(),
        run_symlink_race_probe_inner(work_dir, pin_path_no_symlinks),
        probe_path_traversal(work_dir, detected_abi, driver_path),
        probe_fd_leak(work_dir, detected_abi, driver_path, box_bin),
        probe_env_smuggle(work_dir, detected_abi, driver_path, box_bin),
        probe_tcp_v4(work_dir, detected_abi, driver_path),
        probe_scope_v6(work_dir, detected_abi, driver_path),
    ];

    let passed = cases
        .iter()
        .filter(|c| c.outcome == ProbeOutcome::Pass)
        .count();
    let failed = cases
        .iter()
        .filter(|c| c.outcome == ProbeOutcome::Fail)
        .count();
    let skipped = cases
        .iter()
        .filter(|c| c.outcome == ProbeOutcome::Skipped)
        .count();

    ProbeSuiteReport {
        detected_abi,
        driver_available,
        passed,
        failed,
        skipped,
        cases,
    }
}
