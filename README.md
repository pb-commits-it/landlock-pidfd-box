# landlock-pidfd-box

`landlock-pidfd-box` is an unprivileged Linux process-confinement sandbox crate and CLI combining Linux Landlock LSM (ABI v1–v6) with `pidfd`-based process supervision (`clone3(CLONE_PIDFD)`, `pidfd_send_signal`, `waitid(P_PIDFD, WEXITED)`). It compiles strict JSON sandbox policies into minimal Landlock rulesets, pins every `fs_rules` path and `exec.cwd` without following symlinks (`exec.path` is checked lexically against `rx`/`rwx` rules and executed by path after `landlock_restrict_self`, so Landlock enforces `EXECUTE` on the resolved target), enforces pre-exec hardening (`PR_SET_NO_NEW_PRIVS`, `close_range`, `prlimit64`, cleared environment), supervises child timeouts and signals without PID-reuse races or zombie leaks, and builds completely offline with zero third-party dependencies.

## Architecture and TCB Boundaries

The workspace contains two crates and zero external crates in `Cargo.lock`:

- **`crates/landlock-pidfd-policy`** (`#![forbid(unsafe_code)]`, pure Rust, platform-independent):
  - `json`: Strict bounded RFC 8259 JSON parser (`MAX_JSON_BYTES = 65_536`, `MAX_JSON_DEPTH = 8`, `MAX_JSON_TOKENS = 4_096`) and canonical serializer (`to_canonical_json`). Rejects duplicate keys, non-integer numbers, unescaped control characters, and trailing tokens.
  - `policy`: Policy schema (`PolicySpec`, `ExecSpec`, `FsRuleSpec`, `NetSpec`, `ScopeSpec`, `LimitsSpec`), strict schema decoding (`PolicySpec::from_json_value`, rejecting unknown fields via `ParseError::UnknownField`), and static verifier (`policy::compile` -> `CompiledPolicy`). Rejects `/` and non-canonical paths, rejects `/dev` directory rules outside the five allowlisted virtual character devices, detects duplicate paths, `AncestorWidensChild`, and `RedundantChildRule`, enforces lexical `exec.path` (`rx`/`rwx`) and `exec.cwd` coverage, requires `clear_env: true` (host environment is never inherited), rejects dangerous linker (`LD_*`, `GCONV_PATH`, `HOSTALIASES`, `LOCALDOMAIN`, `RES_OPTIONS`) and IPC-discovery environment variables unless opted in (`PolicyError::DangerousEnvKey`, exit `65`), and validates TCP port and resource bounds.
  - `abi`: Landlock ABI v1–v6 negotiator (`abi::negotiate` -> `NegotiatedPlan`). Clamps kernels newer than v6 to `MAX_SUPPORTED_ABI = 6`, computes the exact `landlock_ruleset_attr` byte size (`8`, `16`, or `24`), fails closed on ABI `0` (`AbiError::LandlockUnavailable`) in all modes, requires `LANDLOCK_ACCESS_FS_TRUNCATE` (`fs_abi = 3`, kernel ABI >= 3) plus requested network/scope rights in `strict` mode, and emits structured `DowngradeEntry` records in `best_effort` mode while still enforcing `min_abi`.
  - `lifecycle`: Supervisor state machine (`PidfdLifecycle`: `Starting` -> `Running` -> `GraceSignaled` / `KillSignaled` -> `Reaped`), `LifecycleOutcome`, 16-byte little-endian `ChildStageError` wire format for `ChildStage`, and bounded `StdioCapture`. Enforces that no signal may be sent after `Reaped`.
  - `oracle`: Independent set-theoretic reference oracle (`decide`, `ProbeOp`, `OracleVerdict`) sharing zero bitmask constants with `abi` or `policy`, while `evaluate_plan` maps production `NegotiatedPlan`s onto the same probes (reusing `abi`'s four TCP/scope bit constants) for the 10,000-case seeded differential check.
- **`landlock-pidfd-box`** (root crate, `#![deny(unsafe_code)]` in `src/lib.rs`, `#![forbid(unsafe_code)]` in `src/main.rs`, `src/runner.rs`, and `src/sys/uapi.rs`):
  - `src/main.rs`: CLI entrypoint (`check`, `plan`, `preflight`, `exec`). Caps spec reads from files or stdin to `65_537` bytes before parsing.
  - `src/runner.rs`: Symlink-free path pinning (`pin_path_no_symlinks`), ruleset construction (`build_ruleset`), `SysOps`-abstracted supervisor loop (`run_jailed`, `run_with_sys`), bounded stdio draining, RAII `SupervisedChild` kill-and-reap guard, and host `preflight` (`PF-01`..`PF-08`).
  - `src/sys/mod.rs`: `SysOps` trait, live `LinuxSysOps`, deterministic `MockSysOps` / `MockSyscall` / `MockPollAction` simulator, `parse_kernel_ge_6_9`, and `evaluate_fallback_gate_read`.
  - `src/sys/uapi.rs`: Linux `x86_64` and `aarch64` syscall numbers, architecture-specific `openat` flags, `#[repr(C)]` / `#[repr(C, packed)]` UAPI structs (`LandlockRulesetAttr` 24 B, packed `LandlockPathBeneathAttr` 12 B, `LandlockNetPortAttr` 16 B, `CloneArgs` 88 B, `SigInfo` 128 B, `PollFd` 8 B, `RLimit64` 16 B, `SigSet` 128 B, `SigAction` 152 B), `dev_major`/`dev_minor`, and compile-time size/alignment/offset assertions.
  - `src/sys/linux.rs`: The sole module permitted to contain `unsafe` (`#![allow(unsafe_code)]`, `#![deny(unsafe_op_in_unsafe_fn)]`), bounded to `<= 350` non-blank/non-comment lines by static test. Houses raw syscall wrappers, `probe_landlock_abi`, `SignalMaskGuard`, `clone3(CLONE_PIDFD)` (plus opt-in gate-pipe `ENOSYS` fallback), and the 8-stage async-signal-safe pre-exec child path.

### Enforcement Pipeline

1. **Path Pinning (`pin_path_no_symlinks`)**: Walks from `/` one component at a time using `openat` with `O_PATH | O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC` for intermediate directories and `O_PATH | O_NOFOLLOW | O_CLOEXEC` for the leaf. Inspects `fstat` metadata: rejects symlinks (`S_IFLNK`), `/dev` directories, FIFOs, sockets, and block devices; permits regular files with file-eligible access bits only (avoiding kernel `EINVAL`); and permits only `/dev/null` (1:3), `/dev/zero` (1:5), `/dev/full` (1:7), `/dev/random` (1:8), and `/dev/urandom` (1:9) after verifying both canonical path and `st_rdev` major:minor with `EXECUTE` stripped.
2. **Pre-Exec Child Sequence (`src/sys/linux.rs`)**: All signals are blocked across `clone3(CLONE_PIDFD)`. The child runs strictly async-signal-safe syscalls across eight ordered stages (`ChildStage`):
   1. `SignalAndPgid`: Reset signals `1..=31` (except `SIGKILL`, `SIGSTOP`) to `SIG_DFL`, clear signal mask, and optionally `setpgid(0, 0)` when `isolate_pgid` is enabled.
   2. `Chdir`: `fchdir` onto the pinned symlink-free working directory descriptor and close it.
   3. `StdioDup`: `dup3` `/dev/null` onto fd `0` and stdout/stderr pipes onto fds `1` and `2` (all source descriptors normalized `>= 3` before clone).
   4. `NoNewPrivs`: `prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)`.
   5. `RestrictSelf`: `landlock_restrict_self(ruleset_fd, 0)` and close `ruleset_fd`.
   6. `CloseRange`: `close_range(3, u32::MAX, CLOSE_RANGE_CLOEXEC)` so every descriptor `>= 3` (including the error pipe and any inherited non-`CLOEXEC` descriptors) closes atomically on `execve`.
   7. `Prlimit`: `prlimit64` equal soft/hard caps for `RLIMIT_CORE` (`0` when `disable_core_dumps` is true), `RLIMIT_FSIZE`, `RLIMIT_CPU`, `RLIMIT_AS`, and `RLIMIT_NOFILE`.
   8. `Execve`: `execve` with parent-prepared NUL-terminated strings and cleared `envp`. Any stage failure writes a 16-byte `ChildStageError` to the error pipe and calls `_exit(126)`.
3. **Race-Free `pidfd` Supervision (`src/runner.rs`)**: Refuses to spawn if `SIGCHLD` is `SIG_IGN` or `SA_NOCLDWAIT`. Polls `pidfd`, error pipe, stdout/stderr pipes, and `signalfd` (`SIGINT`, `SIGTERM`, `SIGHUP`) against a monotonic deadline. On timeout or supervisor signal, sends direct `pidfd_send_signal(pidfd, sig, 0)` first (catching children that changed their own process group), then—if `isolate_pgid` is set—signals the process group via `pidfd_send_signal(..., PIDFD_SIGNAL_PROCESS_GROUP)` on Linux >= 6.9 (falling back to `kill(-child_pid, sig)` on `EINVAL`/`ENOSYS`/`EOPNOTSUPP`) or `kill(-child_pid, sig)` on Linux < 6.9, strictly before `waitid(P_PIDFD, WEXITED)` and `close(pidfd)`. Pipe reads are bounded per poll turn (8 reads / 64 KiB / deadline) and post-reap (16 reads / 128 KiB / 25 ms with unconditional close) so continuous output or escaped descendants cannot starve timeouts or hang supervision.

## CLI Usage

```text
Usage:
  landlock-pidfd-box check <spec.json | ->
  landlock-pidfd-box plan <spec.json | -> [--strict] [--kernel-abi <N>]
  landlock-pidfd-box preflight --work-dir <path>
  landlock-pidfd-box exec <spec.json | -> [--strict]
```

Additional flags:
- `-h`, `--help`: Print usage text to stdout and exit `0`.
- `-V`, `--version`: Print `landlock-pidfd-box 0.1.0` to stdout and exit `0`.
- `--spec <path>`: Optional flag form for `<spec.json | ->` accepted by `check`, `plan`, and `exec`. Passing `-` reads the JSON policy from stdin (capped at 65,536 valid bytes).
- `--strict`: Overrides `abi_mode` to `"strict"` in `plan` and `exec`.
- `--kernel-abi <N>`: Simulates kernel Landlock ABI `N` in `plan` instead of probing the running kernel.

### Example Policy (`policy.json`)

```json
{
  "schema_version": 1,
  "abi_mode": "strict",
  "fs_abi": 3,
  "min_abi": null,
  "scope": {
    "abstract_unix_socket": true,
    "signal": true
  },
  "exec": {
    "path": "/usr/bin/env",
    "argv": ["env"],
    "cwd": "/srv/jail/work",
    "clear_env": true,
    "allow_ld_env": false,
    "allow_ipc_env": false,
    "env": {
      "LC_ALL": "C"
    }
  },
  "fs_rules": [
    { "path": "/usr", "access": "rx" },
    { "path": "/srv/jail/work", "access": "rw" }
  ],
  "net": {
    "mode": "deny_all_tcp",
    "bind_ports": [],
    "connect_ports": []
  },
  "limits": {
    "timeout_ms": 5000,
    "kill_grace_ms": 500,
    "isolate_pgid": true
  }
}
```

### Example Commands

```bash
# Verify host prerequisites on an unprivileged local ext4 working directory
./target/release/landlock-pidfd-box preflight --work-dir /srv/jail/work

# Parse, statically verify, and print canonical policy JSON
./target/release/landlock-pidfd-box check policy.json

# Inspect the negotiated Landlock ruleset plan (live kernel or simulated ABI)
./target/release/landlock-pidfd-box plan policy.json --strict
./target/release/landlock-pidfd-box plan policy.json --kernel-abi 6

# Execute the sandboxed process and emit canonical RunSummary JSON on stdout
./target/release/landlock-pidfd-box exec policy.json --strict
```

### Policy Schema Reference

| Field | Values / Bounds | Default |
|---|---|---|
| `schema_version` | `1` (required) | — |
| `abi_mode` | `"strict"` \| `"best_effort"` (required) | — |
| `fs_abi` | `1..=3` (`strict` mode requires `3`) | `3` |
| `min_abi` | `null` or `1..=6` | `null` (floor `1`) |
| `scope.abstract_unix_socket`, `scope.signal` | boolean (ABI v6) | `true`, `true` |
| `exec.path`, `exec.cwd`, `exec.argv` | canonical paths (<= 4096 B, <= 64 components), 1..=128 argv (<= 32 KiB) | required |
| `exec.clear_env` | must be `true` (`false` rejected; host env never inherited) | `true` |
| `exec.env` | string map: max 64 entries, `sum(len(k) + len(v) + 1) <= 16 KiB`, keys `[A-Za-z_][A-Za-z0-9_]*`, NUL-free values | `{}` |
| `exec.allow_ld_env`, `exec.allow_ipc_env` | opt-in flags permitting linker / IPC-discovery keys in `exec.env` (otherwise rejected with `DangerousEnvKey`, exit `65`) | `false`, `false` |
| `fs_rules[]` | 1..=128 rules `{ path, access }` with `access` in `"ro" \| "rx" \| "rw" \| "rwx"` | required |
| `net.mode` | `"unrestricted"` \| `"deny_all_tcp"` \| `"allowlist_tcp"` | `"unrestricted"` |
| `net.bind_ports`, `net.connect_ports` | TCP ports `1..=65535` (max 32 each, 64 total; empty unless `allowlist_tcp`) | `[]`, `[]` |
| `limits.timeout_ms` | `1..=300_000` | `5000` |
| `limits.kill_grace_ms` | `0..=min(10_000, timeout_ms)` | `0` |
| `limits.isolate_pgid` | boolean | `true` |
| `limits.allow_clone3_enosys_fallback` | boolean (opt-in gate-pipe `fork`+`pidfd_open` fallback on `ENOSYS`) | `false` |
| `limits.max_stdout_bytes`, `limits.max_stderr_bytes` | `0..=16_777_216` | `1_048_576` |
| `limits.rlimit_as_bytes` | `16 MiB..=4 GiB` | `256 MiB` |
| `limits.rlimit_cpu_secs` | `1..=300` | `ceil(timeout_ms / 1000)` clamped to `1..=300` |
| `limits.rlimit_fsize_bytes` | `0..=256 MiB` | `16 MiB` |
| `limits.rlimit_nofile` | `16..=1024` | `64` |
| `limits.disable_core_dumps` | boolean (`RLIMIT_CORE = 0`) | `true` |

Access preset masks for `fs_abi = 3` (the default and `strict`-mode requirement, effective on kernel ABI v3–v6; at `fs_abi` `1` or `2`, `rw` dir is `0x11BE`/`0x31BE`, `rwx` dir is `0x11BF`/`0x31BF`, and file/safe-char-device masks omit `TRUNCATE` `0x4000`):
- `ro`: directory `0x000C` (`READ_FILE | READ_DIR`), file `0x0004`, safe char device `0x0004`.
- `rx`: directory `0x000D` (`EXECUTE | READ_FILE | READ_DIR`), file `0x0005`, safe char device `0x0004`.
- `rw`: directory `0x71BE` (read/write/create/remove/symlink/refer/truncate; excludes `EXECUTE` and special node creation `MAKE_CHAR`/`MAKE_SOCK`/`MAKE_FIFO`/`MAKE_BLOCK`), file `0x4006`, safe char device `0x4006`.
- `rwx`: directory `0x71BF`, file `0x4007`, safe char device `0x4006`.

### Exit Codes

| Exit Code | Meaning |
|---|---|
| `0` | Success (`check`, `plan`, `preflight` with `PF-01..PF-07` passing, `-h`/`-V`, or `exec` child exited `0`). |
| `1` | `exec` child exited with a non-zero exit status (exact status reported in JSON `reaped_si_status`). |
| `64` | CLI usage error, invalid UTF-8 argument, I/O error reading spec, or JSON parse error (`ParseError`). |
| `65` | Static policy validation/compilation error (`PolicyError`). |
| `66` | Path pinning error (`PinError`: symlink component/target, forbidden `/dev` directory, unsupported file type). |
| `67` | Landlock ABI negotiation error (`AbiError`: Landlock unavailable / ABI `0`, below `min_abi`, strict-mode ABI refusal); `plan` also maps non-`ENOSYS`/`EOPNOTSUPP` ABI probe failures to `67`. |
| `68` | Runtime sandbox or supervisor error (`Clone3Unsupported`, `BadSigchldDisposition`, `RulesetFailed`, `SpawnFailed`, `ChildSetupFailed`, `ChildAlreadyReapedEchild`, `SupervisorSyscallFailed`, `PostReapSignalRejected`); in `exec`, ABI probe failures other than `ENOSYS`/`EOPNOTSUPP` (e.g., seccomp `EPERM`) map to `SupervisorSyscallFailed` (`68`). |
| `69` | `preflight` failed one or more required host checks (`PF-01`..`PF-07`). |
| `124` | Child timed out (`LifecycleOutcome::TimedOut`, including exits during the `kill_grace_ms` window). |
| `128 + sig` | Child terminated by signal `sig` (`Signaled`) or supervisor interrupted by `SIGINT`/`SIGTERM`/`SIGHUP` (`InterruptedBySignal`). |

### Preflight Checks (`preflight --work-dir <path>`)

| ID | Severity | Check |
|---|---|---|
| `PF-01` | `required` | Linux on `x86_64` or `aarch64`. |
| `PF-02` | `required` | Unprivileged UID/EUID (`!= 0`) and `CAP_SYS_ADMIN` clear in `/proc/self/status` `CapEff`. |
| `PF-03` | `required` | `landlock` present in `/sys/kernel/security/lsm` and Landlock ABI >= 1. |
| `PF-04` | `required` | `prctl(PR_GET_NO_NEW_PRIVS)` supported. |
| `PF-05` | `required` | `pidfd_open`, `close_range(CLOSE_RANGE_CLOEXEC)`, `clone3(CLONE_PIDFD)`, and `waitid(P_PIDFD, WEXITED)` succeed. |
| `PF-06` | `required` | `--work-dir` resides on local `ext4` (`0xEF53`); rejects `overlayfs`, `NFS`, and `FUSE`. |
| `PF-07` | `required` | `--work-dir` is a canonical, symlink-free writable directory owned by effective UID. |
| `PF-08` | `warning_only` | Advisory scan (`probe_same_uid_ipc_endpoints`) for reachable same-UID pathname `AF_UNIX` sockets; emits `WARN_SAME_UID_IPC_ENDPOINTS` if found. |

## Library API

```rust
use std::collections::BTreeMap;

use landlock_pidfd_box::sys::linux::probe_landlock_abi;
use landlock_pidfd_box::{preflight, run_jailed};
use landlock_pidfd_policy::{
    abi, policy, AbiMode, AccessPreset, ExecSpec, FsRuleSpec, LimitsSpec, NetMode, NetSpec,
    PolicySpec, ScopeSpec,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let report = preflight("/srv/jail/work");
    assert!(report.passed_required);

    let spec = PolicySpec {
        schema_version: 1,
        abi_mode: AbiMode::Strict,
        fs_abi: 3,
        min_abi: None,
        scope: ScopeSpec::default(),
        exec: ExecSpec {
            path: "/usr/bin/env".into(),
            argv: vec!["env".into()],
            cwd: "/srv/jail/work".into(),
            clear_env: true,
            allow_ld_env: false,
            allow_ipc_env: false,
            env: BTreeMap::from([("LC_ALL".into(), "C".into())]),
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
            mode: NetMode::DenyAllTcp,
            bind_ports: Vec::new(),
            connect_ports: Vec::new(),
        },
        limits: LimitsSpec::default(),
    };

    let compiled = policy::compile(&spec)?;
    let kernel_abi = probe_landlock_abi().map_err(|e| format!("ABI probe errno {e}"))?;
    let plan = abi::negotiate(&compiled, kernel_abi)?;
    print!("{}", plan.to_canonical_json());

    let summary = run_jailed(&compiled)?;
    print!("{}", summary.to_canonical_json());
    Ok(())
}
```

Policies can also be loaded from JSON via `PolicySpec::from_json_str`. For deterministic unit tests without kernel syscalls, `landlock_pidfd_box::run_with_sys` accepts `MockSysOps`, and `landlock_pidfd_policy::{decide, evaluate_plan}` compare `NegotiatedPlan` evaluations against the set-theoretic reference oracle on `ProbeOp` queries.

## Kernel and Platform Requirements

- **Supported platforms**: `landlock-pidfd-box` live runner supports Linux `x86_64` and `aarch64` only (enforced at compile time). `landlock-pidfd-policy` is pure Rust with no OS syscalls.
- **Landlock LSM**: Requires a Linux kernel with Landlock enabled (`landlock` in `/sys/kernel/security/lsm`):
  - **ABI >= 1**: Minimum required to run (`abi = 0` always fails closed).
  - **ABI >= 3**: Required in `strict` mode to enforce `LANDLOCK_ACCESS_FS_TRUNCATE` (`0x4000`).
  - **ABI >= 4**: Required for TCP `bind`/`connect` port filtering (`deny_all_tcp`, `allowlist_tcp`).
  - **ABI >= 6**: Required for `scope.abstract_unix_socket` and `scope.signal` (enabled by default in `ScopeSpec`).
- **Process supervision**: Requires `clone3(CLONE_PIDFD)`, `pidfd_send_signal`, `waitid(P_PIDFD, WEXITED)`, `close_range(CLOSE_RANGE_CLOEXEC)`, `signalfd`, and `prlimit64`. On Linux >= 6.9, process-group signaling uses `pidfd_send_signal(..., PIDFD_SIGNAL_PROCESS_GROUP)` (with `kill(-pgid, sig)` fallback on `EINVAL`/`ENOSYS`/`EOPNOTSUPP`); on Linux < 6.9, it uses `kill(-pgid, sig)` strictly before `waitid`. Setting `limits.allow_clone3_enosys_fallback: true` enables a gate-pipe `fork` + `pidfd_open` fallback if `clone3` returns `ENOSYS`.

### Security Posture and Non-Goals

- **Pathname `AF_UNIX` IPC**: Landlock ABI v1–v6 does not mediate `connect(2)` to existing same-UID pathname `AF_UNIX` sockets (such as D-Bus, SSH agent, or container daemon sockets). Default policy compilation rejects common IPC-discovery environment variables (`PolicyError::DangerousEnvKey`, exit `65`, unless `allow_ipc_env` is set; host environment is never inherited) and `preflight` `PF-08` warns about reachable sockets, but pathname `AF_UNIX` access is not blocked by Landlock.
- **`exec.path` resolution**: Unlike `fs_rules` paths and `exec.cwd` (which are descriptor-pinned component-by-component with `O_NOFOLLOW`), `exec.path` is validated lexically against an `rx`/`rwx` rule and passed to `execve(2)` after `landlock_restrict_self`. Symlinks along `exec.path` are therefore resolved by the kernel under the active Landlock ruleset, which enforces `EXECUTE` on the resolved target.
- **ABI v5 `LANDLOCK_ACCESS_FS_IOCTL_DEV`**: Not handled in this release. As a static mitigation, the policy verifier rejects rules at or beneath `/dev` except the five allowlisted virtual character devices (`/dev/null`, `/dev/zero`, `/dev/full`, `/dev/random`, `/dev/urandom`), verified by `st_rdev` at pin time.
- **TCP-only network rules**: Landlock ABI v4–v6 restricts only TCP `bind(2)` and `connect(2)` ports. UDP, ICMP, raw sockets, and non-TCP traffic are not mediated (no network namespace is created).
- **Direct-`execve` W^X only**: Excluding `EXECUTE` from `rw` rules prevents direct `execve(2)` of files inside writable directories, but does not prevent executing scripts via an allowed interpreter or calling `mmap(PROT_EXEC)`.
- **No namespaces, seccomp-bpf, or cgroups**: Designed for unprivileged execution (`preflight` `PF-02` enforces non-root UID/EUID and no `CAP_SYS_ADMIN`, though `exec`/`run_jailed` does not itself refuse root UID). No mount/PID/user/network namespaces, seccomp filters, or cgroup process-tree kills are configured; descendants that call `setsid` or `setpgid` out of the child's process group are not tracked via cgroups, though the direct child is always signaled via `pidfd` and post-reap stdio draining is time- and byte-bounded.

## Offline Build and Verification

- **MSRV**: Rust `1.85.0` (Edition `2021`, `Cargo.lock` v4, zero external dependencies).
- **Live test prerequisites**: Linux `x86_64` or `aarch64` with Landlock enabled, unprivileged user, local `ext4` filesystem for `CARGO_TARGET_DIR` / `--work-dir` (set a short `CARGO_TARGET_DIR` if the checkout path is deeply nested so `AF_UNIX` test socket paths stay under `SUN_LEN`), and `/usr/bin/python3` + `/usr/bin/mkfifo` for live integration tests. Live ABI v4 and v6 tests dynamically check `probe_landlock_abi()` and skip gracefully on older kernels.

```bash
# Run the full offline verification suite (fmt, clippy -D warnings, debug/release tests,
# mutant discriminator tests, 20/20 bounded-drain live loop, hygiene & TCB checks)
./scripts/verify.sh

# Run workspace tests directly offline with locked Cargo.lock
cargo test --workspace --offline --locked
cargo test --workspace --features mutants --offline --locked

# Build the release binary offline
cargo build --release --offline --locked
```

## License

MIT License — Copyright (c) 2026 `pb-commits-it`. See `LICENSE`.
