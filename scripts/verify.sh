#!/usr/bin/env bash
set -euo pipefail
if (( BASH_VERSINFO[0] > 4 || (BASH_VERSINFO[0] == 4 && BASH_VERSINFO[1] >= 4) )); then
  shopt -s inherit_errexit
fi

# Hardened offline workspace verification entrypoint for landlock-pidfd-box v0.2.1.
# Works identically in git checkouts and .git-less source archives.

export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}"
export RAYON_NUM_THREADS="${RAYON_NUM_THREADS:-2}"
export RUST_TEST_THREADS="${RUST_TEST_THREADS:-2}"
export MAKEFLAGS="${MAKEFLAGS:--j2}"
export CARGO_NET_OFFLINE=true
export RUSTUP_AUTO_INSTALL=0
export LC_ALL=C
unset RUSTUP_TOOLCHAIN

REQUIRE_MSRV="${REQUIRE_MSRV:-0}"
SKIP_MSRV="${SKIP_MSRV:-0}"
VERIFY_STRICT_TREE="${VERIFY_STRICT_TREE:-0}"
VERIFY_PERF_BUDGET="${VERIFY_PERF_BUDGET:-0}"
VERIFY_PERF_STRICT="${VERIFY_PERF_STRICT:-0}"
VERIFY_EXPECT_RUSTC_RELEASE="${VERIFY_EXPECT_RUSTC_RELEASE:-}"
VERIFY_EXPECT_RUSTC_COMMIT="${VERIFY_EXPECT_RUSTC_COMMIT:-}"

for _flag_name in REQUIRE_MSRV SKIP_MSRV VERIFY_STRICT_TREE VERIFY_PERF_BUDGET VERIFY_PERF_STRICT; do
  _flag_val="${!_flag_name}"
  if [ "$_flag_val" != "0" ] && [ "$_flag_val" != "1" ]; then
    echo "FAIL: $_flag_name must be 0 or 1 (got '$_flag_val')" >&2
    exit 2
  fi
done

if [ "$REQUIRE_MSRV" = "1" ] && [ "$SKIP_MSRV" = "1" ]; then
  echo "FAIL: conflicting flags REQUIRE_MSRV=1 and SKIP_MSRV=1" >&2
  exit 2
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
MANIFEST_PATH="$ROOT_DIR/Cargo.toml"

if [ -n "${CARGO_TARGET_DIR:-}" ]; then
  case "$CARGO_TARGET_DIR" in
    /*) ;;
    *) CARGO_TARGET_DIR="$PWD/$CARGO_TARGET_DIR" ;;
  esac
  TARGET_BASE="$CARGO_TARGET_DIR"
else
  TARGET_BASE=""
fi

AMBIENT_HOME="${HOME:-}"
AMBIENT_CARGO_HOME="${CARGO_HOME:-}"

STD_PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
if [ -n "$AMBIENT_HOME" ] && [ -d "$AMBIENT_HOME/.cargo/bin" ]; then
  CLEAN_PATH="$AMBIENT_HOME/.cargo/bin:$STD_PATH"
  if ! command -v cargo >/dev/null 2>&1; then
    PATH="$AMBIENT_HOME/.cargo/bin:$PATH"
  fi
else
  CLEAN_PATH="$STD_PATH"
fi
if command -v cargo >/dev/null 2>&1; then
  CARGO_BIN_DIR="$(cd "$(dirname "$(command -v cargo)")" && pwd -P)"
  case "$CARGO_BIN_DIR" in
    /tmp|/tmp/*|/var/tmp|/var/tmp/*|/dev/shm|/dev/shm/*)
      echo "FAIL: refusing cargo binary located in temporary directory: $CARGO_BIN_DIR" >&2
      exit 1
      ;;
  esac
  case ":$CLEAN_PATH:" in
    *":$CARGO_BIN_DIR:"*) ;;
    *) CLEAN_PATH="$CARGO_BIN_DIR:$CLEAN_PATH" ;;
  esac
fi
RESOLVED_RUSTUP_HOME="${RUSTUP_HOME:-${AMBIENT_HOME}/.rustup}"

# Pre-check Python >= 3.11 with stdlib tomllib.
py_rc=0
python3 -I -B -c 'import sys, tomllib; sys.exit(0 if sys.version_info >= (3, 11) else 1)' >/dev/null 2>&1 || py_rc=$?
if [ "$py_rc" -ne 0 ]; then
  echo "FAIL: Python >= 3.11 with stdlib tomllib is required (Ubuntu 22.04 / RHEL 9 users: install python3.11+)" >&2
  exit 1
fi

# Short template avoids SUN_LEN overflow in AF_UNIX tests; fall back to /tmp for long TMPDIR.
WORK_TMP="$(mktemp -d "${TMPDIR:-/tmp}/lpb-v.XXXXXX")"
SHORT_TARGET_TMP=""
cleanup() {
  rm -rf "$WORK_TMP"
  if [ -n "$SHORT_TARGET_TMP" ]; then
    rm -rf "$SHORT_TARGET_TMP"
  fi
}
trap cleanup EXIT

mkdir -p "$WORK_TMP/cwd" "$WORK_TMP/home" "$WORK_TMP/cargo-home"

# Fail closed BEFORE any cargo/rustc call if effective ancestors carry cargo/toolchain/lint overrides.
# Personal $HOME/.cargo/config* and ambient $CARGO_HOME/config* are isolated away by `cd /` plus
# scratch HOME/CARGO_HOME in run_clean_cmd, so contributors with personal cargo configs keep working.
check_no_cargo_overrides_in_dir() {
  local d
  d="$(cd "$1" && pwd -P)"
  local p
  for p in \
    "$d/.cargo/config" \
    "$d/.cargo/config.toml" \
    "$d/rust-toolchain" \
    "$d/rust-toolchain.toml"; do
    if [ -e "$p" ] || [ -L "$p" ]; then
      echo "FAIL: forbidden repository cargo/toolchain override detected at $p" >&2
      exit 1
    fi
  done
}

check_no_ancestor_cargo_overrides() {
  local d
  d="$(cd "$1" && pwd -P)"
  while true; do
    local p
    for p in \
      "$d/.cargo/config" \
      "$d/.cargo/config.toml" \
      "$d/rust-toolchain" \
      "$d/rust-toolchain.toml"; do
      if [ -e "$p" ] || [ -L "$p" ]; then
        echo "FAIL: forbidden ancestor cargo/toolchain override detected at $p" >&2
        exit 1
      fi
    done
    if [ "$d" = "/" ]; then
      break
    fi
    d="$(dirname "$d")"
  done
}

check_no_ancestor_lint_overrides() {
  local d
  d="$(cd "$1" && pwd -P)"
  while true; do
    local p
    for p in \
      "$d/rustfmt.toml" \
      "$d/.rustfmt.toml" \
      "$d/clippy.toml" \
      "$d/.clippy.toml"; do
      if [ -e "$p" ] || [ -L "$p" ]; then
        echo "FAIL: forbidden ancestor fmt/clippy override detected at $p" >&2
        exit 1
      fi
    done
    if [ "$d" = "/" ]; then
      break
    fi
    d="$(dirname "$d")"
  done
}

check_no_cargo_overrides_in_dir "$ROOT_DIR"
check_no_ancestor_lint_overrides "$ROOT_DIR"
check_no_ancestor_cargo_overrides "$WORK_TMP/cwd"
check_no_ancestor_cargo_overrides "/"

if [ -n "$AMBIENT_HOME" ]; then
  for _ignored_cfg in "$AMBIENT_HOME/.cargo/config" "$AMBIENT_HOME/.cargo/config.toml"; do
    if [ -e "$_ignored_cfg" ] || [ -L "$_ignored_cfg" ]; then
      echo "  note: ignoring ambient cargo config at $_ignored_cfg (isolated via cd / and scratch HOME/CARGO_HOME)"
    fi
  done
fi
if [ -n "$AMBIENT_CARGO_HOME" ] && [ "$AMBIENT_CARGO_HOME" != "${AMBIENT_HOME}/.cargo" ]; then
  for _ignored_cfg in "$AMBIENT_CARGO_HOME/config" "$AMBIENT_CARGO_HOME/config.toml"; do
    if [ -e "$_ignored_cfg" ] || [ -L "$_ignored_cfg" ]; then
      echo "  note: ignoring ambient CARGO_HOME config at $_ignored_cfg (isolated via cd / and scratch HOME/CARGO_HOME)"
    fi
  done
fi

if [ -n "$TARGET_BASE" ]; then
  STABLE_TARGET="$TARGET_BASE/s"
  MSRV_TARGET="$TARGET_BASE/m"
else
  if [ "${#WORK_TMP}" -gt 55 ]; then
    SHORT_TARGET_TMP="$(mktemp -d "/tmp/lpb-t.XXXXXX")"
    STABLE_TARGET="$SHORT_TARGET_TMP/s"
    MSRV_TARGET="$SHORT_TARGET_TMP/m"
  else
    STABLE_TARGET="$WORK_TMP/s"
    MSRV_TARGET="$WORK_TMP/m"
  fi
fi
mkdir -p "$STABLE_TARGET" "$MSRV_TARGET"
if [ -n "$SHORT_TARGET_TMP" ]; then
  check_no_ancestor_cargo_overrides "$SHORT_TARGET_TMP"
fi
if [ -n "$TARGET_BASE" ]; then
  check_no_ancestor_cargo_overrides "$TARGET_BASE"
fi

if [ -e "$ROOT_DIR/build.rs" ] || [ -L "$ROOT_DIR/build.rs" ]; then
  echo "FAIL: forbidden repository override file present: build.rs" >&2
  exit 1
fi

if [ "${LPB_SELFTEST_EARLY_EXIT:-0}" = "1" ]; then
  echo "FAIL: LPB_SELFTEST_EARLY_EXIT=1 stopped before toolchain execution" >&2
  exit 99
fi

# Run every cargo/rustc invocation from root-owned '/' under scrubbed env -i.
run_clean_cmd() {
  local target_dir="$1"
  shift
  (
    cd / || exit 1
    exec env -i \
      PATH="$CLEAN_PATH" \
      HOME="$WORK_TMP/home" \
      CARGO_HOME="$WORK_TMP/cargo-home" \
      RUSTUP_HOME="$RESOLVED_RUSTUP_HOME" \
      CARGO_TARGET_DIR="$target_dir" \
      CARGO_NET_OFFLINE=true \
      RUSTUP_AUTO_INSTALL=0 \
      CARGO_BUILD_JOBS="$CARGO_BUILD_JOBS" \
      RAYON_NUM_THREADS="$RAYON_NUM_THREADS" \
      RUST_TEST_THREADS="$RUST_TEST_THREADS" \
      MAKEFLAGS="$MAKEFLAGS" \
      LC_ALL=C \
      TMPDIR="$WORK_TMP" \
      USER="${USER:-$(id -un)}" \
      "$@" </dev/null
  )
}

assert_rustc_identity() {
  local target_dir="$1"
  local lane="$2"
  local exp_ver="${3:-}"
  local exp_hash="${4:-}"
  shift 4
  local vv_log="$WORK_TMP/rustc-vv-${lane}.txt"
  local cv_log="$WORK_TMP/cargo-v-${lane}.txt"
  local paths_log="$WORK_TMP/tool-paths-${lane}.txt"
  run_clean_cmd "$target_dir" sh -c 'command -v rustc && command -v cargo' >"$paths_log"
  run_clean_cmd "$target_dir" rustc "$@" -vV >"$vv_log"
  run_clean_cmd "$target_dir" cargo "$@" --version >"$cv_log"
  python3 -I -B - "$lane" "$vv_log" "$cv_log" "$paths_log" "$exp_ver" "$exp_hash" <<'PY'
import os, re, stat, sys

lane, vv_path, cv_path, paths_path, exp_ver, exp_hash = sys.argv[1:7]
tool_paths = [l.strip() for l in open(paths_path, encoding="utf-8").read().splitlines() if l.strip()]
if len(tool_paths) != 2:
    raise SystemExit(f"FAIL: [{lane}] could not resolve both rustc and cargo in clean PATH")
for tp in tool_paths:
    real_tp = os.path.realpath(tp)
    if real_tp.startswith(("/tmp/", "/var/tmp/", "/dev/shm/")):
        raise SystemExit(f"FAIL: [{lane}] refusing toolchain binary under temporary dir: {real_tp}")
    st = os.stat(real_tp)
    if not stat.S_ISREG(st.st_mode) or (st.st_mode & stat.S_IWOTH):
        raise SystemExit(f"FAIL: [{lane}] refusing non-regular or world-writable toolchain binary: {real_tp}")

vv_text = open(vv_path, encoding="utf-8", errors="replace").read()
vals = {}
for line in vv_text.splitlines():
    if ":" in line:
        k, v = line.split(":", 1)
        vals[k.strip()] = v.strip()

if vals.get("binary") != "rustc":
    raise SystemExit(f"FAIL: [{lane}] unexpected rustc binary header: {vals.get('binary')!r}")
rel = vals.get("release", "")
m_rel = re.match(r"^(\d+)\.(\d+)\.(\d+)", rel)
if not m_rel:
    raise SystemExit(f"FAIL: [{lane}] malformed rustc release: {rel!r}")
ver_tuple = tuple(int(g) for g in m_rel.groups())
if ver_tuple < (1, 85, 0):
    raise SystemExit(f"FAIL: [{lane}] rustc {rel} is below MSRV 1.85.0")
chash = vals.get("commit-hash", "")
if not re.match(r"^[0-9a-f]{40}$", chash):
    raise SystemExit(f"FAIL: [{lane}] malformed rustc commit-hash: {chash!r}")
host = vals.get("host", "")
if not re.match(r"^(x86_64|aarch64)-unknown-linux-(gnu|musl)$", host):
    raise SystemExit(f"FAIL: [{lane}] unsupported rustc host triple: {host!r}")

if exp_ver and rel != exp_ver:
    raise SystemExit(f"FAIL: [{lane}] rustc release {rel!r} != expected {exp_ver!r}")
if exp_hash and not chash.startswith(exp_hash):
    raise SystemExit(f"FAIL: [{lane}] rustc commit-hash {chash!r} missing prefix {exp_hash!r}")

cv_text = open(cv_path, encoding="utf-8", errors="replace").read().strip()
m_cv = re.match(r"^cargo\s+(\d+)\.(\d+)\.(\d+)", cv_text)
if not m_cv:
    raise SystemExit(f"FAIL: [{lane}] malformed cargo --version output: {cv_text!r}")
cv_tuple = tuple(int(g) for g in m_cv.groups())
if cv_tuple[:2] != ver_tuple[:2]:
    raise SystemExit(
        f"FAIL: [{lane}] cargo version {cv_text!r} does not match rustc release {rel!r}"
    )
print(f"  verified {lane} toolchain: rustc {rel} ({chash[:9]}) on {host}")
PY
}

STABLE_TC=()
stable_probe_rc=0
run_clean_cmd "$STABLE_TARGET" rustc +stable -vV >/dev/null 2>&1 || stable_probe_rc=$?
if [ "$stable_probe_rc" -eq 0 ]; then
  STABLE_TC=("+stable")
fi
assert_rustc_identity "$STABLE_TARGET" "stable" "$VERIFY_EXPECT_RUSTC_RELEASE" "$VERIFY_EXPECT_RUSTC_COMMIT" ${STABLE_TC[@]+"${STABLE_TC[@]}"}

run_verified_test() {
  local target_dir="$1"
  local min_passed="$2"
  shift 2
  local log="$WORK_TMP/test-run.log"
  local rc=0
  run_clean_cmd "$target_dir" "$@" >"$log" 2>&1 || rc=$?
  if [ "$rc" -ne 0 ]; then
    cat "$log" >&2
    echo "FAIL: test command exited $rc ($*)" >&2
    exit "$rc"
  fi
  python3 -I -B - "$log" "$min_passed" <<'PY'
import os, re, sys

log_path, min_passed_s = sys.argv[1], sys.argv[2]
text = open(log_path, encoding="utf-8", errors="replace").read()
min_passed = int(min_passed_s)

expected_suites = {
    "doctest:landlock_pidfd_box",
    "doctest:landlock_pidfd_policy",
    "test:abi_layout",
    "test:abi_v4_v6_probe",
    "test:adversarial_confinement",
    "test:explain_and_diff",
    "test:lifecycle_sim",
    "test:linux_live_jail",
    "test:policy_and_oracle",
    "test:supervisor_telemetry",
    "test:svg_plates",
    "unit:landlock_pidfd_box:src/lib.rs",
    "unit:landlock_pidfd_box:src/main.rs",
    "unit:landlock_pidfd_policy:src/lib.rs",
}

header_re = re.compile(
    r"^\s*(?:Running\s+(?:unittests\s+)?(\S+)\s+\(([^)]+)\)|Doc-tests\s+(\S+))\s*$"
)
result_re = re.compile(
    r"^test result:\s+(ok|FAILED)\.\s+(\d+)\s+passed;\s+(\d+)\s+failed;\s+(\d+)\s+ignored;\s+(\d+)\s+measured;\s+(\d+)\s+filtered out;"
)

headers = []
results = []
for line in text.splitlines():
    hm = header_re.match(line)
    if hm:
        src, bin_path, doc_crate = hm.groups()
        if doc_crate:
            key = f"doctest:{doc_crate}"
        else:
            bname = os.path.basename(bin_path)
            stem = bname.rsplit("-", 1)[0] if "-" in bname else bname
            if src.startswith("tests/"):
                key = f"test:{stem}"
            else:
                key = f"unit:{stem}:{src}"
        headers.append(key)
        continue
    rm = result_re.match(line)
    if rm:
        results.append(rm.groups())

if len(headers) != len(results):
    raise SystemExit(
        f"FAIL: test harness header/result mismatch (headers={len(headers)}, results={len(results)})"
    )
if set(headers) != expected_suites or len(headers) != len(expected_suites):
    raise SystemExit(
        f"FAIL: unexpected suite set: missing={sorted(expected_suites - set(headers))} extra={sorted(set(headers) - expected_suites)}"
    )

total = 0
for key, (status, passed_s, failed_s, ignored_s, _m, filtered_s) in zip(headers, results):
    passed, failed, ignored, filtered = int(passed_s), int(failed_s), int(ignored_s), int(filtered_s)
    if status != "ok" or failed != 0 or ignored != 0 or filtered != 0:
        raise SystemExit(
            f"FAIL: suite {key} invalid result: status={status} failed={failed} ignored={ignored} filtered={filtered}"
        )
    total += passed

if total < min_passed:
    raise SystemExit(f"FAIL: total passed tests {total} < floor {min_passed}")

print(f"  verified {len(results)} suites, {total} passed, 0 failed, 0 ignored (floor {min_passed})")
PY
}

echo "[1/10] Checking formatting (cargo fmt --all -- --check)"
run_clean_cmd "$STABLE_TARGET" cargo ${STABLE_TC[@]+"${STABLE_TC[@]}"} fmt --manifest-path "$MANIFEST_PATH" --all -- --check

echo "[2/10] Running clippy -D warnings (default and mutants)"
run_clean_cmd "$STABLE_TARGET" cargo ${STABLE_TC[@]+"${STABLE_TC[@]}"} clippy --manifest-path "$MANIFEST_PATH" --workspace --all-targets --offline --locked -- -D warnings
run_clean_cmd "$STABLE_TARGET" cargo ${STABLE_TC[@]+"${STABLE_TC[@]}"} clippy --manifest-path "$MANIFEST_PATH" --workspace --all-targets --features mutants --offline --locked -- -D warnings

echo "[3/10] Running workspace tests (debug default >= 83, debug mutants >= 111, release default >= 83)"
run_verified_test "$STABLE_TARGET" 83 cargo ${STABLE_TC[@]+"${STABLE_TC[@]}"} test --manifest-path "$MANIFEST_PATH" --workspace --offline --locked
run_verified_test "$STABLE_TARGET" 111 cargo ${STABLE_TC[@]+"${STABLE_TC[@]}"} test --manifest-path "$MANIFEST_PATH" --workspace --features mutants --offline --locked
run_verified_test "$STABLE_TARGET" 83 cargo ${STABLE_TC[@]+"${STABLE_TC[@]}"} test --manifest-path "$MANIFEST_PATH" --workspace --release --offline --locked

echo "[4/10] Verifying dual-crate release-mode mutants fail-closed compile_error! guard"
for pkg in landlock-pidfd-policy landlock-pidfd-box; do
  mut_log="$WORK_TMP/release-mutants-${pkg}.log"
  mut_rc=0
  run_clean_cmd "$STABLE_TARGET" cargo ${STABLE_TC[@]+"${STABLE_TC[@]}"} check --manifest-path "$MANIFEST_PATH" -p "$pkg" --release --features mutants --offline --locked >"$mut_log" 2>&1 || mut_rc=$?
  if [ "$mut_rc" -eq 0 ]; then
    cat "$mut_log" >&2
    echo "FAIL: --release --features mutants unexpectedly succeeded for $pkg" >&2
    exit 1
  fi
  python3 -I -B - "$mut_log" "$pkg" <<'PY'
import re, sys
text = open(sys.argv[1], encoding="utf-8", errors="replace").read()
pkg = sys.argv[2]
pat = re.compile(r'^error: feature "mutants" is strictly for debug-mode discriminator tests and is forbidden in release builds$', re.M)
if not pat.search(text):
    raise SystemExit(f"FAIL: {pkg} missing anchored compile_error! diagnostic for release mutants")
PY
done
python3 -I -B - "$ROOT_DIR" <<'PY'
import os, sys
root = sys.argv[1]
needle_cfg = '#[cfg(all(feature = "mutants", not(debug_assertions)))]'
needle_err = 'feature \\"mutants\\" is strictly for debug-mode discriminator tests and is forbidden in release builds'
for rel in ("crates/landlock-pidfd-policy/src/lib.rs", "src/lib.rs"):
    txt = open(os.path.join(root, rel), encoding="utf-8").read()
    if needle_cfg not in txt or needle_err not in txt:
        raise SystemExit(f"FAIL: {rel} missing static release-mode mutants compile_error! guard")
print("  verified release-mutants compile_error! guard in both workspace crates")
PY

echo "[5/10] Running 20/20 bounded-drain discriminator loop (debug)"
for i in $(seq 1 20); do
  loop_log="$WORK_TMP/drain-${i}.log"
  loop_rc=0
  run_clean_cmd "$STABLE_TARGET" cargo ${STABLE_TC[@]+"${STABLE_TC[@]}"} test --manifest-path "$MANIFEST_PATH" --features mutants --offline --locked --lib runner::tests::mutant_unbounded_drain_pipe_starves_timeout_mock_and_live -- --exact >"$loop_log" 2>&1 || loop_rc=$?
  if [ "$loop_rc" -ne 0 ]; then
    cat "$loop_log" >&2
    echo "FAIL: bounded-drain discriminator failed (run=$i rc=$loop_rc)" >&2
    exit "$loop_rc"
  fi
  python3 -I -B - "$loop_log" "$i" <<'PY'
import re, sys
text = open(sys.argv[1], encoding="utf-8", errors="replace").read()
if not re.search(r"^test result: ok\. 1 passed; 0 failed; 0 ignored; 0 measured; \d+ filtered out;", text, re.M):
    raise SystemExit(f"FAIL: bounded-drain discriminator did not report 1 passed on run {sys.argv[2]}")
PY
done
echo "  PASS 20/20 (debug)"

echo "[6/10] Compiling zero-dep workspace benches (--no-run)"
run_clean_cmd "$STABLE_TARGET" cargo ${STABLE_TC[@]+"${STABLE_TC[@]}"} bench --manifest-path "$MANIFEST_PATH" --workspace --no-run --offline --locked

echo "[7/10] Running static TCB isolation and release metadata hygiene checks"
run_clean_cmd "$STABLE_TARGET" cargo ${STABLE_TC[@]+"${STABLE_TC[@]}"} test --manifest-path "$MANIFEST_PATH" --offline --locked --test policy_and_oracle static_tcb_isolation_loc_and_zero_external_deps -- --exact
run_clean_cmd "$STABLE_TARGET" cargo ${STABLE_TC[@]+"${STABLE_TC[@]}"} test --manifest-path "$MANIFEST_PATH" --offline --locked --test policy_and_oracle release_metadata_and_portability_hygiene -- --exact

echo "[8/10] MSRV 1.85.0 verification lane"
if [ "$SKIP_MSRV" = "1" ]; then
  echo "  skipped MSRV 1.85.0 lane (SKIP_MSRV=1)"
else
  msrv_rc=0
  run_clean_cmd "$MSRV_TARGET" rustc +1.85.0 --version >"$WORK_TMP/msrv-ver.txt" 2>&1 || msrv_rc=$?
  if [ "$msrv_rc" -ne 0 ]; then
    if [ "$REQUIRE_MSRV" = "1" ]; then
      cat "$WORK_TMP/msrv-ver.txt" >&2
      echo "FAIL: MSRV toolchain 1.85.0 unavailable and REQUIRE_MSRV=1" >&2
      exit 1
    fi
    echo "  MSRV 1.85.0 toolchain not installed; skipping optional MSRV lane"
  else
    assert_rustc_identity "$MSRV_TARGET" "msrv" "1.85.0" "4d91de4e4" "+1.85.0"
    run_clean_cmd "$MSRV_TARGET" cargo +1.85.0 fmt --manifest-path "$MANIFEST_PATH" --all -- --check
    run_clean_cmd "$MSRV_TARGET" cargo +1.85.0 clippy --manifest-path "$MANIFEST_PATH" --workspace --all-targets --offline --locked -- -D warnings
    run_clean_cmd "$MSRV_TARGET" cargo +1.85.0 clippy --manifest-path "$MANIFEST_PATH" --workspace --all-targets --features mutants --offline --locked -- -D warnings
    run_verified_test "$MSRV_TARGET" 83 cargo +1.85.0 test --manifest-path "$MANIFEST_PATH" --workspace --offline --locked
    run_verified_test "$MSRV_TARGET" 111 cargo +1.85.0 test --manifest-path "$MANIFEST_PATH" --workspace --features mutants --offline --locked
    run_verified_test "$MSRV_TARGET" 83 cargo +1.85.0 test --manifest-path "$MANIFEST_PATH" --workspace --release --offline --locked
  fi
fi

echo "[9/10] Checking release tree invariants (strict tree: VERIFY_STRICT_TREE=$VERIFY_STRICT_TREE)"
for req_file in LICENSE README.md Cargo.toml Cargo.lock scripts/verify.sh scripts/security.sh benches/policy_bench.rs; do
  if [ ! -f "$ROOT_DIR/$req_file" ]; then
    echo "FAIL: missing required file: $req_file" >&2
    exit 1
  fi
done

if [ "$VERIFY_STRICT_TREE" = "1" ]; then
  python3 -I -B - "$ROOT_DIR" <<'PY'
import os, sys

root = sys.argv[1]
allowed = {
    ".gitignore",
    "Cargo.lock",
    "Cargo.toml",
    "LICENSE",
    "README.md",
    "benches/policy_bench.rs",
    "crates/landlock-pidfd-policy/Cargo.toml",
    "crates/landlock-pidfd-policy/src/abi.rs",
    "crates/landlock-pidfd-policy/src/adversarial.rs",
    "crates/landlock-pidfd-policy/src/diff.rs",
    "crates/landlock-pidfd-policy/src/explain.rs",
    "crates/landlock-pidfd-policy/src/hash.rs",
    "crates/landlock-pidfd-policy/src/json.rs",
    "crates/landlock-pidfd-policy/src/lib.rs",
    "crates/landlock-pidfd-policy/src/lifecycle.rs",
    "crates/landlock-pidfd-policy/src/oracle.rs",
    "crates/landlock-pidfd-policy/src/policy.rs",
    "crates/landlock-pidfd-policy/src/sanitize.rs",
    "crates/landlock-pidfd-policy/src/sarif.rs",
    "crates/landlock-pidfd-policy/src/svg.rs",
    "scripts/security.sh",
    "scripts/verify.sh",
    "src/lib.rs",
    "src/main.rs",
    "src/probe_suite.rs",
    "src/runner.rs",
    "src/sys/linux.rs",
    "src/sys/mod.rs",
    "src/sys/uapi.rs",
    "tests/abi_layout.rs",
    "tests/abi_v4_v6_probe.rs",
    "tests/adversarial_confinement.rs",
    "tests/explain_and_diff.rs",
    "tests/fixtures.json",
    "tests/lifecycle_sim.rs",
    "tests/linux_live_jail.rs",
    "tests/policy_and_oracle.rs",
    "tests/supervisor_telemetry.rs",
    "tests/svg_plates.rs",
}

found = set()
for cur_root, dirs, files in os.walk(root):
    dirs[:] = [d for d in dirs if d not in (".git", "target")]
    for fname in files:
        if cur_root == root and fname == ".git":
            continue
        full = os.path.join(cur_root, fname)
        rel = os.path.relpath(full, root).replace(os.sep, "/")
        found.add(rel)

missing = sorted(allowed - found)
extra = sorted(found - allowed)
if missing or extra:
    raise SystemExit(f"FAIL: strict tree mismatch: missing={missing} extra={extra}")
print(f"  strict tree verified ({len(found)} exact files, .git-agnostic)")
PY
fi

echo "[10/10] Optional quick performance benchmark (VERIFY_PERF_BUDGET=$VERIFY_PERF_BUDGET)"
if [ "$VERIFY_PERF_BUDGET" = "1" ]; then
  bench_log="$WORK_TMP/bench-quick.log"
  run_clean_cmd "$STABLE_TARGET" cargo ${STABLE_TC[@]+"${STABLE_TC[@]}"} bench --manifest-path "$MANIFEST_PATH" --bench policy_bench --offline --locked -- --quick >"$bench_log" 2>&1
  cat "$bench_log"
  if [ "$VERIFY_PERF_STRICT" = "1" ]; then
    python3 -I -B - "$bench_log" <<'PY'
import re, sys
text = open(sys.argv[1], encoding="utf-8", errors="replace").read()
m = re.search(r"total_ms=([0-9.]+)", text)
if not m:
    raise SystemExit("FAIL: bench output missing total_ms summary")
ms = float(m.group(1))
if ms > 5000.0:
    raise SystemExit(f"FAIL: VERIFY_PERF_STRICT budget exceeded ({ms:.2f} ms > 5000 ms)")
PY
  fi
fi

echo "ALL CHECKS PASSED"
