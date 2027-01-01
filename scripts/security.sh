#!/usr/bin/env bash
set -euo pipefail
if (( BASH_VERSINFO[0] > 4 || (BASH_VERSINFO[0] == 4 && BASH_VERSINFO[1] >= 4) )); then
  shopt -s inherit_errexit
fi

# Hardened offline security verification gate for landlock-pidfd-box v0.2.1.

export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}"
export RAYON_NUM_THREADS="${RAYON_NUM_THREADS:-2}"
export RUST_TEST_THREADS="${RUST_TEST_THREADS:-2}"
export MAKEFLAGS="${MAKEFLAGS:--j2}"
export CARGO_NET_OFFLINE=true
export RUSTUP_AUTO_INSTALL=0
export LC_ALL=C
unset RUSTUP_TOOLCHAIN

VERIFY_EXPECT_RUSTC_RELEASE="${VERIFY_EXPECT_RUSTC_RELEASE:-}"
VERIFY_EXPECT_RUSTC_COMMIT="${VERIFY_EXPECT_RUSTC_COMMIT:-}"

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
MANIFEST_PATH="$ROOT_DIR/Cargo.toml"

if [ -n "${CARGO_TARGET_DIR:-}" ]; then
  case "$CARGO_TARGET_DIR" in
    /*) ;;
    *) CARGO_TARGET_DIR="$PWD/$CARGO_TARGET_DIR" ;;
  esac
  TARGET_DIR="$CARGO_TARGET_DIR"
else
  TARGET_DIR=""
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

py_rc=0
python3 -I -B -c 'import sys, tomllib; sys.exit(0 if sys.version_info >= (3, 11) else 1)' >/dev/null 2>&1 || py_rc=$?
if [ "$py_rc" -ne 0 ]; then
  echo "FAIL: Python >= 3.11 with stdlib tomllib is required (Ubuntu 22.04 / RHEL 9 users: install python3.11+)" >&2
  exit 1
fi

WORK_TMP="$(mktemp -d "${TMPDIR:-/tmp}/lpb-s.XXXXXX")"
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

if [ -z "$TARGET_DIR" ]; then
  if [ "${#WORK_TMP}" -gt 55 ]; then
    SHORT_TARGET_TMP="$(mktemp -d "/tmp/lpb-st.XXXXXX")"
    TARGET_DIR="$SHORT_TARGET_TMP/t"
    AUDIT_WORK_DIR="$SHORT_TARGET_TMP/a"
  else
    TARGET_DIR="$WORK_TMP/t"
    AUDIT_WORK_DIR="$WORK_TMP/a"
  fi
else
  AUDIT_WORK_DIR="$WORK_TMP/a"
fi
mkdir -p "$TARGET_DIR" "$AUDIT_WORK_DIR"
if [ -n "$SHORT_TARGET_TMP" ]; then
  check_no_ancestor_cargo_overrides "$SHORT_TARGET_TMP"
fi
check_no_ancestor_cargo_overrides "$TARGET_DIR"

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
  (
    cd / || exit 1
    exec env -i \
      PATH="$CLEAN_PATH" \
      HOME="$WORK_TMP/home" \
      CARGO_HOME="$WORK_TMP/cargo-home" \
      RUSTUP_HOME="$RESOLVED_RUSTUP_HOME" \
      CARGO_TARGET_DIR="$TARGET_DIR" \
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

STABLE_TC=()
stable_probe_rc=0
run_clean_cmd rustc +stable -vV >/dev/null 2>&1 || stable_probe_rc=$?
if [ "$stable_probe_rc" -eq 0 ]; then
  STABLE_TC=("+stable")
fi

VV_LOG="$WORK_TMP/rustc-vv.txt"
CV_LOG="$WORK_TMP/cargo-v.txt"
PATHS_LOG="$WORK_TMP/tool-paths.txt"
run_clean_cmd sh -c 'command -v rustc && command -v cargo' >"$PATHS_LOG"
run_clean_cmd rustc ${STABLE_TC[@]+"${STABLE_TC[@]}"} -vV >"$VV_LOG"
run_clean_cmd cargo ${STABLE_TC[@]+"${STABLE_TC[@]}"} --version >"$CV_LOG"
python3 -I -B - "$VV_LOG" "$CV_LOG" "$PATHS_LOG" "$VERIFY_EXPECT_RUSTC_RELEASE" "$VERIFY_EXPECT_RUSTC_COMMIT" <<'PY'
import os, re, stat, sys

vv_path, cv_path, paths_path, exp_ver, exp_hash = sys.argv[1:6]
tool_paths = [l.strip() for l in open(paths_path, encoding="utf-8").read().splitlines() if l.strip()]
if len(tool_paths) != 2:
    raise SystemExit("FAIL: could not resolve both rustc and cargo in clean PATH")
for tp in tool_paths:
    real_tp = os.path.realpath(tp)
    if real_tp.startswith(("/tmp/", "/var/tmp/", "/dev/shm/")):
        raise SystemExit(f"FAIL: refusing toolchain binary under temporary dir: {real_tp}")
    st = os.stat(real_tp)
    if not stat.S_ISREG(st.st_mode) or (st.st_mode & stat.S_IWOTH):
        raise SystemExit(f"FAIL: refusing non-regular or world-writable toolchain binary: {real_tp}")

vv_text = open(vv_path, encoding="utf-8", errors="replace").read()
vals = {}
for line in vv_text.splitlines():
    if ":" in line:
        k, v = line.split(":", 1)
        vals[k.strip()] = v.strip()

if vals.get("binary") != "rustc":
    raise SystemExit(f"FAIL: unexpected rustc binary header: {vals.get('binary')!r}")
rel = vals.get("release", "")
m_rel = re.match(r"^(\d+)\.(\d+)\.(\d+)", rel)
if not m_rel:
    raise SystemExit(f"FAIL: malformed rustc release: {rel!r}")
ver_tuple = tuple(int(g) for g in m_rel.groups())
if ver_tuple < (1, 85, 0):
    raise SystemExit(f"FAIL: rustc {rel} is below MSRV 1.85.0")
chash = vals.get("commit-hash", "")
if not re.match(r"^[0-9a-f]{40}$", chash):
    raise SystemExit(f"FAIL: malformed rustc commit-hash: {chash!r}")
host = vals.get("host", "")
if not re.match(r"^(x86_64|aarch64)-unknown-linux-(gnu|musl)$", host):
    raise SystemExit(f"FAIL: unsupported rustc host triple: {host!r}")

if exp_ver and rel != exp_ver:
    raise SystemExit(f"FAIL: rustc release {rel!r} != expected {exp_ver!r}")
if exp_hash and not chash.startswith(exp_hash):
    raise SystemExit(f"FAIL: rustc commit-hash {chash!r} missing prefix {exp_hash!r}")

cv_text = open(cv_path, encoding="utf-8", errors="replace").read().strip()
m_cv = re.match(r"^cargo\s+(\d+)\.(\d+)\.(\d+)", cv_text)
if not m_cv:
    raise SystemExit(f"FAIL: malformed cargo --version output: {cv_text!r}")
cv_tuple = tuple(int(g) for g in m_cv.groups())
if cv_tuple[:2] != ver_tuple[:2]:
    raise SystemExit(f"FAIL: cargo version {cv_text!r} does not match rustc release {rel!r}")
print(f"  verified stable toolchain: rustc {rel} ({chash[:9]}) on {host}")
PY

echo "[1/5] Static TCB isolation, LOC cap, and zero-external-dep audit"
run_clean_cmd cargo ${STABLE_TC[@]+"${STABLE_TC[@]}"} test --manifest-path "$MANIFEST_PATH" --offline --locked --test policy_and_oracle static_tcb_isolation_loc_and_zero_external_deps -- --exact

echo "[2/5] Manifest and lockfile supply-chain audit (tomllib)"
python3 -I -B - "$ROOT_DIR" <<'PY'
import os, sys, tomllib

root = sys.argv[1]
forbidden_files = (
    "build.rs",
    "rust-toolchain",
    "rust-toolchain.toml",
    "rustfmt.toml",
    ".rustfmt.toml",
    "clippy.toml",
    ".clippy.toml",
)
for rel in forbidden_files:
    p = os.path.join(root, rel)
    if os.path.lexists(p):
        raise SystemExit(f"FAIL: forbidden build/toolchain override file present: {rel}")

for rel in ("Cargo.toml", "crates/landlock-pidfd-policy/Cargo.toml"):
    parsed = tomllib.loads(open(os.path.join(root, rel), encoding="utf-8").read())
    pkg = parsed.get("package", {})
    if "build" in pkg or "links" in pkg:
        raise SystemExit(f"FAIL: forbidden package.build or links in {rel}")
    for sect in ("patch", "replace", "profile", "build-dependencies", "dev-dependencies", "target"):
        if sect in parsed:
            raise SystemExit(f"FAIL: forbidden [{sect}] section in {rel}")
    if "workspace" in parsed and "dependencies" in parsed["workspace"]:
        raise SystemExit(f"FAIL: forbidden [workspace.dependencies] in {rel}")
    for dep_name, dep_val in parsed.get("dependencies", {}).items():
        if not isinstance(dep_val, dict) or list(dep_val.keys()) != ["path"]:
            raise SystemExit(f"FAIL: non-local dependency {dep_name}={dep_val!r} in {rel}")

lock = tomllib.loads(open(os.path.join(root, "Cargo.lock"), encoding="utf-8").read())
if lock.get("version") != 4:
    raise SystemExit("FAIL: Cargo.lock version != 4")
pkgs = lock.get("package", [])
names = [p.get("name") for p in pkgs]
if names != ["landlock-pidfd-box", "landlock-pidfd-policy"]:
    raise SystemExit(f"FAIL: external crates detected in Cargo.lock: {names}")
for p in pkgs:
    if "source" in p or "checksum" in p:
        raise SystemExit(f"FAIL: external source/checksum in Cargo.lock: {p}")
print("  manifests and Cargo.lock verified (0 external crates, 0 build hooks)")
PY

echo "[3/5] Dual-crate release-mode mutants fail-closed compile_error! verification"
for pkg in landlock-pidfd-policy landlock-pidfd-box; do
  mut_log="$WORK_TMP/release-mutants-${pkg}.log"
  mut_rc=0
  run_clean_cmd cargo ${STABLE_TC[@]+"${STABLE_TC[@]}"} check --manifest-path "$MANIFEST_PATH" -p "$pkg" --release --features mutants --offline --locked >"$mut_log" 2>&1 || mut_rc=$?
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
PY

echo "[4/5] Running adversarial, fuzz, SARIF, SVG XSS, ABI probe, and telemetry security suites"
for target in adversarial_confinement explain_and_diff svg_plates abi_v4_v6_probe supervisor_telemetry; do
  run_clean_cmd cargo ${STABLE_TC[@]+"${STABLE_TC[@]}"} test --manifest-path "$MANIFEST_PATH" --test "$target" --features mutants --offline --locked
done

echo "[5/5] Running live CLI confinement audit"
run_clean_cmd cargo ${STABLE_TC[@]+"${STABLE_TC[@]}"} build --manifest-path "$MANIFEST_PATH" --bin landlock-pidfd-box --offline --locked
BOX_BIN="$TARGET_DIR/debug/landlock-pidfd-box"
PROBE_JSON="$WORK_TMP/probe.json"
run_clean_cmd "$BOX_BIN" probe >"$PROBE_JSON"
HOST_ABI="$(python3 -I -B - "$PROBE_JSON" <<'PY'
import json, sys
print(json.load(open(sys.argv[1], encoding="utf-8")).get("detected_abi", 0))
PY
)"

if [ "$HOST_ABI" -eq 0 ]; then
  echo "  Landlock LSM unavailable on this host (ABI 0); live audit skipped (probe diagnostics succeeded)"
else
  AUDIT_JSON="$WORK_TMP/audit-report.json"
  audit_rc=0
  run_clean_cmd "$BOX_BIN" audit --work-dir "$AUDIT_WORK_DIR" >"$AUDIT_JSON" || audit_rc=$?
  if [ "$audit_rc" -ne 0 ]; then
    cat "$AUDIT_JSON" >&2
    echo "FAIL: live audit exited $audit_rc" >&2
    exit "$audit_rc"
  fi
  python3 -I -B - "$AUDIT_JSON" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1], encoding="utf-8"))
if doc.get("failed", 1) != 0:
    raise SystemExit(f"FAIL: live audit reported failing probes: {doc}")
print(f"  live audit passed (abi={doc.get('detected_abi')} passed={doc.get('passed')} skipped={doc.get('skipped')} failed=0)")
PY
fi

echo "SECURITY GATE PASSED"
