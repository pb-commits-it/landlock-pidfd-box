#!/usr/bin/env bash
set -euo pipefail

# Offline workspace verification entrypoint for landlock-pidfd-box.
# Compatible with both git checkouts and .git-less source archives.

if [ -n "${CARGO_TARGET_DIR:-}" ]; then
  case "$CARGO_TARGET_DIR" in
    /*) ;;
    *) CARGO_TARGET_DIR="$PWD/$CARGO_TARGET_DIR" ;;
  esac
  export CARGO_TARGET_DIR
else
  unset CARGO_TARGET_DIR
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

if ! command -v cargo >/dev/null 2>&1 && [ -d "${HOME:-}/.cargo/bin" ]; then
  PATH="$HOME/.cargo/bin:$PATH"
  export PATH
fi

export CARGO_NET_OFFLINE="${CARGO_NET_OFFLINE:-true}"

echo "[1/7] Checking formatting (cargo fmt --all -- --check)"
cargo fmt --all -- --check

echo "[2/7] Running clippy with -D warnings"
cargo clippy --workspace --all-targets --all-features -- -D warnings

echo "[3/7] Running workspace tests (debug and release)"
cargo test --workspace
cargo test --workspace --release

echo "[4/7] Running mutant discriminator workspace tests (debug and release)"
cargo test --workspace --features mutants
cargo test --workspace --features mutants --release

echo "[5/7] Running 20/20 bounded-drain live discriminator loop (debug and release)"
for profile in debug release; do
  if [ "$profile" = "release" ]; then
    profile_args=(--release)
  else
    profile_args=()
  fi
  for i in $(seq 1 20); do
    out="$(cargo test --features mutants "${profile_args[@]}" --lib runner::tests::d13_cr1_unbounded_drain_pipe_starves_timeout_mock_and_live -- --exact 2>&1)" || {
      printf '%s\n' "$out" >&2
      echo "FAIL: bounded-drain discriminator failed (profile=$profile run=$i)" >&2
      exit 1
    }
    if ! printf '%s\n' "$out" | grep -q 'test result: ok\. 1 passed; 0 failed;'; then
      printf '%s\n' "$out" >&2
      echo "FAIL: bounded-drain discriminator did not execute 1 passing test (profile=$profile run=$i)" >&2
      exit 1
    fi
  done
  echo "  PASS 20/20 (profile=$profile)"
done

echo "[6/7] Running pre-public hygiene and static TCB checks"
cargo test --test policy_and_oracle pre_public_hygiene_no_host_kernel_or_internal_metadata -- --exact
cargo test --test policy_and_oracle at24_static_unsafe_isolation_loc_and_zero_external_deps -- --exact

echo "[7/7] Checking release tree invariants (LICENSE, zero workflow dir, zero internal paths)"
test -f LICENSE
dot_gh="$(printf '\056\147\151\164\150\165\142')"
internal_dir="$(printf '\144\157\143\163\057\146\141\143\164\157\162\171')"

if [ -e "$dot_gh" ]; then
  echo "FAIL: forbidden workflow directory present" >&2
  exit 1
fi

if [ -e .git ] && command -v git >/dev/null 2>&1 && git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  if [ -n "$(git ls-files -- "$dot_gh" "$internal_dir")" ]; then
    echo "FAIL: forbidden tracked paths detected in git index" >&2
    exit 1
  fi
  if [ -e "$internal_dir" ] && [ -n "$(find "$internal_dir" -type f 2>/dev/null)" ]; then
    echo "FAIL: forbidden files present under internal directory" >&2
    exit 1
  fi
else
  if [ -e "$internal_dir" ]; then
    echo "FAIL: forbidden internal directory present in source archive" >&2
    exit 1
  fi
fi

echo "ALL CHECKS PASSED"
