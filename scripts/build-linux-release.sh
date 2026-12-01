#!/usr/bin/env bash
# Build one real GNU/Linux target. Run in an Ubuntu22.04/glibc2.35 build environment.
set -euo pipefail
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
target=''
while (($#)); do
  case "$1" in
    --target) [[ $# -ge 2 ]] || { echo '--target requires a Rust target triple' >&2; exit 2; }; target=$2; shift 2 ;;
    -h|--help) echo 'Usage: scripts/build-linux-release.sh --target {x86_64,aarch64}-unknown-linux-gnu'; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; exit 2 ;;
  esac
done
case "$target" in x86_64-unknown-linux-gnu|aarch64-unknown-linux-gnu) ;; *) echo 'Select a supported target triple.' >&2; exit 2 ;; esac
[[ $(uname -s) == Linux ]] || { echo 'This build runs on Linux; use a disposable Ubuntu22.04 build VM or CI runner.' >&2; exit 1; }
command -v cargo >/dev/null || { echo 'Install the approved Rust toolchain first (Rust1.88 minimum).' >&2; exit 1; }
export CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-2}
cd "$root"
cargo build --locked --workspace --release --target "$target"
cargo test --locked --workspace --target "$target"
# Cross builds need their target std component/linker and a configured test runner.
# The package step checks real binary architecture and matches validation hashes.
