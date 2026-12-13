#!/usr/bin/env bash
# One-time setup for `cargo fuzz`: nightly toolchain + the cargo-fuzz runner.
# libFuzzer needs nightly (`-Z sanitizer`); the workspace itself stays on stable.
set -euo pipefail

need() {
    if ! command -v "$1" >/dev/null 2>&1; then
        echo "error: '$1' not found in PATH" >&2
        exit 1
    fi
}

need rustup
need cargo

echo "==> installing nightly toolchain (with rust-src for libFuzzer)"
rustup toolchain install nightly --profile minimal

echo "==> installing cargo-fuzz"
cargo install cargo-fuzz --locked

echo "==> sanity check"
cargo +nightly --version
cargo fuzz --version

echo
echo "done. now run one target, e.g.:"
echo "  scripts/run_fuzz.sh guards 300"
