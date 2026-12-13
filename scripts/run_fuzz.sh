#!/usr/bin/env bash
# Bounded fuzzing run. Usage:
#   scripts/run_fuzz.sh [TARGET] [SECONDS] [ARTIFACT_DIR]
#
#   TARGET       proto_decode | guards | all   (default: all)
#   SECONDS      wall-clock budget per target   (default: 60)
#   ARTIFACT_DIR where crashing inputs are saved (default: fuzz/artifacts)
#
# Bounded by design: a fuzz job that never terminates is a CI hang, so every
# run is capped by -max_total_time and the seed corpus seeds the search.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
target="${1:-all}"
seconds="${2:-60}"
artifacts="${3:-fuzz/artifacts}"

# Arguments first, so a typo fails the same way with or without cargo-fuzz.
if ! [[ "$seconds" =~ ^[0-9]+$ ]] || [ "$seconds" -eq 0 ]; then
    echo "error: SECONDS must be a positive integer, got '$seconds'" >&2
    exit 1
fi

case "$target" in
    proto_decode | guards) targets=("$target") ;;
    all) targets=(guards proto_decode) ;;
    *)
        echo "error: unknown target '$target' (want: proto_decode | guards | all)" >&2
        exit 1
        ;;
esac

if ! command -v cargo-fuzz >/dev/null 2>&1; then
    echo "error: cargo-fuzz not installed. run scripts/install_fuzz.sh first" >&2
    exit 1
fi

cd "$repo_root"
mkdir -p "$artifacts"

status=0
for t in "${targets[@]}"; do
    corpus="fuzz/corpus/$t"
    mkdir -p "$corpus"
    echo
    echo "==> fuzzing '$t' for ${seconds}s (corpus: $corpus)"
    if ! cargo +nightly fuzz run "$t" "$corpus" -- \
        -max_total_time="$seconds" \
        -artifact_prefix="$artifacts/$t-" \
        -print_final_stats=1; then
        echo "!! '$t' stopped with a failure; inputs under $artifacts/$t-*" >&2
        status=1
    fi
done

echo
if [ "$status" -eq 0 ]; then
    echo "ok: no crashes within the time budget"
else
    echo "reproduce one with:" >&2
    echo "  cargo +nightly fuzz run <target> <artifact-file>" >&2
fi
exit "$status"
