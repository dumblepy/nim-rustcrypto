#!/usr/bin/env bash
# Branch 88 benchmark runner: application-independent Halo2 IPA / BN254
# scaling, composite Poseidon2 circuits, and the existing shape / Poseidon1 vs
# Poseidon2 examples.
#
# Usage:
#   bash ci/benchmarks_branch88.sh [ARTIFACT_DIR]
#
# The artifact directory defaults to a fresh mktemp directory. It receives:
#   environment.txt        date / rustc / cargo / uname / nproc / target dir
#   scaling-bench.json     halo2_ipa_scaling_bench stdout (k scaling + composites)
#   scaling-bench.stderr.txt
#   ipa-bench.json         halo2_ipa_bench stdout (generic shape scaling)
#   ipa-bench.stderr.txt
#   poseidon1-vs-2.json    {"poseidon1": <example stdout>, "poseidon2": <example stdout>}
#   poseidon1_halo2_ipa.json / poseidon2_halo2_ipa.json (+ stderr)
#   rss.txt                wall time and peak RSS for every run
#
# Peak RSS comes from /usr/bin/time -v when GNU time is installed. If it is not
# available, this script samples /proc/<pid>/status VmHWM from the outside
# (never from the benchmark process itself) and records that source explicitly.
#
# Native Linux release builds only. This script does not run WASM/PocketIC.

set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd "$script_dir/.." && pwd)"
crate_dir="$repo_root/rustcrypto-ffi"
artifact_dir="${1:-$(mktemp -d "${TMPDIR:-/tmp}/bench-branch88.XXXXXX")}"
target_dir="${CARGO_TARGET_DIR:-$crate_dir/target}"

mkdir -p "$artifact_dir"

echo "artifact dir: $artifact_dir"
echo "building release examples (halo2_ipa_scaling_bench, halo2_ipa_bench, poseidon1_halo2_ipa, poseidon2_halo2_ipa) ..."
cargo build --locked --release --manifest-path "$crate_dir/Cargo.toml" \
    --features full,bn254-legacy \
    --example halo2_ipa_scaling_bench \
    --example halo2_ipa_bench \
    --example poseidon1_halo2_ipa \
    --example poseidon2_halo2_ipa

{
    echo "date_utc: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "rustc: $(rustc --version)"
    echo "cargo: $(cargo --version)"
    echo "uname: $(uname -a)"
    echo "nproc: $(nproc 2>/dev/null || echo unavailable)"
    echo "crate_dir: $crate_dir"
    echo "target_dir: $target_dir"
    echo "artifact_dir: $artifact_dir"
} > "$artifact_dir/environment.txt"
cat "$artifact_dir/environment.txt"

time_bin=""
if command -v /usr/bin/time >/dev/null 2>&1; then
    time_bin="/usr/bin/time"
fi
time_flag=""
if [ -n "$time_bin" ] && "$time_bin" -v true >/dev/null 2>&1; then
    time_flag="-v"
fi

# Fallback used when GNU time is unavailable. VmHWM is the kernel's high-water
# mark for the child's resident set size, sampled by this script.
run_with_proc_rss() {
    local json="$1"
    local err="$2"
    local log="$3"
    shift 3

    local start end pid peak hwm status
    peak=0
    start=$(date +%s%N)
    "$@" > "$json" 2> "$err" &
    pid=$!
    while kill -0 "$pid" 2>/dev/null; do
        hwm=$(awk '/^VmHWM:/ { print $2 }' "/proc/$pid/status" 2>/dev/null || true)
        if [ -n "$hwm" ] && [ "$hwm" -gt "$peak" ]; then
            peak="$hwm"
        fi
        sleep 0.02
    done
    set +e
    wait "$pid"
    status=$?
    set -e
    end=$(date +%s%N)
    {
        echo "Elapsed (wall clock) time: $(awk -v s="$start" -v e="$end" \
            'BEGIN { printf "%.3f", (e - s) / 1000000000 }') s"
        echo "Maximum resident set size (kbytes): $peak"
        echo "rss_source: /proc/<pid>/status VmHWM sampled by ci/benchmarks_branch88.sh"
    } > "$log"
    return "$status"
}

run_bench() {
    local name="$1"
    shift
    local json="$artifact_dir/$name.json"
    local err="$artifact_dir/$name.stderr.txt"
    local log="$artifact_dir/$name.time.txt"

    echo "running $name ..."
    if [ -n "$time_bin" ] && [ "$time_flag" = "-v" ]; then
        "$time_bin" -v -o "$log" "$@" > "$json" 2> "$err"
    elif [ -n "$time_bin" ]; then
        "$time_bin" -o "$log" "$@" > "$json" 2> "$err"
    else
        run_with_proc_rss "$json" "$err" "$log" "$@"
    fi

    if command -v python3 >/dev/null 2>&1; then
        python3 -m json.tool "$json" >/dev/null
    fi
    # Keep stderr artifacts small but useful: report the size and first lines.
    echo "  stdout JSON: $json ($(wc -c < "$json") bytes)"
    echo "  stderr:      $err ($(wc -l < "$err") lines)"
}

run_bench scaling-bench "$target_dir/release/examples/halo2_ipa_scaling_bench"
run_bench ipa-bench "$target_dir/release/examples/halo2_ipa_bench"
run_bench poseidon1_halo2_ipa "$target_dir/release/examples/poseidon1_halo2_ipa"
run_bench poseidon2_halo2_ipa "$target_dir/release/examples/poseidon2_halo2_ipa"

# Combined Poseidon1 vs Poseidon2 artifact. Both examples emit one JSON object
# on stdout, so a simple envelope keeps this dependency-free.
if command -v python3 >/dev/null 2>&1; then
    python3 - "$artifact_dir" <<'PY'
import json
import pathlib
import sys

root = pathlib.Path(sys.argv[1])
combined = {
    "schema": "benchmarks-branch88/poseidon1-vs-2-v1",
    "poseidon1": json.loads((root / "poseidon1_halo2_ipa.json").read_text()),
    "poseidon2": json.loads((root / "poseidon2_halo2_ipa.json").read_text()),
}
(root / "poseidon1-vs-2.json").write_text(json.dumps(combined, indent=2) + "\n")
PY
else
    {
        printf '{\n  "schema": "benchmarks-branch88/poseidon1-vs-2-v1",\n  "poseidon1": '
        cat "$artifact_dir/poseidon1_halo2_ipa.json"
        printf ',\n  "poseidon2": '
        cat "$artifact_dir/poseidon2_halo2_ipa.json"
        printf '\n}\n'
    } > "$artifact_dir/poseidon1-vs-2.json"
fi

{
    echo "# branch 88 native benchmark wall time and peak RSS"
    echo "# generated by ci/benchmarks_branch88.sh"
    if [ -n "$time_bin" ] && [ "$time_flag" = "-v" ]; then
        echo "# rss_source: /usr/bin/time -v"
    elif [ -n "$time_bin" ]; then
        echo "# rss_source: /usr/bin/time (GNU -v unavailable; RSS may be absent)"
    else
        echo "# rss_source: /proc/<pid>/status VmHWM sampled by this script (GNU time absent)"
    fi
} > "$artifact_dir/rss.txt"

for name in scaling-bench ipa-bench poseidon1_halo2_ipa poseidon2_halo2_ipa; do
    log="$artifact_dir/$name.time.txt"
    {
        echo "[$name]"
        if [ "$time_flag" = "-v" ]; then
            awk -F': ' '
                /Elapsed \(wall clock\) time/ { printf "wall_time: %s\n", $2 }
                /Maximum resident set size/ { printf "peak_rss_kib: %s\n", $2 }
            ' "$log"
        else
            grep -E "Elapsed|Maximum resident|rss_source" "$log" || true
        fi
    } >> "$artifact_dir/rss.txt"
    rm -f "$log"
done

# Validate the combined artifact too.
if command -v python3 >/dev/null 2>&1; then
    python3 -m json.tool "$artifact_dir/poseidon1-vs-2.json" >/dev/null
fi

cat "$artifact_dir/rss.txt"
echo "artifacts:"
ls -l "$artifact_dir"
