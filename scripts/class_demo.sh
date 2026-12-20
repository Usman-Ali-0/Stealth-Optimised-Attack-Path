#!/usr/bin/env bash
# Run from anywhere: bash scripts/class_demo.sh [--auto]
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
build="$root/build"
data="$root/data"
case "${1:-}" in ''|--auto) ;; *) printf 'Usage: bash %s [--auto]\n' "$0" >&2; exit 2;; esac
mode=${1:-}
stage() {
    printf '\n=== %s ===\n%s\n' "$1" "$2"
    if [[ -t 0 && $mode != --auto ]]; then read -r -p 'Press Enter to run... '; fi
}

for size in tiny small large; do
    for file in nodes.csv edges.csv; do
        if [[ ! -s "$data/$size/$file" ]]; then
            printf 'Missing %s/%s/%s. Generate the synthetic datasets using README step 1.\n' "$data" "$size" "$file" >&2
            exit 1
        fi
    done
done
out=$(mktemp -d "${TMPDIR:-/tmp}/sopf-class-demo.XXXXXX")
printf 'Demo results: %s\n' "$out"
cmake -S "$root" -B "$build" -DCMAKE_BUILD_TYPE=Release -DSOPF_ENABLE_OPENMP=ON \
    -DSOPF_ENABLE_MPI=ON -DSOPF_BUILD_TESTS=ON -DSOPF_TEST_DATA_DIR="$data"
cmake --build "$build" --parallel 4 --target sopf sopf_tests

args=(--input "$data/large" --source 536 --algorithm all)
stage '1. Usman: graph search' 'Compare the BFS hop count, Dijkstra severity and Pareto trade-offs. Compare serial Pareto time with OpenMP time.'
OMP_PROC_BIND=close OMP_PLACES=cores "$build/sopf" "${args[@]}" --threads 4 --output "$out/single-rank.json"

stage '2. Mehrab and Zainab: hybrid execution and candidate fixes' 'Same synthetic graph. Two MPI ranks, two threads each. Explain the first ranked fix and its modeled effect.'
mpirun --oversubscribe -np 2 "$build/sopf" "${args[@]}" --threads 2 --partition hash \
    --eval-remediate --output "$out/hybrid.json"

stage '3. Zainab: correctness' 'CTest launches the suite at one, two and four MPI ranks. Read the actual pass/fail result.'
(cd "$build" && ctest --output-on-failure --timeout 120)
printf '\nDemo complete. Live results: %s\nTimings above are single runs; use benchmark medians for speedup claims.\n' "$out"
