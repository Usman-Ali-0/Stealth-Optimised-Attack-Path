#!/bin/bash
# ============================================================================
# SOPF — Run Full Phase 4 Reproducible Benchmark & Sensitivity Suite
# ============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
BUILD_DIR="$PROJECT_DIR/build"
DATA_DIR="$PROJECT_DIR/data"
RESULTS_DIR="$PROJECT_DIR/benchmarks/results"

mkdir -p "$RESULTS_DIR"

if [ ! -d "$DATA_DIR/large" ]; then
    echo "── Generating datasets ──"
    bash "$SCRIPT_DIR/generate_all.sh"
fi

echo "── Building SOPF (Release, OpenMP + MPI) ──"
mkdir -p "$BUILD_DIR"
cd "$BUILD_DIR"
cmake .. -DCMAKE_BUILD_TYPE=Release -DSOPF_ENABLE_OPENMP=ON -DSOPF_ENABLE_MPI=ON
cmake --build . --parallel

echo ""
echo "── 1. Pinned OpenMP Strong Scaling on Large ──"
OMP_PROC_BIND=close OMP_PLACES=cores ./sopf_bench \
    --data-dir "$DATA_DIR" --sizes large --threads 1,2,4,8 --runs 5 \
    --output "$RESULTS_DIR/phase4_omp_pinned.csv"

echo ""
echo "── 2. MPI + Hybrid Strong Scaling (2R & 4R, Hash/Range/Locality + Remediation) ──"
mpirun --oversubscribe -np 2 ./sopf_bench \
    --data-dir "$DATA_DIR" --sizes medium,large --threads 1,2,4 \
    --partition hash,range,locality --runs 5 --bench-remediation \
    --output /tmp/p4_2r.csv

mpirun --oversubscribe -np 4 ./sopf_bench \
    --data-dir "$DATA_DIR" --sizes medium,large --threads 1,2 \
    --partition hash,range,locality --runs 5 --bench-remediation \
    --output /tmp/p4_4r.csv

head -n 1 /tmp/p4_2r.csv > "$RESULTS_DIR/phase3_strong_scaling.csv"
tail -n +2 /tmp/p4_2r.csv >> "$RESULTS_DIR/phase3_strong_scaling.csv"
tail -n +2 /tmp/p4_4r.csv >> "$RESULTS_DIR/phase3_strong_scaling.csv"
rm -f /tmp/p4_2r.csv /tmp/p4_4r.csv

echo ""
echo "── 3. Weight-Sensitivity Analysis (Section 5.4) ──"
./sopf_bench --data-dir "$DATA_DIR" --sizes medium --single-algo sensitivity --threads 4 \
    --bench-sensitivity --sensitivity-output /tmp/p4_sm.csv
./sopf_bench --data-dir "$DATA_DIR" --sizes large --source 536 --single-algo sensitivity --threads 4 \
    --bench-sensitivity --sensitivity-output /tmp/p4_s536.csv
./sopf_bench --data-dir "$DATA_DIR" --sizes large --source 20992 --single-algo sensitivity --threads 4 \
    --bench-sensitivity --sensitivity-output /tmp/p4_s20992.csv

head -n 1 /tmp/p4_sm.csv > "$RESULTS_DIR/phase4_weight_sensitivity.csv"
tail -n +2 /tmp/p4_sm.csv >> "$RESULTS_DIR/phase4_weight_sensitivity.csv"
tail -n +2 /tmp/p4_s536.csv >> "$RESULTS_DIR/phase4_weight_sensitivity.csv"
tail -n +2 /tmp/p4_s20992.csv >> "$RESULTS_DIR/phase4_weight_sensitivity.csv"
rm -f /tmp/p4_sm.csv /tmp/p4_s536.csv /tmp/p4_s20992.csv

echo ""
echo "── 4. Regenerating SVG Charts ──"
cd "$PROJECT_DIR"
python3 scripts/plot_results.py \
    --results "$RESULTS_DIR/phase4_demo_large.json" \
    --p2-pinned "$RESULTS_DIR/phase2_pinned_large.csv" \
    --strong-csv "$RESULTS_DIR/phase3_strong_scaling.csv" \
    --isolated-csv "$RESULTS_DIR/phase3_isolated_mpi_large.csv" \
    --weak-csv "$RESULTS_DIR/phase3_weak_scaling.csv" \
    --sensitivity-csv "$RESULTS_DIR/phase4_weight_sensitivity.csv" \
    --output-dir "$PROJECT_DIR/docs/figures"

echo ""
echo "✓ Phase 4 Benchmark Suite Complete. Results in $RESULTS_DIR/"
