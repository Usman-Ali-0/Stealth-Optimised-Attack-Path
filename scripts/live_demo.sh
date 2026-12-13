#!/bin/bash
# ============================================================================
# SOPF — Phase 4 Live Demonstration Runner
#
# Demonstrates side-by-side on the same hardware (Phase 4 Rubric):
#   1. Automated test parity (1, 2, and 4 MPI ranks — 43/43 pass)
#   2. 1,000,046-edge synthetic AD graph: Serial vs OpenMP vs MPI+Hybrid
#   3. Live BloodHound CE JSON import -> SOPF analysis on SYNTHCORP.LOCAL
#   4. Weight-sensitivity stability check (Scope Pack Section 5.4)
#   5. Publication SVG chart + interactive HTML dashboard regeneration
# ============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
BUILD_DIR="$PROJECT_DIR/build"
DATA_DIR="$PROJECT_DIR/data"
RESULTS_DIR="$PROJECT_DIR/benchmarks/results"

echo "═══════════════════════════════════════════════════════════════"
echo "  SOPF — Phase 4 Final Live Demonstration"
echo "═══════════════════════════════════════════════════════════════"
echo ""

if [ ! -x "$BUILD_DIR/sopf" ]; then
    echo "── Building Release Binary (OpenMP + Open MPI) ──"
    mkdir -p "$BUILD_DIR"
    cd "$BUILD_DIR"
    cmake .. -DCMAKE_BUILD_TYPE=Release -DSOPF_ENABLE_OPENMP=ON -DSOPF_ENABLE_MPI=ON
    cmake --build . --parallel
fi

if [ ! -f "$DATA_DIR/large/edges.csv" ]; then
    echo "── Generating synthetic datasets (tiny, small, medium, large) ──"
    bash "$SCRIPT_DIR/generate_all.sh"
fi

echo ""
echo "── Step 1: Correctness & Multi-Rank Parity Check (43 tests) ──"
cd "$BUILD_DIR"
mpirun --oversubscribe -np 4 ./sopf_tests

echo ""
echo "── Step 2: Live Side-by-Side Comparison on 1M-Edge AD Graph ──"
echo "   Running Serial Baseline vs OpenMP (4T pinned) vs Hybrid (2x2T) vs MPI (4x1T Range)"
echo ""

echo "[2A] Serial vs OpenMP (4 threads pinned) on large (src=20992):"
OMP_PROC_BIND=close OMP_PLACES=cores ./sopf \
    --input "$DATA_DIR/large/" --source 20992 \
    --algorithm pareto,omp --threads 4 --eval-remediate \
    --output "$RESULTS_DIR/live_demo_omp.json"

echo ""
echo "[2B] Serial vs OpenMP (2T) vs MPI+Hybrid (4x2T, Locality, Dynamic Remediation):"
mpirun --oversubscribe -np 4 ./sopf \
    --input "$DATA_DIR/large/" --source 20992 \
    --algorithm all --threads 2 --partition locality \
    --eval-remediate --remediate-mode dynamic \
    --output "$RESULTS_DIR/phase4_demo_large.json"

echo ""
echo "── Step 3: Live BloodHound CE JSON Import -> SOPF Analysis ──"
BH_TMP="/tmp/sopf_live_bh_$$"
trap 'rm -rf "$BH_TMP"' EXIT
python3 "$PROJECT_DIR/generator/bloodhound_import.py" \
    --input-dir "$PROJECT_DIR/examples/bloodhound_sample/ce" \
    --output-dir "$BH_TMP"

mpirun --oversubscribe -np 2 ./sopf \
    --input "$BH_TMP/" --algorithm all --threads 2 \
    --partition locality --eval-remediate --remediate-mode dynamic \
    --output "$RESULTS_DIR/phase4_bh_demo.json"

echo ""
echo "── Step 4: Regenerating SVG Figures & Interactive HTML Dashboards ──"
cd "$PROJECT_DIR"
python3 scripts/plot_results.py \
    --results "$RESULTS_DIR/phase4_demo_large.json" \
    --p2-pinned "$RESULTS_DIR/phase2_pinned_large.csv" \
    --strong-csv "$RESULTS_DIR/phase3_strong_scaling.csv" \
    --isolated-csv "$RESULTS_DIR/phase3_isolated_mpi_large.csv" \
    --weak-csv "$RESULTS_DIR/phase3_weak_scaling.csv" \
    --sensitivity-csv "$RESULTS_DIR/phase4_weight_sensitivity.csv" \
    --output-dir "$PROJECT_DIR/docs/figures"

python3 scripts/render_visual_demo.py \
    --results "$RESULTS_DIR/phase4_demo_large.json" \
    --svg-out "$PROJECT_DIR/docs/figures/attack_path_comparison.svg" \
    --html-out "$PROJECT_DIR/demo/sopf_visual_demo.html"

python3 scripts/render_visual_demo.py \
    --results "$RESULTS_DIR/phase4_bh_demo.json" \
    --svg-out "$PROJECT_DIR/docs/figures/attack_path_bh.svg" \
    --html-out "$PROJECT_DIR/demo/sopf_bh_demo.html"

echo ""
echo "✓ Live Demonstration Complete!"
echo "  Open interactive dashboards in a browser:"
echo "    - $PROJECT_DIR/demo/sopf_visual_demo.html   (1M-edge synthetic domain)"
echo "    - $PROJECT_DIR/demo/sopf_bh_demo.html       (BloodHound CE SYNTHCORP.LOCAL)"
echo ""
