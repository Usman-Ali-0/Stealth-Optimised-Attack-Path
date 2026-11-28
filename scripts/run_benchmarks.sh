#!/bin/bash
# ============================================================================
# SOPF — Run Full Benchmark Suite
# ============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
BUILD_DIR="$PROJECT_DIR/build"
DATA_DIR="$PROJECT_DIR/data"
RESULTS_DIR="$PROJECT_DIR/benchmarks/results"

mkdir -p "$RESULTS_DIR"

# Step 1: Generate data if not present
if [ ! -d "$DATA_DIR/tiny" ]; then
    echo "── Generating test data ──"
    bash "$SCRIPT_DIR/generate_all.sh"
fi

# Step 2: Build C++ project
echo ""
echo "── Building SOPF ──"
mkdir -p "$BUILD_DIR"
cd "$BUILD_DIR"
cmake .. -DCMAKE_BUILD_TYPE=Release
make -j$(nproc)
cd "$PROJECT_DIR"

# Step 3: Run benchmarks
echo ""
echo "── Running benchmarks ──"
"$BUILD_DIR/sopf_bench" \
    --data-dir "$DATA_DIR" \
    --sizes tiny,small,medium \
    --runs 5 \
    --output "$RESULTS_DIR/benchmark_$(date +%Y%m%d_%H%M%S).csv"

# Step 4: Run main tool on each size for demo output
echo ""
echo "── Running SOPF on each graph ──"
for size in tiny small medium; do
    if [ -d "$DATA_DIR/$size" ]; then
        echo ""
        echo "──── $size ────"
        "$BUILD_DIR/sopf" \
            --input "$DATA_DIR/$size/" \
            --algorithm all \
            --output "$RESULTS_DIR/results_${size}.json" \
            --stats
    fi
done

echo ""
echo "✓ Benchmarks complete. Results in $RESULTS_DIR/"
