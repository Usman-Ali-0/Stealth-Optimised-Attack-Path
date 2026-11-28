#!/bin/bash
# ============================================================================
# SOPF — Generate All Graph Sizes
# ============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
GENERATOR="$PROJECT_DIR/generator/ad_generator.py"

echo "═══════════════════════════════════════════════════"
echo "  SOPF — Synthetic AD Graph Generator"
echo "═══════════════════════════════════════════════════"
echo ""

for size in tiny small medium large; do
    echo "── Generating $size graph ──"
    python3 "$GENERATOR" --size "$size" --output-dir "$PROJECT_DIR/data/$size" --format all --seed 42
    echo ""
done

echo "✓ All graphs generated in $PROJECT_DIR/data/"
