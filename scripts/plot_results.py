#!/usr/bin/env python3
"""
SOPF — Result Visualization and Plotting.

Generates publication-quality charts:
  - Pareto front scatter plot
  - Algorithm timing comparison
  - Risk heatmap
  - Speedup chart (Phase 2+)
"""

import argparse
import csv
import json
import os
import sys
from pathlib import Path

try:
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    import matplotlib.patches as mpatches
    import numpy as np
    HAS_MPL = True
except ImportError:
    HAS_MPL = False
    print("Warning: matplotlib not available. Install with: pip install matplotlib")

# Professional color scheme
COLORS = {
    'blue':    '#2196F3',
    'red':     '#F44336',
    'green':   '#4CAF50',
    'orange':  '#FF9800',
    'purple':  '#9C27B0',
    'cyan':    '#00BCD4',
    'gray':    '#9E9E9E',
    'dark':    '#212121',
}


def plot_pareto_front(results_json: str, output_path: str) -> None:
    """Generate Pareto front scatter plot."""
    if not HAS_MPL:
        return

    with open(results_json) as f:
        data = json.load(f)

    front = data.get('pareto_front', [])
    if not front:
        print("No Pareto front data found.")
        return

    hops = [p['hops'] for p in front]
    sevs = [p['severity'] for p in front]

    fig, ax = plt.subplots(figsize=(10, 7))

    # Pareto front points
    ax.scatter(hops, sevs, c=COLORS['blue'], s=120, zorder=5,
               edgecolors='white', linewidth=1.5, label='Pareto-optimal paths')

    # Connect with line
    sorted_points = sorted(zip(hops, sevs))
    ax.plot([p[0] for p in sorted_points], [p[1] for p in sorted_points],
            c=COLORS['blue'], alpha=0.4, linewidth=2, linestyle='--')

    # Highlight extremes
    min_hop_idx = hops.index(min(hops))
    min_sev_idx = sevs.index(min(sevs))

    ax.scatter([hops[min_hop_idx]], [sevs[min_hop_idx]], c=COLORS['red'],
               s=200, zorder=6, marker='*', label='Shortest path')
    ax.scatter([hops[min_sev_idx]], [sevs[min_sev_idx]], c=COLORS['green'],
               s=200, zorder=6, marker='*', label='Stealthiest path')

    # Shade dominated region
    if len(hops) > 1:
        ax.fill_between(
            [min(hops) - 0.5, max(hops) + 0.5],
            [max(sevs) + 1, max(sevs) + 1],
            [max(sevs) + 5, max(sevs) + 5],
            alpha=0.1, color=COLORS['red'], label='Dominated region')

    # Annotations
    ax.annotate(f'Shortest\n({hops[min_hop_idx]} hops, sev {sevs[min_hop_idx]})',
                xy=(hops[min_hop_idx], sevs[min_hop_idx]),
                xytext=(15, 15), textcoords='offset points',
                fontsize=9, color=COLORS['red'],
                arrowprops=dict(arrowstyle='->', color=COLORS['red']))
    ax.annotate(f'Stealthiest\n({hops[min_sev_idx]} hops, sev {sevs[min_sev_idx]})',
                xy=(hops[min_sev_idx], sevs[min_sev_idx]),
                xytext=(15, -25), textcoords='offset points',
                fontsize=9, color=COLORS['green'],
                arrowprops=dict(arrowstyle='->', color=COLORS['green']))

    ax.set_xlabel('Hop Count (Path Length)', fontsize=12)
    ax.set_ylabel('Cumulative Structural Severity', fontsize=12)
    ax.set_title('Pareto Front: Attack Path Trade-off\n(Hops vs. Severity)',
                 fontsize=14, fontweight='bold')
    ax.legend(loc='upper right', fontsize=10)
    ax.grid(True, alpha=0.3)
    ax.set_axisbelow(True)

    plt.tight_layout()
    plt.savefig(output_path, dpi=200, bbox_inches='tight')
    plt.close()
    print(f"  ✓ Pareto front plot: {output_path}")


def plot_timing_comparison(results_json: str, output_path: str) -> None:
    """Bar chart comparing BFS, Dijkstra, and Pareto timings."""
    if not HAS_MPL:
        return

    with open(results_json) as f:
        data = json.load(f)

    timing = data.get('timing', {})
    algos = ['BFS', 'Dijkstra', 'Pareto']
    times = [timing.get('bfs_ms', 0), timing.get('dijkstra_ms', 0),
             timing.get('pareto_ms', 0)]
    colors = [COLORS['blue'], COLORS['green'], COLORS['orange']]

    fig, ax = plt.subplots(figsize=(8, 5))
    bars = ax.bar(algos, times, color=colors, edgecolor='white', linewidth=1.5)

    for bar, t in zip(bars, times):
        ax.text(bar.get_x() + bar.get_width() / 2, bar.get_height() + 0.01,
                f'{t:.3f} ms', ha='center', va='bottom', fontsize=11, fontweight='bold')

    ax.set_ylabel('Execution Time (ms)', fontsize=12)
    ax.set_title('Algorithm Timing Comparison (Serial)', fontsize=14, fontweight='bold')
    ax.grid(True, axis='y', alpha=0.3)
    ax.set_axisbelow(True)

    plt.tight_layout()
    plt.savefig(output_path, dpi=200, bbox_inches='tight')
    plt.close()
    print(f"  ✓ Timing comparison: {output_path}")


def plot_risk_heatmap(output_path: str) -> None:
    """Heatmap: edge types by severity vs detection coverage."""
    if not HAS_MPL:
        return

    # From our scoring model
    edge_data = {
        'DCSync':              (5, 4),
        'GenericAll':          (5, 2),
        'WriteDACL':           (5, 2),
        'AdminTo':             (4, 3),
        'ForceChangePwd':      (4, 2),
        'ReadLAPSPwd':         (4, 3),
        'AllExtendedRights':   (4, 2),
        'WriteOwner':          (4, 1),
        'AddAllowedToAct':     (4, 1),
        'HasSession':          (3, 1),
        'Owns':                (3, 1),
        'AddMember':           (3, 2),
        'GenericWrite':        (3, 2),
        'ExecuteDCOM':         (3, 2),
        'AllowedToDelegate':   (3, 1),
        'CanRDP':              (2, 3),
        'GPLink':              (2, 1),
        'MemberOf':            (1, 0),
        'Contains':            (1, 0),
    }

    fig, ax = plt.subplots(figsize=(12, 8))

    for name, (sev, cov) in edge_data.items():
        risk = sev * (1.0 - cov / 5.0)
        color = plt.cm.RdYlGn_r(risk / 5.0)
        size = 300 + risk * 100
        ax.scatter(cov, sev, c=[color], s=size, edgecolors='black',
                   linewidth=0.5, zorder=3)
        ax.annotate(name, (cov, sev), textcoords="offset points",
                    xytext=(8, 3), fontsize=7, alpha=0.8)

    ax.set_xlabel('Detection Coverage (0=none, 5=full)', fontsize=12)
    ax.set_ylabel('Structural Severity (1-5)', fontsize=12)
    ax.set_title('Risk Heatmap: Edge Types by Severity vs Detection Coverage\n'
                 '(Large red = high severity, low detection = most dangerous)',
                 fontsize=13, fontweight='bold')
    ax.set_xlim(-0.5, 5.5)
    ax.set_ylim(0.5, 5.5)
    ax.grid(True, alpha=0.3)
    ax.set_axisbelow(True)

    # Danger zone annotation
    ax.axhspan(3.5, 5.5, xmin=0, xmax=0.4, alpha=0.08, color='red')
    ax.text(0.3, 5.3, '⚠ DANGER ZONE\n(high sev, low detection)',
            fontsize=9, color='red', alpha=0.6, ha='center')

    plt.tight_layout()
    plt.savefig(output_path, dpi=200, bbox_inches='tight')
    plt.close()
    print(f"  ✓ Risk heatmap: {output_path}")


def plot_speedup(bench_csv: str, output_path: str) -> None:
    """Speedup chart from benchmark CSV (for Phase 2+)."""
    if not HAS_MPL:
        return

    # Read CSV
    data = {}
    with open(bench_csv) as f:
        reader = csv.DictReader(f)
        for row in reader:
            algo = row['algorithm']
            threads = int(row['threads'])
            time = float(row['median_ms'])
            key = (algo, row['dataset'])
            if key not in data:
                data[key] = {}
            data[key][threads] = time

    fig, ax = plt.subplots(figsize=(10, 6))

    for (algo, dataset), thread_times in data.items():
        if 1 not in thread_times:
            continue
        t1 = thread_times[1]
        threads = sorted(thread_times.keys())
        speedups = [t1 / thread_times[t] for t in threads]

        ax.plot(threads, speedups, 'o-', label=f'{algo} ({dataset})',
                linewidth=2, markersize=8)

    # Ideal speedup line
    max_t = max(max(d.keys()) for d in data.values()) if data else 8
    ax.plot([1, max_t], [1, max_t], 'k--', alpha=0.3, label='Ideal (linear)')

    ax.set_xlabel('Threads / Processes', fontsize=12)
    ax.set_ylabel('Speedup (T₁ / Tₚ)', fontsize=12)
    ax.set_title('Parallel Speedup Analysis', fontsize=14, fontweight='bold')
    ax.legend(fontsize=10)
    ax.grid(True, alpha=0.3)
    ax.set_axisbelow(True)

    plt.tight_layout()
    plt.savefig(output_path, dpi=200, bbox_inches='tight')
    plt.close()
    print(f"  ✓ Speedup chart: {output_path}")


def main():
    parser = argparse.ArgumentParser(description="SOPF Result Visualization")
    parser.add_argument("--results", type=str, help="Results JSON file")
    parser.add_argument("--bench-csv", type=str, help="Benchmark CSV file")
    parser.add_argument("--output-dir", type=str, default="./figures",
                        help="Output directory for figures")
    parser.add_argument("--type", choices=["all", "pareto", "timing", "risk", "speedup"],
                        default="all", help="Chart type")

    args = parser.parse_args()
    os.makedirs(args.output_dir, exist_ok=True)

    print("\n── SOPF Visualization ──\n")

    if args.type in ("all", "risk"):
        plot_risk_heatmap(os.path.join(args.output_dir, "risk_heatmap.png"))

    if args.results:
        if args.type in ("all", "pareto"):
            plot_pareto_front(args.results,
                              os.path.join(args.output_dir, "pareto_front.png"))
        if args.type in ("all", "timing"):
            plot_timing_comparison(args.results,
                                   os.path.join(args.output_dir, "timing_comparison.png"))

    if args.bench_csv and args.type in ("all", "speedup"):
        plot_speedup(args.bench_csv,
                     os.path.join(args.output_dir, "speedup.png"))

    print("\n✓ Figures saved to", args.output_dir)


if __name__ == "__main__":
    main()
