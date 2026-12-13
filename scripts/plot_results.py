#!/usr/bin/env python3
"""
SOPF — Publication SVG Result Visualization (Zero External Dependencies).

Generates crisp vector SVG charts directly from SOPF JSON & benchmark CSVs:
  1. pareto_front.svg                Hops vs Structural Severity Pareto curve
  2. speedup_strong_scaling.svg      Serial vs OpenMP (Pinned/Unpinned) vs MPI vs Hybrid
  3. mpi_partition_breakdown.svg     Compute/Comm/Scatter stacked timing & cut ratios
  4. weak_scaling_and_remediation.svg Weak scaling (Hash vs Locality) + Static/Dynamic balance
  5. weight_sensitivity.svg          Weight-sensitivity stability (Jaccard & Spearman rho)
  6. risk_heatmap.svg                Dual-measure Severity vs Detection Coverage matrix
"""

from __future__ import annotations

import argparse
import csv
import html
import json
import math
import os
from pathlib import Path
from typing import Dict, List, Optional, Tuple

PALETTE = {
    "bg": "#ffffff",
    "panel": "#f8fafc",
    "grid": "#e2e8f0",
    "axis": "#334155",
    "text": "#0f172a",
    "muted": "#64748b",
    "blue": "#2563eb",
    "cyan": "#0891b2",
    "teal": "#0d9488",
    "green": "#16a34a",
    "amber": "#d97706",
    "red": "#dc2626",
    "purple": "#7c3aed",
    "slate": "#475569",
}


class SvgCanvas:
    """Minimal helper for clean, responsive vector SVG charts."""

    def __init__(self, width: int, height: int, title: str = ""):
        self.w = width
        self.h = height
        self.elems: List[str] = []
        self.elems.append(
            f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" '
            f'width="{width}" height="{height}" '
            f'style="font-family: Inter, -apple-system, BlinkMacSystemFont, \'Segoe UI\', sans-serif; '
            f'background: {PALETTE["bg"]};">'
        )
        self.elems.append(f'<rect x="0" y="0" width="{width}" height="{height}" fill="{PALETTE["bg"]}"/>')
        if title:
            self.elems.append(
                f'<text x="{width / 2:.1f}" y="28" text-anchor="middle" font-size="16" '
                f'font-weight="700" fill="{PALETTE["text"]}">{html.escape(title)}</text>'
            )

    def add(self, raw: str) -> None:
        self.elems.append(raw)

    def rect(self, x: float, y: float, w: float, h: float, fill: str,
             stroke: str = "none", sw: float = 1.0, rx: float = 0.0, opacity: float = 1.0) -> None:
        self.add(
            f'<rect x="{x:.1f}" y="{y:.1f}" width="{max(0.0, w):.1f}" height="{max(0.0, h):.1f}" '
            f'fill="{fill}" stroke="{stroke}" stroke-width="{sw}" rx="{rx}" opacity="{opacity}"/>'
        )

    def line(self, x1: float, y1: float, x2: float, y2: float, stroke: str,
             sw: float = 1.5, dash: str = "", opacity: float = 1.0) -> None:
        d = f' stroke-dasharray="{dash}"' if dash else ""
        self.add(
            f'<line x1="{x1:.1f}" y1="{y1:.1f}" x2="{x2:.1f}" y2="{y2:.1f}" '
            f'stroke="{stroke}" stroke-width="{sw}"{d} opacity="{opacity}"/>'
        )

    def polyline(self, pts: List[Tuple[float, float]], stroke: str,
                 sw: float = 2.2, dash: str = "", fill: str = "none") -> None:
        pstr = " ".join(f"{x:.1f},{y:.1f}" for x, y in pts)
        d = f' stroke-dasharray="{dash}"' if dash else ""
        self.add(f'<polyline points="{pstr}" fill="{fill}" stroke="{stroke}" stroke-width="{sw}"{d}/>')

    def circle(self, cx: float, cy: float, r: float, fill: str,
               stroke: str = "#ffffff", sw: float = 1.5, opacity: float = 1.0) -> None:
        self.add(
            f'<circle cx="{cx:.1f}" cy="{cy:.1f}" r="{r:.1f}" fill="{fill}" '
            f'stroke="{stroke}" stroke-width="{sw}" opacity="{opacity}"/>'
        )

    def text(self, x: float, y: float, txt: str, size: int = 11,
             fill: str = PALETTE["text"], anchor: str = "start",
             weight: str = "400", rotate: str = "") -> None:
        rot = f' transform="{rotate}"' if rotate else ""
        self.add(
            f'<text x="{x:.1f}" y="{y:.1f}" text-anchor="{anchor}" font-size="{size}" '
            f'font-weight="{weight}" fill="{fill}"{rot}>{html.escape(txt)}</text>'
        )

    def save(self, path: Path) -> None:
        self.elems.append("</svg>")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("\n".join(self.elems), encoding="utf-8")


def _nice_ticks(vmax: float, n: int = 5) -> List[float]:
    if vmax <= 0:
        return [0, 1]
    raw_step = vmax / max(1, n)
    mag = 10 ** math.floor(math.log10(raw_step))
    norm = raw_step / mag
    step = (1 if norm <= 1 else 2 if norm <= 2 else 5 if norm <= 5 else 10) * mag
    ticks = []
    cur = 0.0
    while cur <= vmax + step * 0.99:
        ticks.append(cur)
        cur += step
        if len(ticks) > 12:
            break
    return ticks


def _draw_axes(svg: SvgCanvas, px: float, py: float, pw: float, ph: float,
               x_label: str, y_label: str, y_ticks: List[float],
               subtitle: str = "") -> float:
    if subtitle:
        svg.text(svg.w / 2, 46, subtitle, size=11, fill=PALETTE["muted"], anchor="middle")
    svg.rect(px, py, pw, ph, fill=PALETTE["panel"], stroke=PALETTE["grid"], sw=1.0)
    y_max = y_ticks[-1] if y_ticks else 1.0
    for t in y_ticks:
        yy = py + ph - (t / y_max) * ph if y_max > 0 else py + ph
        svg.line(px, yy, px + pw, yy, PALETTE["grid"], sw=1.0)
        lbl = f"{int(t)}" if abs(t - round(t)) < 1e-6 else f"{t:.2f}".rstrip("0").rstrip(".")
        svg.text(px - 8, yy + 4, lbl, size=10, fill=PALETTE["muted"], anchor="end")
    svg.line(px, py, px, py + ph, PALETTE["axis"], sw=1.5)
    svg.line(px, py + ph, px + pw, py + ph, PALETTE["axis"], sw=1.5)
    svg.text(px + pw / 2, py + ph + 40, x_label, size=12, weight="600", anchor="middle")
    svg.text(18, py + ph / 2, y_label, size=12, weight="600", anchor="middle",
             rotate=f"rotate(-90 18 {py + ph / 2:.1f})")
    return y_max


def _read_csv(path: Optional[str]) -> List[Dict[str, str]]:
    if not path or not os.path.exists(path):
        return []
    with open(path, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def plot_pareto_front(results_json: str, out_path: Path) -> None:
    if not results_json or not os.path.exists(results_json):
        return
    data = json.loads(Path(results_json).read_text(encoding="utf-8"))
    front = data.get("pareto_front", [])
    if not front:
        return

    src_name = data.get("graph", {}).get("source", {}).get("name", "Entry Point")
    tgt_name = data.get("graph", {}).get("target", {}).get("name", "Domain Admins")
    nodes_n = data.get("graph", {}).get("nodes", 0)
    edges_n = data.get("graph", {}).get("edges", 0)

    pts_unique = sorted({(p["hops"], p["severity"]): p for p in front}.values(),
                        key=lambda p: (p["hops"], p["severity"]))
    svg = SvgCanvas(780, 470, "Pareto Frontier: Attack Path Length vs. Cumulative Severity")
    px, py, pw, ph = 85, 68, 630, 320

    min_h = min(p["hops"] for p in pts_unique)
    max_h = max(p["hops"] for p in pts_unique)
    h_lo, h_hi = max(0, min_h - 1), max_h + 1
    max_s = max(p["severity"] for p in pts_unique)
    y_ticks = _nice_ticks(max_s + 2, 5)
    y_max = _draw_axes(
        svg, px, py, pw, ph,
        "Hop Count (Shortest-Path Distance)",
        "Cumulative Structural Severity",
        y_ticks,
        f"{src_name} → {tgt_name} ({nodes_n:,} nodes, {edges_n:,} edges)"
    )

    def sx(h: float) -> float:
        return px + ((h - h_lo) / max(1, h_hi - h_lo)) * pw

    def sy(s: float) -> float:
        return py + ph - (s / y_max) * ph

    for h in range(h_lo, h_hi + 1):
        xx = sx(h)
        svg.line(xx, py, xx, py + ph, PALETTE["grid"], sw=1.0, dash="3,3")
        svg.text(xx, py + ph + 16, str(h), size=10, fill=PALETTE["muted"], anchor="middle")

    # Shade dominated zone above step curve
    if len(pts_unique) > 1:
        poly = [(sx(pts_unique[0]["hops"]), py)]
        for i, p in enumerate(pts_unique):
            poly.append((sx(p["hops"]), sy(p["severity"])))
            if i + 1 < len(pts_unique):
                poly.append((sx(pts_unique[i + 1]["hops"]), sy(p["severity"])))
        poly.append((sx(h_hi), sy(pts_unique[-1]["severity"])))
        poly.append((sx(h_hi), py))
        p_str = " ".join(f"{x:.1f},{y:.1f}" for x, y in poly)
        svg.add(f'<polygon points="{p_str}" fill="{PALETTE["red"]}" opacity="0.08"/>')
        svg.text(sx(max_h) - 10, py + 24, "Dominated / Suboptimal Paths Region",
                 size=10, fill=PALETTE["red"], anchor="end", weight="600")

    line_pts = [(sx(p["hops"]), sy(p["severity"])) for p in pts_unique]
    if len(line_pts) > 1:
        svg.polyline(line_pts, PALETTE["blue"], sw=2.5, dash="6,4")

    for i, p in enumerate(pts_unique):
        cx, cy = sx(p["hops"]), sy(p["severity"])
        is_short = (i == 0)
        is_stealth = (i == len(pts_unique) - 1)
        col = PALETTE["red"] if is_short else (PALETTE["green"] if is_stealth else PALETTE["blue"])
        svg.circle(cx, cy, 8 if (is_short or is_stealth) else 6, col, stroke="#ffffff", sw=2.0)
        tag = "Shortest" if is_short else ("Stealthiest" if is_stealth else f"Trade-off #{i + 1}")
        dx = 12 if cx < px + pw * 0.72 else -12
        anchor = "start" if dx > 0 else "end"
        dy = 16 if is_short else -12
        svg.text(cx + dx, cy + dy,
                 f'{tag}: ({p["hops"]} hops, sev {p["severity"]}, cov {p["coverage"]}, risk {p["risk"]:.2f})',
                 size=10, fill=col, anchor=anchor, weight="700")

    # Bottom trade-off callout pill
    if len(pts_unique) >= 2 and pts_unique[0]["severity"] > 0:
        red_pct = 100.0 * (1.0 - pts_unique[-1]["severity"] / pts_unique[0]["severity"])
        extra = pts_unique[-1]["hops"] - pts_unique[0]["hops"]
        svg.text(px + pw - 8, py + ph - 12,
                 f"Trade-off gain: -{red_pct:.1f}% severity for +{extra} extra hop(s)",
                 size=11, fill=PALETTE["green"], anchor="end", weight="700")

    svg.save(out_path)
    print(f"  ✓ {out_path}")


def plot_strong_scaling(p2_pinned_csv: str, p3_strong_csv: str,
                        p3_isolated_csv: str, out_path: Path) -> None:
    rows_p2 = _read_csv(p2_pinned_csv)
    rows_p3 = _read_csv(p3_strong_csv)
    rows_iso = _read_csv(p3_isolated_csv)

    # Extract large (100K/1M) data points
    serial_p2 = next((float(r["median_ms"]) for r in rows_p2 if r["algorithm"] == "Pareto_Serial"), None)
    omp_pinned: Dict[int, float] = {}
    for r in rows_p2:
        if r["algorithm"] == "Pareto_OMP":
            omp_pinned[int(r["threads"])] = float(r["median_ms"])

    serial_p3 = next((float(r["median_ms"]) for r in rows_p3
                      if r["dataset"] == "large" and r["algorithm"] == "Pareto_Serial"), None)
    omp_unpinned: Dict[int, float] = {}
    mpi_range: Dict[int, float] = {}
    mpi_hash: Dict[int, float] = {}
    hybrid_pts: List[Tuple[float, float, str]] = []

    mpi1r = next((float(r["median_ms"]) for r in rows_iso
                  if r["algorithm"] == "Pareto_MPI" and int(r["ranks"]) == 1 and int(r["threads"]) == 1), None)

    for r in rows_p3:
        if r["dataset"] != "large":
            continue
        algo = r["algorithm"]
        part = r["partition"]
        ranks = int(r["ranks"])
        threads = int(r["threads"])
        med = float(r["median_ms"])
        if algo == "Pareto_OMP":
            omp_unpinned[threads] = med
        elif algo == "Pareto_MPI" and threads == 1:
            if part == "range":
                mpi_range[ranks] = med
            elif part == "hash":
                mpi_hash[ranks] = med
        elif algo == "Pareto_MPI" and ranks == 2 and threads == 2 and part == "hash":
            if serial_p3:
                hybrid_pts.append((4.0, serial_p3 / med, f"Hybrid 2×2T ({med:.1f} ms)"))

    if mpi1r and serial_p3:
        mpi_hash[1] = mpi1r

    svg = SvgCanvas(820, 480, "Strong Scaling on Large AD Graph (100,000 Nodes, 1,000,046 Edges)")
    px, py, pw, ph = 85, 70, 520, 325
    y_ticks = _nice_ticks(5.0, 5)
    y_max = _draw_axes(
        svg, px, py, pw, ph,
        "Total Workers (OpenMP Threads or MPI Ranks)",
        "Speedup vs. Serial Baseline (T₁ / Tₚ)",
        y_ticks,
        "Intel i7-8665U (4 physical cores / 8 logical CPUs, median of 5 runs)"
    )

    def sx(w: float) -> float:
        return px + ((w - 0.5) / 8.0) * pw

    def sy(s: float) -> float:
        return py + ph - (s / y_max) * ph

    for x in (1, 2, 4, 8):
        xx = sx(x)
        svg.line(xx, py, xx, py + ph, PALETTE["grid"], sw=1.0, dash="3,3")
        svg.text(xx, py + ph + 16, str(x), size=10, fill=PALETTE["muted"], anchor="middle")

    # Hardware core boundary line
    svg.line(sx(4), py, sx(4), py + ph, PALETTE["amber"], sw=1.3, dash="4,4", opacity=0.7)
    svg.text(sx(4) + 5, py + 16, "4 Physical Cores", size=9, fill=PALETTE["amber"], weight="600")

    # Ideal linear up to 4 physical cores (plateau note to 8)
    svg.polyline([(sx(1), sy(1)), (sx(4), sy(4))], PALETTE["slate"], sw=1.8, dash="6,4")

    series = []
    if serial_p2 and omp_pinned:
        series.append(("OpenMP Pinned (Close)", PALETTE["blue"],
                       [(w, serial_p2 / omp_pinned[w]) for w in sorted(omp_pinned)]))
    if serial_p3 and omp_unpinned:
        series.append(("OpenMP Unpinned (P3)", PALETTE["cyan"],
                       [(w, serial_p3 / omp_unpinned[w]) for w in sorted(omp_unpinned)]))
    if serial_p3 and mpi_hash:
        series.append(("MPI Pure (Hash)", PALETTE["red"],
                       [(w, serial_p3 / mpi_hash[w]) for w in sorted(mpi_hash)]))
    if serial_p3 and mpi_range:
        pts_r = [(1.0, serial_p3 / mpi1r)] if mpi1r else []
        pts_r += [(float(w), serial_p3 / mpi_range[w]) for w in sorted(mpi_range)]
        series.append(("MPI Pure (Range)", PALETTE["purple"], pts_r))

    for name, color, pts in series:
        s_pts = [(sx(x), sy(y)) for x, y in pts]
        svg.polyline(s_pts, color, sw=2.6)
        for x, y in pts:
            svg.circle(sx(x), sy(y), 5.0, color)
            if x in (2, 4, 8):
                svg.text(sx(x) + 6, sy(y) - 6, f"{y:.2f}×", size=9, fill=color, weight="600")

    for hx, hy, hlabel in hybrid_pts:
        svg.circle(sx(hx), sy(hy), 7.0, PALETTE["green"], stroke="#000000", sw=1.2)
        svg.text(sx(hx) + 10, sy(hy) + 4, f"{hy:.2f}× ({hlabel.split()[1]})",
                 size=10, fill=PALETTE["green"], weight="700")

    # Right legend box
    lx, ly = px + pw + 18, py + 12
    svg.rect(lx, ly, 185, 165, fill=PALETTE["panel"], stroke=PALETTE["grid"], rx=6)
    svg.text(lx + 10, ly + 20, "Legend", size=11, weight="700")
    leg_items = [("Ideal (1-4 cores)", PALETTE["slate"], True)] + [
        (n, c, False) for n, c, _ in series
    ] + [("Hybrid 2×2T (4 workers)", PALETTE["green"], False)]
    for i, (lname, col, is_dash) in enumerate(leg_items):
        yy = ly + 38 + i * 21
        svg.line(lx + 10, yy, lx + 28, yy, col, sw=2.5, dash="4,3" if is_dash else "")
        svg.text(lx + 34, yy + 4, lname, size=10, fill=PALETTE["text"])

    svg.save(out_path)
    print(f"  ✓ {out_path}")


def plot_mpi_breakdown_and_partitions(p3_strong_csv: str, p3_iso_csv: str, out_path: Path) -> None:
    rows = _read_csv(p3_strong_csv)
    iso = _read_csv(p3_iso_csv)
    configs: List[Tuple[str, float, float, float]] = []

    r1 = next((r for r in iso if r["algorithm"] == "Pareto_MPI" and r["ranks"] == "1"), None)
    if r1:
        configs.append(("1×1T\nHash", float(r1["scatter_ms"]), float(r1["compute_ms"]), float(r1["comm_ms"])))

    wanted = [
        ("2×1T Hash", "2", "1", "hash"),
        ("2×2T Hyb", "2", "2", "hash"),
        ("4×1T Hash", "4", "1", "hash"),
        ("4×1T Range", "4", "1", "range"),
        ("4×1T Local", "4", "1", "locality"),
        ("4×2T Local", "4", "2", "locality"),
        ("8×1T Hash", "8", "1", "hash"),
    ]
    part_4r = {}
    for r in rows:
        if r["dataset"] != "large" or r["algorithm"] != "Pareto_MPI":
            continue
        if r["ranks"] == "4" and r["threads"] == "1":
            part_4r[r["partition"]] = (
                float(r["cross_edge_ratio"]) * 100.0,
                float(r["boundary_bytes_sent"]) / (1024.0 * 1024.0),
                float(r["scatter_ms"]),
            )
    for label, rk, th, pt in wanted:
        match = next((r for r in rows if r["dataset"] == "large" and r["algorithm"] == "Pareto_MPI"
                      and r["ranks"] == rk and r["threads"] == th and r["partition"] == pt), None)
        if match:
            configs.append((label, float(match["scatter_ms"]), float(match["compute_ms"]), float(match["comm_ms"])))

    svg = SvgCanvas(960, 470, "MPI Execution Breakdown & Partition Quality on Large Graph (1M Edges)")
    # Left panel: Stacked time breakdown
    lx, ly, lw, lh = 75, 72, 465, 315
    vmax = max((s + c + m for _, s, c, m in configs), default=350.0)
    yt = _nice_ticks(vmax, 5)
    ymax = yt[-1]
    svg.text(lx + lw / 2, 48, "Stage Time Breakdown (Scatter + Compute + Comm)", size=11,
             fill=PALETTE["muted"], anchor="middle")
    svg.rect(lx, ly, lw, lh, fill=PALETTE["panel"], stroke=PALETTE["grid"])
    for t in yt:
        yy = ly + lh - (t / ymax) * lh
        svg.line(lx, yy, lx + lw, yy, PALETTE["grid"])
        svg.text(lx - 6, yy + 4, f"{int(t)}", size=10, fill=PALETTE["muted"], anchor="end")
    svg.line(lx, ly, lx, ly + lh, PALETTE["axis"], 1.4)
    svg.line(lx, ly + lh, lx + lw, ly + lh, PALETTE["axis"], 1.4)
    svg.text(18, ly + lh / 2, "Time (ms)", size=11, weight="600", anchor="middle",
             rotate=f"rotate(-90 18 {ly + lh / 2:.1f})")

    bw = lw / max(1, len(configs))
    for i, (lbl, sc, cp, cm) in enumerate(configs):
        bx = lx + i * bw + bw * 0.18
        wbar = bw * 0.64
        h_cp = (cp / ymax) * lh
        h_cm = (cm / ymax) * lh
        h_sc = (sc / ymax) * lh
        y_cur = ly + lh
        svg.rect(bx, y_cur - h_cp, wbar, h_cp, PALETTE["blue"])
        y_cur -= h_cp
        svg.rect(bx, y_cur - h_cm, wbar, h_cm, PALETTE["red"])
        y_cur -= h_cm
        svg.rect(bx, y_cur - h_sc, wbar, h_sc, PALETTE["amber"])
        svg.text(bx + wbar / 2, ly + lh + 15, lbl.replace("\n", " "), size=8,
                 fill=PALETTE["text"], anchor="middle", rotate=f"rotate(-22 {bx + wbar / 2:.1f} {ly + lh + 15:.1f})")

    # Left panel legend
    for idx, (lbl, col) in enumerate([("Compute", PALETTE["blue"]), ("MPI Comm", PALETTE["red"]), ("Scatter (1x)", PALETTE["amber"])]):
        rx = lx + 12 + idx * 105
        svg.rect(rx, ly + 8, 12, 12, col, rx=2)
        svg.text(rx + 16, ly + 18, lbl, size=10)

    # Right panel: 4-rank partition cut ratio & MB
    rx, ry, rw, rh = 605, 72, 320, 315
    svg.text(rx + rw / 2, 48, "4-Rank Partition Cut Ratio & Boundary Bytes", size=11,
             fill=PALETTE["muted"], anchor="middle")
    svg.rect(rx, ry, rw, rh, fill=PALETTE["panel"], stroke=PALETTE["grid"])
    yt2 = [0, 20, 40, 60, 80, 100]
    for t in yt2:
        yy = ry + rh - (t / 100.0) * rh
        svg.line(rx, yy, rx + rw, yy, PALETTE["grid"])
        svg.text(rx - 6, yy + 4, f"{t}%", size=10, fill=PALETTE["muted"], anchor="end")
    svg.line(rx, ry, rx, ry + rh, PALETTE["axis"], 1.4)
    svg.line(rx, ry + rh, rx + rw, ry + rh, PALETTE["axis"], 1.4)

    strategies = [("range", "Range", PALETTE["purple"]), ("hash", "Hash", PALETTE["red"]), ("locality", "Locality (LDG)", PALETTE["green"])]
    slot = rw / 3.0
    for i, (key, title, col) in enumerate(strategies):
        if key not in part_4r:
            continue
        cut_pct, mb, sc_ms = part_4r[key]
        bx = rx + i * slot + slot * 0.22
        wbar = slot * 0.56
        hbar = (cut_pct / 100.0) * rh
        svg.rect(bx, ry + rh - hbar, wbar, hbar, col, rx=3)
        svg.text(bx + wbar / 2, ry + rh - hbar - 18, f"{cut_pct:.2f}%", size=11, weight="700", fill=col, anchor="middle")
        svg.text(bx + wbar / 2, ry + rh - hbar - 5, f"{mb:.2f} MB sent", size=9, fill=PALETTE["muted"], anchor="middle")
        svg.text(bx + wbar / 2, ry + rh + 16, title, size=10, weight="600", anchor="middle")
        svg.text(bx + wbar / 2, ry + rh + 30, f"(scatter {sc_ms:.0f} ms)", size=9, fill=PALETTE["muted"], anchor="middle")

    svg.save(out_path)
    print(f"  ✓ {out_path}")


def plot_weak_and_remediation(weak_csv: str, strong_csv: str, out_path: Path) -> None:
    wrows = _read_csv(weak_csv)
    srows = _read_csv(strong_csv)

    svg = SvgCanvas(960, 465, "Weak Scaling (250K Edges/Rank) & Remediation Load Balancing")

    # Left: Weak Scaling Hash vs Locality
    lx, ly, lw, lh = 75, 72, 395, 310
    svg.text(lx + lw / 2, 48, "Weak Scaling: Hash vs. Locality Partition", size=11,
             fill=PALETTE["muted"], anchor="middle")
    ranks_list = ["1", "2", "4"]
    w_hash = {r["ranks"]: float(r["median_ms"]) for r in wrows if r["partition"] == "hash"}
    w_loc = {r["ranks"]: float(r["median_ms"]) for r in wrows if r["partition"] == "locality"}
    vmax = max(list(w_hash.values()) + list(w_loc.values()) + [180.0])
    yt = _nice_ticks(vmax + 20, 5)
    ymax = yt[-1]
    svg.rect(lx, ly, lw, lh, fill=PALETTE["panel"], stroke=PALETTE["grid"])
    for t in yt:
        yy = ly + lh - (t / ymax) * lh
        svg.line(lx, yy, lx + lw, yy, PALETTE["grid"])
        svg.text(lx - 6, yy + 4, f"{int(t)}", size=10, fill=PALETTE["muted"], anchor="end")
    svg.line(lx, ly, lx, ly + lh, PALETTE["axis"], 1.4)
    svg.line(lx, ly + lh, lx + lw, ly + lh, PALETTE["axis"], 1.4)
    svg.text(18, ly + lh / 2, "Median Time (ms)", size=11, weight="600", anchor="middle",
             rotate=f"rotate(-90 18 {ly + lh / 2:.1f})")

    grp_w = lw / 3.0
    lbl_map = {"1": "1R (250K)", "2": "2R (500K)", "4": "4R (1M edges)"}
    for i, rk in enumerate(ranks_list):
        gx = lx + i * grp_w
        if rk in w_hash:
            h1 = (w_hash[rk] / ymax) * lh
            svg.rect(gx + grp_w * 0.16, ly + lh - h1, grp_w * 0.30, h1, PALETTE["red"], rx=2)
            svg.text(gx + grp_w * 0.31, ly + lh - h1 - 5, f"{w_hash[rk]:.1f}", size=9,
                     fill=PALETTE["red"], weight="600", anchor="middle")
        if rk in w_loc:
            h2 = (w_loc[rk] / ymax) * lh
            svg.rect(gx + grp_w * 0.50, ly + lh - h2, grp_w * 0.30, h2, PALETTE["green"], rx=2)
            svg.text(gx + grp_w * 0.65, ly + lh - h2 - 5, f"{w_loc[rk]:.1f}", size=9,
                     fill=PALETTE["green"], weight="600", anchor="middle")
        svg.text(gx + grp_w / 2, ly + lh + 18, lbl_map[rk], size=10, weight="600", anchor="middle")

    svg.rect(lx + 14, ly + 10, 12, 12, PALETTE["red"], rx=2)
    svg.text(lx + 30, ly + 20, "Hash", size=10)
    svg.rect(lx + 75, ly + 10, 12, 12, PALETTE["green"], rx=2)
    svg.text(lx + 91, ly + 20, "Locality (-27.7% @ 4R)", size=10, weight="600")

    # Right: Static vs Dynamic Remediation Imbalance & Speedup
    rx, ry, rw, rh = 550, 72, 375, 310
    svg.text(rx + rw / 2, 48, "Remediation Load Imbalance (Lower = Better Balance)", size=11,
             fill=PALETTE["muted"], anchor="middle")
    rem_pairs = [
        ("med 2R", "medium", "2"),
        ("med 4R", "medium", "4"),
        ("large 2R", "large", "2"),
        ("large 4R", "large", "4"),
    ]
    svg.rect(rx, ry, rw, rh, fill=PALETTE["panel"], stroke=PALETTE["grid"])
    yt2 = [0.0, 0.5, 1.0, 1.5, 2.0, 2.5, 3.0, 3.5]
    ymax2 = 3.5
    for t in yt2:
        yy = ry + rh - (t / ymax2) * rh
        svg.line(rx, yy, rx + rw, yy, PALETTE["grid"])
        svg.text(rx - 6, yy + 4, f"{t:.1f}", size=10, fill=PALETTE["muted"], anchor="end")
    # Ideal balance=1.0 reference line
    y_ideal = ry + rh - (1.0 / ymax2) * rh
    svg.line(rx, y_ideal, rx + rw, y_ideal, PALETTE["slate"], sw=1.3, dash="5,4")
    svg.text(rx + rw - 6, y_ideal - 5, "Ideal = 1.0", size=9, fill=PALETTE["slate"], anchor="end")
    svg.line(rx, ry, rx, ry + rh, PALETTE["axis"], 1.4)
    svg.line(rx, ry + rh, rx + rw, ry + rh, PALETTE["axis"], 1.4)

    gw = rw / len(rem_pairs)
    for i, (lbl, ds, rk) in enumerate(rem_pairs):
        st = next((r for r in srows if r["dataset"] == ds and r["ranks"] == rk and r["algorithm"] == "Remediate_MPI_Static"), None)
        dy = next((r for r in srows if r["dataset"] == ds and r["ranks"] == rk and r["algorithm"] == "Remediate_MPI_Dynamic"), None)
        gx = rx + i * gw
        if st:
            v1 = float(st["degree_imbalance"])
            spd1 = float(st["speedup_vs_serial"])
            h1 = (v1 / ymax2) * rh
            svg.rect(gx + gw * 0.14, ry + rh - h1, gw * 0.32, h1, PALETTE["amber"], rx=2)
            svg.text(gx + gw * 0.30, ry + rh - h1 - 14, f"{v1:.2f}", size=9, fill=PALETTE["amber"], weight="700", anchor="middle")
            svg.text(gx + gw * 0.30, ry + rh - h1 - 3, f"({spd1:.2f}×)", size=8, fill=PALETTE["muted"], anchor="middle")
        if dy:
            v2 = float(dy["degree_imbalance"])
            spd2 = float(dy["speedup_vs_serial"])
            h2 = (v2 / ymax2) * rh
            svg.rect(gx + gw * 0.50, ry + rh - h2, gw * 0.32, h2, PALETTE["teal"], rx=2)
            svg.text(gx + gw * 0.66, ry + rh - h2 - 14, f"{v2:.2f}", size=9, fill=PALETTE["teal"], weight="700", anchor="middle")
            svg.text(gx + gw * 0.66, ry + rh - h2 - 3, f"({spd2:.2f}×)", size=8, fill=PALETTE["muted"], anchor="middle")
        svg.text(gx + gw / 2, ry + rh + 18, lbl, size=10, weight="600", anchor="middle")

    svg.rect(rx + 14, ry + 10, 12, 12, PALETTE["amber"], rx=2)
    svg.text(rx + 30, ry + 20, "Static", size=10)
    svg.rect(rx + 80, ry + 10, 12, 12, PALETTE["teal"], rx=2)
    svg.text(rx + 96, ry + 20, "Dynamic (Master-Worker)", size=10, weight="600")

    svg.save(out_path)
    print(f"  ✓ {out_path}")


def plot_weight_sensitivity(sens_csv: str, out_path: Path) -> None:
    rows = _read_csv(sens_csv)
    if not rows:
        return
    # Group by (dataset, source)
    groups: Dict[str, List[Dict[str, str]]] = {}
    for r in rows:
        key = f'{r["dataset"]} (src={r["source"]})'
        groups.setdefault(key, []).append(r)

    svg = SvgCanvas(860, 450, "Weight-Sensitivity Analysis: Remediation Stability vs. Default Weights")
    px, py, pw, ph = 80, 72, 710, 295
    svg.rect(px, py, pw, ph, fill=PALETTE["panel"], stroke=PALETTE["grid"])
    svg.text(px + pw / 2, 48, "Top-5 Jaccard Similarity & Spearman Rank Correlation (ρ) Across Scoring Profiles",
             size=11, fill=PALETTE["muted"], anchor="middle")

    for yv in (0.0, 0.25, 0.5, 0.75, 1.0):
        yy = py + ph - yv * ph
        svg.line(px, yy, px + pw, yy, PALETTE["grid"])
        svg.text(px - 8, yy + 4, f"{yv:.2f}", size=10, fill=PALETTE["muted"], anchor="end")
    svg.line(px, py, px, py + ph, PALETTE["axis"], 1.4)
    svg.line(px, py + ph, px + pw, py + ph, PALETTE["axis"], 1.4)
    svg.text(18, py + ph / 2, "Stability Score (0–1)", size=11, weight="600", anchor="middle",
             rotate=f"rotate(-90 18 {py + ph / 2:.1f})")

    flat_rows = []
    for key, rlist in groups.items():
        for r in rlist:
            if r["profile"] != "default":
                flat_rows.append((f"{key}\n{r['profile']}", float(r["top5_jaccard"]), max(0.0, float(r["spearman_rho"])), int(r["top1_match"])))

    if not flat_rows:
        return

    slot = pw / len(flat_rows)
    for i, (lbl, j5, rho, m1) in enumerate(flat_rows):
        gx = px + i * slot
        bw = slot * 0.30
        h1 = j5 * ph
        h2 = rho * ph
        svg.rect(gx + slot * 0.16, py + ph - h1, bw, h1, PALETTE["blue"], rx=2)
        svg.text(gx + slot * 0.16 + bw / 2, py + ph - h1 - 5, f"{j5:.2f}", size=9, fill=PALETTE["blue"], weight="700", anchor="middle")
        svg.rect(gx + slot * 0.50, py + ph - h2, bw, h2, PALETTE["green"], rx=2)
        svg.text(gx + slot * 0.50 + bw / 2, py + ph - h2 - 5, f"{rho:.2f}", size=9, fill=PALETTE["green"], weight="700", anchor="middle")
        ds_lbl, prof_lbl = lbl.split("\n")
        svg.text(gx + slot / 2, py + ph + 15, prof_lbl, size=10, weight="600", anchor="middle")
        svg.text(gx + slot / 2, py + ph + 29, ds_lbl, size=8, fill=PALETTE["muted"], anchor="middle")
        svg.text(gx + slot / 2, py + ph + 42, "Top-1 OK" if m1 else "Top-1 Shift", size=8,
                 fill=PALETTE["green"] if m1 else PALETTE["red"], weight="600", anchor="middle")

    svg.rect(px + 14, py + 10, 12, 12, PALETTE["blue"], rx=2)
    svg.text(px + 30, py + 20, "Top-5 Jaccard Overlap", size=10)
    svg.rect(px + 180, py + 10, 12, 12, PALETTE["green"], rx=2)
    svg.text(px + 196, py + 20, "Spearman ρ Rank Correlation", size=10)

    svg.save(out_path)
    print(f"  ✓ {out_path}")


def plot_risk_heatmap(out_path: Path) -> None:
    edge_data = {
        "DCSync": (5, 4), "GenericAll": (5, 2), "WriteDACL": (5, 2),
        "AdminTo": (4, 3), "ForceChangePwd": (4, 2), "ReadLAPSPwd": (4, 3),
        "AllExtRights": (4, 2), "WriteOwner": (4, 1), "AddAllowedToAct": (4, 1),
        "HasSession": (3, 1), "Owns": (3, 1), "AddMember": (3, 2),
        "GenericWrite": (3, 2), "ExecuteDCOM": (3, 2), "AllowedToDel": (3, 1),
        "SQLAdmin": (3, 2), "CanRDP": (2, 3), "GPLink": (2, 1),
        "MemberOf": (1, 0), "Contains": (1, 0),
    }
    svg = SvgCanvas(780, 470, "Dual-Measure Risk Matrix: Structural Severity vs. Detection Coverage")
    px, py, pw, ph = 85, 68, 630, 325
    svg.text(svg.w / 2, 46, "Composite Display Risk = Severity × (1 − Coverage / 5)   [Scope Pack Sec. 2.5]",
             size=11, fill=PALETTE["muted"], anchor="middle")
    svg.rect(px, py, pw, ph, fill=PALETTE["panel"], stroke=PALETTE["grid"])

    def sx(cov: float) -> float:
        return px + ((cov + 0.5) / 6.0) * pw

    def sy(sev: float) -> float:
        return py + ph - ((sev - 0.5) / 5.0) * ph

    # Danger zone: cov <= 2, sev >= 3.5
    dz_x, dz_y = px, sy(5.45)
    dz_w, dz_h = sx(2.35) - px, sy(3.5) - dz_y
    svg.rect(dz_x, dz_y, dz_w, dz_h, fill=PALETTE["red"], stroke=PALETTE["red"], sw=1.0, opacity=0.09)
    svg.text(dz_x + 10, dz_y + 18, "HIGH-RISK / LOW-DETECTION GAP ZONE", size=10, fill=PALETTE["red"], weight="700")

    for c in range(6):
        xx = sx(c)
        svg.line(xx, py, xx, py + ph, PALETTE["grid"])
        svg.text(xx, py + ph + 16, str(c), size=10, fill=PALETTE["muted"], anchor="middle")
    for s in range(1, 6):
        yy = sy(s)
        svg.line(px, yy, px + pw, yy, PALETTE["grid"])
        svg.text(px - 8, yy + 4, str(s), size=10, fill=PALETTE["muted"], anchor="end")

    svg.line(px, py, px, py + ph, PALETTE["axis"], 1.4)
    svg.line(px, py + ph, px + pw, py + ph, PALETTE["axis"], 1.4)
    svg.text(px + pw / 2, py + ph + 40, "Detection Coverage Index (0 = Unmonitored, 5 = Verified Sigma/ATT&CK)",
             size=11, weight="600", anchor="middle")
    svg.text(18, py + ph / 2, "Structural Severity (1–5)", size=11, weight="600", anchor="middle",
             rotate=f"rotate(-90 18 {py + ph / 2:.1f})")

    # Offset stacked points sharing identical (cov, sev)
    cell_buckets: Dict[Tuple[int, int], List[str]] = {}
    for name, (sev, cov) in edge_data.items():
        cell_buckets.setdefault((cov, sev), []).append(name)

    for (cov, sev), names in cell_buckets.items():
        risk = sev * (1.0 - cov / 5.0)
        col = PALETTE["red"] if risk >= 3.0 else (PALETTE["amber"] if risk >= 1.8 else PALETTE["green"])
        for idx, name in enumerate(names):
            dy_off = (idx - (len(names) - 1) / 2.0) * 16.0
            cx = sx(cov) - 18 + (idx % 2) * 14
            cy = sy(sev) + dy_off
            svg.circle(cx, cy, 5.5 + risk * 1.1, col, stroke="#ffffff", sw=1.5, opacity=0.92)
            svg.text(cx + 12, cy + 4, f"{name} ({risk:.1f})", size=9, weight="600")

    svg.save(out_path)
    print(f"  ✓ {out_path}")


def main() -> None:
    parser = argparse.ArgumentParser(description="SOPF SVG Figure Generator")
    parser.add_argument("--results", type=str, default="benchmarks/results/phase3_demo_large.json")
    parser.add_argument("--p2-pinned", type=str, default="benchmarks/results/phase2_pinned_large.csv")
    parser.add_argument("--strong-csv", type=str, default="benchmarks/results/phase3_strong_scaling.csv")
    parser.add_argument("--isolated-csv", type=str, default="benchmarks/results/phase3_isolated_mpi_large.csv")
    parser.add_argument("--weak-csv", type=str, default="benchmarks/results/phase3_weak_scaling.csv")
    parser.add_argument("--sensitivity-csv", type=str, default="benchmarks/results/phase4_weight_sensitivity.csv")
    parser.add_argument("--output-dir", type=str, default="docs/figures")
    args = parser.parse_args()

    out_dir = Path(args.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    print("\n── SOPF Publication SVG Charts ──\n")
    plot_pareto_front(args.results, out_dir / "pareto_front.svg")
    plot_strong_scaling(args.p2_pinned, args.strong_csv, args.isolated_csv, out_dir / "speedup_strong_scaling.svg")
    plot_mpi_breakdown_and_partitions(args.strong_csv, args.isolated_csv, out_dir / "mpi_partition_breakdown.svg")
    plot_weak_and_remediation(args.weak_csv, args.strong_csv, out_dir / "weak_scaling_and_remediation.svg")
    plot_weight_sensitivity(args.sensitivity_csv, out_dir / "weight_sensitivity.svg")
    plot_risk_heatmap(out_dir / "risk_heatmap.svg")
    print(f"\n✓ SVG charts generated in {out_dir}/\n")


if __name__ == "__main__":
    main()
