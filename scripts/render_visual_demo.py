#!/usr/bin/env python3
"""
SOPF — Interactive Visual Attack-Path & Demo Dashboard Generator.

Renders:
  1. Publication SVG comparing Shortest (min-hops) vs Stealthiest (min-severity)
     Pareto attack paths from an entry point to Domain Admins.
  2. Self-contained offline HTML dashboard (`demo/sopf_visual_demo.html`) with
     interactive path selection, ATT&CK annotations, timing speedup cards, and
     prioritized remediation recommendations.
"""

from __future__ import annotations

import argparse
import html
import json
import os
from collections import defaultdict
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple


def _build_layered_graph(data: dict) -> Tuple[List[dict], List[dict], List[dict]]:
    """Extract unified node/edge layers across the Pareto front & BFS/Dijkstra."""
    front = data.get("pareto_front", [])
    paths: List[dict] = list(front)
    if not paths:
        for k in ("bfs_path", "dijkstra_path"):
            p = data.get(k, {})
            if p.get("nodes"):
                paths.append(p)

    # Deduplicate paths with identical node sequence for crisp visualization
    seen_seqs: Set[Tuple[str, ...]] = set()
    uniq_paths: List[dict] = []
    for idx, p in enumerate(paths):
        seq = tuple(p.get("nodes", []))
        if not seq or seq in seen_seqs:
            continue
        seen_seqs.add(seq)
        p_copy = dict(p)
        p_copy["_idx"] = len(uniq_paths)
        uniq_paths.append(p_copy)

    if not uniq_paths:
        return [], [], []

    # Label roles
    min_h = min(p["hops"] for p in uniq_paths)
    min_s = min(p["severity"] for p in uniq_paths)
    for p in uniq_paths:
        if p["hops"] == min_h and p["severity"] == min_s:
            p["_role"] = "Shortest & Stealthiest"
            p["_color"] = "#10b981"
        elif p["hops"] == min_h:
            p["_role"] = "Shortest (Noisy / High Sev)"
            p["_color"] = "#ef4444"
        elif p["severity"] == min_s:
            p["_role"] = "Stealthiest (Min Severity)"
            p["_color"] = "#10b981"
        else:
            p["_role"] = "Pareto Trade-off"
            p["_color"] = "#3b82f6"

    # Compute topological layer (column) for every unique node
    node_meta: Dict[str, dict] = {}
    max_hop = max(len(p["nodes"]) - 1 for p in uniq_paths)
    for p in uniq_paths:
        names = p.get("nodes", [])
        tiers = p.get("node_tiers", ["Tier-2"] * len(names))
        types = p.get("node_types", ["Unknown"] * len(names))
        for i, name in enumerate(names):
            col = max_hop if i == len(names) - 1 else i
            if name not in node_meta:
                node_meta[name] = {
                    "name": name,
                    "tier": tiers[i] if i < len(tiers) else "Tier-2",
                    "type": types[i] if i < len(types) else "Unknown",
                    "col": col,
                    "path_indices": [],
                }
            else:
                if i == len(names) - 1:
                    node_meta[name]["col"] = max_hop
                else:
                    node_meta[name]["col"] = min(node_meta[name]["col"], col)
            node_meta[name]["path_indices"].append(p["_idx"])

    # Assign vertical rows inside each column
    col_buckets: Dict[int, List[dict]] = defaultdict(list)
    for nm in node_meta.values():
        col_buckets[nm["col"]].append(nm)
    for col in col_buckets:
        col_buckets[col].sort(key=lambda n: (min(n["path_indices"]), n["name"]))

    # Collect unique edges with associated path indices
    edge_map: Dict[Tuple[str, str, str], dict] = {}
    for p in uniq_paths:
        names = p.get("nodes", [])
        etypes = p.get("edge_types", [])
        esevs = p.get("edge_severities", [])
        ttps = p.get("attack_techniques", [])
        for i in range(len(names) - 1):
            u, v = names[i], names[i + 1]
            et = etypes[i] if i < len(etypes) else "Edge"
            sev = esevs[i] if i < len(esevs) else 1
            ttp = ttps[i] if i < len(ttps) else ""
            key = (u, v, et)
            if key not in edge_map:
                edge_map[key] = {
                    "src": u, "dst": v, "edge_type": et,
                    "severity": sev, "ttp": ttp, "path_indices": [],
                }
            edge_map[key]["path_indices"].append(p["_idx"])

    # Assign x, y coordinates
    col_gap = 210
    row_gap = 92
    max_rows = max(len(v) for v in col_buckets.values())
    total_h = max(380, max_rows * row_gap + 140)
    margin_x = 115

    for col, nodes_in_col in col_buckets.items():
        n_items = len(nodes_in_col)
        start_y = (total_h - (n_items - 1) * row_gap) / 2.0
        for r_idx, nm in enumerate(nodes_in_col):
            nm["x"] = margin_x + col * col_gap
            nm["y"] = start_y + r_idx * row_gap
            nm["rows_in_col"] = n_items

    nodes_list = list(node_meta.values())
    edges_list = list(edge_map.values())
    return uniq_paths, nodes_list, edges_list


def _short_label(name: str, limit: int = 20) -> str:
    clean = name.split("@")[0].split(".")[0]
    return clean if len(clean) <= limit else clean[: limit - 1] + "…"


def render_attack_graph_svg(data: dict, out_path: Path, dark: bool = False) -> Tuple[str, int, int]:
    uniq_paths, nodes_list, edges_list = _build_layered_graph(data)
    if not nodes_list:
        return "", 0, 0

    max_x = max(n["x"] for n in nodes_list) + 125
    max_y = max(n["y"] for n in nodes_list) + 100
    w = max(860, int(max_x))
    h = max(400, int(max_y))

    bg = "#0f172a" if dark else "#ffffff"
    panel = "#1e293b" if dark else "#f8fafc"
    border = "#334155" if dark else "#cbd5e1"
    text_c = "#f8fafc" if dark else "#0f172a"
    muted_c = "#94a3b8" if dark else "#64748b"

    node_by_name = {n["name"]: n for n in nodes_list}
    lines: List[str] = [
        f'<svg id="attackGraphSvg" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" '
        f'width="100%" style="max-width:{w}px; height:auto; background:{bg}; border-radius:10px; '
        f'font-family: Inter, -apple-system, BlinkMacSystemFont, \'Segoe UI\', sans-serif;">',
        f'<defs>',
    ]
    for col_id, col_hex in (("red", "#ef4444"), ("blue", "#3b82f6"), ("green", "#10b981")):
        lines.append(
            f'<marker id="arr-{col_id}" viewBox="0 0 10 10" refX="8" refY="5" '
            f'markerWidth="7" markerHeight="7" orient="auto-start-reverse">'
            f'<path d="M 0 1.5 L 9 5 L 0 8.5 z" fill="{col_hex}"/></marker>'
        )
    lines.append("</defs>")
    lines.append(f'<rect x="0" y="0" width="{w}" height="{h}" fill="{bg}" rx="10"/>')

    src_name = data.get("graph", {}).get("source", {}).get("name", "Entry Point")
    tgt_name = data.get("graph", {}).get("target", {}).get("name", "Domain Admins")
    lines.append(
        f'<text x="24" y="30" font-size="15" font-weight="700" fill="{text_c}">'
        f'Pareto Attack Paths: {html.escape(src_name)} → {html.escape(tgt_name)}</text>'
    )
    lines.append(
        f'<text x="24" y="48" font-size="11" fill="{muted_c}">'
        f'Comparing shortest noisy route (red) vs. lowest-severity stealth route (green)</text>'
    )

    # Legend pills top-right
    leg = [
        ("Shortest Path", "#ef4444"),
        ("Trade-off Path", "#3b82f6"),
        ("Stealthiest Path", "#10b981"),
    ]
    lx = w - 360
    for idx, (lbl, col) in enumerate(leg):
        x0 = lx + idx * 116
        lines.append(f'<line x1="{x0}" y1="30" x2="{x0 + 18}" y2="30" stroke="{col}" stroke-width="3"/>')
        lines.append(f'<text x="{x0 + 24}" y="34" font-size="11" fill="{text_c}">{lbl}</text>')

    # Draw edges first
    for e_idx, e in enumerate(edges_list):
        u = node_by_name[e["src"]]
        v = node_by_name[e["dst"]]
        pidxs = e["path_indices"]
        # Prioritize green if stealthiest passes through, red if shortest passes through
        roles = [uniq_paths[i]["_role"] for i in pidxs]
        if any("Stealthiest" in r for r in roles):
            col, mk = "#10b981", "arr-green"
        elif any("Shortest" in r for r in roles):
            col, mk = "#ef4444", "arr-red"
        else:
            col, mk = "#3b82f6", "arr-blue"

        x1, y1 = u["x"] + 62, u["y"]
        x2, y2 = v["x"] - 66, v["y"]
        dx = max(40.0, (x2 - x1) * 0.45)
        curve_off = ((e_idx % 3) - 1) * 10.0 if abs(y2 - y1) < 12 else 0.0
        cy1 = y1 + curve_off
        cy2 = y2 + curve_off
        p_attr = " ".join(str(i) for i in pidxs)
        dash = 'stroke-dasharray="7,4"' if col == "#ef4444" else ""

        lines.append(
            f'<g class="graph-edge" data-paths="{p_attr}" '
            f'data-label="{html.escape(e["edge_type"])} (sev:{e["severity"]}) {html.escape(e["ttp"])}">'
            f'<path d="M {x1:.1f} {y1:.1f} C {x1 + dx:.1f} {cy1:.1f}, {x2 - dx:.1f} {cy2:.1f}, {x2:.1f} {y2:.1f}" '
            f'fill="none" stroke="{col}" stroke-width="2.6" {dash} marker-end="url(#{mk})"/>'
        )
        mx = (x1 + x2) / 2.0
        my = (cy1 + cy2) / 2.0 - 8.0
        elabel = f'{e["edge_type"]} [{e["severity"]}]'
        if e["ttp"]:
            elabel += f' {e["ttp"]}'
        pill_w = max(72, len(elabel) * 5.7 + 10)
        lines.append(
            f'<rect x="{mx - pill_w / 2:.1f}" y="{my - 11:.1f}" width="{pill_w:.1f}" height="16" '
            f'rx="4" fill="{panel}" stroke="{col}" stroke-width="0.9" opacity="0.95"/>'
        )
        lines.append(
            f'<text x="{mx:.1f}" y="{my:.1f}" text-anchor="middle" font-size="9.5" '
            f'font-weight="600" fill="{text_c}">{html.escape(elabel)}</text></g>'
        )

    # Draw nodes
    tier_colors = {
        "Tier-0": ("#ef4444", "#7f1d1d" if dark else "#fee2e2"),
        "Tier-1": ("#f59e0b", "#78350f" if dark else "#fef3c7"),
        "Tier-2": ("#10b981", "#064e3b" if dark else "#dcfce7"),
    }
    for n in nodes_list:
        stroke_col, fill_col = tier_colors.get(n["tier"], ("#64748b", panel))
        p_attr = " ".join(str(i) for i in set(n["path_indices"]))
        nx, ny = n["x"] - 62, n["y"] - 22
        lines.append(
            f'<g class="graph-node" data-paths="{p_attr}" '
            f'data-info="{html.escape(n["name"])} · {html.escape(n["type"])} · {html.escape(n["tier"])}">'
            f'<rect x="{nx:.1f}" y="{ny:.1f}" width="124" height="44" rx="8" '
            f'fill="{fill_col}" stroke="{stroke_col}" stroke-width="2.0"/>'
            f'<text x="{n["x"]:.1f}" y="{n["y"] - 3:.1f}" text-anchor="middle" font-size="11" '
            f'font-weight="700" fill="{text_c}">{html.escape(_short_label(n["name"], 17))}</text>'
            f'<text x="{n["x"]:.1f}" y="{n["y"] + 13:.1f}" text-anchor="middle" font-size="9.5" '
            f'fill="{muted_c}">{html.escape(n["type"])} · {html.escape(n["tier"])}</text></g>'
        )

    lines.append("</svg>")
    svg_str = "\n".join(lines)
    if out_path:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(svg_str, encoding="utf-8")
        print(f"  ✓ {out_path}")
    return svg_str, w, h


def render_html_dashboard(data: dict, out_html: Path, figures_rel: str = "../docs/figures") -> None:
    svg_dark, _, _ = render_attack_graph_svg(data, out_path=None, dark=True)
    graph = data.get("graph", {})
    timing = data.get("timing", {})
    omp = data.get("openmp", {})
    mpi = data.get("mpi", {})
    front = data.get("pareto_front", [])
    rems = data.get("remediations", [])

    sh = min(front, key=lambda p: (p["hops"], p["severity"])) if front else data.get("bfs_path", {})
    st = min(front, key=lambda p: (p["severity"], p["hops"])) if front else data.get("dijkstra_path", {})
    sev_red = (100.0 * (1.0 - st["severity"] / sh["severity"])) if sh and st and sh.get("severity", 0) > 0 else 0.0

    pareto_rows_html = []
    for idx, p in enumerate(front):
        badge_col = "#ef4444" if p["hops"] == sh.get("hops") and p["severity"] == sh.get("severity") else (
            "#10b981" if p["severity"] == st.get("severity") and p["hops"] == st.get("hops") else "#3b82f6"
        )
        chain = " → ".join(_short_label(n, 16) for n in p.get("nodes", []))
        ttps = ", ".join(sorted({t for t in p.get("attack_techniques", []) if t})) or "None (Group Chain)"
        pareto_rows_html.append(
            f'<tr class="path-row" data-pidx="{idx}" onclick="selectPath({idx})">'
            f'<td><span class="dot" style="background:{badge_col}"></span>#{idx + 1}</td>'
            f'<td><strong>{p["hops"]}</strong></td>'
            f'<td><strong>{p["severity"]}</strong></td>'
            f'<td>{p["coverage"]}</td>'
            f'<td>{p["risk"]:.2f}</td>'
            f'<td><code>{html.escape(ttps)}</code></td>'
            f'<td class="chain">{html.escape(chain)}</td>'
            f'</tr>'
        )

    rem_rows_html = []
    for idx, r in enumerate(rems[:10]):
        rem_rows_html.append(
            f'<tr>'
            f'<td>#{idx + 1}</td>'
            f'<td><code>{html.escape(r["edge"])}</code></td>'
            f'<td><span class="pill">{html.escape(r["type"])}</span></td>'
            f'<td>{r["exposure"]:.1f}</td>'
            f'<td><strong>{r["priority"]:.2f}</strong></td>'
            f'</tr>'
        )

    omp_spd = omp.get("speedup_vs_serial", 0.0)
    mpi_spd = mpi.get("speedup_vs_serial", 0.0)
    src_label = graph.get("source", {}).get("name", "Entry")
    tgt_label = graph.get("target", {}).get("name", "Domain Admins")

    doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>SOPF — Parallel Multi-Objective AD Security Demo</title>
<style>
  :root {{
    --bg: #020617; --card: #0f172a; --border: #1e293b;
    --text: #f1f5f9; --muted: #94a3b8; --blue: #3b82f6;
    --green: #10b981; --red: #ef4444; --amber: #f59e0b;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0; padding: 28px; background: var(--bg); color: var(--text);
    font-family: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    line-height: 1.5;
  }}
  .wrap {{ max-width: 1260px; margin: 0 auto; }}
  .header {{
    display: flex; justify-content: space-between; align-items: flex-end;
    border-bottom: 1px solid var(--border); padding-bottom: 16px; margin-bottom: 22px;
    flex-wrap: wrap; gap: 12px;
  }}
  h1 {{ margin: 0; font-size: 24px; letter-spacing: -0.02em; }}
  .sub {{ color: var(--muted); font-size: 13px; margin-top: 4px; }}
  .kpis {{
    display: grid; grid-template-columns: repeat(auto-fit, minmax(215px, 1fr));
    gap: 14px; margin-bottom: 22px;
  }}
  .kpi {{
    background: var(--card); border: 1px solid var(--border); border-radius: 10px;
    padding: 15px 18px;
  }}
  .kpi .lbl {{ color: var(--muted); font-size: 12px; text-transform: uppercase; letter-spacing: .04em; }}
  .kpi .val {{ font-size: 26px; font-weight: 700; margin-top: 4px; }}
  .kpi .hint {{ font-size: 12px; color: var(--muted); margin-top: 2px; }}
  .card {{
    background: var(--card); border: 1px solid var(--border); border-radius: 12px;
    padding: 18px 20px; margin-bottom: 20px;
  }}
  .card-head {{
    display: flex; justify-content: space-between; align-items: center;
    margin-bottom: 12px; flex-wrap: wrap; gap: 10px;
  }}
  h2 {{ margin: 0; font-size: 16px; }}
  button {{
    background: #1e293b; color: var(--text); border: 1px solid #334155;
    padding: 6px 12px; border-radius: 6px; cursor: pointer; font-size: 12px;
  }}
  button:hover {{ border-color: var(--blue); }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ text-align: left; padding: 9px 10px; border-bottom: 1px solid var(--border); }}
  th {{ color: var(--muted); font-size: 11px; text-transform: uppercase; }}
  tr.path-row {{ cursor: pointer; transition: background .15s; }}
  tr.path-row:hover, tr.path-row.active {{ background: #1e293b; }}
  .dot {{ display: inline-block; width: 9px; height: 9px; border-radius: 50%; margin-right: 6px; }}
  .pill {{
    background: #1e293b; border: 1px solid #334155; padding: 2px 7px;
    border-radius: 999px; font-size: 11px;
  }}
  .chain {{ color: #cbd5e1; font-size: 12px; }}
  .grid2 {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(460px, 1fr)); gap: 18px; }}
  .fig {{ width: 100%; border-radius: 8px; background: #fff; padding: 6px; }}
  .inspector {{
    font-size: 12px; color: #38bdf8; min-height: 18px; margin-top: 8px;
  }}
  .dim {{ opacity: 0.14 !important; transition: opacity .2s; }}
</style>
</head>
<body>
<div class="wrap">
  <div class="header">
    <div>
      <h1>SOPF — Stealth-Optimized Active Directory Attack-Path Analyzer</h1>
      <div class="sub">Query: <strong>{html.escape(src_label)}</strong> → <strong>{html.escape(tgt_label)}</strong> &nbsp;|&nbsp;
      Graph: {graph.get("nodes", 0):,} nodes, {graph.get("edges", 0):,} edges &nbsp;|&nbsp; Weight Profile: {html.escape(graph.get("weight_profile", "default"))}</div>
    </div>
    <div><button onclick="resetSelection()">Show All Pareto Paths</button></div>
  </div>

  <div class="kpis">
    <div class="kpi">
      <div class="lbl">Severity Reduction</div>
      <div class="val" style="color:var(--green)">-{sev_red:.1f}%</div>
      <div class="hint">Shortest sev {sh.get("severity", 0)} ({sh.get("hops", 0)} hops) → Stealthiest sev {st.get("severity", 0)} ({st.get("hops", 0)} hops)</div>
    </div>
    <div class="kpi">
      <div class="lbl">Serial vs. BFS Cost</div>
      <div class="val" style="color:var(--amber)">{timing.get("pareto_ms", 0):.2f} ms</div>
      <div class="hint">BFS baseline: {timing.get("bfs_ms", 0):.3f} ms · Pareto front size: {len(front)}</div>
    </div>
    <div class="kpi">
      <div class="lbl">OpenMP Execution</div>
      <div class="val" style="color:var(--blue)">{timing.get("omp_pareto_ms", 0):.2f} ms</div>
      <div class="hint">{omp_spd:.2f}× vs serial ({timing.get("threads", 1)} threads/rank)</div>
    </div>
    <div class="kpi">
      <div class="lbl">MPI + Hybrid</div>
      <div class="val" style="color:#a78bfa">{timing.get("mpi_pareto_ms", 0):.2f} ms</div>
      <div class="hint">{mpi_spd:.2f}× vs serial ({mpi.get("ranks", timing.get("ranks", 1))} ranks · {html.escape(mpi.get("partition", "none"))}, {mpi.get("cross_edge_ratio", 0)*100:.1f}% cuts)</div>
    </div>
  </div>

  <div class="card">
    <div class="card-head">
      <h2>Interactive Attack-Path Graph (Click a Pareto row below to isolate route)</h2>
      <span class="sub">Green = Stealthiest route &nbsp;|&nbsp; Red dashed = Shortest noisy route</span>
    </div>
    <div style="overflow-x:auto;">{svg_dark}</div>
    <div class="inspector" id="inspector">Hover any node or edge to inspect properties.</div>
  </div>

  <div class="card">
    <div class="card-head"><h2>Pareto Frontier Trade-Off Paths</h2></div>
    <table>
      <thead><tr><th>Path</th><th>Hops</th><th>Severity</th><th>Coverage</th><th>Risk</th><th>MITRE ATT&amp;CK</th><th>Full Route</th></tr></thead>
      <tbody>{"".join(pareto_rows_html)}</tbody>
    </table>
  </div>

  <div class="card">
    <div class="card-head"><h2>Top Counterfactual Defensive Remediations (Exposure / Cost)</h2></div>
    <table>
      <thead><tr><th>Rank</th><th>Candidate Edge Removal</th><th>Edge Type</th><th>Exposure Eliminated</th><th>Priority Score</th></tr></thead>
      <tbody>{"".join(rem_rows_html)}</tbody>
    </table>
  </div>

  <div class="grid2">
    <div class="card">
      <div class="card-head"><h2>Strong Scaling Comparison</h2></div>
      <img class="fig" src="{figures_rel}/speedup_strong_scaling.svg" alt="Strong Scaling"/>
    </div>
    <div class="card">
      <div class="card-head"><h2>MPI Breakdown &amp; Partition Quality</h2></div>
      <img class="fig" src="{figures_rel}/mpi_partition_breakdown.svg" alt="MPI Partition Breakdown"/>
    </div>
  </div>
</div>

<script>
function selectPath(idx) {{
  document.querySelectorAll('.path-row').forEach(r => r.classList.toggle('active', Number(r.dataset.pidx) === idx));
  document.querySelectorAll('.graph-edge, .graph-node').forEach(el => {{
    const ps = (el.dataset.paths || '').split(' ').map(Number);
    el.classList.toggle('dim', !ps.includes(idx));
  }});
}}
function resetSelection() {{
  document.querySelectorAll('.path-row').forEach(r => r.classList.remove('active'));
  document.querySelectorAll('.graph-edge, .graph-node').forEach(el => el.classList.remove('dim'));
}}
document.querySelectorAll('.graph-node').forEach(el => {{
  el.addEventListener('mouseenter', () => {{
    document.getElementById('inspector').textContent = 'Node: ' + el.dataset.info;
  }});
}});
document.querySelectorAll('.graph-edge').forEach(el => {{
  el.addEventListener('mouseenter', () => {{
    document.getElementById('inspector').textContent = 'Edge: ' + el.dataset.label;
  }});
}});
</script>
</body>
</html>"""
    out_html.parent.mkdir(parents=True, exist_ok=True)
    out_html.write_text(doc, encoding="utf-8")
    print(f"  ✓ {out_html}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Render SOPF Attack Graph SVG & HTML Dashboard")
    parser.add_argument("--results", type=str, required=True, help="SOPF JSON output file")
    parser.add_argument("--svg-out", type=str, default="docs/figures/attack_path_comparison.svg")
    parser.add_argument("--html-out", type=str, default="demo/sopf_visual_demo.html")
    parser.add_argument("--figures-rel", type=str, default="../docs/figures")
    args = parser.parse_args()

    data = json.loads(Path(args.results).read_text(encoding="utf-8"))
    if args.svg_out:
        render_attack_graph_svg(data, Path(args.svg_out), dark=False)
    if args.html_out:
        render_html_dashboard(data, Path(args.html_out), figures_rel=args.figures_rel)


if __name__ == "__main__":
    main()
