#!/usr/bin/env python3
"""
SOPF — Local Light-Theme Web GUI Backend (Zero External Dependencies).

Serves the interactive SOPF dashboard (`visualization/index.html`) and bridges
dashboard controls directly to the compiled C++17 OpenMP + Open MPI engine:
  - Run Serial, OpenMP (custom thread count & pinning), and MPI+Hybrid
    (custom rank count, threads/rank, Hash/Range/Locality partition) live
  - Capture BOTH exact verbatim CLI stdout and complete structured JSON
  - Inspect dataset entry points / Domain Admin targets dynamically
  - Generate custom synthetic AD graphs or import BloodHound CE / legacy JSON
  - Load reproducible strong/weak scaling & weight-sensitivity CSV campaigns
  - Execute live CTest verification (1R / 2R / 4R)

Usage:
    python3 visualization/app.py              # Starts on http://127.0.0.1:8765
    python3 visualization/app.py --port 8080 --no-open
"""

from __future__ import annotations

import argparse
import csv
import functools
import http.server
import json
import mimetypes
import os
import re
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import webbrowser
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

ROOT_DIR = Path(__file__).resolve().parent.parent
VIS_DIR = Path(__file__).resolve().parent
BUILD_DIR = ROOT_DIR / "build"
SOPF_BIN = BUILD_DIR / "sopf"
DATA_DIR = ROOT_DIR / "data"
RESULTS_DIR = ROOT_DIR / "benchmarks" / "results"
EXAMPLES_BH_DIR = ROOT_DIR / "examples" / "bloodhound_sample"

ANSI_RE = re.compile(r"\x1b\[([0-9;]*)m")


def _clean_ansi(text: str) -> str:
    return ANSI_RE.sub("", text)


def _ansi_to_html_spans(text: str) -> str:
    """Convert terminal ANSI color codes to safe HTML spans styled for light paper."""
    import html

    color_map = {
        "31": "ansi-red",
        "32": "ansi-green",
        "33": "ansi-amber",
        "34": "ansi-blue",
        "35": "ansi-purple",
        "36": "ansi-cyan",
        "37": "ansi-ink",
        "90": "ansi-muted",
    }
    out: List[str] = []
    pos = 0
    bold = False
    cls = ""

    def open_span() -> str:
        classes = []
        if cls:
            classes.append(cls)
        if bold:
            classes.append("ansi-bold")
        return f'<span class="{" ".join(classes)}">' if classes else ""

    opened = False
    for m in ANSI_RE.finditer(text):
        chunk = text[pos : m.start()]
        if chunk:
            out.append(html.escape(chunk))
        codes = [c for c in m.group(1).split(";") if c]
        if not codes or "0" in codes:
            if opened:
                out.append("</span>")
                opened = False
            bold = False
            cls = ""
        else:
            for c in codes:
                if c == "1":
                    bold = True
                elif c in color_map:
                    cls = color_map[c]
            if opened:
                out.append("</span>")
                opened = False
            tag = open_span()
            if tag:
                out.append(tag)
                opened = True
        pos = m.end()

    tail = text[pos:]
    if tail:
        out.append(html.escape(tail))
    if opened:
        out.append("</span>")
    return "".join(out)


# Dataset entry-point & target cache keyed by (dir_str, mtime)
_DATASET_CACHE: Dict[Tuple[str, float], dict] = {}
_CACHE_LOCK = threading.Lock()


def _resolve_dataset_dir(dataset_key: str) -> Optional[Path]:
    """Resolve safe dataset directory from preset key or validated path under workspace."""
    key = dataset_key.strip()
    if not key:
        return None
    if key == "bh_ce":
        target = DATA_DIR / "bh_ce_sample"
        if not (target / "edges.csv").exists() and (EXAMPLES_BH_DIR / "ce").is_dir():
            _import_bh_sample("ce", target)
        return target if target.is_dir() else None
    if key == "bh_legacy":
        target = DATA_DIR / "bh_legacy_sample"
        if not (target / "edges.csv").exists() and (EXAMPLES_BH_DIR / "combined_legacy.json").is_file():
            _import_bh_sample("legacy", target)
        return target if target.is_dir() else None

    candidate = DATA_DIR / key
    if candidate.is_dir() and (candidate / "edges.csv").exists():
        return candidate

    p = Path(key)
    if not p.is_absolute():
        p = (ROOT_DIR / p).resolve()
    else:
        p = p.resolve()
    # Restrict filesystem access to paths within project root
    try:
        p.relative_to(ROOT_DIR.resolve())
    except ValueError:
        return None
    if p.is_dir() and (p / "edges.csv").exists():
        return p
    return None


def _import_bh_sample(kind: str, out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    cmd = [sys.executable, str(ROOT_DIR / "generator" / "bloodhound_import.py"), "--output-dir", str(out_dir)]
    if kind == "ce":
        cmd.extend(["--input-dir", str(EXAMPLES_BH_DIR / "ce")])
    else:
        cmd.extend(["--input-file", str(EXAMPLES_BH_DIR / "combined_legacy.json")])
    subprocess.run(cmd, cwd=str(ROOT_DIR / "generator"), capture_output=True, text=True, check=False)


def _inspect_dataset(dataset_dir: Path) -> dict:
    """Extract metadata, Domain Admin targets, and entry-point users from nodes.csv."""
    nodes_csv = dataset_dir / "nodes.csv"
    edges_csv = dataset_dir / "edges.csv"
    meta_json = dataset_dir / "metadata.json"
    mtime = nodes_csv.stat().st_mtime if nodes_csv.exists() else edges_csv.stat().st_mtime
    cache_key = (str(dataset_dir), mtime)

    with _CACHE_LOCK:
        if cache_key in _DATASET_CACHE:
            return _DATASET_CACHE[cache_key]

    entry_points: List[dict] = []
    targets: List[dict] = []
    fallback_users: List[dict] = []
    node_count = 0

    preferred_large = {20992, 536}
    if nodes_csv.exists():
        with open(nodes_csv, newline="", encoding="utf-8", errors="replace") as f:
            reader = csv.reader(f)
            next(reader, None)
            for row in reader:
                if len(row) < 4:
                    continue
                node_count += 1
                nid_s, name, ntype, tier = row[0], row[1], row[2], row[3]
                attrs = row[4] if len(row) > 4 else ""
                try:
                    nid = int(nid_s)
                except ValueError:
                    continue
                upper = name.upper()
                is_da = (
                    upper == "DOMAIN ADMINS"
                    or upper.startswith("DOMAIN ADMINS@")
                    or upper == "DOMAIN_ADMIN_TARGET"
                    or upper == "ENTERPRISE ADMINS"
                    or upper.startswith("ENTERPRISE ADMINS@")
                    or '"is_domain_admin": true' in attrs
                    or '"is_domain_admin":true' in attrs
                )
                is_ep = '"is_entry_point": true' in attrs or '"is_entry_point":true' in attrs
                if is_da:
                    targets.append({"id": nid, "name": name, "type": ntype, "tier": tier})
                if is_ep and (len(entry_points) < 60 or nid in preferred_large):
                    entry_points.append({"id": nid, "name": name, "type": ntype, "tier": tier})
                elif nid in preferred_large and dataset_dir.name == "large":
                    entry_points.append({"id": nid, "name": name, "type": ntype, "tier": tier})
                elif ntype == "User" and tier in ("2", "Tier-2", "Tier2") and len(fallback_users) < 25:
                    fallback_users.append({"id": nid, "name": name, "type": ntype, "tier": tier})

    if not entry_points:
        entry_points = fallback_users[:20]

    # Put notable rich multi-path entry points first for large dataset demo
    if dataset_dir.name == "large":
        preferred = [20992, 536]
        seen_ids = set()
        deduped = []
        for ep in entry_points:
            if ep["id"] not in seen_ids:
                seen_ids.add(ep["id"])
                deduped.append(ep)
        deduped.sort(key=lambda e: (preferred.index(e["id"]) if e["id"] in preferred else 999, e["id"]))
        entry_points = deduped[:60]

    edge_count = 0
    if meta_json.exists():
        try:
            meta = json.loads(meta_json.read_text(encoding="utf-8"))
            node_count = int(meta.get("num_nodes", node_count))
            edge_count = int(meta.get("num_edges", 0))
        except Exception:
            pass
    if edge_count == 0 and edges_csv.exists():
        with open(edges_csv, "rb") as f:
            edge_count = max(0, sum(1 for _ in f) - 1)

    info = {
        "name": dataset_dir.name,
        "path": str(dataset_dir.relative_to(ROOT_DIR)),
        "nodes": node_count,
        "edges": edge_count,
        "entry_points": entry_points,
        "targets": targets,
    }
    with _CACHE_LOCK:
        _DATASET_CACHE[cache_key] = info
    return info


def _list_datasets() -> List[dict]:
    items: List[dict] = []
    # Preferred order
    preferred = [
        ("large", "Synthetic Large AD (100K nodes / 1M edges)"),
        ("medium", "Synthetic Medium AD (10K nodes / 100K edges)"),
        ("small", "Synthetic Small AD (1K nodes / 10K edges)"),
        ("tiny", "Synthetic Tiny AD (100 nodes / 503 edges)"),
    ]
    seen = set()
    for key, label in preferred:
        d = DATA_DIR / key
        if (d / "edges.csv").exists():
            info = _inspect_dataset(d)
            items.append({"key": key, "label": label, "nodes": info["nodes"], "edges": info["edges"]})
            seen.add(key)

    # BloodHound fixtures
    if (EXAMPLES_BH_DIR / "ce").is_dir():
        items.append({
            "key": "bh_ce",
            "label": "BloodHound CE Export (SYNTHCORP.LOCAL)",
            "nodes": 55,
            "edges": 57,
        })
        seen.add("bh_ce_sample")
    if (EXAMPLES_BH_DIR / "combined_legacy.json").is_file():
        items.append({
            "key": "bh_legacy",
            "label": "BloodHound Legacy JSON (SYNTHCORP.LOCAL)",
            "nodes": 55,
            "edges": 57,
        })
        seen.add("bh_legacy_sample")

    # Any user-created / imported folders inside data/
    if DATA_DIR.is_dir():
        for child in sorted(DATA_DIR.iterdir()):
            if child.is_dir() and child.name not in seen and (child / "edges.csv").exists():
                info = _inspect_dataset(child)
                items.append({
                    "key": child.name,
                    "label": f"Custom Dataset: {child.name} ({info['nodes']:,}n / {info['edges']:,}e)",
                    "nodes": info["nodes"],
                    "edges": info["edges"],
                })
    return items


def _read_csv_rows(path: Path) -> List[dict]:
    if not path.exists():
        return []
    with open(path, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


class SopfGuiHandler(http.server.BaseHTTPRequestHandler):
    server_version = "SOPF-GUI/1.0"

    def log_message(self, format: str, *args: Any) -> None:
        # Quiet clean request logging
        return

    def _send_json(self, payload: Any, status: int = 200) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def _send_file(self, path: Path) -> None:
        if not path.is_file():
            self.send_error(404, "Not found")
            return
        ctype, _ = mimetypes.guess_type(str(path))
        data = path.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", f"{ctype or 'application/octet-stream'}; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def _read_json_body(self) -> dict:
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0 or length > 50 * 1024 * 1024:
            return {}
        raw = self.rfile.read(length)
        return json.loads(raw.decode("utf-8"))

    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        route = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)

        if route in ("/", "/index.html"):
            self._send_file(VIS_DIR / "index.html")
        elif route == "/styles.css":
            self._send_file(VIS_DIR / "styles.css")
        elif route == "/app.js":
            self._send_file(VIS_DIR / "app.js")
        elif route == "/api/config":
            cpu_count = os.cpu_count() or 8
            default_json = None
            for cand in ("phase4_demo_large.json", "phase3_demo_large.json"):
                p = RESULTS_DIR / cand
                if p.exists():
                    try:
                        default_json = json.loads(p.read_text(encoding="utf-8"))
                        break
                    except Exception:
                        pass
            self._send_json({
                "binary_ready": SOPF_BIN.is_file(),
                "binary_path": str(SOPF_BIN),
                "cpu_count": cpu_count,
                "datasets": _list_datasets(),
                "default_result": default_json,
            })
        elif route == "/api/dataset-info":
            key = qs.get("dataset", ["large"])[0]
            ddir = _resolve_dataset_dir(key)
            if not ddir:
                self._send_json({"error": f"Dataset not found: {key}"}, 404)
                return
            self._send_json(_inspect_dataset(ddir))
        elif route == "/api/benchmarks":
            self._send_json({
                "omp_pinned": _read_csv_rows(RESULTS_DIR / "phase2_pinned_large.csv"),
                "strong_scaling": _read_csv_rows(RESULTS_DIR / "phase3_strong_scaling.csv"),
                "isolated_mpi": _read_csv_rows(RESULTS_DIR / "phase3_isolated_mpi_large.csv"),
                "weak_scaling": _read_csv_rows(RESULTS_DIR / "phase3_weak_scaling.csv"),
                "weight_sensitivity": _read_csv_rows(RESULTS_DIR / "phase4_weight_sensitivity.csv"),
            })
        else:
            self.send_error(404, "Endpoint not found")

    def do_POST(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        route = parsed.path
        try:
            body = self._read_json_body()
        except Exception as exc:
            self._send_json({"error": f"Invalid JSON body: {exc}"}, 400)
            return

        if route == "/api/run":
            self._handle_run(body)
        elif route == "/api/generate-dataset":
            self._handle_generate(body)
        elif route == "/api/import-bloodhound":
            self._handle_import_bh(body)
        elif route == "/api/run-tests":
            self._handle_run_tests()
        else:
            self.send_error(404, "Endpoint not found")

    def _handle_run(self, body: dict) -> None:
        if not SOPF_BIN.is_file():
            self._send_json({"error": f"Compiled binary not found at {SOPF_BIN}. Run cmake build first."}, 500)
            return

        dataset_key = str(body.get("dataset", "large"))
        ddir = _resolve_dataset_dir(dataset_key)
        if not ddir:
            self._send_json({"error": f"Dataset '{dataset_key}' could not be resolved."}, 400)
            return

        algos = body.get("algorithms", ["bfs", "dijkstra", "pareto", "omp", "mpi"])
        if isinstance(algos, list):
            allowed = {"all", "bfs", "dijkstra", "pareto", "serial", "omp", "mpi", "hybrid"}
            algos_clean = [str(a).strip().lower() for a in algos if str(a).strip().lower() in allowed]
            algo_str = ",".join(algos_clean) if algos_clean else "all"
        else:
            algo_str = str(algos or "all")

        omp_threads = max(1, min(64, int(body.get("omp_threads", 4))))
        mpi_ranks = max(1, min(32, int(body.get("mpi_ranks", 2))))
        mpi_threads = max(1, min(64, int(body.get("mpi_threads", 2))))
        partition = str(body.get("partition", "locality")).lower()
        if partition not in ("hash", "range", "locality"):
            partition = "locality"
        weight_profile = str(body.get("weight_profile", "default")).lower()
        if weight_profile not in ("default", "conservative", "aggressive", "flat"):
            weight_profile = "default"
        rem_option = str(body.get("remediation", "dynamic")).lower()
        pin_threads = bool(body.get("pin_threads", True))
        show_stats = bool(body.get("show_stats", True))
        source_str = str(body.get("source", "")).strip()
        target_str = str(body.get("target", "")).strip()

        run_uses_mpi = ("mpi" in algo_str or "all" in algo_str or "hybrid" in algo_str)

        with tempfile.NamedTemporaryFile(prefix="sopf_gui_", suffix=".json", delete=False) as tf:
            json_out_path = tf.name

        try:
            cmd: List[str] = []
            if run_uses_mpi and mpi_ranks > 1:
                cmd.extend(["mpirun", "--oversubscribe", "-np", str(mpi_ranks)])
            cmd.append(str(SOPF_BIN))
            cmd.extend(["--input", str(ddir) + "/"])
            if source_str:
                cmd.extend(["--source", source_str])
            if target_str:
                cmd.extend(["--target", target_str])
            cmd.extend([
                "--algorithm", algo_str,
                "--threads", str(omp_threads),
                "--mpi-threads", str(mpi_threads),
                "--partition", partition,
                "--weight-profile", weight_profile,
                "--output", json_out_path,
            ])
            if show_stats:
                cmd.append("--stats")
            if rem_option == "none":
                cmd.append("--no-remediate")
            elif rem_option == "dynamic":
                cmd.extend(["--eval-remediate", "--remediate-mode", "dynamic"])
            elif rem_option == "static":
                cmd.extend(["--eval-remediate", "--remediate-mode", "static"])
            # "heuristic" leaves default remediation enabled without --eval-remediate

            env = os.environ.copy()
            if pin_threads:
                env["OMP_PROC_BIND"] = "close"
                env["OMP_PLACES"] = "cores"
            else:
                env.pop("OMP_PROC_BIND", None)
                env.pop("OMP_PLACES", None)

            t0 = time.perf_counter()
            proc = subprocess.run(
                cmd,
                cwd=str(BUILD_DIR),
                env=env,
                capture_output=True,
                text=True,
                timeout=180,
            )
            wall_ms = (time.perf_counter() - t0) * 1000.0

            raw_stdout = proc.stdout or ""
            raw_stderr = proc.stderr or ""
            combined_raw = raw_stdout + ("\n[stderr]\n" + raw_stderr if raw_stderr.strip() else "")

            result_json = None
            if os.path.exists(json_out_path) and os.path.getsize(json_out_path) > 0:
                result_json = json.loads(Path(json_out_path).read_text(encoding="utf-8"))

            display_cmd = " ".join(
                (["OMP_PROC_BIND=close", "OMP_PLACES=cores"] if pin_threads else []) + cmd
            )
            self._send_json({
                "ok": proc.returncode == 0,
                "exit_code": proc.returncode,
                "wall_ms": round(wall_ms, 2),
                "command": display_cmd,
                "cli_text": _clean_ansi(combined_raw),
                "cli_html": _ansi_to_html_spans(combined_raw),
                "result": result_json,
                "params": {
                    "dataset": dataset_key,
                    "omp_threads": omp_threads,
                    "mpi_ranks": mpi_ranks if run_uses_mpi else 1,
                    "mpi_threads": mpi_threads if run_uses_mpi else omp_threads,
                    "partition": partition,
                    "weight_profile": weight_profile,
                    "remediation": rem_option,
                    "pin_threads": pin_threads,
                    "show_stats": show_stats,
                    "algorithm": algo_str,
                },
            })
        except subprocess.TimeoutExpired:
            self._send_json({"error": "SOPF execution timed out after 180 seconds."}, 504)
        except Exception as exc:
            self._send_json({"error": str(exc)}, 500)
        finally:
            try:
                os.unlink(json_out_path)
            except OSError:
                pass

    def _handle_generate(self, body: dict) -> None:
        raw_name = re.sub(r"[^A-Za-z0-9_-]", "", str(body.get("name", "custom_ad"))) or "custom_ad"
        nodes = max(20, min(100000, int(body.get("nodes", 1000))))
        edge_factor = max(2, min(30, int(body.get("edge_factor", 10))))
        misconfigs = max(1, min(100, int(body.get("misconfigs", 12))))
        seed = int(body.get("seed", 42))

        out_dir = DATA_DIR / raw_name
        cmd = [
            sys.executable,
            str(ROOT_DIR / "generator" / "ad_generator.py"),
            "--nodes", str(nodes),
            "--edge-factor", str(edge_factor),
            "--misconfigs", str(misconfigs),
            "--seed", str(seed),
            "--format", "csv",
            "--output-dir", str(out_dir),
        ]
        try:
            proc = subprocess.run(cmd, cwd=str(ROOT_DIR / "generator"), capture_output=True, text=True, timeout=60)
            if proc.returncode != 0:
                self._send_json({"error": proc.stderr or proc.stdout or "Generator failed"}, 500)
                return
            info = _inspect_dataset(out_dir)
            self._send_json({
                "ok": True,
                "dataset_key": raw_name,
                "dataset": info,
                "datasets": _list_datasets(),
                "log": proc.stdout,
            })
        except Exception as exc:
            self._send_json({"error": str(exc)}, 500)

    def _handle_import_bh(self, body: dict) -> None:
        raw_name = re.sub(r"[^A-Za-z0-9_-]", "", str(body.get("name", "bh_imported"))) or "bh_imported"
        files = body.get("files", [])
        if not isinstance(files, list) or not files:
            self._send_json({"error": "No JSON files uploaded."}, 400)
            return

        out_dir = DATA_DIR / raw_name
        with tempfile.TemporaryDirectory(prefix="sopf_bh_up_") as tmp:
            tpath = Path(tmp)
            saved_files: List[Path] = []
            for f in files:
                fname = Path(str(f.get("name", "export.json"))).name
                if not fname.lower().endswith(".json"):
                    continue
                content = str(f.get("content", ""))
                dest = tpath / fname
                dest.write_text(content, encoding="utf-8")
                saved_files.append(dest)

            if not saved_files:
                self._send_json({"error": "No valid .json files provided."}, 400)
                return

            cmd = [
                sys.executable,
                str(ROOT_DIR / "generator" / "bloodhound_import.py"),
                "--output-dir", str(out_dir),
            ]
            if len(saved_files) == 1 and saved_files[0].name not in (
                "users.json", "computers.json", "groups.json", "domains.json", "ous.json", "gpos.json"
            ):
                cmd.extend(["--input-file", str(saved_files[0])])
            else:
                cmd.extend(["--input-dir", str(tpath)])

            proc = subprocess.run(cmd, cwd=str(ROOT_DIR / "generator"), capture_output=True, text=True, timeout=60)
            if proc.returncode != 0:
                self._send_json({"error": proc.stderr or proc.stdout or "BloodHound import failed"}, 500)
                return

            info = _inspect_dataset(out_dir)
            self._send_json({
                "ok": True,
                "dataset_key": raw_name,
                "dataset": info,
                "datasets": _list_datasets(),
                "log": proc.stdout + proc.stderr,
            })

    def _handle_run_tests(self) -> None:
        try:
            proc = subprocess.run(
                ["ctest", "--output-on-failure"],
                cwd=str(BUILD_DIR),
                capture_output=True,
                text=True,
                timeout=120,
            )
            self._send_json({
                "ok": proc.returncode == 0,
                "exit_code": proc.returncode,
                "output": _clean_ansi((proc.stdout or "") + "\n" + (proc.stderr or "")),
            })
        except Exception as exc:
            self._send_json({"error": str(exc)}, 500)


class ReusableTCPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def main() -> None:
    parser = argparse.ArgumentParser(description="SOPF Web Dashboard Server (Light Theme)")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8765, help="Port number (default: 8765)")
    parser.add_argument("--no-open", action="store_true", help="Do not launch default web browser")
    args = parser.parse_args()

    port = args.port
    server = None
    for attempt in range(10):
        try:
            server = ReusableTCPServer((args.host, port + attempt), SopfGuiHandler)
            port += attempt
            break
        except OSError:
            continue
    if server is None:
        print(f"Error: Could not bind to ports {args.port}..{args.port + 9}", file=sys.stderr)
        sys.exit(1)

    url = f"http://{args.host}:{port}"
    print("═══════════════════════════════════════════════════════════")
    print("  SOPF Web Dashboard (Light Theme)")
    print(f"  Listening on: {url}")
    print(f"  C++ Binary:   {SOPF_BIN} ({'READY' if SOPF_BIN.is_file() else 'MISSING'})")
    print("  Press Ctrl+C to stop.")
    print("═══════════════════════════════════════════════════════════")

    if not args.no_open:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down SOPF GUI server.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
