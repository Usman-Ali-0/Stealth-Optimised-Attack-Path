# SOPF — Stealth-Optimized Attack-Path Finder

**Parallel Multi-Objective Active Directory Security Graph Analyzer**

> CS-426 Parallel and Distributed Computing — Air University, NCSA — Fall 2026

## Overview

SOPF finds the **Pareto-optimal set of attack paths** from an entry point to Domain Admin in an Active Directory graph, trading off **hop count** against **cumulative structural severity**. Unlike BloodHound (single-objective shortest path), SOPF computes the full trade-off frontier so defenders know which lower-severity routes exist — and can evaluate edge removals in parallel to prioritize remediations.

```
                    ┌──────────────────────────────────────────────────────┐
                    │                SOPF Architecture                     │
                    ├──────────────────────────────────────────────────────┤
                    │                                                      │
                    │   Generator (Python)                                 │
                    │     ├── ad_generator.py       Synthetic AD graphs    │
                    │     ├── bloodhound_import.py  Real BH JSON importer  │
                    │     └── scoring_model.py      Severity & coverage    │
                    │                                                      │
                    │   Engine (C++17 + OpenMP)                            │
                    │     ├── graph.hpp/cpp         CSR graph (CSV/binary) │
                    │     ├── algorithms.hpp/cpp    BFS/Dijkstra/Pareto    │
                    │     ├── algorithms_omp.cpp    OpenMP BSP + Remed.    │
                    │     ├── types.hpp/cpp         AD types & scoring     │
                    │     ├── timer.hpp/cpp         Timing & RSS tracking  │
                    │     └── main.cpp              CLI & JSON exporter    │
                    │                                                      │
                    │   Validation & Visualization                         │
                    │     ├── test_main.cpp         31 unit/fuzz/DB tests  │
                    │     ├── benchmark_main.cpp    Scaling & sample suite │
                    │     └── plot_results.py       Charts & figures       │
                    │                                                      │
                    └──────────────────────────────────────────────────────┘
```

## Quick Start

### 1. Generate synthetic AD graphs

```bash
cd generator
python3 ad_generator.py --size tiny   --output-dir ../data/tiny   --format all --seed 42
python3 ad_generator.py --size small  --output-dir ../data/small  --format all --seed 42
python3 ad_generator.py --size medium --nodes 10000  --output-dir ../data/medium --format csv --seed 42
python3 ad_generator.py --size large  --nodes 100000 --output-dir ../data/large  --format csv --seed 42
```

### 2. Build the C++ engine

```bash
mkdir -p build && cd build

# Serial only (Phase 1)
cmake .. -DCMAKE_BUILD_TYPE=Release -DSOPF_ENABLE_OPENMP=OFF
cmake --build . --parallel

# With OpenMP (Phase 2)
cmake .. -DCMAKE_BUILD_TYPE=Release -DSOPF_ENABLE_OPENMP=ON
cmake --build . --parallel
```

### 3. Run SOPF

```bash
# Side-by-side serial vs OpenMP comparison on large graph (4 threads)
./sopf --input ../data/large/ --algorithm all --threads 4 --output results.json

# With OpenMP counterfactual remediation evaluation
./sopf --input ../data/medium/ --algorithm all --threads 4 --eval-remediate --stats

# OpenMP Pareto search only
./sopf --input ../data/large/ --algorithm omp --threads 4 --output omp_only.json
```

### 4. Run tests

```bash
ctest --output-on-failure
# or directly:
./sopf_tests    # 31 tests: 16 serial + 15 OpenMP correctness, semantics, fuzz & remediation tests
```

### 5. Run reproducible scaling benchmarks

```bash
# Full scaling + counterfactual remediation + individual run samples
./sopf_bench --data-dir ../data --sizes tiny,small,medium,large \
             --threads 1,2,4,8 --runs 5 --bench-remediation \
             --output ../benchmarks/results/phase2_summary.csv \
             --samples-output ../benchmarks/results/phase2_samples.csv

# Recommended thread pinning on multi-core CPUs
OMP_PROC_BIND=close OMP_PLACES=cores ./sopf_bench --data-dir ../data \
             --sizes large --threads 1,2,4,8 --runs 5 \
             --output ../benchmarks/results/phase2_pinned_large.csv
```

### 6. Import real BloodHound data

```bash
cd generator
python3 bloodhound_import.py --input-dir /path/to/bloodhound/export --output-dir ../data/real_ad
cd ../build
./sopf --input ../data/real_ad/ --algorithm all --threads 4
```

## Project Structure

```
PDC-SOPF/
├── CMakeLists.txt              Build system (OpenMP/MPI toggles)
├── include/
│   ├── types.hpp               Core types, AD enums, Label, AttackPath
│   ├── graph.hpp               CSR graph representation + entry-point parsing
│   ├── algorithms.hpp          BFS, Dijkstra, Pareto, OMP & remediation APIs
│   └── timer.hpp               Timing and /proc/self/status RSS utilities
├── src/
│   ├── types.cpp               Type conversions and scoring tables
│   ├── graph.cpp               CSV/binary loading, CSR construction & remove_edge
│   ├── algorithms.cpp          BFS, Dijkstra, serial Pareto, path validation
│   ├── algorithms_omp.cpp      OpenMP BSP Pareto search & counterfactual remediation
│   ├── timer.cpp               High-resolution timer and statistics
│   └── main.cpp                CLI program with ANSI output and JSON export
├── generator/
│   ├── ad_generator.py         Synthetic AD graph generator
│   ├── bloodhound_import.py    BloodHound JSON -> SOPF CSV converter
│   ├── scoring_model.py        Severity/detection scoring tables
│   └── requirements.txt
├── tests/
│   └── test_main.cpp           31-test suite (serial + OpenMP semantics/parity)
├── benchmarks/
│   ├── benchmark_main.cpp      Scaling harness (correctness gate + sample CSVs)
│   └── results/                Summary, sample, pinned, and isolated CSVs
├── docs/
│   ├── PHASE2_REPORT.md        Phase 2 experimental report and profiling analysis
│   └── PHASE2_REVIEW.md        Pre-remediation readiness review notes
├── scripts/
│   ├── generate_all.sh         Generate all graph sizes
│   ├── run_benchmarks.sh       Full benchmark pipeline
│   └── plot_results.py         Visualization (Pareto, timing, speedup)
└── data/                       Generated graph data (gitignored)
```

## Algorithms

| Algorithm | Objective | Complexity | Implementation |
|-----------|-----------|------------|----------------|
| BFS | Min hops | O(V + E) | `bfs_shortest_path()` |
| Dijkstra | Min severity | O((V+E) log V) | `dijkstra_min_severity()` |
| **Pareto (serial)** | **Min (hops, severity)** | **O(V·E·\|F\|)** | `serial_pareto_search()` |
| **Pareto (OpenMP)** | **Min (hops, severity)** | **O(V·E·\|F\| / p)** | `omp_pareto_search()` |
| **Remediation (serial / OMP)** | **Counterfactual exposure delta** | **O(\|C\|·(V+E) log V)** | `evaluate_remediations_omp()` |

### OpenMP Parallelisation Strategy (v3)

1. **Level-synchronous BSP expansion**: Labels at hop depth $h$ form a frontier array expanded concurrently via `#pragma omp for schedule(dynamic, 64)`.
2. **Single persistent parallel team**: One `#pragma omp parallel` region spans all BSP levels, reusing thread-local frontier buffers across levels instead of respawning teams.
3. **Cache-line-padded striped spinlocks**: `alignas(64) PaddedSpinlock` locks protect `label_sets[]` dominance checks without 64-byte false sharing; validity checks on parent `u` lock briefly to guarantee race-freedom on self-loops.
4. **Parallel prefix-sum frontier assembly**: Each thread scatters its thread-local buffer directly into the next frontier at precomputed offsets.
5. **Parallel counterfactual remediation evaluation**: Candidate single-edge removals are re-evaluated independently across threads (`#pragma omp parallel for schedule(dynamic, 1)`).

## Scoring Model

Based on Section 2.5 of `Optimised_Stealth_Path_Scope_Pack.pdf`:
- **Structural severity (1–5)**: Permission severity objective used during search.
- **Detection coverage (0–5)**: Post-search annotation index (kept outside search optimization).
- **MITRE ATT&CK technique**: Technique ID annotation for reporting.

## Team

| Member | Reg. No. | Role |
|--------|----------|------|
| Usman Ali (Lead) | 241491 | Graph engine, serial & OpenMP search |
| Mehrab Javed | 241483 | AD generator, scoring model, MPI engine |
| Zainab Masaud | 241501 | Remediation, benchmarking, reports |

## Phase Progress

- [x] **Phase 0** — Scope Pack (`v0.0-scope`)
- [x] **Phase 1** — Sequential baseline (`v0.1-baseline`)
- [x] **Phase 2** — OpenMP parallel (`v0.2-openmp`) ← current
- [ ] **Phase 3** — MPI + hybrid (`v0.3-mpi`)
- [ ] **Phase 4** — Final submission (`v1.0-final`)

## References

1. SpecterOps, "BloodHound," 2024 — https://bloodhound.specterops.io
2. Mandow & Sanders, "Parallel Label-Setting Multi-Objective Shortest Path Search," IPDPS 2013
3. "An Improved Multiobjective Shortest Path Algorithm," C&OR, vol. 125, 2021
4. MITRE ATT&CK — https://attack.mitre.org
5. SigmaHQ Sigma Rules — https://github.com/SigmaHQ/sigma
