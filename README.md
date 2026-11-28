# SOPF — Stealth-Optimized Attack-Path Finder

**Parallel Multi-Objective Active Directory Security Graph Analyzer**

> CS-426 Parallel and Distributed Computing — Air University, NCSA — Fall 2026

## Overview

SOPF finds the **Pareto-optimal set of attack paths** from an entry point to Domain Admin in an Active Directory graph, trading off **hop count** against **cumulative structural severity**. Unlike BloodHound (single-objective shortest path), SOPF computes the full trade-off frontier so defenders know exactly which low-risk paths attackers would prefer — and which edges to remediate first.

```
                    ┌──────────────────────────────────────────────────┐
                    │             SOPF Architecture                    │
                    ├──────────────────────────────────────────────────┤
                    │                                                  │
                    │   Generator (Python)                              │
                    │     ├── ad_generator.py    Synthetic AD graphs   │
                    │     ├── bloodhound_import.py  Real BH data      │
                    │     └── scoring_model.py   Severity/coverage     │
                    │                                                  │
                    │   Engine (C++17 + OpenMP)                         │
                    │     ├── graph.hpp/cpp      CSR graph (load/save) │
                    │     ├── algorithms.hpp/cpp BFS/Dijkstra/Pareto   │
                    │     ├── algorithms_omp.cpp OpenMP BSP Pareto     │
                    │     ├── types.hpp/cpp      AD types & scoring    │
                    │     ├── timer.hpp/cpp      Benchmarking utils    │
                    │     └── main.cpp           CLI interface         │
                    │                                                  │
                    │   Visualization (Python)                         │
                    │     └── plot_results.py    Charts & figures      │
                    │                                                  │
                    └──────────────────────────────────────────────────┘
```

## Quick Start

### 1. Generate a synthetic AD graph

```bash
cd generator
python3 ad_generator.py --size small --output-dir ../data/small --format csv --seed 42
python3 ad_generator.py --nodes 100000 --output-dir ../data/large --format csv --seed 42
```

### 2. Build the C++ engine

```bash
mkdir build && cd build

# Serial only (Phase 1)
cmake .. -DCMAKE_BUILD_TYPE=Release
make -j$(nproc)

# With OpenMP (Phase 2)
cmake .. -DCMAKE_BUILD_TYPE=Release -DSOPF_ENABLE_OPENMP=ON
make -j$(nproc)
```

### 3. Run SOPF

```bash
# Serial — all algorithms on medium graph
./sopf --input ../data/medium/ --algorithm all --stats --output results.json

# OpenMP — specify thread count
./sopf --input ../data/large/ --algorithm all --threads 4 --output results.json

# Single algorithm
./sopf --input ../data/large/ --algorithm pareto --threads 8
./sopf --input ../data/large/ --algorithm omp --threads 4
```

### 4. Run tests

```bash
./sopf_tests    # 25 tests: 16 serial + 9 OpenMP correctness checks
```

### 5. Run scaling benchmarks

```bash
# Phase 2 OpenMP scaling (1/2/4/8 threads across multiple graph sizes)
./sopf_bench --data-dir ../data --sizes medium,large --threads 1,2,4,8 --runs 7 \
             --output ../benchmarks/results/omp_scaling.csv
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
│   ├── graph.hpp               CSR graph representation
│   ├── algorithms.hpp          BFS, Dijkstra, Pareto + OMP interfaces
│   └── timer.hpp               Timing and memory utilities
├── src/
│   ├── types.cpp               Type conversions and scoring tables
│   ├── graph.cpp               CSV/binary loading, CSR construction
│   ├── algorithms.cpp          BFS, Dijkstra, serial Pareto label-setting
│   ├── algorithms_omp.cpp      OpenMP BSP parallel Pareto search
│   ├── timer.cpp               High-resolution timer, stats
│   └── main.cpp                CLI program with ANSI output
├── generator/
│   ├── ad_generator.py         Synthetic AD graph generator
│   ├── bloodhound_import.py    BloodHound JSON → SOPF CSV converter
│   ├── scoring_model.py        Severity/detection scoring tables
│   └── requirements.txt
├── tests/
│   └── test_main.cpp           25-test suite (serial + OpenMP correctness)
├── benchmarks/
│   ├── benchmark_main.cpp      Scaling harness (thread sweep + CSV output)
│   └── results/                Benchmark CSVs
├── scripts/
│   ├── generate_all.sh         Generate all graph sizes
│   ├── run_benchmarks.sh       Full benchmark pipeline
│   └── plot_results.py         Visualization (Pareto, timing, speedup)
├── data/                       Generated graph data (gitignored)
└── docs/                       Reports and documentation
```

## Algorithms

| Algorithm | Objective | Complexity | Implementation |
|-----------|-----------|------------|----------------|
| BFS | Min hops | O(V + E) | `bfs_shortest_path()` |
| Dijkstra | Min severity | O((V+E) log V) | `dijkstra_min_severity()` |
| **Pareto (serial)** | **Min (hops, severity)** | **O(V·E·\|F\|)** | `serial_pareto_search()` |
| **Pareto (OpenMP)** | **Min (hops, severity)** | **O(V·E·\|F\| / p)** | `omp_pareto_search()` |

### OpenMP Parallelisation Strategy

The serial Pareto algorithm uses a priority queue which serialises all label processing. The OpenMP version replaces this with a **Bulk-Synchronous Parallel (BSP)** approach:

1. **Level-synchronous expansion**: labels at the current hop depth h form the "frontier"
2. **Parallel frontier processing**: `#pragma omp parallel for schedule(dynamic, 64)` distributes frontier labels across threads
3. **Thread-local next-frontier buffers**: each thread collects its candidates locally, avoiding contention on a shared container
4. **Per-vertex spinlocks**: fine-grained locking protects label sets during the dominance-check-and-merge step
5. **Precomputed parent indices**: parent label indices are resolved before parallel expansion, eliminating the double-lock pattern

## Scoring Model

Based on Section 2.5 of the Scope Pack. Each edge has:
- **Structural severity** (1-5): how dangerous the relationship is (search objective)
- **Detection coverage** (0-5): how well-monitored it is (post-search annotation)
- **MITRE ATT&CK technique**: mapped for reporting

| Edge Type | Severity | Detection | ATT&CK |
|-----------|----------|-----------|--------|
| DCSync | 5 | 4 | T1003.006 |
| GenericAll | 5 | 2 | T1222.001 |
| WriteDACL | 5 | 2 | T1222.001 |
| AdminTo | 4 | 3 | T1078 |
| ForceChangePassword | 4 | 2 | T1098 |
| HasSession | 3 | 1 | T1563 |
| CanRDP | 2 | 3 | T1021.001 |
| MemberOf | 1 | 0 | — |

## Team

| Member | Reg. No. | Role |
|--------|----------|------|
| Usman Ali (Lead) | 241491 | Graph engine, serial & OpenMP search |
| Mehrab Javed | 241483 | AD generator, scoring model, MPI engine |
| Zainab Masaud | 241501 | Remediation, benchmarking, reports |

## Phase Progress

- [x] **Phase 0** — Scope Pack (v0.0-scope)
- [x] **Phase 1** — Sequential baseline (v0.1-baseline)
- [x] **Phase 2** — OpenMP parallel (v0.2-openmp) ← current
- [ ] **Phase 3** — MPI + hybrid (v0.3-mpi)
- [ ] **Phase 4** — Final submission (v1.0-final)

## Branch Strategy

- `main` — protected, always buildable
- `develop` — integration branch
- `feature/<name>` — per-component branches

## References

1. SpecterOps, "BloodHound," 2024 — https://bloodhound.specterops.io
2. Mandow & Sanders, "Parallel Label-Setting Multi-Objective Shortest Path Search," IPDPS 2013
3. "An Improved Multiobjective Shortest Path Algorithm," C&OR, vol. 125, 2021
4. MITRE ATT&CK — https://attack.mitre.org
5. SigmaHQ Sigma Rules — https://github.com/SigmaHQ/sigma
