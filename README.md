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
                    │   Engine (C++17)                                  │
                    │     ├── graph.hpp/cpp      CSR graph (load/save) │
                    │     ├── algorithms.hpp/cpp BFS/Dijkstra/Pareto   │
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
python3 ad_generator.py --size small --output-dir ../data/small --format all --seed 42
python3 ad_generator.py --size medium --nodes 10000 --output-dir ../data/medium --format csv --seed 42
python3 ad_generator.py --size large --nodes 100000 --output-dir ../data/large --format csv --seed 42
```

### 2. Build the C++ engine

```bash
mkdir build && cd build
cmake .. -DCMAKE_BUILD_TYPE=Release
make -j$(nproc)
```

### 3. Run SOPF

```bash
./sopf --input ../data/small/ --algorithm all --stats --output results.json
```

### 4. Run tests

```bash
./sopf_tests
```

### 5. Run baseline benchmarks

```bash
./sopf_bench --data-dir ../data --sizes tiny,small,medium,large --runs 5
```

### 6. Import real BloodHound data

```bash
cd generator
python3 bloodhound_import.py --input-dir /path/to/bloodhound/export --output-dir ../data/real_ad
cd ../build
./sopf --input ../data/real_ad/ --algorithm all
```

## Project Structure

```
PDC-SOPF/
├── CMakeLists.txt              Build system
├── include/
│   ├── types.hpp               Core types, AD enums, Label, AttackPath
│   ├── graph.hpp               CSR graph representation
│   ├── algorithms.hpp          BFS, Dijkstra, Pareto search interfaces
│   └── timer.hpp               Timing and memory utilities
├── src/
│   ├── types.cpp               Type conversions and scoring tables
│   ├── graph.cpp               CSV/binary loading, CSR construction
│   ├── algorithms.cpp          BFS, Dijkstra, serial Pareto label-setting
│   ├── timer.cpp               High-resolution timer, stats
│   └── main.cpp                CLI program
├── generator/
│   ├── ad_generator.py         Synthetic AD graph generator
│   ├── bloodhound_import.py    BloodHound JSON → SOPF CSV converter
│   ├── scoring_model.py        Severity/detection scoring tables
│   └── requirements.txt
├── tests/
│   └── test_main.cpp           16-test suite (graph, BFS, Dijkstra, Pareto)
├── benchmarks/
│   └── benchmark_main.cpp      Timing harness (median of 5 runs)
├── scripts/
│   ├── generate_all.sh         Generate all graph sizes
│   ├── run_benchmarks.sh       Full benchmark pipeline
│   └── plot_results.py         Visualization (Pareto, timing, risk heatmap)
├── data/                       Generated graph data (gitignored)
└── docs/                       Reports and documentation
```

## Algorithms

| Algorithm | Objective | Complexity | Purpose |
|-----------|-----------|------------|---------|
| BFS | Min hops | O(V + E) | Baseline — what BloodHound does |
| Dijkstra | Min severity | O((V+E) log V) | Min-severity baseline |
| **Pareto label-setting** | **Min (hops, severity)** | **O(V·E·\|F\|)** | **Full trade-off frontier** |

## Scoring Model

Based on Section 2.5 of the Scope Pack. Each edge has:
- **Structural severity** (1-5): how dangerous the relationship is
- **Detection coverage** (0-5): how well-monitored it is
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
- [x] **Phase 1** — Sequential baseline (v0.1-baseline) ← current
- [ ] **Phase 2** — OpenMP parallel (v0.2-openmp)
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
