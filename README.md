# SOPF — Stealth-Optimized Attack-Path Finder

**Parallel Multi-Objective Active Directory Security Graph Analyzer**

> CS-426 Parallel and Distributed Computing — Air University, NCSA — Fall 2026

## Overview

SOPF finds the **Pareto-optimal set of attack paths** from an entry point to Domain Admin in an Active Directory graph, trading off **hop count** against **cumulative structural severity**. Unlike BloodHound (single-objective shortest path), SOPF computes the full trade-off frontier across **Serial**, **OpenMP**, **MPI**, and **Hybrid MPI+OpenMP** backends, and evaluates candidate edge removals in parallel to rank defensive remediations.

```
                    ┌──────────────────────────────────────────────────────────┐
                    │                  SOPF Architecture                       │
                    ├──────────────────────────────────────────────────────────┤
                    │                                                          │
                    │   Generator (Python)                                     │
                    │     ├── ad_generator.py       Synthetic AD graphs        │
                    │     ├── bloodhound_import.py  Real BH JSON importer      │
                    │     └── scoring_model.py      Severity & coverage        │
                    │                                                          │
                    │   Engine (C++17 + OpenMP + Open MPI)                     │
                    │     ├── graph.hpp/cpp         CSR graph (CSV/binary)     │
                    │     ├── algorithms.hpp/cpp    BFS/Dijkstra/Serial Pareto │
                    │     ├── algorithms_omp.cpp    OpenMP BSP + Remediation   │
                    │     ├── algorithms_mpi.cpp    MPI + Hybrid + Partitioning│
                    │     ├── timer.hpp/cpp         Timing & RSS tracking      │
                    │     └── main.cpp              CLI & JSON exporter        │
                    │                                                          │
                    │   Validation & Visualization                             │
                    │     ├── test_main.cpp         43 tests (1R/2R/4R parity) │
                    │     ├── benchmark_main.cpp    Strong/weak/memory suite   │
                    │     └── plot_results.py       Charts & figures           │
                    │                                                          │
                    └──────────────────────────────────────────────────────────┘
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

# Phase 1 — Serial only
cmake .. -DCMAKE_BUILD_TYPE=Release -DSOPF_ENABLE_OPENMP=OFF -DSOPF_ENABLE_MPI=OFF
cmake --build . --parallel

# Phase 2 — With OpenMP
cmake .. -DCMAKE_BUILD_TYPE=Release -DSOPF_ENABLE_OPENMP=ON -DSOPF_ENABLE_MPI=OFF
cmake --build . --parallel

# Phase 3 — Full Hybrid (OpenMP + Open MPI)
cmake .. -DCMAKE_BUILD_TYPE=Release -DSOPF_ENABLE_OPENMP=ON -DSOPF_ENABLE_MPI=ON
cmake --build . --parallel
```

### 3. Run SOPF

```bash
# Single-node OpenMP comparison
./sopf --input ../data/large/ --source 20992 --algorithm all --threads 4 --output results.json

# Distributed MPI + Hybrid (4 ranks x 2 OMP threads/rank, locality partition, dynamic remediation)
mpirun --oversubscribe -np 4 ./sopf \
  --input ../data/large/ --source 20992 --algorithm all \
  --threads 2 --partition locality --eval-remediate --remediate-mode dynamic \
  --output phase3_demo_large.json
```

### 4. Run tests (1, 2, and 4 MPI ranks)

The generated-dataset parity tests require `nodes.csv` and `edges.csv` for both `tiny` and `small` (see step 1). Tests use the source tree's `data/` directory regardless of the build location. To use another fixture directory, configure CMake with `-DSOPF_TEST_DATA_DIR=/absolute/path/to/data`. Missing fixtures fail the parity tests.

```bash
ctest --output-on-failure    # Runs sopf_tests (1R), sopf_mpi_2r (2R), and sopf_mpi_4r (4R)
# Or directly:
./sopf_tests
mpirun --oversubscribe -np 4 ./sopf_tests    # 43 tests: 18 serial + 16 OMP + 9 MPI/hybrid
```

### 5. Launch the Interactive Web GUI (Light Theme)

```bash
# Starts local web dashboard + opens browser on http://127.0.0.1:8765
# Controls: OpenMP threads, MPI ranks, Hybrid threads/rank, Hash/Range/Locality partition,
# Weight profiles, Custom graph generator, BloodHound JSON import & Exact CLI Transcript
python3 visualization/app.py
```

### 6. Run Phase 4 Live Demo, Weight Sensitivity & Visual Dashboard

```bash
# One-command live demo (43 tests + Serial vs OpenMP vs MPI+Hybrid + BloodHound CE + SVG/HTML)
bash scripts/live_demo.sh

# Open interactive offline HTML attack-graph dashboards in any browser:
#   demo/sopf_visual_demo.html   (100K-node / 1M-edge synthetic domain)
#   demo/sopf_bh_demo.html       (BloodHound CE SYNTHCORP.LOCAL)

# Weight-sensitivity analysis across default, conservative, aggressive, flat (Section 5.4)
cd build
./sopf_bench --data-dir ../data --sizes large --source 20992 --single-algo sensitivity \
  --threads 4 --bench-sensitivity --sensitivity-output ../benchmarks/results/sensitivity.csv

# Run single CLI query under an alternative weight profile
./sopf --input ../data/large/ --source 20992 --weight-profile conservative --algorithm all --threads 4
```

### 7. Import real or sample BloodHound data

```bash
cd generator
python3 bloodhound_import.py --input-dir ../examples/bloodhound_sample/ce --output-dir ../data/bh_demo
# Or single-file legacy JSON:
# python3 bloodhound_import.py --input-file ../examples/bloodhound_sample/combined_legacy.json --output-dir ../data/bh_demo
cd ../build
mpirun --oversubscribe -np 2 ./sopf --input ../data/bh_demo/ --algorithm all --threads 2 --partition locality --eval-remediate
```

## Project Structure

```
PDC-SOPF/
├── CMakeLists.txt              Build system (OpenMP / MPI toggles + MPI CTest)
├── include/
│   ├── types.hpp               Core types, AD enums, Label, AttackPath
│   ├── graph.hpp               CSR graph representation + raw CSR builder
│   ├── algorithms.hpp          Serial, OpenMP, MPI & remediation APIs
│   └── timer.hpp               Timing and /proc/self/status RSS utilities
├── src/
│   ├── types.cpp               Type conversions and scoring tables
│   ├── graph.cpp               CSV/binary loading, CSR construction & remove_edge
│   ├── algorithms.cpp          BFS, Dijkstra, serial Pareto, path validation
│   ├── algorithms_omp.cpp      OpenMP BSP Pareto search & parallel remediation
│   ├── algorithms_mpi.cpp      MPI partitioning, BSP exchange, hybrid search & rem.
│   ├── timer.cpp               High-resolution timer and statistics
│   └── main.cpp                CLI program with ANSI output and JSON export
├── generator/
│   ├── ad_generator.py         Synthetic AD graph generator
│   ├── bloodhound_import.py    BloodHound JSON -> SOPF CSV converter
│   ├── scoring_model.py        Severity/detection scoring tables
│   └── requirements.txt
├── tests/
│   └── test_main.cpp           43-test suite (serial + OpenMP + MPI/hybrid parity)
├── benchmarks/
│   ├── benchmark_main.cpp      Strong/weak scaling, partition & RSS harness
│   └── results/                Phase 2 & Phase 3 CSVs and JSON runs
├── docs/
│   ├── PHASE2_REPORT.md        Phase 2 OpenMP report & profiling analysis
│   ├── PHASE3_REPORT.md        Phase 3 MPI + hybrid draft report & CP table
│   ├── FINAL_REPORT.md         Final v1.0 report (Phases 1-4, sensitivity, CP table)
│   ├── VIVA_GUIDE.md           Team individual viva preparation Q&A
│   └── figures/                8 publication vector SVG charts
├── demo/
│   ├── sopf_visual_demo.html   Interactive 1M-edge AD path explorer
│   └── sopf_bh_demo.html       Interactive BloodHound CE SYNTHCORP explorer
├── visualization/
│   ├── app.py                  Local HTTP bridge invoking C++ OpenMP/MPI binary
│   ├── index.html              Light-theme analytics dashboard
│   ├── styles.css              Editorial light CSS theme
│   └── app.js                  Interactive SVG charts, graph explorer & CLI view
├── examples/bloodhound_sample/ Synthetic SharpHound CE + legacy JSON test fixtures
├── scripts/
│   ├── generate_all.sh         Generate all graph sizes
│   ├── run_benchmarks.sh       Full Phase 4 benchmark & sensitivity pipeline
│   ├── live_demo.sh            Turnkey Phase 4 live demonstration script
│   ├── plot_results.py         Zero-dependency SVG chart generator
│   └── render_visual_demo.py   Attack graph SVG + HTML dashboard generator
└── data/                       Generated graph data (gitignored)
```

## Algorithms & Parallel Paradigms

| Algorithm | Objective | Paradigm | Implementation |
|-----------|-----------|----------|----------------|
| BFS | Min hops | Serial | `bfs_shortest_path()` |
| Dijkstra | Min severity | Serial | `dijkstra_min_severity()` |
| Pareto (serial) | Min (hops, severity) | Serial | `serial_pareto_search()` |
| Pareto (OpenMP) | Min (hops, severity) | Shared memory | `omp_pareto_search()` |
| **Pareto (MPI + Hybrid)** | **Min (hops, severity)** | **MPI + OpenMP** | `mpi_pareto_search_local()` |
| **Remediation (Static / Dynamic)** | **Counterfactual exposure** | **MPI + OpenMP** | `evaluate_remediations_mpi()` |

### MPI + Hybrid Parallelisation Strategy

1. **Graph partitioning (`Range`, `Hash`, `Locality`):** Rank 0 loads the graph and distributes only owned vertex CSR slices via `MPI_Scatterv`, supporting contiguous range, modulo hash, and BFS+LDG locality-aware partitioning.
2. **Intra-rank hybrid parallelism:** Each rank expands its local frontier with OpenMP (`#pragma omp parallel for schedule(dynamic, 64)`) and cache-line-padded spinlocks.
3. **Boundary label exchange:** Cross-partition candidate labels are packed per destination rank and exchanged each BSP level via `MPI_Alltoall` + `MPI_Alltoallv`, with `MPI_Allreduce` termination detection.
4. **Distributed backward trace-back:** Only target Pareto labels trace parent pointers hop-by-hop back across ranks via compact `MPI_Allgatherv` queries.
5. **Load-balanced remediation:** Candidate edge removals compare `Static` modulo splitting against `Dynamic` master-worker scheduling (`MPI_Send`/`MPI_Recv` `MPI_ANY_SOURCE`).

## Team

| Member | Reg. No. | Role |
|--------|----------|------|
| Usman Ali (Lead) | 241491 | Graph engine, serial & OpenMP search |
| Mehrab Javed | 241483 | AD generator, scoring model, MPI engine |
| Zainab Masaud | 241501 | Remediation, benchmarking, reports |

## Phase Progress

- [x] **Phase 0** — [Scope Pack](Optimised_Stealth_Path_Scope_Pack.pdf)
- [x] **Phase 1** — Sequential baseline (`v0.1-baseline`)
- [x] **Phase 2** — OpenMP parallel (`v0.2-openmp`)
- [x] **Phase 3** — MPI + hybrid + draft report (`v0.3-mpi`)
- [x] **Phase 4** — Weight sensitivity, BloodHound demo, SVGs, final report & release (`v1.0-final`) ← final
