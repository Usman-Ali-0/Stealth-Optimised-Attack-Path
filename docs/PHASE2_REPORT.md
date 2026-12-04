# Phase 2 Report — OpenMP Shared-Memory Parallel Implementation

**Project:** Stealth-Optimized Attack-Path Finder (SOPF) — *Parallel Multi-Objective Active Directory Security Graph Analyzer*  
**Course:** CS-426 Parallel and Distributed Computing (Air University, Fall 2026)  
**Team:** Usman Ali (241491, Lead), Mehrab Javed (241483), Zainab Masaud (241501)

---

## 1. Executive Verdict & Compliance Summary

All Phase 2 deliverables and every evidence item identified in the prior readiness review (`docs/PHASE2_REVIEW.md`) are implemented, executed cleanly after the final code edit, and verified:

| Requirement / Review Item | Verification Evidence | Result |
|---|---|---|
| Complete OpenMP paradigm | BSP frontier Pareto search + parallel counterfactual remediation (`src/algorithms_omp.cpp`) | **PASS** |
| Zero compiler warnings & data-race check | Debug build `-Wall -Wextra -Wpedantic -fsanitize=thread` (`TSAN_OPTIONS=halt_on_error=1`) | **31/31 PASS** (0 races) |
| Release build & automated test suite | `Release` (`-O3 -march=native -DSOPF_ENABLE_OPENMP=ON`), `ctest --output-on-failure` | **31/31 PASS** |
| Semantic & objective correctness vs. serial | Exact analytical front + cyclic/self-loop/multi-edge + 10 random graphs + `tiny`/`small`/`medium`/`large` at 1/2/4/8 threads | **100% PASS** |
| Reproducible multi-size scaling campaign | 5 measured runs + 1 warmup across `tiny`, `small`, `medium`, `large` with raw samples + summary CSVs | **PASS** |
| Honest serial vs. OMP-1T baselines | Both $S_{\text{serial}}(p)$ and $S_{\text{OMP1}}(p)$ reported with $E(p)$ | **PASS** |
| Isolated per-configuration peak RSS | Separate `--single-algo` subprocess runs on `large` separating search RSS from remediation RSS | **PASS** |
| Observed vs. ideal profiling analysis | Internal `expand_ms` / `merge_ms` / label churn counters + pinned vs. unpinned affinity comparison | **PASS** |

---

## 2. Provenance & Experimental Environment

All final measurements in this report were collected directly from the current `develop` build after final edits:

- **CPU:** Intel(R) Core(TM) i7-8665U @ 1.90GHz (1 socket, **4 physical cores**, 2 hyperthreads/core = **8 logical CPUs**; L1d 128 KiB, L1i 128 KiB, L2 1 MiB, L3 8 MiB shared)
- **System Memory:** 15 GiB RAM (0 B swap)
- **Compiler & OpenMP Runtime:** `g++` (GCC 16.2.1), C++17, OpenMP 5.2 (`-O3 -DNDEBUG -march=native`)
- **Dataset Entry-Point Note:** `src/graph.cpp` was fixed to parse `"is_entry_point": true` from column 5 (`attributes_json`) of `nodes.csv`. Previously `find_entry_points()` returned empty and fell back to node `10` (`DC002`, a Tier-0 Domain Controller). All Phase 2 measurements start from authentic Tier-2 `User` entry points (`25` on `tiny`, `131` on `small`, `115` on `medium`, `536` and `20992` on `large`).
- **Artifacts Generated:**
  - `benchmarks/results/phase2_summary.csv` — summary statistics (48 rows across all 4 graph sizes)
  - `benchmarks/results/phase2_samples.csv` — all 240 individual timing samples
  - `benchmarks/results/phase2_pinned_large.csv` — `OMP_PROC_BIND=close OMP_PLACES=cores` sweep on `large`
  - `benchmarks/results/phase2_isolated_large.csv` — isolated single-configuration peak RSS (`VmHWM`) runs on `large`
  - `benchmarks/results/demo_medium_5015.json`, `demo_large_20992.json`, `demo_large_omponly.json`

---

## 3. Parallel Architecture & Key Implementation Fixes

### 3.1 Bulk-Synchronous Parallel (BSP) Label-Setting (`omp_pareto_search`)

1. **Level-synchronous frontier expansion:** Because a global priority queue serializes vertex pops, labels at hop depth $h$ are grouped into a contiguous frontier vector and expanded across threads via `#pragma omp for schedule(dynamic, 64)` (chunk 64 smooths out-degree skew).
2. **Single persistent parallel region:** One `#pragma omp parallel` team spans all BSP hop levels, keeping thread-local `local_buf` allocations alive across iterations instead of spawning/joining teams 10–13 times per search.
3. **Cache-line-padded striped spinlocks (`alignas(64) PaddedSpinlock`):** 16,384 cache-aligned locks (1 MiB fixed footprint) guard both parent validity reads on $u$ (eliminating self-loop reallocation races) and dominance merges on $v$, preventing false sharing across neighboring vertices.
4. **Parallel prefix-sum frontier assembly:** Threads write local offsets, perform a prefix scan once per level, and copy candidates concurrently into `next_frontier`.
5. **Runtime safety fix:** Calling `omp_pareto_search` with default `num_threads = 0` now resolves `omp_get_max_threads()` cleanly instead of allocating a zero-sized thread buffer.

### 3.2 Embarrassingly Parallel Counterfactual Remediation (`evaluate_remediations_omp`)

Matches Scope Pack Sections 3.4 and 4.2: extracts unique candidate edges on the Pareto front, evaluates removing each edge with a direct CSR copy (`CSRGraph::remove_edge`), recomputes `dijkstra_min_severity` and `bfs_shortest_path`, and distributes candidate evaluations across OpenMP threads using `#pragma omp parallel for schedule(dynamic, 1)`.

---

## 4. Correctness Verification

1. **ThreadSanitizer + Strict Warnings (`-Wall -Wextra -Wpedantic -fsanitize=thread`):** **31/31 tests passed** with `TSAN_OPTIONS=halt_on_error=1` and zero reported data races.
2. **Release `ctest` Suite:** **31/31 tests passed** (`0.45s`), covering:
   - Exact analytical 6-node diamond/ladder front verification (verifies exact `(1,5), (2,4), (3,3)` tuples and multi-edge dominance filtering)
   - Cyclic + self-loop + multi-edge parity across `num_threads` $\in \{0, 1, 2, 4, 8\}$
   - 10 randomized graphs parity testing serial vs. OpenMP across 1/2/4/8 threads
   - Independent semantic `validate_path()` check verifying every hop exists in the CSR graph and edge severities/coverages sum exactly to path totals
   - Synthetic dataset parity across 5 Tier-2 entry points on `tiny` and `small`
   - Counterfactual remediation serial vs. OpenMP exact priority-score parity
3. **Benchmark-Time Gate:** Every row in `phase2_summary.csv`, `phase2_pinned_large.csv`, and `phase2_isolated_large.csv` records `PASS` for full objective + semantic validation against serial reference; `sopf_bench` exits non-zero on any mismatch.

---

## 5. Performance Results

### 5.1 Multi-Size Scaling (Unpinned Default Scheduling, 5 Measured Runs + 1 Warmup)

From `benchmarks/results/phase2_summary.csv`:

| Dataset (Nodes / Edges) | Src | Serial Pareto (ms) | OMP-1T (ms) | OMP-2T (ms) | OMP-4T (ms) | OMP-8T (ms) | Best $S_{\text{serial}}$ | Best $S_{\text{OMP1}}$ | Front Size |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `tiny` (100 / 503) | 25 | 0.015 | 0.037 | 0.051 | 0.070 | 0.108 | 0.41× (1T) | 1.00× (1T) | 2 |
| `small` (1K / 10,009) | 131 | 0.482 | 0.426 | 0.391 | 0.351 | 0.297 | **1.62×** (8T) | **1.44×** (8T) | 1 |
| `medium` (10K / 100,017) | 115 | 4.924 | 4.617 | 3.006 | 2.276 | 2.048 | **2.40×** (8T) | **2.26×** (8T) | 1 |
| `large` (100K / 1,000,046) | 536 | 184.416 | 158.801 | 99.326 | **75.766** | 172.233* | **2.43×** (4T) | **2.10×** (4T) | 2 |

*\*See Section 5.2 for why unpinned 8T degrades while pinned 8T recovers to 61.067 ms.*

### 5.2 Large Graph Detailed Scaling: Unpinned vs. Thread-Pinned (`OMP_PROC_BIND=close OMP_PLACES=cores`)

Graph: `large` (`100,000` nodes, `1,000,046` edges, source `536` `user_000536` → target `0` `Domain Admins`). Note BFS median is `0.026–0.030 ms` (**Pareto/BFS ratio $\approx 6,147\times$**).

| Mode & Workers | Median (ms) | IQR (ms) | $S_{\text{serial}}$ | $E_{\text{serial}}$ | $S_{\text{OMP1}}$ | $E_{\text{OMP1}}$ | Expand (ms) | Merge (ms) | Labels Processed | Labels Pruned |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Serial | 184.416 | 3.339 | 1.00× | 100.0% | — | — | — | — | — | — |
| **Unpinned** OMP-1T | 158.801 | 7.032 | 1.16× | 116.1% | 1.00× | 100.0% | 147.770 | 2.431 | 248,407 | 51,171 |
| **Unpinned** OMP-2T | 99.326 | 2.583 | 1.86× | 92.8% | 1.60× | 79.9% | 80.335 | 2.274 | 258,870 | 61,634 |
| **Unpinned** OMP-4T | 75.766 | 2.095 | 2.43× | 60.9% | 2.10× | 52.4% | 59.074 | 1.840 | 270,750 | 73,514 |
| **Unpinned** OMP-8T | 172.233 | 97.878 | 1.07× | 13.4% | 0.92× | 11.5% | 144.988 | 52.931 | 267,011 | 69,775 |
| **Pinned** Serial | 163.047 | 3.465 | 1.00× | 100.0% | — | — | — | — | — | — |
| **Pinned** OMP-1T | 156.490 | 22.062 | 1.04× | 104.2% | 1.00× | 100.0% | 131.773 | 1.355 | 248,407 | 51,171 |
| **Pinned** OMP-2T | 93.498 | 1.867 | 1.74× | 87.2% | 1.67× | 83.7% | 81.048 | 2.009 | 265,987 | 68,751 |
| **Pinned** OMP-4T | **62.003** | 7.255 | **2.63×** | **65.7%** | **2.52×** | **63.1%** | 47.249 | 1.664 | 264,813 | 67,577 |
| **Pinned** OMP-8T | **61.067** | 3.738 | **2.67×** | 33.4% | **2.56×** | 32.0% | 39.559 | 1.477 | 269,203 | 71,967 |

### 5.3 Counterfactual Remediation Scaling (`evaluate_remediations_omp`)

From `phase2_summary.csv` on `large` (`7` candidate edges evaluated with independent `remove_edge` + `dijkstra` + `bfs`):

| Threads | Median (ms) | $S_{\text{serial}}$ | $E_{\text{serial}}$ | $S_{\text{OMP1}}$ | $E_{\text{OMP1}}$ | Correctness |
|---|---:|---:|---:|---:|---:|---|
| Serial | 154.203 | 1.00× | 100.0% | — | — | PASS |
| OMP-1T | 130.517 | 1.18× | 118.1% | 1.00× | 100.0% | PASS |
| OMP-2T | 75.440 | 2.04× | 102.2% | 1.73× | 86.5% | PASS |
| **OMP-4T** | **51.014** | **3.02×** | **75.6%** | **2.56×** | **64.0%** | **PASS** |
| OMP-8T | 52.583 | 2.93× | 36.7% | 2.48× | 31.0% | PASS |

*(With 7 candidates across 4–8 threads, work granularity caps ideal speedup at 7 candidates/4 cores $\approx 2$ waves.)*

### 5.4 Isolated Per-Configuration Memory (`phase2_isolated_large.csv`)

Measured by spawning fresh single-configuration `--single-algo` subprocesses on `large`:

| Configuration | RSS After Load (KB) | Isolated Peak RSS / `VmHWM` (KB) | Delta Above Load (KB) |
|---|---:|---:|---:|
| Serial Pareto | 32,276 | 80,308 | 48,032 |
| OMP-1T Pareto | 32,312 | 81,828 | 49,516 |
| OMP-2T Pareto | 32,368 | 81,560 | 49,192 |
| OMP-4T Pareto | 32,316 | 80,444 | 48,128 |
| OMP-8T Pareto | 32,308 | 80,248 | 47,940 |

**Memory finding:** OpenMP parallel label-setting adds virtually **zero extra memory footprint** compared to serial (`80.2–81.8 MB` vs. `80.3 MB`), because `label_sets` and CSR arrays are shared and only fixed 1 MiB striped locks + small thread-local frontier buffers are added. The higher `193,092 KB` peak observed in the combined `phase2_summary.csv` process came specifically from running multi-threaded counterfactual `remove_edge()` graph copies simultaneously across threads.

---

## 6. Observed vs. Ideal Scaling Analysis

Ideal linear speedup on this **4-physical-core / 8-hyperthread** CPU would be 2× at 2 threads, 4× at 4 threads, and ~4–5.2× at 8 hyperthreads. Our profiling counters establish four measured causes for sublinear behavior:

1. **Small-graph parallel overhead (`tiny` = 0.015 ms serial):** Thread barrier coordination + spinlock setup costs ~0.02–0.09 ms, making OpenMP slower (`0.41×–0.14×`) when serial runtime is tens of microseconds (**confirms Scope Pack H1 threshold claim**).
2. **Speculative redundant label work (+8.4% extra labels at 8T):** Unlike serial PQ search (which pops lower-severity labels first), BSP expands all hop-$h$ labels concurrently in arbitrary order. On `large` (pinned), `labels_processed` rises from `248,407` (`51,171` pruned) at 1T to `269,203` (`71,967` pruned) at 8T—meaning parallel threads do ~20.8K extra dominance insertions/prunes.
3. **Barrier convoy amplification when unpinned at 8T:** Without core pinning, `merge_ms` on `large` at 8T exploded from `1.84 ms` (4T) to **`52.93 ms`** and `IQR` jumped from `2.10 ms` to **`97.88 ms`**. Enabling `OMP_PROC_BIND=close OMP_PLACES=cores` dropped `merge_ms` back to **`1.48 ms`**, `IQR` to **`3.74 ms`**, and median runtime from `172.2 ms` to **`61.1 ms`**.
4. **Physical core & memory bandwidth saturation beyond 4 threads:** Even pinned, OMP-1T → OMP-4T reaches `2.52×` (`63.1%` efficiency), while 4T → 8T improves only marginally (`62.0 ms` → `61.1 ms`) because all 8 logical CPUs share 4 physical cores and one 8 MiB L3 / dual-channel DRAM bus during pointer-chasing CSR traversal.

---

## 7. Security Trade-off Example on Large Graph (`user_020992` → `Domain Admins`)

From `benchmarks/results/demo_large_20992.json` (`100,000` nodes, `1,000,046` edges, 4 OpenMP threads):

- **BFS Shortest Path:** 3 hops, structural severity **8**, detection coverage 5 (`risk = 1.78`)
- **Pareto Front (4 non-dominated paths):** `(3, 8)` cov=4, `(3, 8)` cov=5, `(4, 7)` cov=3, **`(5, 5)` cov=0** (`MemberOf` chain with `risk = 1.00`)
- **Trade-off:** **37.5% severity reduction** (8 → 5) for 2 extra hops (`199.71 ms` serial vs. `73.52 ms` OMP-4T = **2.72× speedup**; Pareto search costs `3,946×` BFS).

*(Per Scope Pack Section 2.5 & 5.4: severity and coverage are ordinal domain-model parameters rather than empirical exploit probabilities, and large-graph runtime of ~163–200 ms serial vs. ~61–74 ms parallel establishes measurable benefit on 1M-edge graphs while leaving multi-node MPI/larger domains for Phase 3.)*
