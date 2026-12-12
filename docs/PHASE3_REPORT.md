# Parallel Multi-Objective Active Directory Security Graph Analyzer (SOPF)
## Phase 3 Draft Report — Full Parallel Suite, Scaling Campaign & CP Mapping

**Course:** CS-426 Parallel and Distributed Computing (Fall 2026, BSCYS F24 A)  
**Institution:** Air University Islamabad — National Cyber Security Academy (NCSA)  
**Instructor:** Sir Ahmed Nawaz  
**Team:** Usman Ali (241491, Lead), Mehrab Javed (241483), Zainab Masaud (241501)  
**Repository:** https://github.com/Usman-Ali-0/Stealth-Optimised-Attack-Path (`v0.3-mpi`)

---

## Abstract

Standard Active Directory (AD) attack-graph tools such as BloodHound compute single-objective shortest paths (minimum hops), ignoring that short paths frequently traverse high-severity monitored privileges whereas longer structural paths may carry lower exposure. We present **SOPF**, a parallel multi-objective AD security analyzer written in C++17 with **OpenMP** and **Open MPI** that computes the exact Pareto frontier minimizing $(\text{hops}, \text{cumulative structural severity})$, annotates each route with MITRE ATT&CK techniques and post-search detection coverage, and ranks counterfactual edge remediations. Across synthetic AD graphs up to $100{,}000$ vertices and $1{,}000{,}046$ edges, exact serial Pareto search costs $3{,}946\times$–$6{,}147\times$ longer than single-objective BFS ($199.7\text{ ms}$ vs. $0.05\text{ ms}$), directly motivating parallelization. On a 4-core / 8-thread CPU, thread-pinned OpenMP achieves **$2.63\times$ speedup** ($2.52\times$ vs. OMP-1T) on Pareto search and **$3.02\times$ speedup** on remediation evaluation. Distributed MPI achieves **$2.35\times$ self-speedup** at 4 ranks vs. 1-rank MPI ($1.44\times$ vs. raw serial), cuts worker-rank peak memory from $96.3\text{ MB}$ to ~$44.7\text{ MB}$/rank, and shows that dynamic master-worker remediation reduces load imbalance from $1.649$ (static) to $1.237$ ($3.02\times$ vs. $2.41\times$ speedup), while Locality-LDG partitioning reduces boundary communication by $17.5\%$ ($24.36\text{ MB}$ vs. $29.54\text{ MB}$) relative to Hash partitioning.

---

## 1. Problem Formulation & Graph Model

### 1.1 Dual-Measure Scoring Model (Scope Pack Section 2.5)

- **Objective 1 — Hop Count ($h$):** Edge count from entry point to `Domain Admins` ($+1$ per edge).
- **Objective 2 — Cumulative Structural Severity ($S$):** Ordinal permission risk ($1$–$5$ per edge: `DCSync=5`, `GenericAll=5`, `WriteDACL=5`, `AdminTo=4`, `ForceChangePassword=4`, `HasSession=3`, `CanRDP=2`, `MemberOf=1`).
- **Post-Search Annotation — Detection Coverage ($0$–$5$) & ATT&CK ID:** Applied *after* search so unvalidated telemetry scores remain strictly separate from search objectives. Composite display metric: $\text{risk} = \bar{S} \times (1 - \bar{C}/5)$.

### 1.2 Computational Complexity Justification (RQ3)

A label $\ell_1 = (h_1, s_1)$ strictly dominates $\ell_2 = (h_2, s_2)$ iff $h_1 \le h_2 \land s_1 \le s_2 \land (h_1 < h_2 \lor s_1 < s_2)$. Because non-dominated label sets grow up to $|F|$ labels per vertex and every generated candidate checks dominance against all existing labels at $v$, multi-objective label-setting costs orders of magnitude more than single-objective BFS ($O(V+E)$) or Dijkstra ($O((V+E)\log V)$).

---

## 2. Parallel Algorithms & Architectures

### 2.1 Shared-Memory Engine: OpenMP BSP (`src/algorithms_omp.cpp`)

1. Replaces the serial priority queue with **level-synchronous BSP** expansion grouped by hop depth $h$.
2. A **single persistent `#pragma omp parallel`** region spans all BFS levels, reusing thread-local frontier buffers across iterations.
3. `#pragma omp for schedule(dynamic, 64)` balances irregular out-degree distributions across threads.
4. `16{,}384` **cache-line-padded spinlocks** (`alignas(64) PaddedSpinlock`) eliminate 64-byte false sharing while guarding both source validity checks and destination dominance merges.

### 2.2 Distributed & Hybrid Engine: MPI + OpenMP (`src/algorithms_mpi.cpp`)

1. **Graph Partitioning & Scatter:** Rank 0 loads the CSR graph and distributes owned vertex partitions via `MPI_Scatterv`. Worker ranks ($r > 0$) never parse CSVs or hold remote edges/label sets. Three partitioning schemes are implemented:
   - `Range`: $\text{owner}(v) = \lfloor v P / N \rfloor$
   - `Hash`: $\text{owner}(v) = v \bmod P$
   - `Locality`: BFS traversal order followed by Linear Deterministic Greedy (LDG) capacity-constrained assignment minimizing cross-partition edge cuts.
2. **Hybrid Intra-Rank Execution (`MPI_THREAD_FUNNELED`):** Each rank expands its owned frontier using OpenMP threads and merges intra-partition edges directly via local spinlocks.
3. **Boundary Exchange & Termination:** Outgoing cross-partition candidates are packed into 20-byte `WireLabel` records and exchanged per BSP level via `MPI_Alltoall` + `MPI_Alltoallv`; `MPI_Allreduce` (`MPI_SUM` on global frontier count) detects termination. Remote incoming labels are merged in parallel with OpenMP.
4. **Distributed Backward Trace-Back:** Only the winning target Pareto labels trace back hop-by-hop via tiny `MPI_Allgatherv` rounds, reconstructed and annotated on Rank 0.
5. **Counterfactual Remediation Load Balancing (`evaluate_remediations_mpi`):** Single-edge removals (`CSRGraph::remove_edge` + Dijkstra/BFS) are compared under **Static** round-robin splitting vs. **Dynamic** master-worker demand-driven dispatch (`MPI_ANY_SOURCE`).

---

## 3. Correctness & Software Verification

All code compiles cleanly with `-Wall -Wextra -Wpedantic` (0 warnings) and passes automated `ctest` across **1, 2, and 4 MPI ranks** (`39/39` tests pass):

| Verification Suite | Scope | Status |
|---|---|---|
| Debug + ThreadSanitizer (`-fsanitize=thread`) | Serial + OpenMP (Phase 2 suite, 31 tests) | **31/31 PASS** (0 data races) |
| Debug + Release `ctest` (1 rank: `sopf_tests`) | 16 serial + 15 OpenMP + 8 MPI/Hybrid tests | **39/39 PASS** |
| Release `mpirun -np 2 ./sopf_tests` (`sopf_mpi_2r`) | Exact front + semantic `validate_path()` parity | **39/39 PASS** |
| Release `mpirun -np 4 ./sopf_tests` (`sopf_mpi_4r`) | Hash/Range/Locality, cyclic/self-loop/multi-edge, 6 random graphs, hybrid `4x2T`, static vs. dynamic remediation, `tiny`/`small` datasets | **39/39 PASS** |
| MPI-only compile check (`OpenMP=OFF, MPI=ON`) | Verifies non-hybrid MPI build compatibility | **PASS** |

---

## 4. Systematic Experimental Campaign

### 4.1 Hardware & Protocol

- **Platform:** Intel Core i7-8665U @ 1.90GHz (1 socket, **4 physical cores / 8 logical CPUs**, L1d 128 KiB, L2 1 MiB, L3 8 MiB shared, 15 GiB RAM), GCC 16.2.1 (`-O3 -DNDEBUG -march=native`), OpenMP 5.2, Open MPI 5.0.11. *(Single-node multi-process evaluation per Scope Pack Section 5.1.)*
- **Protocol:** 1 warmup run + **5 measured runs** per configuration; median and IQR reported; CSV provenance and semantic `PASS`/`FAIL` verification enforced by `sopf_bench`.
- **Datasets:** Synthetic AD graphs generated by `ad_generator.py` (`seed=42`) using authentic Tier-2 entry points: `tiny` (100n/503e), `small` (1K/10K), `medium` (10K/100K, `user_000115`), `w1` (25K/250K), `w2` (50K/500K), and `large` (100K/1M, `user_000536` & `user_020992`).

### 4.2 Baseline Computational Intensity (RQ3)

| Dataset | Nodes | Edges | BFS (ms) | Dijkstra (ms) | Serial Pareto (ms) | Pareto / BFS |
|---|---:|---:|---:|---:|---:|---:|
| `tiny` | 100 | 503 | 0.002 | 0.002 | 0.034 | 17× |
| `small` | 1,000 | 10,009 | 0.002 | 0.007 | 0.688 | 344× |
| `medium` | 10,000 | 100,017 | 0.005 | 0.009 | 7.370 | 1,474× |
| `large` (`src=536`) | 100,000 | 1,000,046 | 0.043 | 0.156 | 207.231 | **4,819×** |
| `large` (`src=20992`) | 100,000 | 1,000,046 | 0.103 | 0.137 | 432.024 | **4,194×** |

### 4.3 Shared-Memory OpenMP Strong Scaling (`large`, Thread-Pinned vs. Unpinned, Phase 2 Benchmark)

With `OMP_PROC_BIND=close OMP_PLACES=cores` on `large` (source `536`):

| Threads | Median (ms) | IQR (ms) | $S_{\text{serial}}$ | $S_{\text{OMP1}}$ | $E_{\text{OMP1}}$ | Expand (ms) | Merge (ms) | Labels Processed |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Serial | 163.047 | 3.465 | 1.00× | — | — | — | — | — |
| OMP-1T | 156.490 | 22.062 | 1.04× | 1.00× | 100.0% | 131.773 | 1.355 | 248,407 |
| OMP-2T | 93.498 | 1.867 | 1.74× | 1.67× | 83.7% | 81.048 | 2.009 | 265,987 |
| **OMP-4T** | **62.003** | 7.255 | **2.63×** | **2.52×** | **63.1%** | 47.249 | 1.664 | 264,813 |
| OMP-8T | 61.067 | 3.738 | 2.67× | 2.56× | 32.0% | 39.559 | 1.477 | 269,203 |

### 4.4 MPI & Hybrid Strong Scaling (`large`, 100K Nodes / 1M Edges, Phase 3 Campaign)

From `benchmarks/results/phase3_strong_scaling.csv` and `phase3_isolated_mpi_large.csv` (Serial baseline in same process: `195.37–207.23 ms`; isolated 1-rank MPI baseline: `319.17 ms` due to graph scatter & boundary-check overhead):

| Configuration | Partition | Total Workers | Median (ms) | $S_{\text{serial}}$ | $S_{\text{MPI-1R}}$ | Compute (ms) | Comm (ms) | Scatter (ms) | Valid |
|---|---|---:|---:|---:|---:|---:|---:|---:|---|
| MPI `1×1T` (isolated) | Hash | 1 | 319.167 | 0.65× | 1.00× | 312.495 | 0.065 | 13.843 | PASS |
| MPI `2×1T` | Hash | 2 | 178.024 | 1.16× | 1.79× | 146.468 | 11.255 | 19.662 | PASS |
| MPI `2×1T` | Range | 2 | 163.405 | 1.27× | 1.95× | 152.802 | 11.021 | 21.878 | PASS |
| **Hybrid `2×2T`** | **Hash** | **4** | **108.280** | **1.91×** | **2.95×** | 83.703 | 16.937 | 19.662 | **PASS** |
| MPI `4×1T` | Hash | 4 | 148.375 | 1.32× | 2.15× | 103.085 | 18.333 | 12.603 | PASS |
| **MPI `4×1T`** | **Range** | **4** | **135.661** | **1.44×** | **2.35×** | 106.889 | 21.236 | 16.990 | **PASS** |
| MPI `4×1T` | Locality | 4 | 142.993 | 1.37× | 2.23× | 94.103 | 37.159 | 86.949 | PASS |
| Hybrid `4×2T` | Locality | 8 | 140.473 | 1.39× | 2.27× | 114.174 | 20.716 | 86.949 | PASS |
| MPI `8×1T` (oversub.) | Hash | 8 | 214.378 | 0.91× | 1.49× | 96.719 | **86.504** | 44.428 | PASS |

**Key Single-Node MPI vs. OpenMP Finding:** On a single 4-core machine, `OMP-4T` (`62.0–70.0 ms`) outperforms 4-rank MPI (`135.7–148.4 ms`) and `2×2T` Hybrid (`108.3 ms`) because all MPI ranks share the same local socket yet pay `18–37 ms` in `MPI_Alltoallv` serialization across $24\text{–}30\text{ MB}$ of intra-node boundary traffic plus process-scheduling overhead. Notably, `2×2T` Hybrid (`108.3 ms`) improves over both `2×1T` (`178.0 ms`) and `4×1T` (`148.4 ms`) by halving cross-partition edge ratio ($50\%$ vs. $75\%$) while still utilizing all 4 cores via OpenMP.

### 4.5 Partition Strategy Quality Comparison (`large`, 4 MPI Ranks)

| Strategy | Cross-Partition Edges | Cross-Edge Ratio | Degree Imbalance | Label Imbalance | Boundary Traffic Sent | Scatter (ms) |
|---|---:|---:|---:|---:|---:|---:|
| `Range` | 749,391 | 74.94% | 1.003 | 1.002 | 29.54 MB (1,477,156 labels) | 16.99 ms |
| `Hash` | 749,197 | 74.92% | 1.003 | 1.009 | 29.54 MB (1,477,041 labels) | **12.60 ms** |
| **`Locality` (LDG)** | **617,751** | **61.77%** | 1.016 | 1.038 | **24.36 MB** (1,217,977 labels) | 86.95 ms |

**Partition finding:** `Locality` reduces cross-partition edges by **17.5%** ($61.77\%$ vs. $74.92\%$) and cuts boundary `MPI_Alltoallv` volume by **$5.18\text{ MB}$ per search** while maintaining near-ideal balance ($1.016$ degree imbalance, $1.038$ label imbalance). However, building the LDG assignment adds $74\text{ ms}$ one-time scatter cost ($86.95\text{ ms}$ vs. $12.60\text{ ms}$), making `Locality` profitable when amortized over multi-source queries on a single partitioned graph.

### 4.6 Weak Scaling Campaign (`250K` Edges per Rank, `phase3_weak_scaling.csv`)

| Ranks | Dataset (Nodes / Edges) | Edges / Rank | Median Hash (ms) | Median Locality (ms) | Comm Hash (ms) | Comm Locality (ms) | Cross Ratio (Hash / Loc) |
|---:|---|---:|---:|---:|---:|---:|---|
| 1 | `w1` (25K / 250,057) | 250K | 34.49 | 45.23 | 0.03 | 0.02 | 0% / 0% |
| 2 | `w2` (50K / 500,114) | 250K | 79.89 | 80.70 | 9.13 | 10.86 | 50.0% / 45.0% |
| 4 | `large` (100K / 1,000,046) | 250K | 178.72 | **129.21** | 55.81 | **29.44** | 74.9% / 61.8% |

At constant $250\text{K}$ edges/rank, weak-scaling time grows sub-proportionally to graph volume (`129.2 ms` Locality for 4× edges vs. `34.5 ms` at 1 rank) rather than staying flat, for two measured reasons: (1) cross-partition edge ratio climbs from $0\%$ to $61.8\text{–}74.9\%$ across $1\to 4$ ranks, and (2) global frontier width increases $4\times$ (`30,787` → `122,106` labels across 11 → 13 levels) while all ranks share one physical 4-core CPU and memory bus. On `large`, `Locality` beats `Hash` by **27.7%** ($129.21\text{ ms}$ vs. $178.72\text{ ms}$) and nearly halves communication overhead ($29.44\text{ ms}$ vs. $55.81\text{ ms}$).

### 4.7 Distributed Remediation Load Balancing (`Static` vs. `Dynamic`)

| Dataset | Ranks | Mode | Median (ms) | Speedup vs. Serial | Rank Time Imbalance | Comm (ms) | Valid |
|---|---:|---|---:|---:|---:|---:|---|
| `medium` (100K edges) | 2 | Static | 2.516 | 1.86× | 1.385 | 0.210 | PASS |
| `medium` (100K edges) | 2 | **Dynamic** | **2.466** | **1.90×** | **1.000** | 0.212 | PASS |
| `medium` (100K edges) | 4 | Static | 3.692 | 1.44× | 3.079 | 0.472 | PASS |
| `medium` (100K edges) | 4 | **Dynamic** | **2.022** | **2.63×** | **1.512** | 0.423 | PASS |
| `large` (1M edges) | 2 | Static | 112.788 | 1.60× | 1.505 | 4.017 | PASS |
| `large` (1M edges) | 2 | **Dynamic** | **73.561** | **2.45×** | **1.000** | 3.216 | PASS |
| `large` (1M edges) | 4 | Static | 73.243 | 2.41× | 1.649 | 6.495 | PASS |
| `large` (1M edges) | 4 | **Dynamic** | **58.517** | **3.02×** | **1.237** | 6.429 | PASS |

Every configuration confirms Scope Pack Section 4.3: dynamic master-worker scheduling consistently reduces worker imbalance ($1.649 \to 1.237$ on `large` 4R; $3.079 \to 1.512$ on `medium` 4R) and increases parallel speedup ($2.41\times \to 3.02\times$ on `large` 4R).

### 4.8 Distributed Memory Footprint (`phase3_isolated_mpi_large.csv`)

| MPI Ranks | Threads/Rank | Rank 0 After-Load RSS | Max-Rank Peak RSS (`VmHWM`) | Sum-Across-Ranks Peak RSS | Avg Non-Root Worker Peak |
|---:|---:|---:|---:|---:|---:|
| 1 | 1 | 47,596 KB | 96,300 KB | 96,300 KB | — |
| 2 | 1 | 47,696 KB | 96,028 KB | 150,940 KB | ~54.9 MB |
| 4 | 1 | 47,840 KB | 95,360 KB | 229,576 KB | ~44.7 MB |

Because Rank 0 alone parses the 73 MB CSV and scatters only `1/P` partitions, worker ranks consume less than half the peak RSS of Rank 0.

---

## 5. Attack-Path Trade-off & Remediation Analysis (RQ4)

On `large` (`100K` nodes, `1M` edges, `user_020992` → `Domain Admins`, `phase3_demo_large.json`):
- **BFS Shortest Path:** 3 hops, severity **8**, coverage 5 (`risk = 1.78`)
- **Pareto Front (4 paths):** `(3, 8)` cov=4, `(3, 8)` cov=5, `(4, 7)` cov=3, and **`(5, 5)` cov=0** (`MemberOf` chain through nested groups `GRP_066130 → GRP_062857 → GRP_071986 → GRP_069229`, `risk = 1.00`)
- **Trade-off Result:** **37.5% structural severity reduction** (8 → 5) for 2 extra hops, and **zero detection coverage (`0`)** along the lowest-severity nested group path—explaining why counterfactual remediation ranks those `MemberOf` edges alongside `ReadLAPSPassword` (`user_020992 → WS047219`) in the top recommendations.

---

## 6. Complex Engineering Problem (CP) & Course Outcome Mapping Table

> *Note: Map columns below cover standard Washington Accord Complex Problem Attributes (WP1–WP7 / CP1–CP7) and PDC Course Outcomes; confirm final template column headers with instructor for Phase 4.*

| Attribute / ID | Description | How Addressed in SOPF | Evidence / Code Artifact |
|---|---|---|---|
| **CP1 (WP1): Depth of Knowledge** | Requires fundamental computer architecture, graph algorithms, and distributed synchronization theory | BSP multi-objective label-setting, Pareto dominance theory, Amdahl's Law, cache-line false-sharing avoidance (`alignas(64)`), `MPI_THREAD_FUNNELED` synchronization | `algorithms.cpp`, `algorithms_omp.cpp`, `algorithms_mpi.cpp` |
| **CP2 (WP2): Conflicting Requirements** | Balancing path length vs. structural severity; locality vs. scatter cost; parallelism vs. speculative label churn | Pareto front computes non-dominated hops/severity trade-offs; compares `Hash`/`Range`/`Locality` partitioning and OpenMP vs. MPI on shared-memory hardware | Sec. 4.4–4.6, Sec. 5 |
| **CP3 (WP3): Depth of Analysis** | Systematic empirical characterization of sublinear scaling, barrier convoys, and partition imbalance | Isolates `expand_ms`/`merge_ms`/`comm_ms`, thread-pinning effects (`172 ms → 61 ms`), `Static` vs. `Dynamic` load imbalance ($1.649 \to 1.237$), per-rank vs. summed RSS | `phase2_pinned_large.csv`, `phase3_strong_scaling.csv`, `phase3_weak_scaling.csv` |
| **CP4 (WP4): Familiarity of Issues** | Adapting multi-objective shortest-path search to domain-specific AD privilege graphs | Bridges offensive/defensive graph security (BloodHound schema, ATT&CK, severity/coverage separation) with parallel label-setting | `scoring_model.py`, `bloodhound_import.py` |
| **CP5 (WP5): Extent of Applicable Codes** | Compliance with academic ethics, authorized-use policy, and reproducible engineering | Strictly self-generated/demo AD data (zero live target scanning), deterministic tests, zero-warning Debug/TSan builds, full sample logging | `ad_generator.py`, `test_main.cpp` (39/39 PASS), `Optimised_Stealth_Path_Scope_Pack.pdf` |
| **CP6 (WP6): Stakeholder Requirements** | Dual value for security engineers (defensive remediation) and course evaluators (scaling evidence) | Produces human-readable ATT&CK paths, prioritized fixes, JSON export, and rigorous CSV benchmarks | `main.cpp`, `benchmark_main.cpp` |
| **CP7 (WP7): Interdependence** | Tightly coupled data generator, CSR layout, OpenMP shared-memory, MPI distributed partitioning, and remediation pipeline | Partition choices directly govern `MPI_Alltoallv` volume and worker memory; counterfactual remediation reuses CSR `remove_edge()` across hybrid ranks | `graph.cpp`, `algorithms_mpi.cpp` |

---

## 7. Remaining Work for Phase 4 (Week 14)

1. Run **Weight-Sensitivity Analysis** (Scope Pack Section 5.4) under the three alternative weightings (`conservative`, `aggressive`, `flat` in `scoring_model.py`).
2. Generate high-resolution publication charts using `scripts/plot_results.py` (requires `matplotlib`) and test end-to-end BloodHound sample dataset import (`bloodhound_import.py`).
3. Prepare live demonstration script comparing Serial → OpenMP → MPI+Hybrid on the same graph (`demo/`), finalize report (`v1.0-final`), and rehearse individual viva across all 3 team members.
