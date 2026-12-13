# Parallel Multi-Objective Active Directory Security Graph Analyzer (SOPF)
## Final Project Report — CS-426 Parallel and Distributed Computing (`v1.0-final`)

**Course:** CS-426 Parallel and Distributed Computing (Fall 2026, BSCYS F24 A)  
**Institution:** Air University Islamabad — National Cyber Security Academy (NCSA)  
**Instructor:** Sir Ahmed Nawaz  
**Team Members:**  
- **Usman Ali (241491, Team Lead):** CSR graph engine, serial BFS/Dijkstra & label-setting reference, OpenMP shared-memory search  
- **Mehrab Javed (241483):** Synthetic AD graph generator, BloodHound JSON importer, dual scoring model, MPI + hybrid distributed engine  
- **Zainab Masaud (241501):** Counterfactual remediation module, static/dynamic load balancing, benchmark harness, sensitivity & visualization, reports  

**Repository:** https://github.com/Usman-Ali-0/Stealth-Optimised-Attack-Path (`v1.0-final`)

---

## Abstract

Standard Active Directory (AD) graph analyzers such as BloodHound identify only the single shortest hop path to `Domain Admins`, overlooking that minimal-hop routes frequently traverse high-severity, monitored administrative privileges whereas multi-hop structural paths can carry substantially lower exposure. We present **SOPF**, a C++17 **OpenMP + Open MPI** multi-objective AD security analyzer that computes the exact Pareto frontier trading off **hop count** against **cumulative structural severity**, annotates each surviving route post-search with MITRE ATT&CK techniques and detection coverage, and ranks counterfactual edge removals by exposure eliminated per unit of administrative cost.

On synthetic AD graphs up to $100{,}000$ vertices and $1{,}000{,}046$ edges, exact serial Pareto search runs **$3{,}946\times\text{–}6{,}147\times$ slower** than single-objective BFS ($163.0\text{–}207.2\text{ ms}$ vs. $0.03\text{–}0.05\text{ ms}$), directly justifying parallel acceleration. On a 4-core / 8-thread CPU, thread-pinned OpenMP achieves **$2.63\times$ speedup** ($62.00\text{ ms}$, $63.1\%$ efficiency vs. `OMP-1T`) with virtually zero additional search memory (~$80.4\text{ MB}$ peak RSS). Distributed hybrid MPI (`2×2T`) reaches **$2.95\times$ speedup over 1-rank MPI** ($108.28\text{ ms}$ vs. $319.17\text{ ms}$, $1.91\times$ vs. serial), 4-rank MPI cuts worker-rank peak memory from $96.3\text{ MB}$ to ~**$44.7\text{ MB}$/rank**, Locality-LDG partitioning cuts cross-partition edges by **$17.5\%$** ($61.77\%$ vs. $74.92\%$) and weak-scaling runtime by **$27.7\%$** at 4 ranks, and Dynamic master-worker remediation lowers load imbalance from **$1.649 \to 1.237$** ($3.02\times$ vs. $2.41\times$ speedup). Weight-sensitivity analysis across four profiles confirms strong ranking stability under upward severity shifts ($\rho = 0.997\text{–}1.000$, Top-5 Jaccard $= 1.00$) while transparently documenting reordering when weights are compressed (`aggressive` / `flat`). End-to-end BloodHound JSON compatibility (CE multi-file and legacy single-file exports) and an interactive HTML/SVG attack-path visualizer complete the deliverable suite (`43/43` tests passing across 1, 2, and 4 MPI ranks).

---

## 1. Problem Formulation, Research Questions & Hypotheses

### 1.1 Dual-Measure Scoring Model (Scope Pack Section 2.5)

Following architectural review, SOPF strictly decouples permission semantics from unvalidated telemetry assumptions:
- **Search Objective 1 — Hop Count ($h$):** Edge count from a Tier-2 entry point to `Domain Admins` ($+1$ per hop).
- **Search Objective 2 — Cumulative Structural Severity ($S$):** Ordinal permission severity ($1\text{–}5$ per edge: `DCSync=5`, `GenericAll=5`, `WriteDACL=5`, `AdminTo=4`, `ForceChangePassword=4`, `ReadLAPSPassword=4`, `HasSession=3`, `AddMember=3`, `CanRDP=2`, `MemberOf=1`).
- **Post-Search Detection Coverage ($C \in [0, 5]$) & ATT&CK Mapping:** Applied strictly *after* search for analyst triage and composite display risk ($\text{risk} = \bar{S} \times (1 - \bar{C}/5)$).
- **Counterfactual Remediation Ranking:** For each edge on the Pareto frontier, SOPF evaluates removal (`CSRGraph::remove_edge()`) using residual Dijkstra severity + BFS reachability and prioritizes fixes by $\text{priority} = \text{exposure eliminated} / \text{remediation cost}$.

![Dual-Measure Risk Matrix](figures/risk_heatmap.svg)

### 1.2 Research Hypotheses & Verdicts

| ID | Research Question & Hypothesis | Measured Verdict |
|---|---|---|
| **RQ1 / H1** | Shared-memory OpenMP reduces runtime relative to serial on sufficiently large graphs. | **Accepted with threshold:** Slower below ~`10K` edges (`tiny` = `0.41×`); **`2.40×`** on `medium` and **`2.63×–2.96×`** on `large`. |
| **RQ2 / H2** | MPI incurs proportionally greater communication overhead on smaller graphs than larger ones. | **Accepted + nuance:** `comm_ms` dominates `small`/`medium` (`25–63%` of search latency), while on `large` at `8` oversubscribed ranks (`87.5%` cross edges) `Alltoallv` climbs again to `86.5 ms`. |
| **RQ3 / H3** | Multi-objective search requires much higher time and memory than single-objective BFS/Dijkstra. | **Accepted:** Pareto costs **`3,946×–6,147×`** longer than BFS and retains non-dominated label vectors (`48 MB` delta above graph load on `large`). |
| **RQ4 / H4** | Multi-objective Pareto paths + coverage/cost alter defensive prioritisation vs. shortest-hop paths alone. | **Accepted:** `37.5%` severity reduction on `large` (`user_020992`) and `33.3%` on BloodHound (`SYNTHCORP.LOCAL`) reveal unmonitored (`cov=0`) nested chains omitted by BFS. |

---

## 2. Parallel Algorithms & Software Architecture

### 2.1 Compressed Sparse Row Graph & Phase 1 Reference
[`graph.cpp`](../src/graph.cpp) stores vertices and directed edges in contiguous `row_ptr_`, `col_idx_`, `edge_types_`, `edge_severity_`, and `edge_coverage_` arrays, supporting both SOPF CSV/binary formats and normalized BloodHound `USER@DOMAIN` / `DOMAIN ADMINS@DOMAIN` targets. Phase 1 implements unweighted BFS ($O(V+E)$), severity-weighted binary-heap Dijkstra ($O((V+E)\log V)$), and a lexicographic priority-queue label-setting algorithm (`serial_pareto_search`). A label $\ell_1 = (h_1, s_1)$ dominates $\ell_2 = (h_2, s_2)$ iff $h_1 \le h_2 \land s_1 \le s_2 \land (h_1 < h_2 \lor s_1 < s_2)$.

### 2.2 OpenMP Bulk-Synchronous Parallel Engine (`src/algorithms_omp.cpp`)
To eliminate priority-queue serialization:
1. Labels at hop depth $h$ are expanded concurrently across threads inside a **single persistent `#pragma omp parallel`** region using `schedule(dynamic, 64)`.
2. **16,384 cache-line-padded spinlocks** (`alignas(64) PaddedSpinlock`) eliminate 64-byte false sharing while synchronizing both parent validity reads on source $u$ and dominance merges on destination $v$.
3. Surviving next-level labels append into thread-local buffers merged via parallel prefix sum.
4. `evaluate_remediations_omp()` runs independent `remove_edge` scenarios in parallel via `schedule(dynamic, 1)`.

### 2.3 Distributed & Hybrid MPI + OpenMP Engine (`src/algorithms_mpi.cpp`)
1. **Partitioning & Scatter (`Range`, `Hash`, `Locality`):** Only Rank 0 loads the full CSV and scatters owned CSR partitions via `MPI_Scatterv`; worker ranks never hold remote edges or global label sets. `Locality` applies BFS vertex reordering + capacity-constrained Linear Deterministic Greedy (LDG) assignment to minimize cross-partition edges.
2. **Hybrid Expansion (`MPI_THREAD_FUNNELED`):** Owned vertices expand via OpenMP threads; intra-partition targets merge via local spinlocks.
3. **Boundary Synchronization & Trace-Back:** Outgoing boundary candidates pack into 20-byte `WireLabel` payloads exchanged per BSP level via `MPI_Alltoall` + `MPI_Alltoallv`, with `MPI_Allreduce` termination detection. Only winning `target` Pareto labels trace parent pointers backward via compact `MPI_Allgatherv` rounds.
4. **Static vs. Dynamic Remediation (`evaluate_remediations_mpi`):** Compares static round-robin scenario assignment against dynamic master-worker dispatch (`MPI_Send` / `MPI_Recv` `MPI_ANY_SOURCE`).

---

## 3. Correctness & Verification Summary

All builds compile cleanly with `-Wall -Wextra -Wpedantic` (0 warnings):

| Verification Check | Coverage | Result |
|---|---|---|
| Debug + ThreadSanitizer (`-fsanitize=thread`) | Serial + OpenMP (Phase 2 31-test suite) | **31/31 PASS** (0 data races) |
| Release `ctest` (1R, 2R, 4R: `sopf_tests`, `sopf_mpi_2r`, `sopf_mpi_4r`) | 43 tests (18 serial + 16 OpenMP + 9 MPI/Hybrid) across `Hash`, `Range`, `Locality`, `Conservative`/`Aggressive`/`Flat`, BloodHound matching, `tiny` & `small` parity | **43/43 PASS** (`3/3` CTest, `17.71 sec`) |
| Benchmark Parity Gate | All Phase 2, Phase 3 & Phase 4 scaling CSV rows | **100% `PASS`** |
| BloodHound CE + Legacy End-to-End Test | Synthetic `SYNTHCORP.LOCAL` import & search parity across all 3 engines | **PASS** (55 nodes, 57 edges, 4 Pareto paths) |

---

## 4. Systematic Experimental Results

**Platform:** Intel Core i7-8665U @ 1.90GHz (1 socket, **4 physical cores / 8 logical CPUs**, L3 8 MiB shared, 15 GiB RAM), GCC 16.2.1 (`-O3 -DNDEBUG -march=native`), OpenMP 5.2, Open MPI 5.0.11. Protocol: 1 warmup run + **5 measured runs** (median & IQR reported). *Per Scope Pack Section 5.1, MPI results measure single-node multi-process execution rather than multi-node cluster networking; the optional 500K-node stretch tier was discontinued after Python dict generation exceeded practical interactive generation time.*

### 4.1 Baseline Intensity & Multi-Size OpenMP Scaling (`tiny` → `large`)

| Dataset | Nodes | Edges | BFS (ms) | Serial Pareto (ms) | Best OpenMP (ms) | Best Speedup | Ratio Pareto/BFS |
|---|---:|---:|---:|---:|---:|---:|---:|
| `tiny` | 100 | 503 | 0.002 | 0.015–0.034 | 0.037 (1T) | 0.41× | ~17× |
| `small` | 1,000 | 10,009 | 0.002 | 0.482–0.688 | 0.297 (8T) | **1.62×** | ~344× |
| `medium` | 10,000 | 100,017 | 0.005 | 4.924–7.370 | 2.048 (8T) | **2.40×** | ~1,474× |
| `large` (`src=536`) | 100,000 | 1,000,046 | 0.026–0.049 | 163.05–207.23 | **61.07–62.00** (pinned) | **2.63×–2.96×** | **4,819×–6,147×** |

### 4.2 Strong Scaling Comparison Across Paradigms (`large`, 1M Edges)

![Strong Scaling Comparison](figures/speedup_strong_scaling.svg)

| Configuration | Median (ms) | IQR (ms) | $S_{\text{serial}}$ | $S_{\text{baseline1}}$ | Key Mechanism Observed |
|---|---:|---:|---:|---:|---|
| Serial Pareto (P2 pinned run / P3 run) | 163.05 / 195.37–207.23 | 3.47 / 9.9–14.4 | 1.00× | — | Priority-queue pruning; zero IPC |
| OpenMP `4T` **Pinned** (`phase2_pinned_large.csv`) | **62.003** | 7.255 | **2.63×** | 2.52× (vs OMP-1T) | Best overall single-node speedup (`63.1%` eff.) |
| OpenMP `8T` **Pinned** (`OMP_PROC_BIND=close`) | **61.067** | 3.738 | **2.67×** | 2.56× (vs OMP-1T) | Fixes unpinned `8T` barrier convoy (`172.2 -> 61.1 ms`) |
| OpenMP `4T` Unpinned (`phase3_strong_scaling.csv`) | 70.014 | 8.586 | **2.96×** | 2.44× (vs OMP-1T) | Hyperthreading + DRAM bandwidth ceiling beyond 4 cores |
| MPI `1×1T` Isolated (`Hash`) | 319.167 | 76.484 | 0.65× | 1.00× | Includes scatter + boundary staging overhead |
| **Hybrid `2×2T` (`Hash`)** | **108.280** | 19.291 | **1.91×** | **2.95×** (vs MPI-1R) | Fastest distributed run; cuts cross cuts `75% -> 50%` |
| **MPI `4×1T` (`Range`)** | **135.661** | 16.406 | **1.44×** | **2.35×** (vs MPI-1R) | Fastest 4-rank pure MPI |
| MPI `4×1T` (`Locality` LDG) | 142.993 | 7.371 | 1.37× | 2.23× (vs MPI-1R) | Lowest boundary bytes (`24.36 MB`), lowest variance |
| MPI `8×1T` Oversubscribed (`Hash`) | 214.378 | 17.745 | 0.91× | 1.49× (vs MPI-1R) | `Alltoallv` spikes to `86.50 ms` (`87.5%` cross edges) |

### 4.3 MPI Partition Quality, Weak Scaling, Remediation & Distributed Memory

![MPI Execution Breakdown and Partition Quality](figures/mpi_partition_breakdown.svg)

- **Partition Quality (`large`, 4 Ranks):** `Locality` cuts cross-partition edges by **$17.5\%$** ($617{,}751$ / $61.77\%$ vs. $749{,}197$ / $74.92\%$ for `Hash`) and reduces per-search boundary traffic by **$5.18\text{ MB}$** ($24.36\text{ MB}$ vs. $29.54\text{ MB}$) at near-ideal balance (`degree_imbalance = 1.016`, `label_imbalance = 1.038`), trading an $86.95\text{ ms}$ one-time scatter cost ($12.60\text{ ms}$ for `Hash`) that amortizes cleanly across multi-query sessions.
- **Weak Scaling (`250K` edges/rank):** Across `1R` (`25K/250K`, `34.49 ms`) → `2R` (`50K/500K`, `79.89 ms`) → `4R` (`100K/1M`), `Locality` completes in **`129.21 ms`** (`comm=29.44 ms`) vs. **`178.72 ms`** (`comm=55.81 ms`) for `Hash` — **`27.7%` faster** with nearly half the communication latency.
- **Static vs. Dynamic Remediation Balance:** Dynamic master-worker scheduling reduces rank time imbalance from **`1.649 -> 1.237`** on `large` 4R ($2.41\times \to \mathbf{3.02\times}$, `58.52 ms` vs. `73.24 ms`) and **`3.079 -> 1.512`** on `medium` 4R ($1.44\times \to \mathbf{2.63\times}$).
- **Distributed Memory (`VmHWM`):** Serial and OpenMP `4T` share memory cleanly (~$80.3\text{–}80.4\text{ MB}$ peak RSS). Four-rank MPI distributes vertex ownership so non-root worker ranks average only **~$44.7\text{ MB}$/rank** (Rank 0 max peak $95.36\text{ MB}$; $229.6\text{ MB}$ total across 4 processes).

![Weak Scaling and Remediation Load Balancing](figures/weak_scaling_and_remediation.svg)

---

## 5. Attack-Path Trade-Offs & Weight-Sensitivity Analysis (Section 5.4)

### 5.1 Multi-Objective Route Discovery & Visual Comparison

![Pareto Frontier on Large AD Graph](figures/pareto_front.svg)

On `large` (`100K` nodes, `1M` edges, `user_020992 → Domain Admins`, [`phase4_demo_large.json`](../benchmarks/results/phase4_demo_large.json)):
- **BFS Shortest Path:** 3 hops, structural severity **8**, detection coverage **5** (`ReadLAPSPassword -> AddMember -> MemberOf`, `risk = 1.78`).
- **Stealthiest Pareto Path:** 5 hops, structural severity **5**, detection coverage **0** (`MemberOf` through nested groups `GRP_066130 → GRP_062857 → GRP_071986 → GRP_069229`, `risk = 1.00`) — **`37.5%` severity reduction** for 2 extra hops, exposing zero-monitoring group-nesting chains invisible to single-objective BFS.

![Attack Path Graph Comparison on 1M-Edge AD Domain](figures/attack_path_comparison.svg)

### 5.2 BloodHound Sample Import Validation (`SYNTHCORP.LOCAL`)

To prove interoperability with standard SharpHound/BloodHound exports without accessing any real organization's network, [`bloodhound_import.py`](../generator/bloodhound_import.py) converts both CE v5 multi-file and legacy single-file JSON fixtures ([`examples/bloodhound_sample/`](../examples/bloodhound_sample/build_sample.py)):
- Both formats produce an identical `55`-node, `57`-edge CSR graph; C++ auto-detects `ALICE.INTERN@SYNTHCORP.LOCAL` → `DOMAIN ADMINS@SYNTHCORP.LOCAL`.
- Pareto search finds all 4 exact non-dominated routes `(2, 9)`, `(3, 8)`, `(4, 7)`, and `(6, 6)` — a **`33.3%` severity reduction** over the 2-hop `ForceChangePassword → WriteDACL` path via a 6-hop unmonitored nested-group chain.

![BloodHound CE Attack Path Comparison](figures/attack_path_bh.svg)

### 5.3 Weight-Sensitivity Analysis (Scope Pack Section 5.4)

From [`phase4_weight_sensitivity.csv`](../benchmarks/results/phase4_weight_sensitivity.csv) across the four justified profiles (`default`, `conservative`, `aggressive`, `flat`):

| Dataset / Entry Point | Profile | Pareto Front `(Hops:Sev)` | Trade-off | Top-1 Remediation Match | Top-5 Jaccard | Top-10 Jaccard | Spearman $\rho$ |
|---|---|---|---:|---|---:|---:|---:|
| `medium` (`src=115`) | `default` / all 3 alt. | `(2:4)` .. `(2:6)` (size 1) | 0.0% | **MATCH** (`user_002019 → DA`) | **1.00** | **1.00** | **1.000** |
| `large` (`src=536`) | `conservative` | `(3:9);(4:7)` (size 2) | **22.2%** | **MATCH** (`user_021804 → DA`) | **1.00** | **1.00** | **1.000** |
| `large` (`src=536`) | `aggressive` / `flat` | `(3:5)` / `(3:9)` (size **1**) | 0.0% | MATCH | **0.33** | 0.43 | 0.188 |
| `large` (`src=20992`) | `conservative` | `(3:10);(3:10);(4:9);(5:5)` (size 4) | **50.0%** | **MATCH** (`user_020992 → GRP_066130`) | **1.00** | **1.00** | **0.997** |
| `large` (`src=20992`) | `aggressive` | `(3:6);(3:6);(4:5);(4:5)` (size 4) | 16.7% | **SHIFT** (`user_027276 → DA`) | **0.25** | 0.33 | **-0.198** |
| `large` (`src=20992`) | `flat` | `(3:9);(3:9)` (size **2**) | 0.0% | **SHIFT** (`user_027276 → DA`) | **0.25** | 0.25 | **-0.112** |

![Weight Sensitivity Stability Chart](figures/weight_sensitivity.svg)

**Honest Sensitivity Finding (Section 5.4 Compliance):**
1. Under **conservative** upward scaling of privilege edges (`conservative`), SOPF's Pareto front expands its severity contrast (`37.5% -> 50.0%` on `src=20992`) while preserving remediation ordering with near-perfect stability (**Top-5 Jaccard $= 1.00$, Spearman $\rho = 0.997\text{–}1.000$**).
2. Under **`aggressive`** compression or **`flat`** equal edge weighting (`severity = 3` everywhere), shorter active-abuse routes lose their cost penalty relative to structural `MemberOf` links (`severity = 1`), collapsing multi-hop stealth trade-offs (`4 -> 2` or `2 -> 1` paths) and substantially reordering remediation rankings (**Jaccard $= 0.25\text{–}0.33$, $\rho = -0.198\text{ to }0.188$**). Thus, SOPF's stealth differentiation explicitly relies on preserving monotonic separation between structural `MemberOf` edges and higher-risk privilege transitions.

---

## 6. Complex Engineering Problem (CP / WP) & Course Outcome Mapping

| Attribute / ID | Washington Accord Definition | How Addressed in SOPF | Code / Verification Evidence |
|---|---|---|---|
| **CP1 (WP1): Depth of Knowledge** | Requires first-principles engineering & CS fundamentals beyond routine tool usage | Parallel bi-objective BSP label-setting, Pareto dominance theory, `alignas(64)` false-sharing avoidance, `MPI_THREAD_FUNNELED` synchronization | [`algorithms.cpp`](../src/algorithms.cpp), [`algorithms_omp.cpp`](../src/algorithms_omp.cpp), [`algorithms_mpi.cpp`](../src/algorithms_mpi.cpp) |
| **CP2 (WP2): Conflicting Requirements** | Balancing competing operational/engineering trade-offs without a single optimal point | Hop count vs. structural severity Pareto front; Locality cut savings vs. scatter latency; shared-memory OpenMP speed vs. MPI memory distribution | Sec. 4.2–4.3, Sec. 5.1 |
| **CP3 (WP3): Depth of Analysis** | Quantitative bottleneck decomposition of non-ideal system behavior | Isolates `expand_ms`/`merge_ms`/`comm_ms`, thread-pinning effects (`172 -> 61 ms`), `Static` vs. `Dynamic` load imbalance (`1.649 -> 1.237`), weight-sensitivity $\rho$ | [`phase2_pinned_large.csv`](../benchmarks/results/phase2_pinned_large.csv), [`phase3_strong_scaling.csv`](../benchmarks/results/phase3_strong_scaling.csv), [`phase4_weight_sensitivity.csv`](../benchmarks/results/phase4_weight_sensitivity.csv) |
| **CP4 (WP4): Familiarity of Issues** | Unfamiliar cross-domain adaptation of security graphs to parallel algorithms | Adapts BloodHound schema, MITRE ATT&CK, and ordinal severity/coverage separation into parallel multi-objective CSR execution | [`scoring_model.py`](../generator/scoring_model.py), [`bloodhound_import.py`](../generator/bloodhound_import.py) |
| **CP5 (WP5): Extent of Applicable Codes** | Adherence to academic ethics, authorized testing boundaries, and quality standards | Strictly synthetic + self-generated lab fixtures (zero real AD access), zero-warning builds, ThreadSanitizer race checks, 43/43 tests | [`ad_generator.py`](../generator/ad_generator.py), [`test_main.cpp`](../tests/test_main.cpp), [`examples/bloodhound_sample/`](../examples/bloodhound_sample/build_sample.py) |
| **CP6 (WP6): Stakeholder Requirements** | Actionable defensive utility alongside rigorous academic performance proof | Delivers ATT&CK-annotated routes, prioritized fixes, interactive offline HTML dashboard, and median/IQR scaling CSVs | [`live_demo.sh`](../scripts/live_demo.sh), [`render_visual_demo.py`](../scripts/render_visual_demo.py) |
| **CP7 (WP7): Interdependence** | Interlocking graph generation, memory layout, partitioning, synchronization, and remediation | CSR representation links importer, OpenMP BSP, LDG graph cuts, `MPI_Alltoallv` payload sizing, and parallel `remove_edge` ranking | [`graph.cpp`](../src/graph.cpp), [`benchmark_main.cpp`](../benchmarks/benchmark_main.cpp) |

---

## 7. Final Originality & Ethics Declaration (Scope Pack Section 7 Re-Verification)

Per Scope Pack Section 7:
- All source code, synthetic domain generators, benchmarking tools, visualization scripts, and written analyses in repository tag `v1.0-final` are the original work of **Usman Ali (241491)**, **Mehrab Javed (241483)**, and **Zainab Masaud (241501)** for CS-426 Fall 2026.
- Multi-objective Pareto label-setting adapts established published algorithms (Mandow & Sanders, 2013; *Computers & Operations Research*, 2021) strictly to the AD privilege-exposure and counterfactual remediation domain.
- **No real organization's Active Directory was accessed, scraped, or tested at any point**; all experiments and BloodHound JSON demonstrations ran exclusively against self-generated synthetic domains (`SYNTHCORP.LOCAL` and seeded CSR graphs).
- AI assistance used during development for structuring, refactoring, visualization helpers, and drafting was reviewed, compiled, race-checked, and experimentally verified across every module by the team.

| Usman Ali (`241491`) | Mehrab Javed (`241483`) | Zainab Masaud (`241501`) |
|---|---|---|
