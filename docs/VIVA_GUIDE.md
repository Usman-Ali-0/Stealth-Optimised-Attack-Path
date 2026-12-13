# SOPF — Individual Viva Preparation Guide (Phase 4)

**Format:** Individual 5–8 minute viva per team member (Usman Ali, Mehrab Javed, Zainab Masaud)  
**Focus Areas (per Course Rubric):** Decomposition, Synchronization & Communication, Performance Anomalies, Design Alternatives, and AD Domain / Ethics Modeling.

> **Important:** Although work was led by component owners, **every team member** may be questioned on any layer of the pipeline (CSR layout, OpenMP BSP, MPI partitioning/exchange, remediation load balancing, or weight sensitivity).

---

## 1. Quick 60-Second Architecture Pitch (Memorize This First)

> *"BloodHound finds only the single shortest hop-count path to Domain Admin, missing that short paths often hit monitored privilege transitions while longer paths can carry lower structural severity. SOPF solves exact bi-objective Pareto label-setting minimizing **(hops, cumulative structural severity)** using **C++17 CSR graphs**, **OpenMP BSP level-synchronous search** with 64-byte-padded striped spinlocks, and **Hybrid MPI + OpenMP** with Hash/Range/Locality-LDG vertex partitioning and `MPI_Alltoallv` boundary exchanges. After search, we annotate ATT&CK IDs and detection coverage, then rank counterfactual edge removals using **Dynamic master-worker MPI scheduling**."*

---

## 2. Core Technical Questions Every Member Should Know

### A. Algorithm & Computational Intensity
1. **Why is Pareto label-setting orders of magnitude slower than BloodHound BFS?**
   - BFS stores 1 distance per vertex ($O(V + E)$).
   - Multi-objective search must store a set of non-dominated `(hops, severity)` labels at every vertex ($O(V \cdot |F|)$), and each candidate edge generates a dominance check against all existing labels at the target node.
   - **Measured proof:** On `large` (100K nodes, 1M edges), serial Pareto (`195–207 ms`) takes **~3,946×–6,147× longer** than BFS (`0.03–0.05 ms`), directly justifying parallelization.
2. **What is Pareto dominance mathematically?**
   - Label $\ell_1 = (h_1, s_1)$ strictly dominates $\ell_2 = (h_2, s_2)$ iff:
     $$h_1 \le h_2 \;\land\; s_1 \le s_2 \;\land\; (h_1 < h_2 \lor s_1 < s_2)$$
   - We prune dominated labels inside `label_sets[v]` before pushing survivors onto the work frontier.
3. **Why is Detection Coverage NOT a third search objective?**
   - Per Scope Pack Section 2.5, structural severity reflects objective permission semantics (`1–5`), whereas detection coverage depends on unvalidated telemetry assumptions (`0–5`). Keeping coverage post-search avoids corrupting path search with unverified telemetry guesses, while still flagging dangerous `(high severity, zero coverage)` routes afterward (`risk = avg_sev × (1 − avg_cov / 5)`).

### B. Decomposition & Synchronization (OpenMP — Phase 2)
4. **Why replace the serial priority queue with Bulk-Synchronous Parallel (BSP) levels?**
   - A global min-heap serializes every pop/push under a single lock.
   - Grouping active labels by hop depth $h$ lets all threads expand `frontier` in parallel (`#pragma omp parallel for schedule(dynamic, 64)`) inside a single persistent parallel region, appending survivors into thread-local buffers before a parallel prefix-sum builds `next_frontier`.
5. **How did you avoid locking contention and false sharing?**
   - We use **16,384 `alignas(64) PaddedSpinlock` stripes** (`v & 16383`) instead of a single global mutex (too much contention) or an array of 100K+ full mutexes.
   - Putting each atomic flag on its own 64-byte cache line (`alignas(64)`) eliminates false sharing between adjacent vertices.
6. **Wait — what subtle race condition can occur with BFS parent-pointer validity?**
   - A parent label $u$ in the frontier at level $h$ might become dominated *later during the same level* (e.g., via self-loops or same-hop shorter-cost arrivals) causing `label_sets[u]` reallocation. So we read & verify validity under lock stripe `u`, copy parent index before unlocking, and lock `v` when merging candidates. Tested clean with **ThreadSanitizer (`-fsanitize=thread`, 0 races)**.

### C. Distributed & Hybrid Design (MPI + OpenMP — Phase 3)
7. **How is the graph partitioned, and do worker ranks load the CSV?**
   - Only Rank 0 parses the CSV/binary file (`47–52 MB` RSS) and scatters owned CSR slices (`out_edges`, `vertex` owners) to ranks via `MPI_Scatterv`. Worker ranks hold only `1/P` of vertices & edges (~`44.7 MB` peak RSS/worker at 4 ranks vs `96.3 MB` on Rank 0).
   - **Strategies:** `Range` (contiguous blocks), `Hash` (`v % P`), and `Locality` (BFS traversal order + Linear Deterministic Greedy / LDG capacity-constrained assignment minimizing edge cuts).
8. **How do ranks communicate during search and detect termination?**
   - Each BSP hop level:
     1. Expand local frontier using OpenMP threads (`MPI_THREAD_FUNNELED`); local target edges merge directly via local spinlocks.
     2. Remote edges pack compact 20-byte `WireLabel` structs per destination rank and exchange via `MPI_Alltoall` (counts) + `MPI_Alltoallv` (payloads).
     3. Incoming labels merge into owned vertices in parallel using OpenMP.
     4. Global `MPI_Allreduce(..., MPI_SUM)` sums next-level frontier sizes across ranks; loop ends when global frontier is `0`.
9. **How do you reconstruct paths across MPI ranks without gathering all label sets?**
   - Backward trace-back! Starting from non-dominated labels at `target`, ranks run `h` tiny `MPI_Allgatherv` rounds tracing `(node, parent_label_idx)` backward hop-by-hop—only touching nodes actually on winning Pareto paths!

### D. Performance Anomalies & Explaining Real Graphs
10. **Why did unpinned OpenMP degrade catastrophically at 8 threads (`172.2 ms`, IQR `97.9 ms`) and recover to `61.1 ms` when pinned?**
    - OS scheduler migration across 8 logical hyperthreads (4 physical cores) caused cache-line bouncing and OpenMP barrier convoys (`merge_ms` jumped `1.84 ms -> 52.93 ms`). Pinning via `OMP_PROC_BIND=close OMP_PLACES=cores` eliminated migration jitter (`merge_ms = 1.48 ms`).
11. **Why is `OMP-4T` (`62–70 ms`) faster than 4-rank pure MPI (`135–148 ms`) on this machine?**
    - On a single 4-core socket, MPI ranks still share the same L3 cache and DRAM bus, yet pay `18–37 ms` serializing/copying `24–30 MB` of `WireLabel` messages across `MPI_Alltoallv` process boundaries.
    - **Hybrid `2×2T` (`108.3 ms`, `2.95×` vs MPI-1R)** recovers speed by cutting cross-partition edge ratio from `75%` (4 ranks) to `50%` (2 ranks) while keeping all 4 cores busy via OpenMP. MPI wins primarily for scaling memory across multi-node clusters.
12. **Why does BSP OpenMP process ~8% more labels than Serial?**
    - Serial Dijkstra-order priority queue pops lower-severity labels earlier, pruning higher-cost labels before expansion. Level-synchronous BSP expands all hop-$h$ labels blindly, causing **speculative redundant expansions** (`248K` -> `269K` labels on `large`).
13. **Why wasn't Weak Scaling (`250K edges/rank`) flat (`34.5 ms -> 80.7 ms -> 129.2 ms`)?**
    - Cross-partition edge ratio climbs naturally with ranks ($0\% \to 45\% \to 61.8\%$), global frontier size scales $4\times$ (`30.8K -> 122.1K`), and all ranks contend on the same single-node memory bus. Even so, `Locality` cuts weak-scaling time by **27.7%** vs `Hash` (`129.2 ms` vs `178.7 ms`) by halving `comm_ms` (`29.4 ms` vs `55.8 ms`).
14. **Why did Dynamic MPI remediation outperform Static (`3.02×` vs `2.41×`)?**
    - Different single-edge removals trigger wildly different residual search depths. Static modulo assignment produced rank time imbalance **`1.649`** (`3.079` on `medium`), whereas Dynamic master-worker dispatch (`MPI_ANY_SOURCE`) cut imbalance to **`1.237`** (`1.512` on `medium`).
15. **What did Weight-Sensitivity Analysis reveal (Section 5.4)?**
    - Under upward `conservative` shifts, Pareto trade-offs widen (`37.5% -> 50.0%` on `src=20992`) and top remediation rankings stay nearly identical (**Jaccard Top-5 = `1.00`, Spearman $\rho = 0.997\text{–}1.000$**).
    - Under `aggressive` or `flat` weighting, short high-privilege paths become cheap enough to dominate nested `MemberOf` chains, shifting Top-1 remediation (`J5 = 0.25–0.33`). We report this dependency openly as a domain-model sensitivity boundary.

---

## 3. Member-Specific Spotlight Checklist

- **Usman Ali (`241491`, Lead):** Be ready to walk through CSR arrays (`row_ptr_`, `col_idx_`, `edge_severity_`), `remove_edge()` CSR slicing, persistent `#pragma omp parallel` BSP loop, `16,384` padded spinlocks, and why serial PQ vs BSP speculative churn differs.
- **Mehrab Javed (`241483`):** Be ready to walk through AD tiering (Tier 0/1/2), BloodHound CE `Aces` direction (`PrincipalSID -> object`), `ad_generator.py` planted misconfigs, `Range`/`Hash`/`Locality` LDG partitioning (`86.9 ms` scatter vs `5.18 MB` saved), and `MPI_Alltoallv` + backward trace-back.
- **Zainab Masaud (`241501`):** Be ready to walk through counterfactual remediation priority (`exposure / cost`), Static vs Dynamic MPI master-worker imbalance (`1.649 -> 1.237`), memory accounting (`max_rank` vs `sum_ranks` `VmHWM`), Spearman/Jaccard sensitivity metrics, and the `CP1–CP7` table.

---

## 4. Design Alternatives Discussed in Viva (Why X Instead of Y)

| Decision | Alternative Considered | Why Our Choice Won |
|---|---|---|
| CSR graph format | Adjacency list of `std::vector` / OOP pointers | Contiguous memory, sequential prefetching during BFS expansion, trivial MPI array `Scatterv`. |
| BSP OpenMP (`schedule(dynamic, 64)`) | Async tasking / shared global PQ lock | Eliminates PQ contention & heavy task allocation; chunk 64 absorbs AD group degree skew. |
| Striped `alignas(64)` spinlocks | Lock-free CAS lists / 1 mutex per vertex | Lock-free multi-label dominance pruning suffers ABA/reallocation races; striped spinlocks cost fixed 1 MiB. |
| 1D vertex partitioning + `Alltoallv` | Full graph replication + frontier split | Replication wastes $P\times$ RAM on large graphs; partitioning cuts worker RSS to `<45 MB`/rank. |
| LDG (`Locality`) vs `METIS` | Full external METIS/ParMETIS dependency | Zero external C library deps; cuts cross edges by 17.5% (`74.9% -> 61.8%`) in <90 ms. |
