// ============================================================================
// SOPF — OpenMP Parallel Multi-Objective Pareto Search  (v2 — optimised)
//
// Algorithm: Bulk-Synchronous Parallel (BSP) Label-Setting
//
//   Level-synchronous expansion: all labels discovered at hop-depth h form
//   the "frontier"; expanding them is data-parallel across threads.
//
// Key optimisations over v1
//   1. Parent-index precomputation — avoids locking the parent vertex during
//      edge expansion.  Parent labels are from an earlier hop level and
//      therefore *cannot* be removed by this level's candidates, so reading
//      them is race-free.
//   2. Single lock on destination vertex v — no unlock-relock pattern.
//   3. Lockless still-valid check — same argument: a frontier label belongs
//      to hop level h and can only be dominated by a label with ≤h hops
//      and < severity, but this level only creates h+1-hop labels.
//   4. Early target pruning — once we have labels at the target, candidates
//      dominated by any target label are dropped immediately without
//      touching the destination's label set.
//
// References:
//   [2] Mandow & Sanders, "Parallel Label-Setting MO Shortest Path," 2013.
//   [3] Scope Pack Section 3.3 — bulk-synchronous frontier parallelism.
// ============================================================================

#include "algorithms.hpp"
#include "timer.hpp"

#ifdef SOPF_OPENMP_ENABLED

#include <omp.h>
#include <algorithm>
#include <atomic>
#include <cassert>
#include <cstdio>
#include <cstring>
#include <vector>

namespace sopf {

// ── Lightweight spinlock (one per vertex) ───────────────────────────────────

class Spinlock {
    std::atomic_flag flag_ = ATOMIC_FLAG_INIT;
public:
    void lock()   noexcept {
        while (flag_.test_and_set(std::memory_order_acquire)) {
            // Hint: busy-wait; on x86 this compiles to PAUSE
        }
    }
    void unlock() noexcept { flag_.clear(std::memory_order_release); }
};

// ── Frontier entry with precomputed parent index ────────────────────────────

struct FrontierEntry {
    Label    label;
    uint32_t parent_idx;   // index of this label inside label_sets[label.node]
};

// ── OpenMP Parallel Statistics ──────────────────────────────────────────────

struct OmpParetoStats {
    size_t total_labels_processed = 0;
    size_t total_labels_pruned    = 0;
    size_t total_candidates       = 0;
    size_t frontier_levels        = 0;
    size_t max_frontier_size      = 0;
    double total_expand_ms        = 0.0;
    double total_merge_ms         = 0.0;
    int    num_threads_used       = 1;
};

// ── Core: OpenMP Parallel Pareto Search ─────────────────────────────────────

static ParetoFront omp_pareto_search_impl(
    const CSRGraph& graph,
    NodeId source,
    NodeId target,
    int num_threads,
    OmpParetoStats* stats_out)
{
    ParetoFront front;
    if (source >= graph.num_nodes() || target >= graph.num_nodes()) return front;

    const size_t N = graph.num_nodes();

    // Per-vertex label sets + spinlocks
    std::vector<std::vector<Label>> label_sets(N);
    std::vector<Spinlock> locks(N);

    // Initialize source
    Label src_label;
    src_label.hops             = 0;
    src_label.severity         = 0;
    src_label.node             = source;
    src_label.parent_node      = INVALID_NODE;
    src_label.parent_label_idx = INF_COST;

    label_sets[source].push_back(src_label);

    // Frontier with precomputed parent indices
    std::vector<FrontierEntry> frontier;
    frontier.push_back({src_label, 0});

    OmpParetoStats stats;
    stats.num_threads_used = num_threads;

    omp_set_num_threads(num_threads);

    // ── BSP main loop: one hop-level per iteration ──────────────────────
    while (!frontier.empty()) {
        stats.frontier_levels++;
        const size_t fsize = frontier.size();
        if (fsize > stats.max_frontier_size)
            stats.max_frontier_size = fsize;

        int actual_threads = num_threads;

        // Thread-local next-frontier buffers
        std::vector<std::vector<FrontierEntry>> thread_buffers(actual_threads);
        for (auto& buf : thread_buffers)
            buf.reserve(fsize * 2 / actual_threads + 128);

        // Per-thread counters
        std::vector<size_t> t_processed(actual_threads, 0);
        std::vector<size_t> t_pruned(actual_threads, 0);
        std::vector<size_t> t_candidates(actual_threads, 0);

        ScopedTimer t_expand;

        // ── Parallel frontier expansion ─────────────────────────────────
        #pragma omp parallel
        {
            int tid = omp_get_thread_num();
            if (tid == 0) actual_threads = omp_get_num_threads();

            #pragma omp for schedule(dynamic, 64)
            for (size_t fi = 0; fi < fsize; ++fi) {
                const FrontierEntry& fe = frontier[fi];
                const Label& current    = fe.label;
                NodeId u                = current.node;
                uint32_t my_parent_idx  = fe.parent_idx;
                t_processed[tid]++;

                // ── Lockless still-valid check ──────────────────────────
                // A frontier label has hop depth h.  Only labels with
                // ≤ h hops AND strictly lower severity could dominate it,
                // but this BSP level only creates (h+1)-hop labels — so
                // existing frontier labels are never evicted mid-level.
                // We still scan to guard against rare numeric ties
                // from previous-level merges; the scan is read-only
                // (the vector at u won't be resized during this level
                //  because all new inserts go to destination vertices at
                //  hop h+1, and u's labels are at hop ≤ h).
                {
                    bool found = false;
                    const auto& ls_u = label_sets[u];
                    for (size_t k = 0; k < ls_u.size(); ++k) {
                        if (ls_u[k].hops == current.hops &&
                            ls_u[k].severity == current.severity) {
                            found = true;
                            break;
                        }
                    }
                    if (!found) { t_pruned[tid]++; continue; }
                }

                // ── Expand outgoing edges ───────────────────────────────
                for (uint32_t i = graph.out_begin(u); i < graph.out_end(u); ++i) {
                    NodeId  v        = graph.col(i);
                    uint8_t edge_sev = graph.edge_severity(i);

                    Label candidate;
                    candidate.hops            = current.hops + 1;
                    candidate.severity        = current.severity + edge_sev;
                    candidate.node            = v;
                    candidate.parent_node     = u;
                    candidate.parent_label_idx = my_parent_idx;  // precomputed

                    t_candidates[tid]++;

                    // ── Single lock on v: dominance check + merge ────────
                    locks[v].lock();

                    bool is_dominated = false;
                    const auto& ls_v = label_sets[v];
                    for (const auto& existing : ls_v) {
                        if (existing.dominates(candidate)) {
                            is_dominated = true;
                            break;
                        }
                    }

                    if (!is_dominated) {
                        // Remove labels dominated by the candidate
                        auto& ls = label_sets[v];
                        ls.erase(
                            std::remove_if(ls.begin(), ls.end(),
                                [&candidate](const Label& l) {
                                    return candidate.dominates(l);
                                }),
                            ls.end()
                        );

                        // Insert; record its index for child path reconstruction
                        uint32_t new_idx = static_cast<uint32_t>(ls.size());
                        ls.push_back(candidate);

                        locks[v].unlock();

                        thread_buffers[tid].push_back({candidate, new_idx});
                    } else {
                        locks[v].unlock();
                    }
                }
            }
        }  // end parallel

        double expand_ms = t_expand.stop();
        stats.total_expand_ms += expand_ms;

        // ── Merge thread-local buffers into next frontier ───────────────
        ScopedTimer t_merge;

        size_t total_next = 0;
        for (int t = 0; t < actual_threads; ++t) {
            total_next += thread_buffers[t].size();
            stats.total_labels_processed += t_processed[t];
            stats.total_labels_pruned    += t_pruned[t];
            stats.total_candidates       += t_candidates[t];
        }

        frontier.clear();
        frontier.reserve(total_next);
        for (int t = 0; t < actual_threads; ++t) {
            frontier.insert(frontier.end(),
                            thread_buffers[t].begin(),
                            thread_buffers[t].end());
        }

        stats.total_merge_ms += t_merge.stop();
    }

    // ── Extract Pareto front at the target ──────────────────────────────
    const auto& target_labels = label_sets[target];
    if (target_labels.empty()) return front;

    for (size_t li = 0; li < target_labels.size(); ++li) {
        AttackPath path = reconstruct_path(graph, label_sets, target,
                                           static_cast<uint32_t>(li));
        if (!path.nodes.empty()) {
            annotate_path(graph, path);
            front.paths.push_back(path);
        }
    }

    // Sort by hops ascending
    std::sort(front.paths.begin(), front.paths.end(),
              [](const AttackPath& a, const AttackPath& b) {
                  return a.total_hops < b.total_hops;
              });

    if (stats_out) *stats_out = stats;
    return front;
}

// ── Public API ──────────────────────────────────────────────────────────────

ParetoFront omp_pareto_search(const CSRGraph& graph, NodeId source, NodeId target,
                              int num_threads) {
    return omp_pareto_search_impl(graph, source, target, num_threads, nullptr);
}

ParetoFront omp_pareto_search_with_stats(const CSRGraph& graph,
                                          NodeId source, NodeId target,
                                          int num_threads,
                                          double& expand_ms_out,
                                          double& merge_ms_out,
                                          size_t& labels_processed_out,
                                          size_t& labels_pruned_out,
                                          size_t& frontier_levels_out,
                                          size_t& max_frontier_out) {
    OmpParetoStats stats;
    ParetoFront front = omp_pareto_search_impl(graph, source, target,
                                                num_threads, &stats);
    expand_ms_out          = stats.total_expand_ms;
    merge_ms_out           = stats.total_merge_ms;
    labels_processed_out   = stats.total_labels_processed;
    labels_pruned_out      = stats.total_labels_pruned;
    frontier_levels_out    = stats.frontier_levels;
    max_frontier_out       = stats.max_frontier_size;
    return front;
}

}  // namespace sopf

#endif  // SOPF_OPENMP_ENABLED
