// ============================================================================
// SOPF — OpenMP Parallel Multi-Objective Pareto Search & Remediation (v3)
//
// Algorithm: Bulk-Synchronous Parallel (BSP) Label-Setting + Parallel
//            Counterfactual Remediation Evaluation
//
// Key improvements in v3:
//   1. Fixes num_threads <= 0 handling (resolves omp_get_max_threads safely).
//   2. Persistent single `#pragma omp parallel` region across all BSP levels —
//      reuses thread-local buffers across levels instead of respawning teams.
//   3. Cache-line padded striped spinlocks (alignas(64)) — prevents cache-line
//      false sharing between threads locking neighboring vertices.
//   4. Lock-protected source validity read — eliminates data races on
//      self-loops (u == v) or hash-stripe collisions; clean under TSan.
//   5. Parallel prefix-sum scatter into next frontier — eliminates single-
//      threaded insertion bottleneck.
//   6. OpenMP counterfactual remediation evaluation (`evaluate_remediations_omp`)
//      per Scope Pack Section 4.2.
//
// References:
//   [2] Mandow & Sanders, "Parallel Label-Setting MO Shortest Path," 2013.
//   [3] Scope Pack Sections 3.3, 3.4, and 4.2.
// ============================================================================

#include "algorithms.hpp"
#include "timer.hpp"

#ifdef SOPF_OPENMP_ENABLED

#include <omp.h>
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <vector>

namespace sopf {

// ── Cache-line-padded spinlock (eliminates false sharing) ───────────────────

struct alignas(64) PaddedSpinlock {
    std::atomic_flag flag_ = ATOMIC_FLAG_INIT;

    void lock() noexcept {
        while (flag_.test_and_set(std::memory_order_acquire)) {
#if defined(__x86_64__) || defined(_M_X64) || defined(__i386__)
            __builtin_ia32_pause();
#endif
        }
    }

    void unlock() noexcept {
        flag_.clear(std::memory_order_release);
    }
};

static constexpr size_t LOCK_STRIPE_COUNT = 16384;  // 16384 * 64B = 1 MiB
static constexpr size_t LOCK_STRIPE_MASK  = LOCK_STRIPE_COUNT - 1;

// ── Frontier entry with precomputed parent index ────────────────────────────

struct FrontierEntry {
    Label    label;
    uint32_t parent_idx;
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
    const int requested_threads = (num_threads > 0) ? num_threads : omp_get_max_threads();

    std::vector<std::vector<Label>> label_sets(N);
    std::vector<PaddedSpinlock> locks(LOCK_STRIPE_COUNT);

    // Initialize source
    Label src_label;
    src_label.hops             = 0;
    src_label.severity         = 0;
    src_label.node             = source;
    src_label.parent_node      = INVALID_NODE;
    src_label.parent_label_idx = INF_COST;

    label_sets[source].push_back(src_label);

    std::vector<FrontierEntry> frontier;
    frontier.push_back({src_label, 0});
    std::vector<FrontierEntry> next_frontier;

    OmpParetoStats stats;
    int actual_threads = requested_threads;

    std::vector<size_t> t_offsets;
    std::vector<size_t> t_proc_vec;
    std::vector<size_t> t_pruned_vec;
    std::vector<size_t> t_cand_vec;

    using Clock = std::chrono::high_resolution_clock;
    Clock::time_point level_start;
    Clock::time_point merge_start;

    // ── Single persistent parallel team across all BSP hop levels ──────────
    #pragma omp parallel num_threads(requested_threads)
    {
        const int tid      = omp_get_thread_num();
        const int nthreads = omp_get_num_threads();

        #pragma omp single
        {
            actual_threads = nthreads;
            stats.num_threads_used = nthreads;
            t_offsets.assign(static_cast<size_t>(nthreads) + 1, 0);
            t_proc_vec.assign(static_cast<size_t>(nthreads), 0);
            t_pruned_vec.assign(static_cast<size_t>(nthreads), 0);
            t_cand_vec.assign(static_cast<size_t>(nthreads), 0);
        }  // implicit barrier

        // Thread-local scratch buffer reused across all BSP levels
        std::vector<FrontierEntry> local_buf;
        local_buf.reserve(1024);

        while (!frontier.empty()) {
            const size_t fsize = frontier.size();

            #pragma omp single
            {
                stats.frontier_levels++;
                if (fsize > stats.max_frontier_size)
                    stats.max_frontier_size = fsize;
                level_start = Clock::now();
            }  // implicit barrier

            local_buf.clear();
            size_t local_proc   = 0;
            size_t local_pruned = 0;
            size_t local_cand   = 0;

            #pragma omp for schedule(dynamic, 64)
            for (size_t fi = 0; fi < fsize; ++fi) {
                const FrontierEntry& fe = frontier[fi];
                const Label& current    = fe.label;
                const NodeId u          = current.node;
                const uint32_t pidx     = fe.parent_idx;
                local_proc++;

                // Lock u's stripe briefly so self-loops / hash collisions cannot race
                bool still_valid = false;
                {
                    PaddedSpinlock& lu = locks[u & LOCK_STRIPE_MASK];
                    lu.lock();
                    const auto& ls_u = label_sets[u];
                    if (pidx < ls_u.size() &&
                        ls_u[pidx].hops == current.hops &&
                        ls_u[pidx].severity == current.severity) {
                        still_valid = true;
                    } else {
                        for (size_t k = 0; k < ls_u.size(); ++k) {
                            if (ls_u[k].hops == current.hops &&
                                ls_u[k].severity == current.severity) {
                                still_valid = true;
                                break;
                            }
                        }
                    }
                    lu.unlock();
                }

                if (!still_valid) {
                    local_pruned++;
                    continue;
                }

                const uint32_t out_b = graph.out_begin(u);
                const uint32_t out_e = graph.out_end(u);

                for (uint32_t i = out_b; i < out_e; ++i) {
                    const NodeId  v        = graph.col(i);
                    const uint8_t edge_sev = graph.edge_severity(i);

                    Label candidate;
                    candidate.hops             = current.hops + 1;
                    candidate.severity         = current.severity + edge_sev;
                    candidate.node             = v;
                    candidate.parent_node      = u;
                    candidate.parent_label_idx = pidx;

                    local_cand++;

                    PaddedSpinlock& lv = locks[v & LOCK_STRIPE_MASK];
                    lv.lock();

                    auto& ls = label_sets[v];
                    bool is_dominated = false;
                    for (const auto& existing : ls) {
                        if (existing.dominates(candidate)) {
                            is_dominated = true;
                            break;
                        }
                    }

                    if (!is_dominated) {
                        ls.erase(
                            std::remove_if(ls.begin(), ls.end(),
                                [&candidate](const Label& l) {
                                    return candidate.dominates(l);
                                }),
                            ls.end()
                        );
                        const uint32_t new_idx = static_cast<uint32_t>(ls.size());
                        ls.push_back(candidate);
                        lv.unlock();

                        local_buf.push_back({candidate, new_idx});
                    } else {
                        lv.unlock();
                    }
                }
            }  // implicit barrier after `omp for`

            t_offsets[static_cast<size_t>(tid) + 1] = local_buf.size();
            t_proc_vec[static_cast<size_t>(tid)]   += local_proc;
            t_pruned_vec[static_cast<size_t>(tid)] += local_pruned;
            t_cand_vec[static_cast<size_t>(tid)]   += local_cand;

            #pragma omp barrier

            #pragma omp single
            {
                auto now = Clock::now();
                stats.total_expand_ms +=
                    std::chrono::duration<double, std::milli>(now - level_start).count();
                merge_start = now;

                t_offsets[0] = 0;
                for (int t = 0; t < actual_threads; ++t) {
                    t_offsets[static_cast<size_t>(t) + 1] +=
                        t_offsets[static_cast<size_t>(t)];
                }
                next_frontier.resize(t_offsets[static_cast<size_t>(actual_threads)]);
            }  // implicit barrier

            if (!local_buf.empty()) {
                std::copy(local_buf.begin(), local_buf.end(),
                          next_frontier.begin() +
                              static_cast<std::ptrdiff_t>(t_offsets[static_cast<size_t>(tid)]));
            }

            #pragma omp barrier

            #pragma omp single
            {
                frontier.swap(next_frontier);
                next_frontier.clear();
                auto now = Clock::now();
                stats.total_merge_ms +=
                    std::chrono::duration<double, std::milli>(now - merge_start).count();
            }  // implicit barrier
        }
    }  // end persistent parallel region

    for (int t = 0; t < actual_threads; ++t) {
        stats.total_labels_processed += t_proc_vec[static_cast<size_t>(t)];
        stats.total_labels_pruned    += t_pruned_vec[static_cast<size_t>(t)];
        stats.total_candidates       += t_cand_vec[static_cast<size_t>(t)];
    }

    // ── Extract Pareto front at target ──────────────────────────────────────
    const auto& target_labels = label_sets[target];
    if (target_labels.empty()) {
        if (stats_out) *stats_out = stats;
        return front;
    }

    for (size_t li = 0; li < target_labels.size(); ++li) {
        AttackPath path = reconstruct_path(graph, label_sets, target,
                                           static_cast<uint32_t>(li));
        if (!path.nodes.empty()) {
            annotate_path(graph, path);
            front.paths.push_back(path);
        }
    }

    // Sort deterministically by (hops, severity, nodes)
    std::sort(front.paths.begin(), front.paths.end(),
              [](const AttackPath& a, const AttackPath& b) {
                  if (a.total_hops != b.total_hops)
                      return a.total_hops < b.total_hops;
                  if (a.total_severity != b.total_severity)
                      return a.total_severity < b.total_severity;
                  return a.nodes < b.nodes;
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
    expand_ms_out        = stats.total_expand_ms;
    merge_ms_out         = stats.total_merge_ms;
    labels_processed_out = stats.total_labels_processed;
    labels_pruned_out    = stats.total_labels_pruned;
    frontier_levels_out  = stats.frontier_levels;
    max_frontier_out     = stats.max_frontier_size;
    return front;
}

// ── Embarrassingly Parallel Counterfactual Remediation Evaluation ───────────

std::vector<Remediation> evaluate_remediations_omp(
    const CSRGraph& graph,
    const ParetoFront& front,
    NodeId source,
    NodeId target,
    int max_candidates,
    int num_threads)
{
    if (front.empty()) return {};

    auto unique_edges = collect_remediation_candidates(front);
    const AttackPath base_bfs  = bfs_shortest_path(graph, source, target);
    const AttackPath base_dijk = dijkstra_min_severity(graph, source, target);
    const uint32_t base_hops   = base_bfs.nodes.empty()  ? 0 : base_bfs.total_hops;
    const uint32_t base_sev    = base_dijk.nodes.empty() ? 0 : base_dijk.total_severity;

    const int effective_threads = (num_threads > 0) ? num_threads : omp_get_max_threads();
    std::vector<Remediation> results(unique_edges.size());

    #pragma omp parallel for schedule(dynamic, 1) num_threads(effective_threads)
    for (size_t idx = 0; idx < unique_edges.size(); ++idx) {
        results[idx] = evaluate_single_remediation(
            graph, unique_edges[idx], source, target, base_hops, base_sev);
    }

    sort_and_truncate_remediations(results, max_candidates);
    return results;
}

}  // namespace sopf

#endif  // SOPF_OPENMP_ENABLED
