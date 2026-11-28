#pragma once
// ============================================================================
// SOPF — Algorithm Interfaces
// ============================================================================

#include "graph.hpp"
#include "types.hpp"
#include <vector>

namespace sopf {

// ── Single-objective baselines ──────────────────────────────────────────────

/// BFS shortest path (hop-count only).  Returns empty path if unreachable.
AttackPath bfs_shortest_path(const CSRGraph& graph, NodeId source, NodeId target);

/// Dijkstra severity-weighted shortest path (minimum cumulative severity).
AttackPath dijkstra_min_severity(const CSRGraph& graph, NodeId source, NodeId target);

// ── Multi-objective Pareto search ───────────────────────────────────────────

/// Serial multi-objective label-setting algorithm.
/// Finds the complete Pareto front of (hops, severity) non-dominated paths.
ParetoFront serial_pareto_search(const CSRGraph& graph, NodeId source, NodeId target);

// ── OpenMP parallel Pareto search (Phase 2) ─────────────────────────────────

#ifdef SOPF_OPENMP_ENABLED

/// OpenMP bulk-synchronous parallel Pareto search.
/// Processes one hop-level per BSP super-step; frontier expansion is
/// parallelized across threads with per-vertex spinlocks for label merging.
ParetoFront omp_pareto_search(const CSRGraph& graph, NodeId source, NodeId target,
                              int num_threads = 0);

/// Same as above, but also returns detailed parallel-performance counters.
ParetoFront omp_pareto_search_with_stats(const CSRGraph& graph,
                                          NodeId source, NodeId target,
                                          int num_threads,
                                          double& expand_ms_out,
                                          double& merge_ms_out,
                                          size_t& labels_processed_out,
                                          size_t& labels_pruned_out,
                                          size_t& frontier_levels_out,
                                          size_t& max_frontier_out);

#endif  // SOPF_OPENMP_ENABLED

// ── Remediation ranking ─────────────────────────────────────────────────────

/// Rank candidate edge removals by exposure eliminated per unit cost.
/// Uses the Pareto front to identify which edges appear in the most
/// low-risk paths — these are the highest-priority detection gaps.
std::vector<Remediation> remediation_rank(
    const CSRGraph& graph,
    const ParetoFront& front,
    NodeId source,
    NodeId target,
    int max_candidates = 20);

// ── Path utilities ──────────────────────────────────────────────────────────

/// Reconstruct a path from parent pointers stored in label sets.
AttackPath reconstruct_path(
    const CSRGraph& graph,
    const std::vector<std::vector<Label>>& label_sets,
    NodeId target,
    uint32_t label_idx);

/// Annotate a path with detection coverage and ATT&CK techniques.
void annotate_path(const CSRGraph& graph, AttackPath& path);

/// Check whether a Pareto front is valid (no dominated solutions).
bool validate_pareto_front(const ParetoFront& front);

}  // namespace sopf
