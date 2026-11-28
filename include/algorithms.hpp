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
