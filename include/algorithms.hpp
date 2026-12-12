#pragma once
// ============================================================================
// SOPF — Algorithm Interfaces
// ============================================================================

#include "graph.hpp"
#include "types.hpp"
#include <atomic>
#include <vector>

#ifdef SOPF_MPI_ENABLED
#include <mpi.h>
#endif

namespace sopf {

// ── Shared Cache-Line-Padded Spinlock ───────────────────────────────────────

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

// ── Graph Partitioning & MPI Metrics (Phase 3) ──────────────────────────────

enum class PartitionStrategy : uint8_t {
    Hash     = 0,  // owner(v) = v % num_ranks (decorrelates sequential ID hubs)
    Range    = 1,  // owner(v) = v * num_ranks / N (contiguous blocks; hub skew)
    Locality = 2   // BFS + degree-aware LDG partitioning (minimizes edge cuts)
};

const char*       partition_strategy_to_string(PartitionStrategy s);
PartitionStrategy string_to_partition_strategy(const std::string& s);

struct MpiParetoStats {
    PartitionStrategy strategy    = PartitionStrategy::Hash;
    int    num_ranks              = 1;
    int    omp_threads_per_rank   = 1;
    size_t global_nodes           = 0;
    size_t global_edges           = 0;
    size_t local_nodes            = 0;
    size_t local_edges            = 0;
    size_t cross_partition_edges  = 0;
    double cross_edge_ratio       = 0.0;
    double degree_load_imbalance  = 1.0;  // max rank edges / avg rank edges
    double label_load_imbalance   = 1.0;  // max rank labels processed / avg rank labels
    size_t total_labels_processed = 0;
    size_t total_labels_pruned    = 0;
    size_t boundary_labels_sent   = 0;
    size_t boundary_bytes_sent    = 0;
    size_t frontier_levels        = 0;
    size_t max_frontier_size      = 0;
    double scatter_ms             = 0.0;
    double compute_ms             = 0.0;
    double comm_ms                = 0.0;
    double reconstruct_ms         = 0.0;
    double total_ms               = 0.0;
};

struct MpiRemediationStats {
    bool   is_dynamic       = false;
    int    num_ranks        = 1;
    size_t total_candidates = 0;
    double load_imbalance   = 1.0;  // max rank eval time / avg rank eval time
    double max_rank_ms      = 0.0;
    double avg_rank_ms      = 0.0;
    double comm_ms          = 0.0;
    double total_ms         = 0.0;
};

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

/// OpenMP parallel counterfactual remediation evaluation (Scope Pack Sec. 4.2).
/// Evaluates candidate single-edge removals across OpenMP threads.
std::vector<Remediation> evaluate_remediations_omp(
    const CSRGraph& graph,
    const ParetoFront& front,
    NodeId source,
    NodeId target,
    int max_candidates = 20,
    int num_threads = 0);

#endif  // SOPF_OPENMP_ENABLED

// ── MPI + Hybrid Distributed Pareto Search (Phase 3) ────────────────────────

#ifdef SOPF_MPI_ENABLED

struct LocalCSRPartition {
    NodeId global_nodes = 0;
    EdgeId global_edges = 0;
    int rank            = 0;
    int num_ranks       = 1;
    PartitionStrategy strategy = PartitionStrategy::Hash;

    std::vector<int>      owner_of;          // size = global_nodes
    std::vector<uint32_t> global_to_local;   // size = global_nodes
    std::vector<NodeId>   local_to_global;   // size = local_nodes
    std::vector<uint32_t> local_row_ptr;     // size = local_nodes + 1
    std::vector<NodeId>   local_col_idx;     // global destination IDs
    std::vector<uint8_t>  local_edge_sev;    // severity per local outgoing edge

    size_t cross_partition_edges = 0;
    double degree_load_imbalance = 1.0;
    double scatter_ms            = 0.0;

    size_t local_nodes() const { return local_to_global.size(); }
    size_t local_edges() const { return local_col_idx.size(); }
};

/// Partition `root_graph` (non-null on rank 0) and scatter local CSR partitions
/// across all MPI ranks cleanly via MPI collectives.
LocalCSRPartition mpi_scatter_partition(
    const CSRGraph* root_graph,
    PartitionStrategy strategy = PartitionStrategy::Hash,
    MPI_Comm comm = MPI_COMM_WORLD);

/// Run distributed + hybrid OpenMP Pareto search on a pre-scattered partition.
/// `root_graph` only needs to be non-null on rank 0 for final path annotation.
ParetoFront mpi_pareto_search_local(
    const LocalCSRPartition& part,
    const CSRGraph* root_graph,
    NodeId source,
    NodeId target,
    int omp_threads = 0,
    MPI_Comm comm = MPI_COMM_WORLD,
    MpiParetoStats* stats_out = nullptr);

/// Convenience all-in-one wrapper: scatters `graph` from rank 0 and runs search.
ParetoFront mpi_pareto_search(
    const CSRGraph& graph,
    NodeId source,
    NodeId target,
    PartitionStrategy strategy = PartitionStrategy::Hash,
    int omp_threads = 0,
    MPI_Comm comm = MPI_COMM_WORLD,
    MpiParetoStats* stats_out = nullptr);

/// Distributed counterfactual remediation evaluation across MPI ranks
/// supporting static block split vs dynamic master-worker load balancing.
std::vector<Remediation> evaluate_remediations_mpi(
    const CSRGraph* root_graph,
    const ParetoFront& front,
    NodeId source,
    NodeId target,
    bool dynamic_load_balance = false,
    int max_candidates = 20,
    int omp_threads = 0,
    MPI_Comm comm = MPI_COMM_WORLD,
    MpiRemediationStats* stats_out = nullptr);

#endif  // SOPF_MPI_ENABLED

// ── Remediation ranking ─────────────────────────────────────────────────────

/// Rank candidate edge removals by exposure eliminated per unit cost
/// (fast static heuristic over the Pareto front).
std::vector<Remediation> remediation_rank(
    const CSRGraph& graph,
    const ParetoFront& front,
    NodeId source,
    NodeId target,
    int max_candidates = 20);

/// Serial counterfactual remediation evaluation (Scope Pack Sec. 3.4).
/// Removes each candidate edge appearing in `front` and re-evaluates
/// reachability and minimum severity from `source` to `target`.
std::vector<Remediation> evaluate_remediations_serial(
    const CSRGraph& graph,
    const ParetoFront& front,
    NodeId source,
    NodeId target,
    int max_candidates = 20);

/// Internal shared helpers for deterministic remediation scenario evaluation.
struct RemediationCandidate {
    NodeId   src;
    NodeId   dst;
    EdgeType type;
    double   front_exposure;
};

std::vector<RemediationCandidate> collect_remediation_candidates(const ParetoFront& front);
Remediation evaluate_single_remediation(const CSRGraph& graph,
                                        const RemediationCandidate& cand,
                                        NodeId source, NodeId target,
                                        uint32_t base_hops, uint32_t base_sev);
void sort_and_truncate_remediations(std::vector<Remediation>& results, int max_candidates);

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

/// Independently verify that `path` is a valid walk from `source` to `target`
/// in `graph` whose edge severities sum to `path.total_severity`.
bool validate_path(const CSRGraph& graph, const AttackPath& path,
                   NodeId source, NodeId target);

}  // namespace sopf
