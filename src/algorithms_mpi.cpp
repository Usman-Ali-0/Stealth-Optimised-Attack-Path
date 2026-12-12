// ============================================================================
// SOPF — MPI + Hybrid OpenMP Distributed Multi-Objective Search (Phase 3)
//
// Implements:
//   1. Graph partitioning across MPI ranks (Range, Hash, Locality LDG)
//   2. Distributed CSR scatter (only rank 0 parses/holds full CSR during load)
//   3. Hybrid MPI + OpenMP Bulk-Synchronous Parallel Pareto label-setting
//      with MPI_Alltoall / MPI_Alltoallv boundary label exchange and
//      MPI_Allreduce termination detection
//   4. Distributed backward path reconstruction (trace-back across ranks)
//   5. Distributed counterfactual remediation evaluation (Static vs Dynamic)
//
// References:
//   [2] Mandow & Sanders, "Parallel Label-Setting MO Shortest Path," 2013.
//   [3] Scope Pack Sections 4.3, 4.4, and 5.3.
// ============================================================================

#include "algorithms.hpp"
#include "timer.hpp"

#ifdef SOPF_MPI_ENABLED

#include <mpi.h>

#ifdef SOPF_OPENMP_ENABLED
#include <omp.h>
#endif

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <queue>
#include <vector>

namespace sopf {

static constexpr size_t MPI_LOCK_STRIPE_COUNT = 16384;
static constexpr size_t MPI_LOCK_STRIPE_MASK  = MPI_LOCK_STRIPE_COUNT - 1;

namespace {

struct WireLabel {
    uint32_t hops;
    uint32_t severity;
    NodeId   node;
    NodeId   parent_node;
    uint32_t parent_local_idx;
};
static_assert(sizeof(WireLabel) == 20, "WireLabel must stay tightly packed (20 bytes)");

struct MPILabel {
    uint32_t hops     = 0;
    uint32_t severity = 0;
    NodeId   node     = INVALID_NODE;
    NodeId   parent_node      = INVALID_NODE;
    uint32_t parent_label_idx = INF_COST;

    bool dominates(const MPILabel& other) const noexcept {
        return (hops <= other.hops && severity <= other.severity) &&
               (hops <  other.hops || severity <  other.severity);
    }
};

struct LocalFrontierEntry {
    MPILabel label;
    uint32_t local_idx;
};

struct TraceCursor {
    uint32_t hops;
    uint32_t severity;
    NodeId   cur_node;
    uint32_t cur_idx;
};

struct TraceReply {
    uint32_t path_id;
    NodeId   next_parent;
    uint32_t next_idx;
};

struct WireRemediation {
    NodeId  edge_src;
    NodeId  edge_dst;
    uint8_t edge_type;
    uint8_t pad[3];
    double  exposure_eliminated;
    double  cost;
    double  priority_score;
};

static void compute_partition_assignment(
    const CSRGraph& graph,
    int num_ranks,
    PartitionStrategy strategy,
    std::vector<int>& owner_of)
{
    const size_t N = graph.num_nodes();
    const size_t E = graph.num_edges();
    owner_of.assign(N, 0);
    if (N == 0 || num_ranks <= 1) return;

    if (strategy == PartitionStrategy::Range) {
        for (size_t v = 0; v < N; ++v) {
            owner_of[v] = static_cast<int>((static_cast<uint64_t>(v) * num_ranks) / N);
        }
        return;
    }

    if (strategy == PartitionStrategy::Hash) {
        for (size_t v = 0; v < N; ++v) {
            owner_of[v] = static_cast<int>(v % static_cast<size_t>(num_ranks));
        }
        return;
    }

    // PartitionStrategy::Locality — BFS visit ordering + Linear Deterministic Greedy (LDG)
    // Build lightweight undirected neighbor list so hubs and members co-locate cleanly
    std::vector<uint32_t> in_deg(N, 0);
    for (size_t i = 0; i < E; ++i) {
        in_deg[graph.col(static_cast<uint32_t>(i))]++;
    }
    std::vector<uint32_t> in_ptr(N + 1, 0);
    for (size_t v = 0; v < N; ++v) in_ptr[v + 1] = in_ptr[v] + in_deg[v];
    std::vector<NodeId> in_adj(E);
    std::vector<uint32_t> in_off(N, 0);
    for (NodeId u = 0; u < N; ++u) {
        for (uint32_t i = graph.out_begin(u); i < graph.out_end(u); ++i) {
            NodeId v = graph.col(i);
            in_adj[in_ptr[v] + in_off[v]++] = u;
        }
    }

    // BFS ordering seeded from root nodes
    std::vector<uint8_t> visited(N, 0);
    std::vector<NodeId> bfs_order;
    bfs_order.reserve(N);
    std::queue<NodeId> q;
    for (NodeId seed = 0; seed < N; ++seed) {
        if (visited[seed]) continue;
        visited[seed] = 1;
        q.push(seed);
        while (!q.empty()) {
            NodeId u = q.front();
            q.pop();
            bfs_order.push_back(u);
            for (uint32_t i = graph.out_begin(u); i < graph.out_end(u); ++i) {
                NodeId v = graph.col(i);
                if (!visited[v]) { visited[v] = 1; q.push(v); }
            }
            for (uint32_t i = in_ptr[u]; i < in_ptr[u + 1]; ++i) {
                NodeId v = in_adj[i];
                if (!visited[v]) { visited[v] = 1; q.push(v); }
            }
        }
    }

    // Greedy assignment balancing out-degree load while maximizing local edge affinity
    std::vector<int> assigned(N, -1);
    std::vector<double> rank_edges(static_cast<size_t>(num_ranks), 0.0);
    const double avg_edges = std::max(1.0, static_cast<double>(E) / num_ranks);
    const double cap = avg_edges * 1.05 + 16.0;
    std::vector<int> neighbor_hits(static_cast<size_t>(num_ranks), 0);

    for (NodeId u : bfs_order) {
        std::fill(neighbor_hits.begin(), neighbor_hits.end(), 0);
        for (uint32_t i = graph.out_begin(u); i < graph.out_end(u); ++i) {
            int own = assigned[graph.col(i)];
            if (own >= 0) neighbor_hits[static_cast<size_t>(own)]++;
        }
        for (uint32_t i = in_ptr[u]; i < in_ptr[u + 1]; ++i) {
            int own = assigned[in_adj[i]];
            if (own >= 0) neighbor_hits[static_cast<size_t>(own)]++;
        }

        int best_r = 0;
        double best_score = -1e18;
        for (int r = 0; r < num_ranks; ++r) {
            double load = rank_edges[static_cast<size_t>(r)];
            double penalty = std::max(0.0, 1.0 - load / cap);
            double score = (1.0 + static_cast<double>(neighbor_hits[static_cast<size_t>(r)])) * penalty
                           - 0.05 * (load / avg_edges);
            if (score > best_score) {
                best_score = score;
                best_r = r;
            }
        }
        assigned[u] = best_r;
        rank_edges[static_cast<size_t>(best_r)] += static_cast<double>(graph.out_degree(u)) + 0.01;
    }

    owner_of = std::move(assigned);
}

static void broadcast_pareto_front(ParetoFront& front, int root, MPI_Comm comm) {
    int rank = 0;
    MPI_Comm_rank(comm, &rank);

    uint32_t npaths = (rank == root) ? static_cast<uint32_t>(front.paths.size()) : 0;
    MPI_Bcast(&npaths, 1, MPI_UINT32_T, root, comm);
    if (npaths == 0) {
        if (rank != root) front.paths.clear();
        return;
    }

    std::vector<uint8_t> buf;
    auto push_u32 = [&](uint32_t v) {
        uint8_t bytes[4];
        std::memcpy(bytes, &v, 4);
        buf.insert(buf.end(), bytes, bytes + 4);
    };

    if (rank == root) {
        for (const auto& p : front.paths) {
            push_u32(p.total_hops);
            push_u32(p.total_severity);
            push_u32(p.total_detection_coverage);
            push_u32(static_cast<uint32_t>(p.nodes.size()));
            for (NodeId nid : p.nodes) push_u32(nid);
            for (EdgeType et : p.edge_types) buf.push_back(static_cast<uint8_t>(et));
        }
    }

    uint32_t buf_size = static_cast<uint32_t>(buf.size());
    MPI_Bcast(&buf_size, 1, MPI_UINT32_T, root, comm);
    if (rank != root) buf.resize(buf_size);
    if (buf_size > 0) MPI_Bcast(buf.data(), static_cast<int>(buf_size), MPI_BYTE, root, comm);

    if (rank != root) {
        front.paths.resize(npaths);
        size_t pos = 0;
        auto read_u32 = [&]() {
            uint32_t v = 0;
            std::memcpy(&v, buf.data() + pos, 4);
            pos += 4;
            return v;
        };
        for (uint32_t i = 0; i < npaths; ++i) {
            AttackPath& p = front.paths[i];
            p.total_hops = read_u32();
            p.total_severity = read_u32();
            p.total_detection_coverage = read_u32();
            uint32_t nn = read_u32();
            p.nodes.resize(nn);
            for (uint32_t k = 0; k < nn; ++k) p.nodes[k] = read_u32();
            p.edge_types.resize(p.total_hops);
            p.attack_techniques.resize(p.total_hops);
            for (uint32_t k = 0; k < p.total_hops; ++k) {
                p.edge_types[k] = static_cast<EdgeType>(buf[pos++]);
                p.attack_techniques[k] = get_attack_technique_id(p.edge_types[k]);
            }
            p.compute_risk_score();
        }
    }
}

static void broadcast_csr_for_remediation(const CSRGraph* root_graph,
                                          CSRGraph& local_copy,
                                          MPI_Comm comm) {
    int rank = 0;
    MPI_Comm_rank(comm, &rank);

    uint64_t dims[2] = {0, 0};
    if (rank == 0 && root_graph) {
        dims[0] = root_graph->num_nodes();
        dims[1] = root_graph->num_edges();
    }
    MPI_Bcast(dims, 2, MPI_UINT64_T, 0, comm);

    const size_t N = static_cast<size_t>(dims[0]);
    const size_t E = static_cast<size_t>(dims[1]);
    if (rank == 0 && root_graph) {
        // Rank 0 uses root_graph directly when evaluating; still participate in Bcast
        std::vector<uint32_t> rp(root_graph->row_ptr_data(), root_graph->row_ptr_data() + N + 1);
        std::vector<NodeId> ci(root_graph->col_idx_data(), root_graph->col_idx_data() + E);
        std::vector<uint8_t> et(E);
        for (size_t i = 0; i < E; ++i) {
            et[i] = static_cast<uint8_t>(root_graph->edge_type(static_cast<uint32_t>(i)));
        }
        std::vector<uint8_t> sv(root_graph->severity_data(), root_graph->severity_data() + E);
        std::vector<uint8_t> cv(root_graph->coverage_data(), root_graph->coverage_data() + E);

        MPI_Bcast(rp.data(), static_cast<int>(N + 1), MPI_UINT32_T, 0, comm);
        if (E > 0) {
            MPI_Bcast(ci.data(), static_cast<int>(E), MPI_UINT32_T, 0, comm);
            MPI_Bcast(et.data(), static_cast<int>(E), MPI_BYTE, 0, comm);
            MPI_Bcast(sv.data(), static_cast<int>(E), MPI_BYTE, 0, comm);
            MPI_Bcast(cv.data(), static_cast<int>(E), MPI_BYTE, 0, comm);
        }
    } else {
        std::vector<uint32_t> rp(N + 1, 0);
        std::vector<NodeId> ci(E);
        std::vector<uint8_t> et_u8(E);
        std::vector<uint8_t> sv(E);
        std::vector<uint8_t> cv(E);

        MPI_Bcast(rp.data(), static_cast<int>(N + 1), MPI_UINT32_T, 0, comm);
        if (E > 0) {
            MPI_Bcast(ci.data(), static_cast<int>(E), MPI_UINT32_T, 0, comm);
            MPI_Bcast(et_u8.data(), static_cast<int>(E), MPI_BYTE, 0, comm);
            MPI_Bcast(sv.data(), static_cast<int>(E), MPI_BYTE, 0, comm);
            MPI_Bcast(cv.data(), static_cast<int>(E), MPI_BYTE, 0, comm);
        }
        std::vector<EdgeType> et(E);
        for (size_t i = 0; i < E; ++i) et[i] = static_cast<EdgeType>(et_u8[i]);
        local_copy.build_from_raw(N, std::move(rp), std::move(ci),
                                  std::move(et), std::move(sv), std::move(cv));
    }
}

}  // namespace

// ── 1. Partition & Scatter CSR Graph ────────────────────────────────────────

LocalCSRPartition mpi_scatter_partition(
    const CSRGraph* root_graph,
    PartitionStrategy strategy,
    MPI_Comm comm)
{
    ScopedTimer t_scatter;

    int rank = 0, num_ranks = 1;
    MPI_Comm_rank(comm, &rank);
    MPI_Comm_size(comm, &num_ranks);

    LocalCSRPartition part;
    part.rank      = rank;
    part.num_ranks = num_ranks;
    part.strategy  = strategy;

    uint64_t meta[3] = {0, 0, 0};  // N, E, cross_edges
    double degree_imbalance = 1.0;

    std::vector<int> owner_of;
    std::vector<uint32_t> global_to_local;

    // Rank 0 scatter staging buffers
    std::vector<int> node_counts(static_cast<size_t>(num_ranks), 0);
    std::vector<int> node_displs(static_cast<size_t>(num_ranks), 0);
    std::vector<int> edge_counts(static_cast<size_t>(num_ranks), 0);
    std::vector<int> edge_displs(static_cast<size_t>(num_ranks), 0);

    std::vector<NodeId>   send_l2g;
    std::vector<uint32_t> send_row_deg;
    std::vector<NodeId>   send_col_idx;
    std::vector<uint8_t>  send_edge_sev;

    if (rank == 0 && root_graph) {
        const size_t N = root_graph->num_nodes();
        const size_t E = root_graph->num_edges();
        meta[0] = N;
        meta[1] = E;

        compute_partition_assignment(*root_graph, num_ranks, strategy, owner_of);
        global_to_local.assign(N, 0);

        std::vector<std::vector<NodeId>> rank_nodes(static_cast<size_t>(num_ranks));
        for (size_t v = 0; v < N; ++v) {
            int r = owner_of[v];
            global_to_local[v] = static_cast<uint32_t>(rank_nodes[static_cast<size_t>(r)].size());
            rank_nodes[static_cast<size_t>(r)].push_back(static_cast<NodeId>(v));
        }

        size_t cross_edges = 0;
        size_t max_rank_edges = 0;
        for (int r = 0; r < num_ranks; ++r) {
            const auto& rn = rank_nodes[static_cast<size_t>(r)];
            node_counts[static_cast<size_t>(r)] = static_cast<int>(rn.size());
            node_displs[static_cast<size_t>(r)] = (r == 0) ? 0
                : node_displs[static_cast<size_t>(r - 1)] + node_counts[static_cast<size_t>(r - 1)];

            size_t r_edges = 0;
            for (NodeId u : rn) {
                r_edges += root_graph->out_degree(u);
                for (uint32_t ei = root_graph->out_begin(u); ei < root_graph->out_end(u); ++ei) {
                    if (owner_of[root_graph->col(ei)] != r) cross_edges++;
                }
            }
            if (r_edges > max_rank_edges) max_rank_edges = r_edges;
            edge_counts[static_cast<size_t>(r)] = static_cast<int>(r_edges);
            edge_displs[static_cast<size_t>(r)] = (r == 0) ? 0
                : edge_displs[static_cast<size_t>(r - 1)] + edge_counts[static_cast<size_t>(r - 1)];
        }
        meta[2] = cross_edges;
        double avg_rank_edges = (E > 0) ? (static_cast<double>(E) / num_ranks) : 1.0;
        degree_imbalance = (E > 0) ? (static_cast<double>(max_rank_edges) / avg_rank_edges) : 1.0;

        send_l2g.reserve(N);
        send_row_deg.reserve(N);
        send_col_idx.reserve(E);
        send_edge_sev.reserve(E);
        for (int r = 0; r < num_ranks; ++r) {
            for (NodeId u : rank_nodes[static_cast<size_t>(r)]) {
                send_l2g.push_back(u);
                send_row_deg.push_back(root_graph->out_degree(u));
                for (uint32_t ei = root_graph->out_begin(u); ei < root_graph->out_end(u); ++ei) {
                    send_col_idx.push_back(root_graph->col(ei));
                    send_edge_sev.push_back(root_graph->edge_severity(ei));
                }
            }
        }
    }

    MPI_Bcast(meta, 3, MPI_UINT64_T, 0, comm);
    MPI_Bcast(&degree_imbalance, 1, MPI_DOUBLE, 0, comm);

    part.global_nodes          = static_cast<NodeId>(meta[0]);
    part.global_edges          = static_cast<EdgeId>(meta[1]);
    part.cross_partition_edges = static_cast<size_t>(meta[2]);
    part.degree_load_imbalance = degree_imbalance;

    if (part.global_nodes == 0) {
        part.local_row_ptr.assign(1, 0);
        part.scatter_ms = t_scatter.stop();
        return part;
    }

    if (rank != 0) {
        owner_of.resize(part.global_nodes);
        global_to_local.resize(part.global_nodes);
    }
    MPI_Bcast(owner_of.data(), static_cast<int>(part.global_nodes), MPI_INT, 0, comm);
    MPI_Bcast(global_to_local.data(), static_cast<int>(part.global_nodes), MPI_UINT32_T, 0, comm);

    part.owner_of        = std::move(owner_of);
    part.global_to_local = std::move(global_to_local);

    int local_node_cnt = 0;
    int local_edge_cnt = 0;
    MPI_Scatter(node_counts.data(), 1, MPI_INT, &local_node_cnt, 1, MPI_INT, 0, comm);
    MPI_Scatter(edge_counts.data(), 1, MPI_INT, &local_edge_cnt, 1, MPI_INT, 0, comm);

    part.local_to_global.resize(static_cast<size_t>(local_node_cnt));
    std::vector<uint32_t> local_deg(static_cast<size_t>(local_node_cnt));
    part.local_col_idx.resize(static_cast<size_t>(local_edge_cnt));
    part.local_edge_sev.resize(static_cast<size_t>(local_edge_cnt));

    static uint32_t dummy_u32 = 0;
    static uint8_t  dummy_u8  = 0;

    MPI_Scatterv(send_l2g.empty() ? &dummy_u32 : send_l2g.data(),
                 node_counts.data(), node_displs.data(), MPI_UINT32_T,
                 part.local_to_global.empty() ? &dummy_u32 : part.local_to_global.data(),
                 local_node_cnt, MPI_UINT32_T, 0, comm);

    MPI_Scatterv(send_row_deg.empty() ? &dummy_u32 : send_row_deg.data(),
                 node_counts.data(), node_displs.data(), MPI_UINT32_T,
                 local_deg.empty() ? &dummy_u32 : local_deg.data(),
                 local_node_cnt, MPI_UINT32_T, 0, comm);

    MPI_Scatterv(send_col_idx.empty() ? &dummy_u32 : send_col_idx.data(),
                 edge_counts.data(), edge_displs.data(), MPI_UINT32_T,
                 part.local_col_idx.empty() ? &dummy_u32 : part.local_col_idx.data(),
                 local_edge_cnt, MPI_UINT32_T, 0, comm);

    MPI_Scatterv(send_edge_sev.empty() ? &dummy_u8 : send_edge_sev.data(),
                 edge_counts.data(), edge_displs.data(), MPI_BYTE,
                 part.local_edge_sev.empty() ? &dummy_u8 : part.local_edge_sev.data(),
                 local_edge_cnt, MPI_BYTE, 0, comm);

    part.local_row_ptr.resize(static_cast<size_t>(local_node_cnt) + 1, 0);
    for (int i = 0; i < local_node_cnt; ++i) {
        part.local_row_ptr[static_cast<size_t>(i) + 1] =
            part.local_row_ptr[static_cast<size_t>(i)] + local_deg[static_cast<size_t>(i)];
    }

    part.scatter_ms = t_scatter.stop();
    return part;
}

// ── 2. Hybrid MPI + OpenMP Distributed Pareto Search ────────────────────────

ParetoFront mpi_pareto_search_local(
    const LocalCSRPartition& part,
    const CSRGraph* root_graph,
    NodeId source,
    NodeId target,
    int omp_threads,
    MPI_Comm comm,
    MpiParetoStats* stats_out)
{
    ScopedTimer t_total;
    ParetoFront front;

    int rank = 0, num_ranks = 1;
    MPI_Comm_rank(comm, &rank);
    MPI_Comm_size(comm, &num_ranks);

#ifdef SOPF_OPENMP_ENABLED
    const int effective_omp = (omp_threads > 0) ? omp_threads : omp_get_max_threads();
#else
    (void)omp_threads;
    const int effective_omp = 1;
#endif

    MpiParetoStats stats;
    stats.strategy              = part.strategy;
    stats.num_ranks             = num_ranks;
    stats.omp_threads_per_rank  = effective_omp;
    stats.global_nodes          = part.global_nodes;
    stats.global_edges          = part.global_edges;
    stats.local_nodes           = part.local_nodes();
    stats.local_edges           = part.local_edges();
    stats.cross_partition_edges = part.cross_partition_edges;
    stats.cross_edge_ratio      = (part.global_edges > 0)
        ? static_cast<double>(part.cross_partition_edges) / static_cast<double>(part.global_edges)
        : 0.0;
    stats.degree_load_imbalance = part.degree_load_imbalance;
    stats.scatter_ms            = part.scatter_ms;

    if (source >= part.global_nodes || target >= part.global_nodes) {
        if (stats_out) *stats_out = stats;
        return front;
    }

    const size_t N_local = part.local_nodes();
    std::vector<std::vector<MPILabel>> local_label_sets(N_local);
    std::vector<PaddedSpinlock> locks(MPI_LOCK_STRIPE_COUNT);

    std::vector<LocalFrontierEntry> local_frontier;
    if (part.owner_of[source] == rank) {
        const uint32_t ls_src = part.global_to_local[source];
        MPILabel src_label{0, 0, source, INVALID_NODE, INF_COST};
        local_label_sets[ls_src].push_back(src_label);
        local_frontier.push_back({src_label, 0});
    }

    using Clock = std::chrono::high_resolution_clock;

    std::vector<int> send_counts(static_cast<size_t>(num_ranks), 0);
    std::vector<int> send_displs(static_cast<size_t>(num_ranks), 0);
    std::vector<int> recv_counts(static_cast<size_t>(num_ranks), 0);
    std::vector<int> recv_displs(static_cast<size_t>(num_ranks), 0);

    std::vector<WireLabel> send_buf;
    std::vector<WireLabel> recv_buf;
    std::vector<LocalFrontierEntry> next_local_frontier;

    size_t rank_labels_processed = 0;
    size_t rank_labels_pruned    = 0;
    size_t rank_boundary_sent    = 0;

    // ── BSP Super-step Loop ─────────────────────────────────────────────────
    while (true) {
        auto t_comm0 = Clock::now();
        uint64_t local_fsize  = static_cast<uint64_t>(local_frontier.size());
        uint64_t global_fsize = 0;
        MPI_Allreduce(&local_fsize, &global_fsize, 1, MPI_UINT64_T, MPI_SUM, comm);
        stats.comm_ms += std::chrono::duration<double, std::milli>(Clock::now() - t_comm0).count();

        if (global_fsize == 0) break;

        stats.frontier_levels++;
        if (global_fsize > stats.max_frontier_size) {
            stats.max_frontier_size = static_cast<size_t>(global_fsize);
        }

        auto t_comp0 = Clock::now();

        next_local_frontier.clear();
        std::vector<std::vector<LocalFrontierEntry>> t_next(static_cast<size_t>(effective_omp));
        std::vector<std::vector<std::vector<WireLabel>>> t_remote(
            static_cast<size_t>(effective_omp),
            std::vector<std::vector<WireLabel>>(static_cast<size_t>(num_ranks)));
        std::vector<size_t> t_proc(static_cast<size_t>(effective_omp), 0);
        std::vector<size_t> t_pruned(static_cast<size_t>(effective_omp), 0);

        const size_t fsize = local_frontier.size();

#ifdef SOPF_OPENMP_ENABLED
        #pragma omp parallel num_threads(effective_omp)
        {
            const int tid = omp_get_thread_num();
#else
        {
            const int tid = 0;
#endif
            auto& my_next   = t_next[static_cast<size_t>(tid)];
            auto& my_remote = t_remote[static_cast<size_t>(tid)];
            size_t lp = 0, lpr = 0;

#ifdef SOPF_OPENMP_ENABLED
            #pragma omp for schedule(dynamic, 64)
#endif
            for (size_t fi = 0; fi < fsize; ++fi) {
                const LocalFrontierEntry& fe = local_frontier[fi];
                const MPILabel& current = fe.label;
                const NodeId u = current.node;
                const uint32_t lu = part.global_to_local[u];
                const uint32_t pidx = fe.local_idx;
                lp++;

                bool still_valid = false;
                {
                    PaddedSpinlock& lu_lock = locks[lu & MPI_LOCK_STRIPE_MASK];
                    lu_lock.lock();
                    const auto& ls_u = local_label_sets[lu];
                    if (pidx < ls_u.size() &&
                        ls_u[pidx].hops == current.hops &&
                        ls_u[pidx].severity == current.severity &&
                        ls_u[pidx].parent_node == current.parent_node &&
                        ls_u[pidx].parent_label_idx == current.parent_label_idx) {
                        still_valid = true;
                    }
                    lu_lock.unlock();
                }

                if (!still_valid) {
                    lpr++;
                    continue;
                }

                const uint32_t eb = part.local_row_ptr[lu];
                const uint32_t ee = part.local_row_ptr[lu + 1];

                for (uint32_t ei = eb; ei < ee; ++ei) {
                    const NodeId v = part.local_col_idx[ei];
                    const uint8_t sev = part.local_edge_sev[ei];
                    const uint32_t new_hops = current.hops + 1;
                    const uint32_t new_sev  = current.severity + sev;
                    const int dst_rank = part.owner_of[v];

                    if (dst_rank == rank) {
                        const uint32_t lv = part.global_to_local[v];
                        MPILabel cand{new_hops, new_sev, v, u, pidx};

                        PaddedSpinlock& lv_lock = locks[lv & MPI_LOCK_STRIPE_MASK];
                        lv_lock.lock();
                        auto& ls_v = local_label_sets[lv];
                        bool dom = false;
                        for (const auto& existing : ls_v) {
                            if (existing.dominates(cand)) { dom = true; break; }
                        }
                        if (!dom) {
                            ls_v.erase(
                                std::remove_if(ls_v.begin(), ls_v.end(),
                                    [&cand](const MPILabel& l) { return cand.dominates(l); }),
                                ls_v.end());
                            const uint32_t new_idx = static_cast<uint32_t>(ls_v.size());
                            ls_v.push_back(cand);
                            lv_lock.unlock();
                            my_next.push_back({cand, new_idx});
                        } else {
                            lv_lock.unlock();
                        }
                    } else {
                        my_remote[static_cast<size_t>(dst_rank)].push_back(
                            WireLabel{new_hops, new_sev, v, u, pidx});
                    }
                }
            }

            t_proc[static_cast<size_t>(tid)]   = lp;
            t_pruned[static_cast<size_t>(tid)] = lpr;
        }

        for (int t = 0; t < effective_omp; ++t) {
            rank_labels_processed += t_proc[static_cast<size_t>(t)];
            rank_labels_pruned    += t_pruned[static_cast<size_t>(t)];
            next_local_frontier.insert(next_local_frontier.end(),
                                       t_next[static_cast<size_t>(t)].begin(),
                                       t_next[static_cast<size_t>(t)].end());
        }

        // Pack per-rank boundary send buffers
        std::fill(send_counts.begin(), send_counts.end(), 0);
        size_t total_send_labels = 0;
        for (int r = 0; r < num_ranks; ++r) {
            size_t cnt = 0;
            for (int t = 0; t < effective_omp; ++t) {
                cnt += t_remote[static_cast<size_t>(t)][static_cast<size_t>(r)].size();
            }
            send_counts[static_cast<size_t>(r)] = static_cast<int>(cnt * sizeof(WireLabel));
            send_displs[static_cast<size_t>(r)] = (r == 0) ? 0
                : send_displs[static_cast<size_t>(r - 1)] + send_counts[static_cast<size_t>(r - 1)];
            total_send_labels += cnt;
        }
        rank_boundary_sent += total_send_labels;

        send_buf.clear();
        send_buf.reserve(total_send_labels);
        for (int r = 0; r < num_ranks; ++r) {
            for (int t = 0; t < effective_omp; ++t) {
                const auto& rb = t_remote[static_cast<size_t>(t)][static_cast<size_t>(r)];
                send_buf.insert(send_buf.end(), rb.begin(), rb.end());
            }
        }

        stats.compute_ms += std::chrono::duration<double, std::milli>(Clock::now() - t_comp0).count();

        // ── Boundary Exchange (MPI_Alltoall + MPI_Alltoallv) ───────────────
        auto t_comm1 = Clock::now();

        MPI_Alltoall(send_counts.data(), 1, MPI_INT,
                     recv_counts.data(), 1, MPI_INT, comm);

        size_t total_recv_bytes = 0;
        for (int r = 0; r < num_ranks; ++r) {
            recv_displs[static_cast<size_t>(r)] = static_cast<int>(total_recv_bytes);
            total_recv_bytes += static_cast<size_t>(recv_counts[static_cast<size_t>(r)]);
        }

        const size_t total_recv_labels = total_recv_bytes / sizeof(WireLabel);
        recv_buf.resize(total_recv_labels);

        static WireLabel dummy_wl{};
        MPI_Alltoallv(send_buf.empty() ? &dummy_wl : send_buf.data(),
                      send_counts.data(), send_displs.data(), MPI_BYTE,
                      recv_buf.empty() ? &dummy_wl : recv_buf.data(),
                      recv_counts.data(), recv_displs.data(), MPI_BYTE, comm);

        stats.comm_ms += std::chrono::duration<double, std::milli>(Clock::now() - t_comm1).count();

        // ── Merge incoming remote boundary labels ───────────────────────────
        if (total_recv_labels > 0) {
            auto t_comp1 = Clock::now();
            std::vector<std::vector<LocalFrontierEntry>> t_rem_next(static_cast<size_t>(effective_omp));

#ifdef SOPF_OPENMP_ENABLED
            #pragma omp parallel num_threads(effective_omp)
            {
                const int tid = omp_get_thread_num();
                auto& my_next = t_rem_next[static_cast<size_t>(tid)];

                #pragma omp for schedule(dynamic, 64)
#else
            {
                auto& my_next = t_rem_next[0];
#endif
                for (size_t ri = 0; ri < total_recv_labels; ++ri) {
                    const WireLabel& wl = recv_buf[ri];
                    const uint32_t lv = part.global_to_local[wl.node];
                    MPILabel cand{wl.hops, wl.severity, wl.node, wl.parent_node, wl.parent_local_idx};

                    PaddedSpinlock& lv_lock = locks[lv & MPI_LOCK_STRIPE_MASK];
                    lv_lock.lock();
                    auto& ls_v = local_label_sets[lv];
                    bool dom = false;
                    for (const auto& existing : ls_v) {
                        if (existing.dominates(cand)) { dom = true; break; }
                    }
                    if (!dom) {
                        ls_v.erase(
                            std::remove_if(ls_v.begin(), ls_v.end(),
                                [&cand](const MPILabel& l) { return cand.dominates(l); }),
                            ls_v.end());
                        const uint32_t new_idx = static_cast<uint32_t>(ls_v.size());
                        ls_v.push_back(cand);
                        lv_lock.unlock();
                        my_next.push_back({cand, new_idx});
                    } else {
                        lv_lock.unlock();
                    }
                }
            }

            for (int t = 0; t < effective_omp; ++t) {
                next_local_frontier.insert(next_local_frontier.end(),
                                           t_rem_next[static_cast<size_t>(t)].begin(),
                                           t_rem_next[static_cast<size_t>(t)].end());
            }
            stats.compute_ms += std::chrono::duration<double, std::milli>(Clock::now() - t_comp1).count();
        }

        local_frontier.swap(next_local_frontier);
    }

    // ── Aggregate distributed search statistics ─────────────────────────────
    uint64_t my_proc = rank_labels_processed;
    uint64_t sum_proc = 0, max_proc = 0, sum_pruned = 0, sum_sent = 0;
    uint64_t my_pruned = rank_labels_pruned;
    uint64_t my_sent   = rank_boundary_sent;

    MPI_Allreduce(&my_proc, &sum_proc, 1, MPI_UINT64_T, MPI_SUM, comm);
    MPI_Allreduce(&my_proc, &max_proc, 1, MPI_UINT64_T, MPI_MAX, comm);
    MPI_Allreduce(&my_pruned, &sum_pruned, 1, MPI_UINT64_T, MPI_SUM, comm);
    MPI_Allreduce(&my_sent, &sum_sent, 1, MPI_UINT64_T, MPI_SUM, comm);

    stats.total_labels_processed = static_cast<size_t>(sum_proc);
    stats.total_labels_pruned    = static_cast<size_t>(sum_pruned);
    stats.boundary_labels_sent   = static_cast<size_t>(sum_sent);
    stats.boundary_bytes_sent    = static_cast<size_t>(sum_sent) * sizeof(WireLabel);
    const double avg_proc = (num_ranks > 0) ? (static_cast<double>(sum_proc) / num_ranks) : 1.0;
    stats.label_load_imbalance   = (avg_proc > 0.0) ? (static_cast<double>(max_proc) / avg_proc) : 1.0;

    // ── Distributed Backward Path Reconstruction ────────────────────────────
    auto t_rec0 = Clock::now();
    const int owner_target = part.owner_of[target];
    uint32_t front_count = 0;
    if (rank == owner_target) {
        front_count = static_cast<uint32_t>(local_label_sets[part.global_to_local[target]].size());
    }
    MPI_Bcast(&front_count, 1, MPI_UINT32_T, owner_target, comm);

    if (front_count > 0) {
        std::vector<TraceCursor> cursors(front_count);
        if (rank == owner_target) {
            const auto& tlabels = local_label_sets[part.global_to_local[target]];
            for (uint32_t li = 0; li < front_count; ++li) {
                cursors[li] = TraceCursor{
                    tlabels[li].hops,
                    tlabels[li].severity,
                    tlabels[li].parent_node,
                    tlabels[li].parent_label_idx
                };
            }
        }
        MPI_Bcast(cursors.data(),
                  static_cast<int>(front_count * sizeof(TraceCursor)),
                  MPI_BYTE, owner_target, comm);

        std::vector<std::vector<NodeId>> rev_paths(front_count, std::vector<NodeId>{target});

        size_t steps = 0;
        while (steps <= part.global_nodes) {
            bool any_active = false;
            std::vector<TraceReply> local_replies;
            for (uint32_t li = 0; li < front_count; ++li) {
                if (cursors[li].cur_node != INVALID_NODE) {
                    any_active = true;
                    rev_paths[li].push_back(cursors[li].cur_node);
                    if (part.owner_of[cursors[li].cur_node] == rank) {
                        const uint32_t lu = part.global_to_local[cursors[li].cur_node];
                        const auto& ls = local_label_sets[lu];
                        NodeId next_p = INVALID_NODE;
                        uint32_t next_i = INF_COST;
                        if (cursors[li].cur_idx < ls.size()) {
                            next_p = ls[cursors[li].cur_idx].parent_node;
                            next_i = ls[cursors[li].cur_idx].parent_label_idx;
                        }
                        local_replies.push_back({li, next_p, next_i});
                    }
                }
            }
            if (!any_active) break;

            int my_rep_bytes = static_cast<int>(local_replies.size() * sizeof(TraceReply));
            std::vector<int> all_rep_bytes(static_cast<size_t>(num_ranks), 0);
            MPI_Allgather(&my_rep_bytes, 1, MPI_INT, all_rep_bytes.data(), 1, MPI_INT, comm);

            std::vector<int> all_rep_displs(static_cast<size_t>(num_ranks), 0);
            size_t tot_bytes = 0;
            for (int r = 0; r < num_ranks; ++r) {
                all_rep_displs[static_cast<size_t>(r)] = static_cast<int>(tot_bytes);
                tot_bytes += static_cast<size_t>(all_rep_bytes[static_cast<size_t>(r)]);
            }

            std::vector<TraceReply> all_replies(tot_bytes / sizeof(TraceReply));
            static TraceReply dummy_tr{};
            MPI_Allgatherv(local_replies.empty() ? &dummy_tr : local_replies.data(),
                           my_rep_bytes, MPI_BYTE,
                           all_replies.empty() ? &dummy_tr : all_replies.data(),
                           all_rep_bytes.data(), all_rep_displs.data(), MPI_BYTE, comm);

            for (const auto& rep : all_replies) {
                cursors[rep.path_id].cur_node = rep.next_parent;
                cursors[rep.path_id].cur_idx  = rep.next_idx;
            }
            steps++;
        }

        if (rank == 0) {
            front.paths.reserve(front_count);
            for (uint32_t li = 0; li < front_count; ++li) {
                AttackPath p;
                std::reverse(rev_paths[li].begin(), rev_paths[li].end());
                p.nodes          = std::move(rev_paths[li]);
                p.total_hops     = static_cast<uint32_t>(p.nodes.size() - 1);
                p.total_severity = cursors[li].severity;
                if (root_graph) {
                    annotate_path(*root_graph, p);
                } else {
                    p.edge_types.assign(p.total_hops, EdgeType::Unknown);
                    p.attack_techniques.assign(p.total_hops, "");
                    p.compute_risk_score();
                }
                front.paths.push_back(std::move(p));
            }
            std::sort(front.paths.begin(), front.paths.end(),
                      [](const AttackPath& a, const AttackPath& b) {
                          if (a.total_hops != b.total_hops)
                              return a.total_hops < b.total_hops;
                          if (a.total_severity != b.total_severity)
                              return a.total_severity < b.total_severity;
                          return a.nodes < b.nodes;
                      });
        }
        broadcast_pareto_front(front, 0, comm);
    }

    stats.reconstruct_ms = std::chrono::duration<double, std::milli>(Clock::now() - t_rec0).count();
    stats.total_ms = t_total.stop();
    if (stats_out) *stats_out = stats;
    return front;
}

// ── 3. Convenience All-in-One MPI Pareto Wrapper ────────────────────────────

ParetoFront mpi_pareto_search(
    const CSRGraph& graph,
    NodeId source,
    NodeId target,
    PartitionStrategy strategy,
    int omp_threads,
    MPI_Comm comm,
    MpiParetoStats* stats_out)
{
    int rank = 0;
    MPI_Comm_rank(comm, &rank);
    const CSRGraph* root_ptr = (rank == 0) ? &graph : nullptr;
    LocalCSRPartition part = mpi_scatter_partition(root_ptr, strategy, comm);
    return mpi_pareto_search_local(part, root_ptr, source, target,
                                   omp_threads, comm, stats_out);
}

// ── 4. Distributed Remediation Evaluation (Static vs. Dynamic) ──────────────

std::vector<Remediation> evaluate_remediations_mpi(
    const CSRGraph* root_graph,
    const ParetoFront& front,
    NodeId source,
    NodeId target,
    bool dynamic_load_balance,
    int max_candidates,
    int omp_threads,
    MPI_Comm comm,
    MpiRemediationStats* stats_out)
{
    ScopedTimer t_total;
    int rank = 0, num_ranks = 1;
    MPI_Comm_rank(comm, &rank);
    MPI_Comm_size(comm, &num_ranks);

    MpiRemediationStats stats;
    stats.is_dynamic = dynamic_load_balance;
    stats.num_ranks  = num_ranks;

    if (front.empty()) {
        if (stats_out) *stats_out = stats;
        return {};
    }

    using Clock = std::chrono::high_resolution_clock;

    auto unique_edges = collect_remediation_candidates(front);
    stats.total_candidates = unique_edges.size();

    // Baseline values computed cleanly on rank 0 and broadcast
    uint32_t base_vals[2] = {0, 0};  // base_hops, base_sev
    if (rank == 0 && root_graph) {
        const AttackPath base_bfs  = bfs_shortest_path(*root_graph, source, target);
        const AttackPath base_dijk = dijkstra_min_severity(*root_graph, source, target);
        base_vals[0] = base_bfs.nodes.empty()  ? 0 : base_bfs.total_hops;
        base_vals[1] = base_dijk.nodes.empty() ? 0 : base_dijk.total_severity;
    }

    auto t_comm0 = Clock::now();
    MPI_Bcast(base_vals, 2, MPI_UINT32_T, 0, comm);

    // Broadcast CSR graph to worker ranks for counterfactual edge removal
    CSRGraph worker_graph;
    const CSRGraph& eval_graph = (rank == 0 && root_graph) ? *root_graph : worker_graph;
    if (num_ranks > 1) {
        broadcast_csr_for_remediation(root_graph, worker_graph, comm);
    }
    stats.comm_ms += std::chrono::duration<double, std::milli>(Clock::now() - t_comm0).count();

    const uint32_t base_hops = base_vals[0];
    const uint32_t base_sev  = base_vals[1];
    const size_t C = unique_edges.size();

    auto to_wire = [](const Remediation& r) {
        WireRemediation wr{};
        wr.edge_src            = r.edge_src;
        wr.edge_dst            = r.edge_dst;
        wr.edge_type           = static_cast<uint8_t>(r.edge_type);
        wr.exposure_eliminated = r.exposure_eliminated;
        wr.cost                = r.cost;
        wr.priority_score      = r.priority_score;
        return wr;
    };

    std::vector<WireRemediation> gathered_wire;
    double my_eval_ms = 0.0;

    if (!dynamic_load_balance || num_ranks == 1) {
        // Static contiguous/round-robin partition across ranks
        auto t_ev0 = Clock::now();
        std::vector<size_t> my_indices;
        for (size_t idx = static_cast<size_t>(rank); idx < C; idx += static_cast<size_t>(num_ranks)) {
            my_indices.push_back(idx);
        }
        std::vector<WireRemediation> my_wire(my_indices.size());

#ifdef SOPF_OPENMP_ENABLED
        const int eff_omp = (omp_threads > 0) ? omp_threads : omp_get_max_threads();
        #pragma omp parallel for schedule(dynamic, 1) num_threads(eff_omp) if(num_ranks == 1 || eff_omp > 1)
#else
        (void)omp_threads;
#endif
        for (size_t i = 0; i < my_indices.size(); ++i) {
            Remediation r = evaluate_single_remediation(
                eval_graph, unique_edges[my_indices[i]], source, target, base_hops, base_sev);
            my_wire[i] = to_wire(r);
        }
        my_eval_ms = std::chrono::duration<double, std::milli>(Clock::now() - t_ev0).count();

        auto t_comm1 = Clock::now();
        int my_bytes = static_cast<int>(my_wire.size() * sizeof(WireRemediation));
        std::vector<int> rcounts(static_cast<size_t>(num_ranks), 0);
        std::vector<int> rdispls(static_cast<size_t>(num_ranks), 0);
        MPI_Gather(&my_bytes, 1, MPI_INT, rcounts.data(), 1, MPI_INT, 0, comm);

        if (rank == 0) {
            size_t tot = 0;
            for (int r = 0; r < num_ranks; ++r) {
                rdispls[static_cast<size_t>(r)] = static_cast<int>(tot);
                tot += static_cast<size_t>(rcounts[static_cast<size_t>(r)]);
            }
            gathered_wire.resize(tot / sizeof(WireRemediation));
        }

        static WireRemediation dummy_wr{};
        MPI_Gatherv(my_wire.empty() ? &dummy_wr : my_wire.data(), my_bytes, MPI_BYTE,
                    gathered_wire.empty() ? &dummy_wr : gathered_wire.data(),
                    rcounts.data(), rdispls.data(), MPI_BYTE, 0, comm);
        stats.comm_ms += std::chrono::duration<double, std::milli>(Clock::now() - t_comm1).count();
    } else {
        // Dynamic master-worker work-stealing dispatch across MPI ranks
        constexpr int TAG_WORK = 101;
        constexpr int TAG_DONE = 102;
        constexpr int TAG_STOP = 103;

        if (rank == 0) {
            gathered_wire.reserve(C);
            size_t next_task = 0;
            int active_workers = 0;

            for (int w = 1; w < num_ranks; ++w) {
                if (next_task < C) {
                    uint64_t tidx = static_cast<uint64_t>(next_task++);
                    MPI_Send(&tidx, 1, MPI_UINT64_T, w, TAG_WORK, comm);
                    active_workers++;
                } else {
                    uint64_t dummy = 0;
                    MPI_Send(&dummy, 1, MPI_UINT64_T, w, TAG_STOP, comm);
                }
            }

            while (active_workers > 0) {
                WireRemediation wr{};
                MPI_Status status;
                MPI_Recv(&wr, static_cast<int>(sizeof(WireRemediation)),
                         MPI_BYTE, MPI_ANY_SOURCE, TAG_DONE, comm, &status);
                gathered_wire.push_back(wr);

                int src_rank = status.MPI_SOURCE;
                if (next_task < C) {
                    uint64_t tidx = static_cast<uint64_t>(next_task++);
                    MPI_Send(&tidx, 1, MPI_UINT64_T, src_rank, TAG_WORK, comm);
                } else {
                    uint64_t dummy = 0;
                    MPI_Send(&dummy, 1, MPI_UINT64_T, src_rank, TAG_STOP, comm);
                    active_workers--;
                }
            }
        } else {
            auto t_ev0 = Clock::now();
            while (true) {
                uint64_t tidx = 0;
                MPI_Status status;
                MPI_Recv(&tidx, 1, MPI_UINT64_T, 0, MPI_ANY_TAG, comm, &status);
                if (status.MPI_TAG == TAG_STOP) break;

                Remediation r = evaluate_single_remediation(
                    eval_graph, unique_edges[static_cast<size_t>(tidx)],
                    source, target, base_hops, base_sev);
                WireRemediation wr = to_wire(r);
                MPI_Send(&wr, static_cast<int>(sizeof(WireRemediation)),
                         MPI_BYTE, 0, TAG_DONE, comm);
            }
            my_eval_ms = std::chrono::duration<double, std::milli>(Clock::now() - t_ev0).count();
        }
    }

    // Track worker load imbalance (over participating worker ranks)
    double sum_ms = 0.0, max_ms = 0.0;
    MPI_Allreduce(&my_eval_ms, &sum_ms, 1, MPI_DOUBLE, MPI_SUM, comm);
    MPI_Allreduce(&my_eval_ms, &max_ms, 1, MPI_DOUBLE, MPI_MAX, comm);
    const int active_ranks = (dynamic_load_balance && num_ranks > 1) ? (num_ranks - 1) : num_ranks;
    const double avg_ms = (active_ranks > 0) ? (sum_ms / active_ranks) : 0.0;
    stats.max_rank_ms    = max_ms;
    stats.avg_rank_ms    = avg_ms;
    stats.load_imbalance = (avg_ms > 0.0) ? (max_ms / avg_ms) : 1.0;

    // Sort deterministically on rank 0 and broadcast final top-K WireRemediation
    uint32_t out_count = 0;
    std::vector<WireRemediation> top_wire;
    if (rank == 0) {
        std::vector<Remediation> tmp;
        tmp.reserve(gathered_wire.size());
        for (const auto& wr : gathered_wire) {
            Remediation r;
            r.edge_src            = wr.edge_src;
            r.edge_dst            = wr.edge_dst;
            r.edge_type           = static_cast<EdgeType>(wr.edge_type);
            r.exposure_eliminated = wr.exposure_eliminated;
            r.cost                = wr.cost;
            r.priority_score      = wr.priority_score;
            tmp.push_back(r);
        }
        sort_and_truncate_remediations(tmp, max_candidates);
        out_count = static_cast<uint32_t>(tmp.size());
        top_wire.reserve(out_count);
        for (const auto& r : tmp) top_wire.push_back(to_wire(r));
    }

    MPI_Bcast(&out_count, 1, MPI_UINT32_T, 0, comm);
    if (rank != 0) top_wire.resize(out_count);
    if (out_count > 0) {
        MPI_Bcast(top_wire.data(),
                  static_cast<int>(out_count * sizeof(WireRemediation)),
                  MPI_BYTE, 0, comm);
    }

    std::vector<Remediation> results;
    results.reserve(out_count);
    for (const auto& wr : top_wire) {
        Remediation r;
        r.edge_src            = wr.edge_src;
        r.edge_dst            = wr.edge_dst;
        r.edge_type           = static_cast<EdgeType>(wr.edge_type);
        r.exposure_eliminated = wr.exposure_eliminated;
        r.cost                = wr.cost;
        r.priority_score      = wr.priority_score;
        if (root_graph && r.edge_src < root_graph->num_nodes() && r.edge_dst < root_graph->num_nodes()) {
            r.description = std::string(root_graph->node(r.edge_src).name) + " → " +
                            root_graph->node(r.edge_dst).name + " (" +
                            edge_type_to_string(r.edge_type) + ")";
        } else {
            r.description = "node_" + std::to_string(r.edge_src) + " → node_" +
                            std::to_string(r.edge_dst) + " (" +
                            edge_type_to_string(r.edge_type) + ")";
        }
        results.push_back(std::move(r));
    }

    stats.total_ms = t_total.stop();
    if (stats_out) *stats_out = stats;
    return results;
}

}  // namespace sopf

#endif  // SOPF_MPI_ENABLED
