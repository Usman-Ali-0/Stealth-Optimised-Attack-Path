#pragma once
// ============================================================================
// SOPF — CSR Graph Representation
// ============================================================================

#include "types.hpp"
#include <string>
#include <vector>
#include <unordered_map>

namespace sopf {

/// Compressed Sparse Row (CSR) directed graph for AD privilege relationships.
///
/// Memory layout:
///   row_ptr[v]  … row_ptr[v+1]  index range into col_idx / edge_data
///   col_idx[i]  destination node of edge i
///   edge_data[i] metadata for edge i (type, severity, detection, ATT&CK)
class CSRGraph {
public:
    // ── Construction ────────────────────────────────────────────────────────
    CSRGraph() = default;

    /// Load from SOPF CSV edge-list file.  Expects header row:
    ///   src_id,dst_id,src_name,dst_name,src_type,dst_type,
    ///   edge_type,severity,detection_coverage,attack_technique,src_tier,dst_tier
    bool load_csv(const std::string& edges_csv_path,
                  const std::string& nodes_csv_path = "");

    /// Load from SOPF binary format (graph.bin).
    bool load_binary(const std::string& bin_path);

    /// Save to binary format for fast future loading.
    bool save_binary(const std::string& bin_path) const;

    // ── Accessors ───────────────────────────────────────────────────────────
    size_t num_nodes() const { return num_nodes_; }
    size_t num_edges() const { return num_edges_; }

    /// Outgoing-edge range for node v: indices [begin, end) into col_idx / edge_data.
    uint32_t out_begin(NodeId v) const { return row_ptr_[v]; }
    uint32_t out_end  (NodeId v) const { return row_ptr_[v + 1]; }
    uint32_t out_degree(NodeId v) const { return row_ptr_[v + 1] - row_ptr_[v]; }

    /// Destination node of the i-th edge.
    NodeId   col(uint32_t i)  const { return col_idx_[i]; }

    /// Edge metadata.
    EdgeType edge_type(uint32_t i)       const { return edge_types_[i]; }
    uint8_t  edge_severity(uint32_t i)   const { return edge_severity_[i]; }
    uint8_t  edge_coverage(uint32_t i)   const { return edge_coverage_[i]; }

    /// Node metadata.
    const Node& node(NodeId v) const { return nodes_[v]; }
    const std::vector<Node>& all_nodes() const { return nodes_; }

    /// Find Domain Admin target node(s).
    std::vector<NodeId> find_domain_admin_targets() const;

    /// Find designated entry-point nodes.
    std::vector<NodeId> find_entry_points() const;

    /// Lookup node by name (returns INVALID_NODE if not found).
    NodeId find_node_by_name(const std::string& name) const;

    // ── Graph statistics ────────────────────────────────────────────────────
    struct Stats {
        size_t num_nodes = 0;
        size_t num_edges = 0;
        double avg_degree = 0.0;
        uint32_t max_degree = 0;
        std::unordered_map<std::string, size_t> edge_type_counts;
        std::unordered_map<std::string, size_t> node_type_counts;
        size_t tier0_count = 0, tier1_count = 0, tier2_count = 0;
    };
    Stats compute_stats() const;
    void  print_stats() const;

    // ── Edge removal & weight overrides ─────────────────────────────────────
    /// Return a copy of this graph with the specified edge removed.
    CSRGraph remove_edge(NodeId src, NodeId dst, EdgeType type) const;

    /// Override edge severities in-place using a named WeightProfile (for sensitivity tests).
    void apply_weight_profile(WeightProfile profile);

    /// Raw data access (for parallel algorithms) ───────────────────────────
    const uint32_t* row_ptr_data()      const { return row_ptr_.data(); }
    const NodeId*   col_idx_data()      const { return col_idx_.data(); }
    const EdgeType* edge_type_data()    const { return edge_types_.data(); }
    const uint8_t*  severity_data()     const { return edge_severity_.data(); }
    const uint8_t*  coverage_data()     const { return edge_coverage_.data(); }

    /// Populate CSR directly from pre-built CSR buffers (used by MPI broadcast).
    void build_from_raw(size_t n_nodes,
                        std::vector<uint32_t> row_ptr,
                        std::vector<NodeId> col_idx,
                        std::vector<EdgeType> edge_types,
                        std::vector<uint8_t> edge_severity,
                        std::vector<uint8_t> edge_coverage);

private:
    size_t num_nodes_ = 0;
    size_t num_edges_ = 0;

    std::vector<uint32_t> row_ptr_;        // size = num_nodes + 1
    std::vector<NodeId>   col_idx_;        // size = num_edges
    std::vector<EdgeType> edge_types_;     // size = num_edges
    std::vector<uint8_t>  edge_severity_;  // size = num_edges
    std::vector<uint8_t>  edge_coverage_;  // size = num_edges
    std::vector<Node>     nodes_;          // size = num_nodes

    std::unordered_map<std::string, NodeId> name_to_id_;

    /// Build CSR from an edge list.
    void build_csr(std::vector<Edge>& edges, size_t n_nodes);
};

}  // namespace sopf
