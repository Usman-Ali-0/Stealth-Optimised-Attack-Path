// ============================================================================
// SOPF — CSR Graph Implementation
// ============================================================================

#include "graph.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <unordered_map>

namespace sopf {

// ── CSV & BloodHound Attribute Helpers ──────────────────────────────────────

static bool parse_json_bool_attr(const std::string& attrs, const char* key) {
    size_t pos = attrs.find(key);
    if (pos == std::string::npos) return false;
    size_t colon = attrs.find(':', pos);
    if (colon == std::string::npos) return false;
    size_t val = colon + 1;
    while (val < attrs.size() && (attrs[val] == ' ' || attrs[val] == '\t')) ++val;
    return attrs.compare(val, 4, "true") == 0;
}

static bool is_domain_admin_name(const std::string& name) {
    if (name == "Domain Admins" || name == "DOMAIN_ADMIN_TARGET" ||
        name == "Enterprise Admins") {
        return true;
    }
    std::string upper = name;
    std::transform(upper.begin(), upper.end(), upper.begin(),
                   [](unsigned char c) { return static_cast<char>(std::toupper(c)); });
    return upper == "DOMAIN ADMINS" || upper.rfind("DOMAIN ADMINS@", 0) == 0 ||
           upper == "ENTERPRISE ADMINS" || upper.rfind("ENTERPRISE ADMINS@", 0) == 0;
}

static std::vector<std::string> split_csv_line(const std::string& line) {
    std::vector<std::string> fields;
    std::string field;
    bool in_quotes = false;
    for (size_t i = 0; i < line.size(); ++i) {
        char c = line[i];
        if (c == '"') {
            in_quotes = !in_quotes;
        } else if (c == ',' && !in_quotes) {
            fields.push_back(field);
            field.clear();
        } else {
            field += c;
        }
    }
    fields.push_back(field);
    return fields;
}

// ── Load from CSV ───────────────────────────────────────────────────────────

bool CSRGraph::load_csv(const std::string& edges_csv_path,
                        const std::string& nodes_csv_path) {
    // --- Load nodes if provided ---
    std::unordered_map<NodeId, Node> node_map;
    NodeId max_node_id = 0;

    if (!nodes_csv_path.empty()) {
        std::ifstream nf(nodes_csv_path);
        if (nf.is_open()) {
            std::string line;
            std::getline(nf, line);  // Skip header
            while (std::getline(nf, line)) {
                if (!line.empty() && line.back() == '\r') line.pop_back();
                if (line.empty() || line[0] == '#') continue;
                auto fields = split_csv_line(line);
                if (fields.size() < 4) continue;

                Node n;
                n.id   = static_cast<NodeId>(std::stoul(fields[0]));
                n.name = fields[1];
                n.type = string_to_node_type(fields[2]);
                n.tier = string_to_tier(fields[3]);

                // Parse optional JSON attributes in column 5 (entry points, DA)
                if (fields.size() > 4 && !fields[4].empty()) {
                    const std::string& attrs = fields[4];
                    if (parse_json_bool_attr(attrs, "is_entry_point")) n.is_entry_point = true;
                    if (parse_json_bool_attr(attrs, "is_domain_admin")) n.is_domain_admin = true;
                }

                // Check for Domain Admin (including BloodHound USER@DOMAIN forms)
                if (is_domain_admin_name(n.name)) {
                    n.is_domain_admin = true;
                }

                node_map[n.id] = n;
                if (n.id > max_node_id) max_node_id = n.id;
            }
        }
    }

    // --- Load edges ---
    std::ifstream ef(edges_csv_path);
    if (!ef.is_open()) {
        std::cerr << "Error: Cannot open edge file: " << edges_csv_path << "\n";
        return false;
    }

    std::vector<Edge> edges;
    std::string line;
    std::getline(ef, line);  // Skip header

    while (std::getline(ef, line)) {
        if (line.empty() || line[0] == '#') continue;
        // Remove trailing \r if present
        if (!line.empty() && line.back() == '\r') line.pop_back();

        auto fields = split_csv_line(line);
        // Expected: src_id,dst_id,src_name,dst_name,src_type,dst_type,
        //           edge_type,severity,detection_coverage,attack_technique,
        //           src_tier,dst_tier
        if (fields.size() < 8) continue;

        Edge e;
        e.src = static_cast<NodeId>(std::stoul(fields[0]));
        e.dst = static_cast<NodeId>(std::stoul(fields[1]));

        // Create nodes from edge data if not in node file
        if (node_map.find(e.src) == node_map.end()) {
            Node n;
            n.id   = e.src;
            n.name = fields.size() > 2 ? fields[2] : "node_" + std::to_string(e.src);
            n.type = fields.size() > 4 ? string_to_node_type(fields[4]) : NodeType::Unknown;
            n.tier = fields.size() > 10 ? string_to_tier(fields[10]) : Tier::Unknown;
            if (is_domain_admin_name(n.name)) n.is_domain_admin = true;
            node_map[e.src] = n;
        }
        if (node_map.find(e.dst) == node_map.end()) {
            Node n;
            n.id   = e.dst;
            n.name = fields.size() > 3 ? fields[3] : "node_" + std::to_string(e.dst);
            n.type = fields.size() > 5 ? string_to_node_type(fields[5]) : NodeType::Unknown;
            n.tier = fields.size() > 11 ? string_to_tier(fields[11]) : Tier::Unknown;
            if (is_domain_admin_name(n.name)) n.is_domain_admin = true;
            node_map[e.dst] = n;
        }

        e.type = string_to_edge_type(fields[6]);
        e.severity = fields.size() > 7 ?
            static_cast<uint8_t>(std::stoi(fields[7])) : get_default_severity(e.type);
        e.detection_coverage = fields.size() > 8 ?
            static_cast<uint8_t>(std::stoi(fields[8])) : get_default_detection_coverage(e.type);
        e.attack_technique_id = fields.size() > 9 ? fields[9] : get_attack_technique_id(e.type);

        if (e.src > max_node_id) max_node_id = e.src;
        if (e.dst > max_node_id) max_node_id = e.dst;

        edges.push_back(e);
    }

    // Build node array
    size_t n_nodes = static_cast<size_t>(max_node_id) + 1;
    nodes_.resize(n_nodes);
    for (auto& [id, node] : node_map) {
        if (id < n_nodes) {
            nodes_[id] = node;
            name_to_id_[node.name] = id;
        }
    }

    // Build CSR
    build_csr(edges, n_nodes);

    std::cout << "  Loaded graph: " << num_nodes_ << " nodes, "
              << num_edges_ << " edges\n";
    return true;
}

// ── Load from binary ────────────────────────────────────────────────────────

bool CSRGraph::load_binary(const std::string& bin_path) {
    FILE* fp = fopen(bin_path.c_str(), "rb");
    if (!fp) {
        std::cerr << "Error: Cannot open binary file: " << bin_path << "\n";
        return false;
    }

    // Read header
    char magic[4];
    uint32_t version, n_nodes, n_edges, da_id, n_entry;
    fread(magic, 1, 4, fp);
    if (memcmp(magic, "SOPF", 4) != 0) {
        std::cerr << "Error: Invalid binary format (bad magic)\n";
        fclose(fp);
        return false;
    }
    fread(&version, 4, 1, fp);
    fread(&n_nodes, 4, 1, fp);
    fread(&n_edges, 4, 1, fp);
    fread(&da_id,   4, 1, fp);
    fread(&n_entry, 4, 1, fp);

    std::vector<NodeId> entry_points(n_entry);
    fread(entry_points.data(), 4, n_entry, fp);

    // Set up nodes
    nodes_.resize(n_nodes);
    for (uint32_t i = 0; i < n_nodes; ++i) {
        nodes_[i].id = i;
        nodes_[i].name = "node_" + std::to_string(i);
    }
    if (da_id < n_nodes) {
        nodes_[da_id].is_domain_admin = true;
        nodes_[da_id].name = "Domain Admins";
    }
    for (auto ep : entry_points) {
        if (ep < n_nodes) nodes_[ep].is_entry_point = true;
    }

    // Read edges
    std::vector<Edge> edges(n_edges);
    for (uint32_t i = 0; i < n_edges; ++i) {
        uint32_t src, dst;
        uint8_t etype, sev, cov, pad;
        fread(&src,   4, 1, fp);
        fread(&dst,   4, 1, fp);
        fread(&etype, 1, 1, fp);
        fread(&sev,   1, 1, fp);
        fread(&cov,   1, 1, fp);
        fread(&pad,   1, 1, fp);

        edges[i].src  = src;
        edges[i].dst  = dst;
        edges[i].type = static_cast<EdgeType>(etype);
        edges[i].severity = sev;
        edges[i].detection_coverage = cov;
        edges[i].attack_technique_id = get_attack_technique_id(edges[i].type);
    }

    fclose(fp);

    build_csr(edges, n_nodes);
    std::cout << "  Loaded binary graph: " << num_nodes_ << " nodes, "
              << num_edges_ << " edges\n";
    return true;
}

// ── Save to binary ──────────────────────────────────────────────────────────

bool CSRGraph::save_binary(const std::string& bin_path) const {
    FILE* fp = fopen(bin_path.c_str(), "wb");
    if (!fp) return false;

    auto targets = find_domain_admin_targets();
    auto entries = find_entry_points();
    uint32_t da_id = targets.empty() ? INVALID_NODE : targets[0];
    uint32_t n_nodes_32 = static_cast<uint32_t>(num_nodes_);
    uint32_t n_edges_32 = static_cast<uint32_t>(num_edges_);
    uint32_t n_entry = static_cast<uint32_t>(entries.size());

    fwrite("SOPF", 1, 4, fp);
    uint32_t version = 1;
    fwrite(&version,    4, 1, fp);
    fwrite(&n_nodes_32, 4, 1, fp);
    fwrite(&n_edges_32, 4, 1, fp);
    fwrite(&da_id,      4, 1, fp);
    fwrite(&n_entry,    4, 1, fp);
    for (auto ep : entries)
        fwrite(&ep, 4, 1, fp);

    // Write edges from CSR
    for (NodeId v = 0; v < num_nodes_; ++v) {
        for (uint32_t i = out_begin(v); i < out_end(v); ++i) {
            uint32_t src = v;
            uint32_t dst = col_idx_[i];
            uint8_t  et  = static_cast<uint8_t>(edge_types_[i]);
            uint8_t  sev = edge_severity_[i];
            uint8_t  cov = edge_coverage_[i];
            uint8_t  pad = 0;
            fwrite(&src, 4, 1, fp);
            fwrite(&dst, 4, 1, fp);
            fwrite(&et,  1, 1, fp);
            fwrite(&sev, 1, 1, fp);
            fwrite(&cov, 1, 1, fp);
            fwrite(&pad, 1, 1, fp);
        }
    }

    fclose(fp);
    return true;
}

// ── Build CSR from edge list ────────────────────────────────────────────────

void CSRGraph::build_csr(std::vector<Edge>& edges, size_t n_nodes) {
    num_nodes_ = n_nodes;
    num_edges_ = edges.size();

    // Count out-degrees
    row_ptr_.assign(n_nodes + 1, 0);
    for (const auto& e : edges) {
        if (e.src < n_nodes) row_ptr_[e.src + 1]++;
    }
    // Prefix sum
    for (size_t i = 1; i <= n_nodes; ++i) {
        row_ptr_[i] += row_ptr_[i - 1];
    }

    // Fill CSR arrays
    col_idx_.resize(num_edges_);
    edge_types_.resize(num_edges_);
    edge_severity_.resize(num_edges_);
    edge_coverage_.resize(num_edges_);

    std::vector<uint32_t> offset(n_nodes, 0);
    for (const auto& e : edges) {
        if (e.src >= n_nodes) continue;
        uint32_t pos = row_ptr_[e.src] + offset[e.src];
        col_idx_[pos]       = e.dst;
        edge_types_[pos]    = e.type;
        edge_severity_[pos] = e.severity;
        edge_coverage_[pos] = e.detection_coverage;
        offset[e.src]++;
    }

    // Build name index
    for (size_t i = 0; i < nodes_.size(); ++i) {
        if (!nodes_[i].name.empty()) {
            name_to_id_[nodes_[i].name] = static_cast<NodeId>(i);
        }
    }
}

// ── Accessors ───────────────────────────────────────────────────────────────

std::vector<NodeId> CSRGraph::find_domain_admin_targets() const {
    std::vector<NodeId> targets;
    for (size_t i = 0; i < nodes_.size(); ++i) {
        if (nodes_[i].is_domain_admin) {
            targets.push_back(static_cast<NodeId>(i));
        }
    }
    // Fallback: search by name (including BloodHound USER@DOMAIN conventions)
    if (targets.empty()) {
        for (size_t i = 0; i < nodes_.size(); ++i) {
            if (is_domain_admin_name(nodes_[i].name)) {
                targets.push_back(static_cast<NodeId>(i));
            }
        }
    }
    return targets;
}

std::vector<NodeId> CSRGraph::find_entry_points() const {
    std::vector<NodeId> entries;
    for (size_t i = 0; i < nodes_.size(); ++i) {
        if (nodes_[i].is_entry_point) {
            entries.push_back(static_cast<NodeId>(i));
        }
    }
    return entries;
}

NodeId CSRGraph::find_node_by_name(const std::string& name) const {
    auto it = name_to_id_.find(name);
    return it != name_to_id_.end() ? it->second : INVALID_NODE;
}

// ── Statistics ──────────────────────────────────────────────────────────────

CSRGraph::Stats CSRGraph::compute_stats() const {
    Stats s;
    s.num_nodes = num_nodes_;
    s.num_edges = num_edges_;
    s.avg_degree = num_nodes_ > 0 ?
        static_cast<double>(num_edges_) / num_nodes_ : 0.0;

    for (NodeId v = 0; v < num_nodes_; ++v) {
        uint32_t deg = out_degree(v);
        if (deg > s.max_degree) s.max_degree = deg;

        // Node type counts
        const char* nt = node_type_to_string(nodes_[v].type);
        s.node_type_counts[nt]++;

        // Tier counts
        switch (nodes_[v].tier) {
            case Tier::Tier0: s.tier0_count++; break;
            case Tier::Tier1: s.tier1_count++; break;
            case Tier::Tier2: s.tier2_count++; break;
            default: break;
        }
    }

    // Edge type counts
    for (size_t i = 0; i < num_edges_; ++i) {
        s.edge_type_counts[edge_type_to_string(edge_types_[i])]++;
    }

    return s;
}

void CSRGraph::print_stats() const {
    auto s = compute_stats();
    printf("\n╔══════════════════════════════════════════════════════════╗\n");
    printf("║              GRAPH STATISTICS                          ║\n");
    printf("╠══════════════════════════════════════════════════════════╣\n");
    printf("║  Nodes: %-10zu  Edges: %-10zu               ║\n", s.num_nodes, s.num_edges);
    printf("║  Avg degree: %-8.2f  Max degree: %-8u            ║\n", s.avg_degree, s.max_degree);
    printf("║  Tier-0: %-6zu  Tier-1: %-6zu  Tier-2: %-6zu       ║\n",
           s.tier0_count, s.tier1_count, s.tier2_count);
    printf("╠══════════════════════════════════════════════════════════╣\n");
    printf("║  Node Types:                                           ║\n");
    for (const auto& [type, count] : s.node_type_counts) {
        printf("║    %-20s %8zu                        ║\n", type.c_str(), count);
    }
    printf("╠══════════════════════════════════════════════════════════╣\n");
    printf("║  Edge Types:                                           ║\n");
    for (const auto& [type, count] : s.edge_type_counts) {
        printf("║    %-20s %8zu                        ║\n", type.c_str(), count);
    }
    printf("╚══════════════════════════════════════════════════════════╝\n\n");
}

// ── Edge removal for remediation ────────────────────────────────────────────

CSRGraph CSRGraph::remove_edge(NodeId src, NodeId dst, EdgeType type) const {
    CSRGraph result;
    result.num_nodes_ = num_nodes_;
    result.nodes_ = nodes_;
    result.name_to_id_ = name_to_id_;
    result.row_ptr_.assign(num_nodes_ + 1, 0);

    // Count matching edges to size target CSR buffers accurately
    size_t removed = 0;
    if (src < num_nodes_) {
        for (uint32_t i = out_begin(src); i < out_end(src); ++i) {
            if (col_idx_[i] == dst && edge_types_[i] == type) {
                ++removed;
            }
        }
    }
    result.num_edges_ = num_edges_ - removed;
    result.col_idx_.reserve(result.num_edges_);
    result.edge_types_.reserve(result.num_edges_);
    result.edge_severity_.reserve(result.num_edges_);
    result.edge_coverage_.reserve(result.num_edges_);

    for (NodeId v = 0; v < num_nodes_; ++v) {
        result.row_ptr_[v] = static_cast<uint32_t>(result.col_idx_.size());
        for (uint32_t i = out_begin(v); i < out_end(v); ++i) {
            if (v == src && col_idx_[i] == dst && edge_types_[i] == type) {
                continue;
            }
            result.col_idx_.push_back(col_idx_[i]);
            result.edge_types_.push_back(edge_types_[i]);
            result.edge_severity_.push_back(edge_severity_[i]);
            result.edge_coverage_.push_back(edge_coverage_[i]);
        }
    }
    result.row_ptr_[num_nodes_] = static_cast<uint32_t>(result.col_idx_.size());
    return result;
}

void CSRGraph::build_from_raw(size_t n_nodes,
                              std::vector<uint32_t> row_ptr,
                              std::vector<NodeId> col_idx,
                              std::vector<EdgeType> edge_types,
                              std::vector<uint8_t> edge_severity,
                              std::vector<uint8_t> edge_coverage) {
    num_nodes_     = n_nodes;
    num_edges_     = col_idx.size();
    row_ptr_       = std::move(row_ptr);
    col_idx_       = std::move(col_idx);
    edge_types_    = std::move(edge_types);
    edge_severity_ = std::move(edge_severity);
    edge_coverage_ = std::move(edge_coverage);
    nodes_.resize(num_nodes_);
    for (size_t i = 0; i < num_nodes_; ++i) {
        nodes_[i].id   = static_cast<NodeId>(i);
        nodes_[i].name = "node_" + std::to_string(i);
    }
    name_to_id_.clear();
}

void CSRGraph::apply_weight_profile(WeightProfile profile) {
    for (size_t i = 0; i < num_edges_; ++i) {
        edge_severity_[i] = get_severity_with_profile(edge_types_[i], profile);
    }
}

}  // namespace sopf
