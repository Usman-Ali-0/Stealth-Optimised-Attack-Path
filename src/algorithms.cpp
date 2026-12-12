// ============================================================================
// SOPF — Algorithm Implementations
//
// Implements:
//   1. BFS shortest path (hop-count baseline)
//   2. Dijkstra min-severity path (severity-weighted baseline)
//   3. Serial multi-objective Pareto label-setting search
//   4. Remediation ranking
//
// References:
//   [2] Mandow & Sanders, "Parallel Label-Setting Multi-Objective Shortest
//       Path Search," IPDPS 2013.
//   [3] "An Improved Multiobjective Shortest Path Algorithm," C&OR 2021.
// ============================================================================

#include "algorithms.hpp"
#include "timer.hpp"

#include <algorithm>
#include <cassert>
#include <cctype>
#include <cstdio>
#include <functional>
#include <limits>
#include <queue>
#include <unordered_set>
#include <vector>

namespace sopf {

const char* partition_strategy_to_string(PartitionStrategy s) {
    switch (s) {
        case PartitionStrategy::Hash:     return "hash";
        case PartitionStrategy::Range:    return "range";
        case PartitionStrategy::Locality: return "locality";
        default:                          return "hash";
    }
}

PartitionStrategy string_to_partition_strategy(const std::string& s) {
    std::string low = s;
    std::transform(low.begin(), low.end(), low.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (low == "range")    return PartitionStrategy::Range;
    if (low == "locality" || low == "graph" || low == "ldg") return PartitionStrategy::Locality;
    return PartitionStrategy::Hash;
}

// ═══════════════════════════════════════════════════════════════════════════
// 1. BFS Shortest Path (hop-count only)
// ═══════════════════════════════════════════════════════════════════════════

AttackPath bfs_shortest_path(const CSRGraph& graph, NodeId source, NodeId target) {
    AttackPath result;
    if (source >= graph.num_nodes() || target >= graph.num_nodes()) return result;
    if (source == target) {
        result.nodes.push_back(source);
        result.total_hops = 0;
        return result;
    }

    const size_t N = graph.num_nodes();
    std::vector<NodeId> parent(N, INVALID_NODE);
    std::vector<uint32_t> parent_edge(N, INF_COST);
    std::vector<bool> visited(N, false);

    std::queue<NodeId> q;
    q.push(source);
    visited[source] = true;

    bool found = false;

    while (!q.empty() && !found) {
        NodeId u = q.front();
        q.pop();

        for (uint32_t i = graph.out_begin(u); i < graph.out_end(u); ++i) {
            NodeId v = graph.col(i);
            if (!visited[v]) {
                visited[v] = true;
                parent[v] = u;
                parent_edge[v] = i;

                if (v == target) {
                    found = true;
                    break;
                }
                q.push(v);
            }
        }
    }

    if (!found) return result;  // Unreachable

    // Reconstruct path
    std::vector<NodeId> path;
    std::vector<uint32_t> edge_indices;
    NodeId cur = target;
    while (cur != source) {
        path.push_back(cur);
        edge_indices.push_back(parent_edge[cur]);
        cur = parent[cur];
    }
    path.push_back(source);

    // Reverse
    std::reverse(path.begin(), path.end());
    std::reverse(edge_indices.begin(), edge_indices.end());

    result.nodes = path;
    result.total_hops = static_cast<uint32_t>(path.size() - 1);

    // Annotate edges
    for (uint32_t ei : edge_indices) {
        result.edge_types.push_back(graph.edge_type(ei));
        result.total_severity += graph.edge_severity(ei);
        result.total_detection_coverage += graph.edge_coverage(ei);
        const char* tech = get_attack_technique_id(graph.edge_type(ei));
        result.attack_techniques.push_back(tech);
    }

    result.compute_risk_score();
    return result;
}

// ═══════════════════════════════════════════════════════════════════════════
// 2. Dijkstra Min-Severity Path
// ═══════════════════════════════════════════════════════════════════════════

AttackPath dijkstra_min_severity(const CSRGraph& graph, NodeId source, NodeId target) {
    AttackPath result;
    if (source >= graph.num_nodes() || target >= graph.num_nodes()) return result;
    if (source == target) {
        result.nodes.push_back(source);
        return result;
    }

    const size_t N = graph.num_nodes();
    std::vector<uint32_t> dist(N, INF_COST);
    std::vector<NodeId>   parent(N, INVALID_NODE);
    std::vector<uint32_t> parent_edge(N, INF_COST);

    // Min-heap: (severity, node)
    using PQEntry = std::pair<uint32_t, NodeId>;
    std::priority_queue<PQEntry, std::vector<PQEntry>, std::greater<PQEntry>> pq;

    dist[source] = 0;
    pq.push({0, source});

    while (!pq.empty()) {
        auto [d, u] = pq.top();
        pq.pop();

        if (d > dist[u]) continue;  // Stale entry
        if (u == target) break;     // Found shortest to target

        for (uint32_t i = graph.out_begin(u); i < graph.out_end(u); ++i) {
            NodeId v = graph.col(i);
            uint32_t new_dist = dist[u] + graph.edge_severity(i);

            if (new_dist < dist[v]) {
                dist[v] = new_dist;
                parent[v] = u;
                parent_edge[v] = i;
                pq.push({new_dist, v});
            }
        }
    }

    if (dist[target] == INF_COST) return result;  // Unreachable

    // Reconstruct path
    std::vector<NodeId> path;
    std::vector<uint32_t> edge_indices;
    NodeId cur = target;
    while (cur != source) {
        path.push_back(cur);
        edge_indices.push_back(parent_edge[cur]);
        cur = parent[cur];
    }
    path.push_back(source);

    std::reverse(path.begin(), path.end());
    std::reverse(edge_indices.begin(), edge_indices.end());

    result.nodes = path;
    result.total_hops = static_cast<uint32_t>(path.size() - 1);
    result.total_severity = dist[target];

    for (uint32_t ei : edge_indices) {
        result.edge_types.push_back(graph.edge_type(ei));
        result.total_detection_coverage += graph.edge_coverage(ei);
        const char* tech = get_attack_technique_id(graph.edge_type(ei));
        result.attack_techniques.push_back(tech);
    }

    result.compute_risk_score();
    return result;
}

// ═══════════════════════════════════════════════════════════════════════════
// 3. Serial Multi-Objective Pareto Label-Setting Algorithm
//
// Algorithm (from Scope Pack Section 3.3):
//   1. Init source with label (hops=0, severity=0), push to work queue.
//   2. While queue non-empty, pop label ℓ at vertex u.
//   3. For every outgoing edge (u,v), construct candidate label
//      ℓ' = (ℓ.hops+1, ℓ.severity + edge_severity(u,v)) at v.
//   4. Compare ℓ' against v's current label set: discard if dominated;
//      otherwise insert, remove any labels it dominates, push to queue.
//   5. Repeat until empty. Each vertex's label set is its Pareto front.
//   6. At target, trace back through parent pointers for the full paths.
// ═══════════════════════════════════════════════════════════════════════════

ParetoFront serial_pareto_search(const CSRGraph& graph, NodeId source, NodeId target) {
    ParetoFront front;
    if (source >= graph.num_nodes() || target >= graph.num_nodes()) return front;

    const size_t N = graph.num_nodes();

    // Per-vertex label sets: label_sets[v] = list of non-dominated labels at v
    std::vector<std::vector<Label>> label_sets(N);

    // Priority queue: min-heap ordered by (hops, severity)
    std::priority_queue<Label, std::vector<Label>, std::greater<Label>> pq;

    // Initialize source
    Label src_label;
    src_label.hops = 0;
    src_label.severity = 0;
    src_label.node = source;
    src_label.parent_node = INVALID_NODE;
    src_label.parent_label_idx = INF_COST;

    label_sets[source].push_back(src_label);
    pq.push(src_label);

    size_t labels_processed = 0;
    size_t labels_pruned = 0;

    while (!pq.empty()) {
        Label current = pq.top();
        pq.pop();
        labels_processed++;

        NodeId u = current.node;

        // Check if this label is still in the label set (might have been pruned)
        bool still_valid = false;
        for (const auto& l : label_sets[u]) {
            if (l.hops == current.hops && l.severity == current.severity) {
                still_valid = true;
                break;
            }
        }
        if (!still_valid) {
            labels_pruned++;
            continue;
        }
        (void)labels_processed;
        (void)labels_pruned;

        // Expand all outgoing edges
        for (uint32_t i = graph.out_begin(u); i < graph.out_end(u); ++i) {
            NodeId v = graph.col(i);
            uint8_t edge_sev = graph.edge_severity(i);

            // Create candidate label at v
            Label candidate;
            candidate.hops = current.hops + 1;
            candidate.severity = current.severity + edge_sev;
            candidate.node = v;
            candidate.parent_node = u;

            // Find parent label index (for path reconstruction)
            for (uint32_t pidx = 0; pidx < label_sets[u].size(); ++pidx) {
                if (label_sets[u][pidx].hops == current.hops &&
                    label_sets[u][pidx].severity == current.severity) {
                    candidate.parent_label_idx = pidx;
                    break;
                }
            }

            // Dominance check against existing labels at v
            bool is_dominated = false;
            for (const auto& existing : label_sets[v]) {
                if (existing.dominates(candidate)) {
                    is_dominated = true;
                    break;
                }
            }

            if (is_dominated) continue;

            // Remove labels dominated by the candidate
            auto& ls = label_sets[v];
            ls.erase(
                std::remove_if(ls.begin(), ls.end(),
                    [&candidate](const Label& l) {
                        return candidate.dominates(l);
                    }),
                ls.end()
            );

            // Insert candidate
            ls.push_back(candidate);
            pq.push(candidate);
        }
    }

    // Extract Pareto front at the target node
    const auto& target_labels = label_sets[target];
    if (target_labels.empty()) return front;

    // Reconstruct paths for each label at the target
    for (size_t li = 0; li < target_labels.size(); ++li) {
        AttackPath path = reconstruct_path(graph, label_sets, target,
                                           static_cast<uint32_t>(li));
        if (!path.nodes.empty()) {
            annotate_path(graph, path);
            front.paths.push_back(path);
        }
    }

    // Sort by hops (ascending)
    std::sort(front.paths.begin(), front.paths.end(),
              [](const AttackPath& a, const AttackPath& b) {
                  return a.total_hops < b.total_hops;
              });

    return front;
}

// ═══════════════════════════════════════════════════════════════════════════
// Path Reconstruction
// ═══════════════════════════════════════════════════════════════════════════

AttackPath reconstruct_path(
    const CSRGraph& graph,
    const std::vector<std::vector<Label>>& label_sets,
    NodeId target,
    uint32_t label_idx)
{
    AttackPath path;

    if (target >= label_sets.size() ||
        label_idx >= label_sets[target].size()) {
        return path;
    }

    // Walk backwards via parent pointers
    std::vector<NodeId> rev_nodes;
    NodeId cur_node = target;
    uint32_t cur_idx = label_idx;

    // Safety limit to prevent infinite loops
    size_t max_steps = graph.num_nodes();
    size_t steps = 0;

    while (cur_node != INVALID_NODE && steps < max_steps) {
        rev_nodes.push_back(cur_node);

        const auto& labels = label_sets[cur_node];
        if (cur_idx >= labels.size()) break;

        const Label& lbl = labels[cur_idx];
        NodeId parent = lbl.parent_node;
        uint32_t parent_idx = lbl.parent_label_idx;

        if (parent == INVALID_NODE) break;  // Reached source

        cur_node = parent;
        cur_idx = parent_idx;
        steps++;
    }

    if (rev_nodes.empty()) return path;

    // Reverse to get source → target order
    std::reverse(rev_nodes.begin(), rev_nodes.end());
    path.nodes = rev_nodes;
    path.total_hops = static_cast<uint32_t>(rev_nodes.size() - 1);

    // Fill severity from target label
    path.total_severity = label_sets[target][label_idx].severity;

    return path;
}

// ═══════════════════════════════════════════════════════════════════════════
// Path Annotation
// ═══════════════════════════════════════════════════════════════════════════

void annotate_path(const CSRGraph& graph, AttackPath& path) {
    path.edge_types.clear();
    path.attack_techniques.clear();
    path.total_detection_coverage = 0;

    for (size_t i = 0; i + 1 < path.nodes.size(); ++i) {
        NodeId u = path.nodes[i];
        NodeId v = path.nodes[i + 1];

        // Find the minimum-severity edge u → v in the CSR (handles multi-edges safely)
        uint32_t best_ei = INF_COST;
        uint8_t  best_sev = std::numeric_limits<uint8_t>::max();
        for (uint32_t ei = graph.out_begin(u); ei < graph.out_end(u); ++ei) {
            if (graph.col(ei) == v) {
                uint8_t sev = graph.edge_severity(ei);
                if (sev < best_sev) {
                    best_sev = sev;
                    best_ei  = ei;
                }
            }
        }
        if (best_ei != INF_COST) {
            path.edge_types.push_back(graph.edge_type(best_ei));
            path.total_detection_coverage += graph.edge_coverage(best_ei);
            const char* tech = get_attack_technique_id(graph.edge_type(best_ei));
            path.attack_techniques.push_back(tech);
        } else {
            path.edge_types.push_back(EdgeType::Unknown);
            path.attack_techniques.push_back("");
        }
    }

    path.compute_risk_score();
}

bool validate_path(const CSRGraph& graph, const AttackPath& path,
                   NodeId source, NodeId target) {
    if (path.nodes.empty()) return false;
    if (path.nodes.front() != source || path.nodes.back() != target) return false;
    if (path.nodes.size() != static_cast<size_t>(path.total_hops) + 1) return false;
    if (path.edge_types.size() != path.total_hops) return false;

    uint32_t sev_sum = 0;
    uint32_t cov_sum = 0;
    for (size_t i = 0; i < path.total_hops; ++i) {
        NodeId u = path.nodes[i];
        NodeId v = path.nodes[i + 1];
        if (u >= graph.num_nodes() || v >= graph.num_nodes()) return false;

        EdgeType expected_type = path.edge_types[i];
        uint8_t best_sev = std::numeric_limits<uint8_t>::max();
        uint8_t best_cov = 0;
        bool found = false;
        for (uint32_t ei = graph.out_begin(u); ei < graph.out_end(u); ++ei) {
            if (graph.col(ei) == v && graph.edge_type(ei) == expected_type) {
                if (!found || graph.edge_severity(ei) < best_sev) {
                    best_sev = graph.edge_severity(ei);
                    best_cov = graph.edge_coverage(ei);
                    found = true;
                }
            }
        }
        if (!found) return false;
        sev_sum += best_sev;
        cov_sum += best_cov;
    }

    return sev_sum == path.total_severity &&
           cov_sum == path.total_detection_coverage;
}

// ═══════════════════════════════════════════════════════════════════════════
// Pareto Front Validation
// ═══════════════════════════════════════════════════════════════════════════

bool validate_pareto_front(const ParetoFront& front) {
    for (size_t i = 0; i < front.paths.size(); ++i) {
        for (size_t j = 0; j < front.paths.size(); ++j) {
            if (i == j) continue;
            const auto& a = front.paths[i];
            const auto& b = front.paths[j];

            // Check: a should not dominate b
            if (a.total_hops <= b.total_hops &&
                a.total_severity <= b.total_severity &&
                (a.total_hops < b.total_hops || a.total_severity < b.total_severity)) {
                return false;  // Dominated solution found!
            }
        }
    }
    return true;
}

// ═══════════════════════════════════════════════════════════════════════════
// 4. Remediation Ranking
//
// For each edge that appears in Pareto-front paths, estimate the exposure
// eliminated by removing it. Rank by (exposure_eliminated / cost).
// ═══════════════════════════════════════════════════════════════════════════

std::vector<Remediation> remediation_rank(
    const CSRGraph& graph,
    const ParetoFront& front,
    NodeId /*source*/,
    NodeId /*target*/,
    int max_candidates)
{
    // Count how often each edge (src, dst, type) appears in Pareto-front paths
    struct EdgeKey {
        NodeId src, dst;
        EdgeType type;
        bool operator==(const EdgeKey& o) const {
            return src == o.src && dst == o.dst && type == o.type;
        }
    };
    struct EdgeKeyHash {
        size_t operator()(const EdgeKey& k) const {
            size_t h = std::hash<uint32_t>()(k.src);
            h ^= std::hash<uint32_t>()(k.dst) + 0x9e3779b9 + (h << 6) + (h >> 2);
            h ^= std::hash<uint8_t>()(static_cast<uint8_t>(k.type)) + 0x9e3779b9 + (h << 6) + (h >> 2);
            return h;
        }
    };

    std::unordered_map<EdgeKey, double, EdgeKeyHash> edge_exposure;

    for (const auto& path : front.paths) {
        for (size_t i = 0; i + 1 < path.nodes.size(); ++i) {
            EdgeKey key{path.nodes[i], path.nodes[i + 1],
                        i < path.edge_types.size() ? path.edge_types[i] : EdgeType::Unknown};
            // Weight by path severity (high-severity paths matter more)
            edge_exposure[key] += static_cast<double>(path.total_severity);
        }
    }

    // Convert to remediation candidates
    std::vector<Remediation> candidates;
    for (const auto& [key, exposure] : edge_exposure) {
        Remediation r;
        r.edge_src = key.src;
        r.edge_dst = key.dst;
        r.edge_type = key.type;
        r.exposure_eliminated = exposure;

        // Cost estimate: higher severity edges are more impactful but also
        // likely more expensive to remediate
        r.cost = static_cast<double>(get_default_severity(key.type));
        r.priority_score = r.exposure_eliminated / r.cost;

        // Description
        r.description = std::string(graph.node(key.src).name) + " → " +
                         graph.node(key.dst).name + " (" +
                         edge_type_to_string(key.type) + ")";
        candidates.push_back(r);
    }

    // Sort deterministically by priority descending, then edge tuple
    std::sort(candidates.begin(), candidates.end(),
              [](const Remediation& a, const Remediation& b) {
                  if (a.priority_score != b.priority_score)
                      return a.priority_score > b.priority_score;
                  if (a.edge_src != b.edge_src) return a.edge_src < b.edge_src;
                  if (a.edge_dst != b.edge_dst) return a.edge_dst < b.edge_dst;
                  return static_cast<uint8_t>(a.edge_type) < static_cast<uint8_t>(b.edge_type);
              });

    // Limit to top candidates
    if (static_cast<int>(candidates.size()) > max_candidates) {
        candidates.resize(max_candidates);
    }

    return candidates;
}

std::vector<RemediationCandidate> collect_remediation_candidates(const ParetoFront& front) {
    std::vector<RemediationCandidate> unique_edges;
    for (const auto& path : front.paths) {
        for (size_t i = 0; i + 1 < path.nodes.size(); ++i) {
            NodeId u = path.nodes[i];
            NodeId v = path.nodes[i + 1];
            EdgeType et = i < path.edge_types.size() ? path.edge_types[i] : EdgeType::Unknown;
            bool found = false;
            for (auto& ec : unique_edges) {
                if (ec.src == u && ec.dst == v && ec.type == et) {
                    ec.front_exposure += static_cast<double>(path.total_severity);
                    found = true;
                    break;
                }
            }
            if (!found) {
                unique_edges.push_back({u, v, et, static_cast<double>(path.total_severity)});
            }
        }
    }
    return unique_edges;
}

Remediation evaluate_single_remediation(const CSRGraph& graph,
                                        const RemediationCandidate& cand,
                                        NodeId source, NodeId target,
                                        uint32_t base_hops, uint32_t base_sev) {
    CSRGraph modified = graph.remove_edge(cand.src, cand.dst, cand.type);
    AttackPath alt_dijk = dijkstra_min_severity(modified, source, target);
    AttackPath alt_bfs  = bfs_shortest_path(modified, source, target);

    double counterfactual_gain = 0.0;
    if (alt_dijk.nodes.empty()) {
        // Disconnecting edge completely breaks attack reachability
        counterfactual_gain = 100.0 + static_cast<double>(base_sev);
    } else {
        if (alt_dijk.total_severity > base_sev)
            counterfactual_gain += static_cast<double>(alt_dijk.total_severity - base_sev) * 2.0;
        if (alt_bfs.total_hops > base_hops)
            counterfactual_gain += static_cast<double>(alt_bfs.total_hops - base_hops);
    }

    Remediation r;
    r.edge_src            = cand.src;
    r.edge_dst            = cand.dst;
    r.edge_type           = cand.type;
    r.exposure_eliminated = cand.front_exposure + counterfactual_gain;
    r.cost                = static_cast<double>(get_default_severity(cand.type));
    r.priority_score      = r.exposure_eliminated / r.cost;
    r.description         = std::string(graph.node(cand.src).name) + " → " +
                            graph.node(cand.dst).name + " (" +
                            edge_type_to_string(cand.type) + ")";
    return r;
}

void sort_and_truncate_remediations(std::vector<Remediation>& results, int max_candidates) {
    std::sort(results.begin(), results.end(),
              [](const Remediation& a, const Remediation& b) {
                  if (a.priority_score != b.priority_score)
                      return a.priority_score > b.priority_score;
                  if (a.edge_src != b.edge_src) return a.edge_src < b.edge_src;
                  if (a.edge_dst != b.edge_dst) return a.edge_dst < b.edge_dst;
                  return static_cast<uint8_t>(a.edge_type) < static_cast<uint8_t>(b.edge_type);
              });

    if (static_cast<int>(results.size()) > max_candidates) {
        results.resize(max_candidates);
    }
}

std::vector<Remediation> evaluate_remediations_serial(
    const CSRGraph& graph,
    const ParetoFront& front,
    NodeId source,
    NodeId target,
    int max_candidates)
{
    if (front.empty()) return {};

    auto unique_edges = collect_remediation_candidates(front);
    const AttackPath base_bfs  = bfs_shortest_path(graph, source, target);
    const AttackPath base_dijk = dijkstra_min_severity(graph, source, target);
    const uint32_t base_hops   = base_bfs.nodes.empty()  ? 0 : base_bfs.total_hops;
    const uint32_t base_sev    = base_dijk.nodes.empty() ? 0 : base_dijk.total_severity;

    std::vector<Remediation> results(unique_edges.size());
    for (size_t idx = 0; idx < unique_edges.size(); ++idx) {
        results[idx] = evaluate_single_remediation(
            graph, unique_edges[idx], source, target, base_hops, base_sev);
    }

    sort_and_truncate_remediations(results, max_candidates);
    return results;
}

}  // namespace sopf
