#pragma once
// ============================================================================
// SOPF — Stealth-Optimized Attack-Path Finder
// Core Type Definitions
// ============================================================================

#include <cstdint>
#include <limits>
#include <string>
#include <vector>

namespace sopf {

// ── Fundamental ID types ────────────────────────────────────────────────────
using NodeId = uint32_t;
using EdgeId = uint32_t;

constexpr NodeId  INVALID_NODE = std::numeric_limits<NodeId>::max();
constexpr uint32_t INF_COST    = std::numeric_limits<uint32_t>::max();

// ── Node types in the AD graph ──────────────────────────────────────────────
enum class NodeType : uint8_t {
    User           = 0,
    Computer       = 1,
    Group          = 2,
    ServiceAccount = 3,
    OU             = 4,
    Domain         = 5,
    GPO            = 6,
    Unknown        = 255
};

// ── Edge / relationship types with severity scores ──────────────────────────
enum class EdgeType : uint8_t {
    MemberOf            = 0,
    AdminTo             = 1,
    HasSession          = 2,
    GenericAll           = 3,
    WriteDACL           = 4,
    CanRDP              = 5,
    ForceChangePassword = 6,
    DCSync              = 7,
    Contains            = 8,
    Owns                = 9,
    ReadLAPSPassword    = 10,
    AddMember           = 11,
    AllExtendedRights   = 12,
    GPLink              = 13,
    WriteOwner          = 14,
    GenericWrite        = 15,
    ExecuteDCOM         = 16,
    AllowedToDelegate   = 17,
    AddAllowedToAct     = 18,
    SQLAdmin            = 19,
    Unknown             = 255
};

// ── AD administrative tiering ───────────────────────────────────────────────
enum class Tier : uint8_t {
    Tier0   = 0,   // Domain Controllers, Domain Admins
    Tier1   = 1,   // Servers, Server Admins
    Tier2   = 2,   // Workstations, Regular Users
    Unknown = 255
};

// ── MITRE ATT&CK technique ─────────────────────────────────────────────────
struct AttackTechnique {
    std::string id;       // e.g. "T1003.006"
    std::string name;     // e.g. "DCSync"
    std::string tactic;   // e.g. "Credential Access"
};

// ── Node ────────────────────────────────────────────────────────────────────
struct Node {
    NodeId      id   = INVALID_NODE;
    std::string name;
    NodeType    type = NodeType::Unknown;
    Tier        tier = Tier::Unknown;
    bool is_domain_admin = false;
    bool is_entry_point  = false;
};

// ── Edge ────────────────────────────────────────────────────────────────────
struct Edge {
    NodeId   src  = INVALID_NODE;
    NodeId   dst  = INVALID_NODE;
    EdgeType type = EdgeType::Unknown;
    uint8_t  severity           = 0;   // 1-5
    uint8_t  detection_coverage = 0;   // 0-5
    std::string attack_technique_id;
};

// ── Label for multi-objective search: (hops, cumulative severity) ───────────
struct Label {
    uint32_t hops     = 0;
    uint32_t severity = 0;
    NodeId   node     = INVALID_NODE;
    NodeId   parent_node      = INVALID_NODE;
    uint32_t parent_label_idx = INF_COST;

    /// True if *this strictly dominates other (at least as good in both
    /// objectives and strictly better in at least one).
    bool dominates(const Label& other) const {
        return (hops <= other.hops && severity <= other.severity) &&
               (hops <  other.hops || severity <  other.severity);
    }

    /// Lexicographic ordering for the priority queue (min-heap by hops first).
    bool operator>(const Label& other) const {
        if (hops != other.hops) return hops > other.hops;
        return severity > other.severity;
    }

    bool operator==(const Label& other) const {
        return hops == other.hops && severity == other.severity &&
               node == other.node;
    }
};

// ── Complete attack path with metadata ──────────────────────────────────────
struct AttackPath {
    std::vector<NodeId>      nodes;
    std::vector<EdgeType>    edge_types;
    std::vector<std::string> attack_techniques;
    uint32_t total_hops               = 0;
    uint32_t total_severity           = 0;
    uint32_t total_detection_coverage = 0;
    double   risk_score               = 0.0;

    /// risk = avg_severity × (1 − avg_coverage / 5)
    void compute_risk_score() {
        if (total_hops == 0) { risk_score = 0.0; return; }
        double avg_sev = static_cast<double>(total_severity) / total_hops;
        double avg_cov = static_cast<double>(total_detection_coverage) / total_hops;
        risk_score = avg_sev * (1.0 - avg_cov / 5.0);
    }
};

// ── Pareto front: set of non-dominated paths ────────────────────────────────
struct ParetoFront {
    std::vector<AttackPath> paths;
    size_t size()  const { return paths.size(); }
    bool   empty() const { return paths.empty(); }
};

// ── Timing result for benchmarking ──────────────────────────────────────────
struct TimingResult {
    double  graph_load_ms     = 0.0;
    double  algorithm_ms      = 0.0;
    double  total_ms          = 0.0;
    size_t  num_nodes         = 0;
    size_t  num_edges         = 0;
    size_t  pareto_front_size = 0;
    size_t  peak_memory_kb    = 0;
    int     num_threads       = 1;
    int     num_ranks         = 1;
    std::string algorithm_name;
    std::string dataset_name;
};

// ── Remediation recommendation ──────────────────────────────────────────────
struct Remediation {
    NodeId   edge_src = INVALID_NODE;
    NodeId   edge_dst = INVALID_NODE;
    EdgeType edge_type = EdgeType::Unknown;
    double   exposure_eliminated = 0.0;   // severity removed from Pareto front
    double   cost                = 1.0;   // estimated remediation cost
    double   priority_score      = 0.0;   // exposure_eliminated / cost
    std::string description;
};

// ── Weight sensitivity profiles (Scope Pack Section 5.4) ────────────────────
enum class WeightProfile : uint8_t {
    Default      = 0,
    Conservative = 1,
    Aggressive   = 2,
    Flat         = 3
};

// ── String conversion utilities ─────────────────────────────────────────────
const char*   node_type_to_string(NodeType t);
const char*   edge_type_to_string(EdgeType t);
const char*   tier_to_string(Tier t);
const char*   weight_profile_to_string(WeightProfile p);
NodeType      string_to_node_type(const std::string& s);
EdgeType      string_to_edge_type(const std::string& s);
Tier          string_to_tier(const std::string& s);
WeightProfile string_to_weight_profile(const std::string& s);

// ── Default & alternative scoring lookups ───────────────────────────────────
uint8_t     get_default_severity(EdgeType type);
uint8_t     get_severity_with_profile(EdgeType type, WeightProfile profile);
uint8_t     get_default_detection_coverage(EdgeType type);
const char* get_attack_technique_id(EdgeType type);

}  // namespace sopf
