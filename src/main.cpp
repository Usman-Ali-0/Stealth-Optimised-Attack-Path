// ============================================================================
// SOPF — Main CLI Program
//
// Usage:
//   ./sopf --input data/medium/edges.csv --algorithm all --runs 5
//   ./sopf --input data/tiny/edges.csv --source 42 --target 0 --algorithm pareto
//   ./sopf --input data/tiny/ --nodes-file data/tiny/nodes.csv --verbose
//   ./sopf --help
// ============================================================================

#include "algorithms.hpp"
#include "graph.hpp"
#include "timer.hpp"
#include "types.hpp"

#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <unordered_set>
#include <string>
#include <vector>

#ifdef SOPF_OPENMP_ENABLED
#include <omp.h>
#endif

using namespace sopf;

// ── ANSI color codes ────────────────────────────────────────────────────────
#define C_RESET   "\033[0m"
#define C_BOLD    "\033[1m"
#define C_RED     "\033[31m"
#define C_GREEN   "\033[32m"
#define C_YELLOW  "\033[33m"
#define C_BLUE    "\033[34m"
#define C_MAGENTA "\033[35m"
#define C_CYAN    "\033[36m"
#define C_WHITE   "\033[37m"
#define C_GRAY    "\033[90m"

// ── Print helpers ───────────────────────────────────────────────────────────

static void print_banner() {
    printf(C_CYAN C_BOLD
    "\n"
    "  ╔═══════════════════════════════════════════════════════════════╗\n"
    "  ║   ███████╗ ██████╗ ██████╗ ███████╗                         ║\n"
    "  ║   ██╔════╝██╔═══██╗██╔══██╗██╔════╝                         ║\n"
    "  ║   ███████╗██║   ██║██████╔╝█████╗                            ║\n"
    "  ║   ╚════██║██║   ██║██╔═══╝ ██╔══╝                            ║\n"
    "  ║   ███████║╚██████╔╝██║     ██║                               ║\n"
    "  ║   ╚══════╝ ╚═════╝ ╚═╝     ╚═╝                               ║\n"
    "  ║                                                               ║\n"
    "  ║   Stealth-Optimized Attack-Path Finder                        ║\n"
    "  ║   Parallel Multi-Objective AD Security Graph Analyzer         ║\n"
    "  ╚═══════════════════════════════════════════════════════════════╝\n"
    C_RESET "\n");
}

static void print_path(const CSRGraph& graph, const AttackPath& path,
                        const char* label, const char* color) {
    if (path.nodes.empty()) {
        printf("  %s%s%s: " C_RED "No path found" C_RESET "\n", color, label, C_RESET);
        return;
    }

    printf("\n  %s%s══ %s ══%s\n", C_BOLD, color, label, C_RESET);
    printf("  %sHops: %u  │  Severity: %u  │  Detection Coverage: %u  │  Risk: %.2f%s\n",
           color, path.total_hops, path.total_severity,
           path.total_detection_coverage, path.risk_score, C_RESET);

    printf("  %sPath:%s ", C_GRAY, C_RESET);
    for (size_t i = 0; i < path.nodes.size(); ++i) {
        const auto& n = graph.node(path.nodes[i]);
        const char* tier_color = C_WHITE;
        switch (n.tier) {
            case Tier::Tier0: tier_color = C_RED; break;
            case Tier::Tier1: tier_color = C_YELLOW; break;
            case Tier::Tier2: tier_color = C_GREEN; break;
            default: break;
        }
        printf("%s%s%s", tier_color, n.name.c_str(), C_RESET);

        if (i + 1 < path.nodes.size()) {
            if (i < path.edge_types.size()) {
                uint8_t sev = get_default_severity(path.edge_types[i]);
                printf(" %s─[%s sev:%u]─>%s ",
                       C_GRAY, edge_type_to_string(path.edge_types[i]), sev, C_RESET);
            } else {
                printf(" %s──>%s ", C_GRAY, C_RESET);
            }
        }
    }
    printf("\n");

    // ATT&CK techniques
    if (!path.attack_techniques.empty()) {
        printf("  %sATT&CK:%s ", C_GRAY, C_RESET);
        std::unordered_set<std::string> seen;
        for (const auto& t : path.attack_techniques) {
            if (!t.empty() && seen.find(t) == seen.end()) {
                printf("%s%s%s ", C_MAGENTA, t.c_str(), C_RESET);
                seen.insert(t);
            }
        }
        printf("\n");
    }
}

static void print_pareto_front(const CSRGraph& graph, const ParetoFront& front) {
    printf("\n%s%s══ PARETO FRONT (%zu non-dominated paths) ══%s\n",
           C_BOLD, C_CYAN, front.size(), C_RESET);

    printf("\n  %s%-6s  %-10s  %-10s  %-10s  %-8s%s\n",
           C_BOLD, "Path#", "Hops", "Severity", "Coverage", "Risk", C_RESET);
    printf("  %s──────  ──────────  ──────────  ──────────  ────────%s\n",
           C_GRAY, C_RESET);

    for (size_t i = 0; i < front.paths.size(); ++i) {
        const auto& p = front.paths[i];
        const char* risk_color = p.risk_score >= 3.0 ? C_RED :
                                 (p.risk_score >= 2.0 ? C_YELLOW : C_GREEN);
        printf("  %-6zu  %-10u  %-10u  %-10u  %s%-8.2f%s\n",
               i + 1, p.total_hops, p.total_severity,
               p.total_detection_coverage, risk_color, p.risk_score, C_RESET);
    }

    // Show detailed paths for first, middle, and last
    if (!front.paths.empty()) {
        print_path(graph, front.paths.front(), "SHORTEST (min hops)", C_BLUE);
        if (front.paths.size() > 1) {
            print_path(graph, front.paths.back(), "STEALTHIEST (min severity)", C_GREEN);
        }
    }
}

static void print_remediations(const std::vector<Remediation>& rems) {
    if (rems.empty()) return;

    printf("\n%s%s══ REMEDIATION RECOMMENDATIONS ══%s\n", C_BOLD, C_YELLOW, C_RESET);
    printf("\n  %s%-4s  %-40s  %-12s  %-10s  %-10s%s\n",
           C_BOLD, "Rank", "Edge", "Type", "Exposure", "Priority", C_RESET);
    printf("  %s────  ────────────────────────────────────────  "
           "────────────  ──────────  ──────────%s\n", C_GRAY, C_RESET);

    for (size_t i = 0; i < rems.size(); ++i) {
        const auto& r = rems[i];
        const char* color = i < 3 ? C_RED : (i < 7 ? C_YELLOW : C_WHITE);
        printf("  %s%-4zu  %-40s  %-12s  %-10.1f  %-10.2f%s\n",
               color, i + 1,
               r.description.c_str(),
               edge_type_to_string(r.edge_type),
               r.exposure_eliminated,
               r.priority_score,
               C_RESET);
    }
    printf("\n");
}

static void print_timing(const std::string& algo, double ms) {
    printf("  %s%-25s%s %s%10.3f ms%s\n",
           C_BOLD, algo.c_str(), C_RESET, C_GREEN, ms, C_RESET);
}

static void write_results_json(const std::string& path,
                                const CSRGraph& graph,
                                const AttackPath& bfs_path,
                                const AttackPath& dijk_path,
                                const ParetoFront& front,
                                const std::vector<Remediation>& rems,
                                double bfs_ms, double dijk_ms, double pareto_ms,
                                double omp_pareto_ms, int num_threads,
                                bool run_omp, bool serial_omp_match) {
    std::ofstream f(path);
    if (!f.is_open()) return;

    auto path_to_json = [&](const AttackPath& p) -> std::string {
        std::string s = "{";
        s += "\"hops\":" + std::to_string(p.total_hops) + ",";
        s += "\"severity\":" + std::to_string(p.total_severity) + ",";
        s += "\"coverage\":" + std::to_string(p.total_detection_coverage) + ",";
        s += "\"risk\":" + std::to_string(p.risk_score) + ",";
        s += "\"nodes\":[";
        for (size_t i = 0; i < p.nodes.size(); ++i) {
            if (i > 0) s += ",";
            s += "\"" + graph.node(p.nodes[i]).name + "\"";
        }
        s += "],\"edge_types\":[";
        for (size_t i = 0; i < p.edge_types.size(); ++i) {
            if (i > 0) s += ",";
            s += "\"" + std::string(edge_type_to_string(p.edge_types[i])) + "\"";
        }
        s += "],\"attack_techniques\":[";
        for (size_t i = 0; i < p.attack_techniques.size(); ++i) {
            if (i > 0) s += ",";
            s += "\"" + p.attack_techniques[i] + "\"";
        }
        s += "]}";
        return s;
    };

    f << "{\n";
    f << "  \"graph\": {\"nodes\": " << graph.num_nodes()
      << ", \"edges\": " << graph.num_edges() << "},\n";
    f << "  \"timing\": {\"bfs_ms\": " << bfs_ms
      << ", \"dijkstra_ms\": " << dijk_ms
      << ", \"pareto_ms\": " << pareto_ms
      << ", \"omp_pareto_ms\": " << omp_pareto_ms
      << ", \"threads\": " << num_threads << "},\n";
    if (run_omp && pareto_ms > 0.0 && omp_pareto_ms > 0.0) {
        double speedup = pareto_ms / omp_pareto_ms;
        f << "  \"parallel\": {\"speedup_vs_serial\": " << speedup
          << ", \"efficiency_vs_serial\": " << (speedup / std::max(1, num_threads))
          << ", \"correct_vs_serial\": " << (serial_omp_match ? "true" : "false") << "},\n";
    }
    f << "  \"bfs_path\": " << path_to_json(bfs_path) << ",\n";
    f << "  \"dijkstra_path\": " << path_to_json(dijk_path) << ",\n";
    f << "  \"pareto_front\": [\n";
    for (size_t i = 0; i < front.paths.size(); ++i) {
        f << "    " << path_to_json(front.paths[i]);
        if (i + 1 < front.paths.size()) f << ",";
        f << "\n";
    }
    f << "  ],\n";
    f << "  \"remediations\": [\n";
    for (size_t i = 0; i < rems.size(); ++i) {
        f << "    {\"edge\": \"" << rems[i].description
          << "\", \"type\": \"" << edge_type_to_string(rems[i].edge_type)
          << "\", \"exposure\": " << rems[i].exposure_eliminated
          << ", \"priority\": " << rems[i].priority_score << "}";
        if (i + 1 < rems.size()) f << ",";
        f << "\n";
    }
    f << "  ]\n";
    f << "}\n";
    f.close();
}

// ── Usage ───────────────────────────────────────────────────────────────────

static void print_usage(const char* prog) {
    printf("Usage: %s [options]\n\n", prog);
    printf("Options:\n");
    printf("  --input <path>      Edge CSV file or directory containing edges.csv\n");
    printf("  --nodes <path>      Node CSV file (optional, auto-detected if in same dir)\n");
    printf("  --binary <path>     Load from binary format instead of CSV\n");
    printf("  --source <id|name>  Source node (default: first entry point)\n");
    printf("  --target <id|name>  Target node (default: Domain Admins)\n");
    printf("  --algorithm <algo>  bfs, dijkstra, pareto, omp, all (default: all)\n");
    printf("  --runs <n>          Number of benchmark runs (default: 5)\n");
    printf("  --threads <n>       Number of OpenMP threads (default: auto)\n");
    printf("  --output <path>     Write results JSON to file\n");
    printf("  --verbose           Verbose output\n");
    printf("  --stats             Print graph statistics\n");
    printf("  --eval-remediate    Run counterfactual remediation evaluation\n");
    printf("  --no-remediate      Skip remediation recommendations\n");
    printf("  --help              Show this help\n");
}

// ── Main ────────────────────────────────────────────────────────────────────

int main(int argc, char* argv[]) {
    std::string input_path;
    std::string nodes_path;
    std::string binary_path;
    std::string source_str;
    std::string target_str;
    std::string algorithm = "all";
    std::string output_path;
    int num_runs = 5;
    int num_threads = 0;  // 0 = auto (OMP_NUM_THREADS or hardware default)
    bool verbose = false;
    bool show_stats = false;
    bool remediate = true;
    bool eval_remediate = false;

    // Parse arguments
    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            print_usage(argv[0]);
            return 0;
        }
        else if (strcmp(argv[i], "--input") == 0 && i + 1 < argc) input_path = argv[++i];
        else if (strcmp(argv[i], "--nodes") == 0 && i + 1 < argc) nodes_path = argv[++i];
        else if (strcmp(argv[i], "--binary") == 0 && i + 1 < argc) binary_path = argv[++i];
        else if (strcmp(argv[i], "--source") == 0 && i + 1 < argc) source_str = argv[++i];
        else if (strcmp(argv[i], "--target") == 0 && i + 1 < argc) target_str = argv[++i];
        else if (strcmp(argv[i], "--algorithm") == 0 && i + 1 < argc) algorithm = argv[++i];
        else if (strcmp(argv[i], "--output") == 0 && i + 1 < argc) output_path = argv[++i];
        else if (strcmp(argv[i], "--runs") == 0 && i + 1 < argc) {
            num_runs = std::stoi(argv[++i]);
            (void)num_runs;
        }
        else if (strcmp(argv[i], "--threads") == 0 && i + 1 < argc) num_threads = std::stoi(argv[++i]);
        else if (strcmp(argv[i], "--verbose") == 0) verbose = true;
        else if (strcmp(argv[i], "--stats") == 0) show_stats = true;
        else if (strcmp(argv[i], "--eval-remediate") == 0) eval_remediate = true;
        else if (strcmp(argv[i], "--no-remediate") == 0) remediate = false;
        else {
            fprintf(stderr, "Unknown option: %s\n", argv[i]);
            print_usage(argv[0]);
            return 1;
        }
    }

    if (input_path.empty() && binary_path.empty()) {
        print_usage(argv[0]);
        return 1;
    }

    print_banner();

    // ── Set OpenMP threads ──────────────────────────────────────────────
#ifdef SOPF_OPENMP_ENABLED
    if (num_threads > 0) {
        omp_set_num_threads(num_threads);
    } else {
        num_threads = omp_get_max_threads();
    }
    printf("  %sParallelism:%s OpenMP with %d thread(s)\n", C_BOLD, C_RESET, num_threads);
#else
    printf("  %sParallelism:%s Serial (OpenMP not enabled)\n", C_BOLD, C_RESET);
#endif

    // ── Load graph ──────────────────────────────────────────────────────
    CSRGraph graph;
    double load_ms = 0.0;

    {
        ScopedTimer t("Graph loading");
        if (!binary_path.empty()) {
            if (!graph.load_binary(binary_path)) return 1;
        } else {
            // Auto-detect: if input_path is a directory, look for edges.csv
            std::string edges_path = input_path;
            std::error_code ec;
            if (std::filesystem::is_directory(input_path, ec)) {
                std::string dir = input_path;
                if (!dir.empty() && dir.back() != '/') dir += '/';
                edges_path = dir + "edges.csv";
                if (nodes_path.empty()) nodes_path = dir + "nodes.csv";
            } else {
                // Check if nodes file exists in same directory
                if (nodes_path.empty()) {
                    size_t last_slash = input_path.rfind('/');
                    if (last_slash != std::string::npos) {
                        std::string dir = input_path.substr(0, last_slash + 1);
                        nodes_path = dir + "nodes.csv";
                    }
                }
            }
            if (!graph.load_csv(edges_path, nodes_path)) return 1;
        }
        load_ms = t.stop();
    }

    printf("  %sGraph loaded in %.3f ms%s\n", C_GREEN, load_ms, C_RESET);

    if (show_stats) graph.print_stats();

    // ── Resolve source and target ───────────────────────────────────────
    NodeId source = INVALID_NODE;
    NodeId target = INVALID_NODE;

    if (!source_str.empty()) {
        // Try numeric first
        try {
            source = static_cast<NodeId>(std::stoul(source_str));
        } catch (...) {
            source = graph.find_node_by_name(source_str);
        }
    }
    if (source == INVALID_NODE) {
        auto entries = graph.find_entry_points();
        if (!entries.empty()) {
            source = entries[0];
        } else {
            // Fallback: pick first Tier-2 User node before falling back to ID 0
            for (const auto& n : graph.all_nodes()) {
                if (n.tier == Tier::Tier2 && n.type == NodeType::User) {
                    source = n.id;
                    break;
                }
            }
            if (source == INVALID_NODE) source = 0;
        }
    }

    if (!target_str.empty()) {
        try {
            target = static_cast<NodeId>(std::stoul(target_str));
        } catch (...) {
            target = graph.find_node_by_name(target_str);
        }
    }
    if (target == INVALID_NODE) {
        auto targets = graph.find_domain_admin_targets();
        if (!targets.empty()) target = targets[0];
    }

    if (target == INVALID_NODE) {
        fprintf(stderr, C_RED "Error: Could not find target node\n" C_RESET);
        return 1;
    }

    printf("  %sSource:%s %s (%s, node %u)\n", C_BOLD, C_RESET,
           graph.node(source).name.c_str(),
           node_type_to_string(graph.node(source).type), source);
    printf("  %sTarget:%s %s (%s, node %u)\n", C_BOLD, C_RESET,
           graph.node(target).name.c_str(),
           node_type_to_string(graph.node(target).type), target);

    // ── Run algorithms ──────────────────────────────────────────────────
    AttackPath bfs_path, dijk_path;
    ParetoFront front;
    double bfs_ms = 0, dijk_ms = 0, pareto_ms = 0;

    printf("\n%s%s── Algorithm Execution ──%s\n", C_BOLD, C_CYAN, C_RESET);

    bool run_bfs    = (algorithm == "all" || algorithm == "bfs");
    bool run_dijk   = (algorithm == "all" || algorithm == "dijkstra");
    bool run_pareto = (algorithm == "all" || algorithm == "pareto");
    bool run_omp    = false;
#ifdef SOPF_OPENMP_ENABLED
    run_omp = (algorithm == "all" || algorithm == "omp" || algorithm == "pareto_omp");
#endif

    if (run_bfs) {
        ScopedTimer t("BFS");
        bfs_path = bfs_shortest_path(graph, source, target);
        bfs_ms = t.stop();
        print_timing("BFS shortest path", bfs_ms);
    }

    if (run_dijk) {
        ScopedTimer t("Dijkstra");
        dijk_path = dijkstra_min_severity(graph, source, target);
        dijk_ms = t.stop();
        print_timing("Dijkstra min-severity", dijk_ms);
    }

    if (run_pareto) {
        ScopedTimer t("Pareto search");
        front = serial_pareto_search(graph, source, target);
        pareto_ms = t.stop();
        print_timing("Pareto label-setting (serial)", pareto_ms);
    }

    // ── OpenMP Parallel Pareto ──────────────────────────────────────────
    ParetoFront omp_front;
    double omp_pareto_ms = 0;
    double omp_expand_ms = 0, omp_merge_ms = 0;
    size_t omp_labels = 0, omp_pruned = 0, omp_levels = 0, omp_max_frontier = 0;
    bool serial_omp_match = true;

#ifdef SOPF_OPENMP_ENABLED
    if (run_omp) {
        ScopedTimer t("OMP Pareto search");
        omp_front = omp_pareto_search_with_stats(graph, source, target, num_threads,
                                                  omp_expand_ms, omp_merge_ms,
                                                  omp_labels, omp_pruned,
                                                  omp_levels, omp_max_frontier);
        omp_pareto_ms = t.stop();
        print_timing("Pareto label-setting (OpenMP)", omp_pareto_ms);
    }
#endif

    // ── Display results ─────────────────────────────────────────────────
    printf("\n%s%s══════════════════════════════════════════════════════════╗%s\n",
           C_BOLD, C_CYAN, C_RESET);
    printf("%s%s   RESULTS                                                ║%s\n",
           C_BOLD, C_CYAN, C_RESET);
    printf("%s%s══════════════════════════════════════════════════════════╝%s\n",
           C_BOLD, C_CYAN, C_RESET);

    if (run_bfs)  print_path(graph, bfs_path, "BFS SHORTEST PATH", C_BLUE);
    if (run_dijk) print_path(graph, dijk_path, "DIJKSTRA MIN-SEVERITY PATH", C_GREEN);

    if (run_pareto && !front.empty()) {
        print_pareto_front(graph, front);

        // Validate Pareto front
        if (validate_pareto_front(front)) {
            printf("  %s✓ Pareto front validated: no dominated solutions%s\n",
                   C_GREEN, C_RESET);
        } else {
            printf("  %s✗ WARNING: Dominated solutions found in Pareto front!%s\n",
                   C_RED, C_RESET);
        }

        // Compare BFS vs stealthiest path
        if (!front.paths.empty() && run_bfs && !bfs_path.nodes.empty()) {
            const auto& stealthiest = front.paths.back();  // lowest severity
            printf("\n  %s── Trade-off Analysis ──%s\n", C_BOLD, C_RESET);
            printf("  Shortest path:    %u hops, severity %u, risk %.2f\n",
                   bfs_path.total_hops, bfs_path.total_severity, bfs_path.risk_score);
            printf("  Stealthiest path: %u hops, severity %u, risk %.2f\n",
                   stealthiest.total_hops, stealthiest.total_severity, stealthiest.risk_score);

            if (bfs_path.total_severity > 0) {
                double sev_reduction = 100.0 * (1.0 -
                    static_cast<double>(stealthiest.total_severity) / bfs_path.total_severity);
                int extra_hops = static_cast<int>(stealthiest.total_hops) -
                                 static_cast<int>(bfs_path.total_hops);
                printf("  %s→ Severity reduced by %.1f%% at the cost of %d extra hop(s)%s\n",
                       C_YELLOW, sev_reduction, extra_hops, C_RESET);
            }
        }
    }

#ifdef SOPF_OPENMP_ENABLED
    if (run_omp && !omp_front.empty()) {
        printf("\n%s%s══ OPENMP PARALLEL PARETO FRONT (%zu paths) ══%s\n",
               C_BOLD, C_MAGENTA, omp_front.size(), C_RESET);

        printf("\n  %s%-6s  %-10s  %-10s  %-10s  %-8s%s\n",
               C_BOLD, "Path#", "Hops", "Severity", "Coverage", "Risk", C_RESET);
        printf("  %s──────  ──────────  ──────────  ──────────  ────────%s\n",
               C_GRAY, C_RESET);
        for (size_t i = 0; i < omp_front.paths.size(); ++i) {
            const auto& p = omp_front.paths[i];
            const char* risk_color = p.risk_score >= 3.0 ? C_RED :
                                     (p.risk_score >= 2.0 ? C_YELLOW : C_GREEN);
            printf("  %-6zu  %-10u  %-10u  %-10u  %s%-8.2f%s\n",
                   i + 1, p.total_hops, p.total_severity,
                   p.total_detection_coverage, risk_color, p.risk_score, C_RESET);
        }

        if (validate_pareto_front(omp_front)) {
            printf("  %s✓ OMP Pareto front validated: no dominated solutions%s\n",
                   C_GREEN, C_RESET);
        } else {
            printf("  %s✗ WARNING: Dominated solutions found in OMP Pareto front!%s\n",
                   C_RED, C_RESET);
        }

        // ── Correctness comparison against serial ───────────────────────
        if (run_pareto && !front.empty()) {
            printf("\n  %s── Serial vs OpenMP Correctness ──%s\n", C_BOLD, C_RESET);
            bool match = (front.size() == omp_front.size());
            if (match) {
                for (size_t i = 0; i < front.size(); ++i) {
                    if (front.paths[i].total_hops != omp_front.paths[i].total_hops ||
                        front.paths[i].total_severity != omp_front.paths[i].total_severity ||
                        !validate_path(graph, omp_front.paths[i], source, target)) {
                        match = false;
                        break;
                    }
                }
            }
            serial_omp_match = match;
            if (match) {
                printf("  %s✓ MATCH: Serial and OpenMP fronts and path semantics verified%s\n",
                       C_GREEN, C_RESET);
            } else {
                printf("  %s⚠ MISMATCH: Serial (%zu paths) vs OpenMP (%zu paths)%s\n",
                       C_YELLOW, front.size(), omp_front.size(), C_RESET);
                printf("    Serial paths:  ");
                for (const auto& p : front.paths) printf("(%u,%u) ", p.total_hops, p.total_severity);
                printf("\n    OpenMP paths:  ");
                for (const auto& p : omp_front.paths) printf("(%u,%u) ", p.total_hops, p.total_severity);
                printf("\n");
            }

            // Speedup
            if (pareto_ms > 0 && omp_pareto_ms > 0) {
                double speedup = pareto_ms / omp_pareto_ms;
                double efficiency = speedup / num_threads;
                printf("\n  %s── Parallel Performance ──%s\n", C_BOLD, C_RESET);
                printf("  Serial time:    %10.3f ms\n", pareto_ms);
                printf("  OpenMP time:    %10.3f ms (%d threads)\n", omp_pareto_ms, num_threads);
                printf("  %sSpeedup:        %10.2fx%s\n",
                       speedup >= 1.0 ? C_GREEN : C_RED, speedup, C_RESET);
                printf("  Efficiency:     %10.2f%%\n", efficiency * 100.0);
                printf("  Expand time:    %10.3f ms (%.1f%%)\n",
                       omp_expand_ms, 100.0 * omp_expand_ms / omp_pareto_ms);
                printf("  Merge time:     %10.3f ms (%.1f%%)\n",
                       omp_merge_ms, 100.0 * omp_merge_ms / omp_pareto_ms);
                printf("  Labels:         %10zu processed, %zu pruned\n",
                       omp_labels, omp_pruned);
                printf("  Frontier:       %10zu levels, max size %zu\n",
                       omp_levels, omp_max_frontier);
            }
        } else if (verbose) {
            printf("  %sOMP Stats:%s %zu levels, max frontier %zu, %zu labels processed\n",
                   C_GRAY, C_RESET, omp_levels, omp_max_frontier, omp_labels);
        }

        // Show stealthiest from OMP front
        if (omp_front.paths.size() > 1) {
            print_path(graph, omp_front.paths.back(), "OMP STEALTHIEST PATH", C_GREEN);
        }
    }
#endif

    // ── Remediation ranking ─────────────────────────────────────────────
    std::vector<Remediation> rems;
    // Use OMP front if available and serial front is empty
    const ParetoFront& best_front = (!front.empty()) ? front :
                                    (!omp_front.empty()) ? omp_front : front;
    if (remediate && !best_front.empty()) {
        if (eval_remediate) {
            ScopedTimer t("Counterfactual remediation");
#ifdef SOPF_OPENMP_ENABLED
            if (run_omp) {
                rems = evaluate_remediations_omp(graph, best_front, source, target, 20, num_threads);
                print_timing("Remediation eval (OpenMP)", t.stop());
            } else
#endif
            {
                rems = evaluate_remediations_serial(graph, best_front, source, target, 20);
                print_timing("Remediation eval (serial)", t.stop());
            }
        } else {
            ScopedTimer t("Remediation ranking");
            rems = remediation_rank(graph, best_front, source, target);
            print_timing("Remediation ranking", t.stop());
        }
        print_remediations(rems);
    }

    // ── Timing summary ──────────────────────────────────────────────────
    printf("\n%s%s── Timing Summary ──%s\n", C_BOLD, C_CYAN, C_RESET);
    printf("  Graph load:         %10.3f ms\n", load_ms);
    if (run_bfs)    printf("  BFS:                %10.3f ms\n", bfs_ms);
    if (run_dijk)   printf("  Dijkstra:           %10.3f ms\n", dijk_ms);
    if (run_pareto) printf("  Pareto (serial):    %10.3f ms\n", pareto_ms);
#ifdef SOPF_OPENMP_ENABLED
    if (run_omp)    printf("  Pareto (OpenMP/%d): %10.3f ms\n", num_threads, omp_pareto_ms);
#endif
    if (run_pareto && pareto_ms > 0 && bfs_ms > 0) {
        printf("  Pareto/BFS ratio:   %10.2fx\n", pareto_ms / bfs_ms);
    }
#ifdef SOPF_OPENMP_ENABLED
    if (run_omp && run_pareto && omp_pareto_ms > 0 && pareto_ms > 0) {
        printf("  Speedup (serial→OMP): %8.2fx\n", pareto_ms / omp_pareto_ms);
    }
#endif
    printf("  Peak memory:        %10zu KB\n", peak_rss_kb());

    // ── Write JSON output ───────────────────────────────────────────────
    if (!output_path.empty()) {
        write_results_json(output_path, graph, bfs_path, dijk_path, best_front, rems,
                           bfs_ms, dijk_ms, pareto_ms, omp_pareto_ms,
                           num_threads, run_omp, serial_omp_match);
        printf("\n  %s✓ Results written to %s%s\n", C_GREEN, output_path.c_str(), C_RESET);
    }

    printf("\n");
    return 0;
}
