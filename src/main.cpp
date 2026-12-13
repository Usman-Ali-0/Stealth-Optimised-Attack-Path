// ============================================================================
// SOPF — Main CLI Program (Serial + OpenMP + MPI Hybrid)
//
// Usage:
//   ./sopf --input data/medium/ --algorithm all --threads 4
//   mpirun -np 4 ./sopf --input data/large/ --algorithm mpi --partition locality
//   mpirun -np 4 ./sopf --input data/large/ --algorithm all --threads 2 --eval-remediate
// ============================================================================

#include "algorithms.hpp"
#include "graph.hpp"
#include "timer.hpp"
#include "types.hpp"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <unordered_set>
#include <vector>

#ifdef SOPF_OPENMP_ENABLED
#include <omp.h>
#endif

#ifdef SOPF_MPI_ENABLED
#include <mpi.h>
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

#ifdef SOPF_MPI_ENABLED
struct MpiEnvGuard {
    int rank = 0;
    int size = 1;
    int provided = 0;
    MpiEnvGuard(int* argc, char*** argv) {
        MPI_Init_thread(argc, argv, MPI_THREAD_FUNNELED, &provided);
        MPI_Comm_rank(MPI_COMM_WORLD, &rank);
        MPI_Comm_size(MPI_COMM_WORLD, &size);
    }
    ~MpiEnvGuard() {
        int finalized = 0;
        MPI_Finalized(&finalized);
        if (!finalized) MPI_Finalize();
    }
};
#endif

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
                NodeId u = path.nodes[i];
                NodeId v = path.nodes[i + 1];
                if (u < graph.num_nodes()) {
                    for (uint32_t ei = graph.out_begin(u); ei < graph.out_end(u); ++ei) {
                        if (graph.col(ei) == v && graph.edge_type(ei) == path.edge_types[i]) {
                            sev = graph.edge_severity(ei);
                            break;
                        }
                    }
                }
                printf(" %s─[%s sev:%u]─>%s ",
                       C_GRAY, edge_type_to_string(path.edge_types[i]), sev, C_RESET);
            } else {
                printf(" %s──>%s ", C_GRAY, C_RESET);
            }
        }
    }
    printf("\n");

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

static void print_front_table(const ParetoFront& front, const char* title, const char* color) {
    printf("\n%s%s══ %s (%zu non-dominated paths) ══%s\n",
           C_BOLD, color, title, front.size(), C_RESET);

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
}

static bool fronts_equal(const ParetoFront& a, const ParetoFront& b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        if (a.paths[i].total_hops != b.paths[i].total_hops ||
            a.paths[i].total_severity != b.paths[i].total_severity) {
            return false;
        }
    }
    return true;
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
    printf("  %s%-28s%s %s%10.3f ms%s\n",
           C_BOLD, algo.c_str(), C_RESET, C_GREEN, ms, C_RESET);
}

static void write_results_json(const std::string& path,
                               const CSRGraph& graph,
                               NodeId source, NodeId target,
                               WeightProfile weight_profile,
                               const AttackPath& bfs_path,
                               const AttackPath& dijk_path,
                               const ParetoFront& front,
                               const std::vector<Remediation>& rems,
                               double bfs_ms, double dijk_ms, double pareto_ms,
                               double omp_pareto_ms, double mpi_pareto_ms,
                               int num_threads, int num_ranks,
                               const MpiParetoStats& mpi_stats,
                               bool run_omp, bool run_mpi,
                               bool serial_omp_match, bool serial_mpi_match) {
    std::ofstream f(path);
    if (!f.is_open()) return;

    auto path_to_json = [&](const AttackPath& p) -> std::string {
        std::string s = "{";
        s += "\"hops\":" + std::to_string(p.total_hops) + ",";
        s += "\"severity\":" + std::to_string(p.total_severity) + ",";
        s += "\"coverage\":" + std::to_string(p.total_detection_coverage) + ",";
        s += "\"risk\":" + std::to_string(p.risk_score) + ",";
        s += "\"node_ids\":[";
        for (size_t i = 0; i < p.nodes.size(); ++i) {
            if (i > 0) s += ",";
            s += std::to_string(p.nodes[i]);
        }
        s += "],\"nodes\":[";
        for (size_t i = 0; i < p.nodes.size(); ++i) {
            if (i > 0) s += ",";
            s += "\"" + graph.node(p.nodes[i]).name + "\"";
        }
        s += "],\"node_tiers\":[";
        for (size_t i = 0; i < p.nodes.size(); ++i) {
            if (i > 0) s += ",";
            s += "\"" + std::string(tier_to_string(graph.node(p.nodes[i]).tier)) + "\"";
        }
        s += "],\"node_types\":[";
        for (size_t i = 0; i < p.nodes.size(); ++i) {
            if (i > 0) s += ",";
            s += "\"" + std::string(node_type_to_string(graph.node(p.nodes[i]).type)) + "\"";
        }
        s += "],\"edge_types\":[";
        for (size_t i = 0; i < p.edge_types.size(); ++i) {
            if (i > 0) s += ",";
            s += "\"" + std::string(edge_type_to_string(p.edge_types[i])) + "\"";
        }
        s += "],\"edge_severities\":[";
        for (size_t i = 0; i < p.edge_types.size(); ++i) {
            if (i > 0) s += ",";
            uint8_t sev = get_default_severity(p.edge_types[i]);
            if (i + 1 < p.nodes.size()) {
                NodeId u = p.nodes[i];
                NodeId v = p.nodes[i + 1];
                for (uint32_t ei = graph.out_begin(u); ei < graph.out_end(u); ++ei) {
                    if (graph.col(ei) == v && graph.edge_type(ei) == p.edge_types[i]) {
                        sev = graph.edge_severity(ei);
                        break;
                    }
                }
            }
            s += std::to_string(sev);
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
      << ", \"edges\": " << graph.num_edges()
      << ", \"weight_profile\": \"" << weight_profile_to_string(weight_profile) << "\""
      << ", \"source\": {\"id\": " << source << ", \"name\": \"" << graph.node(source).name << "\"}"
      << ", \"target\": {\"id\": " << target << ", \"name\": \"" << graph.node(target).name << "\"}},\n";
    f << "  \"timing\": {\"bfs_ms\": " << bfs_ms
      << ", \"dijkstra_ms\": " << dijk_ms
      << ", \"pareto_ms\": " << pareto_ms
      << ", \"omp_pareto_ms\": " << omp_pareto_ms
      << ", \"mpi_pareto_ms\": " << mpi_pareto_ms
      << ", \"threads\": " << num_threads
      << ", \"ranks\": " << num_ranks << "},\n";
    if (run_omp && pareto_ms > 0.0 && omp_pareto_ms > 0.0) {
        double spd = pareto_ms / omp_pareto_ms;
        f << "  \"openmp\": {\"speedup_vs_serial\": " << spd
          << ", \"efficiency_vs_serial\": " << (spd / std::max(1, num_threads))
          << ", \"correct_vs_serial\": " << (serial_omp_match ? "true" : "false") << "},\n";
    }
    if (run_mpi) {
        double total_workers = std::max(1, num_ranks * std::max(1, num_threads));
        double spd = (pareto_ms > 0.0 && mpi_pareto_ms > 0.0) ? (pareto_ms / mpi_pareto_ms) : 0.0;
        f << "  \"mpi\": {\"partition\": \"" << partition_strategy_to_string(mpi_stats.strategy)
          << "\", \"ranks\": " << num_ranks
          << ", \"omp_threads_per_rank\": " << mpi_stats.omp_threads_per_rank
          << ", \"scatter_ms\": " << mpi_stats.scatter_ms
          << ", \"compute_ms\": " << mpi_stats.compute_ms
          << ", \"comm_ms\": " << mpi_stats.comm_ms
          << ", \"reconstruct_ms\": " << mpi_stats.reconstruct_ms
          << ", \"cross_partition_edges\": " << mpi_stats.cross_partition_edges
          << ", \"cross_edge_ratio\": " << mpi_stats.cross_edge_ratio
          << ", \"degree_load_imbalance\": " << mpi_stats.degree_load_imbalance
          << ", \"label_load_imbalance\": " << mpi_stats.label_load_imbalance
          << ", \"boundary_labels_sent\": " << mpi_stats.boundary_labels_sent
          << ", \"boundary_bytes_sent\": " << mpi_stats.boundary_bytes_sent
          << ", \"speedup_vs_serial\": " << spd
          << ", \"efficiency_vs_serial\": " << (spd / total_workers)
          << ", \"correct_vs_serial\": " << (serial_mpi_match ? "true" : "false") << "},\n";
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

static void print_usage(const char* prog) {
    printf("Usage: %s [options]\n\n", prog);
    printf("Options:\n");
    printf("  --input <path>            Edge CSV file or directory containing edges.csv\n");
    printf("  --nodes <path>            Node CSV file (optional, auto-detected if in same dir)\n");
    printf("  --binary <path>           Load from binary format instead of CSV\n");
    printf("  --source <id|name>        Source node (default: first entry point)\n");
    printf("  --target <id|name>        Target node (default: Domain Admins)\n");
    printf("  --algorithm <algo>        bfs, dijkstra, pareto, omp, mpi, all (default: all)\n");
    printf("  --runs <n>                Number of benchmark runs (default: 5)\n");
    printf("  --threads <n>             Number of OpenMP threads per rank (default: auto)\n");
    printf("  --partition <strategy>    MPI partition: hash, range, locality (default: hash)\n");
    printf("  --remediate-mode <mode>   MPI remediation load balance: static, dynamic (default: dynamic)\n");
    printf("  --weight-profile <name>   Severity profile: default, conservative, aggressive, flat\n");
    printf("  --output <path>           Write results JSON to file\n");
    printf("  --verbose                 Verbose output\n");
    printf("  --stats                   Print graph statistics\n");
    printf("  --eval-remediate          Run counterfactual remediation evaluation\n");
    printf("  --no-remediate            Skip remediation recommendations\n");
    printf("  --help                    Show this help\n");
}

int main(int argc, char* argv[]) {
    int mpi_rank = 0;
    int mpi_size = 1;
#ifdef SOPF_MPI_ENABLED
    MpiEnvGuard mpi_env(&argc, &argv);
    mpi_rank = mpi_env.rank;
    mpi_size = mpi_env.size;
#endif

    std::string input_path;
    std::string nodes_path;
    std::string binary_path;
    std::string source_str;
    std::string target_str;
    std::string algorithm = "all";
    std::string partition_str = "hash";
    std::string rem_mode_str = "dynamic";
    std::string weight_profile_str;
    std::string output_path;
    int num_runs = 5;
    int num_threads = 0;
    bool verbose = false;
    bool show_stats = false;
    bool remediate = true;
    bool eval_remediate = false;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            if (mpi_rank == 0) print_usage(argv[0]);
            return 0;
        }
        else if (strcmp(argv[i], "--input") == 0 && i + 1 < argc) input_path = argv[++i];
        else if (strcmp(argv[i], "--nodes") == 0 && i + 1 < argc) nodes_path = argv[++i];
        else if (strcmp(argv[i], "--binary") == 0 && i + 1 < argc) binary_path = argv[++i];
        else if (strcmp(argv[i], "--source") == 0 && i + 1 < argc) source_str = argv[++i];
        else if (strcmp(argv[i], "--target") == 0 && i + 1 < argc) target_str = argv[++i];
        else if (strcmp(argv[i], "--algorithm") == 0 && i + 1 < argc) algorithm = argv[++i];
        else if (strcmp(argv[i], "--partition") == 0 && i + 1 < argc) partition_str = argv[++i];
        else if (strcmp(argv[i], "--remediate-mode") == 0 && i + 1 < argc) rem_mode_str = argv[++i];
        else if (strcmp(argv[i], "--weight-profile") == 0 && i + 1 < argc) weight_profile_str = argv[++i];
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
            if (mpi_rank == 0) {
                fprintf(stderr, "Unknown option: %s\n", argv[i]);
                print_usage(argv[0]);
            }
            return 1;
        }
    }

    if (input_path.empty() && binary_path.empty()) {
        if (mpi_rank == 0) print_usage(argv[0]);
        return 1;
    }

    PartitionStrategy part_strategy = string_to_partition_strategy(partition_str);
    bool dynamic_remediation = (rem_mode_str != "static");
    bool has_weight_profile = !weight_profile_str.empty();
    WeightProfile weight_profile = string_to_weight_profile(weight_profile_str);

    if (mpi_rank == 0) print_banner();

#ifdef SOPF_OPENMP_ENABLED
    if (num_threads > 0) {
        omp_set_num_threads(num_threads);
    } else {
        num_threads = omp_get_max_threads();
    }
#else
    num_threads = 1;
#endif

    if (mpi_rank == 0) {
#ifdef SOPF_MPI_ENABLED
        printf("  %sParallelism:%s MPI %d rank(s) x OpenMP %d thread(s)/rank (partition=%s)\n",
               C_BOLD, C_RESET, mpi_size, num_threads,
               partition_strategy_to_string(part_strategy));
#elif defined(SOPF_OPENMP_ENABLED)
        printf("  %sParallelism:%s OpenMP with %d thread(s)\n", C_BOLD, C_RESET, num_threads);
#else
        printf("  %sParallelism:%s Serial (OpenMP/MPI not enabled)\n", C_BOLD, C_RESET);
#endif
    }

    // ── Load graph on Rank 0 only ───────────────────────────────────────
    CSRGraph graph;
    double load_ms = 0.0;
    int load_ok = 1;
    NodeId source = INVALID_NODE;
    NodeId target = INVALID_NODE;

    if (mpi_rank == 0) {
        ScopedTimer t("Graph loading");
        if (!binary_path.empty()) {
            if (!graph.load_binary(binary_path)) load_ok = 0;
        } else {
            std::string edges_path = input_path;
            std::error_code ec;
            if (std::filesystem::is_directory(input_path, ec)) {
                std::string dir = input_path;
                if (!dir.empty() && dir.back() != '/') dir += '/';
                edges_path = dir + "edges.csv";
                if (nodes_path.empty()) nodes_path = dir + "nodes.csv";
            } else if (nodes_path.empty()) {
                size_t last_slash = input_path.rfind('/');
                if (last_slash != std::string::npos) {
                    nodes_path = input_path.substr(0, last_slash + 1) + "nodes.csv";
                }
            }
            if (!graph.load_csv(edges_path, nodes_path)) load_ok = 0;
        }
        load_ms = t.stop();

        if (load_ok) {
            if (has_weight_profile) {
                graph.apply_weight_profile(weight_profile);
            }
            printf("  %sGraph loaded on rank 0 in %.3f ms%s%s\n", C_GREEN, load_ms,
                   has_weight_profile ? (std::string(" (weight-profile=") +
                   weight_profile_to_string(weight_profile) + ")").c_str() : "",
                   C_RESET);
            if (show_stats) graph.print_stats();

            if (!source_str.empty()) {
                try { source = static_cast<NodeId>(std::stoul(source_str)); }
                catch (...) { source = graph.find_node_by_name(source_str); }
            }
            if (source == INVALID_NODE) {
                auto entries = graph.find_entry_points();
                if (!entries.empty()) {
                    source = entries[0];
                } else {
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
                try { target = static_cast<NodeId>(std::stoul(target_str)); }
                catch (...) { target = graph.find_node_by_name(target_str); }
            }
            if (target == INVALID_NODE) {
                auto targets = graph.find_domain_admin_targets();
                if (!targets.empty()) target = targets[0];
            }
            if (target == INVALID_NODE) {
                fprintf(stderr, C_RED "Error: Could not find target node\n" C_RESET);
                load_ok = 0;
            }
        }
    }

#ifdef SOPF_MPI_ENABLED
    MPI_Bcast(&load_ok, 1, MPI_INT, 0, MPI_COMM_WORLD);
    MPI_Bcast(&source, 1, MPI_UINT32_T, 0, MPI_COMM_WORLD);
    MPI_Bcast(&target, 1, MPI_UINT32_T, 0, MPI_COMM_WORLD);
#endif
    if (!load_ok) return 1;

    if (mpi_rank == 0) {
        printf("  %sSource:%s %s (%s, node %u)\n", C_BOLD, C_RESET,
               graph.node(source).name.c_str(),
               node_type_to_string(graph.node(source).type), source);
        printf("  %sTarget:%s %s (%s, node %u)\n", C_BOLD, C_RESET,
               graph.node(target).name.c_str(),
               node_type_to_string(graph.node(target).type), target);
        printf("\n%s%s── Algorithm Execution ──%s\n", C_BOLD, C_CYAN, C_RESET);
    }

    AttackPath bfs_path, dijk_path;
    ParetoFront front, omp_front, mpi_front;
    double bfs_ms = 0, dijk_ms = 0, pareto_ms = 0;
    double omp_pareto_ms = 0, mpi_pareto_ms = 0;
    double omp_expand_ms = 0, omp_merge_ms = 0;
    size_t omp_labels = 0, omp_pruned = 0, omp_levels = 0, omp_max_frontier = 0;
    bool serial_omp_match = true;
    bool serial_mpi_match = true;
    MpiParetoStats mpi_stats;

    bool run_bfs = false, run_dijk = false, run_pareto = false;
    bool run_omp = false, run_mpi = false;
    {
        std::string cur;
        std::string list = algorithm + ",";
        for (char c : list) {
            if (c == ',') {
                if (cur == "all") {
                    run_bfs = run_dijk = run_pareto = true;
#ifdef SOPF_OPENMP_ENABLED
                    run_omp = true;
#endif
#ifdef SOPF_MPI_ENABLED
                    run_mpi = true;
#endif
                } else if (cur == "bfs") {
                    run_bfs = true;
                } else if (cur == "dijkstra") {
                    run_dijk = true;
                } else if (cur == "pareto" || cur == "serial") {
                    run_pareto = true;
                } else if (cur == "omp" || cur == "pareto_omp") {
#ifdef SOPF_OPENMP_ENABLED
                    run_omp = true;
#endif
                } else if (cur == "mpi" || cur == "hybrid" || cur == "pareto_mpi") {
#ifdef SOPF_MPI_ENABLED
                    run_mpi = true;
#endif
                } else if (!cur.empty()) {
                    if (mpi_rank == 0) {
                        fprintf(stderr, "Unknown algorithm token: %s\n", cur.c_str());
                    }
                    return 1;
                }
                cur.clear();
            } else {
                cur += c;
            }
        }
    }

    // Rank 0 single-node baselines (BFS, Dijkstra, Serial Pareto, OpenMP Pareto)
    if (mpi_rank == 0) {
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
    }

    // Collective MPI + Hybrid execution across all ranks
#ifdef SOPF_MPI_ENABLED
    if (run_mpi) {
        LocalCSRPartition part = mpi_scatter_partition(
            mpi_rank == 0 ? &graph : nullptr, part_strategy, MPI_COMM_WORLD);
        MPI_Barrier(MPI_COMM_WORLD);
        ScopedTimer t_mpi("MPI Pareto search");
        mpi_front = mpi_pareto_search_local(
            part, mpi_rank == 0 ? &graph : nullptr,
            source, target, num_threads, MPI_COMM_WORLD, &mpi_stats);
        mpi_pareto_ms = t_mpi.stop();
        if (mpi_rank == 0) {
            print_timing("Pareto label-setting (MPI+OMP)", mpi_pareto_ms);
        }
    }
#endif

    // Display results on Rank 0
    if (mpi_rank == 0) {
        printf("\n%s%s══════════════════════════════════════════════════════════╗%s\n",
               C_BOLD, C_CYAN, C_RESET);
        printf("%s%s   RESULTS                                                ║%s\n",
               C_BOLD, C_CYAN, C_RESET);
        printf("%s%s══════════════════════════════════════════════════════════╝%s\n",
               C_BOLD, C_CYAN, C_RESET);

        if (run_bfs)  print_path(graph, bfs_path, "BFS SHORTEST PATH", C_BLUE);
        if (run_dijk) print_path(graph, dijk_path, "DIJKSTRA MIN-SEVERITY PATH", C_GREEN);

        if (run_pareto && !front.empty()) {
            print_front_table(front, "SERIAL PARETO FRONT", C_CYAN);
            print_path(graph, front.paths.front(), "SHORTEST (min hops)", C_BLUE);
            if (front.paths.size() > 1) {
                print_path(graph, front.paths.back(), "STEALTHIEST (min severity)", C_GREEN);
            }
            if (validate_pareto_front(front)) {
                printf("  %s✓ Serial Pareto front validated: no dominated solutions%s\n",
                       C_GREEN, C_RESET);
            }

            if (!front.paths.empty() && run_bfs && !bfs_path.nodes.empty()) {
                const auto& stealthiest = front.paths.back();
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
            print_front_table(omp_front, "OPENMP PARALLEL PARETO FRONT", C_MAGENTA);
            if (run_pareto && !front.empty()) {
                serial_omp_match = fronts_equal(front, omp_front);
                for (const auto& p : omp_front.paths) {
                    if (!validate_path(graph, p, source, target)) serial_omp_match = false;
                }
                printf("  %s%s Serial vs OpenMP: %s%s\n",
                       serial_omp_match ? C_GREEN : C_RED,
                       serial_omp_match ? "✓" : "✗",
                       serial_omp_match ? "MATCH (semantics & costs verified)" : "MISMATCH",
                       C_RESET);
                if (pareto_ms > 0 && omp_pareto_ms > 0) {
                    double spd = pareto_ms / omp_pareto_ms;
                    printf("  OpenMP speedup: %.2fx (%.1f%% eff) | Expand %.2f ms | Merge %.2f ms | Labels %zu (%zu pruned)\n",
                           spd, 100.0 * spd / std::max(1, num_threads),
                           omp_expand_ms, omp_merge_ms, omp_labels, omp_pruned);
                }
            } else if (verbose) {
                printf("  OMP stats: %zu levels, max frontier %zu, %zu labels processed\n",
                       omp_levels, omp_max_frontier, omp_labels);
            }
        }
#endif

#ifdef SOPF_MPI_ENABLED
        if (run_mpi && !mpi_front.empty()) {
            print_front_table(mpi_front, "MPI + HYBRID PARETO FRONT", C_CYAN);
            bool mpi_valid = validate_pareto_front(mpi_front);
            for (const auto& p : mpi_front.paths) {
                if (!validate_path(graph, p, source, target)) mpi_valid = false;
            }
            if (run_pareto && !front.empty()) {
                serial_mpi_match = mpi_valid && fronts_equal(front, mpi_front);
                printf("  %s%s Serial vs MPI: %s%s\n",
                       serial_mpi_match ? C_GREEN : C_RED,
                       serial_mpi_match ? "✓" : "✗",
                       serial_mpi_match ? "MATCH (semantics & costs verified)" : "MISMATCH",
                       C_RESET);
            } else {
                serial_mpi_match = mpi_valid;
            }

            printf("\n  %s── MPI Distributed & Partition Performance ──%s\n", C_BOLD, C_RESET);
            printf("  Partition:        %s (%d ranks × %d OMP threads/rank)\n",
                   partition_strategy_to_string(mpi_stats.strategy),
                   mpi_stats.num_ranks, mpi_stats.omp_threads_per_rank);
            printf("  Cross-part edges: %zu / %zu (%.2f%%)\n",
                   mpi_stats.cross_partition_edges, mpi_stats.global_edges,
                   100.0 * mpi_stats.cross_edge_ratio);
            printf("  Load imbalance:   degree %.3f  |  label %.3f\n",
                   mpi_stats.degree_load_imbalance, mpi_stats.label_load_imbalance);
            printf("  Scatter time:     %10.3f ms\n", mpi_stats.scatter_ms);
            printf("  Compute time:     %10.3f ms (%.1f%%)\n",
                   mpi_stats.compute_ms,
                   mpi_pareto_ms > 0 ? 100.0 * mpi_stats.compute_ms / mpi_pareto_ms : 0.0);
            printf("  Comm time:        %10.3f ms (%.1f%%)\n",
                   mpi_stats.comm_ms,
                   mpi_pareto_ms > 0 ? 100.0 * mpi_stats.comm_ms / mpi_pareto_ms : 0.0);
            printf("  Reconstruct time: %10.3f ms\n", mpi_stats.reconstruct_ms);
            printf("  Boundary traffic: %zu labels (%.2f KB sent)\n",
                   mpi_stats.boundary_labels_sent,
                   static_cast<double>(mpi_stats.boundary_bytes_sent) / 1024.0);
            if (pareto_ms > 0 && mpi_pareto_ms > 0) {
                double spd = pareto_ms / mpi_pareto_ms;
                printf("  %sSpeedup vs Serial: %.2fx%s\n",
                       spd >= 1.0 ? C_GREEN : C_YELLOW, spd, C_RESET);
            }
            if (verbose) {
                printf("  Frontier: %zu levels, max global size %zu, total labels %zu (%zu pruned)\n",
                       mpi_stats.frontier_levels, mpi_stats.max_frontier_size,
                       mpi_stats.total_labels_processed, mpi_stats.total_labels_pruned);
            }
        }
#endif
    }

    // ── Remediation ranking (collective when MPI + --eval-remediate) ─────
    const ParetoFront& best_front = (!front.empty()) ? front :
                                    (!omp_front.empty()) ? omp_front : mpi_front;
    std::vector<Remediation> rems;
    MpiRemediationStats mpi_rem_stats;

    if (remediate) {
        int has_front = 0;
        if (mpi_rank == 0) has_front = best_front.empty() ? 0 : 1;
#ifdef SOPF_MPI_ENABLED
        MPI_Bcast(&has_front, 1, MPI_INT, 0, MPI_COMM_WORLD);
#endif
        if (has_front) {
            if (eval_remediate) {
#ifdef SOPF_MPI_ENABLED
                if (run_mpi) {
                    ParetoFront bcast_front = best_front;
                    // Broadcast candidate front count/paths via helper wrapper on all ranks
                    // If mpi_front was run collectively, all ranks already hold mpi_front.
                    if (bcast_front.empty() && !mpi_front.empty()) bcast_front = mpi_front;
                    uint32_t nf = (mpi_rank == 0) ? static_cast<uint32_t>(best_front.paths.size()) : 0;
                    MPI_Bcast(&nf, 1, MPI_UINT32_T, 0, MPI_COMM_WORLD);
                    if (mpi_size > 1 && mpi_front.empty() && nf > 0) {
                        // Fall back cleanly if mpi_front wasn't populated
                        bcast_front = mpi_front;
                    }
                    if (!mpi_front.empty()) bcast_front = mpi_front;
                    ScopedTimer t_rem("MPI Remediation");
                    rems = evaluate_remediations_mpi(
                        mpi_rank == 0 ? &graph : nullptr,
                        bcast_front, source, target,
                        dynamic_remediation, 20, num_threads, MPI_COMM_WORLD, &mpi_rem_stats);
                    double r_ms = t_rem.stop();
                    if (mpi_rank == 0) {
                        print_timing(dynamic_remediation ? "Remediation eval (MPI dynamic)"
                                                         : "Remediation eval (MPI static)", r_ms);
                        printf("  Remediation imbalance: %.3f (max=%.3f ms, avg=%.3f ms, comm=%.3f ms)\n",
                               mpi_rem_stats.load_imbalance, mpi_rem_stats.max_rank_ms,
                               mpi_rem_stats.avg_rank_ms, mpi_rem_stats.comm_ms);
                    }
                } else
#endif
                if (mpi_rank == 0) {
                    ScopedTimer t_rem("Remediation");
#ifdef SOPF_OPENMP_ENABLED
                    if (run_omp) {
                        rems = evaluate_remediations_omp(graph, best_front, source, target, 20, num_threads);
                        print_timing("Remediation eval (OpenMP)", t_rem.stop());
                    } else
#endif
                    {
                        rems = evaluate_remediations_serial(graph, best_front, source, target, 20);
                        print_timing("Remediation eval (serial)", t_rem.stop());
                    }
                }
            } else if (mpi_rank == 0) {
                ScopedTimer t_rem("Remediation ranking");
                rems = remediation_rank(graph, best_front, source, target);
                print_timing("Remediation ranking", t_rem.stop());
            }
            if (mpi_rank == 0) print_remediations(rems);
        }
    }

    // ── Distributed Memory & Summary ────────────────────────────────────
    size_t my_peak = peak_rss_kb();
    size_t max_rank_peak = my_peak;
    size_t sum_rank_peak = my_peak;
#ifdef SOPF_MPI_ENABLED
    uint64_t lp = my_peak, mxp = 0, smp = 0;
    MPI_Reduce(&lp, &mxp, 1, MPI_UINT64_T, MPI_MAX, 0, MPI_COMM_WORLD);
    MPI_Reduce(&lp, &smp, 1, MPI_UINT64_T, MPI_SUM, 0, MPI_COMM_WORLD);
    max_rank_peak = static_cast<size_t>(mxp);
    sum_rank_peak = static_cast<size_t>(smp);
#endif

    if (mpi_rank == 0) {
        printf("\n%s%s── Timing Summary ──%s\n", C_BOLD, C_CYAN, C_RESET);
        printf("  Graph load (rank 0): %10.3f ms\n", load_ms);
        if (run_bfs)    printf("  BFS:                 %10.3f ms\n", bfs_ms);
        if (run_dijk)   printf("  Dijkstra:            %10.3f ms\n", dijk_ms);
        if (run_pareto) printf("  Pareto (serial):     %10.3f ms\n", pareto_ms);
#ifdef SOPF_OPENMP_ENABLED
        if (run_omp)    printf("  Pareto (OpenMP/%d):  %10.3f ms\n", num_threads, omp_pareto_ms);
#endif
#ifdef SOPF_MPI_ENABLED
        if (run_mpi)    printf("  Pareto (MPI %dx%d):   %10.3f ms\n", mpi_size, num_threads, mpi_pareto_ms);
#endif
        printf("  Max rank peak RSS:   %10zu KB\n", max_rank_peak);
        if (mpi_size > 1) printf("  Sum ranks peak RSS:  %10zu KB\n", sum_rank_peak);

        if (!output_path.empty()) {
            write_results_json(output_path, graph, source, target, weight_profile,
                               bfs_path, dijk_path, best_front, rems,
                               bfs_ms, dijk_ms, pareto_ms, omp_pareto_ms, mpi_pareto_ms,
                               num_threads, mpi_size, mpi_stats,
                               run_omp, run_mpi, serial_omp_match, serial_mpi_match);
            printf("\n  %s✓ Results written to %s%s\n", C_GREEN, output_path.c_str(), C_RESET);
        }
        printf("\n");
    }

    return 0;
}
