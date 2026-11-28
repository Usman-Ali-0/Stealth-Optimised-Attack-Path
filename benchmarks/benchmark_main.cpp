// ============================================================================
// SOPF — Benchmark Harness
//
// Runs BFS, Dijkstra, and Pareto search on specified graphs with multiple
// runs and reports timing statistics (median, IQR, mean, stddev).
//
// Usage:
//   ./sopf_bench --data-dir ../data --sizes tiny,small,medium --runs 5
// ============================================================================

#include "algorithms.hpp"
#include "graph.hpp"
#include "timer.hpp"
#include "types.hpp"

#include <cstdio>
#include <cstring>
#include <fstream>
#include <functional>
#include <string>
#include <vector>

using namespace sopf;

#define C_RESET  "\033[0m"
#define C_BOLD   "\033[1m"
#define C_GREEN  "\033[32m"
#define C_CYAN   "\033[36m"
#define C_YELLOW "\033[33m"

struct BenchConfig {
    std::string name;
    std::string edges_path;
    std::string nodes_path;
};

static std::vector<double> run_n_times(std::function<void()> func, int n) {
    // Warmup
    func();

    std::vector<double> times;
    for (int i = 0; i < n; ++i) {
        ScopedTimer t;
        func();
        times.push_back(t.stop());
    }
    return times;
}

static void print_stats(const char* label, const std::vector<double>& times) {
    printf("  %-25s  median: %10.3f ms  mean: %10.3f ms  IQR: %8.3f ms  "
           "stddev: %8.3f ms\n",
           label, median(times), mean(times), iqr(times), stddev(times));
}

int main(int argc, char* argv[]) {
    std::string data_dir = "../data";
    std::string sizes_str = "tiny,small,medium";
    int num_runs = 5;
    std::string output_csv;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--data-dir") == 0 && i + 1 < argc) data_dir = argv[++i];
        else if (strcmp(argv[i], "--sizes") == 0 && i + 1 < argc) sizes_str = argv[++i];
        else if (strcmp(argv[i], "--runs") == 0 && i + 1 < argc) num_runs = std::stoi(argv[++i]);
        else if (strcmp(argv[i], "--output") == 0 && i + 1 < argc) output_csv = argv[++i];
    }

    // Parse sizes
    std::vector<std::string> sizes;
    {
        std::string s = sizes_str;
        size_t pos;
        while ((pos = s.find(',')) != std::string::npos) {
            sizes.push_back(s.substr(0, pos));
            s.erase(0, pos + 1);
        }
        sizes.push_back(s);
    }

    printf(C_BOLD C_CYAN "\n═══════════════════════════════════════════════════════\n");
    printf("  SOPF Benchmark Suite\n");
    printf("  Runs: %d  │  Sizes: %s\n", num_runs, sizes_str.c_str());
    printf("═══════════════════════════════════════════════════════\n\n" C_RESET);

    // Open CSV output
    std::ofstream csv_out;
    if (!output_csv.empty()) {
        csv_out.open(output_csv);
        csv_out << "dataset,nodes,edges,algorithm,threads,median_ms,mean_ms,"
                   "iqr_ms,stddev_ms,pareto_size,peak_mem_kb\n";
    }

    for (const auto& size : sizes) {
        std::string edges_path = data_dir + "/" + size + "/edges.csv";
        std::string nodes_path = data_dir + "/" + size + "/nodes.csv";

        printf(C_BOLD "── %s ──" C_RESET "\n", size.c_str());

        CSRGraph graph;
        {
            ScopedTimer t("load");
            if (!graph.load_csv(edges_path, nodes_path)) {
                printf("  " C_YELLOW "Skipping (file not found)" C_RESET "\n\n");
                continue;
            }
        }

        // Find source and target
        auto entries = graph.find_entry_points();
        auto targets = graph.find_domain_admin_targets();
        NodeId source = entries.empty() ? 10 : entries[0];
        NodeId target = targets.empty() ? 0 : targets[0];

        printf("  Nodes: %zu  Edges: %zu  Source: %u  Target: %u\n",
               graph.num_nodes(), graph.num_edges(), source, target);

        // BFS
        auto bfs_times = run_n_times([&]() {
            bfs_shortest_path(graph, source, target);
        }, num_runs);
        print_stats("BFS", bfs_times);

        // Dijkstra
        auto dijk_times = run_n_times([&]() {
            dijkstra_min_severity(graph, source, target);
        }, num_runs);
        print_stats("Dijkstra", dijk_times);

        // Pareto
        size_t pareto_size = 0;
        auto pareto_times = run_n_times([&]() {
            ParetoFront f = serial_pareto_search(graph, source, target);
            pareto_size = f.size();
        }, num_runs);
        print_stats("Pareto (serial)", pareto_times);
        printf("  Pareto front size: %zu\n", pareto_size);

        size_t mem = peak_rss_kb();
        printf("  Peak memory: %zu KB\n\n", mem);

        // Write CSV
        if (csv_out.is_open()) {
            csv_out << size << "," << graph.num_nodes() << "," << graph.num_edges()
                    << ",BFS,1," << median(bfs_times) << "," << mean(bfs_times)
                    << "," << iqr(bfs_times) << "," << stddev(bfs_times)
                    << ",1," << mem << "\n";
            csv_out << size << "," << graph.num_nodes() << "," << graph.num_edges()
                    << ",Dijkstra,1," << median(dijk_times) << "," << mean(dijk_times)
                    << "," << iqr(dijk_times) << "," << stddev(dijk_times)
                    << ",1," << mem << "\n";
            csv_out << size << "," << graph.num_nodes() << "," << graph.num_edges()
                    << ",Pareto,1," << median(pareto_times) << "," << mean(pareto_times)
                    << "," << iqr(pareto_times) << "," << stddev(pareto_times)
                    << "," << pareto_size << "," << mem << "\n";
        }
    }

    printf(C_BOLD C_GREEN "Benchmarks complete." C_RESET "\n\n");
    return 0;
}
