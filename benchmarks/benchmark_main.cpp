// ============================================================================
// SOPF — Benchmark Harness (Phase 2: OpenMP scaling)
//
// Runs BFS, Dijkstra, Serial Pareto, and OpenMP Pareto across multiple graph
// sizes and thread counts.  Reports timing statistics and speedup/efficiency.
//
// Usage:
//   ./sopf_bench --data-dir ../data --sizes tiny,small,medium --runs 5
//   ./sopf_bench --data-dir ../data --sizes medium,large --threads 1,2,4,8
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

#ifdef SOPF_OPENMP_ENABLED
#include <omp.h>
#endif

using namespace sopf;

#define C_RESET  "\033[0m"
#define C_BOLD   "\033[1m"
#define C_GREEN  "\033[32m"
#define C_CYAN   "\033[36m"
#define C_YELLOW "\033[33m"
#define C_MAGENTA "\033[35m"
#define C_RED    "\033[31m"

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
    printf("  %-30s  median: %10.3f ms  mean: %10.3f ms  IQR: %8.3f ms  "
           "stddev: %8.3f ms\n",
           label, median(times), mean(times), iqr(times), stddev(times));
}

static std::vector<std::string> split_comma(const std::string& s) {
    std::vector<std::string> result;
    std::string token;
    for (char c : s) {
        if (c == ',') {
            if (!token.empty()) result.push_back(token);
            token.clear();
        } else {
            token += c;
        }
    }
    if (!token.empty()) result.push_back(token);
    return result;
}

static std::vector<int> parse_int_list(const std::string& s) {
    std::vector<int> result;
    for (const auto& tok : split_comma(s)) {
        result.push_back(std::stoi(tok));
    }
    return result;
}

int main(int argc, char* argv[]) {
    std::string data_dir = "../data";
    std::string sizes_str = "tiny,small,medium";
    std::string threads_str = "1,2,4,8";
    int num_runs = 5;
    std::string output_csv;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--data-dir") == 0 && i + 1 < argc) data_dir = argv[++i];
        else if (strcmp(argv[i], "--sizes") == 0 && i + 1 < argc) sizes_str = argv[++i];
        else if (strcmp(argv[i], "--threads") == 0 && i + 1 < argc) threads_str = argv[++i];
        else if (strcmp(argv[i], "--runs") == 0 && i + 1 < argc) num_runs = std::stoi(argv[++i]);
        else if (strcmp(argv[i], "--output") == 0 && i + 1 < argc) output_csv = argv[++i];
    }

    auto sizes = split_comma(sizes_str);
    auto thread_counts = parse_int_list(threads_str);

    printf(C_BOLD C_CYAN "\n═══════════════════════════════════════════════════════\n");
    printf("  SOPF Benchmark Suite (Phase 2 — OpenMP Scaling)\n");
    printf("  Runs: %d  │  Sizes: %s  │  Threads: %s\n",
           num_runs, sizes_str.c_str(), threads_str.c_str());
    printf("═══════════════════════════════════════════════════════\n\n" C_RESET);

    // Open CSV output
    std::ofstream csv_out;
    if (!output_csv.empty()) {
        csv_out.open(output_csv);
        csv_out << "dataset,nodes,edges,algorithm,threads,median_ms,mean_ms,"
                   "iqr_ms,stddev_ms,pareto_size,peak_mem_kb,speedup,efficiency\n";
    }

    for (const auto& size : sizes) {
        std::string edges_path = data_dir + "/" + size + "/edges.csv";
        std::string nodes_path = data_dir + "/" + size + "/nodes.csv";

        printf(C_BOLD "══ %s ══" C_RESET "\n", size.c_str());

        CSRGraph graph;
        {
            ScopedTimer t("load");
            if (!graph.load_csv(edges_path, nodes_path)) {
                printf("  " C_YELLOW "Skipping (file not found)" C_RESET "\n\n");
                continue;
            }
        }

        auto entries = graph.find_entry_points();
        auto targets = graph.find_domain_admin_targets();
        NodeId source = entries.empty() ? 10 : entries[0];
        NodeId target = targets.empty() ? 0 : targets[0];

        printf("  Nodes: %zu  Edges: %zu  Source: %u  Target: %u\n",
               graph.num_nodes(), graph.num_edges(), source, target);

        // ── BFS ─────────────────────────────────────────────────────────
        auto bfs_times = run_n_times([&]() {
            bfs_shortest_path(graph, source, target);
        }, num_runs);
        print_stats("BFS", bfs_times);
        double bfs_median = median(bfs_times);

        if (csv_out.is_open()) {
            csv_out << size << "," << graph.num_nodes() << "," << graph.num_edges()
                    << ",BFS,1," << bfs_median << "," << mean(bfs_times)
                    << "," << iqr(bfs_times) << "," << stddev(bfs_times)
                    << ",1," << peak_rss_kb() << ",1.0,1.0\n";
        }

        // ── Dijkstra ────────────────────────────────────────────────────
        auto dijk_times = run_n_times([&]() {
            dijkstra_min_severity(graph, source, target);
        }, num_runs);
        print_stats("Dijkstra", dijk_times);

        if (csv_out.is_open()) {
            csv_out << size << "," << graph.num_nodes() << "," << graph.num_edges()
                    << ",Dijkstra,1," << median(dijk_times) << "," << mean(dijk_times)
                    << "," << iqr(dijk_times) << "," << stddev(dijk_times)
                    << ",1," << peak_rss_kb() << ",1.0,1.0\n";
        }

        // ── Serial Pareto ───────────────────────────────────────────────
        size_t pareto_size = 0;
        auto pareto_times = run_n_times([&]() {
            ParetoFront f = serial_pareto_search(graph, source, target);
            pareto_size = f.size();
        }, num_runs);
        print_stats("Pareto (serial)", pareto_times);
        double serial_median = median(pareto_times);
        printf("  Pareto front size: %zu\n", pareto_size);

        if (csv_out.is_open()) {
            csv_out << size << "," << graph.num_nodes() << "," << graph.num_edges()
                    << ",Pareto_Serial,1," << serial_median << "," << mean(pareto_times)
                    << "," << iqr(pareto_times) << "," << stddev(pareto_times)
                    << "," << pareto_size << "," << peak_rss_kb() << ",1.0,1.0\n";
        }

        // ── OpenMP Pareto at various thread counts ──────────────────────
#ifdef SOPF_OPENMP_ENABLED
        printf("\n  " C_BOLD C_MAGENTA "── OpenMP Scaling ──" C_RESET "\n");
        printf("  %-8s  %12s  %10s  %10s\n", "Threads", "Median (ms)", "Speedup", "Efficiency");
        printf("  ────────  ────────────  ──────────  ──────────\n");

        for (int nt : thread_counts) {
            size_t omp_psize = 0;
            auto omp_times = run_n_times([&]() {
                ParetoFront f = omp_pareto_search(graph, source, target, nt);
                omp_psize = f.size();
            }, num_runs);

            double omp_median = median(omp_times);
            double speedup = (omp_median > 0) ? serial_median / omp_median : 0.0;
            double efficiency = speedup / nt;

            const char* color = (speedup >= 0.9 * nt) ? C_GREEN :
                                (speedup >= 0.5 * nt) ? C_YELLOW : C_RED;

            printf("  %-8d  %12.3f  %s%10.2fx%s  %10.2f%%\n",
                   nt, omp_median, color, speedup, C_RESET, efficiency * 100.0);

            // Correctness check on first run
            {
                ParetoFront s = serial_pareto_search(graph, source, target);
                ParetoFront o = omp_pareto_search(graph, source, target, nt);
                bool match = (s.size() == o.size());
                if (match) {
                    for (size_t i = 0; i < s.size(); ++i) {
                        if (s.paths[i].total_hops != o.paths[i].total_hops ||
                            s.paths[i].total_severity != o.paths[i].total_severity) {
                            match = false;
                            break;
                        }
                    }
                }
                if (!match) {
                    printf("  " C_RED "⚠ CORRECTNESS MISMATCH at %d threads!" C_RESET "\n", nt);
                    printf("    Serial: %zu paths, OMP: %zu paths\n", s.size(), o.size());
                }
            }

            if (csv_out.is_open()) {
                csv_out << size << "," << graph.num_nodes() << "," << graph.num_edges()
                        << ",Pareto_OMP," << nt << "," << omp_median
                        << "," << mean(omp_times) << "," << iqr(omp_times)
                        << "," << stddev(omp_times) << "," << omp_psize
                        << "," << peak_rss_kb() << "," << speedup
                        << "," << efficiency << "\n";
            }
        }
#else
        printf("\n  " C_YELLOW "OpenMP not enabled — skipping parallel benchmarks" C_RESET "\n");
#endif

        size_t mem = peak_rss_kb();
        printf("  Peak memory: %zu KB\n\n", mem);
    }

    if (!output_csv.empty()) {
        printf(C_GREEN "Results written to %s" C_RESET "\n", output_csv.c_str());
    }
    printf(C_BOLD C_GREEN "\nBenchmarks complete." C_RESET "\n\n");
    return 0;
}
