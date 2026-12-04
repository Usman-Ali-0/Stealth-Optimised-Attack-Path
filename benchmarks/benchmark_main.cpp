// ============================================================================
// SOPF — Benchmark Harness (Phase 2: Reproducible OpenMP Scaling & Validation)
//
// Runs BFS, Dijkstra, Serial Pareto, OpenMP Pareto (1/2/4/8 threads), and
// optionally counterfactual remediation evaluation across graph sizes.
//
// Addresses all reproducibility & correctness requirements:
//   - Verifies exact Pareto front parity AND path semantics vs serial baseline
//   - Exits non-zero if any correctness mismatch occurs
//   - Records individual run samples alongside median/mean/IQR/stddev
//   - Reports speedup & efficiency against BOTH Serial and OMP-1-thread
//   - Logs OpenMP internal phase breakdown (expand ms, merge ms, labels, levels)
//   - Captures process RSS after load + peak RSS (VmHWM) and provenance
//
// Usage:
//   ./sopf_bench --data-dir ../data --sizes tiny,small,medium,large
//       --threads 1,2,4,8 --runs 5
//       --output ../benchmarks/results/phase2_summary.csv
//       --samples-output ../benchmarks/results/phase2_samples.csv
// ============================================================================

#include "algorithms.hpp"
#include "graph.hpp"
#include "timer.hpp"
#include "types.hpp"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <functional>
#include <string>
#include <thread>
#include <vector>

#ifdef SOPF_OPENMP_ENABLED
#include <omp.h>
#endif

using namespace sopf;

#define C_RESET   "\033[0m"
#define C_BOLD    "\033[1m"
#define C_GREEN   "\033[32m"
#define C_CYAN    "\033[36m"
#define C_YELLOW  "\033[33m"
#define C_MAGENTA "\033[35m"
#define C_RED     "\033[31m"

static std::vector<double> run_n_times(std::function<void()> func, int n) {
    func();  // warmup run
    std::vector<double> times;
    times.reserve(static_cast<size_t>(n));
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

static bool verify_front_parity_and_semantics(const CSRGraph& graph,
                                              const ParetoFront& ref,
                                              const ParetoFront& cand,
                                              NodeId source,
                                              NodeId target) {
    if (!validate_pareto_front(cand)) return false;
    if (ref.size() != cand.size()) return false;
    for (size_t i = 0; i < ref.size(); ++i) {
        if (ref.paths[i].total_hops != cand.paths[i].total_hops ||
            ref.paths[i].total_severity != cand.paths[i].total_severity) {
            return false;
        }
        if (!validate_path(graph, cand.paths[i], source, target)) {
            return false;
        }
    }
    return true;
}

static NodeId pick_default_source(const CSRGraph& graph) {
    auto entries = graph.find_entry_points();
    if (!entries.empty()) return entries[0];
    for (const auto& n : graph.all_nodes()) {
        if (n.tier == Tier::Tier2 && n.type == NodeType::User) return n.id;
    }
    return 0;
}

static std::string getenv_or(const char* name, const char* fallback) {
    const char* val = std::getenv(name);
    return (val && *val) ? std::string(val) : std::string(fallback);
}

int main(int argc, char* argv[]) {
    std::string data_dir = "../data";
    std::string sizes_str = "tiny,small,medium,large";
    std::string threads_str = "1,2,4,8";
    std::string output_csv;
    std::string samples_csv;
    std::string single_algo = "all";  // all | bfs | dijkstra | serial | omp
    int single_threads = 1;
    int num_runs = 5;
    bool bench_remediation = false;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--data-dir") == 0 && i + 1 < argc) data_dir = argv[++i];
        else if (strcmp(argv[i], "--sizes") == 0 && i + 1 < argc) sizes_str = argv[++i];
        else if (strcmp(argv[i], "--threads") == 0 && i + 1 < argc) threads_str = argv[++i];
        else if (strcmp(argv[i], "--runs") == 0 && i + 1 < argc) num_runs = std::stoi(argv[++i]);
        else if (strcmp(argv[i], "--output") == 0 && i + 1 < argc) output_csv = argv[++i];
        else if (strcmp(argv[i], "--samples-output") == 0 && i + 1 < argc) samples_csv = argv[++i];
        else if (strcmp(argv[i], "--single-algo") == 0 && i + 1 < argc) single_algo = argv[++i];
        else if (strcmp(argv[i], "--single-threads") == 0 && i + 1 < argc) single_threads = std::stoi(argv[++i]);
        else if (strcmp(argv[i], "--bench-remediation") == 0) bench_remediation = true;
    }

    auto sizes = split_comma(sizes_str);
    auto thread_counts = parse_int_list(threads_str);
    const unsigned hw_threads = std::thread::hardware_concurrency();
    const std::string omp_bind = getenv_or("OMP_PROC_BIND", "unset");
    const std::string omp_places = getenv_or("OMP_PLACES", "unset");

    printf(C_BOLD C_CYAN "\n═══════════════════════════════════════════════════════\n");
    printf("  SOPF Benchmark Suite (Phase 2 — OpenMP Scaling)\n");
    printf("  Runs: %d (+1 warmup) │ Sizes: %s │ Threads: %s\n",
           num_runs, sizes_str.c_str(), threads_str.c_str());
    printf("  Hardware threads: %u │ OMP_PROC_BIND=%s │ OMP_PLACES=%s\n",
           hw_threads, omp_bind.c_str(), omp_places.c_str());
    printf("═══════════════════════════════════════════════════════\n\n" C_RESET);

    std::ofstream csv_out;
    if (!output_csv.empty()) {
        csv_out.open(output_csv);
        csv_out << "dataset,nodes,edges,source,target,algorithm,threads,runs,"
                   "median_ms,mean_ms,iqr_ms,stddev_ms,pareto_size,"
                   "rss_after_load_kb,peak_rss_kb,speedup_vs_serial,efficiency_vs_serial,"
                   "speedup_vs_omp1,efficiency_vs_omp1,expand_ms,merge_ms,"
                   "labels_processed,labels_pruned,frontier_levels,max_frontier,"
                   "correctness\n";
    }

    std::ofstream samples_out;
    if (!samples_csv.empty()) {
        samples_out.open(samples_csv);
        samples_out << "dataset,source,target,algorithm,threads,run_idx,time_ms,current_rss_kb\n";
    }

    auto write_samples = [&](const std::string& ds, NodeId src, NodeId dst,
                             const std::string& algo, int threads,
                             const std::vector<double>& times) {
        if (!samples_out.is_open()) return;
        size_t rss = current_rss_kb();
        for (size_t r = 0; r < times.size(); ++r) {
            samples_out << ds << "," << src << "," << dst << ","
                        << algo << "," << threads << "," << (r + 1) << ","
                        << times[r] << "," << rss << "\n";
        }
    };

    bool all_correct = true;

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
        const size_t rss_load_kb = current_rss_kb();

        auto targets = graph.find_domain_admin_targets();
        NodeId source = pick_default_source(graph);
        NodeId target = targets.empty() ? 0 : targets[0];

        printf("  Nodes: %zu  Edges: %zu  Source: %u (%s)  Target: %u (%s)\n",
               graph.num_nodes(), graph.num_edges(),
               source, graph.node(source).name.c_str(),
               target, graph.node(target).name.c_str());
        printf("  RSS after graph load: %zu KB\n", rss_load_kb);

        double serial_median = 0.0;
        ParetoFront serial_ref;
        size_t pareto_size = 0;

        // ── BFS ─────────────────────────────────────────────────────────
        if (single_algo == "all" || single_algo == "bfs") {
            bool bfs_ok = true;
            auto bfs_times = run_n_times([&]() {
                AttackPath p = bfs_shortest_path(graph, source, target);
                if (!p.nodes.empty() && !validate_path(graph, p, source, target)) bfs_ok = false;
            }, num_runs);
            if (!bfs_ok) all_correct = false;
            print_stats("BFS", bfs_times);
            write_samples(size, source, target, "BFS", 1, bfs_times);
            if (csv_out.is_open()) {
                csv_out << size << "," << graph.num_nodes() << "," << graph.num_edges()
                        << "," << source << "," << target << ",BFS,1," << num_runs << ","
                        << median(bfs_times) << "," << mean(bfs_times) << ","
                        << iqr(bfs_times) << "," << stddev(bfs_times) << ",1,"
                        << rss_load_kb << "," << peak_rss_kb()
                        << ",1.0,1.0,1.0,1.0,0,0,0,0,0,0,"
                        << (bfs_ok ? "PASS" : "FAIL") << "\n";
            }
        }

        // ── Dijkstra ────────────────────────────────────────────────────
        if (single_algo == "all" || single_algo == "dijkstra") {
            bool dijk_ok = true;
            auto dijk_times = run_n_times([&]() {
                AttackPath p = dijkstra_min_severity(graph, source, target);
                if (!p.nodes.empty() && !validate_path(graph, p, source, target)) dijk_ok = false;
            }, num_runs);
            if (!dijk_ok) all_correct = false;
            print_stats("Dijkstra", dijk_times);
            write_samples(size, source, target, "Dijkstra", 1, dijk_times);
            if (csv_out.is_open()) {
                csv_out << size << "," << graph.num_nodes() << "," << graph.num_edges()
                        << "," << source << "," << target << ",Dijkstra,1," << num_runs << ","
                        << median(dijk_times) << "," << mean(dijk_times) << ","
                        << iqr(dijk_times) << "," << stddev(dijk_times) << ",1,"
                        << rss_load_kb << "," << peak_rss_kb()
                        << ",1.0,1.0,1.0,1.0,0,0,0,0,0,0,"
                        << (dijk_ok ? "PASS" : "FAIL") << "\n";
            }
        }

        // ── Serial Pareto ───────────────────────────────────────────────
        if (single_algo == "all" || single_algo == "serial") {
            auto pareto_times = run_n_times([&]() {
                serial_ref = serial_pareto_search(graph, source, target);
                pareto_size = serial_ref.size();
            }, num_runs);
            bool serial_ok = validate_pareto_front(serial_ref);
            for (const auto& p : serial_ref.paths) {
                if (!validate_path(graph, p, source, target)) serial_ok = false;
            }
            if (!serial_ok) all_correct = false;

            print_stats("Pareto (serial)", pareto_times);
            serial_median = median(pareto_times);
            printf("  Pareto front size: %zu  (validation: %s)\n",
                   pareto_size, serial_ok ? "PASS" : "FAIL");
            write_samples(size, source, target, "Pareto_Serial", 1, pareto_times);

            if (csv_out.is_open()) {
                csv_out << size << "," << graph.num_nodes() << "," << graph.num_edges()
                        << "," << source << "," << target << ",Pareto_Serial,1," << num_runs << ","
                        << serial_median << "," << mean(pareto_times) << ","
                        << iqr(pareto_times) << "," << stddev(pareto_times) << ","
                        << pareto_size << "," << rss_load_kb << "," << peak_rss_kb()
                        << ",1.0,1.0,1.0,1.0,0,0,0,0,0,0,"
                        << (serial_ok ? "PASS" : "FAIL") << "\n";
            }
        } else {
            serial_ref = serial_pareto_search(graph, source, target);
            pareto_size = serial_ref.size();
        }

        // ── OpenMP Pareto at thread sweep (or single isolated thread) ───
#ifdef SOPF_OPENMP_ENABLED
        if (single_algo == "all" || single_algo == "omp") {
            std::vector<int> run_threads = (single_algo == "omp")
                ? std::vector<int>{single_threads}
                : thread_counts;

            double omp1_median = 0.0;

            printf("\n  " C_BOLD C_MAGENTA "── OpenMP Scaling ──" C_RESET "\n");
            printf("  %-8s  %11s  %11s  %10s  %11s  %10s  %s\n",
                   "Threads", "Median(ms)", "Spd(Serial)", "Eff(Ser)",
                   "Spd(OMP1)", "Eff(OMP1)", "Valid");
            printf("  ────────  ───────────  ───────────  ──────────  ───────────  ──────────  ─────\n");

            for (int nt : run_threads) {
                double exp_ms = 0, mrg_ms = 0;
                size_t labels_proc = 0, labels_pruned = 0, levels = 0, max_f = 0;
                ParetoFront omp_sample;

                auto omp_times = run_n_times([&]() {
                    omp_sample = omp_pareto_search_with_stats(
                        graph, source, target, nt,
                        exp_ms, mrg_ms, labels_proc, labels_pruned, levels, max_f);
                }, num_runs);

                bool correct = verify_front_parity_and_semantics(
                    graph, serial_ref, omp_sample, source, target);
                if (!correct) all_correct = false;

                double omp_median = median(omp_times);
                if (nt == 1 || omp1_median == 0.0) omp1_median = omp_median;

                double spd_ser = (serial_median > 0 && omp_median > 0) ? serial_median / omp_median : 0.0;
                double eff_ser = spd_ser / nt;
                double spd_omp1 = (omp1_median > 0 && omp_median > 0) ? omp1_median / omp_median : 0.0;
                double eff_omp1 = spd_omp1 / nt;

                const char* color = (spd_ser >= 0.9 * nt || spd_omp1 >= 0.9 * nt) ? C_GREEN :
                                    (spd_ser >= 0.5 * nt || spd_omp1 >= 0.5 * nt) ? C_YELLOW : C_RED;

                printf("  %-8d  %11.3f  %s%10.2fx%s  %9.2f%%  %10.2fx  %9.2f%%  %s%s%s\n",
                       nt, omp_median, color, spd_ser, C_RESET, eff_ser * 100.0,
                       spd_omp1, eff_omp1 * 100.0,
                       correct ? C_GREEN : C_RED, correct ? "PASS" : "FAIL", C_RESET);

                if (!correct) {
                    printf("  " C_RED "✗ CORRECTNESS FAILURE at %d threads! Serial=%zu OMP=%zu" C_RESET "\n",
                           nt, serial_ref.size(), omp_sample.size());
                }

                write_samples(size, source, target, "Pareto_OMP", nt, omp_times);
                if (csv_out.is_open()) {
                    csv_out << size << "," << graph.num_nodes() << "," << graph.num_edges()
                            << "," << source << "," << target << ",Pareto_OMP," << nt
                            << "," << num_runs << "," << omp_median << "," << mean(omp_times)
                            << "," << iqr(omp_times) << "," << stddev(omp_times)
                            << "," << omp_sample.size() << "," << rss_load_kb
                            << "," << peak_rss_kb() << "," << spd_ser << "," << eff_ser
                            << "," << spd_omp1 << "," << eff_omp1 << "," << exp_ms
                            << "," << mrg_ms << "," << labels_proc << "," << labels_pruned
                            << "," << levels << "," << max_f << ","
                            << (correct ? "PASS" : "FAIL") << "\n";
                }
            }

            // Optional counterfactual remediation scaling check
            if (bench_remediation && !serial_ref.empty()) {
                printf("\n  " C_BOLD C_CYAN "── Counterfactual Remediation Scaling ──" C_RESET "\n");
                std::vector<Remediation> rem_ref;
                auto rem_ser_times = run_n_times([&]() {
                    rem_ref = evaluate_remediations_serial(graph, serial_ref, source, target, 20);
                }, num_runs);
                double rem_ser_med = median(rem_ser_times);
                print_stats("Remediation (serial)", rem_ser_times);
                write_samples(size, source, target, "Remediate_Serial", 1, rem_ser_times);
                if (csv_out.is_open()) {
                    csv_out << size << "," << graph.num_nodes() << "," << graph.num_edges()
                            << "," << source << "," << target << ",Remediate_Serial,1," << num_runs
                            << "," << rem_ser_med << "," << mean(rem_ser_times) << ","
                            << iqr(rem_ser_times) << "," << stddev(rem_ser_times) << ","
                            << rem_ref.size() << "," << rss_load_kb << "," << peak_rss_kb()
                            << ",1.0,1.0,1.0,1.0,0,0,0,0,0,0,PASS\n";
                }

                double rem_omp1_med = 0.0;
                for (int nt : run_threads) {
                    std::vector<Remediation> rem_omp;
                    auto rem_times = run_n_times([&]() {
                        rem_omp = evaluate_remediations_omp(graph, serial_ref, source, target, 20, nt);
                    }, num_runs);
                    bool rem_ok = (rem_ref.size() == rem_omp.size());
                    if (rem_ok) {
                        for (size_t i = 0; i < rem_ref.size(); ++i) {
                            if (rem_ref[i].edge_src != rem_omp[i].edge_src ||
                                rem_ref[i].edge_dst != rem_omp[i].edge_dst ||
                                rem_ref[i].priority_score != rem_omp[i].priority_score) {
                                rem_ok = false;
                                break;
                            }
                        }
                    }
                    if (!rem_ok) all_correct = false;
                    double rmed = median(rem_times);
                    if (nt == 1 || rem_omp1_med == 0.0) rem_omp1_med = rmed;
                    double rspd = (rem_ser_med > 0 && rmed > 0) ? rem_ser_med / rmed : 0.0;
                    double rspd1 = (rem_omp1_med > 0 && rmed > 0) ? rem_omp1_med / rmed : 0.0;
                    printf("  Remediation OMP-%dT       median: %10.3f ms  spd(ser): %6.2fx  valid: %s\n",
                           nt, rmed, rspd, rem_ok ? "PASS" : "FAIL");
                    write_samples(size, source, target, "Remediate_OMP", nt, rem_times);
                    if (csv_out.is_open()) {
                        csv_out << size << "," << graph.num_nodes() << "," << graph.num_edges()
                                << "," << source << "," << target << ",Remediate_OMP," << nt
                                << "," << num_runs << "," << rmed << "," << mean(rem_times) << ","
                                << iqr(rem_times) << "," << stddev(rem_times) << ","
                                << rem_omp.size() << "," << rss_load_kb << "," << peak_rss_kb()
                                << "," << rspd << "," << (rspd / nt)
                                << "," << rspd1 << "," << (rspd1 / nt)
                                << ",0,0,0,0,0,0," << (rem_ok ? "PASS" : "FAIL") << "\n";
                    }
                }
            }
        }
#else
        printf("\n  " C_YELLOW "OpenMP not enabled — skipping parallel benchmarks" C_RESET "\n");
#endif

        printf("  Process Peak RSS (VmHWM): %zu KB\n\n", peak_rss_kb());
    }

    if (!output_csv.empty()) printf(C_GREEN "Summary CSV written to %s" C_RESET "\n", output_csv.c_str());
    if (!samples_csv.empty()) printf(C_GREEN "Sample CSV written to %s" C_RESET "\n", samples_csv.c_str());
    printf(all_correct ? (C_BOLD C_GREEN "\nBenchmarks complete (ALL CHECKS PASS).\n\n" C_RESET)
                       : (C_BOLD C_RED "\nBenchmarks failed due to correctness mismatch!\n\n" C_RESET));
    return all_correct ? 0 : 1;
}
