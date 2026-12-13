// ============================================================================
// SOPF — Benchmark Harness (Phase 3: Serial + OpenMP + MPI Hybrid Scaling)
//
// Measures:
//   - BFS, Dijkstra, Serial Pareto baselines
//   - OpenMP shared-memory thread scaling
//   - MPI + Hybrid OpenMP distributed search scaling (`--single-algo mpi` or `all`)
//   - Partition quality comparison (`Range`, `Hash`, `Locality`)
//   - Distributed remediation load-balancing (`Static` vs `Dynamic`)
//   - Both per-rank peak RSS (max across ranks) and summed-across-ranks RSS
//   - Exact objective + semantic parity validation against serial reference
//
// Usage:
//   mpirun -np 4 ./sopf_bench --data-dir ../data --sizes medium,large
//       --single-algo mpi --partition hash,range,locality --threads 1,2 --runs 5
//       --bench-remediation --output ../benchmarks/results/phase3_mpi.csv
// ============================================================================

#include "algorithms.hpp"
#include "graph.hpp"
#include "timer.hpp"
#include "types.hpp"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <functional>
#include <map>
#include <set>
#include <string>
#include <thread>
#include <tuple>
#include <vector>

#ifdef SOPF_OPENMP_ENABLED
#include <omp.h>
#endif

#ifdef SOPF_MPI_ENABLED
#include <mpi.h>
#endif

using namespace sopf;

#define C_RESET   "\033[0m"
#define C_BOLD    "\033[1m"
#define C_GREEN   "\033[32m"
#define C_CYAN    "\033[36m"
#define C_YELLOW  "\033[33m"
#define C_MAGENTA "\033[35m"
#define C_RED     "\033[31m"

#ifdef SOPF_MPI_ENABLED
struct BenchMpiGuard {
    int rank = 0;
    int size = 1;
    BenchMpiGuard(int* argc, char*** argv) {
        int prov = 0;
        MPI_Init_thread(argc, argv, MPI_THREAD_FUNNELED, &prov);
        MPI_Comm_rank(MPI_COMM_WORLD, &rank);
        MPI_Comm_size(MPI_COMM_WORLD, &size);
    }
    ~BenchMpiGuard() {
        int fin = 0;
        MPI_Finalized(&fin);
        if (!fin) MPI_Finalize();
    }
};
#endif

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
    printf("  %-32s  median: %10.3f ms  mean: %10.3f ms  IQR: %8.3f ms  "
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
    for (const auto& tok : split_comma(s)) result.push_back(std::stoi(tok));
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
        if (!validate_path(graph, cand.paths[i], source, target)) return false;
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

using EdgeKey = std::tuple<NodeId, NodeId, uint8_t>;

static EdgeKey rem_key(const Remediation& r) {
    return std::make_tuple(r.edge_src, r.edge_dst, static_cast<uint8_t>(r.edge_type));
}

static std::map<EdgeKey, double> build_fractional_ranks(
    const std::vector<Remediation>& rems,
    const std::vector<EdgeKey>& universe) {
    std::map<EdgeKey, size_t> pos;
    for (size_t i = 0; i < rems.size(); ++i) pos[rem_key(rems[i])] = i;

    std::vector<double> scores;
    scores.reserve(universe.size());
    for (const auto& k : universe) {
        auto it = pos.find(k);
        scores.push_back(it != pos.end() ? rems[it->second].priority_score : -1.0);
    }

    std::vector<size_t> order(universe.size());
    for (size_t i = 0; i < universe.size(); ++i) order[i] = i;
    std::sort(order.begin(), order.end(), [&](size_t a, size_t b) {
        return scores[a] > scores[b];
    });

    std::vector<double> ranks(universe.size(), 0.0);
    for (size_t i = 0; i < order.size();) {
        size_t j = i + 1;
        while (j < order.size() && std::abs(scores[order[j]] - scores[order[i]]) < 1e-9) ++j;
        double avg_rank = 0.5 * (static_cast<double>(i + 1) + static_cast<double>(j));
        for (size_t k = i; k < j; ++k) ranks[order[k]] = avg_rank;
        i = j;
    }

    std::map<EdgeKey, double> out;
    for (size_t i = 0; i < universe.size(); ++i) out[universe[i]] = ranks[i];
    return out;
}

static double jaccard_top_k(const std::vector<Remediation>& a,
                            const std::vector<Remediation>& b,
                            size_t k) {
    std::set<EdgeKey> sa, sb;
    for (size_t i = 0; i < std::min(k, a.size()); ++i) sa.insert(rem_key(a[i]));
    for (size_t i = 0; i < std::min(k, b.size()); ++i) sb.insert(rem_key(b[i]));
    if (sa.empty() && sb.empty()) return 1.0;
    size_t inter = 0;
    for (const auto& x : sa) {
        if (sb.count(x)) ++inter;
    }
    size_t uni = sa.size() + sb.size() - inter;
    return uni > 0 ? static_cast<double>(inter) / static_cast<double>(uni) : 1.0;
}

static double spearman_with_ties(const std::vector<Remediation>& base,
                                 const std::vector<Remediation>& alt) {
    std::set<EdgeKey> u_set;
    for (const auto& r : base) u_set.insert(rem_key(r));
    for (const auto& r : alt) u_set.insert(rem_key(r));
    if (u_set.size() < 2) {
        return (!base.empty() && !alt.empty() && rem_key(base[0]) == rem_key(alt[0])) ? 1.0 : 0.0;
    }
    std::vector<EdgeKey> universe(u_set.begin(), u_set.end());
    auto rb = build_fractional_ranks(base, universe);
    auto ra = build_fractional_ranks(alt, universe);

    double mb = 0.0, ma = 0.0;
    for (const auto& k : universe) { mb += rb[k]; ma += ra[k]; }
    mb /= universe.size();
    ma /= universe.size();

    double num = 0.0, db = 0.0, da = 0.0;
    for (const auto& k : universe) {
        double xb = rb[k] - mb;
        double xa = ra[k] - ma;
        num += xb * xa;
        db += xb * xb;
        da += xa * xa;
    }
    if (db <= 1e-12 && da <= 1e-12) return 1.0;
    if (db <= 1e-12 || da <= 1e-12) return 0.0;
    return num / std::sqrt(db * da);
}

static void run_weight_sensitivity(const CSRGraph& orig_graph,
                                   const std::string& dataset,
                                   NodeId source, NodeId target,
                                   int omp_threads,
                                   std::ofstream& sens_csv) {
    static const WeightProfile profiles[] = {
        WeightProfile::Default, WeightProfile::Conservative,
        WeightProfile::Aggressive, WeightProfile::Flat
    };

    printf("\n  ── Weight-Sensitivity Analysis (%s, src=%u → dst=%u) ──\n",
           dataset.c_str(), source, target);

    std::vector<Remediation> base_rems;
    for (WeightProfile prof : profiles) {
        CSRGraph g = orig_graph;
        g.apply_weight_profile(prof);

#ifdef SOPF_OPENMP_ENABLED
        ParetoFront front = omp_pareto_search(g, source, target, omp_threads);
        std::vector<Remediation> rems = evaluate_remediations_omp(g, front, source, target, 50, omp_threads);
#else
        (void)omp_threads;
        ParetoFront front = serial_pareto_search(g, source, target);
        std::vector<Remediation> rems = evaluate_remediations_serial(g, front, source, target, 50);
#endif

        if (prof == WeightProfile::Default) base_rems = rems;

        uint32_t sh_hops = front.empty() ? 0 : front.paths.front().total_hops;
        uint32_t sh_sev  = front.empty() ? 0 : front.paths.front().total_severity;
        uint32_t st_hops = front.empty() ? 0 : front.paths.back().total_hops;
        uint32_t st_sev  = front.empty() ? 0 : front.paths.back().total_severity;
        double red_pct = (sh_sev > 0) ? 100.0 * (1.0 - static_cast<double>(st_sev) / sh_sev) : 0.0;

        std::string top1_edge = rems.empty() ? "none" : rems[0].description;
        double top1_prio = rems.empty() ? 0.0 : rems[0].priority_score;
        bool top1_match = (!base_rems.empty() && !rems.empty() &&
                           rem_key(base_rems[0]) == rem_key(rems[0]));
        double j5  = jaccard_top_k(base_rems, rems, 5);
        double j10 = jaccard_top_k(base_rems, rems, 10);
        double rho = spearman_with_ties(base_rems, rems);

        std::string f_str;
        for (size_t i = 0; i < front.paths.size(); ++i) {
            if (i > 0) f_str += ";";
            f_str += "(" + std::to_string(front.paths[i].total_hops) + ":" +
                     std::to_string(front.paths[i].total_severity) + ")";
        }

        printf("    %-12s  front=%zu  (%u,%u)->(%u,%u) [-%4.1f%%]  cands=%2zu  top1=%s (%.2f)%s  J5=%.2f  J10=%.2f  rho=%.3f\n",
               weight_profile_to_string(prof), front.size(),
               sh_hops, sh_sev, st_hops, st_sev, red_pct,
               rems.size(), top1_edge.c_str(), top1_prio,
               top1_match ? " [MATCH]" : " [SHIFT]", j5, j10, rho);

        if (sens_csv.is_open()) {
            sens_csv << dataset << "," << orig_graph.num_nodes() << "," << orig_graph.num_edges()
                     << "," << source << "," << target << "," << weight_profile_to_string(prof)
                     << "," << front.size() << "," << sh_hops << "," << sh_sev
                     << "," << st_hops << "," << st_sev << "," << red_pct
                     << "," << rems.size() << ",\"" << top1_edge << "\"," << top1_prio
                     << "," << (top1_match ? 1 : 0) << "," << j5 << "," << j10 << "," << rho
                     << ",\"" << f_str << "\"\n";
        }
    }
}

int main(int argc, char* argv[]) {
    int mpi_rank = 0;
    int mpi_size = 1;
#ifdef SOPF_MPI_ENABLED
    BenchMpiGuard mpi_guard(&argc, &argv);
    mpi_rank = mpi_guard.rank;
    mpi_size = mpi_guard.size;
#endif

    std::string data_dir = "../data";
    std::string sizes_str = "tiny,small,medium,large";
    std::string threads_str = "1,2,4,8";
    std::string partitions_str = "hash";
    std::string output_csv;
    std::string samples_csv;
    std::string sens_csv_path;
    std::string source_override;
    std::string single_algo = "all";  // all | bfs | dijkstra | serial | omp | mpi
    int single_threads = 1;
    int num_runs = 5;
    bool bench_remediation = false;
    bool bench_sensitivity = false;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--data-dir") == 0 && i + 1 < argc) data_dir = argv[++i];
        else if (strcmp(argv[i], "--sizes") == 0 && i + 1 < argc) sizes_str = argv[++i];
        else if (strcmp(argv[i], "--threads") == 0 && i + 1 < argc) threads_str = argv[++i];
        else if (strcmp(argv[i], "--partition") == 0 && i + 1 < argc) partitions_str = argv[++i];
        else if (strcmp(argv[i], "--source") == 0 && i + 1 < argc) source_override = argv[++i];
        else if (strcmp(argv[i], "--runs") == 0 && i + 1 < argc) num_runs = std::stoi(argv[++i]);
        else if (strcmp(argv[i], "--output") == 0 && i + 1 < argc) output_csv = argv[++i];
        else if (strcmp(argv[i], "--samples-output") == 0 && i + 1 < argc) samples_csv = argv[++i];
        else if (strcmp(argv[i], "--sensitivity-output") == 0 && i + 1 < argc) {
            sens_csv_path = argv[++i];
            bench_sensitivity = true;
        }
        else if (strcmp(argv[i], "--single-algo") == 0 && i + 1 < argc) single_algo = argv[++i];
        else if (strcmp(argv[i], "--single-threads") == 0 && i + 1 < argc) single_threads = std::stoi(argv[++i]);
        else if (strcmp(argv[i], "--bench-remediation") == 0) bench_remediation = true;
        else if (strcmp(argv[i], "--bench-sensitivity") == 0) bench_sensitivity = true;
    }

    auto sizes = split_comma(sizes_str);
    auto thread_counts = parse_int_list(threads_str);
    if (partitions_str == "all") partitions_str = "hash,range,locality";
    auto partition_list = split_comma(partitions_str);

    const unsigned hw_threads = std::thread::hardware_concurrency();
    const std::string omp_bind = getenv_or("OMP_PROC_BIND", "unset");
    const std::string omp_places = getenv_or("OMP_PLACES", "unset");

    if (mpi_rank == 0) {
        printf(C_BOLD C_CYAN "\n═════════════════════════════════════════════════════════════\n");
        printf("  SOPF Benchmark Suite (Phase 3 — Serial, OpenMP & MPI Hybrid)\n");
        printf("  Runs: %d (+1 warmup) │ Sizes: %s │ MPI Ranks: %d │ Threads: %s\n",
               num_runs, sizes_str.c_str(), mpi_size, threads_str.c_str());
        printf("  Partitions: %s │ HW Threads: %u │ OMP_PROC_BIND=%s (%s)\n",
               partitions_str.c_str(), hw_threads, omp_bind.c_str(), omp_places.c_str());
        printf("═════════════════════════════════════════════════════════════\n\n" C_RESET);
    }

    std::ofstream csv_out;
    if (mpi_rank == 0 && !output_csv.empty()) {
        csv_out.open(output_csv);
        csv_out << "dataset,nodes,edges,source,target,algorithm,partition,ranks,threads,runs,"
                   "median_ms,mean_ms,iqr_ms,stddev_ms,pareto_size,"
                   "rss_after_load_kb,max_rank_peak_rss_kb,sum_ranks_peak_rss_kb,"
                   "speedup_vs_serial,efficiency_vs_serial,speedup_vs_baseline1,efficiency_vs_baseline1,"
                   "scatter_ms,compute_ms,comm_ms,reconstruct_ms,"
                   "cross_partition_edges,cross_edge_ratio,degree_imbalance,label_imbalance,"
                   "boundary_labels_sent,boundary_bytes_sent,frontier_levels,max_frontier,correctness\n";
    }

    std::ofstream samples_out;
    if (mpi_rank == 0 && !samples_csv.empty()) {
        samples_out.open(samples_csv);
        samples_out << "dataset,source,target,algorithm,partition,ranks,threads,run_idx,time_ms,current_rss_kb\n";
    }

    std::ofstream sens_out;
    if (mpi_rank == 0 && !sens_csv_path.empty()) {
        sens_out.open(sens_csv_path);
        sens_out << "dataset,nodes,edges,source,target,profile,pareto_size,shortest_hops,shortest_sev,"
                    "stealthiest_hops,stealthiest_sev,sev_reduction_pct,num_candidates,top1_edge,"
                    "top1_priority,top1_match,top5_jaccard,top10_jaccard,spearman_rho,front_summary\n";
    }

    auto write_samples = [&](const std::string& ds, NodeId src, NodeId dst,
                             const std::string& algo, const std::string& part_name,
                             int ranks, int threads, const std::vector<double>& times) {
        if (mpi_rank != 0 || !samples_out.is_open()) return;
        size_t rss = current_rss_kb();
        for (size_t r = 0; r < times.size(); ++r) {
            samples_out << ds << "," << src << "," << dst << ","
                        << algo << "," << part_name << "," << ranks << "," << threads
                        << "," << (r + 1) << "," << times[r] << "," << rss << "\n";
        }
    };

    bool all_correct = true;

    for (const auto& size : sizes) {
        std::string edges_path = data_dir + "/" + size + "/edges.csv";
        std::string nodes_path = data_dir + "/" + size + "/nodes.csv";

        if (mpi_rank == 0) printf(C_BOLD "══ %s ══" C_RESET "\n", size.c_str());

        CSRGraph graph;
        int loaded = 1;
        NodeId source = 0;
        NodeId target = 0;
        size_t global_nodes = 0;
        size_t global_edges = 0;
        size_t rss_load_kb = 0;

        if (mpi_rank == 0) {
            ScopedTimer t("load");
            if (!graph.load_csv(edges_path, nodes_path)) {
                printf("  " C_YELLOW "Skipping (file not found)" C_RESET "\n\n");
                loaded = 0;
            } else {
                rss_load_kb = current_rss_kb();
                auto targets = graph.find_domain_admin_targets();
                source = source_override.empty() ? pick_default_source(graph)
                                                 : static_cast<NodeId>(std::stoul(source_override));
                target = targets.empty() ? 0 : targets[0];
                global_nodes = graph.num_nodes();
                global_edges = graph.num_edges();
                printf("  Nodes: %zu  Edges: %zu  Source: %u (%s)  Target: %u (%s)\n",
                       global_nodes, global_edges,
                       source, graph.node(source).name.c_str(),
                       target, graph.node(target).name.c_str());
                printf("  Rank 0 RSS after load: %zu KB\n", rss_load_kb);
            }
        }

#ifdef SOPF_MPI_ENABLED
        MPI_Bcast(&loaded, 1, MPI_INT, 0, MPI_COMM_WORLD);
        MPI_Bcast(&source, 1, MPI_UINT32_T, 0, MPI_COMM_WORLD);
        MPI_Bcast(&target, 1, MPI_UINT32_T, 0, MPI_COMM_WORLD);
#endif
        if (!loaded) continue;

        auto collect_peak_rss = [&](size_t& max_rss, size_t& sum_rss) {
            size_t my_rss = peak_rss_kb();
#ifdef SOPF_MPI_ENABLED
            uint64_t l = my_rss, mx = 0, sm = 0;
            MPI_Allreduce(&l, &mx, 1, MPI_UINT64_T, MPI_MAX, MPI_COMM_WORLD);
            MPI_Allreduce(&l, &sm, 1, MPI_UINT64_T, MPI_SUM, MPI_COMM_WORLD);
            max_rss = static_cast<size_t>(mx);
            sum_rss = static_cast<size_t>(sm);
#else
            max_rss = my_rss;
            sum_rss = my_rss;
#endif
        };

        double serial_median = 0.0;
        ParetoFront serial_ref;
        size_t pareto_size = 0;

        // Rank 0 runs single-node algorithms when selected
        if (mpi_rank == 0) {
            if (single_algo == "all" || single_algo == "bfs") {
                bool ok = true;
                auto bfs_times = run_n_times([&]() {
                    AttackPath p = bfs_shortest_path(graph, source, target);
                    if (!p.nodes.empty() && !validate_path(graph, p, source, target)) ok = false;
                }, num_runs);
                if (!ok) all_correct = false;
                print_stats("BFS", bfs_times);
                write_samples(size, source, target, "BFS", "none", 1, 1, bfs_times);
                if (csv_out.is_open()) {
                    size_t pr = peak_rss_kb();
                    csv_out << size << "," << global_nodes << "," << global_edges
                            << "," << source << "," << target << ",BFS,none,1,1," << num_runs
                            << "," << median(bfs_times) << "," << mean(bfs_times)
                            << "," << iqr(bfs_times) << "," << stddev(bfs_times) << ",1,"
                            << rss_load_kb << "," << pr << "," << pr
                            << ",1,1,1,1,0,0,0,0,0,0,1,1,0,0,0,0," << (ok ? "PASS" : "FAIL") << "\n";
                }
            }

            if (single_algo == "all" || single_algo == "dijkstra") {
                bool ok = true;
                auto dijk_times = run_n_times([&]() {
                    AttackPath p = dijkstra_min_severity(graph, source, target);
                    if (!p.nodes.empty() && !validate_path(graph, p, source, target)) ok = false;
                }, num_runs);
                if (!ok) all_correct = false;
                print_stats("Dijkstra", dijk_times);
                write_samples(size, source, target, "Dijkstra", "none", 1, 1, dijk_times);
                if (csv_out.is_open()) {
                    size_t pr = peak_rss_kb();
                    csv_out << size << "," << global_nodes << "," << global_edges
                            << "," << source << "," << target << ",Dijkstra,none,1,1," << num_runs
                            << "," << median(dijk_times) << "," << mean(dijk_times)
                            << "," << iqr(dijk_times) << "," << stddev(dijk_times) << ",1,"
                            << rss_load_kb << "," << pr << "," << pr
                            << ",1,1,1,1,0,0,0,0,0,0,1,1,0,0,0,0," << (ok ? "PASS" : "FAIL") << "\n";
                }
            }

            if (single_algo == "all" || single_algo == "serial") {
                auto p_times = run_n_times([&]() {
                    serial_ref = serial_pareto_search(graph, source, target);
                    pareto_size = serial_ref.size();
                }, num_runs);
                bool ok = validate_pareto_front(serial_ref);
                for (const auto& p : serial_ref.paths) {
                    if (!validate_path(graph, p, source, target)) ok = false;
                }
                if (!ok) all_correct = false;
                print_stats("Pareto (serial)", p_times);
                serial_median = median(p_times);
                printf("  Pareto front size: %zu  (validation: %s)\n",
                       pareto_size, ok ? "PASS" : "FAIL");
                write_samples(size, source, target, "Pareto_Serial", "none", 1, 1, p_times);
                if (csv_out.is_open()) {
                    size_t pr = peak_rss_kb();
                    csv_out << size << "," << global_nodes << "," << global_edges
                            << "," << source << "," << target << ",Pareto_Serial,none,1,1," << num_runs
                            << "," << serial_median << "," << mean(p_times)
                            << "," << iqr(p_times) << "," << stddev(p_times) << "," << pareto_size << ","
                            << rss_load_kb << "," << pr << "," << pr
                            << ",1,1,1,1,0,0,0,0,0,0,1,1,0,0,0,0," << (ok ? "PASS" : "FAIL") << "\n";
                }
            } else {
                serial_ref = serial_pareto_search(graph, source, target);
                pareto_size = serial_ref.size();
            }

#ifdef SOPF_OPENMP_ENABLED
            if (single_algo == "all" || single_algo == "omp") {
                std::vector<int> run_threads = (single_algo == "omp")
                    ? std::vector<int>{single_threads}
                    : thread_counts;
                double omp1_med = 0.0;
                printf("\n  " C_BOLD C_MAGENTA "── OpenMP Scaling (1 rank) ──" C_RESET "\n");
                for (int nt : run_threads) {
                    double exp_ms = 0, mrg_ms = 0;
                    size_t lp = 0, lpr = 0, lvl = 0, mf = 0;
                    ParetoFront omp_sample;
                    auto omp_times = run_n_times([&]() {
                        omp_sample = omp_pareto_search_with_stats(
                            graph, source, target, nt, exp_ms, mrg_ms, lp, lpr, lvl, mf);
                    }, num_runs);
                    bool ok = verify_front_parity_and_semantics(graph, serial_ref, omp_sample, source, target);
                    if (!ok) all_correct = false;
                    double med = median(omp_times);
                    if (nt == 1 || omp1_med == 0.0) omp1_med = med;
                    double spd_ser = (serial_median > 0 && med > 0) ? serial_median / med : 0.0;
                    double spd_o1  = (omp1_med > 0 && med > 0) ? omp1_med / med : 0.0;
                    printf("  OMP-%dT  median: %8.3f ms  spd(ser): %5.2fx  spd(1T): %5.2fx  valid: %s\n",
                           nt, med, spd_ser, spd_o1, ok ? "PASS" : "FAIL");
                    write_samples(size, source, target, "Pareto_OMP", "none", 1, nt, omp_times);
                    if (csv_out.is_open()) {
                        size_t pr = peak_rss_kb();
                        csv_out << size << "," << global_nodes << "," << global_edges
                                << "," << source << "," << target << ",Pareto_OMP,none,1," << nt << "," << num_runs
                                << "," << med << "," << mean(omp_times) << "," << iqr(omp_times)
                                << "," << stddev(omp_times) << "," << omp_sample.size() << ","
                                << rss_load_kb << "," << pr << "," << pr << ","
                                << spd_ser << "," << (spd_ser / nt) << ","
                                << spd_o1 << "," << (spd_o1 / nt) << ",0,"
                                << exp_ms << "," << mrg_ms << ",0,0,0,1,1,0,0,"
                                << lvl << "," << mf << "," << (ok ? "PASS" : "FAIL") << "\n";
                    }
                }
            }
#endif
        }

#ifdef SOPF_MPI_ENABLED
        MPI_Bcast(&serial_median, 1, MPI_DOUBLE, 0, MPI_COMM_WORLD);

        if (single_algo == "all" || single_algo == "mpi") {
            std::vector<int> run_threads = (single_algo == "mpi")
                ? std::vector<int>{single_threads}
                : thread_counts;

            if (mpi_rank == 0) {
                printf("\n  " C_BOLD C_CYAN "── MPI + Hybrid Scaling (%d rank(s)) ──" C_RESET "\n", mpi_size);
            }

            for (const auto& part_name : partition_list) {
                PartitionStrategy ps = string_to_partition_strategy(part_name);
                LocalCSRPartition part = mpi_scatter_partition(
                    mpi_rank == 0 ? &graph : nullptr, ps, MPI_COMM_WORLD);

                double base_rank_med = 0.0;
                for (int nt : run_threads) {
                    MpiParetoStats stats;
                    ParetoFront mpi_sample;
                    auto mpi_times = run_n_times([&]() {
                        MPI_Barrier(MPI_COMM_WORLD);
                        mpi_sample = mpi_pareto_search_local(
                            part, mpi_rank == 0 ? &graph : nullptr,
                            source, target, nt, MPI_COMM_WORLD, &stats);
                    }, num_runs);

                    int local_ok = 1;
                    if (mpi_rank == 0) {
                        local_ok = verify_front_parity_and_semantics(
                            graph, serial_ref, mpi_sample, source, target) ? 1 : 0;
                    }
                    MPI_Bcast(&local_ok, 1, MPI_INT, 0, MPI_COMM_WORLD);
                    if (!local_ok) all_correct = false;

                    size_t max_rss = 0, sum_rss = 0;
                    collect_peak_rss(max_rss, sum_rss);

                    if (mpi_rank == 0) {
                        double med = median(mpi_times);
                        if (base_rank_med == 0.0) base_rank_med = med;
                        double total_workers = static_cast<double>(mpi_size * nt);
                        double spd_ser = (serial_median > 0 && med > 0) ? serial_median / med : 0.0;
                        double spd_b1  = (base_rank_med > 0 && med > 0) ? base_rank_med / med : 0.0;

                        printf("  MPI-%dx%dT [%s]  med: %8.3f ms (comp %.2f, comm %.2f) | "
                               "degImb %.2f lblImb %.2f cross %.1f%% | %s\n",
                               mpi_size, nt, part_name.c_str(), med,
                               stats.compute_ms, stats.comm_ms,
                               stats.degree_load_imbalance, stats.label_load_imbalance,
                               100.0 * stats.cross_edge_ratio,
                               local_ok ? "PASS" : "FAIL");

                        write_samples(size, source, target, "Pareto_MPI", part_name, mpi_size, nt, mpi_times);
                        if (csv_out.is_open()) {
                            csv_out << size << "," << global_nodes << "," << global_edges
                                    << "," << source << "," << target << ",Pareto_MPI,"
                                    << part_name << "," << mpi_size << "," << nt << "," << num_runs
                                    << "," << med << "," << mean(mpi_times) << "," << iqr(mpi_times)
                                    << "," << stddev(mpi_times) << "," << mpi_sample.size() << ","
                                    << rss_load_kb << "," << max_rss << "," << sum_rss << ","
                                    << spd_ser << "," << (spd_ser / total_workers) << ","
                                    << spd_b1 << "," << (spd_b1 / nt) << ","
                                    << stats.scatter_ms << "," << stats.compute_ms << ","
                                    << stats.comm_ms << "," << stats.reconstruct_ms << ","
                                    << stats.cross_partition_edges << "," << stats.cross_edge_ratio << ","
                                    << stats.degree_load_imbalance << "," << stats.label_load_imbalance << ","
                                    << stats.boundary_labels_sent << "," << stats.boundary_bytes_sent << ","
                                    << stats.frontier_levels << "," << stats.max_frontier_size << ","
                                    << (local_ok ? "PASS" : "FAIL") << "\n";
                        }
                    }
                }
            }
        }

        // Clean collective remediation scaling benchmark (uses shared scatter when mpi_front unavailable)
        if (bench_remediation && (single_algo == "all" || single_algo == "mpi" || single_algo == "remediate_mpi")) {
            LocalCSRPartition p_rem = mpi_scatter_partition(
                mpi_rank == 0 ? &graph : nullptr, PartitionStrategy::Hash, MPI_COMM_WORLD);
            ParetoFront shared_front = mpi_pareto_search_local(
                p_rem, mpi_rank == 0 ? &graph : nullptr, source, target, 1, MPI_COMM_WORLD, nullptr);

            if (!shared_front.empty()) {
                std::vector<Remediation> rem_ser;
                double rem_ser_med = 0.0;
                if (mpi_rank == 0) {
                    auto r_times = run_n_times([&]() {
                        rem_ser = evaluate_remediations_serial(graph, shared_front, source, target, 20);
                    }, num_runs);
                    rem_ser_med = median(r_times);
                    print_stats("Remediation (serial)", r_times);
                }
                MPI_Bcast(&rem_ser_med, 1, MPI_DOUBLE, 0, MPI_COMM_WORLD);

                for (bool dyn : {false, true}) {
                    const std::string algo_name = dyn ? "Remediate_MPI_Dynamic" : "Remediate_MPI_Static";
                    MpiRemediationStats rstats;
                    std::vector<Remediation> r_out;
                    auto r_times = run_n_times([&]() {
                        MPI_Barrier(MPI_COMM_WORLD);
                        r_out = evaluate_remediations_mpi(
                            mpi_rank == 0 ? &graph : nullptr, shared_front, source, target,
                            dyn, 20, single_threads, MPI_COMM_WORLD, &rstats);
                    }, num_runs);

                    int ok = 1;
                    if (mpi_rank == 0) {
                        if (rem_ser.size() != r_out.size()) ok = 0;
                        for (size_t i = 0; i < std::min(rem_ser.size(), r_out.size()); ++i) {
                            if (rem_ser[i].edge_src != r_out[i].edge_src ||
                                rem_ser[i].edge_dst != r_out[i].edge_dst ||
                                rem_ser[i].priority_score != r_out[i].priority_score) {
                                ok = 0;
                                break;
                            }
                        }
                    }
                    MPI_Bcast(&ok, 1, MPI_INT, 0, MPI_COMM_WORLD);
                    if (!ok) all_correct = false;

                    size_t max_rss = 0, sum_rss = 0;
                    collect_peak_rss(max_rss, sum_rss);

                    if (mpi_rank == 0) {
                        double med = median(r_times);
                        double spd = (rem_ser_med > 0 && med > 0) ? rem_ser_med / med : 0.0;
                        printf("  %-24s  med: %8.3f ms  spd: %5.2fx  imb: %.3f  comm: %.3f ms  valid: %s\n",
                               algo_name.c_str(), med, spd, rstats.load_imbalance, rstats.comm_ms,
                               ok ? "PASS" : "FAIL");
                        write_samples(size, source, target, algo_name, "none", mpi_size, single_threads, r_times);
                        if (csv_out.is_open()) {
                            csv_out << size << "," << global_nodes << "," << global_edges
                                    << "," << source << "," << target << "," << algo_name
                                    << ",none," << mpi_size << "," << single_threads << "," << num_runs
                                    << "," << med << "," << mean(r_times) << "," << iqr(r_times)
                                    << "," << stddev(r_times) << "," << r_out.size() << ","
                                    << rss_load_kb << "," << max_rss << "," << sum_rss << ","
                                    << spd << "," << (spd / mpi_size) << ",1,1,0,"
                                    << rstats.avg_rank_ms << "," << rstats.comm_ms << ",0,0,0,"
                                    << rstats.load_imbalance << "," << rstats.load_imbalance
                                    << ",0,0,0,0," << (ok ? "PASS" : "FAIL") << "\n";
                        }
                    }
                }
            }
        }
#else
        if (mpi_rank == 0) {
            printf("\n  " C_YELLOW "MPI not enabled — skipping distributed benchmarks" C_RESET "\n");
        }
#endif

        size_t final_max_rss = 0, final_sum_rss = 0;
        collect_peak_rss(final_max_rss, final_sum_rss);
        if (mpi_rank == 0) {
            if (bench_sensitivity) {
                int sens_threads = thread_counts.empty() ? 4 : thread_counts.back();
                run_weight_sensitivity(graph, size, source, target, sens_threads, sens_out);
            }
            printf("  Peak RSS: max rank = %zu KB, sum across %d ranks = %zu KB\n\n",
                   final_max_rss, mpi_size, final_sum_rss);
        }
    }

    if (mpi_rank == 0) {
        if (!output_csv.empty()) printf(C_GREEN "Summary CSV written to %s" C_RESET "\n", output_csv.c_str());
        if (!samples_csv.empty()) printf(C_GREEN "Sample CSV written to %s" C_RESET "\n", samples_csv.c_str());
        if (!sens_csv_path.empty()) printf(C_GREEN "Sensitivity CSV written to %s" C_RESET "\n", sens_csv_path.c_str());
        printf(all_correct ? (C_BOLD C_GREEN "\nBenchmarks complete (ALL CHECKS PASS).\n\n" C_RESET)
                           : (C_BOLD C_RED "\nBenchmarks failed due to correctness mismatch!\n\n" C_RESET));
    }

    return all_correct ? 0 : 1;
}
