// ============================================================================
// SOPF — Test Suite
//
// Self-contained tests with colored output. No external test framework needed.
// Verifies: graph loading, BFS, Dijkstra, Pareto search, dominance, types.
// ============================================================================

#include "algorithms.hpp"
#include "graph.hpp"
#include "timer.hpp"
#include "types.hpp"

#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <random>
#include <string>
#include <vector>

#ifdef SOPF_OPENMP_ENABLED
#include <omp.h>
#endif

#ifdef SOPF_MPI_ENABLED
#include <mpi.h>
#endif

#define C_RESET  "\033[0m"
#define C_GREEN  "\033[32m"
#define C_RED    "\033[31m"
#define C_YELLOW "\033[33m"
#define C_BOLD   "\033[1m"

static int tests_passed = 0;
static int tests_failed = 0;
static int g_mpi_rank   = 0;
static int g_mpi_size   = 1;

#define TEST(name) \
    static void test_##name(); \
    struct Register_##name { \
        Register_##name() { run_test(#name, test_##name); } \
    }; \
    static void test_##name()

static void run_test(const char* name, void (*func)()) {
    if (g_mpi_rank == 0) {
        printf("  %-50s ", name);
        fflush(stdout);
    }
    int local_err = 0;
    std::string err_msg;
    try {
        func();
    } catch (const std::exception& e) {
        local_err = 1;
        err_msg = e.what();
    } catch (...) {
        local_err = 1;
        err_msg = "unknown exception";
    }
#ifdef SOPF_MPI_ENABLED
    int global_err = 0;
    MPI_Allreduce(&local_err, &global_err, 1, MPI_INT, MPI_SUM, MPI_COMM_WORLD);
#else
    int global_err = local_err;
#endif
    if (global_err == 0) {
        if (g_mpi_rank == 0) printf(C_GREEN "PASS" C_RESET "\n");
        tests_passed++;
    } else {
        if (g_mpi_rank == 0) {
            printf(C_RED "FAIL: %s" C_RESET "\n",
                   err_msg.empty() ? "failed on remote rank" : err_msg.c_str());
        }
        tests_failed++;
    }
}

#define ASSERT_TRUE(cond) \
    do { if (!(cond)) throw std::runtime_error("Assertion failed: " #cond); } while(0)
#define ASSERT_EQ(a, b) \
    do { if ((a) != (b)) throw std::runtime_error("Assertion failed: " #a " == " #b); } while(0)
#define ASSERT_GE(a, b) \
    do { if ((a) < (b)) throw std::runtime_error("Assertion failed: " #a " >= " #b); } while(0)

using namespace sopf;

// ── Helper: Create a small test graph as CSV ────────────────────────────────
// Graph structure (10 nodes):
//
//   0(User,T2,entry) ──MemberOf(1)──> 1(Group,T2) ──MemberOf(1)──> 2(Group,T1)
//       │                                                              │
//       │ HasSession(3)                                    AdminTo(4)  │
//       v                                                              v
//   3(Computer,T2) ──AdminTo(4)──> 4(Computer,T1) ──GenericAll(5)──> 5(Group,T0)
//       │                                                              │
//       │ CanRDP(2)                                       MemberOf(1)  │
//       v                                                              v
//   6(Computer,T2) ──WriteDACL(5)──> 7(Group,T0) ──MemberOf(1)──> 0_DA(Group,T0=DomainAdmins)
//       │
//       │ HasSession(3)
//       v
//   8(SvcAcct,T1) ──ForceChangePwd(4)──> 9(User,T0) ──MemberOf(1)──> 0_DA
//
//  Node 0 = entry point, Node 0_DA (id=9... no, let's use:
//  Nodes: 0=entry(User,T2), 1=Group(T2), 2=Group(T1), 3=Computer(T2),
//         4=Computer(T1), 5=Group(T0), 6=Computer(T2), 7=Group(T0),
//         8=SvcAcct(T1), 9=DomainAdmins(Group,T0)

static std::string create_test_graph_dir() {
    static const std::string dir = "/tmp/sopf_test_graph_r" + std::to_string(g_mpi_rank);
    std::filesystem::create_directories(dir);

    // Write nodes.csv
    {
        std::ofstream f(std::string(dir) + "/nodes.csv");
        f << "node_id,name,type,tier,attributes_json\n";
        f << "0,entry_user,User,2,{\"is_entry_point\":true}\n";
        f << "1,group_tier2,Group,2,{}\n";
        f << "2,group_tier1,Group,1,{}\n";
        f << "3,ws_001,Computer,2,{}\n";
        f << "4,srv_001,Computer,1,{}\n";
        f << "5,priv_group,Group,0,{}\n";
        f << "6,ws_002,Computer,2,{}\n";
        f << "7,high_group,Group,0,{}\n";
        f << "8,svc_stale,ServiceAccount,1,{}\n";
        f << "9,Domain Admins,Group,0,{}\n";
    }

    // Write edges.csv
    {
        std::ofstream f(std::string(dir) + "/edges.csv");
        f << "src_id,dst_id,src_name,dst_name,src_type,dst_type,"
             "edge_type,severity,detection_coverage,attack_technique,src_tier,dst_tier\n";
        // Path 1: 0→1→2→5→9 (hops=4, severity=1+1+5+1=8)
        f << "0,1,entry_user,group_tier2,User,Group,MemberOf,1,0,,2,2\n";
        f << "1,2,group_tier2,group_tier1,Group,Group,MemberOf,1,0,,2,1\n";
        f << "2,5,group_tier1,priv_group,Group,Group,AdminTo,4,3,T1078,1,0\n";
        f << "5,9,priv_group,Domain Admins,Group,Group,MemberOf,1,0,,0,0\n";
        // Path 2: 0→3→4→5→9 (hops=4, severity=3+4+5+1=13)
        f << "0,3,entry_user,ws_001,User,Computer,HasSession,3,1,T1563,2,2\n";
        f << "3,4,ws_001,srv_001,Computer,Computer,AdminTo,4,3,T1078,2,1\n";
        f << "4,5,srv_001,priv_group,Computer,Group,GenericAll,5,2,T1222.001,1,0\n";
        // Path 3: 0→3→6→7→9 (hops=4, severity=3+2+5+1=11)
        f << "3,6,ws_001,ws_002,Computer,Computer,CanRDP,2,3,T1021.001,2,2\n";
        f << "6,7,ws_002,high_group,Computer,Group,WriteDACL,5,2,T1222.001,2,0\n";
        f << "7,9,high_group,Domain Admins,Group,Group,MemberOf,1,0,,0,0\n";
        // Path 4: 0→3→6→8→9 (longer, lower severity)
        // 0→3→6→8→9 via (hops=4, sev=3+2+3+4+1 but need edges)
        f << "6,8,ws_002,svc_stale,Computer,ServiceAccount,HasSession,3,1,T1563,2,1\n";
        f << "8,9,svc_stale,Domain Admins,ServiceAccount,Group,ForceChangePassword,4,2,T1098,1,0\n";
        // Short direct path: 0→2→5→9 (hops=3, severity=?)
        // Let's add a direct but high-severity edge 0→2
        f << "0,2,entry_user,group_tier1,User,Group,GenericAll,5,2,T1222.001,2,1\n";
    }

    return dir;
}

// ══════════════════════════════════════════════════════════════════════════
// Tests
// ══════════════════════════════════════════════════════════════════════════

void test_label_dominance() {
    Label a{2, 10, 0, INVALID_NODE, INF_COST};
    Label b{3, 15, 0, INVALID_NODE, INF_COST};
    Label c{1, 15, 0, INVALID_NODE, INF_COST};
    Label d{2, 10, 0, INVALID_NODE, INF_COST};  // Same as a

    ASSERT_TRUE(a.dominates(b));   // (2,10) dom (3,15)
    ASSERT_TRUE(!a.dominates(c));  // (2,10) does NOT dom (1,15) — fewer hops
    ASSERT_TRUE(!a.dominates(d));  // Equal, not strictly dominated
    ASSERT_TRUE(!b.dominates(a));  // (3,15) does NOT dom (2,10)
}

void test_edge_type_strings() {
    // Round-trip all edge types
    for (uint8_t i = 0; i <= 19; ++i) {
        EdgeType et = static_cast<EdgeType>(i);
        const char* s = edge_type_to_string(et);
        ASSERT_TRUE(strlen(s) > 0);
        EdgeType back = string_to_edge_type(s);
        ASSERT_EQ(static_cast<uint8_t>(back), i);
    }
}

void test_severity_ranges() {
    for (uint8_t i = 0; i <= 19; ++i) {
        EdgeType et = static_cast<EdgeType>(i);
        uint8_t sev = get_default_severity(et);
        ASSERT_TRUE(sev >= 1 && sev <= 5);
        uint8_t cov = get_default_detection_coverage(et);
        ASSERT_TRUE(cov >= 0 && cov <= 5);
    }
}

void test_graph_load() {
    std::string dir = create_test_graph_dir();
    CSRGraph graph;
    bool ok = graph.load_csv(dir + "/edges.csv", dir + "/nodes.csv");
    ASSERT_TRUE(ok);
    ASSERT_EQ(graph.num_nodes(), 10u);
    ASSERT_TRUE(graph.num_edges() >= 12);  // We wrote 12 edges
}

void test_bfs_shortest() {
    std::string dir = create_test_graph_dir();
    CSRGraph graph;
    graph.load_csv(dir + "/edges.csv", dir + "/nodes.csv");

    AttackPath path = bfs_shortest_path(graph, 0, 9);
    ASSERT_TRUE(!path.nodes.empty());
    ASSERT_EQ(path.nodes.front(), 0u);
    ASSERT_EQ(path.nodes.back(), 9u);
    // Shortest should be 3 hops: 0→2→5→9 (via GenericAll direct)
    ASSERT_EQ(path.total_hops, 3u);
}

void test_bfs_unreachable() {
    std::string dir = create_test_graph_dir();
    CSRGraph graph;
    graph.load_csv(dir + "/edges.csv", dir + "/nodes.csv");

    // Node 9 (DA) has no outgoing edges to node 0
    AttackPath path = bfs_shortest_path(graph, 9, 0);
    ASSERT_TRUE(path.nodes.empty());
}

void test_bfs_self() {
    std::string dir = create_test_graph_dir();
    CSRGraph graph;
    graph.load_csv(dir + "/edges.csv", dir + "/nodes.csv");

    AttackPath path = bfs_shortest_path(graph, 5, 5);
    ASSERT_EQ(path.total_hops, 0u);
    ASSERT_EQ(path.nodes.size(), 1u);
}

void test_dijkstra_min_severity() {
    std::string dir = create_test_graph_dir();
    CSRGraph graph;
    graph.load_csv(dir + "/edges.csv", dir + "/nodes.csv");

    AttackPath dijk = dijkstra_min_severity(graph, 0, 9);
    ASSERT_TRUE(!dijk.nodes.empty());
    ASSERT_EQ(dijk.nodes.front(), 0u);
    ASSERT_EQ(dijk.nodes.back(), 9u);

    // Dijkstra severity should be <= any BFS path severity
    AttackPath bfs = bfs_shortest_path(graph, 0, 9);
    ASSERT_TRUE(dijk.total_severity <= bfs.total_severity || bfs.nodes.empty());
}

void test_pareto_search_basic() {
    std::string dir = create_test_graph_dir();
    CSRGraph graph;
    graph.load_csv(dir + "/edges.csv", dir + "/nodes.csv");

    ParetoFront front = serial_pareto_search(graph, 0, 9);
    ASSERT_TRUE(!front.empty());

    // Should have multiple non-dominated paths (our graph has several routes)
    ASSERT_TRUE(front.size() >= 1);
}

void test_pareto_no_dominated() {
    std::string dir = create_test_graph_dir();
    CSRGraph graph;
    graph.load_csv(dir + "/edges.csv", dir + "/nodes.csv");

    ParetoFront front = serial_pareto_search(graph, 0, 9);
    ASSERT_TRUE(validate_pareto_front(front));
}

void test_pareto_contains_bfs() {
    std::string dir = create_test_graph_dir();
    CSRGraph graph;
    graph.load_csv(dir + "/edges.csv", dir + "/nodes.csv");

    AttackPath bfs = bfs_shortest_path(graph, 0, 9);
    ParetoFront front = serial_pareto_search(graph, 0, 9);

    if (!bfs.nodes.empty() && !front.empty()) {
        // The min-hops point in the front should match BFS hop count
        uint32_t min_hops = front.paths.front().total_hops;
        ASSERT_EQ(min_hops, bfs.total_hops);
    }
}

void test_pareto_contains_dijkstra() {
    std::string dir = create_test_graph_dir();
    CSRGraph graph;
    graph.load_csv(dir + "/edges.csv", dir + "/nodes.csv");

    AttackPath dijk = dijkstra_min_severity(graph, 0, 9);
    ParetoFront front = serial_pareto_search(graph, 0, 9);

    if (!dijk.nodes.empty() && !front.empty()) {
        // The min-severity point in the front should match Dijkstra severity
        uint32_t min_sev = INF_COST;
        for (const auto& p : front.paths) {
            if (p.total_severity < min_sev) min_sev = p.total_severity;
        }
        ASSERT_EQ(min_sev, dijk.total_severity);
    }
}

void test_remediation_ranking() {
    std::string dir = create_test_graph_dir();
    CSRGraph graph;
    graph.load_csv(dir + "/edges.csv", dir + "/nodes.csv");

    ParetoFront front = serial_pareto_search(graph, 0, 9);
    if (!front.empty()) {
        auto rems = remediation_rank(graph, front, 0, 9);
        ASSERT_TRUE(!rems.empty());
        // Should be sorted by priority descending
        for (size_t i = 1; i < rems.size(); ++i) {
            ASSERT_TRUE(rems[i].priority_score <= rems[i-1].priority_score);
        }
    }
}

void test_graph_stats() {
    std::string dir = create_test_graph_dir();
    CSRGraph graph;
    graph.load_csv(dir + "/edges.csv", dir + "/nodes.csv");
    auto stats = graph.compute_stats();
    ASSERT_EQ(stats.num_nodes, 10u);
    ASSERT_TRUE(stats.avg_degree > 0);
}

void test_timer() {
    ScopedTimer t("test");
    // Do some work
    volatile int sum = 0;
    for (int i = 0; i < 100000; ++i) sum += i;
    (void)sum;
    double ms = t.stop();
    ASSERT_TRUE(ms >= 0.0);
}

void test_node_finder() {
    std::string dir = create_test_graph_dir();
    CSRGraph graph;
    graph.load_csv(dir + "/edges.csv", dir + "/nodes.csv");

    NodeId da = graph.find_node_by_name("Domain Admins");
    ASSERT_EQ(da, 9u);

    auto targets = graph.find_domain_admin_targets();
    ASSERT_TRUE(!targets.empty());
    ASSERT_EQ(targets[0], 9u);
}

static void test_weight_profile_scoring() {
    ASSERT_EQ(get_severity_with_profile(EdgeType::MemberOf, WeightProfile::Conservative), 1);
    ASSERT_EQ(get_severity_with_profile(EdgeType::AdminTo, WeightProfile::Conservative), 5);
    ASSERT_EQ(get_severity_with_profile(EdgeType::DCSync, WeightProfile::Aggressive), 5);
    ASSERT_EQ(get_severity_with_profile(EdgeType::CanRDP, WeightProfile::Aggressive), 1);
    ASSERT_EQ(get_severity_with_profile(EdgeType::DCSync, WeightProfile::Flat), 3);
    ASSERT_EQ(get_severity_with_profile(EdgeType::MemberOf, WeightProfile::Flat), 3);
    ASSERT_TRUE(string_to_weight_profile("CONSERVATIVE") == WeightProfile::Conservative);

    std::string dir = create_test_graph_dir();
    CSRGraph graph;
    ASSERT_TRUE(graph.load_csv(dir + "/edges.csv", dir + "/nodes.csv"));
    ParetoFront f_def = serial_pareto_search(graph, 0, 9);
    ASSERT_TRUE(f_def.size() >= 2);

    graph.apply_weight_profile(WeightProfile::Flat);
    ParetoFront f_flat = serial_pareto_search(graph, 0, 9);
    // Flat weights make cumulative severity strictly proportional to hops -> collapses front to shortest path
    ASSERT_EQ(f_flat.size(), 1u);
    ASSERT_EQ(f_flat.paths[0].total_hops, 3u);
    ASSERT_EQ(f_flat.paths[0].total_severity, 9u);
}

static void test_bloodhound_target_recognition() {
    std::string dir = "/tmp/sopf_bh_rec_r" + std::to_string(g_mpi_rank);
    std::filesystem::create_directories(dir);
    {
        std::ofstream nf(dir + "/nodes.csv");
        nf << "node_id,name,type,tier,attributes_json\n";
        nf << "0,ALICE.INTERN@CORP.LOCAL,User,2,\"{\"\"is_entry_point\"\": true}\"\n";
        nf << "1,WS01.CORP.LOCAL,Computer,2,{}\n";
        nf << "2,DOMAIN ADMINS@CORP.LOCAL,Group,0,{}\n";
    }
    {
        std::ofstream ef(dir + "/edges.csv");
        ef << "src_id,dst_id,src_name,dst_name,src_type,dst_type,edge_type,severity,detection_coverage,attack_technique,src_tier,dst_tier\n";
        ef << "0,1,ALICE.INTERN@CORP.LOCAL,WS01.CORP.LOCAL,User,Computer,CanRDP,2,3,T1021.001,2,2\n";
        ef << "1,2,WS01.CORP.LOCAL,DOMAIN ADMINS@CORP.LOCAL,Computer,Group,WriteDACL,5,2,T1222.001,2,0\n";
    }
    CSRGraph g;
    ASSERT_TRUE(g.load_csv(dir + "/edges.csv", dir + "/nodes.csv"));
    auto eps = g.find_entry_points();
    auto das = g.find_domain_admin_targets();
    ASSERT_EQ(eps.size(), 1u);
    ASSERT_EQ(eps[0], 0u);
    ASSERT_EQ(das.size(), 1u);
    ASSERT_EQ(das[0], 2u);
    ParetoFront pf = serial_pareto_search(g, eps[0], das[0]);
    ASSERT_EQ(pf.size(), 1u);
    ASSERT_EQ(pf.paths[0].total_severity, 7u);
}

static void verify_front_semantics(const CSRGraph& graph, const ParetoFront& front,
                                   NodeId src, NodeId dst) {
    ASSERT_TRUE(validate_pareto_front(front));
    for (const auto& p : front.paths) {
        ASSERT_TRUE(validate_path(graph, p, src, dst));
    }
}

// ══════════════════════════════════════════════════════════════════════════
// Main test runner
// ══════════════════════════════════════════════════════════════════════════

int main(int argc, char* argv[]) {
#ifdef SOPF_MPI_ENABLED
    int mpi_prov = 0;
    MPI_Init_thread(&argc, &argv, MPI_THREAD_FUNNELED, &mpi_prov);
    MPI_Comm_rank(MPI_COMM_WORLD, &g_mpi_rank);
    MPI_Comm_size(MPI_COMM_WORLD, &g_mpi_size);
#else
    (void)argc;
    (void)argv;
#endif

    if (g_mpi_rank == 0) {
        printf(C_BOLD "\n══════════════════════════════════════════════════════════\n");
        printf("  SOPF Test Suite (MPI ranks: %d)\n", g_mpi_size);
        printf("══════════════════════════════════════════════════════════\n\n" C_RESET);
    }

    run_test("label_dominance", test_label_dominance);
    run_test("edge_type_strings", test_edge_type_strings);
    run_test("severity_ranges", test_severity_ranges);
    run_test("graph_load", test_graph_load);
    run_test("bfs_shortest", test_bfs_shortest);
    run_test("bfs_unreachable", test_bfs_unreachable);
    run_test("bfs_self", test_bfs_self);
    run_test("dijkstra_min_severity", test_dijkstra_min_severity);
    run_test("pareto_search_basic", test_pareto_search_basic);
    run_test("pareto_no_dominated", test_pareto_no_dominated);
    run_test("pareto_contains_bfs", test_pareto_contains_bfs);
    run_test("pareto_contains_dijkstra", test_pareto_contains_dijkstra);
    run_test("remediation_ranking", test_remediation_ranking);
    run_test("graph_stats", test_graph_stats);
    run_test("timer", test_timer);
    run_test("node_finder", test_node_finder);
    run_test("weight_profile_scoring", test_weight_profile_scoring);
    run_test("bloodhound_target_recognition", test_bloodhound_target_recognition);

#ifdef SOPF_OPENMP_ENABLED
    if (g_mpi_rank == 0) printf(C_BOLD "\n── OpenMP Parallel Tests ──\n\n" C_RESET);

    // Test: OMP Pareto produces valid Pareto front
    run_test("omp_pareto_valid", []() {
        std::string dir = create_test_graph_dir();
        CSRGraph graph;
        graph.load_csv(dir + "/edges.csv", dir + "/nodes.csv");
        ParetoFront front = omp_pareto_search(graph, 0, 9, 2);
        ASSERT_TRUE(!front.empty());
        ASSERT_TRUE(validate_pareto_front(front));
    });

    // Test: OMP matches serial on 1 thread
    run_test("omp_matches_serial_1t", []() {
        std::string dir = create_test_graph_dir();
        CSRGraph graph;
        graph.load_csv(dir + "/edges.csv", dir + "/nodes.csv");
        ParetoFront serial = serial_pareto_search(graph, 0, 9);
        ParetoFront omp1   = omp_pareto_search(graph, 0, 9, 1);
        ASSERT_EQ(serial.size(), omp1.size());
        for (size_t i = 0; i < serial.size(); ++i) {
            ASSERT_EQ(serial.paths[i].total_hops, omp1.paths[i].total_hops);
            ASSERT_EQ(serial.paths[i].total_severity, omp1.paths[i].total_severity);
        }
    });

    // Test: OMP matches serial on 2 threads
    run_test("omp_matches_serial_2t", []() {
        std::string dir = create_test_graph_dir();
        CSRGraph graph;
        graph.load_csv(dir + "/edges.csv", dir + "/nodes.csv");
        ParetoFront serial = serial_pareto_search(graph, 0, 9);
        ParetoFront omp2   = omp_pareto_search(graph, 0, 9, 2);
        ASSERT_EQ(serial.size(), omp2.size());
        for (size_t i = 0; i < serial.size(); ++i) {
            ASSERT_EQ(serial.paths[i].total_hops, omp2.paths[i].total_hops);
            ASSERT_EQ(serial.paths[i].total_severity, omp2.paths[i].total_severity);
        }
    });

    // Test: OMP matches serial on 4 threads
    run_test("omp_matches_serial_4t", []() {
        std::string dir = create_test_graph_dir();
        CSRGraph graph;
        graph.load_csv(dir + "/edges.csv", dir + "/nodes.csv");
        ParetoFront serial = serial_pareto_search(graph, 0, 9);
        ParetoFront omp4   = omp_pareto_search(graph, 0, 9, 4);
        ASSERT_EQ(serial.size(), omp4.size());
        for (size_t i = 0; i < serial.size(); ++i) {
            ASSERT_EQ(serial.paths[i].total_hops, omp4.paths[i].total_hops);
            ASSERT_EQ(serial.paths[i].total_severity, omp4.paths[i].total_severity);
        }
    });

    // Test: OMP matches serial on 8 threads
    run_test("omp_matches_serial_8t", []() {
        std::string dir = create_test_graph_dir();
        CSRGraph graph;
        graph.load_csv(dir + "/edges.csv", dir + "/nodes.csv");
        ParetoFront serial = serial_pareto_search(graph, 0, 9);
        ParetoFront omp8   = omp_pareto_search(graph, 0, 9, 8);
        ASSERT_EQ(serial.size(), omp8.size());
        for (size_t i = 0; i < serial.size(); ++i) {
            ASSERT_EQ(serial.paths[i].total_hops, omp8.paths[i].total_hops);
            ASSERT_EQ(serial.paths[i].total_severity, omp8.paths[i].total_severity);
        }
    });

    // Test: OMP Pareto contains BFS result
    run_test("omp_pareto_contains_bfs", []() {
        std::string dir = create_test_graph_dir();
        CSRGraph graph;
        graph.load_csv(dir + "/edges.csv", dir + "/nodes.csv");
        AttackPath bfs = bfs_shortest_path(graph, 0, 9);
        ParetoFront omp_front = omp_pareto_search(graph, 0, 9, 4);
        if (!bfs.nodes.empty() && !omp_front.empty()) {
            uint32_t min_hops = omp_front.paths.front().total_hops;
            ASSERT_EQ(min_hops, bfs.total_hops);
        }
    });

    // Test: OMP Pareto contains Dijkstra result
    run_test("omp_pareto_contains_dijkstra", []() {
        std::string dir = create_test_graph_dir();
        CSRGraph graph;
        graph.load_csv(dir + "/edges.csv", dir + "/nodes.csv");
        AttackPath dijk = dijkstra_min_severity(graph, 0, 9);
        ParetoFront omp_front = omp_pareto_search(graph, 0, 9, 4);
        if (!dijk.nodes.empty() && !omp_front.empty()) {
            uint32_t min_sev = INF_COST;
            for (const auto& p : omp_front.paths)
                if (p.total_severity < min_sev) min_sev = p.total_severity;
            ASSERT_EQ(min_sev, dijk.total_severity);
        }
    });

    // Test: OMP handles unreachable target
    run_test("omp_unreachable", []() {
        std::string dir = create_test_graph_dir();
        CSRGraph graph;
        graph.load_csv(dir + "/edges.csv", dir + "/nodes.csv");
        ParetoFront front = omp_pareto_search(graph, 9, 0, 4);
        ASSERT_TRUE(front.empty());
    });

    // Test: OMP with stats API
    run_test("omp_with_stats", []() {
        std::string dir = create_test_graph_dir();
        CSRGraph graph;
        graph.load_csv(dir + "/edges.csv", dir + "/nodes.csv");
        double exp_ms, mrg_ms;
        size_t labels, pruned, levels, max_f;
        ParetoFront front = omp_pareto_search_with_stats(
            graph, 0, 9, 2, exp_ms, mrg_ms, labels, pruned, levels, max_f);
        ASSERT_TRUE(!front.empty());
        ASSERT_TRUE(levels > 0);
        ASSERT_TRUE(labels > 0);
    });

    // Test: default num_threads = 0 works without out-of-bounds crash
    run_test("omp_default_num_threads_zero", []() {
        std::string dir = create_test_graph_dir();
        CSRGraph graph;
        graph.load_csv(dir + "/edges.csv", dir + "/nodes.csv");
        ParetoFront serial = serial_pareto_search(graph, 0, 9);
        ParetoFront omp0   = omp_pareto_search(graph, 0, 9, 0);
        verify_front_semantics(graph, omp0, 0, 9);
        ASSERT_EQ(serial.size(), omp0.size());
        for (size_t i = 0; i < serial.size(); ++i) {
            ASSERT_EQ(serial.paths[i].total_hops, omp0.paths[i].total_hops);
            ASSERT_EQ(serial.paths[i].total_severity, omp0.paths[i].total_severity);
        }
    });

    // Test: analytical exact-answer Pareto front (4 distinct points)
    //   Path A (1 hop):  0 -> 5           (GenericAll sev=5)        => (1, 5)
    //   Path B (2 hops): 0 -> 1 -> 5      (CanRDP 2 + CanRDP 2)     => (2, 4)
    //   Path C (3 hops): 0 -> 2 -> 3 -> 5 (MemberOf 1 * 3)          => (3, 3)
    //   Path D (4 hops): 0 -> 4 -> 2 -> 3 -> 5 (Contains 1*4)       => dominated by (3,3)
    //   Path E (2 hops dominated): 0 -> 4 -> 5 (WriteDACL 5 + 1=6)  => dominated by (1,5) & (2,4)
    run_test("omp_exact_analytical_front", []() {
        if (g_mpi_rank != 0) return;
        const std::string dir_str = "/tmp/sopf_analytical_test_r" + std::to_string(g_mpi_rank);
        const char* dir = dir_str.c_str();
        std::filesystem::create_directories(dir);
        {
            std::ofstream nf(std::string(dir) + "/nodes.csv");
            nf << "node_id,name,type,tier,attributes_json\n";
            nf << "0,entry,User,2,\"{\"\"is_entry_point\"\": true}\"\n";
            nf << "1,mid1,Computer,1,{}\n";
            nf << "2,mid2,Group,2,{}\n";
            nf << "3,mid3,Group,1,{}\n";
            nf << "4,mid4,OU,2,{}\n";
            nf << "5,Domain Admins,Group,0,{}\n";
        }
        {
            std::ofstream ef(std::string(dir) + "/edges.csv");
            ef << "src_id,dst_id,src_name,dst_name,src_type,dst_type,"
                  "edge_type,severity,detection_coverage,attack_technique,src_tier,dst_tier\n";
            ef << "0,5,entry,Domain Admins,User,Group,GenericAll,5,2,T1222.001,2,0\n";
            ef << "0,1,entry,mid1,User,Computer,CanRDP,2,3,T1021.001,2,1\n";
            ef << "1,5,mid1,Domain Admins,Computer,Group,CanRDP,2,3,T1021.001,1,0\n";
            ef << "0,2,entry,mid2,User,Group,MemberOf,1,0,,2,2\n";
            ef << "2,3,mid2,mid3,Group,Group,MemberOf,1,0,,2,1\n";
            ef << "3,5,mid3,Domain Admins,Group,Group,MemberOf,1,0,,1,0\n";
            ef << "0,4,entry,mid4,User,OU,Contains,1,0,,2,2\n";
            ef << "4,2,mid4,mid2,OU,Group,Contains,1,0,,2,2\n";
            ef << "4,5,mid4,Domain Admins,OU,Group,WriteDACL,5,2,T1222.001,2,0\n";
            // Multi-edge between 0->5 (worse alternative should never beat GenericAll/CanRDP)
            ef << "0,1,entry,mid1,User,Computer,WriteDACL,5,2,T1222.001,2,1\n";
        }
        CSRGraph graph;
        ASSERT_TRUE(graph.load_csv(std::string(dir) + "/edges.csv",
                                   std::string(dir) + "/nodes.csv"));
        // Verify entry-point parsing from attributes_json
        auto eps = graph.find_entry_points();
        ASSERT_EQ(eps.size(), 1u);
        ASSERT_EQ(eps[0], 0u);

        ParetoFront serial = serial_pareto_search(graph, 0, 5);
        verify_front_semantics(graph, serial, 0, 5);
        ASSERT_EQ(serial.size(), 3u);
        ASSERT_EQ(serial.paths[0].total_hops, 1u); ASSERT_EQ(serial.paths[0].total_severity, 5u);
        ASSERT_EQ(serial.paths[1].total_hops, 2u); ASSERT_EQ(serial.paths[1].total_severity, 4u);
        ASSERT_EQ(serial.paths[2].total_hops, 3u); ASSERT_EQ(serial.paths[2].total_severity, 3u);

        for (int nt : {1, 2, 4, 8}) {
            ParetoFront omp = omp_pareto_search(graph, 0, 5, nt);
            verify_front_semantics(graph, omp, 0, 5);
            ASSERT_EQ(omp.size(), 3u);
            for (size_t i = 0; i < 3; ++i) {
                ASSERT_EQ(omp.paths[i].total_hops, serial.paths[i].total_hops);
                ASSERT_EQ(omp.paths[i].total_severity, serial.paths[i].total_severity);
            }
        }
    });

    // Test: cyclic graph with self-loops and multi-edges
    run_test("omp_cyclic_selfloop_multiedge", []() {
        if (g_mpi_rank != 0) return;
        const char* dir = "/tmp/sopf_cyclic_test";
        std::filesystem::create_directories(dir);
        {
            std::ofstream nf(std::string(dir) + "/nodes.csv");
            nf << "node_id,name,type,tier,attributes_json\n";
            for (int i = 0; i < 6; ++i) {
                nf << i << "," << (i == 5 ? "Domain Admins" : "n" + std::to_string(i))
                   << ",User," << (i == 5 ? 0 : 2) << ",{}\n";
            }
        }
        {
            std::ofstream ef(std::string(dir) + "/edges.csv");
            ef << "src_id,dst_id,src_name,dst_name,src_type,dst_type,"
                  "edge_type,severity,detection_coverage,attack_technique,src_tier,dst_tier\n";
            // Cycles and self-loops
            ef << "0,0,n0,n0,User,User,CanRDP,2,3,T1021.001,2,2\n";
            ef << "1,1,n1,n1,User,User,HasSession,3,1,T1563,2,2\n";
            ef << "0,1,n0,n1,User,User,GenericAll,5,2,T1222.001,2,2\n";
            ef << "0,1,n0,n1,User,User,MemberOf,1,0,,2,2\n";
            ef << "1,0,n1,n0,User,User,MemberOf,1,0,,2,2\n";
            ef << "1,2,n1,n2,User,User,AdminTo,4,3,T1078,2,2\n";
            ef << "2,1,n2,n1,User,User,MemberOf,1,0,,2,2\n";
            ef << "2,5,n2,Domain Admins,User,User,WriteDACL,5,2,T1222.001,2,0\n";
            ef << "0,3,n0,n3,User,User,CanRDP,2,3,T1021.001,2,2\n";
            ef << "3,4,n3,n4,User,User,CanRDP,2,3,T1021.001,2,2\n";
            ef << "4,5,n4,Domain Admins,User,User,MemberOf,1,0,,2,0\n";
        }
        CSRGraph graph;
        ASSERT_TRUE(graph.load_csv(std::string(dir) + "/edges.csv",
                                   std::string(dir) + "/nodes.csv"));
        ParetoFront serial = serial_pareto_search(graph, 0, 5);
        verify_front_semantics(graph, serial, 0, 5);
        for (int nt : {0, 1, 2, 4, 8}) {
            ParetoFront omp = omp_pareto_search(graph, 0, 5, nt);
            verify_front_semantics(graph, omp, 0, 5);
            ASSERT_EQ(serial.size(), omp.size());
            for (size_t i = 0; i < serial.size(); ++i) {
                ASSERT_EQ(serial.paths[i].total_hops, omp.paths[i].total_hops);
                ASSERT_EQ(serial.paths[i].total_severity, omp.paths[i].total_severity);
            }
        }
    });

    // Test: 10 randomized graphs comparing serial vs OpenMP (1,2,4,8 threads)
    run_test("omp_random_graphs_parity", []() {
        if (g_mpi_rank != 0) return;
        const char* dir = "/tmp/sopf_rand_test";
        std::filesystem::create_directories(dir);
        const EdgeType ets[] = {
            EdgeType::MemberOf, EdgeType::CanRDP, EdgeType::HasSession,
            EdgeType::AdminTo, EdgeType::GenericAll
        };
        for (int g = 0; g < 10; ++g) {
            std::mt19937 rng(1000u + static_cast<unsigned>(g));
            const int n_nodes = 60;
            {
                std::ofstream nf(std::string(dir) + "/nodes.csv");
                nf << "node_id,name,type,tier,attributes_json\n";
                for (int i = 0; i < n_nodes; ++i) {
                    nf << i << "," << (i == n_nodes - 1 ? "Domain Admins" : "n" + std::to_string(i))
                       << ",User,2,{}\n";
                }
            }
            {
                std::ofstream ef(std::string(dir) + "/edges.csv");
                ef << "src_id,dst_id,src_name,dst_name,src_type,dst_type,"
                      "edge_type,severity,detection_coverage,attack_technique,src_tier,dst_tier\n";
                for (int e = 0; e < 260; ++e) {
                    int u = static_cast<int>(rng() % n_nodes);
                    int v = static_cast<int>(rng() % n_nodes);
                    EdgeType et = ets[rng() % 5];
                    ef << u << "," << v << ",n" << u << ",n" << v << ",User,User,"
                       << edge_type_to_string(et) << ","
                       << static_cast<int>(get_default_severity(et)) << ","
                       << static_cast<int>(get_default_detection_coverage(et))
                       << "," << get_attack_technique_id(et) << ",2,2\n";
                }
                // Ensure guaranteed path with mix of long-low and short-high paths
                ef << "0,10,n0,n10,User,User,GenericAll,5,2,T1222.001,2,1\n";
                ef << "10," << (n_nodes - 1) << ",n10,Domain Admins,User,User,GenericAll,5,2,T1222.001,1,0\n";
            }
            CSRGraph graph;
            ASSERT_TRUE(graph.load_csv(std::string(dir) + "/edges.csv",
                                       std::string(dir) + "/nodes.csv"));
            ParetoFront serial = serial_pareto_search(graph, 0, n_nodes - 1);
            verify_front_semantics(graph, serial, 0, n_nodes - 1);
            for (int nt : {1, 2, 4, 8}) {
                ParetoFront omp = omp_pareto_search(graph, 0, n_nodes - 1, nt);
                verify_front_semantics(graph, omp, 0, n_nodes - 1);
                ASSERT_EQ(serial.size(), omp.size());
                for (size_t i = 0; i < serial.size(); ++i) {
                    ASSERT_EQ(serial.paths[i].total_hops, omp.paths[i].total_hops);
                    ASSERT_EQ(serial.paths[i].total_severity, omp.paths[i].total_severity);
                }
            }
        }
    });

    // Test: counterfactual remediation serial vs OpenMP parity
    run_test("omp_counterfactual_remediation_parity", []() {
        std::string dir = create_test_graph_dir();
        CSRGraph graph;
        graph.load_csv(dir + "/edges.csv", dir + "/nodes.csv");
        ParetoFront front = omp_pareto_search(graph, 0, 9, 4);
        auto rem_s = evaluate_remediations_serial(graph, front, 0, 9, 20);
        auto rem_p = evaluate_remediations_omp(graph, front, 0, 9, 20, 4);
        ASSERT_EQ(rem_s.size(), rem_p.size());
        ASSERT_TRUE(!rem_s.empty());
        for (size_t i = 0; i < rem_s.size(); ++i) {
            ASSERT_EQ(rem_s[i].edge_src, rem_p[i].edge_src);
            ASSERT_EQ(rem_s[i].edge_dst, rem_p[i].edge_dst);
            ASSERT_EQ(static_cast<uint8_t>(rem_s[i].edge_type),
                      static_cast<uint8_t>(rem_p[i].edge_type));
            ASSERT_EQ(rem_s[i].priority_score, rem_p[i].priority_score);
        }
    });

    // Test: real generated datasets parity across entry points (tiny + small)
    run_test("omp_generated_datasets_parity", []() {
        for (const char* ds : {"tiny", "small"}) {
            std::string base = std::string(SOPF_TEST_DATA_DIR) + "/" + ds;
            for (const char* file : {"/edges.csv", "/nodes.csv"})
                if (!std::filesystem::is_regular_file(base + file))
                    throw std::runtime_error("Missing test fixture: " + base + file);

            CSRGraph graph;
            ASSERT_TRUE(graph.load_csv(base + "/edges.csv", base + "/nodes.csv"));
            auto eps = graph.find_entry_points();
            auto targets = graph.find_domain_admin_targets();
            ASSERT_TRUE(!eps.empty());
            ASSERT_TRUE(!targets.empty());
            NodeId dst = targets[0];

            size_t count = std::min<size_t>(eps.size(), 5);
            for (size_t k = 0; k < count; ++k) {
                NodeId src = eps[k];
                ParetoFront serial = serial_pareto_search(graph, src, dst);
                verify_front_semantics(graph, serial, src, dst);
                for (int nt : {2, 4, 8}) {
                    ParetoFront omp = omp_pareto_search(graph, src, dst, nt);
                    verify_front_semantics(graph, omp, src, dst);
                    ASSERT_EQ(serial.size(), omp.size());
                    for (size_t i = 0; i < serial.size(); ++i) {
                        ASSERT_EQ(serial.paths[i].total_hops, omp.paths[i].total_hops);
                        ASSERT_EQ(serial.paths[i].total_severity, omp.paths[i].total_severity);
                    }
                }
            }
        }
    });

    run_test("omp_weight_profile_parity", []() {
        if (g_mpi_rank != 0) return;
        std::string dir = create_test_graph_dir();
        CSRGraph graph;
        ASSERT_TRUE(graph.load_csv(dir + "/edges.csv", dir + "/nodes.csv"));
        for (WeightProfile prof : {WeightProfile::Conservative, WeightProfile::Aggressive, WeightProfile::Flat}) {
            graph.apply_weight_profile(prof);
            ParetoFront ser = serial_pareto_search(graph, 0, 9);
            ParetoFront omp = omp_pareto_search(graph, 0, 9, 4);
            verify_front_semantics(graph, omp, 0, 9);
            ASSERT_EQ(ser.size(), omp.size());
            for (size_t i = 0; i < ser.size(); ++i) {
                ASSERT_EQ(ser.paths[i].total_hops, omp.paths[i].total_hops);
                ASSERT_EQ(ser.paths[i].total_severity, omp.paths[i].total_severity);
            }
        }
    });
#endif

#ifdef SOPF_MPI_ENABLED
    if (g_mpi_rank == 0) printf(C_BOLD "\n── MPI + Hybrid Parallel Tests (%d ranks) ──\n\n" C_RESET, g_mpi_size);

    // Helper: collective parity check comparing serial on rank 0 against MPI on all ranks
    run_test("mpi_matches_serial_hash", []() {
        CSRGraph graph;
        if (g_mpi_rank == 0) {
            std::string dir = create_test_graph_dir();
            ASSERT_TRUE(graph.load_csv(dir + "/edges.csv", dir + "/nodes.csv"));
        }
        MpiParetoStats stats;
        ParetoFront mpi_f = mpi_pareto_search(graph, 0, 9, PartitionStrategy::Hash, 1,
                                              MPI_COMM_WORLD, &stats);
        if (g_mpi_rank == 0) {
            verify_front_semantics(graph, mpi_f, 0, 9);
            ParetoFront ser = serial_pareto_search(graph, 0, 9);
            ASSERT_EQ(ser.size(), mpi_f.size());
            for (size_t i = 0; i < ser.size(); ++i) {
                ASSERT_EQ(ser.paths[i].total_hops, mpi_f.paths[i].total_hops);
                ASSERT_EQ(ser.paths[i].total_severity, mpi_f.paths[i].total_severity);
            }
        } else {
            // Non-root ranks still receive full ParetoFront
            ASSERT_TRUE(!mpi_f.empty());
        }
    });

    run_test("mpi_matches_serial_range", []() {
        CSRGraph graph;
        if (g_mpi_rank == 0) {
            std::string dir = create_test_graph_dir();
            ASSERT_TRUE(graph.load_csv(dir + "/edges.csv", dir + "/nodes.csv"));
        }
        MpiParetoStats stats;
        ParetoFront mpi_f = mpi_pareto_search(graph, 0, 9, PartitionStrategy::Range, 1,
                                              MPI_COMM_WORLD, &stats);
        if (g_mpi_rank == 0) {
            ParetoFront ser = serial_pareto_search(graph, 0, 9);
            verify_front_semantics(graph, mpi_f, 0, 9);
            ASSERT_EQ(ser.size(), mpi_f.size());
            for (size_t i = 0; i < ser.size(); ++i) {
                ASSERT_EQ(ser.paths[i].total_hops, mpi_f.paths[i].total_hops);
                ASSERT_EQ(ser.paths[i].total_severity, mpi_f.paths[i].total_severity);
            }
        }
    });

    run_test("mpi_matches_serial_locality", []() {
        CSRGraph graph;
        if (g_mpi_rank == 0) {
            std::string dir = create_test_graph_dir();
            ASSERT_TRUE(graph.load_csv(dir + "/edges.csv", dir + "/nodes.csv"));
        }
        MpiParetoStats stats;
        ParetoFront mpi_f = mpi_pareto_search(graph, 0, 9, PartitionStrategy::Locality, 1,
                                              MPI_COMM_WORLD, &stats);
        if (g_mpi_rank == 0) {
            ParetoFront ser = serial_pareto_search(graph, 0, 9);
            verify_front_semantics(graph, mpi_f, 0, 9);
            ASSERT_EQ(ser.size(), mpi_f.size());
            for (size_t i = 0; i < ser.size(); ++i) {
                ASSERT_EQ(ser.paths[i].total_hops, mpi_f.paths[i].total_hops);
                ASSERT_EQ(ser.paths[i].total_severity, mpi_f.paths[i].total_severity);
            }
        }
    });

    run_test("mpi_unreachable_and_self", []() {
        CSRGraph graph;
        if (g_mpi_rank == 0) {
            std::string dir = create_test_graph_dir();
            ASSERT_TRUE(graph.load_csv(dir + "/edges.csv", dir + "/nodes.csv"));
        }
        ParetoFront empty_f = mpi_pareto_search(graph, 9, 0, PartitionStrategy::Hash, 1);
        ASSERT_TRUE(empty_f.empty());

        ParetoFront self_f = mpi_pareto_search(graph, 5, 5, PartitionStrategy::Hash, 1);
        ASSERT_EQ(self_f.size(), 1u);
        ASSERT_EQ(self_f.paths[0].total_hops, 0u);
        ASSERT_EQ(self_f.paths[0].total_severity, 0u);
    });

    run_test("mpi_hybrid_cyclic_multiedge_2t", []() {
        CSRGraph graph;
        if (g_mpi_rank == 0) {
            const char* dir = "/tmp/sopf_cyclic_test";
            ASSERT_TRUE(graph.load_csv(std::string(dir) + "/edges.csv",
                                       std::string(dir) + "/nodes.csv"));
        }
        ParetoFront mpi_h = mpi_pareto_search(graph, 0, 5, PartitionStrategy::Locality, 2);
        if (g_mpi_rank == 0) {
            ParetoFront ser = serial_pareto_search(graph, 0, 5);
            verify_front_semantics(graph, mpi_h, 0, 5);
            ASSERT_EQ(ser.size(), mpi_h.size());
            for (size_t i = 0; i < ser.size(); ++i) {
                ASSERT_EQ(ser.paths[i].total_hops, mpi_h.paths[i].total_hops);
                ASSERT_EQ(ser.paths[i].total_severity, mpi_h.paths[i].total_severity);
            }
        }
    });

    run_test("mpi_hybrid_random_graphs_parity", []() {
        const EdgeType ets[] = {
            EdgeType::MemberOf, EdgeType::CanRDP, EdgeType::HasSession,
            EdgeType::AdminTo, EdgeType::GenericAll
        };
        for (int g = 0; g < 6; ++g) {
            CSRGraph graph;
            const int n_nodes = 60;
            if (g_mpi_rank == 0) {
                const char* dir = "/tmp/sopf_mpi_rand_test";
                std::filesystem::create_directories(dir);
                std::mt19937 rng(5000u + static_cast<unsigned>(g));
                {
                    std::ofstream nf(std::string(dir) + "/nodes.csv");
                    nf << "node_id,name,type,tier,attributes_json\n";
                    for (int i = 0; i < n_nodes; ++i) {
                        nf << i << "," << (i == n_nodes - 1 ? "Domain Admins" : "n" + std::to_string(i))
                           << ",User,2,{}\n";
                    }
                }
                {
                    std::ofstream ef(std::string(dir) + "/edges.csv");
                    ef << "src_id,dst_id,src_name,dst_name,src_type,dst_type,"
                          "edge_type,severity,detection_coverage,attack_technique,src_tier,dst_tier\n";
                    for (int e = 0; e < 260; ++e) {
                        int u = static_cast<int>(rng() % n_nodes);
                        int v = static_cast<int>(rng() % n_nodes);
                        EdgeType et = ets[rng() % 5];
                        ef << u << "," << v << ",n" << u << ",n" << v << ",User,User,"
                           << edge_type_to_string(et) << ","
                           << static_cast<int>(get_default_severity(et)) << ","
                           << static_cast<int>(get_default_detection_coverage(et))
                           << "," << get_attack_technique_id(et) << ",2,2\n";
                    }
                    ef << "0,10,n0,n10,User,User,GenericAll,5,2,T1222.001,2,1\n";
                    ef << "10," << (n_nodes - 1) << ",n10,Domain Admins,User,User,GenericAll,5,2,T1222.001,1,0\n";
                }
                ASSERT_TRUE(graph.load_csv(std::string(dir) + "/edges.csv",
                                           std::string(dir) + "/nodes.csv"));
            }
            PartitionStrategy ps = (g % 3 == 0) ? PartitionStrategy::Hash
                                 : (g % 3 == 1) ? PartitionStrategy::Range
                                                : PartitionStrategy::Locality;
            ParetoFront mpi_f = mpi_pareto_search(graph, 0, n_nodes - 1, ps, 2);
            if (g_mpi_rank == 0) {
                ParetoFront ser = serial_pareto_search(graph, 0, n_nodes - 1);
                verify_front_semantics(graph, mpi_f, 0, n_nodes - 1);
                ASSERT_EQ(ser.size(), mpi_f.size());
                for (size_t i = 0; i < ser.size(); ++i) {
                    ASSERT_EQ(ser.paths[i].total_hops, mpi_f.paths[i].total_hops);
                    ASSERT_EQ(ser.paths[i].total_severity, mpi_f.paths[i].total_severity);
                }
            }
        }
    });

    run_test("mpi_remediation_static_dynamic_parity", []() {
        CSRGraph graph;
        if (g_mpi_rank == 0) {
            std::string dir = create_test_graph_dir();
            ASSERT_TRUE(graph.load_csv(dir + "/edges.csv", dir + "/nodes.csv"));
        }
        ParetoFront mpi_f = mpi_pareto_search(graph, 0, 9, PartitionStrategy::Hash, 2);
        MpiRemediationStats st_stat, st_dyn;
        auto rem_stat = evaluate_remediations_mpi(
            g_mpi_rank == 0 ? &graph : nullptr, mpi_f, 0, 9, false, 20, 2, MPI_COMM_WORLD, &st_stat);
        auto rem_dyn = evaluate_remediations_mpi(
            g_mpi_rank == 0 ? &graph : nullptr, mpi_f, 0, 9, true, 20, 2, MPI_COMM_WORLD, &st_dyn);
        ASSERT_EQ(rem_stat.size(), rem_dyn.size());
        if (g_mpi_rank == 0) {
            auto rem_ser = evaluate_remediations_serial(graph, mpi_f, 0, 9, 20);
            ASSERT_EQ(rem_ser.size(), rem_stat.size());
            for (size_t i = 0; i < rem_ser.size(); ++i) {
                ASSERT_EQ(rem_ser[i].edge_src, rem_stat[i].edge_src);
                ASSERT_EQ(rem_ser[i].edge_dst, rem_stat[i].edge_dst);
                ASSERT_EQ(rem_ser[i].priority_score, rem_stat[i].priority_score);
                ASSERT_EQ(rem_ser[i].edge_src, rem_dyn[i].edge_src);
                ASSERT_EQ(rem_ser[i].edge_dst, rem_dyn[i].edge_dst);
                ASSERT_EQ(rem_ser[i].priority_score, rem_dyn[i].priority_score);
            }
        }
    });

    run_test("mpi_generated_datasets_parity", []() {
        for (const char* ds : {"tiny", "small"}) {
            CSRGraph graph;
            std::vector<NodeId> eps;
            NodeId dst = 0;
            int has_data = 0;
            std::string base = std::string(SOPF_TEST_DATA_DIR) + "/" + ds;
            if (g_mpi_rank == 0) {
                try {
                    if (!std::filesystem::is_regular_file(base + "/edges.csv") ||
                        !std::filesystem::is_regular_file(base + "/nodes.csv") ||
                        !graph.load_csv(base + "/edges.csv", base + "/nodes.csv"))
                        throw std::runtime_error("Missing or unreadable fixture");
                    eps = graph.find_entry_points();
                    auto targets = graph.find_domain_admin_targets();
                    ASSERT_TRUE(!eps.empty());
                    ASSERT_TRUE(!targets.empty());
                    dst = targets[0];
                    has_data = 1;
                } catch (const std::exception& e) {
                    fprintf(stderr, "%s: %s\n", base.c_str(), e.what());
                }
            }
            MPI_Bcast(&has_data, 1, MPI_INT, 0, MPI_COMM_WORLD);
            if (!has_data) throw std::runtime_error("Invalid test fixture: " + base);
            MPI_Bcast(&dst, 1, MPI_UINT32_T, 0, MPI_COMM_WORLD);

            LocalCSRPartition part = mpi_scatter_partition(
                g_mpi_rank == 0 ? &graph : nullptr, PartitionStrategy::Locality, MPI_COMM_WORLD);

            uint32_t count = (g_mpi_rank == 0) ? static_cast<uint32_t>(std::min<size_t>(eps.size(), 3)) : 0;
            MPI_Bcast(&count, 1, MPI_UINT32_T, 0, MPI_COMM_WORLD);
            for (uint32_t k = 0; k < count; ++k) {
                NodeId src = (g_mpi_rank == 0) ? eps[k] : 0;
                MPI_Bcast(&src, 1, MPI_UINT32_T, 0, MPI_COMM_WORLD);
                ParetoFront mpi_f = mpi_pareto_search_local(
                    part, g_mpi_rank == 0 ? &graph : nullptr, src, dst, 2);
                if (g_mpi_rank == 0) {
                    ParetoFront ser = serial_pareto_search(graph, src, dst);
                    verify_front_semantics(graph, mpi_f, src, dst);
                    ASSERT_EQ(ser.size(), mpi_f.size());
                    for (size_t i = 0; i < ser.size(); ++i) {
                        ASSERT_EQ(ser.paths[i].total_hops, mpi_f.paths[i].total_hops);
                        ASSERT_EQ(ser.paths[i].total_severity, mpi_f.paths[i].total_severity);
                    }
                }
            }
        }
    });

    run_test("mpi_weight_profile_parity", []() {
        CSRGraph graph;
        if (g_mpi_rank == 0) {
            std::string dir = create_test_graph_dir();
            ASSERT_TRUE(graph.load_csv(dir + "/edges.csv", dir + "/nodes.csv"));
        }
        for (WeightProfile prof : {WeightProfile::Conservative, WeightProfile::Aggressive, WeightProfile::Flat}) {
            if (g_mpi_rank == 0) graph.apply_weight_profile(prof);
            ParetoFront mpi_f = mpi_pareto_search(graph, 0, 9, PartitionStrategy::Locality, 2);
            if (g_mpi_rank == 0) {
                ParetoFront ser = serial_pareto_search(graph, 0, 9);
                verify_front_semantics(graph, mpi_f, 0, 9);
                ASSERT_EQ(ser.size(), mpi_f.size());
                for (size_t i = 0; i < ser.size(); ++i) {
                    ASSERT_EQ(ser.paths[i].total_hops, mpi_f.paths[i].total_hops);
                    ASSERT_EQ(ser.paths[i].total_severity, mpi_f.paths[i].total_severity);
                }
            }
        }
    });
#endif

    if (g_mpi_rank == 0) {
        printf(C_BOLD "\n──────────────────────────────────────────────────────────\n");
        printf("  Results: " C_GREEN "%d passed" C_RESET C_BOLD ", ", tests_passed);
        if (tests_failed > 0)
            printf(C_RED "%d failed" C_RESET, tests_failed);
        else
            printf(C_GREEN "0 failed" C_RESET);
        printf(C_BOLD "\n──────────────────────────────────────────────────────────\n\n" C_RESET);
    }

#ifdef SOPF_MPI_ENABLED
    MPI_Finalize();
#endif

    return tests_failed > 0 ? 1 : 0;
}
