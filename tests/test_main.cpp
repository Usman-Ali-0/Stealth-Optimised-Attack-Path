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
#include <fstream>
#include <string>
#include <vector>

#ifdef SOPF_OPENMP_ENABLED
#include <omp.h>
#endif

#define C_RESET  "\033[0m"
#define C_GREEN  "\033[32m"
#define C_RED    "\033[31m"
#define C_YELLOW "\033[33m"
#define C_BOLD   "\033[1m"

static int tests_passed = 0;
static int tests_failed = 0;

#define TEST(name) \
    static void test_##name(); \
    struct Register_##name { \
        Register_##name() { run_test(#name, test_##name); } \
    }; \
    static void test_##name()

static void run_test(const char* name, void (*func)()) {
    printf("  %-50s ", name);
    fflush(stdout);
    try {
        func();
        printf(C_GREEN "PASS" C_RESET "\n");
        tests_passed++;
    } catch (const std::exception& e) {
        printf(C_RED "FAIL: %s" C_RESET "\n", e.what());
        tests_failed++;
    } catch (...) {
        printf(C_RED "FAIL: unknown exception" C_RESET "\n");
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
    const char* dir = "/tmp/sopf_test_graph";
    std::string cmd = "mkdir -p ";
    cmd += dir;
    system(cmd.c_str());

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

// ══════════════════════════════════════════════════════════════════════════
// Main test runner
// ══════════════════════════════════════════════════════════════════════════

int main() {
    printf(C_BOLD "\n══════════════════════════════════════════════════════════\n");
    printf("  SOPF Test Suite\n");
    printf("══════════════════════════════════════════════════════════\n\n" C_RESET);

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

#ifdef SOPF_OPENMP_ENABLED
    printf(C_BOLD "\n── OpenMP Parallel Tests ──\n\n" C_RESET);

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
#endif

    printf(C_BOLD "\n──────────────────────────────────────────────────────────\n");
    printf("  Results: " C_GREEN "%d passed" C_RESET C_BOLD ", ", tests_passed);
    if (tests_failed > 0)
        printf(C_RED "%d failed" C_RESET, tests_failed);
    else
        printf(C_GREEN "0 failed" C_RESET);
    printf(C_BOLD "\n──────────────────────────────────────────────────────────\n\n" C_RESET);

    return tests_failed > 0 ? 1 : 0;
}
