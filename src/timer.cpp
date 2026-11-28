// ============================================================================
// SOPF — Timer and Memory Utilities Implementation
// ============================================================================

#include "timer.hpp"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <fstream>
#include <numeric>
#include <string>

namespace sopf {

// ── ScopedTimer ─────────────────────────────────────────────────────────────

ScopedTimer::ScopedTimer(const std::string& label, bool auto_print)
    : label_(label), auto_print_(auto_print),
      start_(std::chrono::high_resolution_clock::now()) {}

ScopedTimer::~ScopedTimer() {
    if (!stopped_) {
        stop();
        if (auto_print_) {
            printf("  [Timer] %-30s %10.3f ms\n", label_.c_str(), elapsed_);
        }
    }
}

double ScopedTimer::stop() {
    if (!stopped_) {
        auto end = std::chrono::high_resolution_clock::now();
        elapsed_ = std::chrono::duration<double, std::milli>(end - start_).count();
        stopped_ = true;
    }
    return elapsed_;
}

double ScopedTimer::elapsed_ms() const {
    if (stopped_) return elapsed_;
    auto now = std::chrono::high_resolution_clock::now();
    return std::chrono::duration<double, std::milli>(now - start_).count();
}

// ── Statistical helpers ─────────────────────────────────────────────────────

double median(std::vector<double> values) {
    if (values.empty()) return 0.0;
    std::sort(values.begin(), values.end());
    size_t n = values.size();
    if (n % 2 == 0) {
        return (values[n / 2 - 1] + values[n / 2]) / 2.0;
    }
    return values[n / 2];
}

double iqr(std::vector<double> values) {
    if (values.size() < 4) return 0.0;
    std::sort(values.begin(), values.end());
    size_t n = values.size();
    size_t q1_idx = n / 4;
    size_t q3_idx = 3 * n / 4;
    return values[q3_idx] - values[q1_idx];
}

double mean(const std::vector<double>& values) {
    if (values.empty()) return 0.0;
    double sum = std::accumulate(values.begin(), values.end(), 0.0);
    return sum / static_cast<double>(values.size());
}

double stddev(const std::vector<double>& values) {
    if (values.size() < 2) return 0.0;
    double m = mean(values);
    double sq_sum = 0.0;
    for (double v : values) {
        double d = v - m;
        sq_sum += d * d;
    }
    return std::sqrt(sq_sum / static_cast<double>(values.size() - 1));
}

// ── Memory measurement ─────────────────────────────────────────────────────

size_t peak_rss_kb() {
    std::ifstream ifs("/proc/self/status");
    if (!ifs.is_open()) return 0;

    std::string line;
    while (std::getline(ifs, line)) {
        if (line.find("VmHWM:") == 0) {
            // VmHWM: <value> kB
            size_t val = 0;
            sscanf(line.c_str(), "VmHWM: %zu", &val);
            return val;
        }
    }
    return 0;
}

size_t current_rss_kb() {
    std::ifstream ifs("/proc/self/status");
    if (!ifs.is_open()) return 0;

    std::string line;
    while (std::getline(ifs, line)) {
        if (line.find("VmRSS:") == 0) {
            size_t val = 0;
            sscanf(line.c_str(), "VmRSS: %zu", &val);
            return val;
        }
    }
    return 0;
}

// ── Benchmark runner implementation ──────────────────────────────────────────

BenchmarkResult run_benchmark(std::function<void()> func, int num_runs) {
    BenchmarkResult result;

    // Warmup run
    func();

    // Measured runs
    for (int i = 0; i < num_runs; ++i) {
        ScopedTimer t;
        func();
        double ms = t.stop();
        result.all_runs.push_back(ms);
    }

    result.median_ms = median(result.all_runs);
    result.mean_ms   = mean(result.all_runs);
    result.stddev_ms = stddev(result.all_runs);
    result.iqr_ms    = iqr(result.all_runs);
    result.min_ms    = *std::min_element(result.all_runs.begin(), result.all_runs.end());
    result.max_ms    = *std::max_element(result.all_runs.begin(), result.all_runs.end());
    result.peak_mem_kb = peak_rss_kb();

    return result;
}

}  // namespace sopf
