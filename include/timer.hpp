#pragma once
// ============================================================================
// SOPF — High-Resolution Timer and Memory Utilities
// ============================================================================

#include <chrono>
#include <functional>
#include <string>
#include <vector>
#include <cstddef>

namespace sopf {

/// RAII scoped timer — measures wall-clock time between construction and
/// destruction (or explicit stop()).
class ScopedTimer {
public:
    explicit ScopedTimer(const std::string& label = "", bool auto_print = false);
    ~ScopedTimer();

    /// Stop timing and return elapsed milliseconds.
    double stop();

    /// Elapsed time so far without stopping.
    double elapsed_ms() const;

    /// Get the label.
    const std::string& label() const { return label_; }

private:
    std::string label_;
    bool auto_print_;
    bool stopped_ = false;
    std::chrono::high_resolution_clock::time_point start_;
    double elapsed_ = 0.0;
};

// ── Statistical helpers ─────────────────────────────────────────────────────

/// Compute median of a vector of doubles.
double median(std::vector<double> values);

/// Compute inter-quartile range (Q3 − Q1).
double iqr(std::vector<double> values);

/// Compute arithmetic mean.
double mean(const std::vector<double>& values);

/// Compute sample standard deviation.
double stddev(const std::vector<double>& values);

// ── Memory measurement ─────────────────────────────────────────────────────

/// Return current peak RSS in kilobytes (reads /proc/self/status on Linux).
size_t peak_rss_kb();

/// Return current resident set size in kilobytes.
size_t current_rss_kb();

// ── Benchmark runner ────────────────────────────────────────────────────────

/// Run a function multiple times and collect timing statistics.
/// Performs 1 warmup run + `num_runs` measured runs.
struct BenchmarkResult {
    double median_ms   = 0.0;
    double mean_ms     = 0.0;
    double stddev_ms   = 0.0;
    double iqr_ms      = 0.0;
    double min_ms      = 0.0;
    double max_ms      = 0.0;
    size_t peak_mem_kb = 0;
    std::vector<double> all_runs;
};

BenchmarkResult run_benchmark(std::function<void()> func, int num_runs = 5);

}  // namespace sopf
