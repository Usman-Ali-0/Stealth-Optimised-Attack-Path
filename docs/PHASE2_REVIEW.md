# Phase 2 — Submission readiness review

## Verdict

**Not yet verified complete.** OpenMP integration, comparison tests, and preliminary scaling data are present. However, the reviewed evidence does not establish a reproducible, fully validated Phase 2 submission. This is a static review of existing artifacts, not a new build/test or benchmark run. No search implementation was changed.

## Evidence reviewed

- `Optimised_Stealth_Path_Scope_Pack.pdf`, especially sections 4.2 and 5.3.
- `README.md`.
- `CMakeLists.txt`.
- `tests/test_main.cpp`.
- `benchmarks/benchmark_main.cpp`.
- `benchmarks/results/omp_benchmarks.csv`.
- `benchmarks/results/omp_scaling_v2.csv`.
- `docs/` was empty before this review.

## Course requirements

| Requirement | Evidence | Assessment |
|---|---|---|
| One complete parallel paradigm | CMake integrates an OpenMP target; README describes shared-memory frontier processing | Integration present; fresh build and execution not verified |
| Side-by-side correctness | Nine OpenMP test cases, including serial objective comparisons at 1/2/4/8 threads | Tests exist; no saved execution log established during review |
| Speedup and efficiency across worker counts | Two CSV files include 1/2/4/8-thread measurements | Preliminary measurements present; provenance incomplete |
| Observed versus ideal behaviour | Numerical evidence available; no report was present in `docs/` | Preliminary interpretation supplied below; causal explanations require measurement |

## Existing performance results

From `omp_scaling_v2.csv`, the large dataset contains 100,000 vertices and 1,000,046 edges. The recorded serial median is 262.147 ms.

| Threads | OpenMP median (ms) | Speedup versus serial | Efficiency |
|---:|---:|---:|---:|
| 1 | 224.515 | 1.168x | 116.76% |
| 2 | 168.004 | 1.560x | 78.02% |
| 4 | 145.878 | 1.797x | 44.93% |
| 8 | 170.454 | 1.538x | 19.22% |

Efficiency is stored as a fraction in the CSV and displayed here as a percentage. These are existing recorded results, not measurements reproduced in this review.

### Observed versus ideal behaviour

Ideal linear speedup would be 2x, 4x, and 8x at the corresponding worker counts. The recorded large-graph results are substantially below that ideal, with the best time at four threads. Eight threads are slower than four. In the medium graph, the eight-thread result is slower than serial (65.045 ms versus 10.312 ms).

Synchronization, load imbalance, memory traffic, scheduling, and VM CPU allocation are plausible explanations, not established causes. Profiling and environment records are needed to distinguish them.

The one-thread OpenMP implementation is already faster than the serial implementation. Therefore, speedup against serial combines algorithm/implementation differences with parallel benefits. Reporting an additional OpenMP-one-thread baseline would clarify scaling: for the large dataset, 224.515 / 145.878 is approximately 1.539x at four threads.

The earlier `omp_benchmarks.csv` instead reports a large-graph eight-thread speedup of 2.253x. Neither campaign should be silently combined with the other or presented as independently reproduced. Build, hardware, and execution metadata are needed to explain the difference.

## Evidence gaps

1. Preserve a clean build record and test output identifying the actual source revision and enabled OpenMP configuration. The README's checked box alone is not verification.
2. Preserve side-by-side correctness outcomes with the benchmark campaign. The current harness prints mismatches but still returns success; the CSV has no correctness-result field. Equal frontier sizes alone do not prove equal results.
3. Retain individual timing samples and experiment metadata. The current CSVs contain summary statistics but no run count, seed/hash, source/target identifiers, compiler version, build revision, affinity configuration, or machine allocation. The harness defaults to five timed runs plus a warm-up, but the CSV alone cannot establish which settings produced it.
4. Distinguish process-wide peak memory from memory attributable to a particular algorithm/configuration. Running all configurations in one process does not isolate their peak memory use.
5. Include a short observed-versus-ideal discussion with appropriately qualified causes. The interpretation above supplies a starting point, not profiling evidence.
6. Validate result semantics, not just objective totals: agreement on costs is weaker evidence than independently checking valid returned paths and completeness against a small known answer. Existing tests predominantly reuse one ten-node fixture.

## Scope and research claims

The Scope Pack optimizes hop count and structural severity, with detection coverage kept outside the search objective. These measurements therefore do not establish stealth, detection-evasion probability, or practical exploitability. Ordinal severity totals are model-dependent, not empirical probabilities.

The measured target front sizes are one (large) and three (medium) in the second campaign. Large edge count alone does not establish that the experiment stresses large Pareto fronts, nor does it establish that serial search is impractical: the recorded large serial runtime is about 0.262 seconds.

## Phase 2 summary

The repository contains the principal Phase 2 components: OpenMP build integration, serial-versus-parallel comparison tests, and preliminary measurements at four thread counts. Existing data show useful large-graph speedup but sublinear and inconsistent scaling across campaigns. Submission readiness remains conditional on reproducible build/test evidence and documented benchmark provenance. This review does not certify correctness or mark Phase 2 complete.

## Archive contents

The accompanying `SOPF-Phase2-Review.zip` contains this review and the two existing numerical benchmark CSVs only. It is an assessment bundle, not a completed project release or an executable/source distribution.
