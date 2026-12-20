cmake_minimum_required(VERSION 3.16)
project(SOPF VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# ── Build type ───────────────────────────────────────────────────────────
if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release)
endif()

set(CMAKE_CXX_FLAGS_RELEASE "-O3 -DNDEBUG -march=native")
set(CMAKE_CXX_FLAGS_DEBUG "-g -O0 -Wall -Wextra -Wpedantic")

# ── Core library ─────────────────────────────────────────────────────────
set(SOPF_SOURCES
    src/types.cpp
    src/graph.cpp
    src/algorithms.cpp
    src/algorithms_omp.cpp
    src/algorithms_mpi.cpp
    src/timer.cpp
)

add_library(sopf_lib STATIC ${SOPF_SOURCES})
target_include_directories(sopf_lib PUBLIC include)

# ── Main executable ──────────────────────────────────────────────────────
add_executable(sopf src/main.cpp)
target_link_libraries(sopf sopf_lib)

# ── OpenMP (Phase 2) ────────────────────────────────────────────────────
option(SOPF_ENABLE_OPENMP "Enable OpenMP parallel search" OFF)
if(SOPF_ENABLE_OPENMP)
    find_package(OpenMP REQUIRED COMPONENTS CXX)
    target_link_libraries(sopf_lib PUBLIC OpenMP::OpenMP_CXX)
    target_compile_definitions(sopf_lib PUBLIC SOPF_OPENMP_ENABLED)
endif()

# ── MPI (Phase 3) ───────────────────────────────────────────────────────
option(SOPF_ENABLE_MPI "Enable MPI distributed search" OFF)
if(SOPF_ENABLE_MPI)
    find_package(MPI REQUIRED COMPONENTS CXX)
    target_link_libraries(sopf_lib PUBLIC MPI::MPI_CXX)
    target_compile_definitions(sopf_lib PUBLIC SOPF_MPI_ENABLED)
endif()

# ── Tests ────────────────────────────────────────────────────────────────
option(SOPF_BUILD_TESTS "Build test suite" ON)
if(SOPF_BUILD_TESTS)
    enable_testing()
    add_executable(sopf_tests tests/test_main.cpp)
    set(SOPF_TEST_DATA_DIR "${CMAKE_CURRENT_SOURCE_DIR}/data" CACHE PATH "Directory containing tiny and small CSV test fixtures")
    target_compile_definitions(sopf_tests PRIVATE SOPF_TEST_DATA_DIR="${SOPF_TEST_DATA_DIR}")
    target_link_libraries(sopf_tests sopf_lib)
    add_test(NAME sopf_tests COMMAND sopf_tests)
    if(SOPF_ENABLE_MPI)
        if(NOT MPIEXEC_EXECUTABLE)
            message(FATAL_ERROR "MPI tests require an MPI launcher (MPIEXEC_EXECUTABLE)")
        endif()
        add_test(NAME sopf_mpi_2r
                 COMMAND ${MPIEXEC_EXECUTABLE} --oversubscribe ${MPIEXEC_NUMPROC_FLAG} 2 $<TARGET_FILE:sopf_tests>)
        add_test(NAME sopf_mpi_4r
                 COMMAND ${MPIEXEC_EXECUTABLE} --oversubscribe ${MPIEXEC_NUMPROC_FLAG} 4 $<TARGET_FILE:sopf_tests>)
    endif()
endif()

# ── Benchmark executable ────────────────────────────────────────────────
add_executable(sopf_bench benchmarks/benchmark_main.cpp)
target_link_libraries(sopf_bench sopf_lib)

# ── Install ──────────────────────────────────────────────────────────────
install(TARGETS sopf DESTINATION bin)

# ── Status ───────────────────────────────────────────────────────────────
message(STATUS "")
message(STATUS "SOPF v${PROJECT_VERSION}")
message(STATUS "  Build type:  ${CMAKE_BUILD_TYPE}")
message(STATUS "  C++ standard: ${CMAKE_CXX_STANDARD}")
message(STATUS "  OpenMP:       ${SOPF_ENABLE_OPENMP}")
message(STATUS "  MPI:          ${SOPF_ENABLE_MPI}")
message(STATUS "  Tests:        ${SOPF_BUILD_TESTS}")
message(STATUS "")
