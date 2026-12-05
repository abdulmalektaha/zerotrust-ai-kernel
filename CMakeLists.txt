cmake_minimum_required(VERSION 3.20)
project(ZeroTrustAIKernel VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_compile_options(-Wall -Wextra -Wpedantic -Werror)

add_library(ztai_core
    src/taint.cpp
    src/capability.cpp
    src/policy.cpp
    src/audit_log.cpp
)
target_include_directories(ztai_core PUBLIC include)

include(FetchContent)
FetchContent_Declare(
  googletest
  URL https://github.com/google/googletest/archive/refs/tags/v1.14.0.zip
)
set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)
FetchContent_MakeAvailable(googletest)

enable_testing()
add_executable(ztai_tests tests/test_security.cpp)
target_link_libraries(ztai_tests PRIVATE ztai_core GTest::gtest_main)

include(GoogleTest)
gtest_discover_tests(ztai_tests)

# حلبة قياس السرعة بالميكروثانية والنانوثانية
add_executable(ztai_bench benchmarks/bench_latency.cpp)
target_link_libraries(ztai_bench PRIVATE ztai_core)
target_compile_options(ztai_bench PRIVATE -O3)
