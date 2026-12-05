cmake_minimum_required(VERSION 3.20)
project(ZeroTrustAIKernel VERSION 1.4.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

add_compile_options(-Wall -Wextra -Wpedantic)

add_library(ztai_core STATIC
    src/taint.cpp
    src/capability.cpp
    src/policy.cpp
    src/audit_log.cpp
    src/vault.cpp
    src/mcp_guard.cpp
)
target_include_directories(ztai_core PUBLIC include)

add_library(ztai_shared SHARED
    src/c_api.cpp
)
target_link_libraries(ztai_shared PRIVATE ztai_core)
target_include_directories(ztai_shared PUBLIC include)
set_target_properties(ztai_shared PROPERTIES OUTPUT_NAME "ztai")

if(MINGW)
    target_link_options(ztai_shared PRIVATE -static)
endif()

add_executable(ztai_mcp_proxy src/mcp_proxy_main.cpp)
target_link_libraries(ztai_mcp_proxy PRIVATE ztai_core)
target_compile_options(ztai_mcp_proxy PRIVATE -O3)
if(MINGW)
    target_link_options(ztai_mcp_proxy PRIVATE -static)
endif()

add_executable(ztai_redteam benchmarks/redteam_suite.cpp)
target_link_libraries(ztai_redteam PRIVATE ztai_core)
target_compile_options(ztai_redteam PRIVATE -O3)

include(FetchContent)
FetchContent_Declare(
  googletest
  URL https://github.com/google/googletest/archive/refs/tags/v1.14.0.zip
)
set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)
FetchContent_MakeAvailable(googletest)

enable_testing()
add_executable(ztai_tests tests/test_security.cpp)
target_link_libraries(ztai_tests PRIVATE ztai_core ztai_shared GTest::gtest_main)

include(GoogleTest)
gtest_discover_tests(ztai_tests)

add_executable(ztai_bench benchmarks/bench_latency.cpp)
target_link_libraries(ztai_bench PRIVATE ztai_core)
target_compile_options(ztai_bench PRIVATE -O3)
