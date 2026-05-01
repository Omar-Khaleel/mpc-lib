set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -fsanitize=address,undefined -g -O1 -fno-omit-frame-pointer")
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -fsanitize=address,undefined -g -O1 -fno-omit-frame-pointer")
set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -fsanitize=address,undefined")
set(CMAKE_SHARED_LINKER_FLAGS "${CMAKE_SHARED_LINKER_FLAGS} -fsanitize=address,undefined")
cmake_minimum_required(VERSION 3.13)
project(mpc-lib LANGUAGES C CXX)

option(MPC_LIB_BUILD_BENCHMARKS "Build benchmarking targets (requires Google Benchmark)" OFF)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT TARGET OpenSSL::Crypto)
    set(OPENSSL_USE_STATIC_LIBS TRUE)
    add_compile_definitions(OPENSSL_API_COMPAT=0x10101000L)
    find_package(OpenSSL 1.1.1 REQUIRED)
endif()

add_subdirectory(src/common)

if(${CMAKE_SOURCE_DIR} STREQUAL ${PROJECT_SOURCE_DIR} AND NOT MPC_LIB_SKIP_TESTS)
    enable_testing()
    add_subdirectory(test)
endif()

if(MPC_LIB_BUILD_BENCHMARKS)
    add_subdirectory(benchmarks)
endif()
add_executable(fuzz_test fuzz_test.cpp)
target_link_libraries(fuzz_test PRIVATE cosigner Threads::Threads OpenSSL::Crypto)
