cmake_minimum_required(VERSION 3.16)

project(silent_pulse_core
    VERSION 0.1.0
    DESCRIPTION "Silent-Pulse Passive Recon & Network DNA Engine"
    LANGUAGES CXX
)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# Strict compiler warnings
add_library(silent_pulse_warnings INTERFACE)
if(MSVC)
    target_compile_options(silent_pulse_warnings INTERFACE /W4 /permissive-)
else()
    target_compile_options(silent_pulse_warnings INTERFACE -Wall -Wextra -Wpedantic -Wconversion)
endif()

# Core library (protocol parsers, fingerprinter, network DNA profiler, C-ABI FFI)
add_library(silent_pulse_core STATIC
    src/version.cpp
    src/ffi.cpp
    src/net/packet.cpp
    src/net/pcap_reader.cpp
    src/net/live_capture.cpp
    src/recon/fingerprint.cpp
    src/recon/tls_ja3.cpp
    src/dna/profiler.cpp
)

target_include_directories(silent_pulse_core
    PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_link_libraries(silent_pulse_core
    PRIVATE
        silent_pulse_warnings
)

# CLI executable for passive recon & profiling
add_executable(sp_recon
    src/main.cpp
)

target_link_libraries(sp_recon
    PRIVATE
        silent_pulse_core
        silent_pulse_warnings
)

# Unit tests
enable_testing()
add_executable(sp_tests
    tests/test_packet_parser.cpp
)

target_link_libraries(sp_tests
    PRIVATE
        silent_pulse_core
        silent_pulse_warnings
)

add_test(NAME packet_parser_tests COMMAND sp_tests)

add_executable(sp_fingerprint_tests
    tests/test_fingerprint.cpp
)

target_link_libraries(sp_fingerprint_tests
    PRIVATE
        silent_pulse_core
        silent_pulse_warnings
)

add_test(NAME fingerprint_tests COMMAND sp_fingerprint_tests)

add_executable(sp_dna_tests
    tests/test_dna_profiler.cpp
)

target_link_libraries(sp_dna_tests
    PRIVATE
        silent_pulse_core
        silent_pulse_warnings
)

add_test(NAME dna_profiler_tests COMMAND sp_dna_tests)

add_executable(sp_pcap_tests
    tests/test_pcap_reader.cpp
)

target_link_libraries(sp_pcap_tests
    PRIVATE
        silent_pulse_core
        silent_pulse_warnings
)

add_test(NAME pcap_reader_tests COMMAND sp_pcap_tests)

add_executable(sp_fuzz_tests
    tests/test_fuzz_parsers.cpp
)

target_link_libraries(sp_fuzz_tests
    PRIVATE
        silent_pulse_core
        silent_pulse_warnings
)

add_test(NAME fuzz_parser_tests COMMAND sp_fuzz_tests)

add_executable(sp_cpp_bench
    tests/bench_parser.cpp
)

target_link_libraries(sp_cpp_bench
    PRIVATE
        silent_pulse_core
        silent_pulse_warnings
)
