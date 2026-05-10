cmake_minimum_required(VERSION 3.16)
project(pescan VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# PEScan DLL
add_library(pescan SHARED
    src/pescan/pescan.cpp
    src/pescan/pe_parser.cpp
    src/pescan/scanner.cpp
    src/pescan/entropy.cpp
    src/pescan/dllmain.cpp
)

target_include_directories(pescan PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src/pescan
)

target_compile_definitions(pescan PRIVATE
    PESCAN_BUILD_DLL
)

# Test application
add_executable(pescan-cli
    src/testapp/pescan_test.cpp
)

target_include_directories(pescan-cli PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src/pescan
    ${CMAKE_CURRENT_SOURCE_DIR}/src/testapp
)

target_link_libraries(pescan-cli PRIVATE pescan)
