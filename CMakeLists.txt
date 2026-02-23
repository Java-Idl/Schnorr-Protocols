cmake_minimum_required(VERSION 3.15)
project(schnorr_cpp LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_library(schnorr
    src/schnorr.cpp
)
target_include_directories(schnorr PUBLIC include)
target_link_libraries(schnorr PUBLIC gmpxx gmp)

add_executable(schnorr_demo
    src/main.cpp
)
target_link_libraries(schnorr_demo PRIVATE schnorr)

enable_testing()

add_executable(schnorr_tests
    tests/schnorr_tests.cpp
)
target_link_libraries(schnorr_tests PRIVATE schnorr)

add_test(NAME schnorr_tests COMMAND schnorr_tests)
