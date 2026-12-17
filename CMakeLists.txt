cmake_minimum_required(VERSION 3.16)
project(fogcps_audit VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

option(FOGAUDIT_BUILD_TESTS "Build the test suite" ON)
option(FOGAUDIT_BUILD_BENCH "Build the benchmark driver" ON)

# ---------------------------------------------------------------------------
# Crypto++ : pkg-config first (Debian/Ubuntu name: libcrypto++), then a plain
# library search so that a source build installed to a prefix also works.
# ---------------------------------------------------------------------------
find_package(PkgConfig QUIET)
if(PkgConfig_FOUND)
  pkg_check_modules(CRYPTOPP QUIET IMPORTED_TARGET libcrypto++)
  if(NOT CRYPTOPP_FOUND)
    pkg_check_modules(CRYPTOPP QUIET IMPORTED_TARGET cryptopp)
  endif()
endif()

if(CRYPTOPP_FOUND)
  set(FOGAUDIT_CRYPTOPP PkgConfig::CRYPTOPP)
  message(STATUS "Crypto++ ${CRYPTOPP_VERSION} found via pkg-config")
else()
  find_path(CRYPTOPP_INCLUDE_DIR cryptopp/cryptlib.h)
  find_library(CRYPTOPP_LIBRARY NAMES cryptopp crypto++)
  if(NOT CRYPTOPP_INCLUDE_DIR OR NOT CRYPTOPP_LIBRARY)
    message(FATAL_ERROR "Crypto++ not found. See docs/INSTALL.md.")
  endif()
  add_library(cryptopp_external UNKNOWN IMPORTED)
  set_target_properties(cryptopp_external PROPERTIES
    IMPORTED_LOCATION "${CRYPTOPP_LIBRARY}"
    INTERFACE_INCLUDE_DIRECTORIES "${CRYPTOPP_INCLUDE_DIR}")
  set(FOGAUDIT_CRYPTOPP cryptopp_external)
  message(STATUS "Crypto++ found: ${CRYPTOPP_LIBRARY}")
endif()

set(FOGAUDIT_WARNINGS -Wall -Wextra -Wpedantic)

add_library(fogaudit STATIC
  src/group.cpp
  src/encoding.cpp
  src/prf.cpp
  src/protocol.cpp
  src/messages.cpp
  src/simulation.cpp
  src/net.cpp
  src/util.cpp)
target_include_directories(fogaudit PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_link_libraries(fogaudit PUBLIC ${FOGAUDIT_CRYPTOPP})
target_compile_options(fogaudit PRIVATE ${FOGAUDIT_WARNINGS})

add_executable(fogaudit_cli apps/fogaudit_cli.cpp)
set_target_properties(fogaudit_cli PROPERTIES OUTPUT_NAME fogaudit)
target_link_libraries(fogaudit_cli PRIVATE fogaudit)
target_compile_options(fogaudit_cli PRIVATE ${FOGAUDIT_WARNINGS})

if(FOGAUDIT_BUILD_BENCH)
  add_executable(fogaudit_bench bench/fogaudit_bench.cpp)
  target_link_libraries(fogaudit_bench PRIVATE fogaudit)
  target_compile_options(fogaudit_bench PRIVATE ${FOGAUDIT_WARNINGS})
endif()

if(FOGAUDIT_BUILD_TESTS)
  enable_testing()
  set(FOGAUDIT_TESTS
    test_group test_prf test_encoding test_tags test_messages
    test_protocol test_detection test_known_issues)
  foreach(t ${FOGAUDIT_TESTS})
    add_executable(${t} tests/${t}.cpp)
    target_link_libraries(${t} PRIVATE fogaudit)
    target_compile_options(${t} PRIVATE ${FOGAUDIT_WARNINGS})
    add_test(NAME ${t} COMMAND ${t})
  endforeach()
  set_tests_properties(test_group test_prf test_encoding test_tags test_messages
    PROPERTIES LABELS unit)
  set_tests_properties(test_protocol test_detection PROPERTIES LABELS integration)
  set_tests_properties(test_known_issues PROPERTIES LABELS known_issue)
  # End-to-end test of the command-line tools, file mode and TCP mode.
  add_test(NAME cli_end_to_end
    COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/tests/cli_end_to_end.sh $<TARGET_FILE:fogaudit_cli>)
  set_tests_properties(cli_end_to_end PROPERTIES LABELS integration)
endif()
