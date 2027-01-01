# GUARDS.md for C++.
#
#   guards::guards   the header, for C++17 and newer
#   guards::c        the same as a library with a C interface
#   guards-md        the program
#
# Use it with add_subdirectory, with FetchContent, or after `cmake --install` with find_package(guards). In all three the two
# libraries are there; the program and the tests are only built when this folder is the top of the build.

cmake_minimum_required(VERSION 3.15...3.31)

# The version stands in one place, in the header.
file(STRINGS "${CMAKE_CURRENT_LIST_DIR}/include/guards.hpp" guards_version_line REGEX "std::string_view version = ")
string(REGEX MATCH "[0-9]+\\.[0-9]+\\.[0-9]+" guards_version "${guards_version_line}")
if(NOT guards_version)
  message(FATAL_ERROR "include/guards.hpp names no version")
endif()

project(guards VERSION ${guards_version} DESCRIPTION "GUARDS.md for C++" LANGUAGES CXX)

if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
  set(guards_is_top ON)
  set(CMAKE_CXX_EXTENSIONS OFF)
else()
  set(guards_is_top OFF)
endif()
option(GUARDS_PROGRAM "Build the program guards-md" ${guards_is_top})
option(GUARDS_TESTS "Build the tests and the examples" ${guards_is_top})
option(GUARDS_INSTALL "Install the headers, the C library and the program" ${guards_is_top})
option(GUARDS_WARNINGS_ARE_ERRORS "Stop when the compiler warns" OFF)

include(GNUInstallDirs)

# ---- The header
add_library(guards INTERFACE)
add_library(guards::guards ALIAS guards)
target_compile_features(guards INTERFACE cxx_std_17)
target_include_directories(guards INTERFACE
  "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>"
  "$<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>")

# Warnings for our own files. Who uses the header keeps their own.
function(guards_strict target)
  if(MSVC)
    target_compile_options(${target} PRIVATE /W4 /utf-8 $<$<COMPILE_LANGUAGE:CXX>:/permissive->
      $<$<BOOL:${GUARDS_WARNINGS_ARE_ERRORS}>:/WX>)
    target_compile_definitions(${target} PRIVATE _CRT_SECURE_NO_WARNINGS)  # getenv and strerror are fine here
  else()
    target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic -Wconversion
      $<$<BOOL:${GUARDS_WARNINGS_ARE_ERRORS}>:-Werror>)
  endif()
endfunction()

# ---- The C library. In a larger build it is only made when something links it.
if(guards_is_top)
  add_library(guards_c src/guards_c.cpp)
else()
  add_library(guards_c EXCLUDE_FROM_ALL src/guards_c.cpp)
endif()
add_library(guards::c ALIAS guards_c)
set_target_properties(guards_c PROPERTIES EXPORT_NAME c POSITION_INDEPENDENT_CODE ON WINDOWS_EXPORT_ALL_SYMBOLS ON)
target_link_libraries(guards_c PUBLIC guards)
guards_strict(guards_c)

# ---- The program. It carries the shared test cases, so that `guards-md verify-conformance` works everywhere.
set(guards_cases "${CMAKE_CURRENT_SOURCE_DIR}/../../conformance/guards-md-v1/fixtures.json")
if(GUARDS_PROGRAM)
  add_executable(guards-md src/main.cpp)
  target_link_libraries(guards-md PRIVATE guards)
  guards_strict(guards-md)
  if(EXISTS "${guards_cases}")
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${guards_cases}")
    file(READ "${guards_cases}" guards_bytes HEX)
    string(REGEX REPLACE "(................................)" "\\1\n" guards_bytes "${guards_bytes}")
    string(REGEX REPLACE "([0-9a-f][0-9a-f])" "0x\\1," guards_bytes "${guards_bytes}")
    set(guards_cases_source "${CMAKE_CURRENT_BINARY_DIR}/fixtures.cpp")
    file(GENERATE OUTPUT "${guards_cases_source}" CONTENT
"// Made by CMake from conformance/guards-md-v1/fixtures.json.
extern const unsigned char guards_md_fixtures[];
extern const unsigned long guards_md_fixtures_size;
const unsigned char guards_md_fixtures[] = {
${guards_bytes}};
const unsigned long guards_md_fixtures_size = sizeof guards_md_fixtures;
")
    set_source_files_properties("${guards_cases_source}" PROPERTIES GENERATED ON)
    target_sources(guards-md PRIVATE "${guards_cases_source}")
    target_compile_definitions(guards-md PRIVATE GUARDS_MD_FIXTURES)
  endif()
endif()

# ---- The tests and the examples
if(GUARDS_TESTS)
  enable_language(C)
  enable_testing()
  find_package(Threads REQUIRED)

  add_executable(guards_tests tests/test_guards.cpp tests/second_file.cpp)
  target_link_libraries(guards_tests PRIVATE guards guards_c Threads::Threads)
  guards_strict(guards_tests)
  add_test(NAME guards COMMAND guards_tests "${guards_cases}")

  add_executable(caller_140 tests/caller_140.cpp)
  target_link_libraries(caller_140 PRIVATE guards)
  guards_strict(caller_140)
  add_test(NAME caller_140 COMMAND caller_140)

  # Each example stands in the README word for word, with what it prints.
  function(guards_example name source library)
    add_executable(${name} ${source})
    target_link_libraries(${name} PRIVATE ${library})
    guards_strict(${name})
    add_test(NAME ${name} COMMAND "${CMAKE_COMMAND}"
      "-DPROGRAM=$<TARGET_FILE:${name}>"
      "-DSOURCE=${CMAKE_CURRENT_SOURCE_DIR}/${source}"
      "-DREADME=${CMAKE_CURRENT_SOURCE_DIR}/README.md"
      -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_example.cmake")
  endfunction()
  guards_example(first examples/first.cpp guards)
  guards_example(check_path examples/check_path.cpp guards)
  guards_example(stream examples/stream.cpp guards)
  guards_example(use_from_c examples/use_from_c.c guards_c)

  if(GUARDS_PROGRAM)
    add_test(NAME verify-conformance COMMAND guards-md verify-conformance "${guards_cases}")
    add_test(NAME program COMMAND "${CMAKE_COMMAND}"
      "-DPROGRAM=$<TARGET_FILE:guards-md>"
      "-DVERSION=${PROJECT_VERSION}"
      "-DFOLDER=${CMAKE_CURRENT_BINARY_DIR}/program-test"
      -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_program.cmake")
  endif()
endif()

# ---- cmake --install, and then find_package(guards)
if(GUARDS_INSTALL)
  include(CMakePackageConfigHelpers)
  install(FILES include/guards.hpp include/guards.h DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}")
  install(TARGETS guards guards_c EXPORT guards
    ARCHIVE DESTINATION "${CMAKE_INSTALL_LIBDIR}"
    LIBRARY DESTINATION "${CMAKE_INSTALL_LIBDIR}"
    RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}")
  if(GUARDS_PROGRAM)
    install(TARGETS guards-md RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}")
  endif()
  install(EXPORT guards NAMESPACE guards:: FILE guards-config.cmake DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/guards")
  write_basic_package_version_file(guards-config-version.cmake COMPATIBILITY SameMajorVersion)
  install(FILES "${CMAKE_CURRENT_BINARY_DIR}/guards-config-version.cmake"
    DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/guards")
endif()
