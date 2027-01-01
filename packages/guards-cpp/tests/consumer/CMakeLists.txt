# A small project that uses the library in one of three ways: -DHOW=find_package, add_subdirectory or FetchContent.
cmake_minimum_required(VERSION 3.18)
project(consumer LANGUAGES C CXX)

get_filename_component(package "${CMAKE_CURRENT_SOURCE_DIR}/../.." ABSOLUTE)
if(HOW STREQUAL "find_package")
  find_package(guards 1 REQUIRED)
elseif(HOW STREQUAL "add_subdirectory")
  add_subdirectory("${package}" guards)
else()
  # As the README says it, but from this checkout.
  include(FetchContent)
  FetchContent_Declare(guards SOURCE_DIR "${package}/../.." SOURCE_SUBDIR packages/guards-cpp)
  FetchContent_MakeAvailable(guards)
endif()

add_executable(from_cpp "${package}/examples/stream.cpp")
target_link_libraries(from_cpp PRIVATE guards::guards)
add_executable(from_c "${package}/examples/use_from_c.c")
target_link_libraries(from_c PRIVATE guards::c)

enable_testing()
add_test(NAME from_cpp COMMAND from_cpp)
add_test(NAME from_c COMMAND from_c)
