# A program of your own that uses the protocol library (V4-379).
#
# This is the whole of what such a project needs: add the mldsa-auth tree,
# link mldsa::core. It is built and run by tests/consumer_subproject.sh, so
# what it shows is checked and not only written down. docs/library.md is the
# guide that goes with it.
cmake_minimum_required(VERSION 3.20)
project(mldsa_consumer C CXX)

set(CMAKE_C_STANDARD 11)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

# Where the mldsa-auth source tree is. In your own project this is a
# directory you vendored (add_subdirectory(third_party/mldsa-auth)) or a
# FetchContent_Declare() of the repository at a commit you chose.
set(MLDSA_AUTH_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../.." CACHE PATH "the mldsa-auth source tree")
add_subdirectory("${MLDSA_AUTH_DIR}" mldsa-auth EXCLUDE_FROM_ALL)

# V4-401 (F893 (b)): prove that a consumer target named `common` does not
# collide with liboqs's internal targets when embedded as a subproject.
add_library(common STATIC dummy_common.c)

# The same protocol run, once from C and once from C++.
add_executable(consumer_c handshake.c)
target_link_libraries(consumer_c PRIVATE mldsa::core common)

add_executable(consumer_cxx handshake.cpp)
target_link_libraries(consumer_cxx PRIVATE mldsa::core)

# A shared object that contains the library: what a Python extension module
# or a plugin is. It links only because the static archives hold
# position-independent code. consumer_dlopen loads it and calls into it.
add_library(consumer_shared SHARED shared.c)
target_link_libraries(consumer_shared PRIVATE mldsa::core)
add_executable(consumer_dlopen dlopen_main.c)
target_link_libraries(consumer_dlopen PRIVATE ${CMAKE_DL_LIBS})
