# Step 8 benchmarks (spec §5, §8 Step 8).
#
# These are MEASUREMENT targets: nothing in src/ or apps/ links against
# them, and they only call the same public APIs the tests use. They are
# built in every configuration so they cannot rot, but real numbers must
# come from a Release build -- the default build type is Debug, which
# leaves liboqs unoptimized (see bench/README.md).

add_library(mldsa_bench STATIC bench_common.c)
target_include_directories(mldsa_bench PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
# libm: bench_common.c uses sqrt() for the standard deviation. macOS folds
# libm into libSystem so this is a no-op there; Linux needs it explicitly.
target_link_libraries(mldsa_bench PUBLIC mldsa_core $<$<NOT:$<PLATFORM_ID:Darwin>>:m>)
target_compile_options(mldsa_bench PRIVATE ${MLDSA_HARDENING_FLAGS} ${MLDSA_SANITIZE_FLAGS})
target_compile_definitions(mldsa_bench PRIVATE ${MLDSA_HARDENING_DEFS})
target_link_options(mldsa_bench PUBLIC ${MLDSA_SANITIZE_FLAGS} ${MLDSA_HARDENING_LINK_FLAGS})

# Recorded in every bench run's environment block, so a result can never be
# read without knowing how it was compiled.
string(TOUPPER "${CMAKE_BUILD_TYPE}" _mldsa_bt_uc)
string(REPLACE ";" " " _mldsa_hardening_str "${MLDSA_HARDENING_FLAGS}")
string(STRIP "${CMAKE_C_FLAGS} ${CMAKE_C_FLAGS_${_mldsa_bt_uc}} ${_mldsa_hardening_str}" _mldsa_flags_str)
target_compile_definitions(mldsa_bench PRIVATE
  BENCH_BUILD_TYPE="${CMAKE_BUILD_TYPE}"
  BENCH_C_FLAGS="${_mldsa_flags_str}"
)

# bench_primitives and bench_handshake use the demo/reference layer
# (demo_keys, net_io, frame); bench_session needs only the protocol core.
foreach(_bench primitives handshake session)
  add_executable(bench_${_bench} bench_${_bench}.c)
  target_link_libraries(bench_${_bench} PRIVATE mldsa_bench)
  target_compile_options(bench_${_bench} PRIVATE ${MLDSA_HARDENING_FLAGS} ${MLDSA_SANITIZE_FLAGS})
  target_compile_definitions(bench_${_bench} PRIVATE ${MLDSA_HARDENING_DEFS})
  target_link_options(bench_${_bench} PRIVATE ${MLDSA_SANITIZE_FLAGS} ${MLDSA_HARDENING_LINK_FLAGS})
endforeach()
# bench_authd additionally links the daemon (for the real sizeof(authd_conn_t)
# it prints) and the SAME counting allocator test_session_alloc uses -- reused
# rather than copied, so the F8 count cannot drift from the real allocator.
add_executable(bench_authd bench_authd.c ${PROJECT_SOURCE_DIR}/tests/counting_secure_mem.c)
target_link_libraries(bench_authd PRIVATE mldsa_bench mldsa_authd)
target_include_directories(bench_authd PRIVATE ${PROJECT_SOURCE_DIR}/apps/authd
                                               ${PROJECT_SOURCE_DIR}/apps/authd/store)
target_compile_options(bench_authd PRIVATE ${MLDSA_HARDENING_FLAGS} ${MLDSA_SANITIZE_FLAGS})
target_compile_definitions(bench_authd PRIVATE ${MLDSA_HARDENING_DEFS})
target_link_options(bench_authd PRIVATE ${MLDSA_SANITIZE_FLAGS} ${MLDSA_HARDENING_LINK_FLAGS})

# bench_decoy (V4-65, F17): the decoy flow's timing, through the test harness's
# in-process daemon -- so it needs the harness's include path as well.
add_executable(bench_decoy bench_decoy.c)
target_link_libraries(bench_decoy PRIVATE mldsa_bench mldsa_authd m)
target_include_directories(bench_decoy PRIVATE ${PROJECT_SOURCE_DIR}/apps/authd
                                                ${PROJECT_SOURCE_DIR}/apps/authd/store
                                                ${PROJECT_SOURCE_DIR}/tests)
target_compile_options(bench_decoy PRIVATE ${MLDSA_HARDENING_FLAGS} ${MLDSA_SANITIZE_FLAGS})
target_compile_definitions(bench_decoy PRIVATE ${MLDSA_HARDENING_DEFS} _GNU_SOURCE=1)
target_link_options(bench_decoy PRIVATE ${MLDSA_SANITIZE_FLAGS} ${MLDSA_HARDENING_LINK_FLAGS})

# bench_ct_timing (V4-402, F17): Dudect 5-cut Welch's t-test probes across
# core constant-time primitives and state paths, wired into bench_smoke (no
# extra CTest added so doc_test_counts stays unchanged).
add_executable(bench_ct_timing bench_ct_timing.c)
target_link_libraries(bench_ct_timing PRIVATE mldsa_bench mldsa_core)
target_compile_options(bench_ct_timing PRIVATE ${MLDSA_HARDENING_FLAGS} ${MLDSA_SANITIZE_FLAGS})
target_compile_definitions(bench_ct_timing PRIVATE ${MLDSA_HARDENING_DEFS} MLDSA_INTERNAL_BARE_SIGN)
target_link_options(bench_ct_timing PRIVATE ${MLDSA_SANITIZE_FLAGS} ${MLDSA_HARDENING_LINK_FLAGS})

target_link_libraries(bench_primitives PRIVATE mldsa_demo)
target_compile_definitions(bench_primitives PRIVATE MLDSA_INTERNAL_BARE_SIGN)
target_link_libraries(bench_handshake PRIVATE mldsa_demo)

# Bit-rot gate: runs every bench binary with tiny iteration counts in the
# normal, ASan and UBSan builds. It asserts only that the harness runs and
# the protocol behaves (handshakes complete, sealed records open back) --
# never a performance threshold, since sanitizer builds are far slower.
add_test(NAME bench_smoke
  COMMAND ${CMAKE_COMMAND}
    -DBENCH_PRIMITIVES=$<TARGET_FILE:bench_primitives>
    -DBENCH_HANDSHAKE=$<TARGET_FILE:bench_handshake>
    -DBENCH_SESSION=$<TARGET_FILE:bench_session>
    -DBENCH_AUTHD=$<TARGET_FILE:bench_authd>
    -DBENCH_DECOY=$<TARGET_FILE:bench_decoy>
    -DBENCH_CT_TIMING=$<TARGET_FILE:bench_ct_timing>
    -P ${CMAKE_CURRENT_SOURCE_DIR}/run_smoke.cmake
)
set_tests_properties(bench_smoke PROPERTIES TIMEOUT 300)
