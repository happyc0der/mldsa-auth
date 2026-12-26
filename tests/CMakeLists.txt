# --- WebAssembly (V4-13b) ----------------------------------------------------
# Under Emscripten only the tests that prove the wasm build computes what the
# native one does are built: test_vectors (V4-2 S6's 27 checks, now permanent)
# and the client core's KAT, against the SAME golden file native CTest uses.
# CTest runs them through Node (emcmake sets CMAKE_CROSSCOMPILING_EMULATOR);
# NODERAWFS gives them the real filesystem, so the golden and liboqs's KAT
# JSON are read from the tree exactly as natively -- no copies to drift.
if(EMSCRIPTEN)
  set(_mldsa_wasm_test_link ${MLDSA_WASM_LINK_FLAGS} -sNODERAWFS=1 -sEXIT_RUNTIME=1)

  add_executable(test_vectors test_vectors.c)
  target_link_libraries(test_vectors PRIVATE mldsa_core oqs-internal)
  target_compile_options(test_vectors PRIVATE ${MLDSA_HARDENING_FLAGS})
  target_compile_definitions(test_vectors PRIVATE ${MLDSA_HARDENING_DEFS} MLDSA_INTERNAL_BARE_SIGN
      MLDSA_AUTH_LIBOQS_KATS_SIG_JSON="${liboqs_SOURCE_DIR}/tests/KATs/sig/kats.json"
      MLDSA_AUTH_LIBOQS_KATS_KEM_JSON="${liboqs_SOURCE_DIR}/tests/KATs/kem/kats.json")
  target_link_options(test_vectors PRIVATE ${_mldsa_wasm_test_link})
  add_test(NAME test_vectors COMMAND test_vectors)

  add_executable(test_client_core_kat test_client_core_kat.c)
  target_link_libraries(test_client_core_kat PRIVATE mldsa_client)
  target_compile_options(test_client_core_kat PRIVATE ${MLDSA_HARDENING_FLAGS})
  target_compile_definitions(test_client_core_kat PRIVATE ${MLDSA_HARDENING_DEFS})
  target_link_options(test_client_core_kat PRIVATE ${_mldsa_wasm_test_link})
  add_test(NAME test_client_core_kat
           COMMAND test_client_core_kat ${CMAKE_CURRENT_SOURCE_DIR}/golden/client_core_kat.txt)
  return()
endif()

add_executable(test_vectors test_vectors.c)
target_link_libraries(test_vectors PRIVATE mldsa_core)

# `oqs-internal` is a CMake target liboqs's OWN build defines -- this is
# not a target we created, and not an artifact of our OQS_MINIMAL_BUILD
# scoping. In liboqs 0.16.0's src/CMakeLists.txt (fetched source, not
# vendored/patched by us):
#
#   add_library(oqs kem/kem.c ... ${COMMON_OBJS})
#   # Internal library to be used only by test programs
#   add_library(oqs-internal STATIC ${INTERNAL_OBJS})
#
# rand_nist.c (the deterministic NIST-KAT RNG backend) is compiled only
# into INTERNAL_OBJS (src/common/CMakeLists.txt), never into COMMON_OBJS
# -- so it's absent from the public `oqs` library in every build
# configuration, not just this minimal one. liboqs's own comment above
# states the intent: internal-only, for test programs.
#
# If a future liboqs version bump renames/restructures this (check
# src/CMakeLists.txt for the `oqs-internal` target and where rand_nist.c
# ends up), update this line and re-verify OQS_randombytes_nist_kat /
# OQS_randombytes_nist_kat_init_256bit are still reachable from it.
#
# Needed ONLY here, for the KAT test's use of those two functions. NEVER
# link oqs-internal into mldsa_core -- production key generation must
# only ever use the real system RNG via the public `oqs` library.
target_link_libraries(test_vectors PRIVATE oqs-internal)
target_compile_options(test_vectors PRIVATE ${MLDSA_HARDENING_FLAGS} ${MLDSA_SANITIZE_FLAGS})
target_compile_definitions(test_vectors PRIVATE ${MLDSA_HARDENING_DEFS} MLDSA_INTERNAL_BARE_SIGN)
target_link_options(test_vectors PRIVATE ${MLDSA_SANITIZE_FLAGS} ${MLDSA_HARDENING_LINK_FLAGS})

# Points the ML-DSA-65 KAT test at liboqs's own vendored KAT reference
# file, so the test reads liboqs's published hash live rather than
# copying it into our source (see tests/test_vectors.c). liboqs_SOURCE_DIR
# is set by FetchContent_MakeAvailable(liboqs) in cmake/Dependencies.cmake.
target_compile_definitions(test_vectors PRIVATE
    MLDSA_AUTH_LIBOQS_KATS_SIG_JSON="${liboqs_SOURCE_DIR}/tests/KATs/sig/kats.json"
    MLDSA_AUTH_LIBOQS_KATS_KEM_JSON="${liboqs_SOURCE_DIR}/tests/KATs/kem/kats.json"
)

add_test(NAME test_vectors COMMAND test_vectors)

add_executable(test_handshake test_handshake.c)
target_link_libraries(test_handshake PRIVATE mldsa_core)
target_compile_options(test_handshake PRIVATE ${MLDSA_HARDENING_FLAGS} ${MLDSA_SANITIZE_FLAGS})
target_compile_definitions(test_handshake PRIVATE ${MLDSA_HARDENING_DEFS} MLDSA_INTERNAL_BARE_SIGN)
target_link_options(test_handshake PRIVATE ${MLDSA_SANITIZE_FLAGS} ${MLDSA_HARDENING_LINK_FLAGS})

add_test(NAME test_handshake COMMAND test_handshake)

add_executable(test_session test_session.c)
target_link_libraries(test_session PRIVATE mldsa_core)
target_compile_options(test_session PRIVATE ${MLDSA_HARDENING_FLAGS} ${MLDSA_SANITIZE_FLAGS})
target_compile_definitions(test_session PRIVATE ${MLDSA_HARDENING_DEFS})
target_link_options(test_session PRIVATE ${MLDSA_SANITIZE_FLAGS} ${MLDSA_HARDENING_LINK_FLAGS})

add_test(NAME test_session COMMAND test_session)

# V4-379: the library in a program that never calls sodium_init(). It links
# mldsa_core and nothing else, as a program of someone else's would, and
# must not call sodium_init() itself.
add_executable(test_no_init test_no_init.c)
target_link_libraries(test_no_init PRIVATE mldsa_core)
target_compile_options(test_no_init PRIVATE ${MLDSA_HARDENING_FLAGS} ${MLDSA_SANITIZE_FLAGS})
target_compile_definitions(test_no_init PRIVATE ${MLDSA_HARDENING_DEFS})
target_link_options(test_no_init PRIVATE ${MLDSA_SANITIZE_FLAGS} ${MLDSA_HARDENING_LINK_FLAGS})
add_test(NAME test_no_init COMMAND test_no_init)

# V4-380 (F892): a program's own signatures under an identity key, made with
# a context string so that none of them is one the handshake accepts. The
# golden file is ONE signature another ML-DSA-65 implementation made; it is
# what shows the context is FIPS 204's.
add_executable(test_sign_ctx test_sign_ctx.c)
target_link_libraries(test_sign_ctx PRIVATE mldsa_core)
target_compile_options(test_sign_ctx PRIVATE ${MLDSA_HARDENING_FLAGS} ${MLDSA_SANITIZE_FLAGS})
target_compile_definitions(test_sign_ctx PRIVATE ${MLDSA_HARDENING_DEFS} MLDSA_INTERNAL_BARE_SIGN)
target_link_options(test_sign_ctx PRIVATE ${MLDSA_SANITIZE_FLAGS} ${MLDSA_HARDENING_LINK_FLAGS})
add_test(NAME test_sign_ctx
         COMMAND test_sign_ctx ${CMAKE_CURRENT_SOURCE_DIR}/golden/mldsa65_ctx_vector.txt)

# V4-379: the library from C++ (tests/consumer_cxx.sh). The project is C and
# enables no C++ in CMake; this looks for the C++ driver that belongs to the
# C compiler -- clang++ beside clang, g++ beside gcc, c++ beside cc, version
# suffix kept -- because a sanitizer tree needs the same compiler family at
# the link. None found: the test says SKIP and passes.
get_filename_component(_mldsa_cc_dir "${CMAKE_C_COMPILER}" DIRECTORY)
get_filename_component(_mldsa_cc_name "${CMAKE_C_COMPILER}" NAME)
set(_mldsa_cxx_name "")
if(_mldsa_cc_name MATCHES "^(.*)clang(-[0-9.]+)?$")
  set(_mldsa_cxx_name "${CMAKE_MATCH_1}clang++${CMAKE_MATCH_2}")
elseif(_mldsa_cc_name MATCHES "^(.*)gcc(-[0-9.]+)?$")
  set(_mldsa_cxx_name "${CMAKE_MATCH_1}g++${CMAKE_MATCH_2}")
elseif(_mldsa_cc_name STREQUAL "cc")
  set(_mldsa_cxx_name "c++")
endif()
if(_mldsa_cxx_name)
  find_program(MLDSA_CXX_FOR_TESTS NAMES ${_mldsa_cxx_name} HINTS "${_mldsa_cc_dir}" NO_DEFAULT_PATH)
  find_program(MLDSA_CXX_FOR_TESTS NAMES ${_mldsa_cxx_name})
else()
  set(MLDSA_CXX_FOR_TESTS "MLDSA_CXX_FOR_TESTS-NOTFOUND")
endif()
add_test(NAME consumer_cxx
         COMMAND /bin/sh ${CMAKE_CURRENT_SOURCE_DIR}/consumer_cxx.sh "${MLDSA_CXX_FOR_TESTS}"
                 ${CMAKE_CURRENT_BINARY_DIR}/consumer_cxx.work ${PROJECT_SOURCE_DIR}
                 $<TARGET_FILE:mldsa_core> $<TARGET_FILE:oqs> ${LIBSODIUM_LIBRARY} ${LIBSODIUM_INCLUDE_DIR}
                 ${MLDSA_SANITIZE_FLAGS})
set_tests_properties(consumer_cxx PROPERTIES FAIL_REGULAR_EXPRESSION "FAIL: " SKIP_RETURN_CODE 77)

# Zero-allocation Gate 1 (spec §8 Step 5). counting_secure_mem.c defines all
# three secure_mem_* symbols, so when this executable is linked against the
# STATIC mldsa_core archive the linker never pulls in the library's own
# secure_mem.o -- every secure allocation anywhere in mldsa_core is counted.
# The test proves the substitution is live (session init must count exactly
# one allocation), so it fails loudly rather than passing vacuously if
# mldsa_core ever stops being a static archive.
add_executable(test_session_alloc test_session_alloc.c counting_secure_mem.c)
target_link_libraries(test_session_alloc PRIVATE mldsa_core)
target_compile_options(test_session_alloc PRIVATE ${MLDSA_HARDENING_FLAGS} ${MLDSA_SANITIZE_FLAGS})
target_compile_definitions(test_session_alloc PRIVATE ${MLDSA_HARDENING_DEFS})
target_link_options(test_session_alloc PRIVATE ${MLDSA_SANITIZE_FLAGS} ${MLDSA_HARDENING_LINK_FLAGS})

# Optional macOS developer diagnostic (libmalloc's malloc_logger hook). Not a
# stable public API: OFF by default, never required, never affects the exit
# status. The portable proofs are Gate 1 above and Gate 2 below.
option(MLDSA_MALLOC_DIAG "Run the optional macOS malloc_logger diagnostic in test_session_alloc" OFF)
if(MLDSA_MALLOC_DIAG)
  target_compile_definitions(test_session_alloc PRIVATE MLDSA_MALLOC_DIAG=1)
endif()

add_test(NAME test_session_alloc COMMAND test_session_alloc)

# Step 6 reference transport: framing, sockets, the demo client/server
# logic and demo key files over real loopback TCP (fork-based, no threads).
add_executable(test_net test_net.c)
target_link_libraries(test_net PRIVATE mldsa_demo)
target_compile_options(test_net PRIVATE ${MLDSA_HARDENING_FLAGS} ${MLDSA_SANITIZE_FLAGS})
target_compile_definitions(test_net PRIVATE ${MLDSA_HARDENING_DEFS} MLDSA_INTERNAL_BARE_SIGN)
target_link_options(test_net PRIVATE ${MLDSA_SANITIZE_FLAGS} ${MLDSA_HARDENING_LINK_FLAGS})

add_test(NAME test_net COMMAND test_net)
# V4-90: CI runs the suite in parallel (CTEST_PARALLEL_LEVEL). test_net is
# the one test with an UPPER bound on elapsed time (a timeout answered in
# under 1 s), so it runs alone; every other timing check is a lower bound,
# which load cannot break.
set_tests_properties(test_net PROPERTIES RUN_SERIAL TRUE)

# V4-397 (F585): compile keyfile.c ITSELF with MLDSA_KEYFILE_FAULT_HOOK so
# directory-sync failure paths can be exercised; shipped libmldsa_client.a is
# compiled without the hook and checked by tools/check_store_fault_hook.sh.
add_executable(test_authd_keyfile test_authd_keyfile.c ${PROJECT_SOURCE_DIR}/apps/authd/keyfile.c)
target_include_directories(test_authd_keyfile PRIVATE ${PROJECT_SOURCE_DIR}/apps/authd)
target_link_libraries(test_authd_keyfile PRIVATE mldsa_authd)
target_compile_options(test_authd_keyfile PRIVATE ${MLDSA_HARDENING_FLAGS} ${MLDSA_SANITIZE_FLAGS})
target_compile_definitions(test_authd_keyfile PRIVATE ${MLDSA_HARDENING_DEFS} MLDSA_INTERNAL_BARE_SIGN MLDSA_KEYFILE_FAULT_HOOK=1)
target_link_options(test_authd_keyfile PRIVATE ${MLDSA_SANITIZE_FLAGS} ${MLDSA_HARDENING_LINK_FLAGS})
add_test(NAME test_authd_keyfile COMMAND test_authd_keyfile)

# V4-15c (CLAIMS D1): the MLDSAEK1 envelope read by deployment spec §12 alone
# -- raw crypto_pwhash and XChaCha20-Poly1305, both directions -- so a change
# made the same way in keyfile.c's seal and open cannot round-trip unseen.
add_executable(test_envelope_spec test_envelope_spec.c)
target_link_libraries(test_envelope_spec PRIVATE mldsa_authd)
target_compile_options(test_envelope_spec PRIVATE ${MLDSA_HARDENING_FLAGS} ${MLDSA_SANITIZE_FLAGS})
target_compile_definitions(test_envelope_spec PRIVATE ${MLDSA_HARDENING_DEFS})
target_link_options(test_envelope_spec PRIVATE ${MLDSA_SANITIZE_FLAGS} ${MLDSA_HARDENING_LINK_FLAGS})
add_test(NAME test_envelope_spec COMMAND test_envelope_spec)

# V4-7: the store. This target compiles store.c ITSELF with the fault hook so
# the atomicity of a rotation can be proven by injecting a failure mid-way; the
# shipped mldsa_authd carries the same source WITHOUT the hook, and a
# structural check keeps it that way. It therefore links mldsa_demo + sqlite3
# directly rather than mldsa_authd (which would duplicate store.o).
add_executable(test_authd_store test_authd_store.c ${PROJECT_SOURCE_DIR}/apps/authd/store/store.c)
target_include_directories(test_authd_store PRIVATE ${PROJECT_SOURCE_DIR}/apps/authd/store)
target_link_libraries(test_authd_store PRIVATE mldsa_demo sqlite3)
target_compile_definitions(test_authd_store PRIVATE ${MLDSA_HARDENING_DEFS} MLDSA_STORE_FAULT_HOOK=1)
target_compile_options(test_authd_store PRIVATE ${MLDSA_HARDENING_FLAGS} ${MLDSA_SANITIZE_FLAGS})
target_link_options(test_authd_store PRIVATE ${MLDSA_SANITIZE_FLAGS} ${MLDSA_HARDENING_LINK_FLAGS})
add_test(NAME test_authd_store COMMAND test_authd_store)
# ...and this is that structural check, as a test. tools/check_store_fault_hook.sh
# existed from V4-7 and the review packet's claim map cited it, but nothing ran
# it -- no CTest, no workflow -- until V4-15a (audit finding F99). It needs the
# whole tree built, which is what ctest runs against.
add_test(NAME store_fault_hook
         COMMAND /bin/bash ${PROJECT_SOURCE_DIR}/tools/check_store_fault_hook.sh ${CMAKE_BINARY_DIR})
# V4-230 (audit F319 to F321): three gates that said more than they checked,
# each shown able to fail on what it names -- the unit against spec 16 by
# value, the CPU target check_hardening.sh --require gates, and the check
# above given a file nm cannot read. Needs the whole tree built, as it does.
add_test(NAME gate_claims
         COMMAND /bin/sh ${CMAKE_CURRENT_SOURCE_DIR}/gate_claims.sh ${PROJECT_SOURCE_DIR} ${CMAKE_BINARY_DIR})
set_tests_properties(gate_claims PROPERTIES FAIL_REGULAR_EXPRESSION "FAIL: ")
# V4-15b (CLAIMS P3/D3): the constant-time comparison sites, checked both ways
# against constant_time_sites.txt. tools/audit/constant_time_inventory.sh is
# the report; this is the gate that sees a sodium_memcmp swapped for memcmp.
# V4-172 (F245): the gate CI's fuzz steps end with, fed every way a run can
# fail to have fuzzed; and the nightly's hand-written fuzz matrix against
# FUZZ_TARGETS. Shell only, so it runs in every tree.
add_test(NAME fuzz_log_gate
         COMMAND /bin/sh ${CMAKE_CURRENT_SOURCE_DIR}/fuzz_log_gate.sh ${PROJECT_SOURCE_DIR})

# V4-378 (F877): the runner's package installs go through
# tools/ci_apt_install.sh, which is run here against a stand-in apt-get in
# each state it has to survive; and no workflow calls apt-get itself. Shell
# only, nothing installed, so it runs in every tree.
add_test(NAME ci_apt_gate
         COMMAND /bin/sh ${CMAKE_CURRENT_SOURCE_DIR}/ci_apt_gate.sh ${PROJECT_SOURCE_DIR})
set_tests_properties(ci_apt_gate PROPERTIES FAIL_REGULAR_EXPRESSION "FAIL: ")

# V4-173 (F247): the spec-constants gate, run against copies of the tree in
# which a number changed or can no longer be derived. It needs /bin/bash, as
# the gate itself does.
add_test(NAME spec_constants_gate
         COMMAND /bin/sh ${CMAKE_CURRENT_SOURCE_DIR}/spec_constants_gate.sh ${PROJECT_SOURCE_DIR})

# V4-177 (F251): the runbook gate, run against copies of the runbook in which
# one command block is fenced as anything but ```bash. The script fails, not
# skips, without python3: the gate it tests needs it too.
add_test(NAME runbook_gate
         COMMAND /bin/sh ${CMAKE_CURRENT_SOURCE_DIR}/runbook_gate.sh ${PROJECT_SOURCE_DIR})

# V4-182 (F258, F259): the mutation runner's start-up refusals, on a toy
# tree with no build directory: nothing is compiled. It needs /bin/bash, as
# the runner does.
add_test(NAME mutation_runner_gate
         COMMAND /bin/sh ${CMAKE_CURRENT_SOURCE_DIR}/mutation_runner_gate.sh ${PROJECT_SOURCE_DIR})

# V4-183 (F260): the two site gates below, each run on a copy of src/ and
# apps/ with one call added on a line that begins with `*`.
add_test(NAME site_gates_gate
         COMMAND /bin/sh ${CMAKE_CURRENT_SOURCE_DIR}/site_gates_gate.sh ${PROJECT_SOURCE_DIR})

add_test(NAME constant_time_sites
         COMMAND /bin/sh ${CMAKE_CURRENT_SOURCE_DIR}/constant_time_sites.sh ${PROJECT_SOURCE_DIR})
# V4-24b (CLAIMS P2/D2): every secret on the heap is allocated in secure
# memory -- the secure_mem_alloc sites, checked both ways against
# secure_mem_sites.txt, and no raw libsodium allocator outside the wrapper.
add_test(NAME secure_mem_sites
         COMMAND /bin/sh ${CMAKE_CURRENT_SOURCE_DIR}/secure_mem_sites.sh ${PROJECT_SOURCE_DIR})
# V4-15c (CLAIMS P1/D1): no primitive's defining constant outside the one
# sanctioned file, apps/authd/sha1.c, and sha1() called by ws.c alone.
add_test(NAME no_hand_rolled_primitives
         COMMAND /bin/sh ${CMAKE_CURRENT_SOURCE_DIR}/no_hand_rolled_primitives.sh ${PROJECT_SOURCE_DIR})
# V4-28 (audit F114): no test names its scratch directory after its pid; the
# seven F114 named make theirs with mkdtemp.
add_test(NAME scratch_dirs
         COMMAND /bin/sh ${CMAKE_CURRENT_SOURCE_DIR}/scratch_dirs.sh ${PROJECT_SOURCE_DIR})
# V4-34: tools/hand_control.py, the tool every hand control uses, tested on a
# CMake project of its own in a temporary directory (never this tree's
# sources): each verdict, and the archive-level stale-object trap made real.
find_program(MLDSA_PYTHON3 python3)
if(MLDSA_PYTHON3)
  add_test(NAME hand_control_selftest
           COMMAND ${MLDSA_PYTHON3} ${CMAKE_CURRENT_SOURCE_DIR}/hand_control_selftest.py)
  set_tests_properties(hand_control_selftest PROPERTIES TIMEOUT 300)
endif()
# V4-39 (CLAIMS P10): one ML-DSA/ML-KEM backend linked, the intended one, in
# every executable of this tree -- and tools/check_backend_symbols.sh tested
# on planted executables first. The family is what the project INTENDS, never
# what liboqs's configure happened to pick, or a configure that silently lost
# the optimised backend would expect the portable one and pass: aarch64 on
# arm64 (`generic` there is armv8-a+crypto and keeps it); on x86_64, x86_64,
# except under `generic`, which spec-v2 section 3 says gives up AVX2, leaving
# portable C as the one backend. A target this rule does not know (an x86_64
# CPU name without AVX2, say) sets MLDSA_EXPECT_BACKEND itself.
find_program(MLDSA_NM nm)
find_program(MLDSA_FILE file)
if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64|amd64)$")
  if(MLDSA_OQS_OPT_TARGET STREQUAL "generic")
    set(_mldsa_backend_default c)
  else()
    set(_mldsa_backend_default x86_64)
  endif()
elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "^(arm64|aarch64|ARM64)$")
  set(_mldsa_backend_default aarch64)
else()
  set(_mldsa_backend_default "")
endif()
set(MLDSA_EXPECT_BACKEND "${_mldsa_backend_default}" CACHE STRING
    "the liboqs backend family every executable must link: aarch64, x86_64 or c")
if(MLDSA_NM AND MLDSA_FILE AND MLDSA_EXPECT_BACKEND)
  add_test(NAME backend_symbols
           COMMAND /bin/bash ${CMAKE_CURRENT_SOURCE_DIR}/backend_symbols.sh ${PROJECT_SOURCE_DIR}
                   ${PROJECT_BINARY_DIR} ${CMAKE_C_COMPILER} "${CMAKE_OSX_SYSROOT}" ${MLDSA_EXPECT_BACKEND})
endif()
# V4-15c (CLAIMS P8): the build flags as evidence -- what compile_commands.json
# says every project translation unit was told, and a stack canary in the
# project's OWN archives, which vendored code cannot satisfy (audit F104).
if(ENABLE_ASAN OR ENABLE_UBSAN OR MLDSA_FUZZ)
  set(_mldsa_expect_fortify OFF)
else()
  set(_mldsa_expect_fortify ON)
endif()
# V4-24b: the sanitizer flags each tree must carry, from its INTENT (the
# options), not from MLDSA_SANITIZE_FLAGS -- see check_build_flags.cmake.
if(ENABLE_ASAN OR MLDSA_FUZZ)
  set(_mldsa_expect_asan ON)
else()
  set(_mldsa_expect_asan OFF)
endif()
if(ENABLE_UBSAN OR MLDSA_FUZZ)
  set(_mldsa_expect_ubsan ON)
else()
  set(_mldsa_expect_ubsan OFF)
endif()
add_test(NAME build_flags
         COMMAND ${CMAKE_COMMAND}
                 -DCOMPILE_COMMANDS=${CMAKE_BINARY_DIR}/compile_commands.json
                 -DSOURCE_DIR=${PROJECT_SOURCE_DIR}
                 -DEXPECT_FORTIFY=${_mldsa_expect_fortify}
                 -DFORTIFY_LEVEL=${MLDSA_FORTIFY_LEVEL}
                 -DEXPECT_ASAN=${_mldsa_expect_asan}
                 -DEXPECT_UBSAN=${_mldsa_expect_ubsan}
                 "-DARCHIVES=$<TARGET_FILE:mldsa_core>|$<TARGET_FILE:mldsa_authd>|$<TARGET_FILE:mldsa_keys>|$<TARGET_FILE:mldsa_demo>|$<TARGET_FILE:mldsa_ws>|$<TARGET_FILE:mldsa_client>|$<TARGET_FILE:mldsa_client_wasm>|$<TARGET_FILE:mldsa_cli_common>|$<TARGET_FILE:mldsa_client_cli>"
                 -DNM=${CMAKE_NM}
                 -P ${CMAKE_CURRENT_SOURCE_DIR}/check_build_flags.cmake)
# V4-24b (CLAIMS P8, audit F94): what the compiler DID with the UBSan flags.
# A planted signed overflow must STOP the process in a UBSan or fuzz tree; in
# any other tree there is nothing to stop, and the test reports Skipped, as
# fuzz_libfuzzer does outside a fuzz tree.
if(ENABLE_UBSAN OR MLDSA_FUZZ)
  add_executable(ubsan_canary ubsan_canary.c)
  target_compile_options(ubsan_canary PRIVATE ${MLDSA_HARDENING_FLAGS} ${MLDSA_SANITIZE_FLAGS})
  target_link_options(ubsan_canary PRIVATE ${MLDSA_SANITIZE_FLAGS} ${MLDSA_HARDENING_LINK_FLAGS})
  add_test(NAME ubsan_aborts COMMAND /bin/sh ${CMAKE_CURRENT_SOURCE_DIR}/ubsan_aborts.sh $<TARGET_FILE:ubsan_canary>)
else()
  add_test(NAME ubsan_aborts COMMAND /bin/sh ${CMAKE_CURRENT_SOURCE_DIR}/ubsan_aborts.sh -)
endif()
set_tests_properties(ubsan_aborts PROPERTIES SKIP_RETURN_CODE 77)
# V4-21 (audit F41, CLAIMS D13): the fingerprint sink takes an authd_fp_t and
# nothing else -- a bare 32-byte secret passed to it must not compile.
add_test(NAME log_fp_type
         COMMAND ${CMAKE_COMMAND}
                 -DCC=${CMAKE_C_COMPILER}
                 -DSOURCE_DIR=${PROJECT_SOURCE_DIR}
                 -DWORK=${CMAKE_CURRENT_BINARY_DIR}/log_fp_type
                 -P ${CMAKE_CURRENT_SOURCE_DIR}/check_log_fp_type.cmake)

add_executable(test_authd_evloop test_authd_evloop.c)
target_link_libraries(test_authd_evloop PRIVATE mldsa_authd)
target_compile_options(test_authd_evloop PRIVATE ${MLDSA_HARDENING_FLAGS} ${MLDSA_SANITIZE_FLAGS})
target_compile_definitions(test_authd_evloop PRIVATE ${MLDSA_HARDENING_DEFS} _GNU_SOURCE=1)
target_link_options(test_authd_evloop PRIVATE ${MLDSA_SANITIZE_FLAGS} ${MLDSA_HARDENING_LINK_FLAGS})
add_test(NAME test_authd_evloop COMMAND test_authd_evloop)

# V4-8b: the connection state machine, driven with the daemon in-process so the
# test owns its clock and can read its counters and slot state directly.
add_executable(test_authd_conn test_authd_conn.c)
target_link_libraries(test_authd_conn PRIVATE mldsa_authd sqlite3)   # sqlite3: V4-260 damages a row from a second connection
target_compile_options(test_authd_conn PRIVATE ${MLDSA_HARDENING_FLAGS} ${MLDSA_SANITIZE_FLAGS})
target_compile_definitions(test_authd_conn PRIVATE ${MLDSA_HARDENING_DEFS} _GNU_SOURCE=1 MLDSA_INTERNAL_BARE_SIGN)
target_link_options(test_authd_conn PRIVATE ${MLDSA_SANITIZE_FLAGS} ${MLDSA_HARDENING_LINK_FLAGS})
add_test(NAME test_authd_conn COMMAND test_authd_conn)

# V4-10a: the WebSocket carrier. Its own target rather than more cases in
# test_authd_conn, because the upgrade parser is the first attacker-facing TEXT
# parser in the tree and deserves a named place to fail.
add_executable(test_authd_ws test_authd_ws.c)
target_link_libraries(test_authd_ws PRIVATE mldsa_authd)
target_compile_options(test_authd_ws PRIVATE ${MLDSA_HARDENING_FLAGS} ${MLDSA_SANITIZE_FLAGS})
target_compile_definitions(test_authd_ws PRIVATE ${MLDSA_HARDENING_DEFS} _GNU_SOURCE=1)
target_link_options(test_authd_ws PRIVATE ${MLDSA_SANITIZE_FLAGS} ${MLDSA_HARDENING_LINK_FLAGS})
add_test(NAME test_authd_ws COMMAND test_authd_ws)

# V4-9a: the local socket protocol, tokens and revocation reaching live
# sessions. Shares tests/authd_harness.h with test_authd_conn so both drive
# the same in-process daemon.
add_executable(test_authd_cli test_authd_cli.c)
target_link_libraries(test_authd_cli PRIVATE mldsa_authd mldsa_client_cli)
target_compile_options(test_authd_cli PRIVATE ${MLDSA_HARDENING_FLAGS} ${MLDSA_SANITIZE_FLAGS})
target_compile_definitions(test_authd_cli PRIVATE ${MLDSA_HARDENING_DEFS} _GNU_SOURCE=1)
target_link_options(test_authd_cli PRIVATE ${MLDSA_SANITIZE_FLAGS} ${MLDSA_HARDENING_LINK_FLAGS})
add_test(NAME test_authd_cli COMMAND test_authd_cli)

# V4-13d: authd_client --passphrase-prompt, through a real pseudo-terminal.
add_executable(test_client_prompt test_client_prompt.c)
target_link_libraries(test_client_prompt PRIVATE mldsa_client_cli)
if(NOT APPLE)
  target_link_libraries(test_client_prompt PRIVATE util)   # openpty, forkpty
endif()
target_compile_options(test_client_prompt PRIVATE ${MLDSA_HARDENING_FLAGS} ${MLDSA_SANITIZE_FLAGS})
target_compile_definitions(test_client_prompt PRIVATE ${MLDSA_HARDENING_DEFS} _GNU_SOURCE=1)
target_link_options(test_client_prompt PRIVATE ${MLDSA_SANITIZE_FLAGS} ${MLDSA_HARDENING_LINK_FLAGS})
add_test(NAME test_client_prompt COMMAND test_client_prompt)
set_tests_properties(test_client_prompt PROPERTIES TIMEOUT 300)

# V4-13a: the client core, against the in-process daemon and a fake server.
# The TIMEOUT is a guard, not a budget (the test takes seconds): it flips every
# envelope header byte, and a mutant that removed the KDF bounds would send a
# flipped opslimit into Argon2id for hours instead of failing.
add_executable(test_client_core test_client_core.c)
target_link_libraries(test_client_core PRIVATE mldsa_authd)
target_compile_options(test_client_core PRIVATE ${MLDSA_HARDENING_FLAGS} ${MLDSA_SANITIZE_FLAGS})
target_compile_definitions(test_client_core PRIVATE ${MLDSA_HARDENING_DEFS} _GNU_SOURCE=1 MLDSA_INTERNAL_BARE_SIGN)
target_link_options(test_client_core PRIVATE ${MLDSA_SANITIZE_FLAGS} ${MLDSA_HARDENING_LINK_FLAGS})
add_test(NAME test_client_core COMMAND test_client_core)
set_tests_properties(test_client_core PROPERTIES TIMEOUT 300)

# V4-13c: the passphrase policy.
add_executable(test_passphrase test_passphrase.c)
target_link_libraries(test_passphrase PRIVATE mldsa_client)
target_compile_options(test_passphrase PRIVATE ${MLDSA_HARDENING_FLAGS} ${MLDSA_SANITIZE_FLAGS})
target_compile_definitions(test_passphrase PRIVATE ${MLDSA_HARDENING_DEFS})
target_link_options(test_passphrase PRIVATE ${MLDSA_SANITIZE_FLAGS} ${MLDSA_HARDENING_LINK_FLAGS})
add_test(NAME test_passphrase COMMAND test_passphrase ${PROJECT_SOURCE_DIR}/web/pages/enroll.mjs)

# V4-13b: the wasm export shim, natively, driven the way JavaScript drives it.
add_executable(test_client_wasm test_client_wasm.c)
target_link_libraries(test_client_wasm PRIVATE mldsa_client_wasm)
target_compile_options(test_client_wasm PRIVATE ${MLDSA_HARDENING_FLAGS} ${MLDSA_SANITIZE_FLAGS})
target_compile_definitions(test_client_wasm PRIVATE ${MLDSA_HARDENING_DEFS})
target_link_options(test_client_wasm PRIVATE ${MLDSA_SANITIZE_FLAGS} ${MLDSA_HARDENING_LINK_FLAGS})
add_test(NAME test_client_wasm COMMAND test_client_wasm)

# The KAT links the CLIENT libraries only -- no daemon, no store, no sqlite --
# which is also the proof that the core stands on its own, as the wasm build
# (13b) will need it to. The golden is the contract that build must reproduce.
add_executable(test_client_core_kat test_client_core_kat.c)
target_link_libraries(test_client_core_kat PRIVATE mldsa_client)
target_compile_options(test_client_core_kat PRIVATE ${MLDSA_HARDENING_FLAGS} ${MLDSA_SANITIZE_FLAGS})
target_compile_definitions(test_client_core_kat PRIVATE ${MLDSA_HARDENING_DEFS})
target_link_options(test_client_core_kat PRIVATE ${MLDSA_SANITIZE_FLAGS} ${MLDSA_HARDENING_LINK_FLAGS})
add_test(NAME test_client_core_kat
         COMMAND test_client_core_kat ${CMAKE_CURRENT_SOURCE_DIR}/golden/client_core_kat.txt)

# V4-13a: authd_client links no sqlite3 and no store. Checked on the linked
# binary by symbol, because a static library links whatever it is never asked
# for and "it built" proves nothing. The _control test runs the same script on
# the DAEMON, which must have both, and is expected to fail: a gate that could
# not fail would pass forever once the symbol names changed.
add_test(NAME client_links_no_sqlite
         COMMAND /bin/sh ${CMAKE_CURRENT_SOURCE_DIR}/client_links_no_sqlite.sh
                 $<TARGET_FILE:authd_client_bin> $<TARGET_FILE:mldsa_authd_bin>)
add_test(NAME client_links_no_sqlite_control
         COMMAND /bin/sh ${CMAKE_CURRENT_SOURCE_DIR}/client_links_no_sqlite.sh
                 $<TARGET_FILE:mldsa_authd_bin> $<TARGET_FILE:mldsa_authd_bin>)
set_tests_properties(client_links_no_sqlite_control PROPERTIES WILL_FAIL TRUE)

# V4-14d (audit finding F91): the liboqs this project links holds ML-DSA and
# ML-KEM and no stateful-signature algorithm, read from the archive itself --
# so the advisories in LMS/HSS and XMSS cannot reach this build even while
# the pinned liboqs is in their range. Its controls (an added LMS symbol, an
# empty archive) are recorded in docs/decisions.md.
add_test(NAME liboqs_minimal
         COMMAND /bin/sh ${CMAKE_CURRENT_SOURCE_DIR}/liboqs_minimal.sh $<TARGET_FILE:oqs>)

# V4-339: this target compiles store.c ITSELF with the fault hook, as
# test_authd_store does, so that ONE write of a request can be made to fail
# (F222's sliding update is the second write of a VERIFY). It was done with a
# trigger planted in the store, which the daemon no longer runs (F653). The
# executable's own store.o satisfies every store symbol, so the one in
# mldsa_authd is not pulled in beside it.
add_executable(test_authd_localapi test_authd_localapi.c ${PROJECT_SOURCE_DIR}/apps/authd/store/store.c)
target_include_directories(test_authd_localapi PRIVATE ${PROJECT_SOURCE_DIR}/apps/authd/store)
# sqlite3 directly too: test_store_write_failure reads and locks the store
# from a second connection (V4-143, V4-339).
target_link_libraries(test_authd_localapi PRIVATE mldsa_authd sqlite3)
target_compile_options(test_authd_localapi PRIVATE ${MLDSA_HARDENING_FLAGS} ${MLDSA_SANITIZE_FLAGS})
target_compile_definitions(test_authd_localapi PRIVATE ${MLDSA_HARDENING_DEFS} _GNU_SOURCE=1 MLDSA_STORE_FAULT_HOOK=1)
target_link_options(test_authd_localapi PRIVATE ${MLDSA_SANITIZE_FLAGS} ${MLDSA_HARDENING_LINK_FLAGS})
add_test(NAME test_authd_localapi COMMAND test_authd_localapi)

# V4-13d: the log privacy switches (spec §15), on the exact bytes written.
add_executable(test_authd_log test_authd_log.c)
target_link_libraries(test_authd_log PRIVATE mldsa_authd)
target_compile_options(test_authd_log PRIVATE ${MLDSA_HARDENING_FLAGS} ${MLDSA_SANITIZE_FLAGS})
target_compile_definitions(test_authd_log PRIVATE ${MLDSA_HARDENING_DEFS} _GNU_SOURCE=1)
target_link_options(test_authd_log PRIVATE ${MLDSA_SANITIZE_FLAGS} ${MLDSA_HARDENING_LINK_FLAGS})
add_test(NAME test_authd_log COMMAND test_authd_log)

# A real daemon for the Node reference handler to talk to. Not a CTest itself:
# it is spawned by examples/site-node/authd.test.mjs.
add_executable(authd_node_fixture authd_node_fixture.c)
target_link_libraries(authd_node_fixture PRIVATE mldsa_authd)
target_compile_options(authd_node_fixture PRIVATE ${MLDSA_HARDENING_FLAGS} ${MLDSA_SANITIZE_FLAGS})
target_compile_definitions(authd_node_fixture PRIVATE ${MLDSA_HARDENING_DEFS} _GNU_SOURCE=1)
target_link_options(authd_node_fixture PRIVATE ${MLDSA_SANITIZE_FLAGS} ${MLDSA_HARDENING_LINK_FLAGS})

# The Node reference handler, against that daemon. Skips with a named reason if
# node is absent -- never passes vacuously.
find_program(MLDSA_NODE node)
if(MLDSA_NODE)
  add_test(NAME site_node_handler
    COMMAND ${MLDSA_NODE} --test ${CMAKE_CURRENT_SOURCE_DIR}/../examples/site-node/authd.test.mjs)
  set_tests_properties(site_node_handler PROPERTIES
    ENVIRONMENT "AUTHD_FIXTURE=$<TARGET_FILE:authd_node_fixture>")
endif()

# V4-13b: the wasm client logging in to the real daemon, from Node. The module
# is built in a SEPARATE Emscripten tree, so this test exists only when that
# tree is named: -DMLDSA_WASM_DIR=<build-wasm>. CI's wasm job always names it;
# a native-only tree simply does not have the test, rather than a test that
# silently skips.
add_executable(authd_wasm_fixture authd_wasm_fixture.c)
target_link_libraries(authd_wasm_fixture PRIVATE mldsa_authd)
target_compile_options(authd_wasm_fixture PRIVATE ${MLDSA_HARDENING_FLAGS} ${MLDSA_SANITIZE_FLAGS})
target_compile_definitions(authd_wasm_fixture PRIVATE ${MLDSA_HARDENING_DEFS} _GNU_SOURCE=1)
target_link_options(authd_wasm_fixture PRIVATE ${MLDSA_SANITIZE_FLAGS} ${MLDSA_HARDENING_LINK_FLAGS})
# V4-27 (CLAIMS D10): browser_e2e's look at a browser profile for the identity
# key in the clear. It opens an envelope read back from IndexedDB, with the
# test's passphrase, and scans the profile; it prints positions, never bytes.
add_executable(envelope_key_scan envelope_key_scan.c)
target_link_libraries(envelope_key_scan PRIVATE mldsa_client)
target_compile_options(envelope_key_scan PRIVATE ${MLDSA_HARDENING_FLAGS} ${MLDSA_SANITIZE_FLAGS})
target_compile_definitions(envelope_key_scan PRIVATE ${MLDSA_HARDENING_DEFS})
target_link_options(envelope_key_scan PRIVATE ${MLDSA_SANITIZE_FLAGS} ${MLDSA_HARDENING_LINK_FLAGS})
if(MLDSA_NODE)
  # Spec 14's "no cryptography in JavaScript", as a check on web/client/ and,
  # since V4-207 (F283), web/pages/: the pages are JavaScript the browser runs
  # with the same origin and the same module, and were never looked at.
  add_test(NAME web_no_crypto COMMAND ${MLDSA_NODE} ${CMAKE_CURRENT_SOURCE_DIR}/web_no_crypto.mjs
                                      ${PROJECT_SOURCE_DIR}/web/client ${PROJECT_SOURCE_DIR}/web/pages)
  # V4-293 (F491 to F495): the pages themselves, under node, in a fake DOM,
  # with the site played by the test -- what each page says and does with
  # what it is answered. Needs node only: the module and IndexedDB are stubs.
  add_test(NAME web_pages COMMAND ${MLDSA_NODE} ${CMAKE_CURRENT_SOURCE_DIR}/web_pages.mjs ${PROJECT_SOURCE_DIR})
  set_tests_properties(web_pages PROPERTIES TIMEOUT 120)
endif()
set(MLDSA_WASM_DIR "" CACHE PATH "An Emscripten build tree (web/mldsa_client.mjs) for the wasm interop test")
if(MLDSA_WASM_DIR)
  get_property(MLDSA_TESTS_BEFORE_WASM DIRECTORY PROPERTY TESTS)
  if(NOT MLDSA_NODE)
    message(FATAL_ERROR "MLDSA_WASM_DIR is set but node was not found: the wasm interop test needs it")
  endif()
  add_test(NAME wasm_interop
    COMMAND ${MLDSA_NODE} ${CMAKE_CURRENT_SOURCE_DIR}/wasm_interop.mjs
            $<TARGET_FILE:authd_wasm_fixture> ${MLDSA_WASM_DIR}/web/mldsa_client.mjs
            ${PROJECT_SOURCE_DIR}/web/client/authd-client.mjs)
  set_tests_properties(wasm_interop PROPERTIES TIMEOUT 180)
  # V4-13c: the browser's login/rotation flows, against the real daemon.
  add_test(NAME web_flows
    COMMAND ${MLDSA_NODE} ${CMAKE_CURRENT_SOURCE_DIR}/web_flows.mjs
            $<TARGET_FILE:authd_wasm_fixture> ${MLDSA_WASM_DIR}/web/mldsa_client.mjs
            ${PROJECT_SOURCE_DIR}/web/client)
  set_tests_properties(web_flows PROPERTIES TIMEOUT 600)   # V4-378 (F878): 53 s in CI; 240 was under five times that
  # V4-58 (audit F131, F132): the reference site's session table -- a new id at
  # login, signup and recovery; __Host-sid behind TLS; a bounded table -- run
  # as the attacker would, against the real daemon and the real wasm client.
  add_test(NAME site_sessions
    COMMAND ${MLDSA_NODE} ${CMAKE_CURRENT_SOURCE_DIR}/site_sessions.mjs
            $<TARGET_FILE:authd_wasm_fixture> ${MLDSA_WASM_DIR}/web/mldsa_client.mjs
            ${PROJECT_SOURCE_DIR})
  set_tests_properties(site_sessions PROPERTIES TIMEOUT 180)

  # V4-13c: the pages, the reference site and the module in a REAL browser
  # (headless Chromium over the DevTools protocol, tests/browser/cdp.mjs).
  # Only where a Chromium-family browser exists -- MLDSA_BROWSER, or found
  # here; CI pins Chrome for Testing and names it. A tree without one does not
  # have the test, rather than a test that silently skips.
  find_program(MLDSA_BROWSER NAMES google-chrome google-chrome-stable chromium chromium-browser
               PATHS "/Applications/Google Chrome.app/Contents/MacOS"
                     "/Applications/Microsoft Edge.app/Contents/MacOS"
                     "/Applications/Chromium.app/Contents/MacOS"
               NAMES_PER_DIR)
  if(NOT MLDSA_BROWSER)
    find_program(MLDSA_BROWSER NAMES "Google Chrome" "Microsoft Edge" Chromium
                 PATHS "/Applications/Google Chrome.app/Contents/MacOS"
                       "/Applications/Microsoft Edge.app/Contents/MacOS"
                       "/Applications/Chromium.app/Contents/MacOS" NO_DEFAULT_PATH)
  endif()
  if(MLDSA_BROWSER)
    add_test(NAME browser_e2e
      COMMAND ${MLDSA_NODE} ${CMAKE_CURRENT_SOURCE_DIR}/browser_e2e.mjs
              $<TARGET_FILE:authd_wasm_fixture> ${MLDSA_WASM_DIR}/web "${MLDSA_BROWSER}"
      WORKING_DIRECTORY ${PROJECT_SOURCE_DIR})
    # MLDSA_KEY_SCAN: the profile scan's helper (V4-27). browser_e2e fails,
    # rather than skips, without it.
    # 1200 s since V4-262: the at-rest scan runs envelope_key_scan once per key
    # over the whole browser profile, and in a UBSan tree that took the test
    # to 600 s by itself (an 18 MB Edge profile, about 40 s a scan). The limit
    # was being met by the scanner's speed, not by anything hanging.
    set_tests_properties(browser_e2e PROPERTIES TIMEOUT 1200
                         ENVIRONMENT "MLDSA_KEY_SCAN=$<TARGET_FILE:envelope_key_scan>")
    # V4-26 (F119): tools/phone_timing.mjs and web/pages/timing.html, the real
    # tool driven through a secure and a non-secure origin; every row must say
    # which it was.
    add_test(NAME phone_timing_tool
      COMMAND ${MLDSA_NODE} ${CMAKE_CURRENT_SOURCE_DIR}/phone_timing_tool.mjs
              $<TARGET_FILE:authd_wasm_fixture> ${MLDSA_WASM_DIR}/web "${MLDSA_BROWSER}"
      WORKING_DIRECTORY ${PROJECT_SOURCE_DIR})
    set_tests_properties(phone_timing_tool PROPERTIES TIMEOUT 300)
  endif()
  # Every test this block registered carries the label `needs-wasm`, and CI
  # runs the label rather than a list of names (V4-127, F210): site_sessions
  # was added here in V4-58 and to no list, so CI never ran it.
  get_property(MLDSA_TESTS_AFTER_WASM DIRECTORY PROPERTY TESTS)
  list(REMOVE_ITEM MLDSA_TESTS_AFTER_WASM ${MLDSA_TESTS_BEFORE_WASM})
  set_tests_properties(${MLDSA_TESTS_AFTER_WASM} PROPERTIES LABELS needs-wasm)
endif()

# Milestone A, automated: the shipped daemon and both CLIs as real processes.
# The node arguments are optional -- the script prints a named SKIP line for
# the EXCHANGE/VERIFY leg when node is absent, rather than failing or (worse)
# passing quietly.
add_test(NAME authd_e2e
  COMMAND sh ${CMAKE_CURRENT_SOURCE_DIR}/authd_e2e.sh
          $<TARGET_FILE:authd_admin_bin> $<TARGET_FILE:authd_client_bin>
          $<TARGET_FILE:mldsa_authd_bin> "${MLDSA_NODE}"
          ${CMAKE_CURRENT_SOURCE_DIR}/e2e_site.mjs
          ${CMAKE_CURRENT_SOURCE_DIR}/e2e_recovery.mjs
)
# V4-378 (F878): the limit is there to end a run that has HUNG, and it was
# 600 s for a test that takes 205 to 250 s on Linux runners and 335 to 360 s
# on macOS ones: under twice its time there. On 11 December 2026 a runner
# three times slower than usual reached it with every check so far passing,
# and one nightly campaign failed in its preflight on an unchanged commit.
# 1800 s is five times the longest clean run seen.
set_tests_properties(authd_e2e PROPERTIES TIMEOUT 1800 SKIP_RETURN_CODE 77)

# Step 6 exit criterion, automated: the real executables as two processes.
add_test(NAME demo_e2e
  COMMAND sh ${CMAKE_CURRENT_SOURCE_DIR}/demo_e2e.sh $<TARGET_FILE:auth_server> $<TARGET_FILE:auth_client>
)

# Zero-allocation Gate 2: portable structural scan of session.c, with
# built-in negative controls (see the script header).
add_test(NAME session_no_alloc_scan
  COMMAND ${CMAKE_COMMAND}
    -DSESSION_C=${PROJECT_SOURCE_DIR}/src/protocol/session.c
    -P ${CMAKE_CURRENT_SOURCE_DIR}/check_session_no_alloc.cmake
)

# V4-229 (audit F315, F316): which dependency bytes reach the linker. Where
# libsodium is built and installed -- a pure function of the build path,
# TMPDIR and HOME, asked about hosts this one is not: the runbook's Linux
# build with no TMPDIR must keep it inside the tree -- and the liboqs pin
# check against a stand-in repository, clean, at another commit, and edited.
add_test(NAME dependency_gates
         COMMAND /bin/sh ${CMAKE_CURRENT_SOURCE_DIR}/dependency_gates.sh ${PROJECT_SOURCE_DIR} ${CMAKE_COMMAND})
set_tests_properties(dependency_gates PROPERTIES FAIL_REGULAR_EXPRESSION "FAIL: ")

# V4-41 (audit F107, F116, F120): the test counts README.md, REPRODUCE.md and
# the review packet state, checked in the tree they describe. Each optional
# test's condition is passed as 0 or 1, exactly as it is registered above.
set(_c_node 0)
set(_c_py 0)
set(_c_nmfile 0)
set(_c_wasm 0)
set(_c_browser 0)
set(_c_fuzz 0)
if(MLDSA_NODE)
  set(_c_node 1)
endif()
if(MLDSA_PYTHON3)
  set(_c_py 1)
endif()
if(MLDSA_NM AND MLDSA_FILE AND MLDSA_EXPECT_BACKEND)
  set(_c_nmfile 1)
endif()
if(MLDSA_WASM_DIR)
  set(_c_wasm 1)
  if(MLDSA_BROWSER)
    set(_c_browser 1)
  endif()
endif()
if(MLDSA_FUZZ)
  set(_c_fuzz 1)
endif()
add_test(NAME doc_test_counts
         COMMAND /bin/sh ${CMAKE_CURRENT_SOURCE_DIR}/doc_test_counts.sh ${PROJECT_SOURCE_DIR}
                 ${CMAKE_CTEST_COMMAND} ${PROJECT_BINARY_DIR}
                 ${_c_node} ${_c_py} ${_c_nmfile} ${_c_wasm} ${_c_browser} ${_c_fuzz})

# Step 7 fuzz targets (portable replay driver + libFuzzer binaries)
add_subdirectory(fuzz)
