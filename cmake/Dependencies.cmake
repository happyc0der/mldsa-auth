# Pinned third-party dependencies.
#
# Per spec Section 3: "Pin exact dependency versions in the build config;
# do not float on main/latest branches." Both libraries are fetched from
# their upstream sources rather than resolved via find_package() against
# whatever happens to be installed on the host, so a clean checkout on any
# machine builds identical bits. Both pins are exact, and neither relies on
# a mutable ref: liboqs is verified against a commit SHA (below), libsodium
# against the SHA-256 of its release tarball.

include(FetchContent)

# V4-379: DOWNLOAD_EXTRACT_TIMESTAMP is a keyword of CMake 3.24. Under
# 3.20 to 3.23 -- inside the minimum this project declares -- ExternalProject
# read it as part of URL_HASH and the configure stopped. Before 3.24 an
# extracted file always keeps the archive's timestamp, which is what TRUE asks
# for, so leaving the keyword out there changes nothing.
set(_mldsa_extract_timestamp "")
if(NOT CMAKE_VERSION VERSION_LESS 3.24)
  set(_mldsa_extract_timestamp DOWNLOAD_EXTRACT_TIMESTAMP TRUE)
endif()

# --- liboqs 0.17.0 ----------------------------------------------------------
# GIT_TAG confirmed literal (no "v" prefix) against the upstream release page:
# https://github.com/open-quantum-safe/liboqs/releases/tag/0.17.0
#
# THE PIN IS THE COMMIT; THE TAG IS ONLY THE FETCH HINT (V2-2).
# A git tag is mutable, so fetching "0.17.0" is not by itself a pin. The
# commit below is what this project is pinned to, and it is ENFORCED twice
# by cmake/VerifyLiboqsCommit.cmake (see that file for the full rationale):
#   1. as the PATCH_COMMAND, at population time, BEFORE liboqs's own
#      CMakeLists is processed;
#   2. again at configure time below, so a hand-edited _deps/liboqs-src is
#      also caught.
# Either check fails the configure with a FATAL_ERROR naming both hashes.
#
# The tag is kept as the fetch mechanism because CMake forbids a shallow
# clone of a bare commit: "If GIT_SHALLOW is enabled then GIT_TAG works only
# with branch names and tags. A commit hash is not allowed."
# (ExternalProject.cmake). Setting GIT_TAG to the SHA would force a
# full-history clone -- well above the ~160 MB shallow .git -- in every
# build directory, for no gain the verification below does not already give.
set(MLDSA_LIBOQS_COMMIT "53cad902c0e2b9104de2497c0cf2c86d1f6a2b83")  # "0.17.0 release", 2026-12-09

# OQS_MINIMAL_BUILD scopes the build to exactly one signature algorithm and
# one KEM (spec-v2 Section 3): ML-DSA-65 for identity, ML-KEM-768 for the
# hybrid key exchange. Everything else in liboqs stays out of the archive,
# keeping the algorithm surface -- and thus attack surface -- to what v2 uses.
set(OQS_MINIMAL_BUILD "SIG_ml_dsa_65;KEM_ml_kem_768" CACHE STRING "" FORCE)
set(OQS_USE_OPENSSL OFF CACHE BOOL "" FORCE)
set(OQS_BUILD_ONLY_LIB ON CACHE BOOL "" FORCE)
# V4-379: a plain variable, not a forced cache entry. The cache is the whole
# build's: forced there, this line also decided what add_library() means in a
# project that had added this one. As a variable it reaches liboqs (whose
# option() leaves a variable that is already set alone, policy CMP0077) and
# nothing above this directory.
set(BUILD_SHARED_LIBS OFF)

# Security Req 4.10 / spec-v2 Section 3: the algorithm backend is chosen at
# COMPILE time, not by a CPU-feature branch on every sign/verify/encaps call.
#
# OQS_DIST_BUILD=ON (liboqs's default) compiles every backend and dispatches
# at run time via OQS_CPU_has_extension(). OFF makes the choice a #if in
# liboqs's own sig_ml_dsa_65.c / kem_ml_kem_768.c, so nothing references the
# portable-C entry points and the linker never pulls them into a binary.
# (liboqs still COMPILES the reference objects into the static archive
# unconditionally; "one backend" is a property of what gets linked, which is
# what the V2-2 verification measures.)
#
# MLDSA_OQS_OPT_TARGET (top-level CMakeLists) selects the target: "auto"
# tunes for the building machine's CPU and is NOT portable; "generic" is the
# portable baseline and is what distributable binaries must use.
set(OQS_DIST_BUILD OFF CACHE BOOL "" FORCE)
set(OQS_OPT_TARGET "${MLDSA_OQS_OPT_TARGET}" CACHE STRING "" FORCE)

# --- offline builds (V4-11, audit finding F12) ----------------------------
# MLDSA_DEPS_CACHE names a directory holding the three dependencies, populated
# once on a networked machine by deploy/fetch-deps.sh. It exists so a VPS can
# be built on without trusting the network at deploy time, and so a rebuild is
# reproducible from something you kept rather than from something a server
# still serves.
#
# EVERY PIN STAYS ENFORCED, and the shape of each source is chosen for that:
#
#   liboqs     a local CLONE used as GIT_REPOSITORY, not
#              FETCHCONTENT_SOURCE_DIR_LIBOQS. The override is the obvious
#              route and it is the wrong one: CMake's design makes it bypass
#              the population-time PATCH_COMMAND, so the commit would be
#              verified once instead of twice. V2-10's retrospective already
#              had to record that asymmetry; cloning from a local path keeps
#              both checks, because FetchContent clones from a path exactly as
#              it clones from a URL.
#   libsodium  the tarball, with URL pointed at the file. ExternalProject
#              checks URL_HASH for a local file exactly as for a remote one.
#   sqlite     the zip, likewise.
#
# So an offline build is not a weaker build -- which is the whole point, and
# the reason deploy/fetch-deps.sh verifies each artefact as it writes it and
# tests/offline_build.sh proves, in a container with the network switched off,
# that each way the cache could be wrong is refused: unreadable, one byte
# changed, or moved off the pinned commit.
set(MLDSA_DEPS_CACHE "" CACHE PATH
    "Directory of pre-fetched dependencies for an offline build (see deploy/fetch-deps.sh)")
# V4-85: or the MLDSA_DEPS_CACHE environment variable, which is how CI hands
# every configure in a job the cache it restored (.github/actions/deps)
# without each cmake line naming it. The cache is checked against the same
# pins either way, so it is never trusted more than a fresh fetch.
if(NOT MLDSA_DEPS_CACHE AND DEFINED ENV{MLDSA_DEPS_CACHE})
  set(MLDSA_DEPS_CACHE "$ENV{MLDSA_DEPS_CACHE}")
endif()

# A cache that is named must hold what it is named for (V4-232, F323). Each
# artefact below used to be taken from the cache if it was there and from
# the network if it was not, without a word: a mistyped path, or a cache
# with one file missing, gave a build that was not the offline build it was
# asked to be. The pins held either way; "no network" did not.
function(mldsa_cache_must_hold name)
  if(MLDSA_DEPS_CACHE AND NOT EXISTS "${MLDSA_DEPS_CACHE}/${name}")
    message(FATAL_ERROR
      "The dependency cache that was named does not hold everything it is named for.\n"
      "  cache:   ${MLDSA_DEPS_CACHE}\n"
      "  missing: ${name}\n"
      "A named cache is the only source: nothing is fetched from the network in its place. "
      "Fill it with deploy/fetch-deps.sh, or configure without MLDSA_DEPS_CACHE to download.")
  endif()
endfunction()

set(_mldsa_oqs_repo "https://github.com/open-quantum-safe/liboqs.git")
mldsa_cache_must_hold("liboqs.git")
if(MLDSA_DEPS_CACHE AND EXISTS "${MLDSA_DEPS_CACHE}/liboqs.git")
  set(_mldsa_oqs_repo "${MLDSA_DEPS_CACHE}/liboqs.git")
  message(STATUS "liboqs from the offline cache: ${_mldsa_oqs_repo}")

  # Prove the cached clone is usable BEFORE FetchContent tries it. Found by
  # the V4-11 container proof: a cache populated by one user and built by
  # another trips git's safe.directory rule, and the failure surfaces three
  # layers down as "Failed to clone repository" inside a generated
  # subbuild script -- with the actual cause (`detected dubious ownership`)
  # buried in a log nobody reads. Reading the pinned commit out of the cache
  # here is one command, and it answers both questions at once: whether git
  # will talk to this directory at all, and whether it holds the commit this
  # build is pinned to.
  #
  # This does not REPLACE either pin check. Both still run: the PATCH_COMMAND
  # at population time and the re-check after FetchContent_MakeAvailable
  # below, each against the populated tree rather than against the cache. An
  # offline build is checked three times, an online one twice.
  find_package(Git QUIET REQUIRED)
  execute_process(
    COMMAND "${GIT_EXECUTABLE}" -C "${_mldsa_oqs_repo}" rev-parse HEAD
    OUTPUT_VARIABLE _mldsa_cache_head
    ERROR_VARIABLE _mldsa_cache_err
    RESULT_VARIABLE _mldsa_cache_rc
    OUTPUT_STRIP_TRAILING_WHITESPACE)
  if(NOT _mldsa_cache_rc EQUAL 0)
    string(STRIP "${_mldsa_cache_err}" _mldsa_cache_err)
    if(_mldsa_cache_err MATCHES "dubious ownership")
      message(FATAL_ERROR
        "the cached liboqs clone at ${_mldsa_oqs_repo} is not owned by the "
        "user running this build, so git refuses to read it:\n"
        "  ${_mldsa_cache_err}\n"
        "Fix the ownership rather than the exception -- the cache is a build "
        "input and should belong to whoever builds:\n"
        "  chown -R \"$(id -un)\" ${MLDSA_DEPS_CACHE}\n"
        "(see deploy/RUNBOOK.md, offline build)")
    endif()
    message(FATAL_ERROR
      "the cached liboqs clone at ${_mldsa_oqs_repo} is unusable:\n"
      "  ${_mldsa_cache_err}\n"
      "Re-populate it with deploy/fetch-deps.sh on a networked machine.")
  endif()
  if(NOT _mldsa_cache_head STREQUAL MLDSA_LIBOQS_COMMIT)
    message(FATAL_ERROR
      "the cached liboqs clone is at ${_mldsa_cache_head}, pinned commit is "
      "${MLDSA_LIBOQS_COMMIT}: refusing to build from an unverified cache. "
      "Re-populate it with deploy/fetch-deps.sh.")
  endif()
  message(STATUS "liboqs cache holds the pinned commit: ${_mldsa_cache_head}")
endif()

# V4-290, F482: the canary and FORTIFY for vendored code too. Defined above
# the isolation branch so sqlite3 uses the same variables either way.
set(MLDSA_VENDOR_HARDENING_FLAGS "")
set(MLDSA_VENDOR_HARDENING_DEFS "")
if(NOT EMSCRIPTEN)
  set(MLDSA_VENDOR_HARDENING_FLAGS -fstack-protector-strong)
  set(MLDSA_VENDOR_HARDENING_DEFS ${MLDSA_HARDENING_DEFS})
endif()

# V4-401 (F893 (b)): when embedded as a subproject without tests, build liboqs
# out-of-band via ExternalProject so its internal CMake targets (common,
# internal, uninstall, ...) and install() rules do not pollute the consumer's
# build. Top-level and test builds keep FetchContent verbatim.
if(NOT MLDSA_IS_TOP_LEVEL AND NOT MLDSA_BUILD_TESTS)
  set(_mldsa_isolate_default ON)
else()
  set(_mldsa_isolate_default OFF)
endif()
option(MLDSA_ISOLATE_LIBOQS "Build liboqs via ExternalProject when embedded as a subproject" ${_mldsa_isolate_default})

if(MLDSA_ISOLATE_LIBOQS AND MLDSA_BUILD_TESTS)
  message(FATAL_ERROR "MLDSA_ISOLATE_LIBOQS=ON cannot be combined with MLDSA_BUILD_TESTS=ON: "
                      "test_vectors requires the FetchContent oqs-internal target")
endif()

if(MLDSA_ISOLATE_LIBOQS)
  include(ExternalProject)
  set(MLDSA_LIBOQS_PREFIX "${PROJECT_BINARY_DIR}/_deps/mldsa_liboqs_install")
  set(MLDSA_LIBOQS_LIBRARY "${MLDSA_LIBOQS_PREFIX}/lib/liboqs.a")
  set(MLDSA_LIBOQS_INCLUDE_DIR "${MLDSA_LIBOQS_PREFIX}/include")
  set(_mldsa_oqs_ep_prefix "${PROJECT_BINARY_DIR}/_deps/mldsa_liboqs_ep")
  set(_mldsa_oqs_ep_src "${_mldsa_oqs_ep_prefix}/src/mldsa_liboqs_ext")
  set(_mldsa_oqs_cflags "")
  if(NOT EMSCRIPTEN)
    set(_mldsa_oqs_cflags "-fstack-protector-strong")
    foreach(_d IN LISTS MLDSA_VENDOR_HARDENING_DEFS)
      string(APPEND _mldsa_oqs_cflags " -D${_d}")
    endforeach()
  endif()
  set(_mldsa_oqs_cmake_args
    -DOQS_MINIMAL_BUILD=SIG_ml_dsa_65|KEM_ml_kem_768
    -DOQS_USE_OPENSSL=OFF
    -DOQS_BUILD_ONLY_LIB=ON
    -DBUILD_SHARED_LIBS=OFF
    -DOQS_DIST_BUILD=OFF
    -DOQS_OPT_TARGET=${MLDSA_OQS_OPT_TARGET}
    -DCMAKE_BUILD_TYPE=${CMAKE_BUILD_TYPE}
    -DCMAKE_C_COMPILER=${CMAKE_C_COMPILER}
    -DCMAKE_POSITION_INDEPENDENT_CODE=ON
    -DCMAKE_INSTALL_PREFIX=${MLDSA_LIBOQS_PREFIX}
    -DCMAKE_INSTALL_LIBDIR=lib
  )
  if(_mldsa_oqs_cflags)
    list(APPEND _mldsa_oqs_cmake_args "-DCMAKE_C_FLAGS=${_mldsa_oqs_cflags}")
  endif()
  ExternalProject_Add(
    mldsa_liboqs_ext
    GIT_REPOSITORY    ${_mldsa_oqs_repo}
    GIT_TAG           0.17.0
    GIT_SHALLOW       TRUE
    PREFIX            "${_mldsa_oqs_ep_prefix}"
    LIST_SEPARATOR    |
    PATCH_COMMAND     ${CMAKE_COMMAND}
                        -DSOURCE_DIR=<SOURCE_DIR>
                        -DEXPECTED_SHA=${MLDSA_LIBOQS_COMMIT}
                        -P ${CMAKE_CURRENT_LIST_DIR}/VerifyLiboqsCommit.cmake
    UPDATE_COMMAND    ""
    CMAKE_ARGS        ${_mldsa_oqs_cmake_args}
    BUILD_BYPRODUCTS  ${MLDSA_LIBOQS_LIBRARY}
  )
  # Check 2 parity with FetchContent: re-verify an existing checkout on configure.
  if(EXISTS "${_mldsa_oqs_ep_src}/.git")
    set(SOURCE_DIR "${_mldsa_oqs_ep_src}")
    set(EXPECTED_SHA "${MLDSA_LIBOQS_COMMIT}")
    include(${CMAKE_CURRENT_LIST_DIR}/VerifyLiboqsCommit.cmake)
    unset(SOURCE_DIR)
    unset(EXPECTED_SHA)
  endif()
  file(MAKE_DIRECTORY "${MLDSA_LIBOQS_INCLUDE_DIR}")
  add_library(mldsa_oqs STATIC IMPORTED GLOBAL)
  set_target_properties(mldsa_oqs PROPERTIES
    IMPORTED_LOCATION ${MLDSA_LIBOQS_LIBRARY}
    INTERFACE_INCLUDE_DIRECTORIES ${MLDSA_LIBOQS_INCLUDE_DIR}
  )
  add_dependencies(mldsa_oqs mldsa_liboqs_ext)
  set(MLDSA_OQS_TARGET mldsa_oqs)
else()
  FetchContent_Declare(
    liboqs
    GIT_REPOSITORY ${_mldsa_oqs_repo}
    GIT_TAG        0.17.0
    GIT_SHALLOW    TRUE
    PATCH_COMMAND  ${CMAKE_COMMAND}
                     -DSOURCE_DIR=<SOURCE_DIR>
                     -DEXPECTED_SHA=${MLDSA_LIBOQS_COMMIT}
                     -P ${CMAKE_CURRENT_LIST_DIR}/VerifyLiboqsCommit.cmake
  )
  FetchContent_MakeAvailable(liboqs)
  # Provides the `oqs` static library target.
  set(MLDSA_OQS_TARGET oqs)

  # liboqs adds neither canary nor FORTIFY; apply both (not -Werror) to every
  # library target under liboqs's source tree, except in the wasm build.
  function(mldsa_harden_vendor_dir dir)
    get_property(_targets DIRECTORY "${dir}" PROPERTY BUILDSYSTEM_TARGETS)
    foreach(_t IN LISTS _targets)
      get_target_property(_type ${_t} TYPE)
      if(_type MATCHES "^(OBJECT|STATIC|SHARED|MODULE)_LIBRARY$")
        target_compile_options(${_t} PRIVATE ${MLDSA_VENDOR_HARDENING_FLAGS})
        target_compile_definitions(${_t} PRIVATE ${MLDSA_VENDOR_HARDENING_DEFS})
      endif()
    endforeach()
    get_property(_subs DIRECTORY "${dir}" PROPERTY SUBDIRECTORIES)
    foreach(_s IN LISTS _subs)
      mldsa_harden_vendor_dir("${_s}")
    endforeach()
  endfunction()
  mldsa_harden_vendor_dir("${liboqs_SOURCE_DIR}")

  # Check 2: re-verify on EVERY configure, not only on population. The
  # PATCH_COMMAND runs once, when the source is first fetched; this catches a
  # tree that was modified, re-checked-out or swapped afterwards. The script
  # reads SOURCE_DIR/EXPECTED_SHA from the calling scope, so they are set and
  # then unset around the include to avoid leaking two very generic names.
  set(SOURCE_DIR "${liboqs_SOURCE_DIR}")
  set(EXPECTED_SHA "${MLDSA_LIBOQS_COMMIT}")
  include(${CMAKE_CURRENT_LIST_DIR}/VerifyLiboqsCommit.cmake)
  unset(SOURCE_DIR)
  unset(EXPECTED_SHA)
endif()

# --- libsodium 1.0.22 --------------------------------------------------------
# libsodium's maintained build path is Autotools, not CMake, so it is built
# out-of-band via ExternalProject_Add wrapping `./configure && make` and
# imported as a static library, rather than attempting a CMake port.
#
# Fetched from the maintainer's release *distribution tarball* (not a raw
# git/GitHub source archive) because that tarball ships a pre-generated
# `configure` script, avoiding an autoreconf/automake/libtool dependency on
# the build host entirely. URL_HASH pins the exact artifact bit-for-bit
# (byte-exact, stronger than a commit pin alone), on top of the version
# pin, per Section 3.
#
# Resolved commit for audit purposes: the `1.0.22-RELEASE` tag is a
# PGP-signed annotated tag (tag object bc5892beb87c388e123baa7c8f4862f30d9206a7)
# pointing to commit:
#   77e1ce5d6dee871c49ef211222ba18ef0c486bda
# (resolved via the GitHub API against jedisct1/libsodium, since this
# dependency is fetched as a tarball, not a git clone, so no local .git
# metadata exists to read the commit from directly). The URL_HASH above
# is the actual pin this build enforces; this comment is traceability
# for that tarball back to source history.
include(ExternalProject)

# libsodium is built via Autotools/libtool, which has a real, unpatchable bug
# handling paths that contain spaces: both its `configure` prelude check and
# `libtool --mode=install`'s own argument quoting break if any path involved
# — source dir, build dir, or --prefix — contains whitespace.
#
# So libsodium's source, build and install directories are chosen by
# cmake/SodiumDirs.cmake: inside this build tree when its path has no
# whitespace, and otherwise under TMPDIR, or the user's own cache when
# TMPDIR is not set. Never /tmp by default (V4-229, F315); the rule and its
# reason are in that file, and tests/check_sodium_dirs.cmake holds it.
# (Only libsodium needs this: liboqs's build is pure CMake.)
include(${CMAKE_CURRENT_LIST_DIR}/SodiumDirs.cmake)
get_filename_component(_mldsa_build_abs "${PROJECT_BINARY_DIR}" ABSOLUTE)
set(_mldsa_env_tmp "")
if(DEFINED ENV{TMPDIR})
  set(_mldsa_env_tmp "$ENV{TMPDIR}")
endif()
set(_mldsa_env_home "")
if(DEFINED ENV{HOME})
  set(_mldsa_env_home "$ENV{HOME}")
endif()
mldsa_sodium_dirs("${_mldsa_build_abs}" "${_mldsa_env_tmp}" "${_mldsa_env_home}"
                  LIBSODIUM_BUILD_DIR LIBSODIUM_PREFIX _mldsa_sodium_err)
if(NOT _mldsa_sodium_err STREQUAL "")
  message(FATAL_ERROR "${_mldsa_sodium_err}")
endif()
message(STATUS "libsodium is built and installed under: ${LIBSODIUM_PREFIX}")
set(LIBSODIUM_INCLUDE_DIR ${LIBSODIUM_PREFIX}/include)
set(LIBSODIUM_LIBRARY ${LIBSODIUM_PREFIX}/lib/libsodium.a)

# Two places, tried in order (V4-85): GitHub's release, then the project's
# own mirror, which serves the identical file. URL_HASH below decides what is
# accepted, so a second source adds availability and no trust -- on
# 2026-11-08 GitHub's release CDN answered 503 and 504 for hours.
set(_mldsa_sodium_url
    "https://github.com/jedisct1/libsodium/releases/download/1.0.22-RELEASE/libsodium-1.0.22.tar.gz"
    "https://download.libsodium.org/libsodium/releases/libsodium-1.0.22.tar.gz")
mldsa_cache_must_hold("libsodium-1.0.22.tar.gz")
if(MLDSA_DEPS_CACHE AND EXISTS "${MLDSA_DEPS_CACHE}/libsodium-1.0.22.tar.gz")
  set(_mldsa_sodium_url "${MLDSA_DEPS_CACHE}/libsodium-1.0.22.tar.gz")
  message(STATUS "libsodium from the offline cache: ${_mldsa_sodium_url}")
endif()

# Native: ./configure && make. WebAssembly (V4-13b): the SAME tarball, the
# same hash, through Emscripten's wrappers, with the three options libsodium's
# own dist-build/emscripten.sh passes -- no stack protector (wasm has no
# guard-page canary support in libsodium's build), no assembly, no pthreads.
# libsodium detects Emscripten itself and draws randomness from the host's
# crypto.getRandomValues, which is the only generator a browser offers.
if(EMSCRIPTEN)
  set(_mldsa_sodium_configure emconfigure <SOURCE_DIR>/configure
      --prefix=${LIBSODIUM_PREFIX} --disable-shared --enable-static
      --disable-ssp --disable-asm --without-pthreads)
  set(_mldsa_sodium_make emmake make)
else()
  # V4-379: (1) CC is the compiler this build was configured with. Without it
  # `configure` chose its own -- gcc where there is one -- so a tree
  # configured for clang, or for a compiler in another directory, linked a
  # libsodium made by a different one. (2) --with-pic: position-independent
  # objects in the static archive, so that the library can be linked into a
  # shared object (a Python extension, a plugin) as well as into a program.
  # libsodium's default for a static archive is -fPIE, which a shared object
  # cannot take.
  set(_mldsa_sodium_configure <SOURCE_DIR>/configure
      --prefix=${LIBSODIUM_PREFIX} --disable-shared --enable-static --with-pic
      CC=${CMAKE_C_COMPILER})
  set(_mldsa_sodium_make make)
endif()
# V4-302, F520: the caller's job limit. `make -j` with no number was
# unbounded -- 34 compilers at once from `cmake --build -j2` -- and on a small
# host that is an out-of-memory risk. Under a Makefile generator $(MAKE)
# joins the caller's jobserver; otherwise a fixed, modest number.
if(CMAKE_GENERATOR MATCHES "Makefiles")
  set(_mldsa_sodium_jobs "")
  if(EMSCRIPTEN)
    set(_mldsa_sodium_make emmake $(MAKE))
  else()
    set(_mldsa_sodium_make $(MAKE))
  endif()
else()
  set(_mldsa_sodium_jobs -j4)
endif()

ExternalProject_Add(
  libsodium_ext
  URL               ${_mldsa_sodium_url}
  URL_HASH          SHA256=adbdd8f16149e81ac6078a03aca6fc03b592b89ef7b5ed83841c086191be3349
  ${_mldsa_extract_timestamp}
  SOURCE_DIR        ${LIBSODIUM_BUILD_DIR}
  UPDATE_COMMAND    ""
  PATCH_COMMAND     ${CMAKE_COMMAND} -DSOURCE_DIR=<SOURCE_DIR> -P ${CMAKE_CURRENT_LIST_DIR}/PatchLibsodiumArgon2.cmake
  CONFIGURE_COMMAND ${_mldsa_sodium_configure}
  BUILD_COMMAND     ${_mldsa_sodium_make} ${_mldsa_sodium_jobs}
  INSTALL_COMMAND   ${_mldsa_sodium_make} install
  BUILD_IN_SOURCE   TRUE
  BUILD_BYPRODUCTS  ${LIBSODIUM_LIBRARY}
)

file(MAKE_DIRECTORY ${LIBSODIUM_INCLUDE_DIR})

add_library(sodium STATIC IMPORTED GLOBAL)
set_target_properties(sodium PROPERTIES
  IMPORTED_LOCATION ${LIBSODIUM_LIBRARY}
  INTERFACE_INCLUDE_DIRECTORIES ${LIBSODIUM_INCLUDE_DIR}
)
add_dependencies(sodium libsodium_ext)

if(EMSCRIPTEN)
  # The store is the daemon's; a browser build has no use for sqlite.
  return()
endif()
if(NOT MLDSA_BUILD_APPS)
  # V4-379: nor has a program that links the protocol library alone.
  return()
endif()

# --- SQLite 3.53.4 (amalgamation) --------------------------------------------
# The daemon's store (V4-7). Pinned like the other dependencies: the exact
# amalgamation artifact is verified bit-for-bit by its published SHA3-256
# (sqlite.org's PRODUCT line: 2026/sqlite-amalgamation-3530400.zip, 2946650 B).
# URL_HASH runs the check at population time, before any of the source is used,
# so a substituted archive never reaches the compiler. The amalgamation is a
# single C file with no build system of its own -- no Autotools, so the
# path-with-spaces libtool bug that forces libsodium out to $TMPDIR does not
# apply here; it builds straight in the build tree as pure CMake.
set(MLDSA_SQLITE_SHA3 628a44cfe82c66aed1ccbbe85a562d2e33ebe64b3288981ed76285612227934e)
set(_mldsa_sqlite_url "https://sqlite.org/2026/sqlite-amalgamation-3530400.zip")
mldsa_cache_must_hold("sqlite-amalgamation-3530400.zip")
if(MLDSA_DEPS_CACHE AND EXISTS "${MLDSA_DEPS_CACHE}/sqlite-amalgamation-3530400.zip")
  set(_mldsa_sqlite_url "${MLDSA_DEPS_CACHE}/sqlite-amalgamation-3530400.zip")
  message(STATUS "sqlite from the offline cache: ${_mldsa_sqlite_url}")
endif()

FetchContent_Declare(
  sqlite3_amalg
  URL      ${_mldsa_sqlite_url}
  URL_HASH SHA3_256=${MLDSA_SQLITE_SHA3}
  ${_mldsa_extract_timestamp}
)
FetchContent_MakeAvailable(sqlite3_amalg)

# The zip carries a single top-level directory; find sqlite3.c/.h beneath the
# populated source dir rather than hardcoding the versioned folder name, so a
# future version bump touches only the URL and the hash above.
file(GLOB_RECURSE _mldsa_sqlite_c   "${sqlite3_amalg_SOURCE_DIR}/*/sqlite3.c" "${sqlite3_amalg_SOURCE_DIR}/sqlite3.c")
file(GLOB_RECURSE _mldsa_sqlite_hdr "${sqlite3_amalg_SOURCE_DIR}/*/sqlite3.h" "${sqlite3_amalg_SOURCE_DIR}/sqlite3.h")
list(GET _mldsa_sqlite_c 0 MLDSA_SQLITE_C)
list(GET _mldsa_sqlite_hdr 0 MLDSA_SQLITE_H)
get_filename_component(MLDSA_SQLITE_INCLUDE_DIR "${MLDSA_SQLITE_H}" DIRECTORY)
if(NOT MLDSA_SQLITE_C OR NOT EXISTS "${MLDSA_SQLITE_C}")
  message(FATAL_ERROR "sqlite3.c not found under ${sqlite3_amalg_SOURCE_DIR}")
endif()
# V4-290, F484: the two files compiled are re-hashed on EVERY configure, as
# liboqs's tree is (its check 2). URL_HASH checks the archive once, when it is
# extracted: an edited sqlite3.c, a cache archive changed after the first
# configure, or a FETCHCONTENT_SOURCE_DIR_SQLITE3_AMALG override reached the
# compiler unchecked. The digests are the members of the archive pinned above,
# taken from the archive itself.
set(MLDSA_SQLITE_C_SHA3 67f423e9ebbbdc473cbc4772c872ee6b89f31fde4ed0279a5c25d5f65c043a16)
set(MLDSA_SQLITE_H_SHA3 89d0de498b1012938bb78dc18b68fea52e26f7f7b6db6347d126a2e58b86a05c)
file(SHA3_256 "${MLDSA_SQLITE_C}" _mldsa_sqlite_c_have)
file(SHA3_256 "${MLDSA_SQLITE_H}" _mldsa_sqlite_h_have)
if(NOT _mldsa_sqlite_c_have STREQUAL MLDSA_SQLITE_C_SHA3 OR NOT _mldsa_sqlite_h_have STREQUAL MLDSA_SQLITE_H_SHA3)
  message(FATAL_ERROR "sqlite: ${MLDSA_SQLITE_C} or sqlite3.h is not the pinned amalgamation's "
                      "(SHA3-256 ${_mldsa_sqlite_c_have} / ${_mldsa_sqlite_h_have}): refusing to build it. "
                      "Delete the build tree's _deps/sqlite3_amalg-* and configure again.")
endif()
message(STATUS "sqlite sources match the pinned amalgamation")

# Build options (spec 9): no threading (the daemon is single event loop),
# no extension loading (no dlopen surface), no double-quoted string literals
# (DQS=0 makes a mistyped identifier an error, not a silent string), foreign
# keys on by default. Third-party code, so the project's -Wall -Wextra -Werror
# is NOT applied: it is compiled with warnings off. It has no hardening of its
# own (F482 -- the comment here said it did): the vendored canary and FORTIFY
# set above for liboqs are applied to it too.
add_library(sqlite3 STATIC "${MLDSA_SQLITE_C}")
target_include_directories(sqlite3 PUBLIC "${MLDSA_SQLITE_INCLUDE_DIR}")
target_compile_definitions(sqlite3 PRIVATE
  SQLITE_THREADSAFE=0
  SQLITE_OMIT_LOAD_EXTENSION
  SQLITE_DQS=0
  SQLITE_DEFAULT_MEMSTATUS=0
  SQLITE_DEFAULT_FOREIGN_KEYS=1
)
target_compile_options(sqlite3 PRIVATE -w ${MLDSA_VENDOR_HARDENING_FLAGS})
target_compile_definitions(sqlite3 PRIVATE ${MLDSA_VENDOR_HARDENING_DEFS})
set_target_properties(sqlite3 PROPERTIES POSITION_INDEPENDENT_CODE ON)
