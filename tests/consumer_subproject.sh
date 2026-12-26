#!/bin/sh
# consumer_subproject.sh <repo> <deps-cache> [work-dir]
#
# V4-379: a SECOND PROJECT built against this one. examples/consumer adds
# this tree with add_subdirectory() and links mldsa::core, which is how a
# program of someone else's uses the protocol library (docs/library.md).
# Nothing in CTest can show that: every test there is part of this project.
#
# What it establishes, with the dependency cache so that it needs no
# network (deploy/fetch-deps.sh fills <deps-cache>):
#   1. the second project configures and builds: a C program, a C++
#      program and a shared object that contains the library;
#   2. all three run and complete (a handshake; a handshake; a signature
#      and a key encapsulation inside the loaded shared object);
#   3. added that way, this project built the library and nothing else --
#      no daemon, no SQLite, no tests registered -- compiled its sources
#      without -Werror and with the other project's build type, and wrote
#      no BUILD_SHARED_LIBS into the other project's cache;
#   4. controls, on a copy of the tree, so that 1 and 2 are known to be able
#      to fail: without `extern "C"` in handshake.h the C++ program does not
#      link; with bench/ naming its files from the top of the build, as
#      before V4-379, a project that asks for the daemon and the benchmarks
#      too does not configure.
#
# The control for position-independent code -- a libsodium built without
# --with-pic, against which the shared object does not link -- needs a
# second full build of both dependencies. It is run when MLDSA_CONSUMER_SLOW=1
# and was run by hand for V4-379.
#
# It stays out of CTest because it builds liboqs and libsodium again, which
# no per-mutant run should pay for. CI runs it in the offline-build job and
# requires that it did not skip.
#
# No cmake, no C++ compiler, or no cache: SKIP, exit 0. A developer without
# them is not blocked; CI refuses a SKIP.
set -u
REPO=$(cd "$1" && pwd) || { echo "FAIL: CONSUMER: no such repository: $1"; exit 1; }
CACHE=${2:-}
KEEP=0
if [ $# -ge 3 ]; then
    WORK=$3; KEEP=1
    mkdir -p "$WORK" || { echo "FAIL: CONSUMER: cannot make $WORK"; exit 1; }
else
    WORK=$(mktemp -d "${TMPDIR:-/tmp}/mldsa-consumer.XXXXXX") || { echo "FAIL: CONSUMER: mktemp"; exit 1; }
fi
WORK=$(cd "$WORK" && pwd)
cleanup() { [ "$KEEP" = 1 ] || rm -rf "$WORK"; }
trap cleanup EXIT
trap 'exit 1' INT TERM HUP

fail() { echo "FAIL: CONSUMER: $*"; exit 1; }
show() { sed -n '1,60p' "$1" | sed 's/^/    | /'; }

command -v cmake > /dev/null 2>&1 || { echo "SKIP: CONSUMER: cmake not found"; exit 0; }
CXXBIN=${CXX:-c++}
command -v "$CXXBIN" > /dev/null 2>&1 || { echo "SKIP: CONSUMER: no C++ compiler ($CXXBIN) found"; exit 0; }
[ -n "$CACHE" ] && [ -d "$CACHE" ] || { echo "SKIP: CONSUMER: no dependency cache given (deploy/fetch-deps.sh <dir>)"; exit 0; }
CACHE=$(cd "$CACHE" && pwd)

JOBS=${MLDSA_CONSUMER_JOBS:-4}
EX="$REPO/examples/consumer"
[ -f "$EX/CMakeLists.txt" ] || fail "examples/consumer is missing"

# The second project is always examples/consumer of THIS tree; which copy of
# the library it adds is the argument. (A build directory belongs to one
# source directory, so the controls change the library's and keep the
# project's.)
configure() { # <library tree> <build dir> <log> [cmake args...]
    _tree=$1; _b=$2; _log=$3; shift 3
    MLDSA_DEPS_CACHE="$CACHE" cmake -S "$EX" -B "$_b" \
        -DMLDSA_AUTH_DIR="$_tree" -DCMAKE_EXPORT_COMPILE_COMMANDS=ON "$@" > "$_log" 2>&1
}

# ---------------------------------------------------------------- 1. build
B="$WORK/b"
configure "$REPO" "$B" "$WORK/configure.log" || { show "$WORK/configure.log"; fail "a second project that adds this one with add_subdirectory() does not configure"; }
echo "PASS: CONSUMER: a second project that adds this one with add_subdirectory() configures"
cmake --build "$B" -j "$JOBS" > "$WORK/build.log" 2>&1 || { tail -40 "$WORK/build.log" | sed 's/^/    | /'; fail "the second project does not build"; }
SO=$(find "$B" -maxdepth 1 \( -name 'libconsumer_shared.so' -o -name 'libconsumer_shared.dylib' \) | head -1)
[ -x "$B/consumer_c" ] && [ -x "$B/consumer_cxx" ] && [ -x "$B/consumer_dlopen" ] && [ -n "$SO" ] \
    || fail "the build left no consumer_c, consumer_cxx, consumer_dlopen or shared object"
echo "PASS: CONSUMER: it builds a C program, a C++ program and a shared object that contains the library"

# ------------------------------------------------------------------ 2. run
run() { # <label> <expected line prefix> <command...>
    _label=$1; _want=$2; shift 2
    "$@" > "$WORK/run.log" 2>&1 || { show "$WORK/run.log"; fail "$_label exited nonzero"; }
    grep -q "^$_want" "$WORK/run.log" || { show "$WORK/run.log"; fail "$_label exited 0 without reporting what it did"; }
}
run "the C program" "CONSUMER-OK c: " "$B/consumer_c"
echo "PASS: CONSUMER: the C program completes a handshake and exchanges records"
run "the C++ program" "CONSUMER-OK c++: " "$B/consumer_cxx"
echo "PASS: CONSUMER: the C++ program does the same, and a copied pending store is refused in it"
run "the program that loads the shared object" "CONSUMER-OK shared: " "$B/consumer_dlopen" "$SO"
echo "PASS: CONSUMER: the shared object loads, and signs, verifies and encapsulates"

# -------------------------------------------------- 3. what was NOT built
n=$(find "$B" \( -name 'mldsa-authd' -o -name 'authd_admin' -o -name 'authd_client' -o -name 'auth_server' \
              -o -name 'sqlite3*' -o -name 'test_handshake' -o -name 'bench_*' \) | wc -l | tr -d ' ')
[ "$n" = 0 ] || { find "$B" \( -name 'mldsa-authd' -o -name 'sqlite3*' -o -name 'test_handshake' -o -name 'bench_*' \) | sed -n '1,10p'; fail "the daemon, SQLite, a test or a benchmark was built into the other project"; }
echo "PASS: CONSUMER: no daemon, no SQLite, no test and no benchmark was built into the other project"

CC_JSON="$B/compile_commands.json"
[ -f "$CC_JSON" ] || fail "no compile_commands.json in the other project's build"
grep 'src/protocol/handshake\.c' "$CC_JSON" > "$WORK/hs.cmd" || fail "handshake.c was not compiled in the other project"
grep -q -e '-Wall' "$WORK/hs.cmd" || fail "the library's sources lost their warnings in the other project"
if grep -q -e '-Werror' "$WORK/hs.cmd"; then
    show "$WORK/hs.cmd"; fail "the library's sources were compiled with -Werror inside the other project"
fi
echo "PASS: CONSUMER: the library's sources keep their warnings there and are not compiled with -Werror"
# examples/consumer chooses Release when nothing else is said.
grep -q -e '-DNDEBUG' "$WORK/hs.cmd" || { show "$WORK/hs.cmd"; fail "the library was not compiled with the other project's build type (Release)"; }
echo "PASS: CONSUMER: the library is compiled with the other project's build type"

if grep -q '^BUILD_SHARED_LIBS:' "$B/CMakeCache.txt"; then
    grep '^BUILD_SHARED_LIBS:' "$B/CMakeCache.txt"; fail "this project wrote BUILD_SHARED_LIBS into the other project's cache"
fi
echo "PASS: CONSUMER: BUILD_SHARED_LIBS was not written into the other project's cache"

ctest --test-dir "$B" -N > "$WORK/ctest.log" 2>&1
grep -q 'Total Tests: 0' "$WORK/ctest.log" || { show "$WORK/ctest.log"; fail "this project registered tests in the other project"; }
echo "PASS: CONSUMER: no test of this project is registered in the other project"

# ------------------------------------------------------------ 4. controls
# A copy of what the second project reads, so the tree itself is never edited.
T="$WORK/tree"
mkdir -p "$T" || fail "cannot make $T"
for d in CMakeLists.txt cmake include src apps bench tests deploy; do
    cp -R "$REPO/$d" "$T/" || fail "cannot copy $d"
done

# Control 1: handshake.h without its extern "C". Same build directory: only
# the library's own objects and the three programs are rebuilt.
H="$T/src/protocol/handshake.h"
grep -q '^extern "C" {$' "$H" || fail "control 1: handshake.h has no extern \"C\" line to remove"
sed -e '/^#ifdef __cplusplus$/,/^#endif$/d' "$H" > "$H.new" && mv "$H.new" "$H" || fail "control 1: cannot edit the copy"
grep -q 'extern "C"' "$H" && fail "control 1: the copy still says extern \"C\""
configure "$T" "$B" "$WORK/c1-configure.log" || { show "$WORK/c1-configure.log"; fail "control 1: the copy does not configure"; }
cmake --build "$B" -j "$JOBS" --target consumer_c > "$WORK/c1-c.log" 2>&1 \
    || { tail -30 "$WORK/c1-c.log" | sed 's/^/    | /'; fail "control 1: the C program stopped building, so the control shows nothing about C++"; }
if cmake --build "$B" -j "$JOBS" --target consumer_cxx > "$WORK/c1-cxx.log" 2>&1; then
    fail "control 1: the C++ program still links against a handshake.h with no extern \"C\""
fi
grep -Eq 'undefined|symbol\(s\) not found' "$WORK/c1-cxx.log" || { tail -30 "$WORK/c1-cxx.log" | sed 's/^/    | /'; fail "control 1: the C++ build failed, but not at the link"; }
echo "PASS: CONSUMER: control: without extern \"C\" in handshake.h the C program builds and the C++ program does not link"

# Control 2: the daemon and the benchmarks asked for too. bench/ compiles a
# file of tests/ and apps/authd installs files of deploy/; both named them
# from the top of the BUILD (CMAKE_SOURCE_DIR), which is this project's
# directory only when this project is the top.
B2="$WORK/b2"
if ! configure "$REPO" "$B2" "$WORK/c2-good.log" -DMLDSA_BUILD_APPS=ON -DMLDSA_BUILD_BENCH=ON; then
    show "$WORK/c2-good.log"; fail "a second project that asks for the daemon and the benchmarks too does not configure"
fi
echo "PASS: CONSUMER: a second project that asks for the daemon and the benchmarks too (MLDSA_BUILD_APPS, MLDSA_BUILD_BENCH) configures"
A="$T/bench/CMakeLists.txt"
grep -q '\${PROJECT_SOURCE_DIR}/tests/counting_secure_mem.c' "$A" || fail "control 2: bench/CMakeLists.txt does not name tests/counting_secure_mem.c by PROJECT_SOURCE_DIR"
sed -e 's|\${PROJECT_SOURCE_DIR}|${CMAKE_SOURCE_DIR}|g' "$A" > "$A.new" && mv "$A.new" "$A" || fail "control 2: cannot edit the copy"
rm -rf "$B2"
if configure "$T" "$B2" "$WORK/c2-bad.log" -DMLDSA_BUILD_APPS=ON -DMLDSA_BUILD_BENCH=ON; then
    fail "control 2: with bench/ naming its files from the top of the build, the second project still configures"
fi
grep -q 'counting_secure_mem' "$WORK/c2-bad.log" || { tail -20 "$WORK/c2-bad.log" | sed 's/^/    | /'; fail "control 2: the configure failed, but not for the file bench/ could not find"; }
echo "PASS: CONSUMER: control: with bench/ naming its files from the top of the build, the second project does not configure"

# Control 3 (slow, on request): libsodium without --with-pic.
if [ "${MLDSA_CONSUMER_SLOW:-0}" = 1 ]; then
    D="$T/cmake/Dependencies.cmake"
    grep -q -e ' --with-pic$' "$D" || fail "control 3: Dependencies.cmake has no --with-pic line to remove"
    sed -e 's/ --with-pic$//' "$D" > "$D.new" && mv "$D.new" "$D" || fail "control 3: cannot edit the copy"
    # control 1's edit is undone first: this control is about one thing
    cp "$REPO/src/protocol/handshake.h" "$T/src/protocol/handshake.h" || fail "control 3: cannot restore handshake.h"
    B3="$WORK/b3"
    configure "$T" "$B3" "$WORK/c3-configure.log" || { show "$WORK/c3-configure.log"; fail "control 3: the copy does not configure"; }
    if cmake --build "$B3" -j "$JOBS" --target consumer_shared > "$WORK/c3.log" 2>&1; then
        fail "control 3: the shared object still links against a libsodium built without --with-pic"
    fi
    grep -q 'recompile with -fPIC\|can not be used when making a shared object\|relocation' "$WORK/c3.log" \
        || { tail -30 "$WORK/c3.log" | sed 's/^/    | /'; fail "control 3: the shared object failed to build, but not for want of position-independent code"; }
    echo "PASS: CONSUMER: control: against a libsodium built without --with-pic the shared object does not link"
else
    echo "NOTE: CONSUMER: the --with-pic control was not run (MLDSA_CONSUMER_SLOW=1 runs it)"
fi

echo "PASS: CONSUMER: all checks"
