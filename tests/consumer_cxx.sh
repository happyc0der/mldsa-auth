#!/bin/sh
# consumer_cxx.sh <c++ compiler | NOTFOUND> <work dir> <repo> <libmldsa_core.a>
#                 <liboqs.a> <libsodium.a> <libsodium include dir> [flag ...]
#
# V4-379: the library from C++. examples/consumer/handshake.cpp is compiled
# as C++17 with -Wall -Wextra -Werror against the three public header
# directories and linked with the three archives THIS build tree made, then
# run. It fails if a header stops compiling as C++, if a function a C++
# program calls is no longer declared extern "C" (the link fails), or if the
# program does not complete its handshake.
#
# That program includes two headers and calls into four. A second one,
# tests/consumer_cxx_headers.cpp, includes all ten by name and calls a
# function declared in each, so that the same holds for every header.
#
# The flags are the tree's own sanitizer flags, so that in an ASan or UBSan
# tree the C++ program is instrumented like everything else in it.
#
# No C++ compiler beside the C compiler: SKIP, exit 77. The project is C and
# does not need one to build.
set -u
CXX=$1; WORK=$2; REPO=$3; CORE=$4; OQS=$5; SODIUM=$6; SODIUM_INC=$7
shift 7

case "$CXX" in
""|*NOTFOUND)
    echo "SKIP: CONSUMER-CXX: no C++ compiler was found beside the C compiler, so the library was not built into a C++ program"
    exit 77 ;;
esac

rm -rf "$WORK" && mkdir -p "$WORK" || { echo "FAIL: CONSUMER-CXX: cannot make $WORK"; exit 1; }
# The two programs are built OUTSIDE the build tree, and only the logs are
# kept in it. A program left in the tree is, to tools/check_build_current.sh,
# an executable that a rebuild from scratch does not make: every tree read as
# stale from its second run on, and tools/check_sanitizer_link.sh counted two
# programs more after the suite than before it. V4-379's own five-tree
# verification found it, in the one tree that had already run the suite.
BIN=$(mktemp -d "${TMPDIR:-/tmp}/consumer_cxx.XXXXXX") || { echo "FAIL: CONSUMER-CXX: cannot make a temporary directory"; exit 1; }
trap 'rm -rf "$BIN"' EXIT
trap 'rm -rf "$BIN"; exit 1' INT TERM HUP
SRC="$REPO/examples/consumer/handshake.cpp"
[ -f "$SRC" ] || { echo "FAIL: CONSUMER-CXX: $SRC is missing"; exit 1; }

if ! "$CXX" -std=c++17 -Wall -Wextra -Werror -g "$@" \
        -I "$REPO/src/crypto" -I "$REPO/src/protocol" -I "$REPO/src/util" -I "$SODIUM_INC" \
        -o "$BIN/consumer_cxx" "$SRC" "$CORE" "$OQS" "$SODIUM" > "$WORK/build.log" 2>&1; then
    sed -n '1,40p' "$WORK/build.log"
    echo "FAIL: CONSUMER-CXX: a C++17 program did not compile and link against the library"
    exit 1
fi
echo "PASS: CONSUMER-CXX: a C++17 program compiles against the headers and links the library"

if ! "$BIN/consumer_cxx" > "$WORK/run.log" 2>&1; then
    sed -n '1,40p' "$WORK/run.log"
    echo "FAIL: CONSUMER-CXX: the C++ program did not complete its handshake"
    exit 1
fi
if ! grep -q '^CONSUMER-OK c++: ' "$WORK/run.log"; then
    sed -n '1,40p' "$WORK/run.log"
    echo "FAIL: CONSUMER-CXX: the C++ program exited 0 without reporting its handshake"
    exit 1
fi
echo "PASS: CONSUMER-CXX: the C++ program completes a handshake, reads the peer's identity and exchanges records"

HDR="$REPO/tests/consumer_cxx_headers.cpp"
[ -f "$HDR" ] || { echo "FAIL: CONSUMER-CXX: $HDR is missing"; exit 1; }
if ! "$CXX" -std=c++17 -Wall -Wextra -Werror -g "$@" \
        -I "$REPO/include" -I "$REPO/src/crypto" -I "$REPO/src/protocol" -I "$REPO/src/util" -I "$SODIUM_INC" \
        -o "$BIN/consumer_cxx_headers" "$HDR" "$CORE" "$OQS" "$SODIUM" > "$WORK/build-headers.log" 2>&1; then
    sed -n '1,40p' "$WORK/build-headers.log"
    echo "FAIL: CONSUMER-CXX: a C++17 program that calls a function from each of the ten headers did not compile and link"
    exit 1
fi
if ! "$BIN/consumer_cxx_headers" > "$WORK/run-headers.log" 2>&1 \
        || ! grep -q '^CONSUMER-OK c++-headers: ' "$WORK/run-headers.log"; then
    sed -n '1,40p' "$WORK/run-headers.log"
    echo "FAIL: CONSUMER-CXX: a function called from C++ in one of the ten headers did not do its work"
    exit 1
fi
echo "PASS: CONSUMER-CXX: a C++17 program includes all ten headers by name and calls a function declared in each"

# ...and nothing executable is in the build tree for it, now or after.
if [ -n "$(find "$WORK" -type f -perm -u+x 2>/dev/null)" ]; then
    find "$WORK" -type f -perm -u+x
    echo "FAIL: CONSUMER-CXX: this test left an executable in the build tree, which makes the tree read as stale"
    exit 1
fi
echo "PASS: CONSUMER-CXX: the two programs were built outside the build tree, and nothing executable is left in it"
