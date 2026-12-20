#!/bin/sh
#
# Populate an offline dependency cache for mldsa-auth (V4-11, finding F12).
#
#   sh deploy/fetch-deps.sh /opt/mldsa-deps
#
# Run once on a machine with a network; carry the directory to the build host
# and configure with -DMLDSA_DEPS_CACHE=/opt/mldsa-deps.
#
# Every artefact is VERIFIED AS IT IS WRITTEN, against the same pins
# cmake/Dependencies.cmake enforces -- so a cache produced by this script is
# not a weaker starting point than a fresh fetch, and a cache that was tampered
# with afterwards is still refused at configure time by those same pins.
#
# The pins are read out of cmake/Dependencies.cmake rather than copied here.
# Two files holding the same hash is two files that can disagree, and the one
# that would be wrong is this one.
set -eu

DEST="${1:?usage: fetch-deps.sh <cache-directory>}"
HERE=$(cd "$(dirname "$0")/.." && pwd)
DEPS="$HERE/cmake/Dependencies.cmake"
[ -f "$DEPS" ] || { echo "FAIL: cannot find $DEPS"; exit 1; }
# V4-302, F518: the tools first, by name. Without curl every download
# failed and the run ended "no source served libsodium-1.0.22.tar.gz", which
# reads as a network problem.
for tool in curl git openssl; do
    command -v "$tool" > /dev/null 2>&1 || { echo "FAIL: $tool is not installed; fetch-deps.sh needs curl, git and openssl"; exit 1; }
done
if ! command -v shasum > /dev/null 2>&1 && ! command -v sha256sum > /dev/null 2>&1; then
    echo "FAIL: neither shasum nor sha256sum is installed; fetch-deps.sh needs one for libsodium's SHA-256 pin"
    exit 1
fi

pin() { sed -n "$1" "$DEPS" | head -1; }
OQS_COMMIT=$(pin 's/^set(MLDSA_LIBOQS_COMMIT "\([0-9a-f]*\)").*/\1/p')
OQS_TAG=$(pin 's/^ *GIT_TAG *\([0-9.]*\)$/\1/p')
SODIUM_URL=$(pin 's|^ *"\(https://github.com/jedisct1/libsodium/[^"]*\)".*|\1|p')
SODIUM_MIRROR=$(pin 's|^ *"\(https://download.libsodium.org/[^"]*\)".*|\1|p')
SODIUM_SHA=$(pin 's/^ *URL_HASH *SHA256=\([0-9a-f]*\)/\1/p')
SQLITE_URL=$(pin 's|^set(_mldsa_sqlite_url "\(https://sqlite.org/[^"]*\)").*|\1|p')
SQLITE_SHA3=$(pin 's/^set(MLDSA_SQLITE_SHA3 \([0-9a-f]*\))/\1/p')

for v in OQS_COMMIT OQS_TAG SODIUM_URL SODIUM_MIRROR SODIUM_SHA SQLITE_URL SQLITE_SHA3; do
    eval "val=\$$v"
    [ -n "$val" ] || { echo "FAIL: could not read $v from cmake/Dependencies.cmake"; exit 1; }
done

mkdir -p "$DEST"
echo "cache: $DEST"

# --- liboqs: a real clone, so FetchContent can clone FROM it and the
# --- population-time PATCH_COMMAND still runs against the result.
if [ ! -d "$DEST/liboqs.git" ]; then
    echo "--- cloning liboqs $OQS_TAG"
    # A clone that was interrupted leaves this directory, and git refuses to
    # clone into one that is not empty: every later run then failed here
    # until someone found it and removed it by hand (V4-196, F274). It is
    # this script's own temporary name; nothing else writes it.
    rm -rf "$DEST/liboqs.git.part"
    git clone --bare --depth 1 --branch "$OQS_TAG" \
        https://github.com/open-quantum-safe/liboqs.git "$DEST/liboqs.git.part"
    # DEPLOY-17: verify HEAD inside the temp clone before moving it into place.
    GOT=$(git --git-dir="$DEST/liboqs.git.part" rev-parse HEAD)
    [ "$GOT" = "$OQS_COMMIT" ] || {
        rm -rf "$DEST/liboqs.git.part"
        echo "FAIL: liboqs $OQS_TAG is $GOT, pinned commit is $OQS_COMMIT"
        echo "      the tag moved, or the clone is not what it claims; refusing to cache it"
        exit 1
    }
    mv "$DEST/liboqs.git.part" "$DEST/liboqs.git"
fi
GOT=$(git --git-dir="$DEST/liboqs.git" rev-parse HEAD)
[ "$GOT" = "$OQS_COMMIT" ] || {
    echo "FAIL: liboqs $OQS_TAG is $GOT, pinned commit is $OQS_COMMIT"
    echo "      the tag moved, or the clone is not what it claims; refusing to cache it"
    exit 1
}
echo "ok   liboqs $OQS_TAG = $OQS_COMMIT"

sha256_of() {
    if command -v shasum > /dev/null 2>&1; then shasum -a 256 "$1" | cut -d' ' -f1
    else sha256sum "$1" | cut -d' ' -f1; fi
}

fetch_verified() { # urls (space-separated, tried in order), destination, expected, hasher
    urls="$1"; out="$2"; want="$3"; hasher="$4"
    if [ ! -f "$out" ]; then
        echo "--- downloading $(basename "$out")"
        tmp=$(mktemp "$DEST/.fetch-XXXXXX")
        trap 'rm -f "$tmp"' EXIT
        trap 'rm -f "$tmp"; exit 130' INT
        trap 'rm -f "$tmp"; exit 143' TERM
        got_it=0
        for url in $urls; do
            # Bounded with retries (F274, DEPLOY-17): with no limit a source that
            # accepts the connection and sends nothing held the script for ever,
            # and the next source in the list was never tried.
            if curl -fsSL --retry 3 --retry-delay 2 --connect-timeout 20 --max-time 600 -o "$tmp" "$url"; then got_it=1; break; fi
            echo "    $url failed; trying the next source"
        done
        [ "$got_it" -eq 1 ] || { rm -f "$tmp"; trap - EXIT INT TERM; echo "FAIL: no source served $(basename "$out")"; exit 1; }
        # DEPLOY-17: verify hash on the temp file before committing to $out.
        got=$($hasher "$tmp")
        [ "$got" = "$want" ] || {
            rm -f "$tmp"
            trap - EXIT INT TERM
            echo "FAIL: $(basename "$out") hashes $got, pinned $want"
            echo "      refusing to cache it; nothing written to $out"
            exit 1
        }
        chmod 0644 "$tmp"
        mv "$tmp" "$out"
        trap - EXIT INT TERM
    else
        got=$($hasher "$out")
        [ "$got" = "$want" ] || {
            echo "FAIL: $(basename "$out") hashes $got, pinned $want"
            echo "      refusing to cache it; delete $out and retry"
            exit 1
        }
    fi
    echo "ok   $(basename "$out")"
}

fetch_verified "$SODIUM_URL $SODIUM_MIRROR" "$DEST/$(basename "$SODIUM_URL")" "$SODIUM_SHA" sha256_of

# sqlite is pinned by SHA3-256, which neither shasum nor sha256sum computes.
# openssl does, and it is on every host that has a TLS proxy.
sha3_of() { openssl dgst -sha3-256 "$1" | sed 's/.*= //'; }
# F379: and it must be an openssl that HAS SHA3. LibreSSL 3.3 (macOS's own
# /usr/bin/openssl) does not: it printed its usage, the hash came back empty,
# and a correct download was reported as "hashes , pinned ..." with advice to
# delete it. Asked once, with the digest of no bytes at all.
[ "$(printf '' | openssl dgst -sha3-256 2> /dev/null | sed 's/.*= //')" = \
    "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a" ] || {
    echo "FAIL: this openssl ($(openssl version 2> /dev/null)) cannot compute SHA3-256, which sqlite's pin needs"
    echo "      put an OpenSSL 1.1.1 or later first on PATH; nothing was downloaded for sqlite"
    exit 1
}
fetch_verified "$SQLITE_URL" "$DEST/$(basename "$SQLITE_URL")" "$SQLITE_SHA3" sha3_of

echo
case "$(uname -m)" in
    x86_64|amd64) OPT_HINT="x86-64-v3" ;;
    *)            OPT_HINT="generic" ;;
esac
echo "Done. Build with:"
echo "  cmake -S . -B build-release -DCMAKE_BUILD_TYPE=Release \\"
echo "        -DMLDSA_OQS_OPT_TARGET=$OPT_HINT -DMLDSA_DEPS_CACHE=$DEST"
echo
# Finding F72, found by V4-11's own container proof: git refuses to read a
# repository owned by another user (its safe.directory rule), so a cache
# populated as one user and built as another fails -- and, without the
# configure-time probe, fails three layers down inside a generated subbuild
# script. Say it here, where the cache is created, rather than only in the
# runbook: this is the moment the ownership is decided.
echo "NOTE: the cache must belong to whoever BUILDS. If you copy it to another"
echo "      host, or build as a different user, fix the ownership first:"
echo "        chown -R <build-user> $DEST"
echo "      The build refuses an unreadable cache by name rather than guessing."
