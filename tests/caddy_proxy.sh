#!/bin/sh
#
# The deployment shape, with a REAL proxy: a browser-shaped client speaks
# WebSocket to Caddy over TCP, and Caddy speaks to the daemon over a Unix
# socket, prepending a PROXY v2 preamble (spec mldsa-authd §7.1, §7.2).
#
# Everything runs inside ONE container, and that is not laziness. The daemon's
# proxy-facing listener is a Unix socket, and a Unix socket cannot be crossed
# between a macOS host and a Linux VM: virtiofs shares the inode, not the
# listening kernel object, so a guest connect() to a host-created socket is
# refused. Caddy on the host is no better -- it is not installed, and installing
# it is a change to the developer's machine. One namespace removes both
# problems and is also how the thing actually runs in production.
#
#   sh tests/caddy_proxy.sh
#
# Needs Docker and network access. It is NOT a CTest: a suite gate that
# silently depends on a container registry is a gate that fails for reasons
# that have nothing to do with the code. Since V4-22b it runs in CI as a job of
# its own, `caddy proxy (Linux, Docker)`, where a SKIP is an error.
set -eu

# Both inputs from the network are pinned (V4-22b). The image by its multi-arch
# index digest, so the tag cannot move under the test; the tag stays for the
# reader. The Caddy tarball by its sha256, per architecture -- see below.
IMAGE=ubuntu:24.04@sha256:534baea6a22c03a63003dbc8dbe78fe34bc0d7e595d9a9dc9834884ff530eb55
CADDY_VERSION=2.10.2
CADDY_SHA256_amd64=5c218bc34c9197369263da7e9317a83acdbd80ef45d94dca5eff76e727c67cdd
CADDY_SHA256_arm64=501e955fa634c5aab63247458c3ac655cfdd6cbf1e0436528f41248451c190ac
NAME=mldsa-caddy-$$
REPO=$(cd "$(dirname "$0")/.." && pwd)

skip() { echo "SKIP: CADDY: $1"; exit 0; }
fail() { echo "FAIL: CADDY: $1"; docker logs "$NAME" 2>&1 | tail -20 || true; exit 1; }
inc()  { docker exec "$NAME" sh -c "$1"; }

command -v docker > /dev/null 2>&1 || skip "docker is not installed"
docker info > /dev/null 2>&1 || skip "no docker daemon is reachable"

ARCH=$(docker run --rm "$IMAGE" uname -m 2>/dev/null) || skip "cannot run $IMAGE"
case "$ARCH" in
    aarch64) CADDY_ARCH=arm64; CADDY_SHA256=$CADDY_SHA256_arm64 ;;
    x86_64)  CADDY_ARCH=amd64; CADDY_SHA256=$CADDY_SHA256_amd64 ;;
    *)       skip "no Caddy build for $ARCH" ;;
esac

cleanup() { docker rm -f "$NAME" > /dev/null 2>&1 || true; }
trap cleanup EXIT INT TERM

# The dependency sources -- liboqs's shallow clone and libsodium's tarball --
# are identical between runs and take the better part of an hour to fetch on a
# laptop VM. A named volume makes a re-run minutes rather than an afternoon,
# and it is a DOCKER volume, not a host path, so F13's spaces never come near it.
docker volume create mldsa-authd-deps > /dev/null 2>&1 || true
docker run -d --name "$NAME" -v mldsa-authd-deps:/deps "$IMAGE" sleep 3600 > /dev/null

echo "--- installing the toolchain and Caddy $CADDY_VERSION ($CADDY_ARCH)"
# Retries (V4-90): the archive and GitHub's release CDN have each timed out a
# CI run with nothing wrong in the tree (F175's class).
inc "apt-get -o Acquire::Retries=5 update -qq && DEBIAN_FRONTEND=noninteractive \
     apt-get -o Acquire::Retries=5 install -qq -y \
     clang cmake git make curl ca-certificates file > /dev/null" || fail "apt-get failed"
# CADDY_TGZ names a tarball already on the host (CI keeps one in its cache);
# it is checked against the same pin below as a downloaded one, so a stale or
# altered cache fails exactly as a changed release asset would.
if [ -n "${CADDY_TGZ:-}" ] && [ -f "$CADDY_TGZ" ]; then
    docker cp "$CADDY_TGZ" "$NAME:/tmp/caddy.tgz" || fail "could not copy $CADDY_TGZ into the container"
    echo "caddy tarball: from $CADDY_TGZ"
else
    inc "curl -fsSL --retry 5 --retry-all-errors --retry-delay 10 -o /tmp/caddy.tgz \
         https://github.com/caddyserver/caddy/releases/download/v${CADDY_VERSION}/caddy_${CADDY_VERSION}_linux_${CADDY_ARCH}.tar.gz" \
        || fail "could not download Caddy"
fi
# The binary is pinned by digest, not trusted by name: a release asset that
# changed under its tag is exactly the thing a pin exists to notice. Until
# V4-22b this only printed the digest, for docs/decisions.md to record -- and
# only the arm64 one was ever recorded, while CI runs amd64. Each pin can be
# re-derived by anyone: Caddy publishes caddy_<version>_checksums.txt (sha512)
# beside the assets, and the decisions log records both digests and the sha512
# each was cross-checked against.
echo "caddy tarball sha256: $(inc 'sha256sum /tmp/caddy.tgz' | cut -d' ' -f1)"
inc "echo '$CADDY_SHA256  /tmp/caddy.tgz' | sha256sum -c - > /dev/null" \
    || fail "the Caddy $CADDY_VERSION $CADDY_ARCH tarball is not the pinned one ($CADDY_SHA256)"
echo "PASS: CADDY: the Caddy tarball is the pinned one"
inc "tar -xzf /tmp/caddy.tgz -C /usr/local/bin caddy && caddy version" || fail "could not unpack Caddy"

echo "--- copying the source tree in"
# COPIED, not bind-mounted: this working copy lives under a path containing
# spaces (audit finding F13), which libtool cannot survive, and the build
# directories are megabytes of host-architecture objects.
inc "mkdir -p /src"
# --no-mac-metadata / --no-xattrs: macOS stamps com.apple.provenance on files,
# and docker cp refuses an archive carrying an xattr the guest filesystem
# cannot set. Those are bsdtar's flags, and GNU tar refuses both -- which kept
# this script from running anywhere but macOS (audit finding F74) -- so they
# are passed only to bsdtar; GNU tar writes no xattrs unless asked.
# crash-* are gitignored fuzz replay inputs, not source.
TAR_MACFLAGS=
if tar --version 2>/dev/null | grep -q bsdtar; then
    TAR_MACFLAGS="--no-mac-metadata --no-xattrs"
fi
# shellcheck disable=SC2086  # two flags, or none: word splitting is the point
(cd "$REPO" && COPYFILE_DISABLE=1 tar -c $TAR_MACFLAGS \
     --exclude='./build*' --exclude='./.git' --exclude='./crash-*' .) \
    | docker cp - "$NAME:/src" || fail "could not copy the source tree"

echo "--- building the daemon and the CLIs (this is the slow part)"
inc "mkdir -p /src/b/_deps && [ -d /deps/_deps ] && cp -a /deps/_deps/. /src/b/_deps/ || true"
inc "cd /src && cmake -S . -B b -DCMAKE_C_COMPILER=clang > /tmp/cmake.log 2>&1 && \
     cmake --build b -j\$(nproc) --target mldsa_authd_bin authd_admin_bin authd_client_bin \
     > /tmp/build.log 2>&1" || { inc "tail -30 /tmp/build.log /tmp/cmake.log" || true; fail "the build failed"; }
inc "rm -rf /deps/_deps && cp -a /src/b/_deps /deps/_deps" || true

# ----------------------------------------------------------- caddy validate

# deploy/Caddyfile.example is the file under test, not a copy of it. Only two
# things are substituted, and both are necessarily deployment-specific: the
# site address becomes a bare port, and auto_https is turned off because there
# is no domain to get a certificate for. Every directive that matters --
# reverse_proxy, the Unix upstream, `proxy_protocol v2` -- is used verbatim, so
# an example that drifted from what works would fail this leg.
inc "mkdir -p /run/mldsa-authd"
# The example sets `admin off` itself since V4-385 (DEPLOY-01) and has a
# global options block since V4-291 (its log filter, F489); Caddy takes one,
# first in the file. Assert `admin off` is shipped verbatim and inject only
# `auto_https off` (no domain/ACME inside the container).
inc "grep -q '^[[:space:]]*admin off$' /src/deploy/Caddyfile.example" \
    || fail "deploy/Caddyfile.example does not disable the Caddy admin API (DEPLOY-01)"
inc "sed -e 's/^\\tlog default {/\\tauto_https off\\n&/' -e 's/^authd.example.com {/:8080 {/' /src/deploy/Caddyfile.example > /etc/Caddyfile"
inc "grep -q '^:8080 {' /etc/Caddyfile && grep -q 'proxy_protocol v2' /etc/Caddyfile && grep -q 'auto_https off' /etc/Caddyfile && grep -q '^[[:space:]]*admin off$' /etc/Caddyfile" \
    || { inc "cat /etc/Caddyfile"; fail "deploy/Caddyfile.example did not adapt as expected"; }

inc "caddy validate --config /etc/Caddyfile --adapter caddyfile > /tmp/val.log 2>&1" \
    || { inc "cat /tmp/val.log"; fail "caddy validate rejected the configuration this test deploys"; }
echo "PASS: CADDY: caddy validate accepts the reverse_proxy + proxy_protocol v2 configuration"

# The control. V4-2's S5 spike reported "PROXY v2 upstream: NOT supported" and
# was WRONG -- a brace error in its own Caddyfile -- so a validate that passes
# proves nothing until a near-miss is shown to fail. `v9` is deliberately one
# character from the value under test, not a nonsense keyword.
inc "sed 's/proxy_protocol v2/proxy_protocol v9/' /etc/Caddyfile > /etc/Caddyfile.bad"
if inc "caddy validate --config /etc/Caddyfile.bad --adapter caddyfile > /dev/null 2>&1"; then
    fail "caddy validate ACCEPTED proxy_protocol v9, so it discriminates nothing"
fi
echo "PASS: CADDY: caddy validate rejects a near-miss (proxy_protocol v9), so it discriminates"

# ------------------------------------------------------------- the daemon

inc "cd /run/mldsa-authd && /src/b/apps/authd/authd_admin init --dir /run/mldsa-authd \
     --server-id authd --passphrase-file /run/mldsa-authd/pass > /tmp/init.log 2>&1" \
    || { inc "cat /tmp/init.log"; fail "authd_admin init failed"; }

inc "cat > /etc/authd.conf <<'EOF'
store_path = /run/mldsa-authd/store.sqlite3
key_path = /run/mldsa-authd/server.ek
key_passphrase_file = /run/mldsa-authd/pass
server_id = authd
listen_unix = /run/mldsa-authd/p.sock
site_socket = /run/mldsa-authd/s.sock
admin_socket = /run/mldsa-authd/a.sock
site_uids = 0
admin_uids = 0
proxy_protocol = v2
proxy_uids = 0
rate_per_min = 600
rate_burst = 600
EOF"
inc "/src/b/apps/authd/mldsa-authd --config /etc/authd.conf > /tmp/authd.log 2>&1 &
     echo \$! > /tmp/authd.pid
     for i in \$(seq 1 100); do grep -q event=started /tmp/authd.log && exit 0; sleep 0.1; done; exit 1" \
    || { inc "cat /tmp/authd.log"; fail "the daemon did not start"; }

# The DEVICE's own passphrase, not the server's: the server's is 32 raw random
# bytes, which V4-13d's keygen refuses as not valid text -- and a device sharing
# the server's passphrase was never a shape anyone should copy.
inc "head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \\n' > /run/dev.pass && chmod 600 /run/dev.pass" \
    || fail "could not write the device passphrase"
HANDLE=$(inc "/src/b/apps/authd/authd_client keygen --dir /run/dev \
              --passphrase-file /run/dev.pass 2>/dev/null") || fail "keygen failed"
inc "/src/b/apps/authd/authd_admin enroll-operator --socket /run/mldsa-authd/a.sock \
     --user alice --handle $HANDLE --pub /run/dev/$HANDLE.pub > /dev/null" \
    || fail "enroll-operator failed"

inc "caddy start --config /etc/Caddyfile --adapter caddyfile > /tmp/caddy.log 2>&1" \
    || { inc "cat /tmp/caddy.log"; fail "caddy would not start"; }
inc "for i in \$(seq 1 50); do curl -s -o /dev/null http://127.0.0.1:8080/ && exit 0; sleep 0.1; done; exit 0"

# ------------------------------------------------------------- the login

CODE=$(inc "/src/b/apps/authd/authd_client login --handle $HANDLE \
        --key /run/dev/$HANDLE.ek --passphrase-file /run/dev.pass \
        --server-id authd --server-pub /run/mldsa-authd/server.pub \
        --port 8080 --ws --state s1 2>/tmp/login.err") \
    || { inc "cat /tmp/login.err; tail -20 /tmp/authd.log"; fail "the login through Caddy failed"; }
[ "${#CODE}" -eq 43 ] || fail "the code through Caddy is ${#CODE} characters, expected 43"
echo "PASS: CADDY: a post-quantum login completed through a real Caddy over WebSocket"

# The address the daemon learned is the CLIENT's, stated by Caddy -- not the
# proxy's own, and not absent. Without this the leg would pass on a daemon that
# ignored the preamble entirely.
inc "grep -q 'event=client-address .*src=127.0.0.1' /tmp/authd.log" \
    || { inc "grep client-address /tmp/authd.log || true"; \
         fail "the daemon did not record the client address Caddy stated"; }
echo "PASS: CADDY: the daemon recorded the client address from Caddy's PROXY v2 preamble"

# Req 12 through a real proxy: take the preamble away and the login must stop
# working. This is the check that makes the one above mean something.
# A SECOND Caddy on a second port, rather than reloading or restarting the
# first. The configuration sets `admin off`, so there is no API for `caddy
# reload`, and turning the API on to make a test convenient would mean testing
# a configuration nobody deploys; killing the first needs process tools the
# image does not ship. Two ports is the arrangement with no moving parts.
inc "sed -e '/proxy_protocol v2/d' -e 's/^:8080 {/:8081 {/' /etc/Caddyfile > /etc/Caddyfile.nopp"
inc "grep -q '^:8081 {' /etc/Caddyfile.nopp && ! grep -v '^[[:space:]]*#' /etc/Caddyfile.nopp | grep -q proxy_protocol" \
    || fail "the no-preamble Caddyfile was not derived as intended"
inc "caddy start --config /etc/Caddyfile.nopp --adapter caddyfile > /tmp/caddy2.log 2>&1" \
    || { inc "cat /tmp/caddy2.log"; fail "the second caddy would not start"; }
if inc "/src/b/apps/authd/authd_client login --handle $HANDLE \
        --key /run/dev/$HANDLE.ek --passphrase-file /run/dev.pass \
        --server-id authd --server-pub /run/mldsa-authd/server.pub \
        --port 8081 --ws > /dev/null 2>&1"; then
    fail "a login SUCCEEDED with no PROXY v2 preamble (Req 12 fails open behind a real proxy)"
fi
echo "PASS: CADDY: with proxy_protocol removed the daemon refuses the connection (Req 12)"

inc "grep -c 'event=closed-protocol' /tmp/authd.log > /dev/null" \
    || fail "the daemon logged no protocol refusal for the preamble-less connection"
echo "PASS: CADDY: and it says so in the log"

# ------------------------------------------- cookies stop at the proxy (F271)
#
# The daemon reads at most 4,096 bytes of upgrade request and closes on more.
# A browser sends every cookie it holds for the domain with the upgrade, so
# the example configuration removes them (`header_up -Cookie`). An upgrade
# carrying 6,000 bytes of cookies must be answered 101 through the first
# Caddy -- and, the control, must NOT be through a third whose configuration
# has that one line taken out, or this check could not fail.
inc "sed -e '/header_up -Cookie/d' -e 's/^:8080 {/:8082 {/' /etc/Caddyfile > /etc/Caddyfile.cookie"
inc "grep -q '^:8082 {' /etc/Caddyfile.cookie && ! grep -q 'header_up -Cookie' /etc/Caddyfile.cookie && grep -q 'header_up -Cookie' /etc/Caddyfile" \
    || fail "the cookie-forwarding Caddyfile was not derived as intended, or the example no longer strips cookies"
inc "caddy start --config /etc/Caddyfile.cookie --adapter caddyfile > /tmp/caddy3.log 2>&1" \
    || { inc "cat /tmp/caddy3.log"; fail "the third caddy would not start"; }
inc "for i in \$(seq 1 50); do curl -s -o /dev/null http://127.0.0.1:8082/ && exit 0; sleep 0.1; done; exit 0"
upgrade_status() {   # upgrade_status <port> <cookie bytes>: the status line's code, or 000
    inc "curl -s -o /dev/null -w '%{http_code}' --max-time 3 --http1.1 \
           -H 'Connection: Upgrade' -H 'Upgrade: websocket' \
           -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' -H 'Sec-WebSocket-Version: 13' \
           -H \"Cookie: consent=\$(head -c $2 /dev/zero | tr '\\0' x)\" \
           'http://127.0.0.1:$1/authd/v1?state=s9' || true"
}
SMALL=$(upgrade_status 8082 20)
BIG=$(upgrade_status 8080 6000)
CTRL=$(upgrade_status 8082 6000)
[ "$SMALL" = 101 ] || fail "an upgrade with a small cookie through the control Caddy answered $SMALL, not 101 -- the canary"
[ "$BIG" = 101 ] || { inc "tail -5 /tmp/authd.log"; fail "an upgrade carrying 6,000 bytes of cookies answered $BIG through the example configuration, not 101 (F271)"; }
[ "$CTRL" != 101 ] || fail "the same upgrade was answered 101 with header_up -Cookie removed: this check cannot fail"
echo "PASS: CADDY: an upgrade carrying 6,000 bytes of cookies is answered 101 through the example configuration, and $CTRL without its header_up -Cookie line (F271)"

# ------------------------- only this site's pages reach the daemon (F417)
#
# The daemon charges the client address's bucket per connection, so what
# Caddy forwards is what a third-party page can spend on the visitor's
# behalf. The example forwards a WebSocket upgrade whose Origin is the site's
# own, or that has none (a native client); everything else is answered 403 by
# Caddy and never reaches the daemon. The control is a fourth Caddy with the
# Origin condition taken out, through which the foreign upgrade IS answered.
inc "sed -e '/header Origin https/d' -e 's/^:8080 {/:8083 {/' /etc/Caddyfile > /etc/Caddyfile.anyorigin"
inc "grep -q '^:8083 {' /etc/Caddyfile.anyorigin && ! grep -q 'header Origin https' /etc/Caddyfile.anyorigin && grep -q 'header Origin https://authd.example.com' /etc/Caddyfile" \
    || fail "the any-origin Caddyfile was not derived as intended, or the example no longer names its Origin"
inc "caddy start --config /etc/Caddyfile.anyorigin --adapter caddyfile > /tmp/caddy4.log 2>&1" \
    || { inc "cat /tmp/caddy4.log"; fail "the fourth caddy would not start"; }
inc "for i in \$(seq 1 50); do curl -s -o /dev/null http://127.0.0.1:8083/ && exit 0; sleep 0.1; done; exit 0"
origin_status() {    # origin_status <port> <Origin value, or "" for none>
    inc "curl -s -o /dev/null -w '%{http_code}' --max-time 3 --http1.1 \
           -H 'Connection: Upgrade' -H 'Upgrade: websocket' \
           -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' -H 'Sec-WebSocket-Version: 13' \
           ${2:+-H 'Origin: $2'} 'http://127.0.0.1:$1/authd/v1?state=s9' || true"
}
seen() { inc "grep -c 'event=client-address' /tmp/authd.log || true"; }
OWN=$(origin_status 8080 https://authd.example.com)
NONE=$(origin_status 8080 "")
[ "$OWN" = 101 ] || fail "an upgrade from the site's own Origin answered $OWN, not 101 -- the canary"
[ "$NONE" = 101 ] || fail "an upgrade with no Origin (a native client) answered $NONE, not 101 -- the canary"
N0=$(seen)
FOREIGN=$(origin_status 8080 https://evil.example)
PLAIN=$(inc "curl -s -o /dev/null -w '%{http_code}' --max-time 3 'http://127.0.0.1:8080/authd/v1' || true")
N1=$(seen)
[ "$FOREIGN" = 403 ] || fail "an upgrade from another site's Origin answered $FOREIGN through the example configuration, not 403 (F417)"
[ "$PLAIN" = 403 ] || fail "a plain GET of /authd/v1 answered $PLAIN through the example configuration, not 403 (F417)"
[ "$N1" = "$N0" ] || fail "the daemon saw $((N1 - N0)) connection(s) for requests Caddy should have refused (F417)"
CTRL4=$(origin_status 8083 https://evil.example)
[ "$CTRL4" = 101 ] || fail "with the Origin condition removed the foreign upgrade answered $CTRL4, not 101: this check cannot fail"
echo "PASS: CADDY: another site's upgrade and a plain GET are answered 403 by Caddy and never reach the daemon; the site's own Origin and no Origin are served (F417)"

# V4-327 (F605): only GET /authd/v1 is the daemon's. A target that merely
# begins with it, and another method, used to be forwarded by `/authd/v1*`.
N2=$(seen)
EVIL=$(inc "curl -s -o /dev/null -w '%{http_code}' --max-time 3 --http1.1 \
           -H 'Connection: Upgrade' -H 'Upgrade: websocket' \
           -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' -H 'Sec-WebSocket-Version: 13' \
           -H 'Origin: https://authd.example.com' 'http://127.0.0.1:8080/authd/v1evil?state=s9' || true")
POSTED=$(inc "curl -s -o /dev/null -w '%{http_code}' --max-time 3 --http1.1 -X POST \
           -H 'Connection: Upgrade' -H 'Upgrade: websocket' \
           -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' -H 'Sec-WebSocket-Version: 13' \
           -H 'Origin: https://authd.example.com' 'http://127.0.0.1:8080/authd/v1?state=s9' || true")
# F615 (V4-329): and to the letter. Caddy's `path` ignores case, and it and
# `path_regexp` both match the decoded, cleaned path, so /AUTHD/V1,
# //authd/v1 and /%61uthd/v1 were the daemon's as well. (`path_regexp` was
# tried first, on the word of Caddy's documentation: this test refused it,
# with //authd/v1 answered 101.)
UPPER=$(inc "curl -s -o /dev/null -w '%{http_code}' --max-time 3 --http1.1 --path-as-is \
           -H 'Connection: Upgrade' -H 'Upgrade: websocket' \
           -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' -H 'Sec-WebSocket-Version: 13' \
           -H 'Origin: https://authd.example.com' 'http://127.0.0.1:8080/AUTHD/V1?state=s9' || true")
DOUBLED=$(inc "curl -s -o /dev/null -w '%{http_code}' --max-time 3 --http1.1 --path-as-is \
           -H 'Connection: Upgrade' -H 'Upgrade: websocket' \
           -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' -H 'Sec-WebSocket-Version: 13' \
           -H 'Origin: https://authd.example.com' 'http://127.0.0.1:8080//authd/v1?state=s9' || true")
ENCODED=$(inc "curl -s -o /dev/null -w '%{http_code}' --max-time 3 --http1.1 --path-as-is \
           -H 'Connection: Upgrade' -H 'Upgrade: websocket' \
           -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' -H 'Sec-WebSocket-Version: 13' \
           -H 'Origin: https://authd.example.com' 'http://127.0.0.1:8080/%61uthd/v1?state=s9' || true")
# F622 (V4-330): the absolute form, which a client sends to a forward proxy
# and never to a site. It is not the daemon's either: what is compared is the
# target as sent.
ABSOLUTE=$(inc "curl -s -o /dev/null -w '%{http_code}' --max-time 3 --http1.1 \
           --request-target 'http://127.0.0.1:8080/authd/v1?state=s9' \
           -H 'Connection: Upgrade' -H 'Upgrade: websocket' \
           -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' -H 'Sec-WebSocket-Version: 13' \
           -H 'Origin: https://authd.example.com' 'http://127.0.0.1:8080/' || true")
N3=$(seen)
[ "$ABSOLUTE" != 101 ] || fail "an upgrade whose target was in absolute form was relayed to the daemon (F622)"
[ "$ENCODED" != 101 ] || fail "an upgrade to /%61uthd/v1 was relayed to the daemon (F615)"
[ "$UPPER" != 101 ] || fail "an upgrade to /AUTHD/V1 was relayed to the daemon (F615)"
[ "$DOUBLED" != 101 ] || fail "an upgrade to //authd/v1 was relayed to the daemon (F615)"
[ "$EVIL" != 101 ] || fail "an upgrade to /authd/v1evil was relayed to the daemon (F605)"
[ "$POSTED" != 101 ] || fail "a POST upgrade to /authd/v1 was relayed to the daemon (F605)"
[ "$N3" = "$N2" ] || fail "the daemon saw $((N3 - N2)) connection(s) for /authd/v1evil, /AUTHD/V1, //authd/v1, /%61uthd/v1, an absolute-form target or a POST (F605, F615, F622)"
AGAIN=$(origin_status 8080 https://authd.example.com)
[ "$AGAIN" = 101 ] || fail "after those, the real upgrade answered $AGAIN, not 101 -- the canary (F605)"
echo "PASS: CADDY: only GET /authd/v1 is forwarded to the daemon; /authd/v1evil and a POST are not (F605), nor /AUTHD/V1, //authd/v1, /%61uthd/v1 (F615) and an absolute-form target (F622)"

# ---------------------------------------- the public journal (V4-13d, F14)
#
# deploy/RUNBOOK.md's public settings, behind the real Caddy: the same store,
# the daemon restarted with log_identities = hashed and log_client_ip =
# prefix. The login still works, the journal carries the device's pseudonym
# and the client's /24, and neither the handle nor the address appears.
# "Stopped" is the daemon's own event=stopped line, and a process that is gone
# or a zombie: it was started by a `docker exec` shell that has since exited,
# the container's PID 1 does not reap it, and kill -0 succeeds on a zombie.
inc "p=\$(cat /tmp/authd.pid); kill \$p; for i in \$(seq 1 100); do
       grep -q 'event=stopped' /tmp/authd.log &&
       { [ ! -e /proc/\$p ] || grep -q '^State:.*Z' /proc/\$p/status; } && exit 0; sleep 0.1; done; exit 1" \
    || { inc "tail -5 /tmp/authd.log; cat /proc/\$(cat /tmp/authd.pid)/status 2>/dev/null | head -3"; fail "the first daemon did not stop"; }
inc "cp /etc/authd.conf /etc/authd-public.conf && printf 'log_identities = hashed\nlog_client_ip = prefix\n' >> /etc/authd-public.conf"
inc "/src/b/apps/authd/mldsa-authd --config /etc/authd-public.conf > /tmp/authd-public.log 2>&1 &
     for i in \$(seq 1 100); do grep -q event=started /tmp/authd-public.log && exit 0; sleep 0.1; done; exit 1" \
    || { inc "cat /tmp/authd-public.log"; fail "the public-journal daemon did not start"; }
CODE2=$(inc "/src/b/apps/authd/authd_client login --handle $HANDLE \
        --key /run/dev/$HANDLE.ek --passphrase-file /run/dev.pass \
        --server-id authd --server-pub /run/mldsa-authd/server.pub \
        --port 8080 --ws --state s2 2>/tmp/login2.err") \
    || { inc "cat /tmp/login2.err; tail -20 /tmp/authd-public.log"; fail "the login through Caddy failed with the public journal"; }
[ "${#CODE2}" -eq 43 ] || fail "the public-journal login code is ${#CODE2} characters, expected 43"
IDH=$(inc "/src/b/apps/authd/authd_admin pseudonym --store /run/mldsa-authd/store.sqlite3 \
        --key /run/mldsa-authd/server.ek --passphrase-file /run/mldsa-authd/pass \
        --server-id authd --id $HANDLE") || fail "authd_admin pseudonym failed"
inc "grep -q -- '$IDH' /tmp/authd-public.log && grep -q 'src=127.0.0.0/24 ' /tmp/authd-public.log" \
    || { inc "cat /tmp/authd-public.log"; fail "the public journal lacks the pseudonym or the /24"; }
if inc "grep -q -- '$HANDLE' /tmp/authd-public.log || grep -q '127\\.0\\.0\\.1' /tmp/authd-public.log"; then
    inc "cat /tmp/authd-public.log"; fail "the public journal names the handle or the full address"
fi
echo "PASS: CADDY: the public journal -- a login through Caddy logs $IDH and 127.0.0.0/24, never the handle or the address"
echo "PASS: CADDY: all checks"
