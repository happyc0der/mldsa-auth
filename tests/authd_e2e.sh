#!/bin/sh
#
# Milestone A, end to end, with the SHIPPED binaries as real processes:
#
#   authd_admin init -> mldsa-authd -> authd_client keygen ->
#   authd_admin enroll-operator -> authd_client login ->
#   the Node site handler EXCHANGEs and VERIFYs -> the admin queries
#
# tests/test_authd_cli.c drives the same subcommands in-process to pin their
# refusal paths; this proves the daemon binary, the two CLIs and a site can
# actually perform a login between them. Nothing is written outside a mktemp
# directory, and every log is scanned for secrets at the end.
#
#   sh authd_e2e.sh <authd_admin> <authd_client> <mldsa-authd> [<node> <site.mjs> <recovery.mjs>]
set -eu

ADMIN="$1"
CLIENT="$2"
DAEMON="$3"
NODE="${4:-}"
SITE="${5:-}"
RECOVERY="${6:-}"

# Socket paths must fit sun_path -- 104 bytes on macOS, 108 on Linux -- and
# macOS mktemp -d lands under /var/folders/<...>, which is already ~50 of them.
# Flat, short names here, and NOT spec 16's directory layout, which would not
# fit. The daemon refuses a path that does not, so this would be a confusing
# start-up failure rather than a wrong answer; the guard below says which.
TMP=$(mktemp -d "${TMPDIR:-/tmp}/authd-e2e.XXXXXX")
if [ "${#TMP}" -gt 80 ]; then
    echo "SKIP: E2E: \$TMPDIR is ${#TMP} bytes, leaving no room for a Unix socket path"
    rm -rf "$TMP"
    exit 77                              # CTest: Skipped, not Passed (V4-229, F317)
fi

DPID=""
UPID=""
SUPID=""
RESTPID=""
LOCKPID=""
RU=""
cleanup() {
    set +e
    if [ -n "$DPID" ]; then kill "$DPID" 2>/dev/null || true; fi
    if [ -n "$UPID" ]; then kill "$UPID" 2>/dev/null || true; fi
    # A check that fails while one of these is up used to leave it running
    # (three such daemons were found hours after a campaign, V4-127). Their
    # variables are not cleared when a leg ends, so only a process that is
    # still this shell's child is signalled.
    # F666: and the process that holds the store's lock for leg 1d, which
    # would otherwise keep this test's output pipe open for two minutes.
    for p in "$SUPID" "$RESTPID" "$LOCKPID"; do
        [ -n "$p" ] || continue
        [ "$(ps -o ppid= -p "$p" 2>/dev/null | tr -d ' ')" = "$$" ] && kill "$p" 2>/dev/null || true
    done
    # V4-369 (F809): the two late-ROTATE legs stop their daemon (SIGSTOP)
    # from Python. Killed while it was stopped, Python's own clean-up never
    # ran, and the daemon, this shell's grandchild, stayed stopped. Each
    # leg writes its daemon's pid; one that is still the daemon is let go
    # and ended here. V4-370: the relay leg stops its CLIENT, which it now
    # names the same way (F815); a pid file is removed once its process
    # has been waited for, the name must be the program's exactly, and a
    # kill that fails (it exited meanwhile, or the pid is now someone
    # else's) does not end the clean-up under set -e (F816).
    for pf in "$TMP"/pystop-*.pid; do
        [ -f "$pf" ] || continue
        p=$(cat "$pf" 2>/dev/null) || p=""
        [ -n "$p" ] || continue
        c=$(ps -o comm= -p "$p" 2>/dev/null) || c=""
        c=${c##*/}
        if [ "$c" = "$(basename "$DAEMON")" ] || [ "$c" = "$(basename "$CLIENT")" ]; then
            kill -CONT "$p" 2>/dev/null || true
            kill "$p" 2>/dev/null || true
        fi
    done
    rm -rf "$TMP"
    if [ -n "$RU" ]; then rm -rf "$RU"; fi
}
trap cleanup EXIT INT TERM

fail() {
    echo "FAIL: $1"
    for f in "$TMP/authd.log" "$TMP/login.err" "$TMP/site.err" "$TMP/keygen.err"; do
        [ -f "$f" ] && { echo "--- $f"; cat "$f"; }
    done
    [ -f "$TMP/authd.conf" ] && { echo "--- config"; cat "$TMP/authd.conf"; }
    echo "--- $TMP"; ls -l "$TMP" || true
    exit 1
}

# ---------------------------------------------------------------- init

"$ADMIN" init --dir "$TMP/d" --server-id authd --passphrase-file "$TMP/d/pass" \
    > "$TMP/init.log" 2> "$TMP/init.err" || fail "init exited nonzero"
[ -f "$TMP/d/server.ek" ] || fail "init wrote no server.ek"
[ -f "$TMP/d/server.pub" ] || fail "init wrote no server.pub"
[ -f "$TMP/d/store.sqlite3" ] || fail "init wrote no store"

case "$(ls -l "$TMP/d/pass")" in
    -rw-------*) echo "PASS: E2E: the passphrase file is 0600" ;;
    *) fail "passphrase file mode is not 0600" ;;
esac
case "$(ls -l "$TMP/d/server.ek")" in
    -rw-------*) echo "PASS: E2E: server.ek is 0600" ;;
    *) fail "server.ek mode is not 0600" ;;
esac
case "$(ls -l "$TMP/d/store.sqlite3")" in
    -rw-------*) echo "PASS: E2E: the store is 0600, not the shell's umask" ;;
    *) fail "store mode is not 0600" ;;
esac

# Spec 12: server parameters are ops=4, mem=256 MiB, at header offsets 10 and
# 14, big-endian. Functionally invisible -- a key sealed at ops=3 opens exactly
# the same -- so nothing else in the tree would notice.
ops=$(od -An -tx1 -j 10 -N 4 "$TMP/d/server.ek" | tr -d ' \n')
mem=$(od -An -tx1 -j 14 -N 8 "$TMP/d/server.ek" | tr -d ' \n')
[ "$ops" = "00000004" ] || fail "server.ek opslimit is $ops, expected 00000004 (spec 12)"
[ "$mem" = "0000000010000000" ] || fail "server.ek memlimit is $mem, expected 256 MiB (spec 12)"
echo "PASS: E2E: server.ek carries the spec 12 server parameters (ops=4, mem=256 MiB)"

# Req 10: no plaintext secret key is written to disk by any daemon or CLI
# command. Every functional check in this script still passes if one is, which
# is exactly why it needs its own check.
found=""
for f in $(find "$TMP" -type f); do
    case "$(head -c 8 "$f" 2>/dev/null || true)" in
        MLDSASK1|MLDSASK2) found="$f" ;;
    esac
done
[ -z "$found" ] || fail "a plaintext MLDSASK file was written: $found (Req 10)"
echo "PASS: E2E: no plaintext secret-key file exists anywhere under the work directory"

# ------------------------------------------------------------- bad config

cat > "$TMP/bad.conf" <<EOF
store_path = $TMP/d/store.sqlite3
no_such_key = 1
EOF
rc=0
"$ADMIN" --check-config --config "$TMP/bad.conf" > /dev/null 2>&1 || rc=$?
[ "$rc" -eq 3 ] || fail "admin --check-config on a bad config exited $rc, expected exactly 3"
rc=0
"$DAEMON" --config "$TMP/bad.conf" --check-config > /dev/null 2>&1 || rc=$?
[ "$rc" -eq 3 ] || fail "daemon --check-config on a bad config exited $rc, expected exactly 3"
echo "PASS: E2E: both binaries report a configuration error as exit 3 (spec 13)"

# F236: a configuration that is refused for what it LACKS says what that is.
# Eight different omissions all printed "missing-required-key" and nothing
# else -- no key, no line -- among them the two settings the runbook's step 7
# tells the operator to edit. And two sockets given one path passed
# --check-config and then failed at start as "in-use", which the runbook
# explains as another daemon running.
cfg_says() {   # cfg_says <what the config lacks> <text the refusal must contain> <config body...>
    printf '%s\n' "$3" > "$TMP/lack.conf"
    for bin in "$ADMIN" "$DAEMON"; do
        rc=0
        if [ "$bin" = "$ADMIN" ]; then "$bin" --check-config --config "$TMP/lack.conf" > "$TMP/lack.out" 2>&1 || rc=$?
        else "$bin" --config "$TMP/lack.conf" --check-config > "$TMP/lack.out" 2>&1 || rc=$?; fi
        [ "$rc" -eq 3 ] || fail "a config with $1 exited $rc from $(basename "$bin"), expected 3 (F236)"
        grep -qF "$2" "$TMP/lack.out" \
            || { cat "$TMP/lack.out"; fail "a config with $1 was refused by $(basename "$bin") without naming it (F236)"; }
    done
}
LACK_BASE="store_path = $TMP/d/store.sqlite3
key_path = $TMP/d/server.ek
key_passphrase_file = $TMP/d/pass
server_id = authd"
cfg_says "no site_uids for its site socket" "missing-required-key: site_uids" "$LACK_BASE
listen_unix = $TMP/lk-p.sock
site_socket = $TMP/lk-s.sock"
cfg_says "proxy_protocol = v2 and no proxy_uids" "missing-required-key: proxy_uids" "$LACK_BASE
listen_unix = $TMP/lk-p.sock
proxy_protocol = v2"
cfg_says "no listener" "missing-required-key: listen_unix or listen_port" "$LACK_BASE"
cfg_says "no server_id" "missing-required-key: server_id" "store_path = $TMP/d/store.sqlite3
key_path = $TMP/d/server.ek
key_passphrase_file = $TMP/d/pass
listen_port = 20001"
cfg_says "one path for two sockets" "socket-paths-collide: site_socket and admin_socket" "$LACK_BASE
listen_unix = $TMP/lk-p.sock
site_socket = $TMP/lk-s.sock
site_uids = $(id -u)
admin_socket = $TMP/lk-s.sock
admin_uids = $(id -u)"
echo "PASS: E2E: a configuration refused for what it lacks names the setting, from both binaries; two sockets on one path are refused as a configuration error (F236)"

# ------------------------------------------- the config an operator copies
#
# deploy/authd.conf.example is what a deployment starts from, so its KEYS and
# VALUES are checked here. Only the paths are rewritten into $TMP -- those are
# deployment-specific by nature; everything else is exactly the file as
# shipped, which is the part that can rot when a key is renamed or a bound
# changes.
EX="$(cd "$(dirname "$0")/.." && pwd)/deploy/authd.conf.example"
if [ -f "$EX" ]; then
    mkdir -p "$TMP/ex"
    # The key and the passphrase file made above, copied: the daemon's
    # --check-config now looks at them as the start would (F337), and the two
    # empty files that stood here are, rightly, refused.
    cp -p "$TMP/d/server.ek" "$TMP/ex/server.ek"; cp -p "$TMP/d/pass" "$TMP/ex/pass"
    sed -e "s|/var/lib/mldsa-authd|$TMP/ex|g" \
        -e "s|^key_passphrase_file = .*|key_passphrase_file = $TMP/ex/pass|" \
        -e "s|/run/mldsa-authd|$TMP|g" \
        -e "s|^site_uids = .*|site_uids = $(id -u)|" \
        -e "s|^admin_uids = .*|admin_uids = $(id -u)|" \
        -e "s|^proxy_uids = .*|proxy_uids = $(id -u)|" \
        -e "s|^listen_port = .*|listen_port = 0|" "$EX" > "$TMP/ex.conf"
    "$DAEMON" --config "$TMP/ex.conf" --check-config > "$TMP/ex.out" 2>&1 \
        || { cat "$TMP/ex.out"; fail "deploy/authd.conf.example does not pass --check-config"; }
    # F420 (V4-306): with every uid list rewritten to this user, the site and
    # the proxy share a uid; --check-config still passes, and says so on
    # stderr, naming the uid. The example AS SHIPPED gives them a user each,
    # and is valid with no warning (the canary).
    grep -q "^mldsa-authd: warning: uid $(id -u) is in both site_uids and proxy_uids: " "$TMP/ex.out" \
        || { cat "$TMP/ex.out"; fail "--check-config did not warn that site_uids and proxy_uids share uid $(id -u) (F420)"; }
    # F545 (V4-314): and so does the administrator's form, which said only
    # "is valid" of the same file.
    "$ADMIN" --check-config --config "$TMP/ex.conf" > "$TMP/ex-admin.out" 2>&1 \
        || { cat "$TMP/ex-admin.out"; fail "authd_admin --check-config refuses the example with one uid"; }
    grep -q "warning: uid $(id -u) is in both site_uids and proxy_uids: " "$TMP/ex-admin.out" \
        || { cat "$TMP/ex-admin.out"; fail "authd_admin --check-config did not warn that site_uids and proxy_uids share a uid (F545)"; }
    sed -e "s|/var/lib/mldsa-authd|$TMP/ex|g" \
        -e "s|^key_passphrase_file = .*|key_passphrase_file = $TMP/ex/pass|" \
        -e "s|/run/mldsa-authd|$TMP|g" \
        -e "s|^listen_port = .*|listen_port = 0|" "$EX" > "$TMP/ex-shipped.conf"
    "$DAEMON" --config "$TMP/ex-shipped.conf" --check-config > "$TMP/ex-shipped.out" 2>&1 \
        || { cat "$TMP/ex-shipped.out"; fail "deploy/authd.conf.example, uids as shipped, does not pass --check-config"; }
    grep -q 'is valid' "$TMP/ex-shipped.out" \
        || { cat "$TMP/ex-shipped.out"; fail "the shipped example's --check-config did not say it is valid"; }
    if grep -q 'warning: uid' "$TMP/ex-shipped.out"; then
        cat "$TMP/ex-shipped.out"; fail "the shipped example gives the site and the proxy one uid (F420)"
    fi
    echo "PASS: E2E: --check-config warns, naming it, of a uid in both site_uids and proxy_uids, and the shipped example gives them a user each (F420)"
    # Gone at once: a second copy of the passphrase file is what the scan at
    # the end of this script is there to find.
    rm -f "$TMP/ex/server.ek" "$TMP/ex/pass"
    # F63: the file an operator copies must turn the rate limiter ON. A
    # default-shaped example would leave a deployment with a proxy-facing
    # listener, no client address and no complaint.
    grep -q 'proxy_protocol=v2' "$TMP/ex.out" \
        || { cat "$TMP/ex.out"; fail "the example config does not enable proxy_protocol=v2"; }
    echo "PASS: E2E: deploy/authd.conf.example validates and enables the rate limiter"
else
    fail "deploy/authd.conf.example is missing"
fi

# --------------------------------------------------------------- daemon

# The raw loopback listener is the operator's SSH-tunnel path (spec 7.1), and
# until V4-10b no test had ever driven it with the shipped client -- every leg
# here used --unix. A port derived from the pid keeps concurrent runs apart
# without needing the daemon to report one back.
#
# BELOW every ephemeral range (audit finding F84): the kernel hands out
# outgoing-connection ports from 32768-60999 on Linux and 49152-65535 on
# macOS, and a listener picked from inside that range can find its port
# already taken by some unrelated connection -- a start-up failure that looks
# like a flake. This was 40000 + pid % 20000, squarely inside Linux's range,
# and the one unexplained authd_e2e failure (nightly 36007850109, 1.24 s in:
# start-up) fits it. 20000-29999 is outside both.
PORT=$(( 20000 + ($$ % 10000) ))

cat > "$TMP/authd.conf" <<EOF
store_path = $TMP/d/store.sqlite3
key_path = $TMP/d/server.ek
key_passphrase_file = $TMP/d/pass
server_id = authd
listen_unix = $TMP/p.sock
listen_port = $PORT
# The DEPLOYED shape of the proxy-facing socket (spec 7.2): only the proxy's
# uid may connect, and it must state the client's address in a PROXY v2
# preamble before the client writes anything. Running the whole e2e this way
# means every leg below exercises the configuration an operator actually
# deploys, not a development one.
proxy_protocol = v2
proxy_uids = $(id -u)
rate_per_min = 60
rate_burst = 60
site_socket = $TMP/s.sock
admin_socket = $TMP/a.sock
site_uids = $(id -u)
admin_uids = $(id -u)
EOF
"$ADMIN" --check-config --config "$TMP/authd.conf" > /dev/null || fail "the generated config is invalid"

# F337: the daemon's own --check-config refuses the key and passphrase files
# the start would refuse, with the start's words and the start's exit 3. It
# said "is valid" of each of these, and the unit's ExecStartPre passed.
"$DAEMON" --config "$TMP/authd.conf" --check-config > "$TMP/cc.out" 2>&1 \
    || fail "the daemon's --check-config refuses the good configuration: $(cat "$TMP/cc.out")"
chmod 0640 "$TMP/d/server.ek"
rc=0; "$DAEMON" --config "$TMP/authd.conf" --check-config > "$TMP/cc.out" 2>&1 || rc=$?
chmod 0600 "$TMP/d/server.ek"
{ [ "$rc" -eq 3 ] && grep -q "server.ek: unsafe-permissions" "$TMP/cc.out"; } \
    || fail "--check-config on a group-readable server key: exit $rc, said: $(cat "$TMP/cc.out")"
ln -s "$TMP/d/pass" "$TMP/d/pass.lnk"
sed "s|^key_passphrase_file = .*|key_passphrase_file = $TMP/d/pass.lnk|" "$TMP/authd.conf" > "$TMP/lnk.conf"
rc=0; "$DAEMON" --config "$TMP/lnk.conf" --check-config > "$TMP/cc.out" 2>&1 || rc=$?
{ [ "$rc" -eq 3 ] && grep -q "pass.lnk: cannot-open" "$TMP/cc.out"; } \
    || fail "--check-config on a symlinked passphrase file: exit $rc, said: $(cat "$TMP/cc.out")"
rm -f "$TMP/d/pass.lnk" "$TMP/lnk.conf" "$TMP/cc.out"
"$DAEMON" --config "$TMP/authd.conf" --check-config > /dev/null 2>&1 || fail "--check-config no longer accepts the good configuration"
echo "PASS: E2E: --check-config refuses a group-readable key and a symlinked passphrase file as the start does, exit 3"

"$DAEMON" --config "$TMP/authd.conf" > "$TMP/authd.log" 2>&1 &
DPID=$!
# Readiness is the "started" event, which the daemon logs only after EVERY
# listener is registered. Polling for the socket FILE would race: bind() creates
# the path before listen() accepts on it.
i=0
while ! grep -q 'event=started' "$TMP/authd.log" 2>/dev/null; do
    i=$((i + 1))
    [ "$i" -gt 400 ] || kill -0 "$DPID" 2>/dev/null || fail "the daemon exited during start-up"
    [ "$i" -gt 400 ] && fail "the daemon never logged event=started"
    sleep 0.05
done
echo "PASS: E2E: the daemon started and registered every listener"
# F199 (V4-111): this store was made by `init`, so the daemon did not make it.
if grep -q 'store-created\|created a new, empty store' "$TMP/authd.log"; then
    fail "the daemon said it created a store that init had already made (F199)"
fi

# Spec 8: site.sock is 0660, admin.sock is 0600. The uid allowlist refuses a
# stranger either way, so nothing FUNCTIONAL changes if this is wrong -- only a
# direct mode assertion can tell.
case "$(ls -l "$TMP/a.sock")" in
    srw-------*) echo "PASS: E2E: admin.sock is 0600 (spec 8)" ;;
    *) fail "admin socket mode is not 0600" ;;
esac
case "$(ls -l "$TMP/s.sock")" in
    srw-rw----*) echo "PASS: E2E: site.sock is 0660 (spec 8)" ;;
    *) fail "site socket mode is not 0660" ;;
esac

"$ADMIN" list-users --socket "$TMP/a.sock" > "$TMP/users0.txt" || fail "list-users failed on a fresh store"
grep -q '^OK count=0' "$TMP/users0.txt" || fail "a fresh store did not report zero users"
echo "PASS: E2E: the admin socket answers on a fresh store"

# F130: a second daemon started on the SAME configuration while this one runs
# -- an operator debugging by hand, an overlapping restart -- fails, because its
# TCP port is taken. Its start-up cleanup used to unlink every Unix socket path
# in the configuration, opened or not, so the running daemon lost all three
# sockets and stayed up, unreachable, logging nothing.
rc=0
"$DAEMON" --config "$TMP/authd.conf" > "$TMP/second.log" 2>&1 || rc=$?
[ "$rc" -ne 0 ] || fail "a second daemon started on a configuration already in use"
for sk in p.sock s.sock a.sock; do
    [ -S "$TMP/$sk" ] || fail "a second daemon's failed start removed the running daemon's $sk (F130)"
done
"$ADMIN" list-users --socket "$TMP/a.sock" > /dev/null \
    || fail "the running daemon is unreachable after a second daemon failed to start (F130)"
echo "PASS: E2E: a second daemon on the same configuration fails and leaves the running one reachable"

# F204: the leg above is saved by the TCP port -- the second daemon fails at
# that bind before it reaches a Unix socket. With listen_port left at 0, which
# deploy/authd.conf.example offers, nothing failed: the second daemon unlinked
# the first one's three sockets, bound its own and started. The first stayed
# up and unreachable, and stopping the second removed the paths altogether.
cat > "$TMP/u.conf" <<EOF
store_path = $TMP/d/store.sqlite3
key_path = $TMP/d/server.ek
key_passphrase_file = $TMP/d/pass
server_id = authd
listen_unix = $TMP/up.sock
site_socket = $TMP/us.sock
admin_socket = $TMP/ua.sock
site_uids = $(id -u)
admin_uids = $(id -u)
EOF
wait_started() {    # <pid> <log>: 0 once the log has event=started, 1 if the process ended first
    i=0
    while ! grep -q 'event=started' "$2" 2>/dev/null; do
        i=$((i + 1))
        kill -0 "$1" 2>/dev/null || return 1
        [ "$i" -gt 400 ] && return 1
        sleep 0.05
    done
    return 0
}
"$DAEMON" --config "$TMP/u.conf" > "$TMP/u1.log" 2>&1 &
UPID=$!
wait_started "$UPID" "$TMP/u1.log" || fail "a daemon with no TCP listener did not start"
"$ADMIN" list-users --socket "$TMP/ua.sock" > /dev/null || fail "the Unix-only daemon's admin socket does not answer"
ino_before=$(ls -i "$TMP/ua.sock" | awk '{print $1}')
"$DAEMON" --config "$TMP/u.conf" > "$TMP/u2.log" 2>&1 &
U2=$!
if wait_started "$U2" "$TMP/u2.log"; then
    kill "$U2" 2>/dev/null || true
    wait "$U2" 2>/dev/null || true
    fail "a second daemon started on a Unix-only configuration already in use (F204)"
fi
rc=0
wait "$U2" || rc=$?
[ "$rc" -ne 0 ] || fail "a second daemon on a Unix-only configuration exited zero (F204)"
grep -q 'in-use' "$TMP/u2.log" || fail "the second daemon did not say the socket is in use (F204)"
for sk in up.sock us.sock ua.sock; do
    [ -S "$TMP/$sk" ] || fail "a second daemon removed the running daemon's $sk (F204)"
done
[ "$(ls -i "$TMP/ua.sock" | awk '{print $1}')" = "$ino_before" ] \
    || fail "the running daemon's admin socket was replaced by a second daemon (F204)"
"$ADMIN" list-users --socket "$TMP/ua.sock" > /dev/null \
    || fail "the running daemon is unreachable after a second daemon tried its sockets (F204)"
kill -0 "$UPID" 2>/dev/null || fail "the running daemon died when a second one tried its sockets (F204)"
echo "PASS: E2E: a second daemon on a Unix-only configuration is refused, and the running one still answers (F204)"

# The canary for that refusal: a daemon that was KILLED leaves its sockets
# behind with nothing listening, and those must still be replaced.
kill -9 "$UPID" 2>/dev/null || true
wait "$UPID" 2>/dev/null || true
[ -S "$TMP/ua.sock" ] || fail "a killed daemon left no socket behind: the canary has nothing to replace"
"$DAEMON" --config "$TMP/u.conf" > "$TMP/u3.log" 2>&1 &
UPID=$!
wait_started "$UPID" "$TMP/u3.log" || fail "a daemon did not start over the sockets a killed one left behind"
"$ADMIN" list-users --socket "$TMP/ua.sock" > /dev/null \
    || fail "the daemon that replaced a killed one's sockets does not answer"
kill "$UPID" 2>/dev/null || true
wait "$UPID" 2>/dev/null || true
UPID=""
echo "PASS: E2E: sockets left by a killed daemon are replaced -- the canary"

# A listener failure must run the cleanup epilogue, not return early. The real
# damage when it does not is the DECRYPTED server key left unwiped in secure
# memory -- which LSan would see, except LSan does not run under macOS ASan. The
# epilogue also closes and unlinks every socket it already opened, and that is
# observable on both platforms and true exactly when it ran.
#
# A regular file at the admin socket path passes every configuration check (its
# directory exists) and is then refused by listener_open_unix, which is a
# realistic leftover after a crash.
cat > "$TMP/bind.conf" <<EOF
store_path = $TMP/d/store.sqlite3
key_path = $TMP/d/server.ek
key_passphrase_file = $TMP/d/pass
server_id = authd
listen_unix = $TMP/bp.sock
site_socket = $TMP/bs.sock
admin_socket = $TMP/ba.sock
site_uids = $(id -u)
admin_uids = $(id -u)
EOF
printf 'not a socket\n' > "$TMP/ba.sock"
rc=0
"$DAEMON" --config "$TMP/bind.conf" > "$TMP/bind.log" 2>&1 || rc=$?
[ "$rc" -ne 0 ] || fail "the daemon started despite an unusable admin socket path"
grep -q 'admin socket' "$TMP/bind.log" || fail "the daemon did not name the admin socket it refused"
[ ! -e "$TMP/bs.sock" ] || fail "a listener failure left the site socket behind: the cleanup epilogue did not run"
[ ! -e "$TMP/bp.sock" ] || fail "a listener failure left the protocol socket behind: the cleanup epilogue did not run"
# F130: ...and the file it refused to bind over is NOT the daemon's to delete.
[ "$(cat "$TMP/ba.sock" 2>/dev/null)" = "not a socket" ] \
    || fail "the daemon deleted the file at the admin socket path that it refused to bind over (F130)"
rm -f "$TMP/ba.sock"
echo "PASS: E2E: a listener failure runs the cleanup epilogue that wipes the server key"

# V4-51: the daemon refuses to START on a file it cannot trust, and says why.
# V4-44's coverage found its passphrase, key and store refusals had run only
# through --check-config or not at all. Each case damages ONE copy of the
# server's files; the daemon must exit nonzero, name the file and the status,
# and leave no socket behind. The undamaged copies start (the canary).
mkdir "$TMP/su" && cp "$TMP/d/server.ek" "$TMP/su/server.ek" && cp "$TMP/d/pass" "$TMP/su/pass" \
    && chmod 0600 "$TMP/su/server.ek" "$TMP/su/pass" || fail "could not copy the server's files for the start-up leg"
su_conf() {
    cat > "$TMP/su.conf" <<EOF
store_path = $1
key_path = $2
key_passphrase_file = $3
server_id = authd
listen_unix = $TMP/su-p.sock
site_socket = $TMP/su-s.sock
admin_socket = $TMP/su-a.sock
site_uids = $(id -u)
admin_uids = $(id -u)
EOF
}
su_refused() {
    # In the background, with a deadline: a daemon that wrongly STARTS would
    # otherwise run forever, and a campaign would see a timeout, not a check.
    "$DAEMON" --config "$TMP/su.conf" > "$TMP/su.log" 2>&1 &
    supid=$!
    i=0
    while kill -0 "$supid" 2>/dev/null; do
        i=$((i + 1))
        if [ "$i" -gt 400 ]; then
            kill -TERM "$supid" 2>/dev/null; wait "$supid" 2>/dev/null || true
            fail "the daemon started with $2, and was still running 20 s later"
        fi
        sleep 0.05
    done
    rc=0
    wait "$supid" || rc=$?
    [ "$rc" -ne 0 ] || fail "the daemon started with $2"
    # F126 (V4-61): spec §13 -- 3 for a file the configuration names that
    # cannot be used as configured, 1 for an operation that failed.
    [ -z "${3:-}" ] || [ "$rc" -eq "$3" ] || fail "the daemon refused $2 with exit code $rc, expected $3 (spec §13, F126)"
    grep -qF "$1" "$TMP/su.log" || fail "the daemon refused $2 without saying '$1': $(cat "$TMP/su.log")"
    for s in su-p su-s su-a; do [ ! -e "$TMP/$s.sock" ] || fail "refusing $2 left $s.sock behind"; done
}
chmod 0644 "$TMP/su/pass"
su_conf "$TMP/su/store.sqlite3" "$TMP/su/server.ek" "$TMP/su/pass"
su_refused "passphrase file $TMP/su/pass: unsafe-permissions" "a group-readable passphrase file" 3
chmod 0600 "$TMP/su/pass"; chmod 0644 "$TMP/su/server.ek"
su_refused "$TMP/su/server.ek: unsafe-permissions" "a group-readable server key" 3
chmod 0600 "$TMP/su/server.ek"
# The start on the configuration --check-config refused above (F337). Here,
# after the two refusals above, so that a start which ignores a refused
# passphrase file fails at THEIR named checks first (campaigns v81, v86).
ln -s "$TMP/su/pass" "$TMP/su/pass.lnk"
su_conf "$TMP/su/store.sqlite3" "$TMP/su/server.ek" "$TMP/su/pass.lnk"
su_refused "passphrase file $TMP/su/pass.lnk: cannot-open" "a symlinked passphrase file" 3
rm -f "$TMP/su/pass.lnk"
printf 'not the passphrase\n' > "$TMP/su/wrongpass" && chmod 0600 "$TMP/su/wrongpass"
su_conf "$TMP/su/store.sqlite3" "$TMP/su/server.ek" "$TMP/su/wrongpass"
su_refused "$TMP/su/server.ek: decryption-failed" "the wrong passphrase" 3
printf 'this file is not a database, whatever its name says\n' > "$TMP/su/garbage.sqlite3"
su_conf "$TMP/su/garbage.sqlite3" "$TMP/su/server.ek" "$TMP/su/pass"
su_refused "$TMP/su/garbage.sqlite3: database-error" "a store file that is not a database" 1
# V4-251 (F362): and --check-config, which said "is valid" of that file and
# of a directory, says so first, in both binaries, exit 3. The start above
# still reports the store itself, exit 1.
for what in "$TMP/su/garbage.sqlite3|is not a store (not an SQLite database)" "$TMP/su|is not a regular file"; do
    su_conf "${what%%|*}" "$TMP/su/server.ek" "$TMP/su/pass"
    rc=0; "$DAEMON" --config "$TMP/su.conf" --check-config > "$TMP/sucheck.out" 2>&1 || rc=$?
    [ "$rc" -eq 3 ] && grep -qF "store_path = ${what%%|*}: ${what##*|}" "$TMP/sucheck.out" \
        || fail "the daemon's --check-config on a store_path that ${what##*|}: exit $rc, said: $(cat "$TMP/sucheck.out") (F362)"
    rc=0; "$ADMIN" --check-config --config "$TMP/su.conf" > "$TMP/sucheck.out" 2>&1 || rc=$?
    [ "$rc" -eq 3 ] && grep -qF "store_path = ${what%%|*}: ${what##*|}" "$TMP/sucheck.out" \
        || fail "authd_admin --check-config on a store_path that ${what##*|}: exit $rc, said: $(cat "$TMP/sucheck.out") (F362)"
done
echo "PASS: E2E: --check-config refuses a store_path that names a directory or a file that is not a database, exit 3 (F362)"
# V4-263 (F400): --check-config, in both its forms, refuses a socket path that
# holds something other than a socket. It called bind.conf valid, and the
# start further up then could not use it. (V4-267: this stood beside that
# start, AHEAD of the F362 checks above. A mutant that drops --check-config's
# extra checks then stopped here first, and campaign v147's ST4 and ST5,
# which name those checks, were reported as survivors in the nightly.)
printf 'not a socket\n' > "$TMP/ba.sock"
for form in daemon admin; do
    rc=0
    if [ "$form" = admin ]; then "$ADMIN" --check-config --config "$TMP/bind.conf" > "$TMP/bindcc.out" 2>&1 || rc=$?
    else "$DAEMON" --config "$TMP/bind.conf" --check-config > "$TMP/bindcc.out" 2>&1 || rc=$?; fi
    [ "$rc" -eq 3 ] || fail "$form --check-config on a socket path holding a regular file exited $rc, expected 3 (F400)"
    grep -q 'admin_socket' "$TMP/bindcc.out" && grep -q 'not a socket is already there' "$TMP/bindcc.out" \
        || fail "$form --check-config did not name the socket path that holds a regular file (F400): $(cat "$TMP/bindcc.out")"
done
rm -f "$TMP/ba.sock"
rc=0; "$DAEMON" --config "$TMP/bind.conf" --check-config > "$TMP/bindcc.out" 2>&1 || rc=$?
[ "$rc" -eq 0 ] || fail "--check-config refuses the same configuration with nothing at the socket path (the control): $(cat "$TMP/bindcc.out")"
echo "PASS: E2E: --check-config refuses a socket path that holds something other than a socket, as the start does (F400)"
su_conf "$TMP/su/store.sqlite3" "$TMP/su/server.ek" "$TMP/su/pass"
su_umask=$(umask); umask 022   # F200: the store this start creates must not take this
"$DAEMON" --config "$TMP/su.conf" > "$TMP/su-ok.log" 2>&1 &
SUPID=$!
umask "$su_umask"
i=0
while ! grep -q 'event=started' "$TMP/su-ok.log" 2>/dev/null; do
    i=$((i + 1))
    [ "$i" -gt 400 ] || kill -0 "$SUPID" 2>/dev/null || fail "the undamaged copies did not start (the canary): $(cat "$TMP/su-ok.log")"
    [ "$i" -gt 400 ] && fail "the undamaged copies never logged event=started (the canary)"
    sleep 0.05
done
kill -TERM "$SUPID"; wait "$SUPID" 2>/dev/null || true
# F199, F200 (V4-111): nothing was at $TMP/su/store.sqlite3, so that start
# CREATED the store -- the supported first start after keygen-server, and also
# what a mistyped store_path does. The daemon must say so, on stderr and as a
# warn event, and the file must be 0600 although that start's umask was 022.
# The next start finds the store there and says neither.
grep -qF "$TMP/su/store.sqlite3: created a new, empty store (no store was there)" "$TMP/su-ok.log" \
    || fail "a daemon that created its store did not say so on stderr (F199): $(cat "$TMP/su-ok.log")"
grep -q '^warn event=store-created$' "$TMP/su-ok.log" \
    || fail "a daemon that created its store did not log event=store-created at warn (F199): $(cat "$TMP/su-ok.log")"
[ "$(sed -n '/event=store-created/=' "$TMP/su-ok.log" | head -1)" -lt "$(sed -n '/event=started/=' "$TMP/su-ok.log" | head -1)" ] \
    || fail "event=store-created was not logged before event=started (F199)"
sumode=$(ls -l "$TMP/su/store.sqlite3" | cut -c1-10)
[ "$sumode" = "-rw-------" ] || fail "the store the daemon created is $sumode, not -rw------- (F200)"
"$DAEMON" --config "$TMP/su.conf" > "$TMP/su-ok2.log" 2>&1 &
SUPID=$!
i=0
while ! grep -q 'event=started' "$TMP/su-ok2.log" 2>/dev/null; do
    i=$((i + 1))
    [ "$i" -gt 400 ] || kill -0 "$SUPID" 2>/dev/null || fail "the second start on the created store failed: $(cat "$TMP/su-ok2.log")"
    [ "$i" -gt 400 ] && fail "the second start on the created store never logged event=started"
    sleep 0.05
done
kill -TERM "$SUPID"; wait "$SUPID" 2>/dev/null || true
if grep -q 'store-created\|created a new, empty store' "$TMP/su-ok2.log"; then
    fail "the second start on the same store said it created it again (F199)"
fi
# V4-251 (F361): a listener that cannot be opened, on a start that CREATED
# its store (the leg far above has the same failure on a store that
# existed). The
# store used to stay, and the next start found it and said nothing: the one
# warning that store_path may name the wrong file (F199) had gone to a start
# that never served. The store goes with the failed start, and the start
# that does serve creates it and says so.
mkdir -p "$TMP/fs" || fail "could not set up the failed-start directory"
cat > "$TMP/fs.conf" <<EOF
store_path = $TMP/fs/new.sqlite3
key_path = $TMP/su/server.ek
key_passphrase_file = $TMP/su/pass
server_id = authd
listen_unix = $TMP/fsp.sock
site_socket = $TMP/fss.sock
admin_socket = $TMP/fsa.sock
site_uids = $(id -u)
admin_uids = $(id -u)
EOF
printf 'not a socket\n' > "$TMP/fsa.sock"
rc=0
"$DAEMON" --config "$TMP/fs.conf" > "$TMP/fs1.log" 2>&1 || rc=$?
[ "$rc" -eq 1 ] || fail "a start that could not open its admin socket exited $rc, expected 1: $(cat "$TMP/fs1.log")"
grep -qF "$TMP/fs/new.sqlite3: created a new, empty store (no store was there)" "$TMP/fs1.log" \
    || fail "the failed start did not create its store, so this leg shows nothing: $(cat "$TMP/fs1.log")"
for f in "$TMP/fs/new.sqlite3" "$TMP/fs/new.sqlite3-wal" "$TMP/fs/new.sqlite3-shm"; do
    [ ! -e "$f" ] || fail "a start that failed after creating its store left $f behind (F361)"
done
grep -qF "$TMP/fs/new.sqlite3: this start created the store and did not get as far as serving it" "$TMP/fs1.log" \
    || fail "the failed start removed the store it created without saying so (F361): $(cat "$TMP/fs1.log")"
rm -f "$TMP/fsa.sock"
"$DAEMON" --config "$TMP/fs.conf" > "$TMP/fs2.log" 2>&1 &
SUPID=$!
i=0
while ! grep -q 'event=started' "$TMP/fs2.log" 2>/dev/null; do
    i=$((i + 1))
    [ "$i" -gt 400 ] || kill -0 "$SUPID" 2>/dev/null || fail "the start after the failed one did not come up: $(cat "$TMP/fs2.log")"
    [ "$i" -gt 400 ] && fail "the start after the failed one never logged event=started"
    sleep 0.05
done
kill -TERM "$SUPID"; wait "$SUPID" 2>/dev/null || true
grep -q '^warn event=store-created$' "$TMP/fs2.log" \
    || fail "the first start to serve a store the daemon created did not log event=store-created: an earlier, failed start had used the warning up (F361): $(cat "$TMP/fs2.log")"
# The control: a store that was already there is not the daemon's to remove.
printf 'not a socket\n' > "$TMP/fsa.sock"
rc=0
"$DAEMON" --config "$TMP/fs.conf" > "$TMP/fs3.log" 2>&1 || rc=$?
[ "$rc" -eq 1 ] && [ -s "$TMP/fs/new.sqlite3" ] \
    || fail "a failed start removed a store it had not created (exit $rc) (F361)"
if grep -q 'removed again' "$TMP/fs3.log"; then fail "a failed start on an existing store said it removed it (F361)"; fi
rm -f "$TMP/fsa.sock"
echo "PASS: E2E: a start that fails after creating its store takes the store with it, and the start that serves says it created one (F361)"
# V4-113: the line the runbook's step 9 and the rehearsal read. A daemon whose
# RLIMIT_MEMLOCK is below what its slots need must log memlock-limit at WARN,
# in exactly the form `warn event=memlock-limit need=<bytes>`, and say why on
# stderr; the unit tests pin the level function, and until now nothing pinned
# that the daemon's start uses it (the rehearsal's pattern was blind from
# V4-99 to V4-111, F201). Staged with a 1 MiB soft limit, which the default
# 256 slots do not fit on any page size. The need is THIS host's page x 2560
# (F403, V4-306): 10485760 on 4 KiB pages, 41943040 on this Mac's 16 KiB --
# read here with getconf, not from the daemon. A platform that will not lower
# the limit is a SKIP, said aloud.
ML_PAGE=$(getconf PAGESIZE)
case "$ML_PAGE" in ''|*[!0-9]*) fail "getconf PAGESIZE gave no page size: '$ML_PAGE'" ;; esac
ML_NEED=$((ML_PAGE * 2560))
if (ulimit -S -l 1024) 2>/dev/null; then
    (ulimit -S -l 1024; exec "$DAEMON" --config "$TMP/su.conf") > "$TMP/su-ml.log" 2>&1 &
    SUPID=$!
    i=0
    while ! grep -q 'event=started' "$TMP/su-ml.log" 2>/dev/null; do
        i=$((i + 1))
        [ "$i" -gt 400 ] || kill -0 "$SUPID" 2>/dev/null || fail "the daemon did not start under a 1 MiB memlock limit: $(cat "$TMP/su-ml.log")"
        [ "$i" -gt 400 ] && fail "the daemon under a 1 MiB memlock limit never logged event=started"
        sleep 0.05
    done
    kill -TERM "$SUPID"; wait "$SUPID" 2>/dev/null || true
    grep -q "^warn event=memlock-limit need=$ML_NEED\$" "$TMP/su-ml.log" \
        || fail "a daemon whose memlock limit is short did not log 'warn event=memlock-limit need=$ML_NEED' ($ML_PAGE-byte pages): $(cat "$TMP/su-ml.log")"
    grep -q "RLIMIT_MEMLOCK is 1048576 bytes but 256 slots need $ML_NEED ($ML_PAGE-byte page x 10 blocks" "$TMP/su-ml.log" \
        || fail "a daemon whose memlock limit is short did not say so on stderr, with both numbers and the page: $(cat "$TMP/su-ml.log")"
    echo "PASS: E2E: under a 1 MiB memlock limit the daemon starts, logs 'warn event=memlock-limit need=$ML_NEED' and names both numbers and the $ML_PAGE-byte page on stderr (F403)"
else
    echo "SKIP: E2E: this platform will not lower RLIMIT_MEMLOCK; the memlock-limit WARN line is not staged"
fi
# F205 (V4-120): the same for open files. Every slot is a descriptor; with too
# few the daemon stops accepting on every socket and used to say nothing. The
# default 256 + 8 slots need 296. Under a SOFT limit of 64 the daemon raises
# its own limit and the line is INFO; under a HARD limit of 64 it cannot, and
# must log `warn event=fd-limit need=296` and name the numbers on stderr.
start_limited() {    # <log>: waits for started, then stops the daemon
    i=0
    while ! grep -q 'event=started' "$1" 2>/dev/null; do
        i=$((i + 1))
        [ "$i" -gt 400 ] || kill -0 "$SUPID" 2>/dev/null || fail "the daemon did not start under a 64-descriptor limit: $(cat "$1")"
        [ "$i" -gt 400 ] && fail "the daemon under a 64-descriptor limit never logged event=started"
        sleep 0.05
    done
    kill -TERM "$SUPID"; wait "$SUPID" 2>/dev/null || true
}
if (ulimit -S -n 64) 2>/dev/null; then
    (ulimit -S -n 64; exec "$DAEMON" --config "$TMP/su.conf") > "$TMP/su-fs.log" 2>&1 &
    SUPID=$!
    start_limited "$TMP/su-fs.log"
    grep -q '^info event=fd-limit need=296$' "$TMP/su-fs.log" \
        || fail "a daemon that could raise its own descriptor limit did not log 'info event=fd-limit need=296' (F205): $(cat "$TMP/su-fs.log")"
    if grep -q 'RLIMIT_NOFILE' "$TMP/su-fs.log"; then
        fail "a daemon that could raise its own descriptor limit complained about it (F205)"
    fi
    (ulimit -S -n 64; ulimit -H -n 64; exec "$DAEMON" --config "$TMP/su.conf") > "$TMP/su-fh.log" 2>&1 &
    SUPID=$!
    start_limited "$TMP/su-fh.log"
    grep -q '^warn event=fd-limit need=296$' "$TMP/su-fh.log" \
        || fail "a daemon whose descriptor limit is short did not log 'warn event=fd-limit need=296' (F205): $(cat "$TMP/su-fh.log")"
    grep -q 'RLIMIT_NOFILE is 64 but max_slots = 256 and max_local_slots = 8 need 296 open files' "$TMP/su-fh.log" \
        || fail "a daemon whose descriptor limit is short did not say so on stderr, with the numbers (F205): $(cat "$TMP/su-fh.log")"
    echo "PASS: E2E: under a soft limit of 64 descriptors the daemon raises it and logs fd-limit at info; under a hard limit of 64 it logs 'warn event=fd-limit need=296' and names the numbers on stderr (F205)"
    # F207 (V4-123): what a short HARD limit does once connections arrive.
    # The daemon used to accept until accept() failed, and then the admin
    # socket was as dead as the rest: the operator could not ask it anything.
    # It must instead hold back enough descriptors for its own sockets: with
    # 64, that is 64 - 8 local - 32 = 24 connections, refused beyond that by
    # the slot table, and the admin socket answers throughout.
    # The handshake deadline is set well past the admin client's 10 s wait:
    # at the default the two are equal, so a daemon that HAD run out of
    # descriptors got some back just as the client gave up, and whether the
    # admin socket "answered" was a race (seen on Linux once F224 made the
    # deadline punctual).
    { cat "$TMP/su.conf"; printf 'handshake_timeout_ms = 60000\npre_hello_timeout_ms = 0\npre_hello_evict_grace_ms = 0\n'; } > "$TMP/su-fc.conf"
    (ulimit -S -n 64; ulimit -H -n 64; exec "$DAEMON" --config "$TMP/su-fc.conf") > "$TMP/su-fc.log" 2>&1 &
    SUPID=$!
    i=0
    while ! grep -q 'event=started' "$TMP/su-fc.log" 2>/dev/null; do
        i=$((i + 1))
        [ "$i" -gt 400 ] && fail "the daemon for the descriptor-cap leg never logged event=started: $(cat "$TMP/su-fc.log")"
        sleep 0.05
    done
    python3 - "$TMP/su-p.sock" "$TMP/su-fc.held" <<'PYEOF' &
import socket, sys, time
held = []
for _ in range(70):
    c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        c.connect(sys.argv[1])
        held.append(c)
    except OSError:
        pass
    time.sleep(0.01)
time.sleep(0.5)
open(sys.argv[2], "w").write("%d\n" % len(held))
time.sleep(600)
PYEOF
    HOLDPID=$!
    i=0
    while [ ! -s "$TMP/su-fc.held" ]; do
        i=$((i + 1))
        [ "$i" -gt 400 ] && { kill "$HOLDPID" "$SUPID" 2>/dev/null; fail "the 70 held connections for the descriptor-cap leg were never opened"; }
        sleep 0.05
    done
    rc=0
    "$ADMIN" list-users --socket "$TMP/su-a.sock" > /dev/null 2> "$TMP/su-fc.err" || rc=$?
    kill "$HOLDPID" 2>/dev/null; wait "$HOLDPID" 2>/dev/null || true
    kill -TERM "$SUPID"; wait "$SUPID" 2>/dev/null || true
    [ "$rc" -eq 0 ] \
        || fail "with 64 descriptors and 70 connections held, the admin socket did not answer (F207): $(cat "$TMP/su-fc.err")"
    if grep -q 'event=accept-failed' "$TMP/su-fc.log"; then
        fail "with 64 descriptors and 70 connections held, the daemon ran out of descriptors instead of refusing at its cap (F207)"
    fi
    [ "$(grep -c '^info event=accepted ' "$TMP/su-fc.log")" -eq 24 ] \
        || fail "with 64 descriptors the daemon did not accept exactly 24 connections (F207): $(grep -c '^info event=accepted ' "$TMP/su-fc.log")"
    grep -q '^warn event=accept-refused-no-slot$' "$TMP/su-fc.log" \
        || fail "connections beyond the descriptor cap were not refused with accept-refused-no-slot (F207)"
    grep -q 'at most 24 connections' "$TMP/su-fc.log" \
        || fail "a daemon whose descriptor limit is short did not say how many connections it will hold (F207): $(cat "$TMP/su-fc.log")"
    echo "PASS: E2E: under a hard limit of 64 descriptors and 70 held connections the daemon holds 24, refuses the rest with accept-refused-no-slot, never fails an accept(), and its admin socket answers (F207)"
else
    echo "SKIP: E2E: this platform will not lower RLIMIT_NOFILE; the fd-limit lines are not staged"
fi
# F206 (V4-121): SIGHUP. Its default action kills the process with no drain,
# and systemd counts death by SIGHUP as a clean exit, so Restart=on-failure
# leaves the service down. The daemon has no reload; it must say so and stay.
"$DAEMON" --config "$TMP/su.conf" > "$TMP/su-hup.log" 2>&1 &
SUPID=$!
i=0
while ! grep -q 'event=started' "$TMP/su-hup.log" 2>/dev/null; do
    i=$((i + 1))
    [ "$i" -gt 400 ] && fail "the daemon for the SIGHUP leg never logged event=started: $(cat "$TMP/su-hup.log")"
    sleep 0.05
done
kill -HUP "$SUPID"
i=0
while kill -0 "$SUPID" 2>/dev/null && ! grep -q 'event=sighup-ignored' "$TMP/su-hup.log"; do
    i=$((i + 1))
    [ "$i" -gt 100 ] && break
    sleep 0.05
done
kill -0 "$SUPID" 2>/dev/null || fail "a daemon sent SIGHUP died (F206): $(cat "$TMP/su-hup.log")"
grep -q '^warn event=sighup-ignored$' "$TMP/su-hup.log" \
    || fail "a daemon sent SIGHUP did not log 'warn event=sighup-ignored' (F206): $(cat "$TMP/su-hup.log")"
# A flag that is never cleared would log on every turn of the loop. Three
# requests force three turns (V4-327, F608): it was `sleep 1.3` for the one
# turn a second an idle loop makes, and a daemon scheduled 300 ms late had
# not yet made it (campaign v97, SH5).
for _hup in 1 2 3; do
    "$ADMIN" list-users --socket "$TMP/su-a.sock" > /dev/null 2>&1 || fail "the daemon did not answer after a SIGHUP (F206)"
done
[ "$(grep -c '^warn event=sighup-ignored$' "$TMP/su-hup.log")" -eq 1 ] \
    || fail "one SIGHUP was logged more than once (F206): $(cat "$TMP/su-hup.log")"
kill -HUP "$SUPID"
i=0
while [ "$(grep -c '^warn event=sighup-ignored$' "$TMP/su-hup.log")" -lt 2 ]; do
    i=$((i + 1))
    [ "$i" -gt 100 ] && fail "a second SIGHUP was not logged like the first (F206): $(cat "$TMP/su-hup.log")"
    sleep 0.05
done
kill -TERM "$SUPID"; wait "$SUPID" 2>/dev/null || true
grep -q '^info event=stopped accepted=' "$TMP/su-hup.log" \
    || fail "after a SIGHUP, SIGTERM no longer drains and stops the daemon -- the canary (F206): $(cat "$TMP/su-hup.log")"
echo "PASS: E2E: SIGHUP does not stop the daemon; each one is logged as 'warn event=sighup-ignored', and SIGTERM still drains and stops it (F206)"
# F219 (V4-137): a stop while the site is being answered. A handler queues
# its reply and the loop writes it on its next turn; the stop waited for the
# protocol connections alone, so a SIGTERM that landed during a handler ended
# the loop with the reply unsent. RECOVERY-USE for a user nobody enrolled
# costs one Argon2id computation (F143), which is the window: the request is
# sent, the signal follows a few milliseconds later, and the reply must still
# arrive.
#
# An attempt whose reply was already there before the signal proves nothing
# and is repeated ("void"); so is one whose signal beat the daemon to the
# request ("unserved").
#
# V4-181, F254: the gap was a fixed 20 ms, against a computation of about 40
# ms on a fast machine. On a loaded macOS runner the client's sleep overran
# it eight times out of eight and the leg failed with every attempt void. The
# gap now shrinks after each void attempt.
#
# V4-181, F255: "lost" (EOF, no reply) was repeated whatever had happened in
# the daemon, so a daemon that dropped the reply on seven stops out of eight
# passed. The daemon's own log now decides: if it logged the request
# (event=local-request cmd=RECOVERY-USE, written before the handler runs, and
# the handler runs to its reply without returning to the loop), it computed
# the reply and then lost it, and that is the failure this leg exists for.
# Only a request the daemon never logged is "unserved" and repeated.
f219_got=""
f219_seen=""
for f219_gap in 0.020 0.010 0.005 0.002 0.001 0.0005 0.005 0.002 0.001 0.0005 0.002 0.001; do
    "$DAEMON" --config "$TMP/su.conf" > "$TMP/su-dr.log" 2>&1 &
    SUPID=$!
    i=0
    while ! grep -q 'event=started' "$TMP/su-dr.log" 2>/dev/null; do
        i=$((i + 1))
        [ "$i" -gt 400 ] && fail "the daemon for the drain leg never logged event=started: $(cat "$TMP/su-dr.log")"
        sleep 0.05
    done
    python3 - "$TMP/su-a.sock" "$SUPID" "$f219_gap" "$TMP/su-dr.log" > "$TMP/su-dr.txt" <<'PYEOF' || fail "the drain leg's client failed: $(cat "$TMP/su-dr.txt")"
import os, signal, socket, sys, time
c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
c.connect(sys.argv[1])
# A cheap request first: once it is answered the connection is being served.
c.sendall(b"PING\n")
buf = b""
while not buf.endswith(b"\n"):
    d = c.recv(256)
    if not d:
        print("noping"); sys.exit(0)
    buf += d
c.sendall(b"RECOVERY-USE user=6e6f626f6479 code=0000000000000000\n")
# Wait until the daemon has logged local-request cmd=RECOVERY-USE (before Argon2id).
log_path = sys.argv[4]
deadline = time.monotonic() + 5.0
while time.monotonic() < deadline:
    try:
        if "event=local-request cmd=RECOVERY-USE " in open(log_path, "r", errors="replace").read():
            break
    except OSError:
        pass
    time.sleep(0.001)
time.sleep(float(sys.argv[3]))
c.setblocking(False)
try:
    early = c.recv(256)
except BlockingIOError:
    early = None
t0 = time.monotonic()
os.kill(int(sys.argv[2]), signal.SIGTERM)
if early is not None:
    print("void"); sys.exit(0)
c.setblocking(True)
c.settimeout(30)
got = b""
while not got.endswith(b"\n"):
    d = c.recv(256)
    if not d:
        break
    got += d
ms = int((time.monotonic() - t0) * 1000)
if got == b"ERR code=invalid\n":
    print("reply")
elif got == b"":
    print("lost %d" % ms)
else:
    print("other %r" % got)
PYEOF
    rc=0
    wait "$SUPID" || rc=$?
    [ "$rc" -eq 0 ] || fail "a daemon stopped while it was answering the site exited $rc, not 0 (F219): $(cat "$TMP/su-dr.log")"
    f219_got="$(cat "$TMP/su-dr.txt")"
    f219_seen="$f219_seen [$f219_got @$f219_gap]"
    case "$f219_got" in
        reply)
            if grep -qE '^info event=draining pending=[1-9]' "$TMP/su-dr.log"; then
                break
            fi
            f219_got=void ;;
        void) ;;
        lost*)
            if grep -q '^info event=local-request cmd=RECOVERY-USE ' "$TMP/su-dr.log"; then
                fail "a daemon stopped while it was answering the site never delivered the reply it had computed (F219): its log has the request and the client read EOF, on the first such attempt (F255); attempts:$f219_seen; its log: $(cat "$TMP/su-dr.log")"
            fi ;;
        *) fail "the drain leg's request was answered '$f219_got', not 'ERR code=invalid' (F219)" ;;
    esac
done
[ "$f219_got" = reply ] \
    || fail "a daemon stopped while it was answering the site never delivered the reply it had computed (F219); attempts:$f219_seen; the last daemon's log: $(cat "$TMP/su-dr.log")"
grep -qE '^info event=draining pending=[1-9]' "$TMP/su-dr.log" && grep -q '^info event=stopped accepted=' "$TMP/su-dr.log" \
    || fail "the daemon of the drain leg did not log draining and stopped (F219): $(cat "$TMP/su-dr.log")"
echo "PASS: E2E: a daemon sent SIGTERM while it is answering the site writes the reply before it stops (F219)"
# (This leg stands AFTER the F219 leg, V4-202: both check a daemon's exit
# status at a clean stop, and campaign v99's LF2 is credited to the F219
# leg's line. Standing before it, this one failed first and LF2 "survived"
# on the nightly for want of its named line.)
# V4-201, F280: the daemon started with standard input, output and error ALL
# closed. Without the fix its first open descriptors are 0, 1 and 2, and the
# first file it opens for writing is the store: every log line it "prints to
# standard error" is written into one of its own files. The daemon must
# serve, stop cleanly, and leave a store that still verifies and holds no log
# text.
"$DAEMON" --config "$TMP/su.conf" <&- >&- 2>&- &
SUPID=$!
i=0
while ! "$ADMIN" list-users --socket "$TMP/su-a.sock" > "$TMP/su-nofd.txt" 2> /dev/null; do
    i=$((i + 1))
    [ "$i" -gt 400 ] && fail "a daemon started with descriptors 0-2 closed never answered its admin socket (F280)"
    sleep 0.05
done
# What the running daemon has on 0, 1 and 2: /dev/null, three times. Looked at
# directly, because where a stray log line lands otherwise depends on the
# order the platform hands out descriptors (on macOS the leg below this found
# nothing with the fix removed).
if [ -d "/proc/$SUPID/fd" ]; then
    f280_fds="$(readlink "/proc/$SUPID/fd/0") $(readlink "/proc/$SUPID/fd/1") $(readlink "/proc/$SUPID/fd/2")"
elif command -v lsof > /dev/null 2>&1; then
    f280_fds=$(lsof -a -p "$SUPID" -d 0,1,2 -Fn 2> /dev/null | sed -n 's/^n//p' | tr '\n' ' ' | sed 's/ $//')
else
    f280_fds="/dev/null /dev/null /dev/null"
    echo "  (neither /proc nor lsof: the daemon's descriptors are not inspected here)"
fi
[ "$f280_fds" = "/dev/null /dev/null /dev/null" ] \
    || { kill -TERM "$SUPID"; fail "a daemon started with descriptors 0-2 closed has something other than /dev/null on them: '$f280_fds' (F280)"; }
kill -TERM "$SUPID"
rc=0
wait "$SUPID" || rc=$?
SUPID=""
[ "$rc" -eq 0 ] || fail "a daemon started with descriptors 0-2 closed exited $rc on SIGTERM (F280)"
f280_in=0
for f in "$TMP"/su/*; do
    [ -f "$f" ] || continue
    if grep -a -q -e 'event=started' -e 'event=listening' -e 'event=stopped' "$f"; then
        f280_in=1
        echo "  log text found in $f"
    fi
done
[ "$f280_in" -eq 0 ] || fail "a daemon started with standard error closed wrote its log into its own files (F280)"
"$ADMIN" audit-verify --store "$TMP/su/store.sqlite3" --key "$TMP/su/server.ek" \
    --passphrase-file "$TMP/su/pass" --server-id authd > "$TMP/su-nofd-av.txt" 2>&1 \
    || fail "after a daemon ran with descriptors 0-2 closed its store no longer verifies (F280): $(cat "$TMP/su-nofd-av.txt")"
echo "PASS: E2E: a daemon started with descriptors 0, 1 and 2 closed serves, stops with 0, and writes no log text into its store (F280)"
# F208 (V4-124): a loop that fails. The daemon logged error event=loop-failed
# and then exited 0, which systemd reads as a clean stop: Restart=on-failure
# left the service down. Linux's prlimit can stage it from outside -- poll()
# refuses more descriptors than RLIMIT_NOFILE allows, so lowering a running
# daemon's limit to 1 fails its next poll() -- and nothing portable can, so
# the leg is skipped elsewhere.
#
# The leak check is off for this one daemon. In an ASan build LeakSanitizer
# runs at exit and must open /proc/<pid>/task; under a limit of 1 it cannot,
# calls that a fatal error and exits 1 itself -- whatever main() returned. The
# leg then passed with the defect in place (campaign v99's LF1 survived in
# the first nightly). Every other daemon in this script keeps the leak check.
if [ "$(uname -s)" = Linux ] && command -v prlimit > /dev/null 2>&1; then
    ASAN_OPTIONS="${ASAN_OPTIONS:+$ASAN_OPTIONS:}detect_leaks=0" \
        "$DAEMON" --config "$TMP/su.conf" > "$TMP/su-lf.log" 2>&1 &
    SUPID=$!
    i=0
    while ! grep -q 'event=started' "$TMP/su-lf.log" 2>/dev/null; do
        i=$((i + 1))
        [ "$i" -gt 400 ] && fail "the daemon for the loop-failed leg never logged event=started: $(cat "$TMP/su-lf.log")"
        sleep 0.05
    done
    prlimit --pid "$SUPID" --nofile=1:1 \
        || fail "prlimit could not lower the running daemon's RLIMIT_NOFILE"
    i=0
    while kill -0 "$SUPID" 2>/dev/null; do
        i=$((i + 1))
        [ "$i" -gt 100 ] && { kill -KILL "$SUPID"; fail "a daemon whose poll() cannot succeed was still running after 5 s (F208): $(cat "$TMP/su-lf.log")"; }
        sleep 0.05
    done
    rc=0
    wait "$SUPID" || rc=$?
    grep -q '^error event=loop-failed$' "$TMP/su-lf.log" \
        || fail "a daemon whose poll() failed did not log 'error event=loop-failed' (F208): $(cat "$TMP/su-lf.log")"
    [ "$rc" -eq 1 ] \
        || fail "a daemon whose loop failed exited $rc, not 1: systemd would count that a clean stop and not restart it (F208)"
    grep -q '^info event=stopped accepted=' "$TMP/su-lf.log" \
        || fail "a daemon whose loop failed did not log its stopped lines (F208): $(cat "$TMP/su-lf.log")"
    grep -q 'Sanitizer' "$TMP/su-lf.log" \
        && fail "a sanitizer, not the daemon, ended the loop-failed leg, so its exit status proves nothing (F208): $(cat "$TMP/su-lf.log")"
    for s in su-p.sock su-a.sock; do
        [ ! -e "$TMP/$s" ] || fail "a daemon whose loop failed left $s behind (F208)"
    done
    # The canary: the same daemon, stopped by SIGTERM, exits 0.
    "$DAEMON" --config "$TMP/su.conf" > "$TMP/su-lf2.log" 2>&1 &
    SUPID=$!
    i=0
    while ! grep -q 'event=started' "$TMP/su-lf2.log" 2>/dev/null; do
        i=$((i + 1))
        [ "$i" -gt 400 ] && fail "the daemon for the loop-failed canary never logged event=started: $(cat "$TMP/su-lf2.log")"
        sleep 0.05
    done
    kill -TERM "$SUPID"
    rc=0
    wait "$SUPID" || rc=$?
    [ "$rc" -eq 0 ] || fail "a daemon stopped by SIGTERM exited $rc, not 0 -- the canary (F208)"
    grep -q 'event=loop-failed' "$TMP/su-lf2.log" \
        && fail "a daemon stopped by SIGTERM logged loop-failed -- the canary (F208)"
    echo "PASS: E2E: a daemon whose poll() fails logs 'error event=loop-failed', closes its sockets and exits 1, and one stopped by SIGTERM exits 0 (F208)"
else
    echo "SKIP: E2E: no Linux prlimit here, so a failing poll() is not staged (F208)"
fi
# F209 (V4-126): the watchdog. A daemon that hangs -- a loop that never
# returns to poll() -- stayed "active" under systemd for ever, and nobody
# could log in. The unit now sets WatchdogSec=, and the daemon must ping:
# WATCHDOG=1 to $NOTIFY_SOCKET at a quarter of $WATCHDOG_USEC. A datagram
# socket stands in for systemd's and stamps what arrives.
python3 - "$TMP/wd.sock" "$TMP/wd.got" <<'PYEOF' &
import socket, sys, time
s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
s.bind(sys.argv[1])
s.settimeout(60)
with open(sys.argv[2], "a", buffering=1) as f:
    while True:
        try:
            m = s.recv(256)
        except socket.timeout:
            break
        f.write("%d %s\n" % (int(time.monotonic() * 1000), m.decode("ascii", "replace")))
        if m == b"QUIT":
            break
PYEOF
WDPY=$!
i=0
while [ ! -S "$TMP/wd.sock" ]; do
    i=$((i + 1)); [ "$i" -gt 200 ] && fail "the stand-in notify socket never appeared"
    sleep 0.05
done
# 1.2 s: a ping every 300 ms, and a loop that must wake that often for it.
NOTIFY_SOCKET="$TMP/wd.sock" WATCHDOG_USEC=1200000 \
    "$DAEMON" --config "$TMP/su.conf" > "$TMP/su-wd.log" 2>&1 &
SUPID=$!
i=0
while [ "$(grep -c ' WATCHDOG=1$' "$TMP/wd.got" 2>/dev/null || true)" -lt 4 ]; do
    i=$((i + 1))
    if [ "$i" -gt 300 ]; then
        kill -TERM "$SUPID" 2>/dev/null || true
        fail "a daemon given WATCHDOG_USEC sent $(grep -c ' WATCHDOG=1$' "$TMP/wd.got" 2>/dev/null || true) WATCHDOG=1 in 15 s, not 4: systemd would kill it as hung, or it has no watchdog (F209): $(cat "$TMP/wd.got" 2>/dev/null)"
    fi
    sleep 0.05
done
kill -TERM "$SUPID"
if wait "$SUPID"; then rc=0; else rc=$?; fi
SUPID=""
[ "$rc" -eq 0 ] || fail "the watchdog daemon exited $rc on SIGTERM"
[ "$(sed -n 1p "$TMP/wd.got" | cut -d' ' -f2)" = "READY=1" ] \
    || fail "the first thing a watchdog daemon told systemd was not READY=1 (F209): $(cat "$TMP/wd.got")"
T1=$(grep ' WATCHDOG=1$' "$TMP/wd.got" | sed -n 1p | cut -d' ' -f1)
T4=$(grep ' WATCHDOG=1$' "$TMP/wd.got" | sed -n 4p | cut -d' ' -f1)
[ $((T4 - T1)) -lt 2000 ] \
    || fail "an idle daemon's four pings for a 1.2 s watchdog spanned $((T4 - T1)) ms, not under 2000: its loop does not wake for them (F209)"
# The canary: the same daemon with no WATCHDOG_USEC says READY=1 and no more.
: > "$TMP/wd.got"
NOTIFY_SOCKET="$TMP/wd.sock" "$DAEMON" --config "$TMP/su.conf" > "$TMP/su-wd2.log" 2>&1 &
SUPID=$!
i=0
while ! grep -q ' READY=1$' "$TMP/wd.got" 2>/dev/null; do
    i=$((i + 1)); [ "$i" -gt 400 ] && fail "the canary daemon never said READY=1: $(cat "$TMP/su-wd2.log")"
    sleep 0.05
done
sleep 2.5
kill -TERM "$SUPID"
if wait "$SUPID"; then :; fi
SUPID=""
[ "$(grep -c ' WATCHDOG=1$' "$TMP/wd.got" || true)" -eq 0 ] \
    || fail "a daemon with no WATCHDOG_USEC pinged a watchdog nobody set -- the canary (F209): $(cat "$TMP/wd.got")"
python3 -c 'import socket,sys; s=socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM); s.sendto(b"QUIT", sys.argv[1])' "$TMP/wd.sock"
wait "$WDPY" 2>/dev/null || true
rm -f "$TMP/wd.sock"
echo "PASS: E2E: a daemon given WATCHDOG_USEC says READY=1 and then WATCHDOG=1 at a quarter of it, waking for each; one given none sends none (F209)"
echo "PASS: E2E: a daemon that finds no store at store_path creates one and says so -- on stderr and as warn event=store-created, before started -- and creates it 0600 under a umask of 022; the next start on it says neither (F199, F200)"
echo "PASS: E2E: the daemon refuses to start on a group-readable passphrase file or server key, the wrong passphrase, or a store that is not a database -- naming the file and the status each time, with exit code 3 for the first three and 1 for the store, and leaving no socket; the undamaged copies start"

# ------------------------------------------------- keygen, enroll, login

head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$TMP/opass"
chmod 600 "$TMP/opass"
HANDLE=$("$CLIENT" keygen --dir "$TMP/dev" --passphrase-file "$TMP/opass" 2> "$TMP/keygen.err") \
    || fail "client keygen exited nonzero"
[ "${#HANDLE}" -eq 34 ] || fail "the handle is ${#HANDLE} bytes, expected 34 (spec 3.1)"
echo "PASS: E2E: authd_client keygen produced a 34-byte device handle"

# The handle on the command line is the authority; a .pub whose embedded id
# disagrees must be refused rather than silently enrolling a different device.
rc=0
"$ADMIN" enroll-operator --socket "$TMP/a.sock" --user alice --handle d1deadbeef \
    --pub "$TMP/dev/$HANDLE.pub" > /dev/null 2> "$TMP/mismatch.err" || rc=$?
[ "$rc" -eq 1 ] || fail "enroll-operator with a mismatched handle exited $rc, expected 1"
grep -q 'id-mismatch' "$TMP/mismatch.err" || fail "enroll-operator did not report id-mismatch"
echo "PASS: E2E: a .pub whose embedded id differs from --handle is refused"

"$ADMIN" enroll-operator --socket "$TMP/a.sock" --user alice --handle "$HANDLE" \
    --pub "$TMP/dev/$HANDLE.pub" --label "e2e laptop" > "$TMP/enroll.txt" \
    || fail "enroll-operator exited nonzero"
grep -q '^OK fp=' "$TMP/enroll.txt" || fail "enroll-operator did not return a fingerprint"
echo "PASS: E2E: the operator device is enrolled"
KEYGEN_FP=$(sed -nE 's/.*\(fp=([0-9a-f]{64})\).*/\1/p' "$TMP/keygen.err" | head -n 1)
[ -n "$KEYGEN_FP" ] || fail "client keygen did not print fp=<64-hex> on stderr (F897): $(cat "$TMP/keygen.err")"
grep -qF -- "--expect-fp $KEYGEN_FP" "$TMP/keygen.err" \
    || fail "client keygen did not print matching --expect-fp on stderr (F897): $(cat "$TMP/keygen.err")"
ENROLL_FP=$(sed -nE 's/^OK fp=([0-9a-f]{64}).*/\1/p' "$TMP/enroll.txt" | head -n 1)
[ "$KEYGEN_FP" = "$ENROLL_FP" ] \
    || fail "client keygen fp=$KEYGEN_FP did not match enroll-operator OK fp=$ENROLL_FP (F897)"
echo "PASS: E2E: authd_client keygen prints the key fingerprint matching enrollment (F897)"
# Keep a copy of the pre-rotation key: after the rotation it must NOT work.
cp "$TMP/dev/$HANDLE.ek" "$TMP/save-old.ek"
cp "$TMP/dev/$HANDLE.pub" "$TMP/save-old.pub"   # the public half of that key, for the F227 leg

# An administrative command must be unreachable from the site socket, and must
# say the same thing a nonsense command would -- so the site socket is not an
# oracle for which admin commands exist.
rc=0
"$ADMIN" list-users --socket "$TMP/s.sock" > /dev/null 2> "$TMP/notperm.err" || rc=$?
[ "$rc" -eq 1 ] || fail "an admin command on site.sock exited $rc, expected 1"
grep -q 'not-permitted' "$TMP/notperm.err" || fail "an admin command on site.sock was not refused"
echo "PASS: E2E: administrative commands are unreachable from the site socket (Req 11)"

CODE=$("$CLIENT" login --handle "$HANDLE" --key "$TMP/dev/$HANDLE.ek" \
        --passphrase-file "$TMP/opass" --server-id authd --server-pub "$TMP/d/server.pub" \
        --unix "$TMP/p.sock" --proxy-v2 2> "$TMP/login.err") || fail "client login exited nonzero"
# 32 bytes of base64url, unpadded, is exactly 43 characters from [A-Za-z0-9_-].
# Hex would be 64 and standard base64 would carry +, / or =.
[ "${#CODE}" -eq 43 ] || fail "the login code is ${#CODE} characters, expected 43 base64url"
case "$CODE" in
    *[!A-Za-z0-9_-]*) fail "the login code is not base64url: $CODE" ;;
esac
echo "PASS: E2E: a real post-quantum login produced a 43-character base64url code"

# The same login over the RAW loopback listener -- the operator's tunnel. The
# two transports differ only in how a frame reaches the wire (spec 7.1), so
# anything that works over one must work over the other, and nothing had ever
# checked the raw one with the shipped client.
CODEP=$("$CLIENT" login --handle "$HANDLE" --key "$TMP/dev/$HANDLE.ek" \
        --passphrase-file "$TMP/opass" --server-id authd --server-pub "$TMP/d/server.pub" \
        --port "$PORT" 2>> "$TMP/login.err") || fail "client login over the raw loopback listener exited nonzero"
[ "${#CODEP}" -eq 43 ] || fail "the raw-listener login code is ${#CODEP} characters, expected 43 base64url"
echo "PASS: E2E: the same login works over the raw loopback listener (the operator tunnel)"

# V4-194, F272: a login whose code could not be written is not a success. The
# code is single-use and the daemon has already issued it; the CLI printed it
# with an unchecked printf and exited 0. Here its standard output is a pipe
# whose reader has gone, with SIGPIPE ignored so that the write fails and the
# process lives to report it. (V4-201: this used to be `>&-`, which is a
# different defect with its own check below.)
# V4-339 (F659): with a pipe whose reading end is ALREADY closed when the
# command starts. This was `( ... ) | true`, which closes it when `true`
# exits: a command that wrote first wrote into the pipe's buffer, succeeded
# and exited 0. The login is slow enough never to have won that race;
# list-users, below, won it once on a CI runner (nightly 44633878594, the
# clean suite of campaign v178), and a clean tree failed.
stdout_gone() {
    python3 -I -c 'import os, signal, subprocess, sys
r, w = os.pipe()
os.close(r)
signal.signal(signal.SIGPIPE, signal.SIG_IGN)
sys.exit(subprocess.call(sys.argv[1:], stdout=w, restore_signals=False))' "$@"
}
rc=0
stdout_gone "$CLIENT" login --handle "$HANDLE" --key "$TMP/dev/$HANDLE.ek" \
    --passphrase-file "$TMP/opass" --server-id authd --server-pub "$TMP/d/server.pub" \
    --port "$PORT" 2> "$TMP/login-closed.err" || rc=$?
[ "$rc" -eq 1 ] && grep -q 'the login code could not be written' "$TMP/login-closed.err" \
    || fail "a login with its standard output closed exited $rc, expected 1 and a reason (F272): $(cat "$TMP/login-closed.err")"
echo "PASS: E2E: a login whose code cannot be written to standard output exits 1 and says so (F272)"

# V4-218, F295: the same for every other command whose result is what it
# prints. The admin tool wrote the daemon's answer with an unchecked fwrite
# and exited 0; keygen printed the new handle the same way.
rc=0
stdout_gone "$ADMIN" list-users --socket "$TMP/a.sock" 2> "$TMP/lu-closed.err" || rc=$?
[ "$rc" -eq 1 ] && grep -q 'its output could not be written' "$TMP/lu-closed.err" \
    || fail "list-users with its standard output gone exited $rc, expected 1 and a reason (F295): $(cat "$TMP/lu-closed.err")"
mkdir "$TMP/kg-closed"
rc=0
stdout_gone "$CLIENT" keygen --dir "$TMP/kg-closed" --passphrase-file "$TMP/opass" 2> "$TMP/kg-closed.err" || rc=$?
[ "$rc" -eq 1 ] && grep -q 'its output could not be written' "$TMP/kg-closed.err" \
    || fail "keygen with its standard output gone exited $rc, expected 1 and a reason (F295): $(cat "$TMP/kg-closed.err")"
echo "PASS: E2E: list-users and keygen exit 1 when what they print cannot be written (F295)"

# V4-201, F280: a CLI started with standard output CLOSED. The next descriptor
# it opened took the number 1: on Linux that was its connection to the daemon,
# the login code was printed INTO the connection, and the command exited 0
# (CI run 43648510791, every Linux job). Both CLIs now look before they open
# anything, and refuse.
rc=0
"$CLIENT" login --handle "$HANDLE" --key "$TMP/dev/$HANDLE.ek" \
    --passphrase-file "$TMP/opass" --server-id authd --server-pub "$TMP/d/server.pub" \
    --port "$PORT" 2> "$TMP/login-nofd1.err" >&- || rc=$?
[ "$rc" -eq 1 ] && grep -q 'standard output is closed' "$TMP/login-nofd1.err" \
    || fail "authd_client login started with standard output closed exited $rc, expected 1 and 'standard output is closed' (F280): $(cat "$TMP/login-nofd1.err")"
rc=0
"$ADMIN" list-users --socket "$TMP/a.sock" 2> "$TMP/admin-nofd1.err" >&- || rc=$?
[ "$rc" -eq 1 ] && grep -q 'standard output is closed' "$TMP/admin-nofd1.err" \
    || fail "authd_admin list-users started with standard output closed exited $rc, expected 1 and 'standard output is closed' (F280): $(cat "$TMP/admin-nofd1.err")"
"$ADMIN" list-users --socket "$TMP/a.sock" > "$TMP/admin-fd1.txt" 2>&- <&- \
    && grep -q '^END$' "$TMP/admin-fd1.txt" \
    || fail "authd_admin list-users with standard input and standard error closed did not list (F280)"
echo "PASS: E2E: a CLI started with standard output closed refuses with exit 1; with only standard input and error closed it works (F280)"

# Req 12, by execution: with proxy_protocol = v2 the daemon must refuse a
# connection that does not state a client address. Without this check every
# other --proxy-v2 leg above would still pass if the preamble were optional.
rc=0
"$CLIENT" login --handle "$HANDLE" --key "$TMP/dev/$HANDLE.ek" \
    --passphrase-file "$TMP/opass" --server-id authd --server-pub "$TMP/d/server.pub" \
    --unix "$TMP/p.sock" > /dev/null 2> "$TMP/nopreamble.err" || rc=$?
[ "$rc" -ne 0 ] || fail "a login with NO PROXY v2 preamble succeeded (Req 12 fails open)"
grep -q 'event=closed-protocol' "$TMP/authd.log" \
    || fail "the daemon did not log a protocol refusal for the missing preamble"
echo "PASS: E2E: a connection with no PROXY v2 preamble is refused (Req 12, fail closed)"

# A wrong pin must be refused. Without this, a login that never checked the
# server's signature would pass every other check in this file.
"$ADMIN" keygen-server --key "$TMP/other.ek" --pub "$TMP/other.pub" --server-id authd \
    --passphrase-file "$TMP/opass" > /dev/null 2>&1 || fail "could not make a decoy server key"
rc=0
"$CLIENT" login --handle "$HANDLE" --key "$TMP/dev/$HANDLE.ek" \
    --passphrase-file "$TMP/opass" --server-id authd --server-pub "$TMP/other.pub" \
    --unix "$TMP/p.sock" --proxy-v2 > /dev/null 2> "$TMP/wrongpin.err" || rc=$?
[ "$rc" -ne 0 ] || fail "login succeeded against the WRONG pinned server key"
echo "PASS: E2E: login refuses a ServerHello not signed by the pinned key (spec 4)"

# ----------------------------------------------------------- the site

if [ -n "$NODE" ] && [ -n "$SITE" ] && [ -x "$NODE" ]; then
    CODE2=$("$CLIENT" login --handle "$HANDLE" --key "$TMP/dev/$HANDLE.ek" \
            --passphrase-file "$TMP/opass" --server-id authd --server-pub "$TMP/d/server.pub" \
            --unix "$TMP/p.sock" --proxy-v2 2>> "$TMP/login.err") || fail "second login exited nonzero"
    TB1=$(date +%s)                # V4-378 (F881): this shell's clock BEFORE the exchange, for D5 below
    "$NODE" "$SITE" "$TMP/s.sock" "$CODE2" > "$TMP/site.txt" 2> "$TMP/site.err" \
        || fail "the site could not exchange the login code"
    TA1=$(date +%s)                # ... and after it
    grep -q '"role":"operator"' "$TMP/site.txt" || fail "the site did not receive an operator token"
    grep -q '"ttl":28800' "$TMP/site.txt" || fail "the operator token TTL is not 8 hours (spec 11)"
    echo "PASS: E2E: the site exchanged the code for a token, verified it, and logged it out"

    # V4-36 (CLAIMS D5): the REAL daemon's clock. Every expiry -- a login
    # code's 60 s, a token's TTL -- is now_unix plus a constant, and every C
    # test sets now_unix itself, so nothing had watched authd_main advance it.
    # A daemon whose loop stopped updating it would issue codes that never
    # expire, and every other check would pass. `issued` in an EXCHANGE reply
    # is that clock: a second exchange, 2 s of wall time later, must say so,
    # and both must agree with this shell's clock.
    #
    # V4-378 (F881): "agree" was |issued - T| <= 5 s, with T read AFTER the
    # site had made four more requests and exited. On 1 December 2026 a
    # runner took nine seconds over that for the second exchange, and
    # campaign v209's preflight failed on a daemon whose clock was right:
    # "issued ...3998 and ...4001 against this shell's ...3998 and ...4007".
    # Each issue time now has to lie between this shell's clock read BEFORE
    # its exchange and the one read AFTER it, a second either way. A daemon
    # on the wall clock cannot miss that however long anything takes, and
    # one that is not on it has nowhere wider to hide than before.
    ISSUED1=$(sed -n 's/.*"issued":\([0-9]*\).*/\1/p' "$TMP/site.txt")
    sleep 2
    CODE3=$("$CLIENT" login --handle "$HANDLE" --key "$TMP/dev/$HANDLE.ek" \
            --passphrase-file "$TMP/opass" --server-id authd --server-pub "$TMP/d/server.pub" \
            --unix "$TMP/p.sock" --proxy-v2 2>> "$TMP/login.err") || fail "third login exited nonzero"
    TB2=$(date +%s)
    "$NODE" "$SITE" "$TMP/s.sock" "$CODE3" > "$TMP/site3.txt" 2>> "$TMP/site.err" \
        || fail "the site could not exchange the third login code"
    TA2=$(date +%s)
    ISSUED2=$(sed -n 's/.*"issued":\([0-9]*\).*/\1/p' "$TMP/site3.txt")
    [ -n "$ISSUED1" ] && [ -n "$ISSUED2" ] || fail "an EXCHANGE reply carried no issued time"
    [ $((ISSUED2 - ISSUED1)) -ge 2 ] \
        || fail "the daemon's clock did not advance: a code exchanged 2 s later was issued at $ISSUED2, the first at $ISSUED1 (D5)"
    [ "$ISSUED1" -ge $((TB1 - 1)) ] && [ "$ISSUED1" -le $((TA1 + 1)) ] \
        && [ "$ISSUED2" -ge $((TB2 - 1)) ] && [ "$ISSUED2" -le $((TA2 + 1)) ] \
        || fail "the daemon's clock is not the wall clock: issued $ISSUED1 and $ISSUED2 against this shell's $TB1 to $TA1 and $TB2 to $TA2 (D5)"
    echo "PASS: E2E: the daemon's clock advances with the wall clock -- two exchanges $((ISSUED2 - ISSUED1)) s apart, each between this shell's clock before it and after it (D5)"
else
    echo "SKIP: E2E: node not found, so the EXCHANGE/VERIFY leg did not run"
fi

# ----------------------------------------------------------- recovery

# The device is lost. The user types a recovery code into the site, and a new
# device takes over the identity. No CLI drives this on purpose: spec 13 gives
# neither tool a recovery subcommand because the SITE is what a user reaches.
if [ -n "$NODE" ] && [ -n "$RECOVERY" ] && [ -x "$NODE" ]; then
    # An ordinary `user`, not the operator alice: recovery is what a member of
    # the public does on a website, and an operator's recovery is deliberately
    # NOT reachable from the site socket (asserted inside the script).
    BOB1=$("$CLIENT" keygen --dir "$TMP/bob" --passphrase-file "$TMP/opass" 2>> "$TMP/keygen.err") \
        || fail "keygen for bob's first device exited nonzero"
    BOB2=$("$CLIENT" keygen --dir "$TMP/bob2" --passphrase-file "$TMP/opass" 2>> "$TMP/keygen.err") \
        || fail "keygen for bob's replacement device exited nonzero"
    "$NODE" "$RECOVERY" "$TMP/s.sock" bob "$TMP/bob/$BOB1.pub" "$BOB1" \
        "$BOB2" "$TMP/bob2/$BOB2.pub" "$TMP/codes.txt" alice \
        > "$TMP/rec.txt" 2> "$TMP/rec.err" \
        || fail "the recovery flow failed: $(cat "$TMP/rec.err")"
    grep -q '"operator_recovery_refused_on_site":true' "$TMP/rec.txt" \
        || fail "an operator's recovery codes were mintable from the site socket (Req 11)"
    grep -q '"mangled_accepted":true' "$TMP/rec.txt" \
        || fail "a mistyped-but-equivalent recovery code was not accepted"
    grep -q '"ticket_single_use":true' "$TMP/rec.txt" || fail "the enrollment ticket was not single-use"
    grep -q '"code_single_use":true' "$TMP/rec.txt" || fail "the recovery code was not single-use"
    echo "PASS: E2E: a lost device was recovered with a mistyped code and a single-use ticket"

    # The whole point: the REPLACEMENT device can log in. Everything above
    # would pass if the enrollment had written a row nobody can authenticate
    # against, so this is the check that makes the leg mean something.
    RCODE=$("$CLIENT" login --handle "$BOB2" --key "$TMP/bob2/$BOB2.ek" \
            --passphrase-file "$TMP/opass" --server-id authd --server-pub "$TMP/d/server.pub" \
            --unix "$TMP/p.sock" --proxy-v2 2>> "$TMP/login.err") || fail "the recovered device could not log in"
    [ "${#RCODE}" -eq 43 ] || fail "the recovered device's login code is ${#RCODE} characters, expected 43"
    echo "PASS: E2E: the recovered device completes a real post-quantum login"

    # Spec 15 requires issue and use to be logged, and requires the CODE never
    # to be. Both halves, in that order -- the present canary first, so "no
    # code in the log" cannot pass because nothing was logged at all.
    grep -q 'recovery-issue' "$TMP/authd.log" || fail "the recovery issue was not logged at all"
    grep -q 'recovery-use' "$TMP/authd.log" || fail "the recovery use was not logged at all"
    # F380: in the form it was SENT, too. e2e_recovery.mjs types the first
    # code as a person would (lower case, a dash every four, o for 0 and l
    # for 1) and the daemon is handed exactly that, so a log line holding the
    # request's own bytes was invisible to a search for the canonical form.
    # Both forms, in any case; and each is first shown to be findable.
    typed_form() { printf '%s' "$1" | tr 'A-Z' 'a-z' | tr '01' 'ol' | sed 's/..../&-/g; s/-$//'; }
    ncodes=0
    while IFS= read -r c; do
        [ -n "$c" ] || continue
        ncodes=$((ncodes + 1))
        t=$(typed_form "$c")
        [ "$t" != "$c" ] && [ "${#t}" -gt "${#c}" ] || fail "the typed form of a recovery code is the code itself"
        for form in "$c" "$t"; do
            { tail -n 5 "$TMP/authd.log"; echo "info event=recovery-use detail=$form"; } > "$TMP/rc-planted.log"
            grep -qiF -- "$form" "$TMP/rc-planted.log" || fail "the recovery-code scan cannot find a code that is there"
            ! grep -qiF -- "$form" "$TMP/authd.log" || fail "a recovery code reached the daemon log: $form"
            for f in "$TMP/rec.err" "$TMP/login.err" "$TMP/keygen.err"; do
                [ -f "$f" ] || continue
                ! grep -qiF -- "$form" "$f" || fail "a recovery code reached $f"
            done
        done
    done < "$TMP/codes.txt"
    rm -f "$TMP/rc-planted.log"
    [ "$ncodes" -ge 2 ] || fail "the recovery-code scan had $ncodes code(s) to look for"
    echo "PASS: E2E: recovery issue and use are logged, and the codes never are (spec 15)"
else
    echo "SKIP: E2E: node not found, so the recovery leg did not run"
fi

# ----------------------------------------------------------- rotation

# The device replaces its key and keeps its identity, with the shipped
# binaries as real processes. The fingerprint the daemon reports is the
# independent witness: it comes out of the store, not out of the client.
FP_BEFORE=$("$ADMIN" list-devices --socket "$TMP/a.sock" --user alice | sed -n 's/.*fp=//p')
[ -n "$FP_BEFORE" ] || fail "could not read the device fingerprint before rotation"

"$CLIENT" rotate --handle "$HANDLE" --key "$TMP/dev/$HANDLE.ek" \
    --passphrase-file "$TMP/opass" --server-id authd --server-pub "$TMP/d/server.pub" \
    --unix "$TMP/p.sock" --proxy-v2 > "$TMP/rotate.txt" 2> "$TMP/rotate.err" \
    || fail "client rotate exited nonzero"

FP_AFTER=$("$ADMIN" list-devices --socket "$TMP/a.sock" --user alice | sed -n 's/.*fp=//p')
[ -n "$FP_AFTER" ] || fail "could not read the device fingerprint after rotation"
[ "$FP_BEFORE" != "$FP_AFTER" ] || fail "the active key did not change: rotation did nothing"
echo "PASS: E2E: rotation replaced the device's active key in the store"

# The handle is the identity, and it survives.
"$ADMIN" list-devices --socket "$TMP/a.sock" --user alice > "$TMP/devrot.txt" || fail "list-devices after rotation failed"
grep -q "$(printf '%s' "$HANDLE" | od -An -tx1 | tr -d ' \n')" "$TMP/devrot.txt" \
    || fail "the handle changed across the rotation"
grep -q '^OK count=1' "$TMP/devrot.txt" || fail "rotation created a second device instead of rotating one"
echo "PASS: E2E: the handle is unchanged and there is still exactly one device"

# The device's own .pub must name the NEW key, or the next administrator to
# enrol from it would install a key the server has already superseded.
# dd, not xxd: demo_e2e.sh avoids xxd on purpose -- it is a vim package, not a
# base tool, and is absent from minimal images. MLDSAPK1 is magic(8) +
# id_len(1) + id + pk(1952).
PUBFP=$(dd if="$TMP/dev/$HANDLE.pub" bs=1 skip=$((9 + ${#HANDLE})) count=1952 2>/dev/null \
        | shasum -a 256 | cut -d' ' -f1)
[ "$PUBFP" = "$FP_AFTER" ] || fail "the device .pub still names the OLD key after rotation"
echo "PASS: E2E: the device's .pub was updated to the new key"

# No .ek.next may survive a rotation the daemon acknowledged.
[ ! -e "$TMP/dev/$HANDLE.ek.next" ] || fail "an acknowledged rotation left .ek.next behind"
echo "PASS: E2E: no .ek.next survives an acknowledged rotation"

# The new key logs in.
"$CLIENT" login --handle "$HANDLE" --key "$TMP/dev/$HANDLE.ek" \
    --passphrase-file "$TMP/opass" --server-id authd --server-pub "$TMP/d/server.pub" \
    --unix "$TMP/p.sock" --proxy-v2 > "$TMP/code3.txt" 2>> "$TMP/login.err" \
    || fail "login with the rotated key failed"
[ "$(wc -c < "$TMP/code3.txt" | tr -d ' ')" -eq 44 ] || fail "the rotated key's login code is not 43 characters"
echo "PASS: E2E: the rotated key logs in"

# And the OLD key does not. A client cannot be TOLD its key is stale -- Req 6
# makes a superseded key look like an unknown one -- so what it observes is
# that no login code ever arrives.
cp "$TMP/dev/$HANDLE.ek" "$TMP/current.ek"
rc=0
"$CLIENT" login --handle "$HANDLE" --key "$TMP/save-old.ek" \
    --passphrase-file "$TMP/opass" --server-id authd --server-pub "$TMP/d/server.pub" \
    --unix "$TMP/p.sock" --proxy-v2 > /dev/null 2> "$TMP/oldkey.err" || rc=$?
[ "$rc" -ne 0 ] || fail "the SUPERSEDED key still obtained a login code: there is an overlap window"
echo "PASS: E2E: the superseded key gets no login code (no overlap window, spec 10.2)"

# ------------------------------------- rotation recovery, characterised
#
# client_resolve_key's .ek / .ek.next recovery (spec 10.2) had NO end-to-end
# test: this script only checked that no .next survived an acknowledged
# rotation. These three legs pin what the shipped client does TODAY, before
# V4-13a moves it onto a shared core -- so the refactor cannot change it
# unseen. They assert observed behaviour, not intended behaviour.
#
# State here: .ek holds the LIVE (rotated) key, save-old.ek the SUPERSEDED one.
hash_of() { shasum -a 256 "$1" | cut -d' ' -f1; }
EK="$TMP/dev/$HANDLE.ek"
NEXT="$TMP/dev/$HANDLE.ek.next"
LIVE_HASH=$(hash_of "$EK")
OLD_HASH=$(hash_of "$TMP/save-old.ek")

# 1. USE_EK: .ek is live and .ek.next was never committed. Login must succeed
#    on .ek, say so, and -- by design, "login should not delete files" --
#    leave .ek.next where it is.
cp "$TMP/save-old.ek" "$NEXT"; chmod 600 "$NEXT"
"$CLIENT" login --handle "$HANDLE" --key "$EK" \
    --passphrase-file "$TMP/opass" --server-id authd --server-pub "$TMP/d/server.pub" \
    --unix "$TMP/p.sock" --proxy-v2 > "$TMP/rec1.txt" 2> "$TMP/rec1.err" \
    || { cat "$TMP/rec1.err"; fail "recovery USE_EK: login with a stale .ek.next present exited nonzero"; }
[ "$(wc -c < "$TMP/rec1.txt" | tr -d ' ')" -eq 44 ] || fail "recovery USE_EK: no 43-character login code"
grep -q "is still the live key" "$TMP/rec1.err" || fail "recovery USE_EK: did not report .ek as the live key"
grep -q "has not been committed" "$TMP/rec1.err" || fail "recovery USE_EK: did not report .ek.next as not committed"
[ -e "$NEXT" ] || fail "recovery USE_EK: login DELETED .ek.next -- login must not delete files"
[ "$(hash_of "$EK")" = "$LIVE_HASH" ] || fail "recovery USE_EK: login changed .ek"
echo "PASS: E2E: recovery USE_EK -- a stale .ek.next is reported and left alone; .ek logs in"

# 1b, 1c (F225). The same state -- .ek live, a stale .ek.next -- and a login
#    that fails for a reason that has nothing to do with either key: the
#    wrong passphrase, then a daemon that is not there. Both were reported
#    as "neither authenticates ... an administrator must re-enrol this
#    device", which sends a user with a typo, or an operator with a stopped
#    daemon, to throw a working identity away.
head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$TMP/wpass"; chmod 600 "$TMP/wpass"
rc=0
"$CLIENT" login --handle "$HANDLE" --key "$EK" \
    --passphrase-file "$TMP/wpass" --server-id authd --server-pub "$TMP/d/server.pub" \
    --unix "$TMP/p.sock" --proxy-v2 > /dev/null 2> "$TMP/rec1b.err" || rc=$?
[ "$rc" -ne 0 ] || fail "recovery, wrong passphrase: login succeeded"
# F543 (V4-314): and it is 3, a file that could not be used. 1 means the
# daemon was asked (erratum 141), and here it was not.
[ "$rc" -eq 3 ] || fail "recovery, wrong passphrase: neither key file opened and the exit was not 3 (F543)"
[ -e "$NEXT" ] && [ "$(hash_of "$EK")" = "$LIVE_HASH" ] || fail "recovery, wrong passphrase: a key file was touched"
if grep -q "re-enrol" "$TMP/rec1b.err"; then
    cat "$TMP/rec1b.err"; fail "recovery, wrong passphrase: the client told the user to re-enrol the device (F225)"
fi
[ "$(grep -c "decryption-failed" "$TMP/rec1b.err")" -eq 2 ] \
    || { cat "$TMP/rec1b.err"; fail "recovery, wrong passphrase: the client did not say that each key file failed to decrypt (F225)"; }
grep -q "NOTHING has been deleted" "$TMP/rec1b.err" || fail "recovery, wrong passphrase: did not say that nothing was deleted"
rc=0
"$CLIENT" login --handle "$HANDLE" --key "$EK" \
    --passphrase-file "$TMP/opass" --server-id authd --server-pub "$TMP/d/server.pub" \
    --unix "$TMP/no-daemon.sock" --proxy-v2 > /dev/null 2> "$TMP/rec1c.err" || rc=$?
[ "$rc" -ne 0 ] || fail "recovery, no daemon: login succeeded"
[ -e "$NEXT" ] && [ "$(hash_of "$EK")" = "$LIVE_HASH" ] || fail "recovery, no daemon: a key file was touched"
if grep -q "re-enrol" "$TMP/rec1c.err"; then
    cat "$TMP/rec1c.err"; fail "recovery, no daemon: the client told the user to re-enrol the device (F225)"
fi
grep -q "cannot ask the daemon which key is live: cannot connect" "$TMP/rec1c.err" \
    || { cat "$TMP/rec1c.err"; fail "recovery, no daemon: the client did not say it could not connect (F225)"; }
grep -q "NOTHING has been deleted" "$TMP/rec1c.err" || fail "recovery, no daemon: did not say that nothing was deleted"
echo "PASS: E2E: recovery with a stale .ek.next -- a wrong passphrase and an unreachable daemon are each named, and neither is called a dead identity (F225)"

# 1d (V4-312, F431). The same state, and a daemon whose store will not take a
#    login code. It accepts .ek and cannot record the login; it used to close
#    the connection, the client counted that as .ek refused, .ek.next (the
#    superseded key) is refused, and the user was told to re-enrol a device
#    whose key is live. The daemon now answers ERROR(0x05) and the client says
#    that it could not be asked.
# V4-339 (F653): by a second connection HOLDING THE WRITE LOCK while the
# login runs. It was a planted trigger; the daemon no longer runs anything
# the file holds, so a trigger there does nothing. The daemon waits its busy
# timeout and the insert fails.
rm -f "$TMP/lock.held"
python3 -I -c 'import sqlite3, sys, time
c = sqlite3.connect(sys.argv[1], timeout=5, isolation_level=None)
c.execute("BEGIN IMMEDIATE")
open(sys.argv[2], "w").close()
time.sleep(120)' "$TMP/d/store.sqlite3" "$TMP/lock.held" &
LOCKPID=$!
i=0
while [ ! -e "$TMP/lock.held" ] && [ "$i" -lt 100 ]; do sleep 0.05; i=$((i + 1)); done
[ -e "$TMP/lock.held" ] || { kill "$LOCKPID" 2>/dev/null || true; fail "recovery, login not recorded: could not stage the store"; }
rc=0
"$CLIENT" login --handle "$HANDLE" --key "$EK" \
    --passphrase-file "$TMP/opass" --server-id authd --server-pub "$TMP/d/server.pub" \
    --unix "$TMP/p.sock" --proxy-v2 > /dev/null 2> "$TMP/rec1d.err" || rc=$?
kill "$LOCKPID" 2>/dev/null || fail "recovery, login not recorded: the lock was not held to the end"
wait "$LOCKPID" 2>/dev/null || true
[ "$rc" -ne 0 ] || fail "recovery, login not recorded: login succeeded with the store refusing the code"
[ -e "$NEXT" ] && [ "$(hash_of "$EK")" = "$LIVE_HASH" ] || fail "recovery, login not recorded: a key file was touched"
if grep -q "re-enrol" "$TMP/rec1d.err"; then
    cat "$TMP/rec1d.err"; fail "recovery, login not recorded: the client told the user to re-enrol the device (F431)"
fi
grep -q "cannot ask the daemon which key is live: the daemon could not record the login" "$TMP/rec1d.err" \
    || { cat "$TMP/rec1d.err"; fail "recovery, login not recorded: the client did not say the daemon could not record the login (F431)"; }
grep -q "NOTHING has been deleted" "$TMP/rec1d.err" || fail "recovery, login not recorded: did not say that nothing was deleted"
echo "PASS: E2E: recovery with a stale .ek.next -- a login the daemon could not record is named, and is not called a dead identity (F431)"

# 1e (V4-312, F451). A --key that cannot be used is a file the operator named:
#    exit 3, as an unusable --passphrase-file already was (spec 13, errata 51
#    and 82). It was 1, the status of a login the daemon refused. .ek.next is
#    moved aside so the ordinary path, not the recovery, opens the key.
mv "$NEXT" "$TMP/next.aside"
for leg in missing wrongpass; do
    case "$leg" in
    missing)   kf="$TMP/dev/no-such.ek"; pf="$TMP/opass"; want="io" ;;
    *)         kf="$EK";                 pf="$TMP/wpass"; want="decryption-failed" ;;
    esac
    rc=0
    "$CLIENT" login --handle "$HANDLE" --key "$kf" \
        --passphrase-file "$pf" --server-id authd --server-pub "$TMP/d/server.pub" \
        --unix "$TMP/p.sock" --proxy-v2 > /dev/null 2> "$TMP/rec1e.err" || rc=$?
    [ "$rc" -eq 3 ] || { cat "$TMP/rec1e.err"; fail "an unusable --key ($leg) exits $rc, not 3 (F451)"; }
    grep -q "$want" "$TMP/rec1e.err" || { cat "$TMP/rec1e.err"; fail "an unusable --key ($leg) is not named $want"; }
done
# F543 (V4-314): rotate locks the key's directory before it opens the key, so
# a --key in a directory that is not there failed at the lock, exit 1, where
# login with the same path exited 3.
rc=0
"$CLIENT" rotate --handle "$HANDLE" --key "$TMP/no-such-dir/$HANDLE.ek" \
    --passphrase-file "$TMP/opass" --server-id authd --server-pub "$TMP/d/server.pub" \
    --unix "$TMP/p.sock" --proxy-v2 > /dev/null 2> "$TMP/rec1f.err" || rc=$?
grep -q "cannot-lock-key-directory" "$TMP/rec1f.err" \
    || { cat "$TMP/rec1f.err"; fail "rotate with a --key in a missing directory did not fail at the lock"; }
[ "$rc" -eq 3 ] || { cat "$TMP/rec1f.err"; fail "rotate with a --key in a missing directory did not exit 3 (F543)"; }
# V4-317, review 69. Each of these runs with .ek.next still aside.
# F552: a flag given twice is usage, naming it; the last one used to win.
rc=0
"$CLIENT" login --handle "$HANDLE" --key "$TMP/dev/no-such.ek" --key "$EK" \
    --passphrase-file "$TMP/opass" --server-id authd --server-pub "$TMP/d/server.pub" \
    --unix "$TMP/p.sock" --proxy-v2 > /dev/null 2> "$TMP/rec1g.err" || rc=$?
[ "$rc" -eq 2 ] && grep -q -- "--key is given more than once" "$TMP/rec1g.err" \
    || { cat "$TMP/rec1g.err"; fail "login with --key twice was not refused as usage, naming the flag (F552): exit $rc"; }
rc=0
"$CLIENT" keygen --dir "$TMP/dup-a" --passphrase-file "$TMP/opass" --dir "$TMP/dup-b" > /dev/null 2> "$TMP/rec1g.err" || rc=$?
[ "$rc" -eq 2 ] && grep -q -- "--dir is given more than once" "$TMP/rec1g.err" && [ ! -e "$TMP/dup-a" ] && [ ! -e "$TMP/dup-b" ] \
    || { cat "$TMP/rec1g.err"; fail "keygen with --dir twice was not refused as usage with nothing written (F552): exit $rc"; }
# ... and a value spelled like a flag is a value (the canary): --unix --ws
# names a socket called --ws, which is not there, and that is what is said.
rc=0
"$CLIENT" login --handle "$HANDLE" --key "$EK" --ws \
    --passphrase-file "$TMP/opass" --server-id authd --server-pub "$TMP/d/server.pub" \
    --unix --ws > /dev/null 2> "$TMP/rec1g.err" || rc=$?
[ "$rc" -eq 1 ] && grep -q "cannot connect" "$TMP/rec1g.err" \
    || { cat "$TMP/rec1g.err"; fail "a value spelled like a flag was taken for a repeated flag (F552 canary): exit $rc"; }
# ... in either order (review 70): here the value comes BEFORE the flag it
# is spelled like. The walk skips a value when it looks back, too.
rc=0
"$CLIENT" login --handle "$HANDLE" --key "$EK" --unix --ws \
    --passphrase-file "$TMP/opass" --server-id authd --server-pub "$TMP/d/server.pub" \
    --ws > /dev/null 2> "$TMP/rec1g.err" || rc=$?
[ "$rc" -eq 1 ] && grep -q "cannot connect" "$TMP/rec1g.err" \
    || { cat "$TMP/rec1g.err"; fail "a value spelled like a later flag was taken for a repeated flag (F552 canary): exit $rc"; }
# F550: --state is held to the daemon's rule, '%', '+' and '#' included.
for ch in '%' '+' '#'; do
    rc=0
    "$CLIENT" login --handle "$HANDLE" --key "$EK" --state "a${ch}b" \
        --passphrase-file "$TMP/opass" --server-id authd --server-pub "$TMP/d/server.pub" \
        --unix "$TMP/p.sock" --proxy-v2 > /dev/null 2> "$TMP/rec1h.err" || rc=$?
    [ "$rc" -eq 2 ] && grep -q -- "--state is 1 to 64 printable ASCII characters" "$TMP/rec1h.err" \
        || { cat "$TMP/rec1h.err"; fail "--state with a '$ch' was not refused as usage, naming --state (F550): exit $rc"; }
done
# F551: a --server-pub that cannot be used is 3, like the key.
for sub in login rotate; do
    rc=0
    "$CLIENT" "$sub" --handle "$HANDLE" --key "$EK" \
        --passphrase-file "$TMP/opass" --server-id authd --server-pub "$TMP/d/no-such.pub" \
        --unix "$TMP/p.sock" --proxy-v2 > /dev/null 2> "$TMP/rec1i.err" || rc=$?
    [ "$rc" -eq 3 ] || { cat "$TMP/rec1i.err"; fail "$sub with a --server-pub that is not there did not exit 3 (F551): exit $rc"; }
done
# F553: rotate says why the session did not open. "The daemon was not reached"
# was its word for every failure before the daemon judged the key.
rc=0
"$CLIENT" rotate --handle "$HANDLE" --key "$EK" \
    --passphrase-file "$TMP/opass" --server-id authd --server-pub "$TMP/d/server.pub" \
    --unix "$TMP/no-daemon.sock" --proxy-v2 > /dev/null 2> "$TMP/rec1j.err" || rc=$?
[ "$rc" -eq 1 ] || { cat "$TMP/rec1j.err"; fail "rotate with no daemon did not exit 1: exit $rc"; }
grep -q "rotate: cannot connect: .*, so the new key was never sent; it is not kept" "$TMP/rec1j.err" \
    || { cat "$TMP/rec1j.err"; fail "rotate did not say why the session did not open (F553)"; }
[ ! -e "$NEXT" ] && [ "$(hash_of "$EK")" = "$LIVE_HASH" ] || fail "rotate with no daemon left a staged key or changed .ek"
mv "$TMP/next.aside" "$NEXT"
echo "PASS: E2E: a --key that is missing or does not open under the passphrase exits 3, as an unusable passphrase file does (F451, F543)"
echo "PASS: E2E: authd_client refuses a repeated flag and a --state the daemon would refuse, exits 3 for an unusable --server-pub, and rotate says why its session did not open (F550 to F553)"
rm -f "$NEXT"

# 2. REFUSE: neither file authenticates. Deleting either would be guessing
#    with the only copies of an identity, so NOTHING may be touched.
cp "$TMP/save-old.ek" "$EK"; chmod 600 "$EK"
cp "$TMP/save-old.ek" "$NEXT"; chmod 600 "$NEXT"
rc=0
"$CLIENT" login --handle "$HANDLE" --key "$EK" \
    --passphrase-file "$TMP/opass" --server-id authd --server-pub "$TMP/d/server.pub" \
    --unix "$TMP/p.sock" --proxy-v2 > /dev/null 2> "$TMP/rec2.err" || rc=$?
# The files FIRST: that nothing was deleted or changed is the property; the
# message saying so is only a report of it. fail() stops at the first
# failure, so this order decides which check a defect is caught by.
[ -e "$EK" ] && [ -e "$NEXT" ] || fail "recovery REFUSE: a key file was deleted when neither authenticated"
[ "$(hash_of "$EK")" = "$OLD_HASH" ] && [ "$(hash_of "$NEXT")" = "$OLD_HASH" ] \
    || fail "recovery REFUSE: a key file was modified when neither authenticated"
[ "$rc" -ne 0 ] || fail "recovery REFUSE: login succeeded although neither key is live"
grep -q "NOTHING has been deleted" "$TMP/rec2.err" || fail "recovery REFUSE: did not say that nothing was deleted"
# F225: THIS is the case the re-enrol advice belongs to -- the daemon was
# asked about both keys and refused both.
grep -q "neither .* authenticates.*an administrator must re-enrol this device" "$TMP/rec2.err" \
    || { cat "$TMP/rec2.err"; fail "recovery REFUSE: two keys the daemon refused were not reported as a device to re-enrol (F225)"; }
echo "PASS: E2E: recovery REFUSE -- neither key live, both files untouched"
# 2b (F225). .ek is refused by the daemon and .ek.next is not a key file at
#    all: the report must say which is which.
head -c 64 /dev/urandom > "$NEXT"; chmod 600 "$NEXT"
rc=0
"$CLIENT" login --handle "$HANDLE" --key "$EK" \
    --passphrase-file "$TMP/opass" --server-id authd --server-pub "$TMP/d/server.pub" \
    --unix "$TMP/p.sock" --proxy-v2 > /dev/null 2> "$TMP/rec2b.err" || rc=$?
[ "$rc" -ne 0 ] || fail "recovery, unreadable .ek.next: login succeeded"
grep -q "\.ek does not authenticate and .*\.ek\.next could not be opened" "$TMP/rec2b.err" \
    || { cat "$TMP/rec2b.err"; fail "recovery, unreadable .ek.next: the client did not say which file was refused and which would not open (F225)"; }
[ "$(hash_of "$EK")" = "$OLD_HASH" ] || fail "recovery, unreadable .ek.next: .ek was modified"
echo "PASS: E2E: recovery with an unreadable .ek.next -- the refused key and the unopenable file are told apart (F225)"

# 3. PROMOTE_NEXT: the server committed and the rename was interrupted --
#    .ek is stale, .ek.next is live. Login must finish the rename.
#    The device's .pub is as the interrupted rotation left it too: it names
#    the OLD key, because rotate publishes the new one only after the ACK it
#    never read (F227).
cp "$TMP/save-old.pub" "$TMP/dev/$HANDLE.pub"
cp "$TMP/current.ek" "$NEXT"; chmod 600 "$NEXT"
"$CLIENT" login --handle "$HANDLE" --key "$EK" \
    --passphrase-file "$TMP/opass" --server-id authd --server-pub "$TMP/d/server.pub" \
    --unix "$TMP/p.sock" --proxy-v2 > "$TMP/rec3.txt" 2> "$TMP/rec3.err" \
    || { cat "$TMP/rec3.err"; fail "recovery PROMOTE: login with a committed .ek.next exited nonzero"; }
[ "$(wc -c < "$TMP/rec3.txt" | tr -d ' ')" -eq 44 ] || fail "recovery PROMOTE: no 43-character login code"
grep -q "completed the interrupted rotation" "$TMP/rec3.err" || fail "recovery PROMOTE: did not report completing the rotation"
[ ! -e "$NEXT" ] || fail "recovery PROMOTE: .ek.next survived its own promotion"
[ "$(hash_of "$EK")" = "$LIVE_HASH" ] || fail "recovery PROMOTE: .ek does not hold the live key after promotion"
echo "PASS: E2E: recovery PROMOTE -- an interrupted rotation is completed by the next login"
# F227: completing the rotation completes ALL of it. The .pub is what an
# administrator enrols from; left naming the old key, the next enrolment of
# this device installs a key it no longer holds.
PUBFP=$(dd if="$TMP/dev/$HANDLE.pub" bs=1 skip=$((9 + ${#HANDLE})) count=1952 2>/dev/null \
        | shasum -a 256 | cut -d' ' -f1)
[ "$PUBFP" = "$FP_AFTER" ] \
    || fail "recovery PROMOTE: the device .pub still names the OLD key after the rotation was completed (F227)"
[ -z "$(ls "$TMP/dev" | grep newpub || true)" ] \
    || fail "recovery PROMOTE: a temporary .pub was left beside the key (F227)"
echo "PASS: E2E: recovery PROMOTE -- the device's .pub names the promoted key (F227)"

# The rotation is audited, and attributed to a user.
"$ADMIN" audit-tail --socket "$TMP/a.sock" --n 10 > "$TMP/audit2.txt" || fail "audit-tail after rotation failed"
grep -q 'event=key-rotate' "$TMP/audit2.txt" || fail "the rotation was not audited"
grep -q 'event=key-rotate user=[0-9a-f][0-9a-f]' "$TMP/audit2.txt" \
    || fail "the rotation audit row has no user attributed to it"
echo "PASS: E2E: the rotation is audited and attributed to its user"

# Spec 15: both fingerprints are logged, and neither is a secret.
grep -q "event=rotate-fp-old fp=$FP_BEFORE" "$TMP/authd.log" || fail "the daemon did not log the OLD fingerprint"
grep -q "event=rotate-fp-new fp=$FP_AFTER" "$TMP/authd.log" || fail "the daemon did not log the NEW fingerprint"
echo "PASS: E2E: the daemon logged both fingerprints (spec 15)"

# ------------------------------------------------------- admin queries

"$ADMIN" list-users --socket "$TMP/a.sock" > "$TMP/users.txt" || fail "list-users failed"
# alice (operator, enrolled by an administrator) plus, when the recovery leg
# ran, bob (user, created by the site's own first ENROLL -- spec 10.1).
if [ -n "$NODE" ] && [ -n "$RECOVERY" ] && [ -x "$NODE" ]; then
    grep -q '^OK count=2' "$TMP/users.txt" || fail "list-users did not report alice and bob"
    grep -q 'role=user' "$TMP/users.txt" || fail "bob was not created with the user role"
else
    grep -q '^OK count=1' "$TMP/users.txt" || fail "list-users did not report one user"
fi
grep -q 'role=operator' "$TMP/users.txt" || fail "alice is not an operator"
grep -q '^END$' "$TMP/users.txt" || fail "list-users did not terminate with END"

"$ADMIN" list-devices --socket "$TMP/a.sock" --user alice > "$TMP/devices.txt" || fail "list-devices failed"
grep -q '^DEVICE handle=' "$TMP/devices.txt" || fail "list-devices listed no device"
grep -q '^END$' "$TMP/devices.txt" || fail "list-devices did not terminate with END"

"$ADMIN" audit-tail --socket "$TMP/a.sock" --n 10 > "$TMP/audit.txt" || fail "audit-tail failed"
grep -q 'event=device-enroll' "$TMP/audit.txt" || fail "the enrollment was not audited"
grep -q '^END$' "$TMP/audit.txt" || fail "audit-tail did not terminate with END"
echo "PASS: E2E: list-users, list-devices and audit-tail all return complete lists"

# ------------------------------- two runs on one key file (V4-217, F293)
#
# rotate looked for .ek.next once, spent a key derivation opening .ek, and
# then deleted whatever .ek.next was there by then -- another run's freshly
# sealed key, if one had started in between. That run's ROTATE then committed
# and its rename found nothing: the key the daemon accepted was on no disk.
# Every run that may write beside the key now takes the directory's lock
# first, and says so when it has to wait.
rot() {
    "$CLIENT" rotate --handle "$HANDLE" --key "$TMP/dev/$HANDLE.ek" \
        --passphrase-file "$TMP/opass" --server-id authd --server-pub "$TMP/d/server.pub" \
        --unix "$TMP/p.sock" --proxy-v2
}
fp_now() { "$ADMIN" list-devices --socket "$TMP/a.sock" --user alice | sed -n 's/.*fp=//p'; }

# 1. Something else holds the lock: the rotation waits, and touches nothing.
FP_L0=$(fp_now)
python3 - "$TMP/dev" "$TMP/lk.held" "$TMP/lk.go" <<'PYEOF' &
import fcntl, os, sys, time
fd = os.open(sys.argv[1], os.O_RDONLY)
fcntl.flock(fd, fcntl.LOCK_EX)
open(sys.argv[2], "w").close()
end = time.time() + 180
while not os.path.exists(sys.argv[3]) and time.time() < end:
    time.sleep(0.05)
PYEOF
LKPY=$!
i=0
while [ ! -e "$TMP/lk.held" ] && [ "$i" -lt 200 ]; do sleep 0.05; i=$((i + 1)); done
[ -e "$TMP/lk.held" ] || fail "F293: the lock holder never took the lock"
rot > "$TMP/rotw.txt" 2> "$TMP/rotw.err" &
RWPID=$!
i=0
while ! grep -q "another run is using" "$TMP/rotw.err" 2>/dev/null && [ "$i" -lt 1200 ]; do
    kill -0 "$RWPID" 2>/dev/null || break
    sleep 0.05; i=$((i + 1))
done
if ! grep -q "another run is using" "$TMP/rotw.err"; then
    : > "$TMP/lk.go"; wait "$LKPY" 2>/dev/null || true; wait "$RWPID" 2>/dev/null || true
    cat "$TMP/rotw.err"
    fail "a rotation did not wait while another run held the key's directory (F293)"
fi
# It SAID it would wait; that it does is a separate fact, and the client
# says when the wait is over (V4-327, F608). This used to ask whether the
# rotation was still running five seconds later, which a rotation that did
# NOT wait also is on a slow machine (three key derivations and a session):
# campaign v132's KL3 then failed a later check under another name.
sleep 0.5
if grep -q "has finished; going on" "$TMP/rotw.err"; then
    : > "$TMP/lk.go"; wait "$LKPY" 2>/dev/null || true; wait "$RWPID" 2>/dev/null || true
    fail "a rotation announced that it would wait and then ran while the lock was held (F293)"
fi
kill -0 "$RWPID" 2>/dev/null || { : > "$TMP/lk.go"; wait "$LKPY" 2>/dev/null || true; cat "$TMP/rotw.err"; fail "F293: the waiting rotation exited while the lock was held"; }
[ ! -e "$TMP/dev/$HANDLE.ek.next" ] || fail "F293: a waiting rotation had already written .ek.next"
[ "$(fp_now)" = "$FP_L0" ] || fail "F293: a waiting rotation had already changed the active key"
: > "$TMP/lk.go"
wait "$LKPY" || fail "F293: the lock holder failed"
wait "$RWPID" || { cat "$TMP/rotw.err"; fail "F293: the rotation failed once the lock was free"; }
grep -q "has finished; going on" "$TMP/rotw.err" || { cat "$TMP/rotw.err"; fail "F293: the rotation that waited did not say when the wait ended (the canary)"; }
FP_L1=$(fp_now)
[ "$FP_L1" != "$FP_L0" ] || fail "F293: the rotation that waited did not rotate"
echo "PASS: E2E: a rotation waits while another run holds the key's directory, then completes (F293)"

# 1b. A login that finds a .ek.next decides what it is, and may finish a
#     rename: it waits for the same lock. (The file here is a copy of the live
#     key, so the answer is "never committed" and the login deletes nothing.)
rm -f "$TMP/lk.held" "$TMP/lk.go"
python3 - "$TMP/dev" "$TMP/lk.held" "$TMP/lk.go" <<'PYEOF' &
import fcntl, os, sys, time
fd = os.open(sys.argv[1], os.O_RDONLY)
fcntl.flock(fd, fcntl.LOCK_EX)
open(sys.argv[2], "w").close()
end = time.time() + 180
while not os.path.exists(sys.argv[3]) and time.time() < end:
    time.sleep(0.05)
PYEOF
LKPY=$!
i=0
while [ ! -e "$TMP/lk.held" ] && [ "$i" -lt 200 ]; do sleep 0.05; i=$((i + 1)); done
[ -e "$TMP/lk.held" ] || fail "F293: the second lock holder never took the lock"
cp "$TMP/dev/$HANDLE.ek" "$TMP/dev/$HANDLE.ek.next"; chmod 600 "$TMP/dev/$HANDLE.ek.next"
"$CLIENT" login --handle "$HANDLE" --key "$TMP/dev/$HANDLE.ek" \
    --passphrase-file "$TMP/opass" --server-id authd --server-pub "$TMP/d/server.pub" \
    --unix "$TMP/p.sock" --proxy-v2 > "$TMP/code-lw.txt" 2> "$TMP/login-lw.err" &
LWPID=$!
i=0
while ! grep -q "another run is using" "$TMP/login-lw.err" 2>/dev/null && [ "$i" -lt 1200 ]; do
    kill -0 "$LWPID" 2>/dev/null || break
    sleep 0.05; i=$((i + 1))
done
: > "$TMP/lk.go"
wait "$LKPY" || fail "F293: the second lock holder failed"
lw=0
wait "$LWPID" || lw=$?
grep -q "another run is using" "$TMP/login-lw.err" \
    || { cat "$TMP/login-lw.err"; fail "a login that found .ek.next did not wait for the run holding the key's directory (F293)"; }
[ "$lw" -eq 0 ] && [ "$(wc -c < "$TMP/code-lw.txt" | tr -d ' ')" -eq 44 ] \
    || { cat "$TMP/login-lw.err"; fail "F293: the login that waited did not then log in"; }
[ -e "$TMP/dev/$HANDLE.ek.next" ] || fail "F293: a login deleted .ek.next"
rm -f "$TMP/dev/$HANDLE.ek.next"
echo "PASS: E2E: a login that finds .ek.next waits for the lock too, and deletes nothing (F293)"

# 2. Two rotations started together: both complete, one after the other, and
#    the device still holds the key the daemon accepts.
rot > "$TMP/rota.txt" 2> "$TMP/rota.err" &
RAPID=$!
rot > "$TMP/rotb.txt" 2> "$TMP/rotb.err" &
RBPID=$!
ra=0; rb=0
wait "$RAPID" || ra=$?
wait "$RBPID" || rb=$?
[ "$ra" -eq 0 ] && [ "$rb" -eq 0 ] \
    || { cat "$TMP/rota.err" "$TMP/rotb.err"; fail "two rotations at once: exit $ra and $rb, not 0 and 0 (F293)"; }
[ ! -e "$TMP/dev/$HANDLE.ek.next" ] || fail "two rotations at once: .ek.next was left behind (F293)"
"$CLIENT" login --handle "$HANDLE" --key "$TMP/dev/$HANDLE.ek" \
    --passphrase-file "$TMP/opass" --server-id authd --server-pub "$TMP/d/server.pub" \
    --unix "$TMP/p.sock" --proxy-v2 > "$TMP/code-2rot.txt" 2> "$TMP/login-2rot.err" \
    || { cat "$TMP/login-2rot.err"; fail "two rotations at once: the device can no longer log in (F293)"; }
FP_L2=$(fp_now)
PUBFP=$(dd if="$TMP/dev/$HANDLE.pub" bs=1 skip=$((9 + ${#HANDLE})) count=1952 2>/dev/null \
        | shasum -a 256 | cut -d' ' -f1)
[ "$FP_L2" != "$FP_L1" ] && [ "$PUBFP" = "$FP_L2" ] \
    || fail "two rotations at once: the device's .pub does not name the daemon's active key (F293)"
[ -z "$(ls "$TMP/dev" | grep newpub || true)" ] || fail "two rotations at once: a temporary .pub was left (F293)"
echo "PASS: E2E: two rotations of one key at once both complete and the device still logs in (F293)"

rc=0
"$ADMIN" audit-tail --socket "$TMP/a.sock" --n 50 > /dev/null 2>&1 || rc=$?
[ "$rc" -eq 2 ] || fail "audit-tail --n 50 exited $rc, expected a usage error naming the bound"
# V4-186, F263: a count the CLI accepts is one the daemon accepts. `00005` is
# 5 to the CLI's check and five characters to the daemon, which allows four:
# it came back `refused: malformed`, the unexplained answer the CLI's check
# exists to prevent. The CLI now sends the number it parsed.
rc=0
"$ADMIN" audit-tail --socket "$TMP/a.sock" --n 00005 > "$TMP/audit0.txt" 2> "$TMP/audit0.err" || rc=$?
[ "$rc" -eq 0 ] && grep -q '^END$' "$TMP/audit0.txt" && [ "$(grep -c '^AUDIT ' "$TMP/audit0.txt")" -eq 5 ] \
    || fail "audit-tail --n 00005 exited $rc and did not list five entries (F263): $(cat "$TMP/audit0.err") $(head -3 "$TMP/audit0.txt")"
rc=0
"$ADMIN" backup --socket "$TMP/a.sock" --path relative.db > /dev/null 2>&1 || rc=$?
[ "$rc" -eq 2 ] || fail "backup with a relative path exited $rc, expected a usage error"
echo "PASS: E2E: out-of-range and relative arguments are refused before the socket"

"$ADMIN" backup --socket "$TMP/a.sock" --path "$TMP/backup.sqlite3" > /dev/null \
    || fail "backup failed"
[ -s "$TMP/backup.sqlite3" ] || fail "backup wrote no file"
# VACUUM INTO runs inside the daemon and takes the DAEMON'S umask. A backup is a
# byte-for-byte copy of the credential database, so its mode is not the umask's
# business.
case "$(ls -l "$TMP/backup.sqlite3")" in
    -rw-------*) echo "PASS: E2E: the backup is 0600, like the store it copies" ;;
    *) fail "the backup is not 0600" ;;
esac

# --------------- a store and a server key that do not belong together (F229)
#
# The audit chain is keyed from the store root key sealed in server.ek (spec
# 9.2). A daemon given a store that another server key wrote -- a backup
# restored beside a newly made key, a mistyped key_path -- used to start,
# refuse every client (they pin the other key) and append its own entries to
# a chain it could not verify, which no key verifies afterwards. It must not
# start. The canary is the same backup beside its OWN key: that is a restore
# onto a new host, it starts, and the device enrolled above logs in.
"$ADMIN" init --dir "$TMP/fk" --server-id authd --passphrase-file "$TMP/fk/pass" \
    > /dev/null 2>&1 || fail "could not make a second server key for the foreign-store leg"
cp "$TMP/backup.sqlite3" "$TMP/fk/foreign.sqlite3" && chmod 0600 "$TMP/fk/foreign.sqlite3" \
    || fail "could not copy the backup for the foreign-store leg"
su_conf "$TMP/fk/foreign.sqlite3" "$TMP/fk/server.ek" "$TMP/fk/pass"
su_refused "$TMP/fk/foreign.sqlite3: audit-chain-corrupt" "a store whose audit chain another server key wrote (F229)" 1
grep -qF "not written under this server key" "$TMP/su.log" \
    || fail "the daemon refused a foreign store without saying what was wrong with it (F229): $(cat "$TMP/su.log")"
cp "$TMP/backup.sqlite3" "$TMP/su/restored.sqlite3" && chmod 0600 "$TMP/su/restored.sqlite3" \
    || fail "could not copy the backup for the restore canary"
su_conf "$TMP/su/restored.sqlite3" "$TMP/su/server.ek" "$TMP/su/pass"
"$DAEMON" --config "$TMP/su.conf" > "$TMP/su-rest.log" 2>&1 &
SUPID=$!
i=0
while ! grep -q 'event=started' "$TMP/su-rest.log" 2>/dev/null; do
    i=$((i + 1))
    [ "$i" -gt 400 ] || kill -0 "$SUPID" 2>/dev/null || fail "a backup beside its own server key did not start (the F229 canary): $(cat "$TMP/su-rest.log")"
    [ "$i" -gt 400 ] && fail "a backup beside its own server key never logged event=started (the F229 canary)"
    sleep 0.05
done
"$CLIENT" login --handle "$HANDLE" --key "$TMP/dev/$HANDLE.ek" \
    --passphrase-file "$TMP/opass" --server-id authd --server-pub "$TMP/d/server.pub" \
    --unix "$TMP/su-p.sock" > "$TMP/rest-code.txt" 2> "$TMP/rest-login.err" \
    || { cat "$TMP/rest-login.err"; fail "the enrolled device could not log in to a backup restored beside its own server key (the F229 canary)"; }
[ "$(wc -c < "$TMP/rest-code.txt" | tr -d ' ')" -eq 44 ] || fail "the restored daemon issued no 43-character login code"
kill -TERM "$SUPID"; wait "$SUPID" 2>/dev/null || true
echo "PASS: E2E: a store whose audit chain another server key wrote is refused at start, by name, with exit 1; the same backup beside its own key starts and the enrolled device logs in (F229)"

# ------------------------------------------ revocation, end to end (V4-15a)
#
# Req 9 through the shipped binaries. Until V4-15a nothing in this script
# revoked anything (CLAIMS D9): a user disabled with the operator's own tool,
# and a device revoked the way a site revokes one, must each refuse the NEXT
# login -- and re-enabling must restore it, so the refusal is the status and
# not a broken identity. dave is an identity of his own, placed after the
# counts above so they are untouched.
DAVE=$("$CLIENT" keygen --dir "$TMP/dave" --passphrase-file "$TMP/opass" 2>> "$TMP/keygen.err") \
    || fail "keygen for dave exited nonzero"
"$ADMIN" enroll-operator --socket "$TMP/a.sock" --user dave --handle "$DAVE" \
    --pub "$TMP/dave/$DAVE.pub" > /dev/null || fail "enroll-operator dave failed"
dave_login() {
    "$CLIENT" login --handle "$DAVE" --key "$TMP/dave/$DAVE.ek" \
        --passphrase-file "$TMP/opass" --server-id authd --server-pub "$TMP/d/server.pub" \
        --unix "$TMP/p.sock" --proxy-v2 > /dev/null 2>> "$TMP/login.err"
}
dave_login || fail "dave could not log in before any revocation (the canary)"
"$ADMIN" disable-user --socket "$TMP/a.sock" --user dave --reason "e2e" > /dev/null \
    || fail "disable-user dave failed"
grep -q 'event=user-disabled' "$TMP/authd.log" || fail "the daemon did not log the user-disabled event"
rc=0; dave_login || rc=$?
[ "$rc" -ne 0 ] || fail "a DISABLED user still obtained a login code (Req 9)"
"$ADMIN" enable-user --socket "$TMP/a.sock" --user dave > /dev/null || fail "enable-user dave failed"
dave_login || fail "re-enabled, dave still cannot log in: the refusal was not the user's status"
echo "PASS: E2E: a disabled user is refused, and the same identity logs in again once re-enabled"
if [ -n "$NODE" ] && [ -n "$SITE" ] && [ -x "$NODE" ]; then
    # dave is an operator, and since V4-82 (F171) an operator's device is
    # revoked from admin.sock only: site.sock must refuse it, and admin.sock
    # then revokes it the same way.
    rc=0; "$NODE" "$SITE" "$TMP/s.sock" --revoke "$DAVE" > /dev/null 2> "$TMP/site-op.err" || rc=$?
    [ "$rc" -ne 0 ] && grep -q 'not-permitted' "$TMP/site-op.err" \
        || fail "site.sock revoked an OPERATOR's device (F171)"
    dave_login || fail "a refused revocation still revoked dave's device"
    echo "PASS: E2E: site.sock may not revoke an operator's device (F171)"
    "$NODE" "$SITE" "$TMP/a.sock" --revoke "$DAVE" > /dev/null 2>> "$TMP/site.err" \
        || fail "REVOKE-DEVICE over admin.sock failed"
    rc=0; dave_login || rc=$?
    [ "$rc" -ne 0 ] || fail "a REVOKED device still obtained a login code (Req 9)"
    echo "PASS: E2E: a device revoked over admin.sock is refused at its next login"
else
    echo "SKIP: E2E: node not found, so the REVOKE-DEVICE leg did not run"
fi

# V4-262 (F397): `authd_admin revoke-device`. One device of an operator who has
# two is revoked with the shipped tool; the other still logs in, which is what
# disable-user followed by enable-user could not do. Before this the only way
# to send REVOKE-DEVICE to admin.sock was a line written by hand.
ERIN1=$("$CLIENT" keygen --dir "$TMP/erin1" --passphrase-file "$TMP/opass" 2>> "$TMP/keygen.err") \
    || fail "keygen for erin's first device exited nonzero"
ERIN2=$("$CLIENT" keygen --dir "$TMP/erin2" --passphrase-file "$TMP/opass" 2>> "$TMP/keygen.err") \
    || fail "keygen for erin's second device exited nonzero"
"$ADMIN" enroll-operator --socket "$TMP/a.sock" --user erin --handle "$ERIN1" \
    --pub "$TMP/erin1/$ERIN1.pub" > /dev/null || fail "enroll-operator erin (first device) failed"
"$ADMIN" enroll-operator --socket "$TMP/a.sock" --user erin --handle "$ERIN2" \
    --pub "$TMP/erin2/$ERIN2.pub" > /dev/null || fail "enroll-operator erin (second device) failed"
erin_login() {  # $1 = erin1 | erin2, $2 = the handle
    "$CLIENT" login --handle "$2" --key "$TMP/$1/$2.ek" \
        --passphrase-file "$TMP/opass" --server-id authd --server-pub "$TMP/d/server.pub" \
        --unix "$TMP/p.sock" --proxy-v2 > /dev/null 2>> "$TMP/login.err"
}
erin_login erin1 "$ERIN1" && erin_login erin2 "$ERIN2" || fail "erin's devices could not log in before the revocation (the canary)"
rc=0; "$ADMIN" revoke-device --socket "$TMP/a.sock" --handle "$ERIN1" > /dev/null 2> "$TMP/revdev.err" || rc=$?
[ "$rc" -eq 2 ] || fail "authd_admin revoke-device without --reason exited $rc, expected 2 (usage)"
"$ADMIN" revoke-device --socket "$TMP/a.sock" --handle "$ERIN1" --reason "stolen laptop" > "$TMP/revdev.txt" 2> "$TMP/revdev.err" \
    || fail "authd_admin revoke-device failed: $(cat "$TMP/revdev.err")"
grep -q '^OK' "$TMP/revdev.txt" || fail "authd_admin revoke-device printed no OK: $(cat "$TMP/revdev.txt")"
rc=0; erin_login erin1 "$ERIN1" || rc=$?
[ "$rc" -ne 0 ] || fail "a device revoked with authd_admin revoke-device still obtained a login code (F397)"
erin_login erin2 "$ERIN2" || fail "revoking one of erin's devices ended the other too (F397)"
rc=0; "$ADMIN" revoke-device --socket "$TMP/a.sock" --handle "no-such-device" --reason "none" > /dev/null 2> "$TMP/revdev.err" || rc=$?
[ "$rc" -eq 1 ] || fail "authd_admin revoke-device on a handle the store does not hold exited $rc, expected 1"
echo "PASS: E2E: authd_admin revoke-device revokes one device of an operator and leaves the other (F397)"

# RECOVERY-USE with revoke=all (V4-22a, CLAIMS D9): the stolen-device recovery,
# spent the way a site spends it. Until V4-22a it ran in-process only. bob has
# two devices -- the first, which the revoke=none recovery above left active,
# and the one it enrolled -- and an unspent second code. Both devices log in
# first, so the refusals after cannot be a key or a passphrase gone wrong.
if [ -n "$NODE" ] && [ -n "$SITE" ] && [ -n "$RECOVERY" ] && [ -x "$NODE" ]; then
    bob_login() {   # <handle> <key directory>
        "$CLIENT" login --handle "$1" --key "$TMP/$2/$1.ek" \
            --passphrase-file "$TMP/opass" --server-id authd --server-pub "$TMP/d/server.pub" \
            --unix "$TMP/p.sock" --proxy-v2 > /dev/null 2>> "$TMP/login.err"
    }
    bob_login "$BOB1" bob || fail "bob's first device could not log in before revoke=all (the canary: revoke=none left it active)"
    bob_login "$BOB2" bob2 || fail "bob's recovered device could not log in before revoke=all (the canary)"
    "$NODE" "$SITE" "$TMP/s.sock" --recover-all bob "$(sed -n 2p "$TMP/codes.txt")" \
        > "$TMP/recall.txt" 2>> "$TMP/site.err" || fail "RECOVERY-USE revoke=all over site.sock failed"
    grep -q '"recovered_all":"bob"' "$TMP/recall.txt" || fail "RECOVERY-USE revoke=all did not report its user"
    rc=0; bob_login "$BOB1" bob || rc=$?
    [ "$rc" -ne 0 ] || fail "after RECOVERY-USE revoke=all, bob's first device still obtained a login code (Req 9)"
    rc=0; bob_login "$BOB2" bob2 || rc=$?
    [ "$rc" -ne 0 ] || fail "after RECOVERY-USE revoke=all, bob's recovered device still obtained a login code (Req 9)"
    ! grep -qF -- "$(sed -n 2p "$TMP/codes.txt")" "$TMP/authd.log" || fail "the second recovery code reached the daemon log"
    echo "PASS: E2E: RECOVERY-USE with revoke=all over site.sock refuses every device of the user at its next login"
else
    echo "SKIP: E2E: node not found, so the revoke=all leg did not run"
fi

# ------------------------------------------------------------- shutdown

# V4-127 (F210): a site holds a token across the restart below. It exchanges a
# login code now, closes its connection, and asks again once the daemon is
# back. The reference site ended a session whenever the daemon could not be
# asked; what makes that wrong is that the token is still good afterwards,
# and this is where that is measured.
RESTPID=""
if [ -n "$NODE" ] && [ -n "$SITE" ] && [ -x "$NODE" ]; then
    CODEH=$("$CLIENT" login --handle "$HANDLE" --key "$TMP/dev/$HANDLE.ek" \
            --passphrase-file "$TMP/opass" --server-id authd --server-pub "$TMP/d/server.pub" \
            --unix "$TMP/p.sock" --proxy-v2 2>> "$TMP/login.err") || fail "the login before the restart exited nonzero"
    "$NODE" "$SITE" "$TMP/s.sock" --hold "$CODEH" "$TMP" > "$TMP/hold.txt" 2> "$TMP/hold.err" &
    RESTPID=$!
    i=0
    while [ ! -e "$TMP/hold.ready" ]; do
        i=$((i + 1))
        [ "$i" -gt 400 ] || kill -0 "$RESTPID" 2>/dev/null || { cat "$TMP/hold.err"; fail "the site holding a token exited before the restart"; }
        [ "$i" -gt 400 ] && fail "the site never exchanged the code it was to hold across the restart"
        sleep 0.05
    done
fi

# Close nothing and the drain loop would wait forever: evloop_stop marks local
# slots draining rather than closing them, so a still-open client socket wedges
# shutdown. Every client above is one-shot and already gone; the site
# holding a token closed its connection before it wrote hold.ready.
kill -TERM "$DPID"
i=0
while kill -0 "$DPID" 2>/dev/null; do
    i=$((i + 1))
    if [ "$i" -gt 200 ]; then
        kill -9 "$DPID" 2>/dev/null || true
        fail "the daemon did not exit within 10s of SIGTERM"
    fi
    sleep 0.05
done
# V4-181, F256: the exit status of the daemon that served every leg above
# was thrown away, and of its three sockets only a.sock was looked for. A
# daemon that crashed in its drain (outside a sanitizer tree, where nothing
# scans for a report), or left p.sock or s.sock behind, printed both PASS
# lines.
rc=0
wait "$DPID" || rc=$?
DPID=""
[ "$rc" -eq 0 ] || fail "the daemon that served every leg exited $rc on SIGTERM, not 0 (F256): $(tail -5 "$TMP/authd.log")"
echo "PASS: E2E: the daemon drained and exited 0 on SIGTERM"
for sk in p.sock s.sock a.sock; do
    [ -e "$TMP/$sk" ] && fail "$sk was left behind after shutdown (F256)"
done
echo "PASS: E2E: every socket file was removed on shutdown (p.sock, s.sock, a.sock)"

if [ -n "$RESTPID" ]; then
    # The daemon is down: the site's request fails with no answer from it.
    : > "$TMP/hold.down"
    i=0
    while [ ! -e "$TMP/hold.down.seen" ]; do
        i=$((i + 1))
        [ "$i" -gt 400 ] && { cat "$TMP/hold.err"; fail "the site holding a token never tried the stopped daemon"; }
        sleep 0.05
    done
    "$DAEMON" --config "$TMP/authd.conf" > "$TMP/authd2.log" 2>&1 &
    DPID=$!
    i=0
    while ! grep -q 'event=started' "$TMP/authd2.log" 2>/dev/null; do
        i=$((i + 1))
        [ "$i" -gt 400 ] || kill -0 "$DPID" 2>/dev/null || { cat "$TMP/authd2.log"; fail "the daemon exited when started again on its own store"; }
        [ "$i" -gt 400 ] && fail "the restarted daemon never logged event=started"
        sleep 0.05
    done
    : > "$TMP/hold.up"
    rc=0; wait "$RESTPID" || rc=$?
    RESTPID=""
    [ "$rc" -eq 0 ] || { cat "$TMP/hold.err"; fail "a token issued before the daemon restarted was refused after it: every restart would log every user out (F210)"; }
    grep -q '"held":"alice"' "$TMP/hold.txt" || fail "the token verified after the restart is not alice's: $(cat "$TMP/hold.txt")"
    grep -q '"while_down":"E[A-Z]*"' "$TMP/hold.txt" \
        || fail "with the daemon stopped the site's request did not fail as a socket error: $(cat "$TMP/hold.txt")"
    echo "PASS: E2E: a token issued before a daemon restart verifies after it; while the daemon was down the site got $(sed -n 's/.*"while_down":"\([A-Z]*\)".*/\1/p' "$TMP/hold.txt"), not a refusal (F210)"
    kill -TERM "$DPID"
    i=0
    while kill -0 "$DPID" 2>/dev/null; do
        i=$((i + 1))
        if [ "$i" -gt 200 ]; then
            kill -9 "$DPID" 2>/dev/null || true
            fail "the restarted daemon did not exit within 10s of SIGTERM"
        fi
        sleep 0.05
    done
    if wait "$DPID"; then DPID=""; else DPID=""; fi
else
    echo "SKIP: E2E: node not found, so the token-across-a-restart leg did not run"
fi

# ------------------------------------------------- the audit chain, offline
#
# spec 9.2 calls the head MAC "detectable from a second trust domain". Until
# V4-10c store_audit_verify() was reachable from nothing, so that was a claim
# rather than a control (finding F29). This runs with the daemon STOPPED, which
# is half the point: the same command works on a backup.
"$ADMIN" audit-verify --store "$TMP/d/store.sqlite3" --key "$TMP/d/server.ek" \
    --passphrase-file "$TMP/d/pass" --server-id authd > "$TMP/audit1.txt" 2>&1 \
    || { cat "$TMP/audit1.txt"; fail "audit-verify rejected an untampered chain"; }
grep -q 'the audit chain verifies' "$TMP/audit1.txt" || fail "audit-verify printed no verdict"
grep -qE 'head=[0-9a-f]{64}' "$TMP/audit1.txt" || fail "audit-verify printed no head MAC"
# A chain with nothing in it verifies trivially, so a check that did not look
# at the count would pass on a store that had recorded nothing at all.
ENTRIES=$(sed -n 's/.*verifies (\([0-9]*\) entries).*/\1/p' "$TMP/audit1.txt")
[ "${ENTRIES:-0}" -ge 3 ] \
    || fail "audit-verify reports $ENTRIES audit entries, expected at least 3"
echo "PASS: E2E: audit-verify accepts the real chain and reports $ENTRIES entries"

# The check that makes the one above mean something: change one byte of one
# audited row and the verdict must flip. Nothing else in this file can tell a
# verifier from a printer.
cp "$TMP/d/store.sqlite3" "$TMP/tampered.sqlite3"
python3 - "$TMP/tampered.sqlite3" <<'PYEOF' || fail "could not tamper with the audit chain"
import sqlite3, sys
c = sqlite3.connect(sys.argv[1])
c.execute("UPDATE audit SET detail='tampered' WHERE seq=(SELECT MAX(seq) FROM audit)")
assert c.total_changes == 1, "no audit row was altered"
c.commit(); c.close()
PYEOF
rc=0
"$ADMIN" audit-verify --store "$TMP/tampered.sqlite3" --key "$TMP/d/server.ek" \
    --passphrase-file "$TMP/d/pass" --server-id authd > "$TMP/audit2.txt" 2>&1 || rc=$?
[ "$rc" -eq 1 ] || fail "audit-verify exited $rc on a tampered chain, expected exactly 1"
grep -q 'audit-chain-corrupt' "$TMP/audit2.txt" \
    || { cat "$TMP/audit2.txt"; fail "audit-verify did not name the corruption"; }
echo "PASS: E2E: audit-verify detects a single tampered audit row (spec 9.2)"
# F230: WHERE it failed. The count printed on failure was the chain's length,
# whatever entry the walk stopped at: an edit to the first entry of a long
# chain read "FAILED after <all of them> entries", which says the opposite of
# what was found. The last entry was edited above; the first is edited here.
grep -q "FAILED at entry $ENTRIES: the $((ENTRIES - 1)) before it verify" "$TMP/audit2.txt" \
    || { cat "$TMP/audit2.txt"; fail "audit-verify did not name the LAST entry as the one that failed (F230)"; }
cp "$TMP/d/store.sqlite3" "$TMP/tampered1.sqlite3"
python3 - "$TMP/tampered1.sqlite3" <<'PYEOF' || fail "could not tamper with the first audit entry"
import sqlite3, sys
c = sqlite3.connect(sys.argv[1])
c.execute("UPDATE audit SET detail='tampered' WHERE seq=1")
assert c.total_changes == 1, "no audit row was altered"
c.commit(); c.close()
PYEOF
rc=0
"$ADMIN" audit-verify --store "$TMP/tampered1.sqlite3" --key "$TMP/d/server.ek" \
    --passphrase-file "$TMP/d/pass" --server-id authd > "$TMP/audit2b.txt" 2>&1 || rc=$?
[ "$rc" -eq 1 ] || fail "audit-verify exited $rc on a chain whose first entry was edited, expected 1"
grep -q "FAILED at entry 1: the 0 before it verify" "$TMP/audit2b.txt" \
    || { cat "$TMP/audit2b.txt"; fail "audit-verify did not name the FIRST entry as the one that failed (F230)"; }
echo "PASS: E2E: audit-verify names the entry that failed, first or last, and how many before it verify (F230)"

# A wrong passphrase must not be reported as a corrupt chain: the chain is keyed
# from the envelope KEK, so opening the key is a different failure from failing
# to verify, and an operator told "corrupt" would look in the wrong place.
printf 'not-the-passphrase' > "$TMP/wrong.pass"; chmod 600 "$TMP/wrong.pass"
rc=0
"$ADMIN" audit-verify --store "$TMP/d/store.sqlite3" --key "$TMP/d/server.ek" \
    --passphrase-file "$TMP/wrong.pass" --server-id authd > "$TMP/audit3.txt" 2>&1 || rc=$?
[ "$rc" -ne 0 ] || fail "audit-verify accepted a wrong passphrase"
grep -q 'audit-chain-corrupt' "$TMP/audit3.txt" \
    && fail "audit-verify blamed the chain for a wrong passphrase"
echo "PASS: E2E: a wrong passphrase is a key failure, not a chain failure"

# ------------------------------------------ the log privacy switches (V4-13d)
#
# The shipped daemon with log_identities = hashed and log_client_ip = prefix
# (spec §15, finding F14), on the same store. test_authd_localapi proves the
# logger and the store agree in-process; only this can prove authd_main
# applies the config it parsed, and that `authd_admin pseudonym` -- the
# operator's one way back from a pseudonymous journal -- prints what the
# daemon wrote.
sed '/^listen_port/d' "$TMP/authd.conf" > "$TMP/priv.conf"
printf 'log_identities = hashed\nlog_client_ip = prefix\n' >> "$TMP/priv.conf"
"$ADMIN" --check-config --config "$TMP/priv.conf" > "$TMP/privcheck.txt" \
    || fail "the privacy config is invalid"
grep -q 'log_identities=hashed log_client_ip=prefix' "$TMP/privcheck.txt" \
    || { cat "$TMP/privcheck.txt"; fail "--check-config does not report the privacy modes"; }
"$DAEMON" --config "$TMP/priv.conf" > "$TMP/priv.log" 2>&1 &
DPID=$!
i=0
while ! grep -q 'event=started' "$TMP/priv.log" 2>/dev/null; do
    i=$((i + 1))
    [ "$i" -gt 400 ] || kill -0 "$DPID" 2>/dev/null || fail "the privacy daemon exited during start-up"
    [ "$i" -gt 400 ] && fail "the privacy daemon never logged event=started"
    sleep 0.05
done
CAROL=$("$CLIENT" keygen --dir "$TMP/carol" --passphrase-file "$TMP/opass" 2>> "$TMP/keygen.err") \
    || fail "keygen for carol exited nonzero"
"$ADMIN" enroll-operator --socket "$TMP/a.sock" --user carol --handle "$CAROL" \
    --pub "$TMP/carol/$CAROL.pub" > /dev/null || fail "enroll-operator carol failed"
"$CLIENT" login --handle "$CAROL" --key "$TMP/carol/$CAROL.ek" \
    --passphrase-file "$TMP/opass" --server-id authd --server-pub "$TMP/d/server.pub" \
    --unix "$TMP/p.sock" --proxy-v2 > /dev/null 2>> "$TMP/login.err" \
    || fail "login through the privacy daemon failed"
kill -TERM "$DPID"
i=0
while kill -0 "$DPID" 2>/dev/null; do
    i=$((i + 1)); [ "$i" -gt 200 ] && fail "the privacy daemon did not exit on SIGTERM"
    sleep 0.05
done
wait "$DPID" 2>/dev/null || true
DPID=""

IDH=$("$ADMIN" pseudonym --store "$TMP/d/store.sqlite3" --key "$TMP/d/server.ek" \
        --passphrase-file "$TMP/d/pass" --server-id authd --id "$CAROL") \
    || fail "authd_admin pseudonym exited nonzero"
case "$IDH" in
    idh=[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]) ;;
    *) fail "authd_admin pseudonym printed '$IDH', expected idh= and 16 hex characters" ;;
esac
# canaries first: the lines exist, so the absences below mean something
grep -q 'event=client-hello' "$TMP/priv.log" && grep -q 'event=login-code-issued' "$TMP/priv.log" \
    || { cat "$TMP/priv.log"; fail "the privacy daemon logged no login"; }
N=$(grep -c -- "$IDH" "$TMP/priv.log" || true)
[ "$N" -ge 3 ] || { cat "$TMP/priv.log"; fail "carol's pseudonym is on $N lines, expected enroll, client-hello and login-code-issued"; }
echo "PASS: E2E: log_identities = hashed -- authd_admin pseudonym finds carol's $N lines"
# F231: the pseudonym is keyed from the server key AND the store. Under a
# server key this store was not written with, the command used to print a
# well-formed idh= that is on no line of any journal, with exit 0: an operator
# looking for a user's activity finds none and concludes there was none. The
# second server key is the one the F229 leg made.
rc=0
"$ADMIN" pseudonym --store "$TMP/d/store.sqlite3" --key "$TMP/fk/server.ek" \
    --passphrase-file "$TMP/fk/pass" --server-id authd --id carol > "$TMP/fkidh.txt" 2> "$TMP/fkidh.err" || rc=$?
[ "$rc" -eq 1 ] || { cat "$TMP/fkidh.txt" "$TMP/fkidh.err"; fail "authd_admin pseudonym exited $rc under a server key the store was not written with, expected 1 (F231)"; }
grep -q 'idh=' "$TMP/fkidh.txt" && fail "authd_admin pseudonym printed a pseudonym under a server key the store was not written with (F231)"
grep -q "audit-chain-corrupt" "$TMP/fkidh.err" && grep -q "not written under this server key" "$TMP/fkidh.err" \
    || { cat "$TMP/fkidh.err"; fail "authd_admin pseudonym did not say the key and the store do not belong together (F231)"; }
echo "PASS: E2E: authd_admin pseudonym refuses a server key the store was not written with (F231)"
grep -q -- "$CAROL" "$TMP/priv.log" && fail "carol's handle appears in the hashed journal"
grep -q ' id=' "$TMP/priv.log" && fail "a line in the hashed journal carries id="
echo "PASS: E2E: carol's handle appears nowhere in the hashed journal"
grep -q 'src=127.0.0.0/24 ' "$TMP/priv.log" || fail "log_client_ip = prefix did not log the /24"
grep -q '127\.0\.0\.1' "$TMP/priv.log" && fail "the client's full address appears in the prefix journal"
echo "PASS: E2E: log_client_ip = prefix -- the journal keeps 127.0.0.0/24 and not the address"
# The authoritative record is untouched: the store's audit chain still names
# carol's device, which is why hashing the journal loses no evidence.
"$ADMIN" audit-verify --store "$TMP/d/store.sqlite3" --key "$TMP/d/server.ek" \
    --passphrase-file "$TMP/d/pass" --server-id authd > /dev/null 2>&1 \
    || fail "audit-verify failed after the privacy daemon ran"
python3 - "$TMP/d/store.sqlite3" "$CAROL" <<'PYEOF' || fail "the audit table does not name carol's device"
import sqlite3, sys
c = sqlite3.connect(sys.argv[1])
n = c.execute("SELECT COUNT(*) FROM audit WHERE handle = ?", (sys.argv[2].encode(),)).fetchone()[0]
sys.exit(0 if n >= 1 else 1)
PYEOF
echo "PASS: E2E: the audit chain still records carol's real handle and verifies"

# ------------------------------- a login that arrives while the daemon sleeps
#
# F224. The daemon read the clock, then slept in poll() for up to a second,
# and a connection accepted when poll() returned had its handshake deadline
# counted from before the sleep. At the default 10 s that only shortens the
# handshake by up to a second. Below a second it refuses logins by arrival
# time alone: every login that arrived later into the sleep than the timeout
# was closed before its first frame was answered.
#
# The sleep restarts whenever the daemon has something to do, so each login
# follows an admin request by a different delay: seven delays 150 ms apart
# cover a whole one-second sleep whatever the client's own start-up takes, and
# at least two of them land in the 400 ms in which the old daemon refused.
sed '/^listen_port/d' "$TMP/authd.conf" > "$TMP/hs.conf"
printf 'handshake_timeout_ms = 600\n' >> "$TMP/hs.conf"
"$ADMIN" --check-config --config "$TMP/hs.conf" > /dev/null || fail "the short-handshake config is invalid"
"$DAEMON" --config "$TMP/hs.conf" > "$TMP/hs.log" 2>&1 &
DPID=$!
i=0
while ! grep -q 'event=started' "$TMP/hs.log" 2>/dev/null; do
    i=$((i + 1))
    [ "$i" -gt 400 ] || kill -0 "$DPID" 2>/dev/null || fail "the short-handshake daemon exited during start-up"
    [ "$i" -gt 400 ] && fail "the short-handshake daemon never logged event=started"
    sleep 0.05
done
# V4-328 (F609): first, one connection whose place in the daemon's sleep is
# MEASURED. The seven logins below land where the client's own start-up (a
# key derivation) puts them, and on a noisy machine the two or three meant
# for the refusing 400 ms could all miss it; a daemon with a stale clock then
# passed (campaign v103, CK4 and CK5). This asks the admin socket, waits
# 0.8 s, connects to the proxy-facing socket and sends one byte. If the wait
# really was 0.65 to 0.95 s the daemon was asleep throughout, and a stale
# clock has the connection's 600 ms already spent: it is closed at once. A
# fresh clock leaves it open 300 ms later. A wait outside that band says
# nothing and is taken again.
HS_PROBE=0
python3 - "$TMP/a.sock" "$TMP/p.sock" > "$TMP/hs-probe.txt" 2>&1 <<'PYEOF' || HS_PROBE=$?
import socket, sys, time
admin, proxy = sys.argv[1], sys.argv[2]
# Exit 1: the connection was closed (the defect). Exit 3: the probe could not
# be made at all -- that is the test's failure, and is not reported as the
# daemon's (F614).
try:
    for attempt in range(12):
        a = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        a.settimeout(5)
        a.connect(admin)
        a.sendall(b"PING\n")
        if not a.recv(256).startswith(b"OK"):
            print("the admin socket did not answer PING"); sys.exit(3)
        a.close()
        t0 = time.monotonic()
        time.sleep(0.8)
        c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        c.connect(proxy)
        phase = time.monotonic() - t0
        # One byte, the first of the PROXY v2 preamble this socket expects: the
        # daemon wakes to read it, and that is when it looks at the deadline. A
        # connection that sends nothing is not looked at until the deadline the
        # daemon itself computed, stale or not, and the first form of this probe
        # passed both mutants for that reason.
        c.sendall(b"\r")
        sent = time.monotonic() - t0
        c.settimeout(0.3)
        try:
            closed = (c.recv(1) == b"")
        except socket.timeout:
            closed = False
        c.close()
        done = time.monotonic() - t0
        time.sleep(0.7)
        # F613: an attempt this process was stalled in says nothing either way.
        # A byte sent late reaches a correct daemon after the real deadline; a
        # close made late leaves the daemon to end the connection on its own.
        # F620 (V4-330): and the two together are bounded by less than the
        # 600 ms the daemon allows -- 0.2 and 0.55 apart added up to more, so
        # two stalls could show a correct daemon closing on its true deadline.
        # (There is no lower edge: the sleep above never returns early.)
        if phase > 0.95 or sent - phase > 0.2 or done - phase > 0.55:
            print(f"attempt {attempt}: phase {phase:.3f}s, byte +{sent - phase:.3f}s, close +{done - sent:.3f}s; again")
            continue
        if closed:
            print(f"a connection made {phase:.3f}s into the daemon's sleep was closed within 300 ms")
            sys.exit(1)
        print(f"a connection made {phase:.3f}s into the daemon's sleep was still open 300 ms later")
        sys.exit(0)
    print("no attempt was clean in twelve tries")
    sys.exit(3)
except SystemExit:
    raise
except Exception as e:
    print(f"the probe itself failed: {e!r}")
    sys.exit(3)
PYEOF
case "$HS_PROBE" in
0) ;;
1) cat "$TMP/hs-probe.txt" "$TMP/hs.log"; fail "a login 0.8s into the daemon's sleep was refused at handshake_timeout_ms = 600 (F224)" ;;
*) cat "$TMP/hs-probe.txt" "$TMP/hs.log"; fail "the probe of the daemon's sleep could not be made (exit $HS_PROBE): this says nothing about F224" ;;
esac
# What the probe may have left in the journal is not the seven logins' (F613).
HS_DEADLINES0=$(grep -c 'event=closed-deadline' "$TMP/hs.log" || true)
for gap in 0 0.15 0.3 0.45 0.6 0.75 0.9; do
    "$ADMIN" list-users --socket "$TMP/a.sock" > /dev/null || fail "the short-handshake daemon's admin socket does not answer"
    sleep "$gap"
    "$CLIENT" login --handle "$CAROL" --key "$TMP/carol/$CAROL.ek" \
        --passphrase-file "$TMP/opass" --server-id authd --server-pub "$TMP/d/server.pub" \
        --unix "$TMP/p.sock" --proxy-v2 > /dev/null 2>> "$TMP/login.err" \
        || { cat "$TMP/hs.log"; fail "a login ${gap}s into the daemon's sleep was refused at handshake_timeout_ms = 600 (F224)"; }
done
[ "$(grep -c 'event=closed-deadline' "$TMP/hs.log" || true)" = "$HS_DEADLINES0" ] \
    || { cat "$TMP/hs.log"; fail "the short-handshake daemon closed a connection on a deadline (F224)"; }
[ "$(grep -c 'event=login-code-issued' "$TMP/hs.log")" -eq 7 ] \
    || { cat "$TMP/hs.log"; fail "the short-handshake daemon did not issue seven login codes"; }
echo "PASS: E2E: seven logins spread across the daemon's one-second sleep all succeed at handshake_timeout_ms = 600 (F224)"
kill -TERM "$DPID"
i=0
while kill -0 "$DPID" 2>/dev/null; do
    i=$((i + 1)); [ "$i" -gt 200 ] && fail "the short-handshake daemon did not exit on SIGTERM"
    sleep 0.05
done
wait "$DPID" 2>/dev/null || true
DPID=""

# -------------------------------------- peer credentials at accept (V4-15a)
#
# Req 11 through authd_main's own wiring, which no in-process test runs: the
# harness builds its listeners itself. A daemon whose site_uids and admin_uids
# name a uid that is NOT this process's must refuse it on both sockets at
# accept -- before a byte of any command is read -- and go on serving the
# proxy-facing socket, whose list does name it. test_authd_ws proves the
# listener refuses; only this proves main hands each socket its OWN list
# (CLAIMS D11). The refusal is counted in the daemon's journal, one
# listener-peer-rejected per socket: a reply, even an error, would mean served.
FOREIGN=$(( $(id -u) + 1 ))
sed -e '/^listen_port/d' -e "s/^site_uids = .*/site_uids = $FOREIGN/" \
    -e 's/^rate_per_min = .*/rate_per_min = 2/' \
    -e "s/^admin_uids = .*/admin_uids = $FOREIGN/" "$TMP/authd.conf" > "$TMP/foreign.conf"
grep -q '^rate_per_min = 2$' "$TMP/foreign.conf" || fail "the foreign-uid config's rate was not derived"
grep -q "^site_uids = $FOREIGN\$" "$TMP/foreign.conf" && grep -q "^admin_uids = $FOREIGN\$" "$TMP/foreign.conf" \
    || fail "the foreign-uid config was not derived"
"$DAEMON" --config "$TMP/foreign.conf" > "$TMP/foreign.log" 2>&1 &
DPID=$!
i=0
while ! grep -q 'event=started' "$TMP/foreign.log" 2>/dev/null; do
    i=$((i + 1))
    [ "$i" -gt 400 ] || kill -0 "$DPID" 2>/dev/null || fail "the foreign-uid daemon exited during start-up"
    [ "$i" -gt 400 ] && fail "the foreign-uid daemon never logged event=started"
    sleep 0.05
done
# F338 (V4-308): the limiter's table is sized from the configuration, and the
# start says the size. This daemon's rate_per_min = 2 holds 1500 addresses at
# the default 50 a second, 7020 with this configuration's burst of 60 (F563),
# 8775 entries with headroom, and 256 more for its slots (F544), 9031; the main daemon above, at 60
# a minute, kept 1024 (the canary, from its own journal). --check-config
# states the same figure, and warns when the 16384 ceiling is what will bind.
grep -q '^info event=limiter-table count=9031$' "$TMP/foreign.log" \
    || { cat "$TMP/foreign.log"; fail "a daemon at rate_per_min = 2 did not size its limiter table at 9031 (F338)"; }
grep -q '^info event=limiter-table count=1024$' "$TMP/authd.log" \
    || fail "the main daemon, at rate_per_min = 60, did not log a 1024-entry limiter table (F338 canary)"
"$DAEMON" --config "$TMP/foreign.conf" --check-config > "$TMP/rt.out" 2>&1 \
    || fail "--check-config refuses the rate_per_min = 2 configuration: $(cat "$TMP/rt.out")"
grep -q ' rate_table=9031 ' "$TMP/rt.out" && ! grep -q 'can hold .* addresses at once' "$TMP/rt.out" \
    || fail "--check-config did not state rate_table=9031, without a warning, at rate_per_min = 2 (F338): $(cat "$TMP/rt.out")"
sed -e 's/^rate_per_min = .*/rate_per_min = 1/' "$TMP/foreign.conf" > "$TMP/rtmax.conf"
echo 'rate_global_per_sec = 10000' >> "$TMP/rtmax.conf"
rc=0; "$DAEMON" --config "$TMP/rtmax.conf" --check-config > "$TMP/rt.out" 2>&1 || rc=$?
[ "$rc" -eq 0 ] && grep -q ' rate_table=16384 ' "$TMP/rt.out" \
    && grep -q '^mldsa-authd: warning: rate_global_per_sec = 10000, rate_per_min = 1, rate_burst = 60 and max_slots = 256 can hold 3510160 addresses at once and the limiter.s table holds 16384' "$TMP/rt.out" \
    || fail "--check-config did not warn that 3510160 addresses exceed the 16384-entry table, and pass (F338): exit $rc, $(cat "$TMP/rt.out")"
rc=0; "$ADMIN" --check-config --config "$TMP/rtmax.conf" > "$TMP/rt-admin.out" 2>&1 || rc=$?
[ "$rc" -eq 0 ] && grep -q 'warning: rate_global_per_sec = 10000, rate_per_min = 1, rate_burst = 60 and max_slots = 256 can hold 3510160 addresses' "$TMP/rt-admin.out" \
    || fail "authd_admin --check-config did not warn that the rates exceed the limiter's table, and pass (F545): exit $rc, $(cat "$TMP/rt-admin.out")"
echo "PASS: E2E: the limiter's table is sized from the rates, the burst and the slots (1024, 9031), the start and --check-config say so, and the ceiling is warned of (F338)"
# Waits for the journal to count one more refusal than $1; the daemon logs it
# after closing the socket, so the client can be gone first.
refused_after() {
    j=0
    while [ "$(grep -c 'event=listener-peer-rejected' "$TMP/foreign.log" || true)" -le "$1" ]; do
        j=$((j + 1)); [ "$j" -gt 100 ] && return 1
        sleep 0.05
    done
    return 0
}
n0=$(grep -c 'event=listener-peer-rejected' "$TMP/foreign.log" || true)
"$ADMIN" list-users --socket "$TMP/a.sock" > "$TMP/foreign-admin.txt" 2>&1 \
    && fail "admin.sock SERVED a uid outside admin_uids (Req 11)"
refused_after "$n0" || fail "admin.sock did not refuse a uid outside admin_uids at accept (Req 11)"
# F450 (V4-306): each refusal names the uid it refused and the listener, so the
# journal says which list was wrong. Checked HERE, before site.sock is tried:
# counted at the end, labels swapped between the two would still give one line
# of each (v165 PR2 survived exactly that).
[ "$(grep -c "^warn event=listener-peer-rejected uid=$(id -u) detail=admin\$" "$TMP/foreign.log")" -eq 1 ] \
    || { cat "$TMP/foreign.log"; fail "admin.sock's refusal did not log 'uid=$(id -u) detail=admin' once (F450)"; }
n1=$(grep -c 'event=listener-peer-rejected' "$TMP/foreign.log" || true)
"$ADMIN" list-users --socket "$TMP/s.sock" > "$TMP/foreign-site.txt" 2>&1 || true
refused_after "$n1" || fail "site.sock did not refuse a uid outside site_uids at accept (Req 11)"
# F450 (V4-306): and site.sock's names the site, after admin.sock's above.
[ "$(grep -c "^warn event=listener-peer-rejected uid=$(id -u) detail=site\$" "$TMP/foreign.log")" -eq 1 ] \
    || { cat "$TMP/foreign.log"; fail "site.sock's refusal did not log 'uid=$(id -u) detail=site' once (F450)"; }
kill -0 "$DPID" 2>/dev/null || fail "the foreign-uid daemon died refusing a peer"
"$CLIENT" login --handle "$CAROL" --key "$TMP/carol/$CAROL.ek" \
    --passphrase-file "$TMP/opass" --server-id authd --server-pub "$TMP/d/server.pub" \
    --unix "$TMP/p.sock" --proxy-v2 > /dev/null 2>> "$TMP/login.err" \
    || fail "the foreign-uid daemon did not serve the proxy socket its list allows (the canary)"
echo "PASS: E2E: site.sock and admin.sock refuse a uid outside their own lists at accept; the proxy socket still serves"
kill -TERM "$DPID"
i=0
while kill -0 "$DPID" 2>/dev/null; do
    i=$((i + 1)); [ "$i" -gt 200 ] && fail "the foreign-uid daemon did not exit on SIGTERM"
    sleep 0.05
done
wait "$DPID" 2>/dev/null || true
DPID=""
# F750 (V4-356): the refusals are counted where an operator can read the
# count, since not every one has a line: two here, admin.sock's and
# site.sock's, beside one accepted connection (the login).
grep -q '^info event=stopped accepted=1$' "$TMP/foreign.log" && grep -q '^info event=stopped refused=2$' "$TMP/foreign.log" \
    || { cat "$TMP/foreign.log"; fail "the foreign-uid daemon did not stop with 'stopped accepted=1' and 'stopped refused=2' (F750)"; }
echo "PASS: E2E: the daemon's last lines count the peers its uid lists refused (F750)"

# ------------------------------------------ a real second user (V4-22b)
#
# The leg above cannot tell WHOSE uid the listener compares: the client and the
# daemon are one user, so a check that read the daemon's own uid instead of the
# peer's would pass it, and pass every other test too (CLAIMS D11). Here a
# genuinely different user connects: nobody, holding the daemon's group, which
# is spec 8's shape for the site's own user. It needs Linux's setpriv and either
# root or passwordless sudo -- CI's Linux runners and a root container both --
# and is skipped elsewhere; the leg above still runs everywhere.
#
# Two barriers stand in front of each socket, and this tells them apart. File
# permission comes first: $TMP is 0700, admin.sock 0600, so the sockets live in
# their own 0711 directory and admin.sock is opened to everyone here -- the peer
# check must hold by itself. The peer check comes second, at accept, and is what
# the journal counts. A client stopped by file permission says cannot-connect
# and is never counted; one refused at accept got through connect() and is.
AS=""
RU_OK=1
if [ "$(uname -s)" != Linux ] || ! command -v setpriv > /dev/null 2>&1 || ! id -u nobody > /dev/null 2>&1; then
    RU_OK=0
elif [ "$(id -u)" -ne 0 ]; then
    if sudo -n true 2> /dev/null; then AS="sudo -n"; else RU_OK=0; fi
fi
if [ "$RU_OK" -eq 1 ]; then
    NB_UID=$(id -u nobody); NB_GID=$(id -g nobody); D_GID=$(id -g)
    [ "$NB_UID" -ne "$(id -u)" ] || fail "nobody is this process's own uid"
    RU=$(mktemp -d "${TMPDIR:-/tmp}/authd-ru.XXXXXX") && chmod 0711 "$RU" || fail "could not make the real-user socket directory"
    cp "$ADMIN" "$RU/authd_admin" && chmod 0755 "$RU/authd_admin" || fail "could not copy authd_admin for nobody"
    # $AS is "sudo -n" or nothing: word splitting is the point.
    # shellcheck disable=SC2086
    as_nobody()       { $AS setpriv --reuid="$NB_UID" --regid="$NB_GID" --groups="$D_GID" -- "$@"; }
    # shellcheck disable=SC2086
    as_nobody_alone() { $AS setpriv --reuid="$NB_UID" --regid="$NB_GID" --clear-groups -- "$@"; }
    sed -e '/^listen_port/d' -e "s|^listen_unix = .*|listen_unix = $RU/p.sock|" \
        -e "s|^site_socket = .*|site_socket = $RU/s.sock|" -e "s|^admin_socket = .*|admin_socket = $RU/a.sock|" \
        -e "s/^site_uids = .*/site_uids = $NB_UID/" "$TMP/authd.conf" > "$TMP/realuser.conf"
    grep -q "^site_uids = $NB_UID\$" "$TMP/realuser.conf" && grep -q "^admin_uids = $(id -u)\$" "$TMP/realuser.conf" \
        && grep -q "^proxy_uids = $(id -u)\$" "$TMP/realuser.conf" && grep -q "^site_socket = $RU/s.sock\$" "$TMP/realuser.conf" \
        || fail "the real-user config was not derived"
    "$DAEMON" --config "$TMP/realuser.conf" > "$TMP/realuser.log" 2>&1 &
    DPID=$!
    i=0
    while ! grep -q 'event=started' "$TMP/realuser.log" 2>/dev/null; do
        i=$((i + 1))
        [ "$i" -gt 400 ] || kill -0 "$DPID" 2>/dev/null || fail "the real-user daemon exited during start-up"
        [ "$i" -gt 400 ] && fail "the real-user daemon never logged event=started"
        sleep 0.05
    done
    chmod 0666 "$RU/a.sock" || fail "could not open admin.sock's file mode for the leg"
    rej() { grep -c 'event=listener-peer-rejected' "$TMP/realuser.log" || true; }
    rej_after() {
        j=0
        while [ "$(rej)" -le "$1" ]; do j=$((j + 1)); [ "$j" -gt 100 ] && return 1; sleep 0.05; done
        return 0
    }
    # The canary: site.sock's list names nobody, so nobody is SERVED -- the
    # daemon answers (an admin command on site.sock is refused by the command
    # table, which is an answer), and no rejection is counted.
    n=$(rej)
    as_nobody "$RU/authd_admin" list-users --socket "$RU/s.sock" > "$TMP/ru-site.txt" 2>&1 || true
    grep -q "refused: " "$TMP/ru-site.txt" \
        || fail "nobody, whom site_uids names, was not served on site.sock (the canary): $(cat "$TMP/ru-site.txt")"
    [ "$(rej)" -eq "$n" ] || fail "nobody's served connection to site.sock was counted as a peer rejection"
    # admin.sock: the file mode lets nobody connect, so only the peer check can
    # refuse it -- and nobody is not in admin_uids.
    n=$(rej)
    as_nobody "$RU/authd_admin" list-users --socket "$RU/a.sock" > "$TMP/ru-admin.txt" 2>&1 \
        && fail "admin.sock SERVED nobody, a real user outside admin_uids (Req 11)"
    grep -q "cannot-connect" "$TMP/ru-admin.txt" && fail "nobody's connect() to admin.sock failed: file permission, not the peer check"
    rej_after "$n" || fail "admin.sock did not refuse nobody at accept (Req 11)"
    # p.sock: 0660, and nobody holds the daemon's group, so again only the peer
    # check stands between them -- proxy_uids does not name nobody.
    n=$(rej)
    as_nobody "$RU/authd_admin" list-users --socket "$RU/p.sock" > "$TMP/ru-proxy.txt" 2>&1 \
        && fail "the proxy socket SERVED nobody, a real user outside proxy_uids (Req 11)"
    grep -q "cannot-connect" "$TMP/ru-proxy.txt" && fail "nobody's connect() to the proxy socket failed: file permission, not the peer check"
    rej_after "$n" || fail "the proxy socket did not refuse nobody at accept (Req 11)"
    # F450 (V4-306): the two refusals name nobody's uid and their listeners --
    # the proxy's among them, which the foreign-uid daemon above cannot stage.
    [ "$(grep -c "^warn event=listener-peer-rejected uid=$NB_UID detail=admin\$" "$TMP/realuser.log")" -eq 1 ] \
        || { cat "$TMP/realuser.log"; fail "admin.sock's refusal of nobody did not log 'uid=$NB_UID detail=admin' once (F450)"; }
    [ "$(grep -c "^warn event=listener-peer-rejected uid=$NB_UID detail=proxy\$" "$TMP/realuser.log")" -eq 1 ] \
        || { cat "$TMP/realuser.log"; fail "the proxy socket's refusal of nobody did not log 'uid=$NB_UID detail=proxy' once (F450)"; }
    # The control: without the daemon's group, nobody is stopped by site.sock's
    # 0660 at connect() and the daemon never sees it -- so the two refusals
    # above were the peer check, not a file permission counted by mistake.
    n=$(rej)
    as_nobody_alone "$RU/authd_admin" list-users --socket "$RU/s.sock" > "$TMP/ru-perm.txt" 2>&1 \
        && fail "nobody without the daemon's group reached site.sock"
    grep -q "cannot-connect" "$TMP/ru-perm.txt" || fail "nobody without the daemon's group was not stopped at connect(): $(cat "$TMP/ru-perm.txt")"
    sleep 0.3
    [ "$(rej)" -eq "$n" ] || fail "a connect() refused by file permission was counted as a peer rejection"
    kill -0 "$DPID" 2>/dev/null || fail "the real-user daemon died refusing a peer"
    echo "PASS: E2E: a real second user (nobody, uid $NB_UID) is served where its uid is listed and refused at accept where it is not; without the group it never reaches the check"
    # V4-42 (audit F122, spec 12): a device key owned by another user is
    # refused even when its mode is right. Such a file is unreadable to anyone
    # but its owner and root, so root runs the client: with mode 0600 passing
    # the custody check's other half, the owner comparison is the only barrier.
    # The canary is a root-owned copy, which root may open: the refusal is
    # about whose file it is, not about root. Root needs a passphrase file of
    # its own too: the client holds that file to the same custody rule, and
    # CI's first run of this leg stopped there, at not-owned-by-this-user.
    mkdir "$RU/ck" && cp "$TMP/dev/$HANDLE.ek" "$RU/ck/foreign.ek" && chmod 0600 "$RU/ck/foreign.ek" \
        || fail "could not copy the device key for the custody leg"
    # shellcheck disable=SC2086
    $AS install -m 0600 "$TMP/opass" "$RU/ck/opass" || fail "could not make root's own passphrase file"
    # shellcheck disable=SC2086
    $AS chown "$NB_UID" "$RU/ck/foreign.ek" || fail "could not hand the key copy to nobody"
    [ "$(stat -c %u:%a "$RU/ck/foreign.ek")" = "$NB_UID:600" ] || fail "the foreign key copy is not nobody's, mode 0600"
    # shellcheck disable=SC2086
    $AS "$CLIENT" login --handle "$HANDLE" --key "$RU/ck/foreign.ek" --passphrase-file "$RU/ck/opass" \
        --server-id authd --server-pub "$TMP/d/server.pub" --unix "$TMP/p.sock" --proxy-v2 \
        > /dev/null 2> "$TMP/ck-foreign.err" && fail "the client opened a device key owned by another user (spec 12)"
    grep -q 'unsafe-permissions' "$TMP/ck-foreign.err" \
        || fail "a device key owned by another user was refused for another reason: $(cat "$TMP/ck-foreign.err")"
    # shellcheck disable=SC2086
    $AS install -m 0600 "$TMP/dev/$HANDLE.ek" "$RU/ck/own.ek" || fail "could not make root's own key copy"
    # shellcheck disable=SC2086
    $AS "$CLIENT" login --handle "$HANDLE" --key "$RU/ck/own.ek" --passphrase-file "$RU/ck/opass" \
        --server-id authd --server-pub "$TMP/d/server.pub" --unix "$TMP/p.sock" --proxy-v2 \
        > /dev/null 2> "$TMP/ck-own.err" || ckrc=$?
    grep -q 'unsafe-permissions' "$TMP/ck-own.err" && fail "root's own 0600 key copy was refused as unsafe-permissions (the canary)"
    # F381: and the canary got as far as the key takes it. Two absences were
    # all that was asked of this run, so one that died before the custody
    # check, for any reason, passed as "not refused". The key is opened
    # before the client connects: a run that logged in, or that stopped at
    # the connection, had its key and its passphrase file accepted.
    [ "${ckrc:-0}" -eq 0 ] || grep -q 'cannot connect' "$TMP/ck-own.err" \
        || fail "root's own key copy was not refused for custody, but the run ended some other way (exit ${ckrc:-0}): $(cat "$TMP/ck-own.err")"
    echo "PASS: E2E: a device key owned by another user is refused as unsafe-permissions though its mode is 0600; the owner's own copy is not (spec 12)"
    # V4-48: the passphrase file is held to the same rule (authd_secret.c's
    # owner check), and CI's first run of the leg above hit it by accident.
    # A 0600 copy that nobody owns must be refused before any key is opened;
    # root's own copy, used above, is the canary.
    cp "$TMP/opass" "$RU/ck/foreign.pass" && chmod 0600 "$RU/ck/foreign.pass" \
        || fail "could not copy the passphrase file for the custody leg"
    # shellcheck disable=SC2086
    $AS chown "$NB_UID" "$RU/ck/foreign.pass" || fail "could not hand the passphrase copy to nobody"
    # shellcheck disable=SC2086
    $AS "$CLIENT" login --handle "$HANDLE" --key "$RU/ck/own.ek" --passphrase-file "$RU/ck/foreign.pass" \
        --server-id authd --server-pub "$TMP/d/server.pub" --unix "$TMP/p.sock" --proxy-v2 \
        > /dev/null 2> "$TMP/ck-pass.err" && fail "the client used a passphrase file owned by another user (spec 12)"
    grep -q 'not-owned-by-this-user' "$TMP/ck-pass.err" \
        || fail "a passphrase file owned by another user was refused for another reason: $(cat "$TMP/ck-pass.err")"
    grep -q 'not-owned-by-this-user' "$TMP/ck-own.err" \
        && fail "root's own passphrase copy was refused as not-owned-by-this-user (the canary)"
    echo "PASS: E2E: a passphrase file owned by another user is refused as not-owned-by-this-user; the owner's own copy is not"
    kill -TERM "$DPID"
    i=0
    while kill -0 "$DPID" 2>/dev/null; do
        i=$((i + 1)); [ "$i" -gt 200 ] && fail "the real-user daemon did not exit on SIGTERM"
        sleep 0.05
    done
    wait "$DPID" 2>/dev/null || true
    DPID=""
else
    echo "SKIP: E2E: no setpriv, nobody, root or passwordless sudo here, so the real-second-user leg did not run"
fi

# ------------------------------------------------ sanitizer reports (F94)
#
# The daemons this script starts write to their own logs, which ctest never
# sees. Under a UBSan build UB now aborts the process (V4-14c), which some leg
# would notice -- but a report in a log nobody reads is how F94 went unseen,
# so every log this run wrote is searched for one, ASan's included.
scan_sanitizer_logs() {
    # ARH-02: scan logs recursively under $TMP so child legs writing into
    # subdirectories and lines 2615..end are covered too.
    _san_hit=$(find "$TMP" -type f \( -name '*.log' -o -name '*.err' -o -name '*.out' -o -name '*.txt' \) \
        -exec grep -lE 'runtime error:|ERROR: AddressSanitizer|ERROR: LeakSanitizer' {} + 2>/dev/null | head -n 1)
    if [ -n "$_san_hit" ]; then
        fail "a sanitizer report is in $_san_hit"
    fi
}
scan_sanitizer_logs
echo "PASS: E2E: no sanitizer report in any daemon or client log"

# --------------------------------------------------------- secret scan

# The passphrase bytes must not appear in any log. Unlike the daemon's logger,
# which has no arbitrary-buffer sink at all, the CLIs use fprintf freely -- so
# "it cannot happen by construction" is not an argument available here.
# V4-371 (F827): a function, run here and again at the very end. This file's
# first lines say "every log is scanned for secrets at the end", and a dozen
# legs and their logs had been added after the scans.
PASSHEX=$(cat "$TMP/opass")
scan_device_pass() {
    # V4-372 (F831): every file under the work directory, not the top-level
    # *.log, *.err and *.txt only: the end-of-run line said "any file", and a
    # passphrase in a leg's own directory, or in a *.out, went unseen.
    # The passphrase file and its copies are the passphrase and nothing
    # else; anything that contains it besides is a leak. The scan has to
    # find the file itself, or it is looking at nothing.
    # V4-373 (F845): grep's status 2 (a file it could not read) ended the
    # script here, under set -e, with no FAIL line.
    DPRC=0
    DPALL=$(grep -rli -- "$PASSHEX" "$TMP" 2>"$TMP/scan-dev.err") || DPRC=$?
    [ "$DPRC" -le 1 ] || fail "the device-passphrase scan could not read every file under the work directory: $(head -2 "$TMP/scan-dev.err")"
    printf '%s\n' "$DPALL" | grep -qxF "$TMP/opass" \
        || fail "the device-passphrase scan did not find the passphrase file itself, so it shows nothing (F831)"
    DPHIT=$(printf '%s\n' "$DPALL" | while IFS= read -r f; do cmp -s "$f" "$TMP/opass" || echo "$f"; done | head -1)
    [ -z "$DPHIT" ] || fail "the device passphrase appears in $DPHIT"
}
scan_device_pass
# V4-254 (F369): every log line the daemon wrote in this whole run is a
# level and then key=value words, nothing else. Two events used to carry a
# detail of several words ("ok revoke=all", "invalid (now locked)"), which a
# key=value reader takes apart into a key the field list does not have.
loglines=$(grep -cE '^(debug|info|warn|error) ' "$TMP/authd.log")
[ "$loglines" -gt 50 ] || fail "only $loglines log lines to look at, so the shape check shows nothing"
odd=$(grep -E '^(debug|info|warn|error) ' "$TMP/authd.log" | grep -vE '^(debug|info|warn|error)( [a-z]+=[^ =]+)+$' | head -3)
[ -z "$odd" ] || fail "a daemon log line is not a level followed by key=value words (F369): $odd"
# (Only where the recovery leg ran: it needs node, which is optional. Without
# node this line failed the whole test, F722.)
if [ -n "$NODE" ] && [ -n "$RECOVERY" ] && [ -x "$NODE" ]; then
    grep -qE '^warn event=recovery-use slot=[0-9]+ detail=(ok|ok-revoke-all|invalid|invalid-locked|locked)$' "$TMP/authd.log" \
        || fail "no recovery-use line with a one-word detail was logged, so the shape check did not see one (F369)"
fi
echo "PASS: E2E: all $loglines daemon log lines are a level and key=value words (F369)"

# V4-181, F257: the scan above looks for the DEVICE passphrase, which no
# daemon ever receives. The SERVER key's passphrase -- what every daemon here
# and `authd_admin init`, `audit-verify` and `pseudonym` read from a file --
# was never looked for. It is 32 raw bytes, so it is looked for raw, as hex
# and as base64, whole and as its first and last 16 bytes, in every regular
# file under the work directory except the passphrase files themselves. The
# scan first has to find a planted copy, in each form.
scan_server_pass() {
python3 - "$TMP" <<'PYEOF'
import base64, os, sys
tmp = sys.argv[1]
names = [os.path.join(tmp, d, "pass") for d in ("d", "su", "fk")]
secrets = []
for n in names:
    b = open(n, "rb").read()
    if len(b) < 16:
        print("FAIL: %s is %d bytes: nothing to look for" % (n, len(b))); sys.exit(1)
    if b not in secrets:
        secrets.append(b)
def forms(b):
    out = []
    for part in (b, b[:16], b[-16:]):
        out += [part, part.hex().encode(), part.hex().upper().encode()]
    # base64 of the whole value only: a part's encoding depends on alignment
    out += [base64.b64encode(b).rstrip(b"="), base64.urlsafe_b64encode(b).rstrip(b"=")]
    return out
def hits(path):
    data = open(path, "rb").read()
    return [i for sec in secrets for i, f in enumerate(forms(sec)) if f in data]
for sec in secrets[:1]:
    for i, f in enumerate(forms(sec)):
        plant = os.path.join(tmp, "planted.scan")
        open(plant, "wb").write(b"mldsa-authd: read " + f + b" from the file\n")
        found = i in hits(plant)
        os.unlink(plant)
        if not found:
            print("FAIL: the scan does not find a planted passphrase in form %d" % i); sys.exit(1)
scanned, bad = 0, []
for root, _dirs, files in os.walk(tmp):
    for fn in files:
        path = os.path.join(root, fn)
        if path in names or not os.path.isfile(path) or os.path.islink(path):
            continue
        scanned += 1
        if hits(path):
            bad.append(path)
if scanned < 20:
    print("FAIL: only %d files scanned: the work directory is not what this expects" % scanned); sys.exit(1)
for b in bad:
    print("FAIL: the server key's passphrase appears in %s" % b)
if bad:
    sys.exit(1)
print("PASS: E2E: the server key's passphrase appears in none of %d files (%d passphrases; raw, hex, base64) (F257)"
      % (scanned, len(secrets)))
PYEOF
}
scan_server_pass || fail "the server key's passphrase scan failed (F257)"

# No secret-key BYTES are scanned for here: every key this flow writes is
# sealed, and this script holds no plaintext key to look for. The header scan
# (after init, and again at the very end) finds a file that BEGINS with
# MLDSASK; key bytes anywhere else are looked for by test_authd_cli, which
# opens each sealed key in-process and scans for windows of it (V4-15c).
# -F -- : the code is base64url, and one in 64 begins with '-', which grep
# read as OPTIONS (audit finding F89). "-V..." printed grep's version and
# exited 0 -- a false FAIL; most other option strings exited 2, and the check
# passed without searching anything. -F because a code is a string, not a
# pattern.
if grep -qF -- "$CODE" "$TMP/authd.log"; then fail "the login code appears in the daemon log"; fi
# V4-200, F279: the line above looks for the code as the CLIENT prints it,
# base64url, and the daemon never writes base64: if it leaked a code it would
# be as hex (a fingerprint-shaped field) or as raw or escaped bytes. That one
# grep was this script's whole check of the real daemon's journal for a code,
# and it could not find one. Both codes this script holds are now decoded and
# looked for in every daemon log, raw, as hex in both cases and as base64 in
# both alphabets, whole and as their first and last 16 bytes -- after the scan
# has found a planted copy in each form.
python3 - "$TMP" "$CODE" "$CODEP" <<'PYEOF' || fail "the login-code scan of the daemon logs failed (F279)"
import base64, glob, os, sys
tmp, codes = sys.argv[1], sys.argv[2:]
secrets = []
for c in codes:
    b = base64.urlsafe_b64decode(c + "=" * (-len(c) % 4))
    if len(b) != 32:
        print("FAIL: a login code decodes to %d bytes, not 32" % len(b)); sys.exit(1)
    secrets.append(b)
def forms(b):
    out = []
    for part in (b, b[:16], b[-16:]):
        out += [part, part.hex().encode(), part.hex().upper().encode()]
    out += [base64.b64encode(b).rstrip(b"="), base64.urlsafe_b64encode(b).rstrip(b"=")]
    return out
def hits(path):
    data = open(path, "rb").read()
    return [i for sec in secrets for i, f in enumerate(forms(sec)) if f in data]
for i, f in enumerate(forms(secrets[0])):
    plant = os.path.join(tmp, "planted-code.scan")
    open(plant, "wb").write(b"info event=login-code fp=" + f + b"\n")
    found = i in hits(plant)
    os.unlink(plant)
    if not found:
        print("FAIL: the scan does not find a planted login code in form %d" % i); sys.exit(1)
logs = sorted(glob.glob(os.path.join(tmp, "*.log")))
if len(logs) < 5 or not any(b"event=login-code-issued" in open(l, "rb").read() or b"event=started" in open(l, "rb").read() for l in logs):
    print("FAIL: %d daemon logs found: the work directory is not what this expects" % len(logs)); sys.exit(1)
bad = [l for l in logs if hits(l)]
for l in bad:
    print("FAIL: a login code appears in %s" % l)
if bad:
    sys.exit(1)
print("PASS: E2E: neither login code appears in any of %d logs, in any of %d forms (F279)" % (len(logs), len(forms(secrets[0]))))
PYEOF
echo "PASS: E2E: no passphrase and no login code appears in any log"

# ------------------------------------------ Req 10, after every key operation
#
# The header scan at the top runs once, right after init -- before keygen,
# rotation, recovery and the carol and dave legs had written anything, so it
# covered none of them (CLAIMS D10). The same scan, now that all of them have.
found=""
for f in $(find "$TMP" -type f); do
    case "$(head -c 8 "$f" 2>/dev/null || true)" in
        MLDSASK1|MLDSASK2) found="$f" ;;
    esac
done
[ -z "$found" ] || fail "a plaintext MLDSASK file was written: $found (Req 10)"
echo "PASS: E2E: after every key operation, still no plaintext secret-key file anywhere under the work directory"
# V4-348 (F713): no store, and nowhere to make one. A start with store_path
# in a directory the daemon cannot write said `io` and nothing else, which
# is the first start of a deployment that put the store outside the state
# directory. (As root every directory can be written, so there it is a SKIP.)
if [ "$(id -u)" -eq 0 ]; then
    echo "SKIP: E2E: root can write any directory, so a store that cannot be created is not staged (F713)"
else
    mkdir -p "$TMP/ro" || fail "could not make the read-only directory"
    sed "s|^store_path = .*|store_path = $TMP/ro/store.sqlite3|" "$TMP/fs.conf" > "$TMP/ro.conf"
    chmod 0555 "$TMP/ro"
    rc=0
    "$DAEMON" --config "$TMP/ro.conf" > "$TMP/ro.log" 2>&1 || rc=$?
    chmod 0755 "$TMP/ro"
    [ "$rc" -eq 1 ] || fail "a start whose store could not be created exited $rc, expected 1: $(cat "$TMP/ro.log")"
    grep -qF "there is no store, and this user cannot create one in its directory" "$TMP/ro.log" \
        || fail "a start whose store could not be created did not say that its directory cannot be written (F713): $(cat "$TMP/ro.log")"
    [ ! -e "$TMP/ro/store.sqlite3" ] || fail "a store appeared in a directory that could not be written"
    echo "PASS: E2E: a start with no store and a directory it cannot write says so (F713)"
fi
# V4-342 (F657): a signal DURING start-up. The handlers were installed after
# the last socket was bound, so a SIGTERM before that killed the daemon where
# it stood and left a store that start had created; a SIGHUP there, which the
# spec says is ignored, killed it too. The window is held open here, not hit
# by luck: the daemon is given a standard error that is a pipe already full,
# so it stops in the first line it prints -- "created a new, empty store",
# after the store is made and before anything else -- and stays there until
# this test reads the pipe. The signal is sent while it waits.
# LAST in this file on purpose: every older check of a signal, of an exit
# status and of `started` is named by a committed mutation, and a check put
# ahead of them would be the one those mutants die by.
rm -f "$TMP/fs/new.sqlite3" "$TMP/fs/new.sqlite3-wal" "$TMP/fs/new.sqlite3-shm" "$TMP/fsa.sock"
SG=0
python3 - "$DAEMON" "$TMP/fs.conf" "$TMP/fs/new.sqlite3" "$TMP/fsp.sock" > "$TMP/sig.txt" 2>&1 <<'PYEOF' || SG=$?
import fcntl, os, resource, signal, socket, sqlite3, subprocess, sys, time
daemon, conf, store, psock = sys.argv[1:5]
CONF = conf
CREATED = "created a new, empty store"
STOPPED = "stopped by a signal before it had started"
kids = []

def gone():
    for s in ("", "-wal", "-shm"):
        try: os.unlink(store + s)
        except FileNotFoundError: pass

def spawn(stderr, env=None, alarm_blocked=False, short_memlock=False, conf=None):
    # alarm_blocked (F712, F719): started as from a shell that had SIGALRM
    # and SIGTERM blocked.
    # short_memlock (F723): with a soft RLIMIT_MEMLOCK of 1 MiB, so that the
    # start prints its warning about it -- on every host, not only on those
    # whose default is short. That line was a plain write, and a daemon held
    # on its standard error that reached it could not be stopped.
    def pre():
        if alarm_blocked:      # and SIGTERM with it (F719)
            signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGALRM, signal.SIGTERM})
        if short_memlock:
            hard = resource.getrlimit(resource.RLIMIT_MEMLOCK)[1]
            want = 1 << 20
            if hard != resource.RLIM_INFINITY and hard < want:
                want = hard
            resource.setrlimit(resource.RLIMIT_MEMLOCK, (want, hard))
    p = subprocess.Popen([daemon, "--config", conf or CONF], stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=stderr, env=env,
                         preexec_fn=pre if (alarm_blocked or short_memlock) else None)
    kids.append(p)
    return p

def fill(w):
    """Fill a pipe to its last byte through `w`; returns how much went in."""
    fl = fcntl.fcntl(w, fcntl.F_GETFL)
    fcntl.fcntl(w, fcntl.F_SETFL, fl | os.O_NONBLOCK)
    n = 0
    for chunk in (b"." * 4095 + b"\n", b"\n"):
        try:
            while True:
                n += os.write(w, chunk)
        except BlockingIOError:
            pass
    fcntl.fcntl(w, fcntl.F_SETFL, fl)         # the daemon's writes must BLOCK
    return n

def held(until_path, conf=None):
    """A daemon stopped in its first line of output, on a pipe already full.
    `until_path` is what shows it got that far: a file it makes just before."""
    r, w = os.pipe()
    filled = fill(w)
    p = spawn(w, short_memlock=True, conf=conf)
    os.close(w)
    end = time.monotonic() + 30
    while not os.path.exists(until_path):
        if p.poll() is not None or time.monotonic() > end:
            print(f"the daemon did not get as far as {until_path} (exit {p.poll()})"); sys.exit(9)
        time.sleep(0.01)
    # It cannot get past the line it prints next; the pause lets it reach it.
    time.sleep(0.5)
    if p.poll() is not None:
        print(f"the daemon ended by itself while held (exit {p.returncode})"); sys.exit(9)
    return p, r, filled

def drain(r, p, until=None, limit=30.0):
    """Read the pipe until the daemon is gone, or until `until` has been seen."""
    os.set_blocking(r, False)
    got, end = b"", time.monotonic() + limit
    while time.monotonic() < end:
        try:
            chunk = os.read(r, 65536)
        except BlockingIOError:
            chunk = None
        if chunk:
            got += chunk
            if until is not None and until in got:
                return got
            continue
        if chunk == b"":
            return got
        if until is None and p.poll() is not None:
            time.sleep(0.05)
            try:
                got += os.read(r, 65536)
            except BlockingIOError:
                pass
            return got
        time.sleep(0.01)
    return got

def ended(p, limit=20):
    try:
        return p.wait(timeout=limit)
    except subprocess.TimeoutExpired:
        p.kill(); p.wait()
        return None

def main():
    # Leg 1: SIGTERM, held on the line that says the store was created.
    # Since V4-348 (F710) the pipe is NOT read to let it go: one SIGTERM
    # must end a daemon that is held on its first line, by itself. The line
    # it was held on is lost and it says nothing more, so what is asked is
    # what it did: exit 0, the store it created gone, nothing served.
    gone()
    p, r, filled = held(store)
    p.send_signal(signal.SIGTERM)
    rc = ended(p, limit=10)
    if rc is None:
        os.close(r)
        print("TERM: one SIGTERM did not end a daemon held on its first line of output, in ten seconds")
        return 11
    got = drain(r, p)
    os.close(r)
    text = got[filled:].decode("utf-8", "replace")
    left = [s for s in ("", "-wal", "-shm") if os.path.exists(store + s)]
    if rc != 0 or left or "event=started" in text:
        print(f"TERM: exit {rc}, left {left}:\n{text}"); return 1
    print("TERM: exit 0 by itself, the created store removed, never started")

    # Leg 6 (F681): the same start, but something else writes to the store
    # while it is held. The store is no longer this start's to remove.
    gone()
    p, r, filled = held(store)
    # Not on a pause alone (F698): the row goes in once the daemon's own
    # three are there. Written before them, it would make the daemon refuse
    # the file, rightly, and this leg would report F681.
    end = time.monotonic() + 20
    while True:
        try:
            ro = sqlite3.connect(f"file:{store}?mode=ro", uri=True, timeout=5)
            n = ro.execute("SELECT count(*) FROM meta").fetchone()[0]
            ro.close()
        except sqlite3.Error:
            n = -1
        if n == 3:
            break
        if time.monotonic() > end:
            print(f"OTHER: the held daemon's store never held its three meta values ({n})"); return 9
        time.sleep(0.02)
    db = sqlite3.connect(store, timeout=10)
    db.execute("INSERT INTO meta(key, value) VALUES('written-by-another', x'00')")
    db.commit(); db.close()
    p.send_signal(signal.SIGTERM)
    rc = ended(p, limit=10)
    got = drain(r, p)
    os.close(r)
    text = got[filled:].decode("utf-8", "replace")
    # (What it would say of it is not asked: a daemon stopped while its
    # standard error is unread says nothing more, F710.)
    if rc != 0 or not os.path.exists(store) or "removed again" in text:
        print(f"OTHER: exit {rc}, store there: {os.path.exists(store)}:\n{text}"); return 6
    print("OTHER: a created store something else wrote to is left in place")

    # Leg 2: SIGHUP in the same place is not a stop.
    gone()
    p, r, filled = held(store)
    p.send_signal(signal.SIGHUP)
    time.sleep(0.2)
    got = drain(r, p, until=b"event=started")
    if b"event=started" not in got:
        rc = p.poll()
        print(f"HUP: the daemon did not start after a SIGHUP during start-up (exit {rc}):\n{got[filled:].decode('utf-8', 'replace')}")
        return 2
    got += drain(r, p, until=b"event=sighup-ignored", limit=10.0)
    p.send_signal(signal.SIGTERM)
    got += drain(r, p)
    rc = ended(p)
    os.close(r)
    text = got[filled:].decode("utf-8", "replace")
    if rc != 0 or "warn event=sighup-ignored" not in text or "warn event=store-created" not in text:
        print(f"HUP: exit {rc}:\n{text}"); return 2
    print("HUP: started, logged sighup-ignored and store-created, stopped 0")

    # Leg 3: the last look, with the sockets bound. The store is there now
    # (leg 2 served it), so the first line this start prints is
    # listening-unix, after the proxy-facing socket is bound: held there.
    p, r, filled = held(psock)
    p.send_signal(signal.SIGTERM)
    rc = ended(p, limit=10)
    got = drain(r, p)
    os.close(r)
    text = got[filled:].decode("utf-8", "replace")
    if (rc != 0 or "event=started" in text
            or os.path.exists(psock) or not os.path.exists(store) or "removed again" in text):
        print(f"BOUND: exit {rc}, socket there: {os.path.exists(psock)}, store there: {os.path.exists(store)}:\n{text}")
        return 3
    print("BOUND: exit 0, never started, the socket removed, the store it found left")

    # Leg 4: the first look, before anything is opened. No holding here --
    # the daemon prints nothing before its key is open -- so the signal is
    # sent at a growing delay after the spawn. Too early and it takes its
    # default action (the handlers are not in yet): taken again, later. The
    # first attempt the daemon handled is judged; one that overshot the key
    # (a listening line) is forgiven twice, since a loaded machine can
    # stretch a 10 ms sleep past it.
    late = 0
    for i in range(14):
        delay = 0.005 * (2 ** min(i, 9))
        p = spawn(subprocess.PIPE)
        time.sleep(delay)
        p.send_signal(signal.SIGTERM)
        try:
            _, err = p.communicate(timeout=30)
        except subprocess.TimeoutExpired:
            p.kill(); p.communicate()
            print("KEY: the daemon did not stop"); return 4
        text = err.decode("utf-8", "replace")
        if p.returncode == -signal.SIGTERM:
            continue                                   # before the handlers
        if p.returncode == 0 and STOPPED in text and "event=listening" not in text and "event=started" not in text:
            print(f"KEY: a SIGTERM {delay * 1000:.0f} ms after the spawn ended the start before anything was bound")
            break
        # Too late, by however much (F698: one that had already started is
        # late like any other, and was failed outright).
        late += 1
        if late >= 3 or p.returncode != 0:
            print(f"KEY: exit {p.returncode} at {delay * 1000:.0f} ms:\n{text}"); return 4
    else:
        print("KEY: no attempt was handled in fourteen"); return 9

    # Leg 5 (F679): a RUNNING daemon whose standard error stops being read.
    # It blocks in the next line it logs. Each SIGTERM must get it out of
    # one such write (one line is lost each time), so a few of them stop
    # it; with the handlers still restarting calls, none ever does.
    r, w = os.pipe()
    p = spawn(w)
    got = drain(r, p, until=b"event=started")
    if b"event=started" not in got:
        print(f"RUN: the daemon did not start (exit {p.poll()})"); return 9
    time.sleep(0.2)
    fill(w)
    os.close(w)
    p.send_signal(signal.SIGHUP)              # makes it log, and so block
    time.sleep(0.5)
    # ONE SIGTERM (F692). It ends the write that is waiting; the lines of
    # the shutdown would each wait in their turn, and are not attempted.
    p.send_signal(signal.SIGTERM)
    rc = ended(p, limit=10)
    os.close(r)
    if rc is None:
        print("RUN: one SIGTERM did not stop a daemon blocked on its standard error in ten seconds"); return 5
    if rc != 0:
        print(f"RUN: exit {rc}"); return 5
    print("RUN: a daemon blocked on its standard error was stopped by one SIGTERM, exit 0")

    # Leg 9 (F700): the same, for a daemon that was IDLE when its standard
    # error stopped being read: no SIGHUP first, so the SIGTERM finds it in
    # poll() and it is the first line of its shutdown that waits, with no
    # second signal coming. V4-345's remedy needed one. And started with
    # SIGALRM blocked (F712), which the daemon's time limit must not mind.
    r, w = os.pipe()
    p = spawn(w, alarm_blocked=True)
    got = drain(r, p, until=b"event=started")
    if b"event=started" not in got:
        print(f"IDLE: the daemon did not start (exit {p.poll()})"); return 9
    time.sleep(0.2)
    fill(w)
    os.close(w)
    p.send_signal(signal.SIGTERM)
    rc = ended(p, limit=10)
    os.close(r)
    if rc is None:
        print("IDLE: one SIGTERM did not stop an idle daemon whose standard error nobody reads, in ten seconds"); return 10
    if rc != 0:
        print(f"IDLE: exit {rc}"); return 10
    print("IDLE: an idle daemon whose standard error nobody reads was stopped by one SIGTERM, exit 0")

    # Leg 12 (F720): a stop that finds the daemon waiting in a log line, to
    # a log that is read again within its quarter second. The line in flight
    # is lost; the shutdown is not. Before V4-349 the stop signal itself
    # closed the log.
    # V4-350 (F726): the reading begins 80 ms AFTER the signal, not at once.
    # Read at once, on Linux, the pipe was emptied before the daemon's
    # blocked write had seen the signal: the line was written, not ended,
    # and a daemon with the defect logged its shutdown like any other. So
    # an attempt counts only if (a) the read began between 50 and 200 ms
    # after the signal and (b) the line in flight is NOT in what was read:
    # then, and only then, the signal ended a line, and the shutdown must
    # be there. Anything else is made again, eight times at most.
    judged = False
    for attempt in range(8):
        r, w = os.pipe()
        p = spawn(w)
        got = drain(r, p, until=b"event=started")
        if b"event=started" not in got:
            print(f"MID: the daemon did not start (exit {p.poll()})"); return 9
        time.sleep(0.2)
        fill(w)
        os.close(w)
        p.send_signal(signal.SIGHUP)              # logs, and blocks
        time.sleep(0.5)
        t0 = time.monotonic()
        p.send_signal(signal.SIGTERM)
        time.sleep(0.08)
        began = time.monotonic() - t0
        got = drain(r, p)
        rc = ended(p)
        os.close(r)
        if rc != 0:
            print(f"MID: exit {rc}"); return 12
        text = got.decode("utf-8", "replace")
        if not (0.05 <= began <= 0.20) or "event=sighup-ignored" in text:
            continue                               # late, or no line was lost: says nothing
        judged = True
        if "event=stopped" not in text:
            print(f"MID: a stop ended the line the daemon was waiting in, and the daemon then logged none of its "
                  f"shutdown to a log that was read {began * 1000:.0f} ms later:\n{text}")
            return 12
        break
    if not judged:
        print("MID: in eight attempts the stop never ended a line that was in flight: this leg shows nothing"); return 9
    print("MID: a stop that ended the line the daemon was waiting in cost that line, and the shutdown was logged")

    # Leg 13 (F727): stop signals that keep coming. Held on its first line
    # while it starts, and sent SIGTERM every tenth of a second: the line's
    # quarter second counts from the first, and the daemon is gone long
    # before the three seconds of signals are.
    gone()
    p, r, filled = held(store)
    t0, rc = time.monotonic(), None
    while rc is None and time.monotonic() - t0 < 3.0:
        p.send_signal(signal.SIGTERM)
        try:
            rc = p.wait(timeout=0.1)
        except subprocess.TimeoutExpired:
            pass
    took = time.monotonic() - t0
    if rc is None:
        rc2 = ended(p, limit=5)
        os.close(r)
        print(f"AGAIN: three seconds of SIGTERMs a tenth of a second apart did not end a daemon held on its first line (it ended {'after they stopped' if rc2 is not None else 'never'})")
        return 13
    os.close(r)
    if rc != 0 or os.path.exists(store):
        print(f"AGAIN: exit {rc}, store there: {os.path.exists(store)}"); return 13
    print(f"AGAIN: SIGTERM every tenth of a second ended a held daemon in {took:.2f} s")

    # Leg 7 (F691): a line lost to a signal is ONE line. The daemon is
    # blocked in a log line as above, a second SIGHUP ends that write, and
    # the pipe is then read: the next thing it logs must arrive.
    r, w = os.pipe()
    p = spawn(w)
    got = drain(r, p, until=b"event=started")
    if b"event=started" not in got:
        print(f"LOG: the daemon did not start (exit {p.poll()})"); return 9
    time.sleep(0.2)
    fill(w)
    os.close(w)
    p.send_signal(signal.SIGHUP)              # logs, and blocks
    time.sleep(0.5)
    p.send_signal(signal.SIGHUP)              # ends that write; it may block again in the next
    time.sleep(0.5)
    drain(r, p, limit=1.0)                    # the pipe is read: whatever was waiting goes
    p.send_signal(signal.SIGHUP)
    got = drain(r, p, until=b"event=sighup-ignored", limit=5.0)
    if b"event=sighup-ignored" not in got:
        print("LOG: after one interrupted line the daemon logged nothing more, with its pipe read"); return 7
    p.send_signal(signal.SIGTERM)
    got += drain(r, p)
    rc = ended(p)
    os.close(r)
    if rc != 0 or b"event=stopped" not in got:
        print(f"LOG: exit {rc}; the shutdown of a daemon whose log is read was not logged:\n{got.decode('utf-8', 'replace')}"); return 7
    print("LOG: a line lost to a signal was one line; the log went on, and the shutdown was logged")

    # Leg 8 (F693): READY=1 that could not be sent is sent again. systemd's
    # socket is stood in for, with its queue full when the daemon starts.
    npath = os.path.join(os.path.dirname(psock), "nfy.sock")
    try: os.unlink(npath)
    except FileNotFoundError: pass
    ns = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    ns.bind(npath)
    # Filled from as many sockets as it takes (F708). One sender stops at
    # its OWN send buffer, which on a host whose queue is long (512, what
    # systemd sets) comes before the receiver's queue is full: the daemon's
    # socket, a new one, then sent at once and this case showed nothing.
    # The queue is full when a socket that has sent nothing is refused.
    senders, sent = [], 0
    while len(senders) < 64:
        tx = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        tx.setblocking(False)
        senders.append(tx)
        first = True
        try:
            while sent < 1000000:
                tx.sendto(b"FILL", npath); sent += 1; first = False
        except (BlockingIOError, OSError):
            pass
        if first:
            break
    for tx in senders:
        tx.close()
    env = dict(os.environ, NOTIFY_SOCKET=npath)
    env.pop("WATCHDOG_USEC", None)
    r, w = os.pipe()
    p = spawn(w, env=env)
    os.close(w)
    got = drain(r, p, until=b"event=started")
    got += drain(r, p, until=b"could not send READY=1", limit=3.0)
    if b"event=started" not in got or b"could not send READY=1" not in got:
        p.send_signal(signal.SIGTERM); drain(r, p); ended(p); os.close(r); ns.close()
        print(f"READY: the stand-in's queue was not full for the daemon ({sent} datagrams): this leg shows nothing\n{got.decode('utf-8', 'replace')}")
        return 9
    ns.setblocking(False)
    ready, end = False, time.monotonic() + 8
    while not ready and time.monotonic() < end:
        try:
            ready = (ns.recv(64) == b"READY=1")
        except BlockingIOError:
            time.sleep(0.05)
    p.send_signal(signal.SIGTERM)
    drain(r, p); rc = ended(p); os.close(r); ns.close()
    try: os.unlink(npath)
    except FileNotFoundError: pass
    if not ready or rc != 0:
        print(f"READY: with the queue emptied no READY=1 came in eight seconds (exit {rc})"); return 8
    print("READY: a READY=1 that found the queue full was sent again once there was room")

    # Leg 14 (V4-361, F773): the start that created the store is held, and
    # meanwhile something listens on its socket, as a second daemon of the
    # same configuration would. Let go, the start fails `in-use`; the store,
    # which that other daemon would be serving and has not yet written to,
    # is not removed. (The store looks exactly as a creation leaves it, so
    # F681's question cannot tell.)
    # V4-362 (F777, F780): and the same on each of the other sockets of the
    # configuration, the loopback port among them. With listen_port set,
    # which the example configuration does, the port is the first thing a
    # second daemon finds taken; that start said `bind` and removed the
    # store. Each socket has its own line in the daemon and its own flag.
    base = psock[:-len("p.sock")]
    for what, said, code in (("proxy", "unix listener", 14), ("site", "site socket", 15),
                             ("admin", "admin socket", 15), ("port", "loopback listener", 16)):
        gone()
        for c in "psa":
            try: os.unlink(base + c + ".sock")
            except FileNotFoundError: pass
        use = conf
        if what == "port":
            other = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            other.bind(("127.0.0.1", 0))
            use = conf + ".port"
            with open(conf) as f, open(use, "w") as g:
                g.write(f.read() + f"listen_port = {other.getsockname()[1]}\n")
        p, r, filled = held(store, use)
        if what != "port":
            other = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            other.bind(base + {"proxy": "p", "site": "s", "admin": "a"}[what] + ".sock")
        other.listen(8)
        got = drain(r, p)
        rc = ended(p, limit=20)
        os.close(r)
        text = got[filled:].decode("utf-8", "replace")
        there = os.path.exists(store)
        other.close()
        for c in "psa":
            try: os.unlink(base + c + ".sock")
            except FileNotFoundError: pass
        gone()
        if said not in text or "in-use" not in text or rc != 1:
            print(f"PEER({what}): the held start did not fail `in-use` at its {said} (exit {rc}): this leg shows nothing\n{text}")
            return code if what == "port" else 9
        if not there or "removed again" in text or "may be using it; it is left in place" not in text:
            print(f"PEER({what}): exit {rc}, store there: {there}:\n{text}"); return code
    print("PEER: a start that failed because another daemon was listening, on any of its three sockets or its port, left the store it had created")
    return 0

rc = 9
try:
    rc = main()
except SystemExit as e:
    rc = e.code if isinstance(e.code, int) else 9
except Exception as e:
    print(f"the signal test itself failed: {e!r}")
finally:
    for k in kids:                            # F687: none outlives this test
        if k.poll() is None:
            k.kill()
            k.wait()
sys.exit(rc)
PYEOF
case "$SG" in
0) ;;
1) cat "$TMP/sig.txt"; fail "a SIGTERM during start-up did not stop the daemon cleanly: it must exit 0, never start, and take the store it created with it (F657)" ;;
2) cat "$TMP/sig.txt"; fail "a SIGHUP during start-up ended the daemon or was not logged (F657)" ;;
3) cat "$TMP/sig.txt"; fail "a SIGTERM after the sockets were bound and before the daemon had started did not end the start cleanly (F683)" ;;
4) cat "$TMP/sig.txt"; fail "a SIGTERM while the key was being opened did not end the start before anything was bound (F683)" ;;
5) cat "$TMP/sig.txt"; fail "a running daemon blocked on a standard error nobody reads could not be stopped by SIGTERM (F679)" ;;
6) cat "$TMP/sig.txt"; fail "a start that created its store removed it although something else had written to it since (F681)" ;;
7) cat "$TMP/sig.txt"; fail "after one log line was lost to a signal the daemon logged nothing more, or did not log its shutdown (F691)" ;;
8) cat "$TMP/sig.txt"; fail "a READY=1 that could not be sent when the daemon started was never sent again (F693)" ;;
10) cat "$TMP/sig.txt"; fail "an idle daemon whose standard error nobody reads was not stopped by one SIGTERM (F700)" ;;
11) cat "$TMP/sig.txt"; fail "a daemon held on its first line of output while starting was not stopped by one SIGTERM (F710)" ;;
12) cat "$TMP/sig.txt"; fail "a stop that found the daemon waiting in a log line closed the log, to a reader that was there (F720)" ;;
13) cat "$TMP/sig.txt"; fail "stop signals that kept coming kept a held daemon from stopping (F727)" ;;
14) cat "$TMP/sig.txt"; fail "a start that failed because another daemon was listening on its socket removed the store it had created, which that daemon may be serving (F773)" ;;
15) cat "$TMP/sig.txt"; fail "a start that failed because another daemon was listening on its site or admin socket removed the store it had created (F780)" ;;
16) cat "$TMP/sig.txt"; fail "a start that failed because its loopback port was taken did not say in-use, or removed the store it had created, which the daemon holding the port may be serving (F777)" ;;
*) cat "$TMP/sig.txt"; fail "the start-up signal test could not be made (exit $SG): this says nothing about F657" ;;
esac
rm -f "$TMP/fs/new.sqlite3" "$TMP/fs/new.sqlite3-wal" "$TMP/fs/new.sqlite3-shm"
echo "PASS: E2E: a SIGTERM while the daemon is starting stops it with exit 0 at either look, and removes the store that start created unless something else has written to it; a SIGHUP there is logged and ignored; a running daemon blocked on its standard error is stopped by one SIGTERM, and one whose log is read again goes on logging; a READY=1 that could not be sent is sent again (F657, F679, F681, F683, F691, F692, F693)"

# V4-364 (F787): a ROTATE that is late, and a second `rotate` meanwhile. The
# first rotation's request is held on the path (a relay that changes no
# byte); that run gives up after its twenty seconds and keeps .ek.next. The
# second run finds .ek live. It used to delete .ek.next on that -- "never
# committed" -- and when the held ROTATE then arrived, the daemon's active
# key was the one just deleted: no key in the directory logged in again.
# Now the second run offers the staged key again and removes nothing, so
# whichever request the daemon takes, the device still holds its key.
# After the start-up signal test on purpose, for the reason given there.
mkdir -p "$TMP/rt" "$TMP/rtdev" && chmod 0700 "$TMP/rtdev" || fail "could not set up the late-ROTATE leg"
RT=0
python3 - "$DAEMON" "$CLIENT" "$TMP" > "$TMP/rt.txt" 2>&1 <<'PYEOF' || RT=$?
import os, signal, socket, struct, subprocess, sys, threading, time
daemon, client, tmp = sys.argv[1:4]
def freeport():
    while True:
        t = socket.socket(); t.bind(("127.0.0.1", 0)); p = t.getsockname()[1]; t.close()
        if p not in (4002, 7462):
            return p
port = freeport()
conf = tmp + "/rt.conf"
with open(conf, "w") as f:
    f.write(f"store_path = {tmp}/rt/store.sqlite3\nkey_path = {tmp}/su/server.ek\n"
            f"key_passphrase_file = {tmp}/su/pass\nserver_id = authd\nlisten_port = {port}\n"
            f"site_socket = {tmp}/rt-s.sock\nadmin_socket = {tmp}/rt-a.sock\n"
            f"site_uids = {os.getuid()}\nadmin_uids = {os.getuid()}\n"
            f"rate_per_min = 60\nrate_burst = 60\n")
dlog = open(tmp + "/rt.log", "w")
dp = subprocess.Popen([daemon, "--config", conf], stdin=subprocess.DEVNULL, stdout=dlog, stderr=dlog)
rc = 9
try:
    end = time.monotonic() + 30
    while not os.path.exists(tmp + "/rt-s.sock"):
        if dp.poll() is not None or time.monotonic() > end:
            print("LATE: the daemon did not start"); sys.exit(9)
        time.sleep(0.05)
    kg = subprocess.run([client, "keygen", "--dir", tmp + "/rtdev", "--passphrase-file", tmp + "/opass"],
                        capture_output=True, text=True)
    handle = kg.stdout.strip()
    if kg.returncode != 0 or not handle:
        print("LATE: keygen failed", kg.stderr); sys.exit(9)
    ek = f"{tmp}/rtdev/{handle}.ek"; nxt = ek + ".next"
    img = open(f"{tmp}/rtdev/{handle}.pub", "rb").read()
    pk = img[9 + img[8]:]
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.connect(tmp + "/rt-s.sock")
    s.sendall(f"ENROLL user={b'late'.hex()} handle={handle.encode().hex()} pk={pk.hex()} via=signup\n".encode())
    ans = s.recv(256); s.close()
    if not ans.startswith(b"OK"):
        print("LATE: enrolment failed", ans); sys.exit(9)
    def args(sub, p):
        return [client, sub, "--handle", handle, "--key", ek, "--passphrase-file", tmp + "/opass",
                "--server-id", "authd", "--server-pub", tmp + "/d/server.pub", "--port", str(p)]
    live = {}                                 # the client now running, for the cut below
    def run(a, on_line=None):
        p = subprocess.Popen(a, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        live["p"] = p
        err = ""
        for line in p.stderr:
            err += line
            if on_line: on_line(line)
        p.stdout.read()
        return p.wait(), err

    k0 = open(ek, "rb").read()                # the key the first rotation will supersede
    def rx(c, n):
        b = b""
        while len(b) < n:
            ch = c.recv(n - len(b))
            if not ch: raise EOFError
            b += ch
        return b
    def rotations():
        # The daemon's own word that it committed a rotation: `event=rotate`.
        try: return sum(1 for l in open(tmp + "/rt.log") if " event=rotate " in l + " " and "event=rotate-" not in l)
        except OSError: return 0
    def wait_rotations(n, limit=20):
        end = time.monotonic() + limit
        while rotations() < n and time.monotonic() < end: time.sleep(0.05)
        return rotations() >= n

    class Relay:
        """Every byte both ways between a client and the daemon, except as a
        connection's policy says. `policy(i)` for the i-th connection (from 1)
        returns (hold_from, gate, cut_after): client frames from number
        `hold_from` on are kept back, until `gate` is set if there is one
        (never, without); nothing at all of the client's is sent until `gate`
        is set when hold_from is 1; and the client's side is closed once
        `cut_after` frames of the daemon's have been passed to it -- with a
        reset, so that the client's next write fails at once. The client is
        stopped while its last frame is passed and the reset made, so that it
        cannot write first whatever the scheduler does."""
        def __init__(self, policy, on_cut=None):
            self.policy, self.held, self.n = policy, [], 0
            self.on_cut = on_cut               # V4-375: run while the client is stopped, before the reset
            self.ls = socket.socket(); self.ls.bind(("127.0.0.1", 0))
            self.up = lambda: socket.create_connection(("127.0.0.1", port))
            self.ls.listen(4); self.addr = self.ls.getsockname()
            self.done = threading.Event()
            self.ends = 0                      # V4-378 (F880): connections whose client's end has been seen
            threading.Thread(target=self.serve, daemon=True).start()
        def settle(self, limit=60):
            """V4-378 (F880): wait until `held` is final -- every connection
            taken has seen its client's end, which is where one() fills it."""
            end = time.monotonic() + limit
            while time.monotonic() < end:
                if self.n >= 1 and self.ends >= self.n: return True
                time.sleep(0.02)
            return False
        def serve(self):
            while True:
                try: c, _ = self.ls.accept()
                except OSError: return
                self.n += 1
                threading.Thread(target=self.one, args=(c, self.n), daemon=True).start()
        def one(self, c, i):
            hold_from, gate, cut_after = self.policy(i)
            u = self.up()
            reader_out = threading.Event()
            def back():
                k = 0
                try:
                    while True:
                        h = rx(u, 4); body = rx(u, struct.unpack(">I", h)[0])
                        last = bool(cut_after) and k + 1 >= cut_after
                        if last:
                            pid = live["p"].pid
                            # F809, F815 (V4-370): it is the CLIENT this leg
                            # stops; the shell's clean-up resumes and ends it
                            # if this Python dies before the SIGCONT below.
                            with open(tmp + "/pystop-rt-client.pid", "w") as pf: pf.write(f"{pid}\n")
                            try:
                                os.kill(pid, signal.SIGSTOP); os.waitpid(pid, os.WUNTRACED)
                            except OSError:
                                try: os.unlink(tmp + "/pystop-rt-client.pid")   # F829: not left behind
                                except OSError: pass
                                raise
                        if not last:
                            c.sendall(h + body); k += 1; continue
                        try:
                            if self.on_cut: self.on_cut()
                            c.sendall(h + body)
                            c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                            # On Linux a close does not release a socket another
                            # thread is in recv() on, so no reset was sent: the
                            # reader is woken first and let go.
                            c.shutdown(socket.SHUT_RD); reader_out.wait(5)
                            c.close()
                            time.sleep(0.2)            # the reset reaches the client's socket first
                        finally:
                            os.kill(pid, signal.SIGCONT)
                            try: os.unlink(tmp + "/pystop-rt-client.pid")
                            except OSError: pass
                        return
                except (EOFError, OSError): pass
                try: c.close()
                except OSError: pass
            threading.Thread(target=back, daemon=True).start()
            n, mine = 0, []
            try:
                while True:
                    h = rx(c, 4); body = rx(c, struct.unpack(">I", h)[0]); n += 1
                    if hold_from and n >= hold_from:
                        mine.append(h + body)
                        if hold_from == 1:             # the whole session waits for the gate
                            gate.wait(60)
                            for fr in mine: u.sendall(fr)
                            mine.clear(); hold_from = 0
                    else:
                        u.sendall(h + body)
            except (EOFError, OSError): pass
            reader_out.set()
            parked = bool(mine) and gate is not None
            if parked:
                self.held.extend(mine)
            # V4-378 (F880): `held` is filled HERE, on this thread, once it has
            # seen the client's end. Step 1 read it as soon as the client had
            # exited, and on a busy machine got there first: "held 0", and the
            # leg stopped with nothing wrong. It waits in settle() now.
            self.ends += 1
            if parked:
                gate.wait(120)
                try:
                    for fr in mine: u.sendall(fr)
                    time.sleep(1.5)                    # the daemon serves it before the end arrives
                except OSError: pass
            try: u.close()
            except OSError: pass
            self.done.set()

    r0, e0 = run(args("login", port))
    if r0 != 0:
        print("LATE: the device could not log in before anything was tried:\n" + e0); sys.exit(9)

    # 1. The first rotation's ROTATE (the client's third frame) is held.
    release = threading.Event()
    r1path = Relay(lambda i: (3, release, 0))
    r1, e1 = run(args("rotate", r1path.addr[1]))
    r1path.settle()                            # F880: the relay's thread has counted what it holds
    if r1 == 0 or "no reply" not in e1 or not os.path.exists(nxt) or len(r1path.held) != 1:
        print(f"LATE: the first rotation was not left waiting for its reply (exit {r1}, held {len(r1path.held)}): "
              f"this leg shows nothing\n{e1}"); sys.exit(9)
    # 2. A second rotate. Its probe passes; the moment it has said `.ek` is
    # live, the held ROTATE is let go, and its own session waits until the
    # daemon has committed that one (V4-365, F792: it was a race of a few
    # hundred milliseconds, and SA2 was killed only when it went one way).
    base = rotations()
    committed = threading.Event()
    def gatekeeper():
        release.wait(120)
        if wait_rotations(base + 1): committed.set()
        else: committed.set()                  # judged below
    threading.Thread(target=gatekeeper, daemon=True).start()
    r2path = Relay(lambda i: (0, None, 0) if i == 1 else (1, committed, 0))
    def watch(line):
        if "is still the live key" in line: release.set()
    r2, e2 = run(args("rotate", r2path.addr[1]), watch)
    release.set(); r1path.done.wait(15)
    print("second rotate: exit", r2); print(e2)
    if rotations() != base + 1:
        print(f"LATE: the held ROTATE was not committed while the second rotation waited ({rotations() - base}): "
              "this leg shows nothing"); sys.exit(9)
    if "offering the key an earlier rotation staged" not in e2:
        print("LATE: the second rotation did not offer the staged key again"); sys.exit(2)
    if "no session was opened" not in e2 or "staged by an earlier rotation, is KEPT" not in e2 or not os.path.exists(nxt):
        print("LATE: the second rotation's session, refused because the late ROTATE had landed, did not keep the staged key"); sys.exit(5)
    ok = False
    for _ in range(2):
        r3, e3 = run(args("login", port)); print("login: exit", r3); print(e3)
        if r3 == 0: ok = True; break
    if not ok:
        print("LATE: no key in the directory logs in"); sys.exit(1)
    r4, e4 = run(args("login", port))
    if r4 != 0 or os.path.exists(nxt):
        print(f"LATE: after the rotation was resolved a login exited {r4}, .ek.next there: {os.path.exists(nxt)}\n{e4}"); sys.exit(3)

    # 3. (V4-365, F791) A re-offered key whose ROTATE cannot be written: the
    # connection is closed under the client the moment its login code has
    # come, with a reset. A staged key that never reached the daemon first
    # (its ROTATE is dropped, not held), then the re-offer through the cut.
    r3path = Relay(lambda i: (3, None, 0))
    ra, ea = run(args("rotate", r3path.addr[1]))
    if ra == 0 or "no reply" not in ea or not os.path.exists(nxt):
        print(f"LATE: the dropped rotation did not keep its key (exit {ra}): this leg shows nothing\n{ea}"); sys.exit(9)
    staged = open(nxt, "rb").read()
    cut = Relay(lambda i: (0, None, 0) if i == 1 else (0, None, 2))
    rb, eb = run(args("rotate", cut.addr[1]))
    print("cut rotate: exit", rb); print(eb)
    if "ROTATE could not be sent" not in eb:
        print("LATE: the cut connection did not fail the ROTATE's write: this leg shows nothing"); sys.exit(9)
    if not os.path.exists(nxt) or open(nxt, "rb").read() != staged or "staged by an earlier rotation, is KEPT" not in eb:
        print("LATE: a re-offered key whose ROTATE could not be written was removed"); sys.exit(6)
    rc_, ec_ = run(args("rotate", port))
    if rc_ != 0 or os.path.exists(nxt) or "offering the key an earlier rotation staged" not in ec_:
        print(f"LATE: the staged key was not then rotated to (exit {rc_})\n{ec_}"); sys.exit(6)

    # 4. (F790) A byte copy of the live key at .ek.next is not a staged key:
    # it is removed, and the rotation makes a new key and goes ahead.
    with open(nxt, "wb") as f: f.write(open(ek, "rb").read())
    os.chmod(nxt, 0o600)
    rd, ed = run(args("rotate", port))
    print("copy rotate: exit", rd); print(ed)
    if rd != 0 or os.path.exists(nxt) or "was a copy of the live key" not in ed:
        print("LATE: a copy of the live key at .ek.next stopped the rotation, or was kept"); sys.exit(7)
    re_, ee_ = run(args("login", port))
    if re_ != 0:
        print("LATE: the device does not log in after the rotation past a copy\n" + ee_); sys.exit(7)
    # V4-366 (F796): again with the directory read-only, so the copy cannot
    # be removed: the run stops and says to remove it by hand, and changes
    # nothing. (Root ignores the mode; the check is skipped then.) After
    # F790's check above, so a mutant of that branch is named by it.
    if os.geteuid() != 0:
        with open(nxt, "wb") as f: f.write(open(ek, "rb").read())
        os.chmod(nxt, 0o600)
        live_ek = open(ek, "rb").read()
        os.chmod(tmp + "/rtdev", 0o500)
        try:
            rw, ew = run(args("rotate", port))
        finally:
            os.chmod(tmp + "/rtdev", 0o700)
        print("read-only copy rotate: exit", rw); print(ew)
        if (rw == 0 or not os.path.exists(nxt) or open(ek, "rb").read() != live_ek
                or open(nxt, "rb").read() != live_ek
                or "could not be removed; remove it by hand and rotate" not in ew):
            print("LATE: a copy of the live key that could not be removed did not stop the run with its line"); sys.exit(10)
        os.unlink(nxt)
        re_, ee_ = run(args("login", port))
        if re_ != 0:
            print("LATE: the device does not log in after the read-only copy rotate\n" + ee_); sys.exit(10)

    # 5. (F790) A key the daemon will never take -- the one the first
    # rotation superseded -- is refused, kept, and the line says what ends it.
    with open(nxt, "wb") as f: f.write(k0)
    os.chmod(nxt, 0o600)
    before = open(ek, "rb").read()
    rf, ef = run(args("rotate", port))
    print("superseded rotate: exit", rf); print(ef)
    kept = os.path.exists(nxt) and open(nxt, "rb").read() == k0
    try: os.unlink(nxt)
    except FileNotFoundError: pass
    if rf == 0 or not kept or open(ek, "rb").read() != before or "the daemon will not take that key" not in ef:
        print("LATE: a re-offered key the daemon refused was removed, changed .ek, or was not explained"); sys.exit(8)

    # 6. And a staged key this passphrase does not open cannot be offered
    # again; it is not removed either, and nothing else is changed.
    with open(nxt, "wb") as f: f.write(b"not an envelope\n")
    os.chmod(nxt, 0o600)
    before = open(ek, "rb").read()
    r5, e5 = run(args("rotate", port))
    kept = os.path.exists(nxt) and open(nxt, "rb").read() == b"not an envelope\n"
    same = open(ek, "rb").read() == before
    names = sorted(os.listdir(tmp + "/rtdev"))
    try: os.unlink(nxt)
    except FileNotFoundError: pass           # removed: the check below says so
    if r5 == 0 or not kept or not same or "cannot be offered again" not in e5 or any(".newpub." in n for n in names):
        print(f"LATE: a staged key that does not open: exit {r5}, kept {kept}, .ek unchanged {same}, {names}\n{e5}"); sys.exit(4)
    r6, e6 = run(args("login", port))
    if r6 != 0:
        print("LATE: the device does not log in after the refused rotation\n" + e6); sys.exit(4)

    # 7. (V4-375, F854) A FRESH rotate whose ROTATE cannot be written removes
    # the key it staged and never sent -- and only that (F849). V4-374 tested
    # the exit where no session opens; this exit, and four of the five things
    # the function can answer, were run by no test.
    import glob
    STR = b"not this run's key\n"
    def unsent(tag, on_cut, after=lambda: None):
        cutr = Relay(lambda i: (0, None, 2), on_cut)
        try:
            r, e = run(args("rotate", cutr.addr[1]))
        finally:
            after()
        print(f"unsent rotate ({tag}): exit", r); print(e)
        if r == 0 or "ROTATE could not be sent" not in e:
            print("LATE: the cut connection did not fail a fresh ROTATE's write: this leg shows nothing"); sys.exit(9)
        aside = glob.glob(nxt + ".displaced.*")
        for g in aside: os.chmod(g, 0o600)
        got = [open(g, "rb").read() for g in aside]
        for g in aside: os.remove(g)
        return e, got
    live7 = open(ek, "rb").read()
    e7, a7 = unsent("nothing changed", None)
    if os.path.lexists(nxt) or a7 or "so the new key was never sent; it is not kept" not in e7:
        print("LATE: an unsent rotate did not remove the key it staged"); sys.exit(11)
    def swap_in():
        t = nxt + ".swap"
        with open(t, "wb") as f: f.write(STR)
        os.chmod(t, 0o600); os.replace(t, nxt)
    e7, a7 = unsent("a stranger's file swapped in", swap_in)
    if (os.path.lexists(nxt) or a7 != [STR] or "is no longer the key this run staged" not in e7
            or "it is not kept" in e7 or "so the new key was never sent" not in e7):
        print("LATE: an unsent rotate removed what was at .ek.next without comparing it"); sys.exit(11)
    e7, a7 = unsent(".ek.next removed", lambda: os.remove(nxt))
    if (os.path.lexists(nxt) or a7 or "so the new key was never sent" not in e7 or "it is not kept" in e7
            or "could not be removed" in e7):
        print("LATE: an unsent rotate whose staged key had vanished did not say only that it was never sent"); sys.exit(11)
    if os.geteuid() != 0:
        e7, a7 = unsent(".ek.next made unreadable", lambda: os.chmod(nxt, 0))
        if (os.path.lexists(nxt) or len(a7) != 1 or a7[0][:4] == STR[:4]
                or "could not be read back, so it is not known to be the key this run staged" not in e7):
            print("LATE: an unsent rotate removed a file it could not read"); sys.exit(11)
        kept7 = []
        def ro(): os.chmod(tmp + "/rtdev", 0o500)
        def rw():
            os.chmod(tmp + "/rtdev", 0o700)
            if os.path.lexists(nxt): kept7.append(open(nxt, "rb").read()); os.remove(nxt)
        e7, a7 = unsent("the directory read-only", ro, rw)
        if (len(kept7) != 1 or a7 or "could not be removed: it is KEPT, though the daemon never had it" not in e7):
            print("LATE: an unsent rotate that could not remove its key did not say it is kept (F573)"); sys.exit(11)
        kept7.clear()
        e7, a7 = unsent("a stranger's file and the directory read-only", lambda: (swap_in(), ro()), rw)
        if kept7 != [STR] or a7 or "could not be moved aside" not in e7 or "it is not kept" in e7:
            print("LATE: an unsent rotate that could not move a stranger's file aside did not say so"); sys.exit(11)
        # V4-376 (F863): F854's row called the state above "unreadable and
        # read-only". This is that one: its own key, which it can neither
        # read nor move.
        kept7.clear()
        def rw0():
            os.chmod(tmp + "/rtdev", 0o700)
            if os.path.lexists(nxt): os.chmod(nxt, 0o600); kept7.append(open(nxt, "rb").read()); os.remove(nxt)
        e7, a7 = unsent(".ek.next unreadable and the directory read-only", lambda: (os.chmod(nxt, 0), ro()), rw0)
        if (len(kept7) != 1 or kept7[0][:4] == STR[:4] or a7 or "could not be moved aside" not in e7
                or "could not be removed" in e7 or "it is not kept" in e7):
            print("LATE: an unsent rotate that could neither read nor move its staged key did not say so"); sys.exit(11)
    else:
        print("LATE-SKIP-ROOT")
    r7, e7 = run(args("login", port))
    if r7 != 0 or open(ek, "rb").read() != live7:
        print("LATE: the device does not log in after the unsent rotations\n" + e7); sys.exit(11)
    print("LATE: resolved"); rc = 0
except Exception as e:                       # the test's own failure is not a finding (exit 9)
    print(f"LATE: the test itself failed: {e!r}"); rc = 9
finally:
    dp.send_signal(signal.SIGTERM)
    try: dp.wait(10)
    except subprocess.TimeoutExpired: dp.kill(); dp.wait()
sys.exit(rc)
PYEOF
case "$RT" in
0) ;;
1) cat "$TMP/rt.txt"; fail "after a ROTATE that arrived late and a second rotate, no key in the device's directory logs in: the staged key was removed (F787)" ;;
2) cat "$TMP/rt.txt"; fail "a rotate that found a staged key beside the live one did not offer that key again (F787)" ;;
3) cat "$TMP/rt.txt"; fail "a late ROTATE and a second rotate were not resolved by the next login: a login failed or .ek.next was left (F787)" ;;
5) cat "$TMP/rt.txt"; fail "a rotate whose session was refused because a late ROTATE had landed removed the staged key, or did not say it is kept (F787)" ;;
4) cat "$TMP/rt.txt"; fail "a rotate that found a staged key it could not open removed it, changed the key, or did not say that it cannot be offered again (F787)" ;;
6) cat "$TMP/rt.txt"; fail "a re-offered key whose ROTATE could not be written was removed, or was not rotated to afterwards (F791)" ;;
7) cat "$TMP/rt.txt"; fail "a copy of the live key at .ek.next stopped the rotation or was kept (F790)" ;;
10) cat "$TMP/rt.txt"; fail "a copy of the live key at .ek.next that could not be removed did not stop the run with a line that says to remove it (F796)" ;;
11) cat "$TMP/rt.txt"; fail "a rotate whose ROTATE could not be written did not remove its own key and only that, or did not say what it left (F849, F854)" ;;
8) cat "$TMP/rt.txt"; fail "a re-offered key the daemon refused was removed, changed the key, or the client did not say what ends it (F790)" ;;
*) cat "$TMP/rt.txt"; fail "the late-ROTATE test could not be made (exit $RT): this says nothing about F787" ;;
esac
echo "PASS: E2E: a ROTATE that arrives late and a second rotate meanwhile leave the device able to log in: the staged key is offered again, never removed (F787)"
if grep -q '^LATE-SKIP-ROOT$' "$TMP/rt.txt"; then
    echo "SKIP: E2E: running as root, so an unreadable or unremovable .ek.next after an unsent ROTATE, and a copy of the live key that could not be removed, were not tested (F796, F854)"
    echo "PASS: E2E: a rotate whose ROTATE could not be written removes the key it staged, and moves aside what else has the name (F849, F854)"
else
    echo "PASS: E2E: a rotate whose ROTATE could not be written removes the key it staged, moves aside what else has the name or cannot be read, and says so when it can do neither (F849, F854)"
fi

# V4-366, F794 (found by the hundred-and-fifth review): the idle timeout did
# not bound a held ROTATE. The loop moves every deadline forward by the time
# its handlers spend blocked (F630), so a session a relay held while the daemon
# served slow site requests outlived a 2 s idle timeout many times over, and
# the ROTATE it carried committed: after the client and the runbook had said
# that, past the timeout, a .ek.next could be removed by hand. That is F787's
# lock-out. Now a ROTATE more than the idle timeout after its session's login
# code is refused, `rotate-late`. The daemon here has idle_timeout_ms = 2000.
# V4-367 (F803): the leg kept the daemon busy with RECOVERY-ISSUE from three
# threads while the ROTATE was held, and on a fast runner the requests blocked
# too little to keep the session alive: it was closed before the ROTATE was
# read, and the leg showed nothing (SC3 survived the nightly). Now ONE such
# request is sent and the daemon is stopped (SIGSTOP) while it hashes; the
# ROTATE is written to its socket 3 s after the login code and the daemon is
# let go. The handler ends having outlasted its pass by the whole stop, the
# loop moves every deadline on by that much, and the ROTATE is read next:
# without the bound it commits, every time. (Stopping the daemon in poll()
# instead does not do it on macOS, whose poll() then returns with nothing
# ready, and the slot is closed as past its deadline before the ROTATE is
# seen; Linux's re-checks the sockets. V4-368, F804: the leg now waits for
# the daemon to log the request before it stops it.)
mkdir -p "$TMP/bz" "$TMP/bzdev" && chmod 0700 "$TMP/bzdev" || fail "could not set up the stalled-daemon ROTATE leg"
BZ=0
python3 - "$DAEMON" "$CLIENT" "$TMP" > "$TMP/bz.txt" 2>&1 <<'PYEOF' || BZ=$?
import os, signal, socket, struct, subprocess, sys, threading, time
daemon, client, tmp = sys.argv[1:4]
def freeport():
    while True:
        t = socket.socket(); t.bind(("127.0.0.1", 0)); p = t.getsockname()[1]; t.close()
        if p not in (4002, 7462):
            return p
port = freeport()
conf = tmp + "/bz.conf"
with open(conf, "w") as f:
    f.write(f"store_path = {tmp}/bz/store.sqlite3\nkey_path = {tmp}/su/server.ek\n"
            f"key_passphrase_file = {tmp}/su/pass\nserver_id = authd\nlisten_port = {port}\n"
            f"site_socket = {tmp}/bz-s.sock\nadmin_socket = {tmp}/bz-a.sock\n"
            f"site_uids = {os.getuid()}\nadmin_uids = {os.getuid()}\nidle_timeout_ms = 2000\n")
dlog = open(tmp + "/bz.log", "w")
dp = subprocess.Popen([daemon, "--config", conf], stdin=subprocess.DEVNULL, stdout=dlog, stderr=dlog)
with open(tmp + f"/pystop-{os.path.basename(conf)}.pid", "w") as pf: pf.write(f"{dp.pid}\n")   # F809
rc = 9
def rx(c, n):
    b = b""
    while len(b) < n:
        ch = c.recv(n - len(b))
        if not ch: raise EOFError
        b += ch
    return b
def journal():
    dlog.flush()
    return open(tmp + "/bz.log").read()
try:
    end = time.monotonic() + 30
    while not os.path.exists(tmp + "/bz-s.sock"):
        if dp.poll() is not None or time.monotonic() > end:
            print("BUSY: the daemon did not start"); sys.exit(9)
        time.sleep(0.05)
    kg = subprocess.run([client, "keygen", "--dir", tmp + "/bzdev", "--passphrase-file", tmp + "/opass"],
                        capture_output=True, text=True)
    handle = kg.stdout.strip()
    if kg.returncode != 0 or not handle:
        print("BUSY: keygen failed", kg.stderr); sys.exit(9)
    ek = f"{tmp}/bzdev/{handle}.ek"; nxt = ek + ".next"
    img = open(f"{tmp}/bzdev/{handle}.pub", "rb").read()
    pk = img[9 + img[8]:]
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.connect(tmp + "/bz-s.sock")
    s.sendall(f"ENROLL user={b'busy'.hex()} handle={handle.encode().hex()} pk={pk.hex()} via=signup\n".encode())
    ans = s.recv(256); s.close()
    if not ans.startswith(b"OK"):
        print("BUSY: enrolment failed", ans); sys.exit(9)
    def args(sub, p):
        return [client, sub, "--handle", handle, "--key", ek, "--passphrase-file", tmp + "/opass",
                "--server-id", "authd", "--server-pub", tmp + "/d/server.pub", "--port", str(p)]

    # The relay: everything up to the login code both ways; the client's
    # third frame (ROTATE) is held until `release`; nothing after the login
    # code reaches the client, so it ends with "no reply".
    ls = socket.socket(); ls.bind(("127.0.0.1", 0)); ls.listen(1); rport = ls.getsockname()[1]
    got3, release, sent = threading.Event(), threading.Event(), threading.Event()
    held = {}
    def path():
        c, _ = ls.accept(); u = socket.create_connection(("127.0.0.1", port))
        held["c"] = c
        def back():
            k = 0
            try:
                while True:
                    h = rx(u, 4); body = rx(u, struct.unpack(">I", h)[0]); k += 1
                    if k <= 2: c.sendall(h + body)
            except (EOFError, OSError): pass
        threading.Thread(target=back, daemon=True).start()
        n = 0
        try:
            while True:
                h = rx(c, 4); body = rx(c, struct.unpack(">I", h)[0]); n += 1
                if n < 3:
                    u.sendall(h + body)
                else:
                    got3.set(); release.wait(60)
                    u.sendall(h + body); sent.set()
        except (EOFError, OSError): pass
        time.sleep(30)
        u.close()
    threading.Thread(target=path, daemon=True).start()
    cp = subprocess.Popen(args("rotate", rport), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if not got3.wait(30):
        print("BUSY: the ROTATE never reached the relay"); sys.exit(9)
    # One site request, sixteen Argon2id hashes: a handler that outlasts its
    # pass and says so (F625), so the loop moves every deadline on by the
    # time it took. The daemon is stopped while it hashes.
    site_ans = []
    def one_issue():
        b = socket.socket(socket.AF_UNIX); b.connect(tmp + "/bz-s.sock")
        b.sendall(f"RECOVERY-ISSUE user={b'busy'.hex()} count=16\n".encode())
        site_ans.append(b.recv(65536)[:3]); b.close()
    st = threading.Thread(target=one_issue, daemon=True); st.start()
    # V4-368 (F804): observed, not slept on. The stop must land inside the
    # handler: the daemon logs the request before it runs the handler and
    # the count after its hashes, so stop once the first line is there and
    # check that the second is not. (A stop in poll() fails the leg on macOS,
    # whose poll() then reports nothing ready, and a 150 ms sleep was no
    # proof the request had been read.)
    seen = time.monotonic() + 15
    while "event=local-request cmd=RECOVERY-ISSUE" not in journal():
        if time.monotonic() > seen:
            print("BUSY: the daemon never logged the site request"); sys.exit(9)
        time.sleep(0.005)
    os.kill(dp.pid, signal.SIGSTOP)
    _, wst = os.waitpid(dp.pid, os.WUNTRACED)
    if not os.WIFSTOPPED(wst):        # V4-369 (F810): it had exited; say so
        print(f"BUSY: the daemon exited before it could be stopped (status {wst:#x})"); sys.exit(9)
    if "event=recovery-issue count=" in journal():
        os.kill(dp.pid, signal.SIGCONT)
        print("BUSY: the daemon was stopped after the request's hashes, not during them"); sys.exit(9)
    try:
        time.sleep(3.0)                     # 1.5 times the idle timeout
        release.set()
        sent.wait(10)
        time.sleep(0.3)                     # the ROTATE is in the daemon's socket
    finally:
        os.kill(dp.pid, signal.SIGCONT)
    # Judged: committed, refused, or closed by the deadline before it was read.
    end = time.monotonic() + 30
    while time.monotonic() < end:
        j = journal()
        if " event=rotate " in j.replace("\n", " \n") or "detail=rotate-late" in j or "closed-deadline" in j:
            break
        time.sleep(0.1)
    try: held["c"].shutdown(socket.SHUT_RDWR)   # the client's reply never comes: end it
    except (KeyError, OSError): pass
    cerr = cp.communicate(timeout=60)[1]
    j = journal()
    st.join(30)
    print("ROTATE written to the stopped daemon's socket:", sent.is_set(), "; site request answered:", site_ans)
    print("client:", cerr)
    print("journal:", " | ".join(l for l in j.splitlines() if "rotate" in l or "deadline" in l))
    committed = any(" event=rotate " in l + " " for l in j.splitlines())
    if committed:
        print("BUSY: a ROTATE that reached the daemon after the idle timeout was COMMITTED"); sys.exit(1)
    if "detail=rotate-late" not in j:
        print("BUSY: the held session was closed before its ROTATE was read: this leg shows nothing"); sys.exit(9)
    lr = subprocess.run(args("login", port), capture_output=True, text=True)
    if lr.returncode != 0:
        print("BUSY: .ek does not log in after the refused ROTATE\n" + lr.stderr); sys.exit(2)
    print("BUSY: refused"); rc = 0
except Exception as e:
    print(f"BUSY: the test itself failed: {e!r}"); rc = 9
finally:
    dp.send_signal(signal.SIGTERM)
    try: dp.wait(10)
    except subprocess.TimeoutExpired: dp.kill(); dp.wait()
    try: os.unlink(tmp + f"/pystop-{os.path.basename(conf)}.pid")   # F816: waited for, not left to probe
    except OSError: pass
sys.exit(rc)
PYEOF
case "$BZ" in
0) ;;
1) cat "$TMP/bz.txt"; fail "a ROTATE that reached a stalled daemon after the idle timeout was committed (F794, F803)" ;;
2) cat "$TMP/bz.txt"; fail "after a ROTATE refused as late, the live key does not log in (F794)" ;;
*) cat "$TMP/bz.txt"; fail "the stalled-daemon ROTATE test could not be made (exit $BZ): this says nothing about F794" ;;
esac
echo "PASS: E2E: a ROTATE that reaches a stalled daemon after the idle timeout is refused as late, and the live key logs in (F794, F803)"

# V4-377 (F868, F870; the hundred-and-sixteenth review). Two things an
# operator following the runbook could not do. (1) Rotate away from a stolen
# key: a plain rotation retires the key and leaves everything the key
# obtained -- a token, an unexchanged login code, recovery codes -- valid, so
# the holder of the copy recovered onto a device of their own afterwards. The
# wire has had a flag for this since the first version and no client set it.
# (2) Bring back a user whose only device is gone: revoking it ends their
# recovery codes, the site's sign-up says user-exists, enroll-operator says
# role-mismatch, and no other tool enrolled a device.
mkdir -p "$TMP/lk" "$TMP/lkA" "$TMP/lkB" "$TMP/lkC" && chmod 0700 "$TMP/lkA" "$TMP/lkB" "$TMP/lkC" || fail "could not set up the leaked-key leg"
LK=0
python3 - "$DAEMON" "$CLIENT" "$ADMIN" "$TMP" > "$TMP/lk.txt" 2>&1 <<'PYEOF' || LK=$?
import base64, hashlib, os, signal, socket, subprocess, sys, time
daemon, client, admin, tmp = sys.argv[1:5]
def freeport():
    while True:
        t = socket.socket(); t.bind(("127.0.0.1", 0)); p = t.getsockname()[1]; t.close()
        if p not in (4002, 7462):
            return p
port = freeport()
conf = tmp + "/lk.conf"
with open(conf, "w") as f:
    f.write(f"store_path = {tmp}/lk/store.sqlite3\nkey_path = {tmp}/su/server.ek\n"
            f"key_passphrase_file = {tmp}/su/pass\nserver_id = authd\nlisten_port = {port}\n"
            f"site_socket = {tmp}/lk-s.sock\nadmin_socket = {tmp}/lk-a.sock\n"
            f"site_uids = {os.getuid()}\nadmin_uids = {os.getuid()}\n"
            f"rate_per_min = 60\nrate_burst = 60\n")
dlog = open(tmp + "/lk.log", "w")
dp = subprocess.Popen([daemon, "--config", conf], stdin=subprocess.DEVNULL, stdout=dlog, stderr=dlog)
rc = 9
def site(line):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.connect(tmp + "/lk-s.sock")
    s.sendall(line.encode() + b"\n"); s.settimeout(30)
    b = b""
    while not b.endswith(b"\n"):
        ch = s.recv(4096)
        if not ch: break
        b += ch
    s.close(); return b.decode().strip()
def field(reply, name):
    for w in reply.split():
        if w.startswith(name + "="): return w[len(name) + 1:]
    return None
def keygen(d):
    kg = subprocess.run([client, "keygen", "--dir", f"{tmp}/{d}", "--passphrase-file", tmp + "/opass"],
                        capture_output=True, text=True)
    h = kg.stdout.strip()
    if kg.returncode != 0 or not h:
        print("LEAK: keygen failed", kg.stderr); sys.exit(9)
    img = open(f"{tmp}/{d}/{h}.pub", "rb").read()
    return h, f"{tmp}/{d}/{h}.ek", f"{tmp}/{d}/{h}.pub", img[9 + img[8]:].hex()
def cli(sub, h, ek, *more):
    r = subprocess.run([client, sub, "--handle", h, "--key", ek, "--passphrase-file", tmp + "/opass",
                        "--server-id", "authd", "--server-pub", tmp + "/d/server.pub", "--port", str(port), *more],
                       capture_output=True, text=True, timeout=120)
    return r.returncode, r.stdout.strip(), r.stderr
def adm(*a):
    r = subprocess.run([admin, a[0], "--socket", tmp + "/lk-a.sock", *a[1:]], capture_output=True, text=True, timeout=60)
    return r.returncode, r.stdout + r.stderr
def codehex(c):
    return base64.urlsafe_b64decode(c + "=" * (-len(c) % 4)).hex()
try:
    end = time.monotonic() + 30
    while not os.path.exists(tmp + "/lk-s.sock"):
        if dp.poll() is not None or time.monotonic() > end:
            print("LEAK: the daemon did not start"); sys.exit(9)
        time.sleep(0.05)
    bob = b"bob".hex()
    hA, ekA, pubA, pkA = keygen("lkA")
    if not site(f"ENROLL user={bob} handle={hA.encode().hex()} pk={pkA} via=signup").startswith("OK"):
        print("LEAK: enrolment failed"); sys.exit(9)

    # ---- 1. what the holder of the key has, before the owner rotates -------
    r, c0, e = cli("login", hA, ekA)
    x0 = site(f"EXCHANGE code={codehex(c0)} state=") if r == 0 else ""
    tok = field(x0, "token")
    r1, c1, e1 = cli("login", hA, ekA)
    t_c1 = time.monotonic()
    codes = (field(site(f"RECOVERY-ISSUE user={bob} count=3"), "codes") or "").split(",")
    if r != 0 or r1 != 0 or not tok or len(codes) != 3 or not site(f"VERIFY token={tok}").startswith("OK"):
        print("LEAK: could not log in, exchange and mint codes before the rotation\n" + e + e1 + x0); sys.exit(9)

    # A plain rotation: the key is retired and nothing else, and it says so.
    rp, _, ep = cli("rotate", hA, ekA)
    print("plain rotate: exit", rp); print(ep)
    if rp != 0 or not site(f"VERIFY token={tok}").startswith("OK"):
        print("LEAK: a plain rotation failed, or ended a token: this leg's canary"); sys.exit(9)
    if "obtained with the old key are still valid" not in ep or "--key-leaked" not in ep:
        print("LEAK: a plain rotation did not say what it leaves valid"); sys.exit(1)

    # --key-leaked: everything the old key obtained ends.
    rl, _, el = cli("rotate", hA, ekA, "--key-leaked")
    print("rotate --key-leaked: exit", rl); print(el)
    v = site(f"VERIFY token={tok}")
    if time.monotonic() - t_c1 > 45:
        print("LEAK: login code c1 exceeded 45 s before EXCHANGE check (DEC3-17)"); sys.exit(9)
    x1 = site(f"EXCHANGE code={codehex(c1)} state=")
    u = site(f"RECOVERY-USE user={bob} code={codes[0]}")
    print("after it: VERIFY", v.split()[0:2], "EXCHANGE", x1.split()[0:2], "RECOVERY-USE", u.split()[0:2])
    if rl != 0 or "--key-leaked: the daemon was asked to end" not in el:
        print("LEAK: rotate --key-leaked failed or did not say what it ended"); sys.exit(1)
    if not v.startswith("ERR") or not x1.startswith("ERR"):
        print("LEAK: after rotate --key-leaked a token or a login code from the old key still worked"); sys.exit(1)
    if not u.startswith("ERR code=invalid"):
        print("LEAK: after rotate --key-leaked a recovery code minted before it still recovered"); sys.exit(1)
    r, c2, e = cli("login", hA, ekA)
    if r != 0 or not site(f"EXCHANGE code={codehex(c2)} state=").startswith("OK"):
        print("LEAK: the device does not log in with its new key after rotate --key-leaked\n" + e); sys.exit(1)
    ru, _, eu = cli("login", hA, ekA, "--key-leaked")
    if ru != 2:
        print("LEAK: login took --key-leaked (exit", ru, ")"); sys.exit(1)

    # ---- 2. the runbook's lost-device order, and the way back --------------
    for step in (("disable-user", "--user", "bob", "--reason", "lost"),
                 ("revoke-device", "--handle", hA, "--reason", "lost"),
                 ("enable-user", "--user", "bob")):
        ra, oa = adm(*step)
        if ra != 0:
            print("LEAK: authd_admin", step[0], "failed\n" + oa); sys.exit(9)
    r, _, e = cli("login", hA, ekA)
    if r == 0:
        print("LEAK: the revoked device still logs in"); sys.exit(9)
    hB, ekB, pubB, pkB = keygen("lkB")
    # V4-380 (F897): the fingerprint, before the key is enrolled. What the
    # owner computes from their own copy of the .pub file (the runbook's
    # command: SHA-256 of its last 1952 bytes) is what the tool shows, what
    # --expect-fp is compared with, and what the daemon answers.
    fpB = hashlib.sha256(open(pubB, "rb").read()[-1952:]).hexdigest()
    rw, ow = adm("enroll-device", "--user", "bob", "--handle", hB, "--pub", pubB, "--expect-fp", "0" * 64)
    r, _, e = cli("login", hB, ekB)
    print("enroll-device with another key's fingerprint: exit", rw); print(ow)
    if rw != 1 or "fingerprint-mismatch" not in ow or fpB not in ow or r == 0:
        print("LEAK: enroll-device with --expect-fp of another key did not stop, or the key was enrolled all the same"); sys.exit(4)
    rb, ob = adm("enroll-device", "--user", "bob", "--handle", hB, "--pub", pubB, "--label", "replacement",
                 "--expect-fp", fpB.upper())
    print("enroll-device: exit", rb); print(ob)
    # Only what is about the fingerprint ends here: an enrolment refused for
    # another reason is the next check's, under its own name (F870).
    if (rb != 0 and "fingerprint-mismatch" in ob) or (rb == 0 and field(ob, "fp") != fpB):
        print("LEAK: enroll-device refused the key's own fingerprint, or the daemon's fp= is not SHA-256 of the "
              ".pub file's last 1952 bytes:", fpB); sys.exit(4)
    r, c3, e = cli("login", hB, ekB)
    x3 = site(f"EXCHANGE code={codehex(c3)} state=") if r == 0 else ""
    if rb != 0 or r != 0 or field(x3, "user") != bob or field(x3, "role") != "user":
        print("LEAK: enroll-device did not give the user a device that logs in as them\n" + e + x3); sys.exit(2)
    # Not an operator's: that is enroll-operator's, and the daemon says so.
    hC, ekC, pubC, pkC = keygen("lkC")
    ro, oo = adm("enroll-operator", "--user", "root1", "--handle", hC, "--pub", pubC)
    hD, ekD, pubD, pkD = keygen("lkC")
    rd, od = adm("enroll-device", "--user", "root1", "--handle", hD, "--pub", pubD)
    print("enroll-device for an operator: exit", rd); print(od)
    if ro != 0 or rd != 1 or "role-mismatch" not in od:
        print("LEAK: enroll-device enrolled a device for an operator, or did not say role-mismatch"); sys.exit(2)
    # DEC3-05: enroll-device typo guard (--create required for brand-new user).
    hT, ekT, pubT, pkT = keygen("lkT")
    rt_no, ot_no = adm("enroll-device", "--user", "Bob", "--handle", hT, "--pub", pubT)
    lu = adm("list-users")[1]
    rt_ok, ot_ok = adm("enroll-device", "--user", "Bob", "--handle", hT, "--pub", pubT, "--create")
    print("enroll-device typo Bob: exit", rt_no, "; with --create: exit", rt_ok)
    if (rt_no != 1 or "no user 'Bob' has a device" not in ot_no or "--create" not in ot_no
            or ("user=" + b"Bob".hex() + " ") in lu):
        print("LEAK: enroll-device created typo user 'Bob' without --create\n" + ot_no + lu); sys.exit(5)
    if rt_ok != 0 or "OK fp=" not in ot_ok:
        print("LEAK: enroll-device --create did not enrol 'Bob'\n" + ot_ok); sys.exit(5)

    # ---- 3. the way back when the lost device was a browser (V4-380, F894) -
    # A browser has no .pub file to send, so enroll-device is no use to it.
    # The site's recovery page is, given one code; revoking the device ended
    # the codes the user had, and until now only a line typed into the
    # administrative socket made new ones.
    ra, oa = adm("revoke-device", "--handle", hB, "--reason", "lost again")
    r0, o0 = adm("recovery-issue", "--user", "bob")
    r1, o1 = adm("recovery-issue", "--user", "bob", "--count", "1")
    code = field(o1, "codes") or ""
    print("recovery-issue without --count: exit", r0, "; with --count 1: exit", r1, "; a code came:", bool(code))
    if ra != 0 or r0 != 2 or r1 != 0 or len(code) < 8 or "," in code or "shown once" not in o1:
        print("LEAK: authd_admin recovery-issue did not mint one code for a user\n" + oa + o0); sys.exit(3)
    u = site(f"RECOVERY-USE user={bob} code={code}")
    ticket = field(u, "ticket")
    hE, ekE, pubE, pkE = keygen("lkB")
    en = site(f"ENROLL user={bob} handle={hE.encode().hex()} pk={pkE} via=recovery ticket={ticket}") if ticket else ""
    r, c4, e = cli("login", hE, ekE)
    x4 = site(f"EXCHANGE code={codehex(c4)} state=") if r == 0 else ""
    print("RECOVERY-USE", u.split()[0:1], "ENROLL via=recovery", en.split()[0:1], "login: exit", r)
    if not en.startswith("OK") or r != 0 or field(x4, "user") != bob:
        print("LEAK: a code from authd_admin recovery-issue did not bring the user back on a new key\n" + e); sys.exit(3)
    # An operator's codes are minted on this socket and on no other.
    so = site(f"RECOVERY-ISSUE user={b'root1'.hex()} count=1")
    r5, o5 = adm("recovery-issue", "--user", "root1", "--count", "2")
    r6, o6 = adm("recovery-issue", "--user", "nobody-of-that-name", "--count", "1")
    print("an operator's codes: the site is told", so.split()[0:2], "; authd_admin: exit", r5, "; an unknown user: exit", r6)
    if not so.startswith("ERR code=not-permitted") or r5 != 0 or len((field(o5, "codes") or "").split(",")) != 2:
        print("LEAK: authd_admin recovery-issue did not mint an operator's codes, or the site could"); sys.exit(3)
    if r6 != 1 or "refused: invalid" not in o6:
        print("LEAK: recovery-issue for a user there is not did not exit 1 with the daemon's word\n" + o6); sys.exit(3)
    print("LEAK: resolved"); rc = 0
except SystemExit:
    raise
except Exception as e:
    print(f"LEAK: the test itself failed: {e!r}"); rc = 9
finally:
    dp.send_signal(signal.SIGTERM)
    try: dp.wait(10)
    except subprocess.TimeoutExpired: dp.kill(); dp.wait()
sys.exit(rc)
PYEOF
case "$LK" in
0) ;;
1) cat "$TMP/lk.txt"; fail "a rotation away from a leaked key left what the old key obtained valid, or the client did not say which rotation does what (F868)" ;;
2) cat "$TMP/lk.txt"; fail "authd_admin enroll-device did not give a user whose device was revoked a way back, or enrolled an operator's (F870)" ;;
3) cat "$TMP/lk.txt"; fail "authd_admin recovery-issue did not give a user whose lost device was a browser a code that recovers them, or an operator theirs (F894)" ;;
4) cat "$TMP/lk.txt"; fail "enroll-device did not hold the key to the fingerprint its owner gave, or the fingerprint is not SHA-256 of the .pub file's last 1952 bytes (F897)" ;;
5) cat "$TMP/lk.txt"; fail "enroll-device did not guard a typo user without --create or failed with --create (DEC3-05)" ;;
*) cat "$TMP/lk.txt"; fail "the leaked-key test could not be made (exit $LK): this says nothing about F868" ;;
esac
echo "PASS: E2E: rotate --key-leaked ends the old key's token, its unexchanged login code and the user's recovery codes; a plain rotation ends none and says so (F868)"
echo "PASS: E2E: after disable, revoke and enable, authd_admin enroll-device gives the user a device that logs in; an operator's is refused (F870)"
echo "PASS: E2E: enroll-device refuses a typo user without --create and creates it with --create (DEC3-05)"
echo "PASS: E2E: authd_admin recovery-issue mints a code that recovers a user through the site's recovery commands, and an operator's codes, which the site cannot (F894)"
echo "PASS: E2E: enroll-device stops at a fingerprint that is not the key's and enrols with the one its owner computes from the .pub file; the daemon's fp= is the same value (F897)"

# V4-370, F817 (found by the hundred-and-ninth review): a rotation opens
# .ek.next, asks the daemon, and then renames .ek.next over .ek. It renamed
# by name, so a file put at .ek.next meanwhile (a sync folder, a restore)
# became the live key after the daemon had taken another one. The client now
# promotes only the bytes it opened. Both ways in: a login completing an
# interrupted rotation (the daemon's login code is held while the file is
# swapped), and a rotate (its ACK is held). Each time the swapped file must
# not become .ek and the client must say the file changed.
# V4-371, F823 (the hundred-and-tenth review): V4-370 stopped there, with
# .ek holding the old, dead key and the accepted key freed with the process:
# the same lock-out. The client keeps the bytes it opened and writes them
# over .ek, so each time .ek must hold the key the daemon accepted, what was
# swapped in must be kept, and the next login must work.
# V4-372, F830 (the hundred-and-eleventh review): that covered the promote
# and nothing else. A rotate whose ACK never arrives keeps .ek.next "so the
# next run can resolve it" without looking at it, and with a stranger's file
# there the device was locked out as before. So a fourth step drops the ACK
# after the swap: .ek.next must then hold the staged key again, what was
# swapped in must be beside it under another name, and the next login must
# complete the rotation. F833: what was swapped in is moved aside after the
# promote too, not left where a later rotate would offer it to the daemon.
# F832: and a .ek.next that only stopped being private (step 3) is the same
# key, said to be, and removed once .ek holds it.
mkdir -p "$TMP/sw" "$TMP/swdev" && chmod 0700 "$TMP/swdev" || fail "could not set up the swapped-.ek.next leg"
SW=0
python3 - "$DAEMON" "$CLIENT" "$TMP" > "$TMP/sw.txt" 2>&1 <<'PYEOF' || SW=$?
import glob, os, signal, socket, struct, subprocess, sys, threading, time
daemon, client, tmp = sys.argv[1:4]
def freeport():
    while True:
        t = socket.socket(); t.bind(("127.0.0.1", 0)); p = t.getsockname()[1]; t.close()
        if p not in (4002, 7462):
            return p
port = freeport()
conf = tmp + "/sw.conf"
with open(conf, "w") as f:
    f.write(f"store_path = {tmp}/sw/store.sqlite3\nkey_path = {tmp}/su/server.ek\n"
            f"key_passphrase_file = {tmp}/su/pass\nserver_id = authd\nlisten_port = {port}\n"
            f"site_socket = {tmp}/sw-s.sock\nadmin_socket = {tmp}/sw-a.sock\n"
            f"site_uids = {os.getuid()}\nadmin_uids = {os.getuid()}\n"
            f"rate_per_min = 60\nrate_burst = 60\nmax_rotations_per_day = 64\n"
            f"max_logins_per_handle_per_min = 200\n")
dlog = open(tmp + "/sw.log", "w")
dp = subprocess.Popen([daemon, "--config", conf], stdin=subprocess.DEVNULL, stdout=dlog, stderr=dlog)
rc = 9
def rx(c, n):
    b = b""
    while len(b) < n:
        ch = c.recv(n - len(b))
        if not ch: raise EOFError
        b += ch
    return b
def rotations():
    return sum(1 for l in open(tmp + "/sw.log") if " event=rotate " in l + " ")
def put(path, data):
    t = path + ".swap"
    with open(t, "wb") as f: f.write(data)
    os.chmod(t, 0o600); os.replace(t, path)          # one rename: the swap a sync tool makes
STRANGER = b"not the key the daemon took\n"
REOFFER_CONN = 2      # a re-offering rotate: the probe of .ek.next, then the session
def strangers_aside(want):
    """Exactly `want` files moved aside from .ek.next, each the stranger's;
    they are removed, so each step counts its own."""
    got = glob.glob(nxt + ".displaced.*")
    for g in got: os.chmod(g, 0o600)                 # V4-373: one of them is put there unreadable
    ok = len(got) == want and all(open(g, "rb").read() == STRANGER for g in got)
    for g in got: os.remove(g)
    return ok
def put_unreadable(path):
    put(path, STRANGER); os.chmod(path, 0)
def reads_without_permission():
    """V4-378 (F879): whether THIS process can read a file whose mode is 0.
    Root can, and then put_unreadable() makes nothing unreadable: steps 5 and
    6 failed for root with the client doing exactly what it should for a file
    it could read. Asked of the file system, not of the user id: it is the
    read that steps 5 and 6 depend on."""
    p = tmp + "/sw-mode0-probe"
    with open(p, "wb") as f: f.write(b"x")
    os.chmod(p, 0)
    try:
        with open(p, "rb") as f: f.read(1)
        return True
    except OSError:
        return False
    finally:
        os.remove(p)
def relay(conn_no, frame_no, swap, drop=False, up_drop=0):
    """One listener. On connection `conn_no`, the daemon's frame `frame_no`
    is held while swap() runs, then passed on -- or, with `drop`, never
    passed on: the connection is closed instead. Everything else flows.
    V4-373: with `up_drop`, the client's frame of that number on connection
    `conn_no` never reaches the daemon; both ends are closed instead."""
    ls = socket.socket(); ls.bind(("127.0.0.1", 0)); ls.listen(4)
    did = threading.Event()
    def one(c, i):
        u = socket.create_connection(("127.0.0.1", port))
        def up():
            j = 0
            try:
                while True:
                    h = rx(c, 4); body = rx(c, struct.unpack(">I", h)[0]); j += 1
                    if up_drop and i == conn_no and j == up_drop:
                        did.set()
                        for x in (u, c):
                            try: x.shutdown(socket.SHUT_RDWR)
                            except OSError: pass
                        return
                    u.sendall(h + body)
            except (EOFError, OSError): pass
            try: u.shutdown(socket.SHUT_WR)
            except OSError: pass
        threading.Thread(target=up, daemon=True).start()
        k = 0
        try:
            while True:
                h = rx(u, 4); body = rx(u, struct.unpack(">I", h)[0]); k += 1
                if i == conn_no and k == frame_no:
                    swap(); did.set()
                    if drop:
                        break
                c.sendall(h + body)
        except (EOFError, OSError): pass
        # shutdown first: on Linux a close does not release a socket another
        # thread is in recv() on, no FIN is sent, and the client waits out
        # its deadline instead of seeing the daemon's refusal.
        try: c.shutdown(socket.SHUT_RDWR)
        except OSError: pass
        try: c.close()
        except OSError: pass
    def serve():
        i = 0
        while True:
            try: c, _ = ls.accept()
            except OSError: return
            i += 1
            threading.Thread(target=one, args=(c, i), daemon=True).start()
    threading.Thread(target=serve, daemon=True).start()
    return ls, did
try:
    end = time.monotonic() + 30
    while not os.path.exists(tmp + "/sw-s.sock"):
        if dp.poll() is not None or time.monotonic() > end:
            print("SWAP: the daemon did not start"); sys.exit(9)
        time.sleep(0.05)
    kg = subprocess.run([client, "keygen", "--dir", tmp + "/swdev", "--passphrase-file", tmp + "/opass"],
                        capture_output=True, text=True)
    handle = kg.stdout.strip()
    if kg.returncode != 0 or not handle:
        print("SWAP: keygen failed", kg.stderr); sys.exit(9)
    ek = f"{tmp}/swdev/{handle}.ek"; nxt = ek + ".next"
    img = open(f"{tmp}/swdev/{handle}.pub", "rb").read()
    pk = img[9 + img[8]:]
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.connect(tmp + "/sw-s.sock")
    s.sendall(f"ENROLL user={b'swap'.hex()} handle={handle.encode().hex()} pk={pk.hex()} via=signup\n".encode())
    ans = s.recv(256); s.close()
    if not ans.startswith(b"OK"):
        print("SWAP: enrolment failed", ans); sys.exit(9)
    def args(sub, p):
        return [client, sub, "--handle", handle, "--key", ek, "--passphrase-file", tmp + "/opass",
                "--server-id", "authd", "--server-pub", tmp + "/d/server.pub", "--port", str(p)]
    def run(a):
        r = subprocess.run(a, capture_output=True, text=True, timeout=120)
        return r.returncode, r.stderr

    # Set-up: rotate K0 -> K1 directly, then put K0 back as .ek and K1 at
    # .ek.next: the state an interrupted rotation leaves.
    k0 = open(ek, "rb").read()
    r0, e0 = run(args("rotate", port))
    if r0 != 0 or rotations() != 1:
        print("SWAP: the first rotation failed\n" + e0); sys.exit(9)
    k1 = open(ek, "rb").read()
    put(nxt, k1); put(ek, k0)

    # 1. login: .ek is refused (connection 1); the probe of .ek.next is
    # connection 2, whose login code (frame 2) is held while .ek.next is
    # swapped.
    ls, did = relay(2, 2, lambda: put(nxt, STRANGER))
    r1, e1 = run(args("login", ls.getsockname()[1])); ls.close()
    print("login with .ek.next swapped: exit", r1); print(e1)
    if not did.is_set():
        print("SWAP: the relay never held the probe's login code"); sys.exit(9)
    if open(ek, "rb").read() == STRANGER:
        print("SWAP: a .ek.next swapped while the login asked the daemon was renamed over .ek"); sys.exit(1)
    if (r1 != 0 or "changed while the daemon was asked" not in e1
            or open(ek, "rb").read() != k1 or (os.stat(ek).st_mode & 0o777) != 0o600):
        print("SWAP: the login did not write the accepted key to .ek and say that .ek.next changed"); sys.exit(2)
    if os.path.lexists(nxt) or not strangers_aside(1):
        print("SWAP: after the login, what was swapped in is still at .ek.next, or is not kept beside it"); sys.exit(7)
    r1b, e1b = run(args("login", port))
    if r1b != 0 or open(ek, "rb").read() != k1 or os.path.exists(nxt):
        print("SWAP: the key the login wrote to .ek does not log in\n" + e1b); sys.exit(2)

    # 2. rotate: its ACK (the daemon's frame 3 on connection 1) is held
    # while .ek.next is swapped.
    ls, did = relay(1, 3, lambda: put(nxt, STRANGER))
    r2, e2 = run(args("rotate", ls.getsockname()[1])); ls.close()
    print("rotate with .ek.next swapped: exit", r2); print(e2)
    if not did.is_set() or rotations() != 2:
        print("SWAP: the relay never held the ACK, or the daemon did not rotate"); sys.exit(9)
    k2 = open(ek, "rb").read()
    if k2 == STRANGER:
        print("SWAP: a .ek.next swapped while the rotate waited for its ACK was renamed over .ek"); sys.exit(3)
    if (r2 != 0 or "changed while the daemon was asked" not in e2
            or k2 == k1 or (os.stat(ek).st_mode & 0o777) != 0o600):
        print("SWAP: the rotate did not write the accepted key to .ek and say that .ek.next changed"); sys.exit(4)
    if os.path.lexists(nxt) or not strangers_aside(1):
        print("SWAP: after the rotate, what was swapped in is still at .ek.next, or is not kept beside it"); sys.exit(7)
    r2b, e2b = run(args("login", port))
    if r2b != 0 or open(ek, "rb").read() != k2:
        print("SWAP: the key the rotate wrote to .ek does not log in\n" + e2b); sys.exit(4)

    # 3. rotate, ACK held while .ek.next is made readable by others: the
    # same bytes. Not "no longer holds the key": it does. .ek gets the key
    # and the exposed copy goes.
    ls, did = relay(1, 3, lambda: os.chmod(nxt, 0o644))
    r3, e3 = run(args("rotate", ls.getsockname()[1])); ls.close()
    print("rotate with .ek.next made 0644: exit", r3); print(e3)
    if not did.is_set() or rotations() != 3:
        print("SWAP: the relay never held the third ACK, or the daemon did not rotate"); sys.exit(9)
    k3 = open(ek, "rb").read()
    if (r3 != 0 or "stopped being this user's alone" not in e3 or "no longer holds the key" in e3
            or k3 == k2 or (os.stat(ek).st_mode & 0o777) != 0o600 or os.path.lexists(nxt) or not strangers_aside(0)):
        print("SWAP: a .ek.next that only became readable was not said to be the same key, written to .ek and removed"); sys.exit(5)
    r3b, e3b = run(args("login", port))
    if r3b != 0 or open(ek, "rb").read() != k3:
        print("SWAP: the key the third rotate wrote to .ek does not log in\n" + e3b); sys.exit(5)

    # 4. rotate, ACK held while .ek.next is swapped, and then DROPPED: the
    # daemon has the new key and the client never hears. It keeps .ek.next
    # for the next run, so .ek.next has to be the key it staged.
    ls, did = relay(1, 3, lambda: put(nxt, STRANGER), drop=True)
    r4, e4 = run(args("rotate", ls.getsockname()[1])); ls.close()
    print("rotate with .ek.next swapped and the ACK lost: exit", r4); print(e4)
    if not did.is_set() or rotations() != 4:
        print("SWAP: the relay never dropped the fourth ACK, or the daemon did not rotate"); sys.exit(9)
    if r4 != 1 or "no reply" not in e4 or open(ek, "rb").read() != k3:
        print("SWAP: the rotate whose ACK was dropped did not end as one with no reply"); sys.exit(9)
    if (not os.path.isfile(nxt) or open(nxt, "rb").read() == STRANGER or (os.stat(nxt).st_mode & 0o777) != 0o600
            or "was no longer the key this run staged" not in e4          # V4-374: which of the two it says
            or "the staged key is written back" not in e4 or not strangers_aside(1)):
        print("SWAP: with the ACK lost, .ek.next was kept holding what was swapped in, not the staged key"); sys.exit(6)
    k4 = open(nxt, "rb").read()
    r4b, e4b = run(args("login", port))
    print("the login after it: exit", r4b); print(e4b)
    if (r4b != 0 or "completed the interrupted rotation" not in e4b or open(ek, "rb").read() != k4
            or "nothing records that rotation as one run with --key-leaked" not in e4b
            or os.path.lexists(nxt)):
        print("SWAP: the login after a lost ACK did not complete the rotation with the staged key"); sys.exit(6)

    # ---- V4-373, the hundred-and-twelfth review ----------------------------
    # 5. (F838) rotate, ACK held while .ek.next is swapped for a file that
    # cannot be READ. V4-372 called that "io-error" and stopped: the accepted
    # key was nowhere, and the client said .ek.next held it.
    # V4-378 (F879): not for a user who can read a file with no permissions.
    # Two plain rotations stand in, so that every count below is the same.
    unreadable = not reads_without_permission()
    if unreadable:
        ls, did = relay(1, 3, lambda: put_unreadable(nxt))
        r5, e5 = run(args("rotate", ls.getsockname()[1])); ls.close()
        print("rotate with .ek.next swapped for an unreadable file: exit", r5); print(e5)
        if not did.is_set() or rotations() != 5:
            print("SWAP: the relay never held the fifth ACK, or the daemon did not rotate"); sys.exit(9)
        k5 = open(ek, "rb").read()
        if (r5 != 0 or k5 == k4 or (os.stat(ek).st_mode & 0o777) != 0o600 or "could not be read back" not in e5
                or "is KEPT and holds the new key" in e5 or os.path.lexists(nxt) or not strangers_aside(1)):
            print("SWAP: with .ek.next unreadable after the ACK, the accepted key was not written to .ek"); sys.exit(10)
        r5b, e5b = run(args("login", port))
        if r5b != 0 or open(ek, "rb").read() != k5:
            print("SWAP: the key the fifth rotate wrote to .ek does not log in\n" + e5b); sys.exit(10)
    else:
        print("SWAP-SKIP-UNREADABLE")
        for n in (5, 6):
            rp, ep = run(args("rotate", port))
            if rp != 0 or rotations() != n or os.path.lexists(nxt):
                print(f"SWAP: plain rotation {n}, in place of a step this user cannot make, failed\n" + ep); sys.exit(9)

    # 6. (F839) the same swap with the ACK LOST: .ek.next is kept, so it has
    # to be the staged key, though what has the name cannot be read.
    def lost(n, swap, said, aside):
        ls, did = relay(1, 3, swap, drop=True)
        r, e = run(args("rotate", ls.getsockname()[1])); ls.close()
        print(f"rotate {n}, ACK lost: exit", r); print(e)
        if not did.is_set() or rotations() != n:
            print("SWAP: the relay never dropped an ACK, or the daemon did not rotate"); sys.exit(9)
        if (r != 1 or "no reply" not in e or said not in e or not os.path.isfile(nxt) or os.path.islink(nxt)
                or (os.stat(nxt).st_mode & 0o777) != 0o600 or not strangers_aside(aside)):
            return None
        staged = open(nxt, "rb").read()
        rb, eb = run(args("login", port))
        if (rb != 0 or "completed the interrupted rotation" not in eb or open(ek, "rb").read() != staged
                or os.path.lexists(nxt)):
            print(eb); return None
        return staged
    if unreadable:
        k6 = lost(6, lambda: put_unreadable(nxt), "could not be read back (io-error): what was there is now", 1)
        if k6 is None:
            print("SWAP: with the ACK lost and .ek.next unreadable, the staged key was not put back"); sys.exit(11)
    # 7. (F842) ... and deleted, and made readable by others: the two answers
    # of the restage that no test saw.
    k7 = lost(7, lambda: os.remove(nxt), "was gone: the staged key is written back", 0)
    if k7 is None:
        print("SWAP: with the ACK lost and .ek.next deleted, the staged key was not written back"); sys.exit(12)
    k8 = lost(8, lambda: os.chmod(nxt, 0o644), "it is written again, owner-only", 0)
    if k8 is None:
        print("SWAP: with the ACK lost and .ek.next made readable, it was not written again owner-only"); sys.exit(12)

    # 9. (F841) a RE-OFFERED key. A rotate whose ROTATE never reaches the
    # daemon keeps .ek.next; the next rotate offers that key again, and its
    # exits kept the file without looking at it.
    ls, did = relay(1, 0, lambda: None, up_drop=3)
    r9, e9 = run(args("rotate", ls.getsockname()[1])); ls.close()
    print("rotate whose ROTATE is lost: exit", r9); print(e9)
    if not did.is_set() or rotations() != 8 or r9 != 1 or not os.path.isfile(nxt):
        print("SWAP: the relay did not lose the ROTATE of the ninth rotate"); sys.exit(9)
    k9 = open(nxt, "rb").read()
    ls, did = relay(REOFFER_CONN, 1, lambda: put(nxt, STRANGER), drop=True)
    r9b, e9b = run(args("rotate", ls.getsockname()[1])); ls.close()
    print("the re-offer, its session cut and .ek.next swapped: exit", r9b); print(e9b)
    if not did.is_set() or rotations() != 8 or "again; no new key is made" not in e9b or r9b == 0:
        print("SWAP: the re-offering rotate's session was not cut"); sys.exit(9)
    if (not os.path.isfile(nxt) or open(nxt, "rb").read() != k9 or "the staged key is written back" not in e9b
            or not strangers_aside(1)):
        print("SWAP: a re-offered .ek.next swapped while the session opened was kept as it was found"); sys.exit(13)
    r9c, e9c = run(args("rotate", port))
    if (r9c != 0 or rotations() != 9 or open(ek, "rb").read() != k9 or os.path.lexists(nxt)
            or "ended no tokens or recovery codes" not in e9c
            or "the earlier one did not take effect" not in e9c or "may have ended" in e9c):
        print("SWAP: the re-offered key did not rotate afterwards\n" + e9c); sys.exit(13)

    # ---- V4-374, the hundred-and-thirteenth review -------------------------
    # 10. (F847) rotate, ACK held while .ek.next is swapped AND .ek is made
    # something the accepted key cannot be written over. The key goes back
    # to .ek.next, and the last line said of that file "it is not the key the
    # daemon accepted": the only copy of the live key, and an invitation to
    # delete it.
    pub = f"{tmp}/swdev/{handle}.pub"
    def block(path):
        os.rename(path, path + ".held"); os.mkdir(path); open(path + "/in-the-way", "w").close()
    def unblock(path):
        os.remove(path + "/in-the-way"); os.rmdir(path); os.rename(path + ".held", path)
    def both(a, b):
        return lambda: (a(), b())
    ls, did = relay(1, 3, both(lambda: put(nxt, STRANGER), lambda: block(ek)))
    r10, e10 = run(args("rotate", ls.getsockname()[1])); ls.close()
    print("rotate with .ek.next swapped and .ek unwritable: exit", r10); print(e10)
    if not did.is_set() or rotations() != 10:
        print("SWAP: the relay never held the tenth ACK, or the daemon did not rotate"); sys.exit(9)
    unblock(ek)
    if (r10 == 0 or not os.path.isfile(nxt) or open(nxt, "rb").read() in (STRANGER, k9)
            or "is KEPT and holds the new key again" not in e10 or "it is not the key the daemon accepted" in e10
            or open(ek, "rb").read() != k9 or not strangers_aside(1)):
        print("SWAP: with .ek unwritable the accepted key was not put back at .ek.next and said to be there"); sys.exit(14)
    k10 = open(nxt, "rb").read()
    # 11. the same at the login that would complete it.
    ls, did = relay(2, 2, both(lambda: put(nxt, STRANGER), lambda: block(ek)))
    r11, e11 = run(args("login", ls.getsockname()[1])); ls.close()
    print("login with .ek.next swapped and .ek unwritable: exit", r11); print(e11)
    if not did.is_set():
        print("SWAP: the relay never held the eleventh probe's login code"); sys.exit(9)
    unblock(ek)
    if (r11 == 0 or not os.path.isfile(nxt) or open(nxt, "rb").read() != k10
            or "is KEPT and holds that key again" not in e11 or "it is not the key the daemon accepted" in e11
            or not strangers_aside(1)):
        print("SWAP: a login that could not write .ek did not put the accepted key back at .ek.next and say so"); sys.exit(14)
    r11b, e11b = run(args("login", port))
    if (r11b != 0 or "completed the interrupted rotation" not in e11b or open(ek, "rb").read() != k10
            or os.path.lexists(nxt)):
        print("SWAP: the key put back at .ek.next did not complete the rotation\n" + e11b); sys.exit(14)

    # 12. (F848) rotate, ACK held while .ek.next is swapped and the .pub is
    # made unreplaceable: the exit that keeps .ek.next "holding the new key".
    ls, did = relay(1, 3, both(lambda: put(nxt, STRANGER), lambda: block(pub)))
    r12, e12 = run(args("rotate", ls.getsockname()[1])); ls.close()
    print("rotate with .ek.next swapped and the .pub unwritable: exit", r12); print(e12)
    if not did.is_set() or rotations() != 11:
        print("SWAP: the relay never held the twelfth ACK, or the daemon did not rotate"); sys.exit(9)
    unblock(pub)
    if (r12 == 0 or not os.path.isfile(nxt) or open(nxt, "rb").read() in (STRANGER, k10)
            or "is KEPT and holds the new key" not in e12 or "the staged key is written back" not in e12
            or not strangers_aside(1)):
        print("SWAP: with the .pub unwritable, .ek.next was said to hold the new key and held what was swapped in"); sys.exit(15)
    k12 = open(nxt, "rb").read()
    r12b, e12b = run(args("login", port))
    if (r12b != 0 or "completed the interrupted rotation" not in e12b or open(ek, "rb").read() != k12
            or os.path.lexists(nxt)):
        print("SWAP: the key kept at .ek.next did not complete the rotation\n" + e12b); sys.exit(15)

    # 13. (F849) a FRESH rotate whose session never opens (the daemon's first
    # frame is dropped) removes the key it staged and never sent. It removed
    # whatever had the name: here, a stranger's file, without a word.
    ls, did = relay(1, 1, lambda: put(nxt, STRANGER), drop=True)
    r13, e13 = run(args("rotate", ls.getsockname()[1])); ls.close()
    print("fresh rotate, session cut and .ek.next swapped: exit", r13); print(e13)
    if not did.is_set() or rotations() != 11 or r13 == 0:
        print("SWAP: the thirteenth rotate's session was not cut"); sys.exit(9)
    if (os.path.lexists(nxt) or "is no longer the key this run staged" not in e13 or "it is not kept" in e13
            or "nothing is at" in e13          # V4-376: that line is for a name with nothing at it
            or not strangers_aside(1) or open(ek, "rb").read() != k12):
        print("SWAP: a rotate that never sent its key deleted what was at .ek.next without comparing it"); sys.exit(16)
    r13b, e13b = run(args("login", port))
    if r13b != 0 or os.path.lexists(nxt):
        print("SWAP: the login after the unsent rotate failed\n" + e13b); sys.exit(16)
    # ... and with nothing swapped, the staged key is removed as before.
    ls, did = relay(1, 1, lambda: None, drop=True)
    r13c, e13c = run(args("rotate", ls.getsockname()[1])); ls.close()
    print("fresh rotate, session cut: exit", r13c); print(e13c)
    if (not did.is_set() or r13c == 0 or os.path.lexists(nxt) or "it is not kept" not in e13c
            or "nothing is at" in e13c
            or not strangers_aside(0)):
        print("SWAP: a rotate that never sent its key did not remove the key it staged"); sys.exit(16)

    # (V4-375, F856) ... and with the staged key gone meanwhile, this exit
    # said nothing at all about the key.
    ls, did = relay(1, 1, lambda: os.remove(nxt), drop=True)
    r13d, e13d = run(args("rotate", ls.getsockname()[1])); ls.close()
    print("fresh rotate, session cut and .ek.next removed: exit", r13d); print(e13d)
    if (not did.is_set() or r13d == 0 or os.path.lexists(nxt) or "it is not kept" in e13d
            or "so the new key was never sent; nothing is at" not in e13d or not strangers_aside(0)):
        print("SWAP: a rotate that opened no session and found its staged key gone did not say it was never sent"); sys.exit(16)

    # ---- V4-384 / V4-386: hardened .ek.next.leaked marker (DEC3-18, DEC3-11) -
    mark = nxt + ".leaked"
    def last_audit():
        a = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); a.connect(tmp + "/sw-a.sock")
        a.sendall(b"AUDIT-TAIL n=1\n"); b = b""
        a.settimeout(10)
        try:
            while True:
                ch = a.recv(4096)
                if not ch: break
                b += ch
                if (b.startswith(b"ERR ") and b.endswith(b"\n")) or b.endswith(b"\nEND\n"): break
        except OSError: pass
        a.close(); return b
    ls, did = relay(1, 0, lambda: None, up_drop=3)
    rl, el = run(args("rotate", ls.getsockname()[1]) + ["--key-leaked"]); ls.close()
    print("rotate --key-leaked whose ROTATE is lost: exit", rl); print(el)
    if not did.is_set() or rotations() != 11 or rl != 1 or not os.path.isfile(nxt):
        print("SWAP: the relay did not lose the ROTATE of the --key-leaked rotate"); sys.exit(9)
    if not os.path.isfile(mark) or (os.stat(mark).st_mode & 0o777) != 0o600:
        print("SWAP: a --key-leaked rotate that kept its staged key recorded nothing beside it"); sys.exit(19)
    os.chmod(mark, 0o644)
    rl_m, el_m = run(args("rotate", port))
    if rl_m == 0 or rotations() != 11 or "Refusing a plain re-offer" not in el_m:
        print("SWAP: plain re-offer accepted a group/world-readable .leaked marker\n" + el_m); sys.exit(26)
    os.chmod(mark, 0o600)
    mark_real = mark + ".real"
    os.rename(mark, mark_real)
    os.symlink(mark_real, mark)
    rl_s, el_s = run(args("rotate", port))
    if rl_s == 0 or rotations() != 11 or not os.path.islink(mark) or "Refusing a plain re-offer" not in el_s:
        print("SWAP: plain re-offer followed a symlinked regular-file .leaked marker\n" + el_s); sys.exit(25)
    os.unlink(mark)
    os.rename(mark_real, mark)
    rl2, el2 = run(args("rotate", port))
    print("the plain retry: exit", rl2); print(el2); la = last_audit(); print(la)
    if rl2 != 0 or rotations() != 12 or os.path.lexists(nxt):
        print("SWAP: the retry of the --key-leaked rotate did not rotate\n" + el2); sys.exit(9)
    if (b"tokens-dropped" not in la or "so this one asks the daemon for the same" not in el2
            or "--key-leaked: the daemon was asked to end" not in el2 or "are still valid" in el2
            or os.path.lexists(mark)):
        print("SWAP: the plain retry of a --key-leaked rotate offered the staged key without the request"); sys.exit(19)
    ls, did = relay(1, 3, lambda: None, drop=True)
    rl3, el3 = run(args("rotate", ls.getsockname()[1]) + ["--key-leaked"]); ls.close()
    print("rotate --key-leaked whose ACK is lost: exit", rl3); print(el3)
    if not did.is_set() or rotations() != 13 or rl3 != 1 or "no reply" not in el3 or not os.path.isfile(mark):
        print("SWAP: the relay never dropped the ACK of the --key-leaked rotate, or nothing was recorded"); sys.exit(9)
    rl4, el4 = run(args("login", port))
    print("the login that completes it: exit", rl4); print(el4)
    if (rl4 != 0 or os.path.lexists(nxt) or os.path.lexists(mark)
            or "that rotation was run with --key-leaked: the daemon was asked to end" not in el4):
        print("SWAP: a login that completed a --key-leaked rotation did not say it was one"); sys.exit(20)
    ls, did = relay(1, 3, lambda: None, drop=True)
    rl3b, el3b = run(args("rotate", ls.getsockname()[1]) + ["--key-leaked"]); ls.close()
    la3b = last_audit()
    if not did.is_set() or rotations() != 14 or rl3b != 1 or "no reply" not in el3b or not os.path.isfile(mark) or b"tokens-dropped" not in la3b:
        print("SWAP: the relay never dropped the ACK of the second --key-leaked rotate\n" + el3b); sys.exit(9)
    rl4b, el4b = run(args("rotate", port)); la = last_audit()
    print("the plain rotate that completes it and rotates: exit", rl4b); print(el4b); print(la)
    if rl4b != 0 or rotations() != 15 or os.path.lexists(nxt) or os.path.lexists(mark) or b"tokens-kept" not in la:
        print("SWAP: the rotate after a --key-leaked rotation's lost ACK did not complete it and rotate"); sys.exit(9)
    if ("that rotation was run with --key-leaked: the daemon was asked to end" not in el4b
            or "An earlier rotation was finished first: what that one ended is said above" not in el4b
            or "are still valid" in el4b):
        print("SWAP: a rotate that completed a --key-leaked rotation first said the wrong thing of it"); sys.exit(23)
    ls, did = relay(1, 0, lambda: None, up_drop=3)
    rl5, el5 = run(args("rotate", ls.getsockname()[1])); ls.close()
    if not did.is_set() or rotations() != 15 or rl5 != 1 or not os.path.isfile(nxt) or os.path.lexists(mark):
        print("SWAP: the relay did not lose the ROTATE of the plain rotate, or it left a record\n" + el5); sys.exit(9)
    rl6, el6 = run(args("rotate", port) + ["--key-leaked"]); la = last_audit()
    print("the retry with --key-leaked: exit", rl6); print(el6); print(la)
    if (rl6 != 0 or rotations() != 16 or b"tokens-dropped" not in la or os.path.lexists(mark)
            or os.path.lexists(nxt)
            or "--key-leaked: the daemon was asked to end" not in el6):
        print("SWAP: a re-offer run with --key-leaked did not carry the request"); sys.exit(19)
    ls, did = relay(1, 1, lambda: None, drop=True)
    rl7, el7 = run(args("rotate", ls.getsockname()[1]) + ["--key-leaked"]); ls.close()
    if not did.is_set() or rl7 == 0 or os.path.lexists(nxt):
        print("SWAP: the unsent --key-leaked rotate's session was not cut\n" + el7); sys.exit(9)
    if os.path.lexists(mark):
        print("SWAP: a --key-leaked rotate that removed its unsent key left its record behind"); sys.exit(21)
    rl8, el8 = run(args("rotate", port)); la = last_audit()
    if rl8 != 0 or rotations() != 17 or b"tokens-kept" not in la or "are still valid" not in el8:
        print("SWAP: a plain rotate after all that was not a plain one\n" + el8); sys.exit(21)
    ls, did = relay(1, 0, lambda: None, up_drop=3)
    rl9, el9 = run(args("rotate", ls.getsockname()[1])); ls.close()
    if not did.is_set() or rotations() != 17 or rl9 != 1 or not os.path.isfile(nxt) or os.path.lexists(mark):
        print("SWAP: the relay did not lose the ROTATE of the last plain rotate\n" + el9); sys.exit(9)
    put(mark, b"0" * 64 + b" first\n")
    rl10, el10 = run(args("rotate", port)); la = last_audit()
    print("a plain retry beside another key's record: exit", rl10); print(el10); print(la)
    if rl10 != 0 or rotations() != 18:
        print("SWAP: the plain retry beside another key's record did not rotate"); sys.exit(9)
    if (b"tokens-kept" not in la or "the earlier one did not take effect" not in el10
            or "asks the daemon for the same" in el10 or os.path.lexists(mark)):
        print("SWAP: a record of another staged key was taken for this one's"); sys.exit(22)
    # DEC3-11: mark == 2 ('late') — plain rotate up_drop=3, then rotate --key-leaked
    # with ACK dropped, then login verifying 'offered a second time' and marker removal.
    ls, did = relay(1, 0, lambda: None, up_drop=3)
    rla, ela = run(args("rotate", ls.getsockname()[1])); ls.close()
    if not did.is_set() or rotations() != 18 or rla != 1 or not os.path.isfile(nxt) or os.path.lexists(mark):
        print("SWAP: late setup plain rotate failed\n" + ela); sys.exit(9)
    ls, did = relay(REOFFER_CONN, 3, lambda: None, drop=True)
    rlb, elb = run(args("rotate", ls.getsockname()[1]) + ["--key-leaked"]); ls.close()
    if (not did.is_set() or rotations() != 19 or rlb != 1 or not os.path.isfile(mark)
            or (os.stat(mark).st_mode & 0o777) != 0o600 or b"tokens-dropped" not in last_audit()):
        print("SWAP: late setup --key-leaked re-offer ACK drop failed\n" + elb); sys.exit(9)
    rlc, elc = run(args("login", port))
    print("login completing late --key-leaked re-offer: exit", rlc); print(elc)
    if (rlc != 0 or os.path.lexists(nxt) or os.path.lexists(mark)
            or "offered a second time" not in elc):
        print("SWAP: mark==2 login did not warn 'offered a second time' and clear the marker"); sys.exit(24)
    # mark < 0 (symlinked marker): plain re-offer must refuse fail-closed and keep symlink.
    ls, did = relay(1, 0, lambda: None, up_drop=3)
    rsa, esa = run(args("rotate", ls.getsockname()[1])); ls.close()
    if not did.is_set() or rotations() != 19 or rsa != 1 or not os.path.isfile(nxt):
        print("SWAP: symlink-marker setup failed\n" + esa); sys.exit(9)
    os.symlink("/dev/null", mark)
    rsb, esb = run(args("rotate", port))
    print("plain re-offer with symlinked .leaked marker: exit", rsb); print(esb)
    if rsb == 0 or rotations() != 19 or not os.path.islink(mark) or "Refusing a plain re-offer" not in esb:
        print("SWAP: plain re-offer did not fail closed on a symlinked .leaked marker"); sys.exit(25)
    os.unlink(mark)
    rsc, esc = run(args("rotate", port))
    if rsc != 0 or rotations() != 20 or os.path.lexists(nxt):
        print("SWAP: plain re-offer after removing symlinked marker failed\n" + esc); sys.exit(9)

    # 14. (F848) LAST, because it ends with the device locked out, as it
    # must: rotate, ACK held while .ek.next is swapped for an unreadable file
    # and the directory is made unwritable. Nothing can be put anywhere. The
    # client said so, and then "is KEPT and holds the new key".
    if os.geteuid() != 0:
        ls, did = relay(1, 3, both(lambda: put_unreadable(nxt), lambda: os.chmod(tmp + "/swdev", 0o500)))
        r14, e14 = run(args("rotate", ls.getsockname()[1])); ls.close()
        os.chmod(tmp + "/swdev", 0o700)
        print("rotate with .ek.next unreadable and the directory unwritable: exit", r14); print(e14)
        if not did.is_set() or rotations() != 21:
            print("SWAP: the relay never held the fourteenth ACK, or the daemon did not rotate"); sys.exit(9)
        if (r14 == 0 or "is NOT known to hold the new key (see above)" not in e14
                or "is KEPT and holds the new key" in e14 or "could not be written again" not in e14):
            print("SWAP: a staged key that could not be put back was still said to be kept"); sys.exit(17)
        os.chmod(nxt, 0o600)
        # 15. the same with the ACK lost, on a second device (the first is
        # gone): one of the seven exits that said "is KEPT so the next run
        # can resolve it" whatever the restage had answered.
        os.mkdir(tmp + "/swdev2", 0o700)
        kg2 = subprocess.run([client, "keygen", "--dir", tmp + "/swdev2", "--passphrase-file", tmp + "/opass"],
                             capture_output=True, text=True)
        h2 = kg2.stdout.strip()
        ek2 = f"{tmp}/swdev2/{h2}.ek"; nxt2 = ek2 + ".next"
        img2 = open(f"{tmp}/swdev2/{h2}.pub", "rb").read()
        s2 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s2.connect(tmp + "/sw-s.sock")
        s2.sendall(f"ENROLL user={b'swap2'.hex()} handle={h2.encode().hex()} pk={img2[9 + img2[8]:].hex()} via=signup\n".encode())
        ans2 = s2.recv(256); s2.close()
        if kg2.returncode != 0 or not ans2.startswith(b"OK"):
            print("SWAP: the second device could not be made", kg2.stderr, ans2); sys.exit(9)
        ls, did = relay(1, 3, both(lambda: put_unreadable(nxt2), lambda: os.chmod(tmp + "/swdev2", 0o500)), drop=True)
        r15, e15 = run([client, "rotate", "--handle", h2, "--key", ek2, "--passphrase-file", tmp + "/opass",
                        "--server-id", "authd", "--server-pub", tmp + "/d/server.pub", "--port", str(ls.getsockname()[1])])
        ls.close(); os.chmod(tmp + "/swdev2", 0o700)
        print("rotate, ACK lost, .ek.next unreadable and the directory unwritable: exit", r15); print(e15)
        if not did.is_set() or rotations() != 22:
            print("SWAP: the relay never dropped the fifteenth ACK, or the daemon did not rotate"); sys.exit(9)
        if (r15 == 0 or "no reply" not in e15 or "is NOT known to hold the staged key (see above)" not in e15
                or "is KEPT so the next run can resolve it" in e15):
            print("SWAP: with no reply, a staged key that could not be put back was still said to be kept"); sys.exit(17)
        os.chmod(nxt2, 0o600)
        # 16. (V4-375, F853) on a third device: an interrupted rotation, then
        # ROTATE. The login inside it finds .ek.next live, cannot update the
        # .pub, and cannot put the key back. V4-374 said so, and the rotate's
        # own last line then said ".ek.next holds the LIVE key ... Do NOT
        # remove it" of the stranger's file.
        os.mkdir(tmp + "/swdev3", 0o700)
        kg3 = subprocess.run([client, "keygen", "--dir", tmp + "/swdev3", "--passphrase-file", tmp + "/opass"],
                             capture_output=True, text=True)
        h3 = kg3.stdout.strip()
        ek3 = f"{tmp}/swdev3/{h3}.ek"; nxt3 = ek3 + ".next"
        img3 = open(f"{tmp}/swdev3/{h3}.pub", "rb").read()
        s3 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s3.connect(tmp + "/sw-s.sock")
        s3.sendall(f"ENROLL user={b'swap3'.hex()} handle={h3.encode().hex()} pk={img3[9 + img3[8]:].hex()} via=signup\n".encode())
        ans3 = s3.recv(256); s3.close()
        if kg3.returncode != 0 or not ans3.startswith(b"OK"):
            print("SWAP: the third device could not be made", kg3.stderr, ans3); sys.exit(9)
        def args3(p):
            return [client, "rotate", "--handle", h3, "--key", ek3, "--passphrase-file", tmp + "/opass",
                    "--server-id", "authd", "--server-pub", tmp + "/d/server.pub", "--port", str(p)]
        ls, did = relay(1, 3, lambda: None, drop=True)
        r16a, e16a = run(args3(ls.getsockname()[1])); ls.close()
        if not did.is_set() or rotations() != 23 or not os.path.isfile(nxt3):
            print("SWAP: the third device's interrupted rotation could not be made\n" + e16a); sys.exit(9)
        ls, did = relay(2, 2, both(lambda: put_unreadable(nxt3), lambda: os.chmod(tmp + "/swdev3", 0o500)))
        r16, e16 = run(args3(ls.getsockname()[1])); ls.close()
        os.chmod(tmp + "/swdev3", 0o700)
        print("rotate over an interrupted rotation, .ek.next unreadable and the directory unwritable: exit", r16); print(e16)
        if not did.is_set() or rotations() != 23:
            print("SWAP: the relay never held the sixteenth probe's login code, or the daemon rotated"); sys.exit(9)
        if (r16 == 0 or "not rotating" not in e16 or "is NOT known to hold the live key" not in e16
                or "The key this run opened is the live one" not in e16      # V4-376: which wording, too
                or "holds the LIVE key" in e16 or "Do NOT remove it" in e16):
            print("SWAP: a rotate told to keep a .ek.next the line before had said was not known to hold the key"); sys.exit(18)
        os.chmod(nxt3, 0o600)
    else:
        print("SWAP-SKIP-ROOT")
    print("SWAP: the accepted key reached .ek every time, and what was swapped in was kept aside"); rc = 0
except SystemExit:
    raise
except Exception as e:
    print(f"SWAP: the test itself failed: {e!r}"); rc = 9
finally:
    # V4-376 (F865): steps 14 to 16 make a device directory 0500. If one
    # ended early it stayed so, the shell's rm -rf failed on it, and the
    # work directory was left behind with the test's keys.
    for d in ("swdev", "swdev2", "swdev3"):
        try: os.chmod(f"{tmp}/{d}", 0o700)
        except OSError: pass
    dp.send_signal(signal.SIGTERM)
    try: dp.wait(10)
    except subprocess.TimeoutExpired: dp.kill(); dp.wait()
sys.exit(rc)
PYEOF
case "$SW" in
0) ;;
1) cat "$TMP/sw.txt"; fail "a .ek.next swapped while a login asked the daemon about it was renamed over .ek (F817)" ;;
2) cat "$TMP/sw.txt"; fail "a login that found .ek.next swapped did not put the key the daemon accepted at .ek and say so (F823)" ;;
3) cat "$TMP/sw.txt"; fail "a .ek.next swapped while a rotate waited for its ACK was renamed over .ek (F817)" ;;
4) cat "$TMP/sw.txt"; fail "a rotate that found .ek.next swapped did not put the key the daemon accepted at .ek and say so (F823)" ;;
5) cat "$TMP/sw.txt"; fail "a .ek.next that only became readable while a rotate waited was not treated as the same key (F832)" ;;
6) cat "$TMP/sw.txt"; fail "a rotate that got no reply kept a swapped .ek.next instead of the key it staged (F830)" ;;
7) cat "$TMP/sw.txt"; fail "what was swapped in at .ek.next was not moved aside after the accepted key was written (F833)" ;;
10) cat "$TMP/sw.txt"; fail "a .ek.next that could not be read after the ACK left the accepted key in no file (F838)" ;;
11) cat "$TMP/sw.txt"; fail "a rotate that got no reply left an unreadable file at .ek.next instead of the key it staged (F839)" ;;
12) cat "$TMP/sw.txt"; fail "a rotate that got no reply did not write the staged key again when .ek.next was deleted or made readable (F842)" ;;
13) cat "$TMP/sw.txt"; fail "a rotate that offered a staged key again kept a swapped .ek.next without comparing it (F841)" ;;
14) cat "$TMP/sw.txt"; fail "an accepted key put back at .ek.next was said not to be the key the daemon accepted (F847)" ;;
15) cat "$TMP/sw.txt"; fail "a rotate that could not update the .pub kept a swapped .ek.next and said it held the new key (F848)" ;;
16) cat "$TMP/sw.txt"; fail "a rotate that never sent its key removed what was at .ek.next without comparing it (F849)" ;;
17) cat "$TMP/sw.txt"; fail "a staged key that could not be put back was said to be kept and to hold the new key (F848)" ;;
18) cat "$TMP/sw.txt"; fail "a rotate said .ek.next holds the LIVE key after saying it was not known to (F853)" ;;
19) cat "$TMP/sw.txt"; fail "the retry of a --key-leaked rotate that got no reply offered its key without the request (V4-384)" ;;
20) cat "$TMP/sw.txt"; fail "a login that completed a --key-leaked rotation did not say that it was one (V4-384)" ;;
21) cat "$TMP/sw.txt"; fail "a --key-leaked rotate that never sent its key left its record beside nothing (V4-384)" ;;
22) cat "$TMP/sw.txt"; fail "the record of another staged key's --key-leaked was taken for this one's (V4-384)" ;;
23) cat "$TMP/sw.txt"; fail "a rotate that first completed a --key-leaked rotation did not say what that one ended (V4-384)" ;;
24) cat "$TMP/sw.txt"; fail "a login completing a late --key-leaked re-offer did not warn 'offered a second time' and clear the marker (DEC3-11)" ;;
25) cat "$TMP/sw.txt"; fail "a plain re-offer did not fail closed on a symlinked .ek.next.leaked marker (V4-384)" ;;
26) cat "$TMP/sw.txt"; fail "a plain re-offer did not fail closed on a group/world-accessible .ek.next.leaked marker (V4-384)" ;;
*) cat "$TMP/sw.txt"; fail "the swapped-.ek.next test could not be made (exit $SW): this says nothing about F817" ;;
esac
echo "PASS: E2E: a .ek.next swapped while the daemon is asked is not renamed over .ek, by login or by rotate, and the client says so (F817)"
echo "PASS: E2E: and the key the daemon accepted is written to .ek, what was swapped in is moved aside, and the next login works (F823, F833)"
echo "PASS: E2E: a --key-leaked rotate persists .ek.next.leaked (mark 1/2/symlink refusal), retry keeps the flag, and unsent cleans it up (V4-384, DEC3-11)"
echo "PASS: E2E: a .ek.next that only became readable is the same key and is removed; with the ACK lost, .ek.next is the staged key again and the next login completes the rotation (F830, F832)"
if grep -q '^SWAP-SKIP-UNREADABLE$' "$TMP/sw.txt"; then
    # V4-378 (F879): for a user who can read a file with no permissions the
    # two steps are not made, and the line that names them is not printed.
    echo "SKIP: E2E: this user can read a file that has no permissions (root), so an unreadable file swapped in at .ek.next was not tested (F838, F839)"
    echo "PASS: E2E: with the ACK lost, a deleted or exposed .ek.next is written again; a re-offered one is compared too (F841, F842)"
else
    echo "PASS: E2E: an unreadable file swapped in at .ek.next does not lose the key, with the ACK delivered or lost; a deleted or exposed one is written again; a re-offered one is compared too (F838, F839, F841, F842)"
fi
if grep -q '^SWAP-SKIP-ROOT$' "$TMP/sw.txt"; then
    # V4-375 (F855): the PASS line claimed this at euid 0, where it is not run.
    echo "SKIP: E2E: running as root, so a key directory made unwritable was not tested (F848, F853)"
    echo "PASS: E2E: when .ek or the .pub cannot be written the accepted key goes back to .ek.next and is said to be there; an unsent rotate removes only its own key (F847, F848, F849)"
else
    echo "PASS: E2E: when .ek or the .pub cannot be written the accepted key goes back to .ek.next and is said to be there; when nothing can be written that is said, by rotate's last line too; an unsent rotate removes only its own key (F847, F848, F849, F853)"
fi

# V4-371 (F827): the two passphrase scans again, over everything the legs
# since the first scan wrote.
scan_device_pass
scan_server_pass > "$TMP/scan-end.out" 2>&1 || { cat "$TMP/scan-end.out"; fail "at the very end, the server key's passphrase scan failed (F827)"; }
echo "PASS: E2E: at the very end, neither passphrase appears in any file under the work directory (F827)"

scan_sanitizer_logs
echo "PASS: E2E: at the very end, no sanitizer report in any log under the work directory (ARH-02)"
echo "All checks passed"
