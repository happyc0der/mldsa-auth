#!/bin/sh
#
# V4-378 (F877): the runner's package installs go through
# tools/ci_apt_install.sh, and that script does what its head says.
#
#   ci_apt_gate.sh <repo>
#
# `apt-get update` exits 100 when any configured repository fails, and the
# runner images carry repositories this project never reads. One of them
# answering 403 failed nine nightly campaign jobs over five nights on an
# unchanged commit. The helper refreshes the distribution's own lists, goes
# on when a refresh reports a failure, and fails only when the install does.
#
# First half: the helper, run against a stand-in apt-get, dpkg-query and sudo
# on PATH (nothing is installed, no network, no privilege). One case that
# must pass plainly, then each thing the helper promises, each of which the
# two lines it replaced got wrong or never did.
#
# Second half is drift: no workflow or action under .github/ calls apt-get
# itself. Its canary is that the three places that install a package do call
# the helper, so the scan cannot pass because the workflows moved; and the
# scan is shown red on a copy with a bare `apt-get update` put back.
set -u
REPO="${1:?usage: ci_apt_gate.sh <repo>}"
HELPER="$REPO/tools/ci_apt_install.sh"
[ -f "$HELPER" ] || { echo "FAIL: APT-GATE: no tools/ci_apt_install.sh under '$REPO'"; exit 2; }
TMP=$(mktemp -d "${TMPDIR:-/tmp}/apt-gate.XXXXXX") || { echo "FAIL: mktemp"; exit 1; }
trap 'rm -rf "$TMP"' EXIT INT TERM
fail=0
ok()  { echo "PASS: APT-GATE: $1"; }
bad() { echo "FAIL: APT-GATE: $1"; fail=1; }

# ---- the stand-ins ---------------------------------------------------------
# apt-get: appends its arguments to $FAKE/calls, then answers from $FAKE:
#   update-own   exit status of an update restricted to one sources file
#   update-all   exit status of an unrestricted update
#   install      one exit status per line, consumed a line per call (the last
#                line repeats)
#   marks        "yes": a successful install records its packages as installed
# dpkg-query: a package is installed if $FAKE/installed has a line naming it.
mkdir "$TMP/bin"
cat > "$TMP/bin/apt-get" <<'EOF'
#!/bin/sh
echo "$*" >> "$FAKE/calls"
case " $* " in
*" update "*)
    case "$*" in
    *Dir::Etc::sourcelist=*) exit "$(cat "$FAKE/update-own")" ;;
    *) exit "$(cat "$FAKE/update-all")" ;;
    esac ;;
*" install "*)
    n=$(cat "$FAKE/install-calls" 2>/dev/null || echo 0); n=$((n + 1)); echo "$n" > "$FAKE/install-calls"
    st=$(sed -n "${n}p" "$FAKE/install"); [ -n "$st" ] || st=$(tail -n 1 "$FAKE/install")
    if [ "$st" = 0 ] && [ "$(cat "$FAKE/marks")" = yes ]; then
        seen=0
        for a in "$@"; do
            if [ "$seen" = 1 ]; then case "$a" in -*) ;; *) echo "$a" >> "$FAKE/installed" ;; esac; fi
            [ "$a" = install ] && seen=1
        done
    fi
    exit "$st" ;;
esac
exit 0
EOF
cat > "$TMP/bin/dpkg-query" <<'EOF'
#!/bin/sh
for a in "$@"; do p="$a"; done
grep -qx "$p" "$FAKE/installed" 2>/dev/null && { echo "install ok installed"; exit 0; }
exit 1
EOF
cat > "$TMP/bin/sudo" <<'EOF'
#!/bin/sh
exec "$@"
EOF
chmod +x "$TMP/bin/apt-get" "$TMP/bin/dpkg-query" "$TMP/bin/sudo"

# stage <update-own> <update-all> <install statuses, space separated> <marks> <own sources file: yes|no>
stage() {
    FAKE="$TMP/fake"; rm -rf "$FAKE"; mkdir "$FAKE"; export FAKE
    echo "$1" > "$FAKE/update-own"; echo "$2" > "$FAKE/update-all"
    for s in $3; do echo "$s"; done > "$FAKE/install"
    echo "$4" > "$FAKE/marks"; : > "$FAKE/calls"; : > "$FAKE/installed"
    OWNFILE="$FAKE/absent.sources"
    [ "$5" = yes ] && { OWNFILE="$FAKE/ubuntu.sources"; : > "$OWNFILE"; }
}
helper() {
    PATH="$TMP/bin:$PATH" CI_APT_OWN_SOURCES="$OWNFILE" CI_APT_RETRY_SLEEP=0 \
        /bin/sh "$HELPER" "$@" > "$TMP/out" 2>&1
}
count() { grep -c -- "$1" "$FAKE/calls"; }

# 1. The canary: the distribution's own lists refresh, the install works.
stage 0 0 "0" yes yes
if helper ccache && [ "$(count 'Dir::Etc::sourcelist=')" = 1 ] && [ "$(count ' install ')" = 1 ] \
        && grep -q 'installed: ccache (attempt 1)' "$TMP/out"; then
    ok "with nothing wrong, one refresh of the distribution's own lists and one install (the canary)"
else cat "$TMP/out" "$FAKE/calls"; bad "the helper did not install a package with nothing wrong (the canary)"; fi
if [ "$(count 'sourceparts=-')" = 1 ] && [ "$(count 'List-Cleanup=0')" = 1 ] \
        && [ "$(grep -c ' update ' "$FAKE/calls")" = 1 ]; then
    ok "that refresh reads the one sources file, no sources.list.d, keeps the other lists, and no second refresh is made"
else cat "$FAKE/calls"; bad "the refresh was not restricted to the distribution's own sources file"; fi

# 2. Already installed: nothing is run.
stage 100 100 "100" yes yes
echo ccache > "$FAKE/installed"
if helper ccache && [ ! -s "$FAKE/calls" ] && grep -q 'already installed: ccache' "$TMP/out"; then
    ok "a package that is already installed costs no apt-get call at all"
else cat "$TMP/out" "$FAKE/calls"; bad "an installed package was refreshed or installed again"; fi

# 3. F877 itself: no file of the distribution's own, the refresh of every
# repository exits 100, and the package still installs.
stage 100 100 "0" yes no
if helper ccache && [ "$(count ' install ')" = 1 ] && grep -q 'going on with the lists that did refresh' "$TMP/out"; then
    ok "a refresh that exits 100 does not stop the install, and is said (F877)"
else cat "$TMP/out" "$FAKE/calls"; bad "a failed apt-get update stopped the install (F877)"; fi

# 4. The restricted refresh fails: every repository is tried, then the install.
stage 100 0 "0" yes yes
if helper ccache && [ "$(grep -c ' update ' "$FAKE/calls")" = 2 ] && [ "$(count 'Dir::Etc::sourcelist=')" = 1 ] \
        && grep -q 'trying every repository' "$TMP/out"; then
    ok "when the distribution's own lists do not refresh, every repository is tried before the install"
else cat "$TMP/out" "$FAKE/calls"; bad "a failed restricted refresh was not followed by an unrestricted one"; fi

# 5. The install fails once: a second attempt, with its own refresh.
stage 0 0 "100 0" yes yes
if helper ccache && [ "$(count ' install ')" = 2 ] && [ "$(grep -c ' update ' "$FAKE/calls")" = 2 ] \
        && grep -q 'installed: ccache (attempt 2)' "$TMP/out"; then
    ok "an install that fails once is tried again after another refresh"
else cat "$TMP/out" "$FAKE/calls"; bad "a failed install was not retried"; fi

# 6. The install fails every time: three attempts, exit 1, and it says which.
stage 0 0 "100" yes yes
helper ccache ocaml; rc=$?
if [ "$rc" = 1 ] && [ "$(count ' install ')" = 3 ] && grep -q 'could not install: ccache ocaml' "$TMP/out"; then
    ok "an install that fails three times fails the step and names the packages"
else cat "$TMP/out" "$FAKE/calls"; bad "an install that never works did not fail after three attempts (exit $rc)"; fi

# 7. apt-get says 0 and the package is not there: not believed.
stage 0 0 "0" no yes
helper ccache; rc=$?
if [ "$rc" = 1 ] && grep -q 'returned 0 but not every package is installed' "$TMP/out"; then
    ok "an install that returns 0 without installing the package is a failure"
else cat "$TMP/out" "$FAKE/calls"; bad "an install that installed nothing was believed (exit $rc)"; fi

# 8. Two packages, one already there: both are asked for, both end installed.
stage 0 0 "0" yes yes
echo ocaml > "$FAKE/installed"
if helper ocaml ocaml-findlib && grep -q -- ' install .*ocaml ocaml-findlib$' "$FAKE/calls"; then
    ok "with one of two packages missing, both are passed to one install"
else cat "$TMP/out" "$FAKE/calls"; bad "two packages with one missing were not installed together"; fi

# 9. No package named: usage, exit 2, nothing run.
stage 0 0 "0" yes yes
helper; rc=$?
if [ "$rc" = 2 ] && [ ! -s "$FAKE/calls" ]; then ok "with no package named it prints its usage and runs nothing"
else cat "$TMP/out"; bad "with no package named the helper did not stop with its usage (exit $rc)"; fi

# ---- drift: nothing under .github/ calls apt-get itself ---------------------
# A line counts when apt-get (or apt, as a command) is in its code: what is
# left after a `#` comment is cut, which in these files is never inside a
# string. The helper's own name does not contain "apt-get".
scan() {   # scan <dir holding workflows/ and actions/>; prints offending lines
    find "$1" -type f \( -name '*.yml' -o -name '*.yaml' \) | sort | while IFS= read -r f; do
        sed 's/[[:space:]]#.*$//; s/^#.*$//' "$f" | grep -nE '(^|[^A-Za-z0-9_./-])(apt-get|apt)[[:space:]]' \
            | sed "s|^|${f#"$1"/}:|"
    done
}
[ -d "$REPO/.github/workflows" ] || { echo "FAIL: APT-GATE: no .github/workflows under '$REPO'"; exit 2; }

sites=$(grep -c 'tools/ci_apt_install\.sh ' "$REPO/.github/workflows/nightly.yml" "$REPO/.github/workflows/ci.yml" \
        | awk -F: '{ n += $2 } END { print n + 0 }')
if grep -q 'tools/ci_apt_install\.sh ccache' "$REPO/.github/workflows/nightly.yml" \
        && grep -q 'tools/ci_apt_install\.sh ocaml ocaml-findlib' "$REPO/.github/workflows/nightly.yml" \
        && grep -q 'tools/ci_apt_install\.sh caddy' "$REPO/.github/workflows/ci.yml"; then
    ok "the nightly's ccache and ProVerif steps and CI's rehearsal install through the helper ($sites calls in all) -- the canary"
else bad "one of the three installs (nightly ccache, nightly ocaml, CI caddy) no longer calls tools/ci_apt_install.sh: the scan below would be vacuous"; fi

hits=$(scan "$REPO/.github")
if [ -z "$hits" ]; then ok "no workflow or action under .github/ calls apt-get itself"
else
    printf '%s\n' "$hits" | while IFS= read -r l; do
        echo "FAIL: APT-GATE: apt-get called outside tools/ci_apt_install.sh (F877): $(printf '%s' "$l" | cut -c1-170)"
    done
    fail=1
fi

# The scan, shown red: a copy with the two lines F877 was put back, and one
# with the call behind sudo inside a longer line.
mkdir -p "$TMP/red1/workflows" "$TMP/red2/workflows" "$TMP/green/workflows"
cp "$REPO/.github/workflows/nightly.yml" "$TMP/red1/workflows/"
printf '          sudo apt-get -o Acquire::Retries=5 update -qq\n' >> "$TMP/red1/workflows/nightly.yml"
cp "$REPO/.github/workflows/ci.yml" "$TMP/red2/workflows/"
printf '        run: echo start && sudo apt-get install -y -qq acl > /dev/null || true\n' >> "$TMP/red2/workflows/ci.yml"
cp "$REPO/.github/workflows/nightly.yml" "$TMP/green/workflows/"
printf '          # sudo apt-get update -qq was here until V4-378\n' >> "$TMP/green/workflows/nightly.yml"
if [ -n "$(scan "$TMP/red1")" ]; then ok "a bare apt-get update put back into the nightly is refused (F877)"
else bad "a bare apt-get update put back into the nightly PASSED the scan (F877)"; fi
if [ -n "$(scan "$TMP/red2")" ]; then ok "an apt-get install later in a line of CI's is refused"
else bad "an apt-get install later in a line PASSED the scan"; fi
if [ -z "$(scan "$TMP/green")" ]; then ok "a comment that mentions apt-get is not a call"
else bad "a comment that mentions apt-get was refused"; fi

[ "$fail" -eq 0 ] || exit 1
exit 0
