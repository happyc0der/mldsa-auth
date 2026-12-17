#!/bin/sh
# Installs distribution packages on a CI runner without letting a repository
# this project does not use fail the job.
#
#   tools/ci_apt_install.sh <package>...
#
# WHY THIS EXISTS (V4-378, F877). `apt-get update` exits 100 when ANY
# configured repository fails. GitHub's runner images carry third-party
# repositories (packages.microsoft.com among them), and when one of those
# answered 403 the nightly's "Install ccache" step failed in nine campaign
# jobs over five nights in December 2026 -- on a commit that had not changed,
# for a package that comes from Ubuntu's own archive. -o Acquire::Retries
# does not help: the retries were made and the repository stayed down.
#
# What it does instead:
#   1. Nothing, if every package is already installed.
#   2. Refreshes the lists of the DISTRIBUTION's own sources only, where the
#      image keeps them apart (/etc/apt/sources.list.d/ubuntu.sources, the
#      deb822 file Ubuntu 24.04 and later ship). Elsewhere, or if that fails,
#      it refreshes everything and goes on if that reports a failure: apt
#      still writes the lists of the repositories that answered.
#   3. Installs, and on failure refreshes and tries again, three times.
# It fails only if the INSTALL fails three times, and then it says so.
#
# Not for the containers the tests start themselves: those are bare images
# with the distribution's sources only, and their apt-get lines are their own.
#
# Two variables exist for tests/ci_apt_gate.sh, which runs this against a
# stand-in apt-get: CI_APT_OWN_SOURCES (the file in step 2) and
# CI_APT_RETRY_SLEEP (seconds; the wait before attempt n is n times it).
set -u

[ "$#" -ge 1 ] || { echo "usage: $0 <package>..." >&2; exit 2; }

OWN="${CI_APT_OWN_SOURCES:-/etc/apt/sources.list.d/ubuntu.sources}"
WAIT="${CI_APT_RETRY_SLEEP:-10}"

SUDO=""
if [ "$(id -u)" -ne 0 ]; then
    SUDO="sudo"
fi

all_installed() {
    for p in "$@"; do
        dpkg-query -W -f='${Status}\n' "$p" 2>/dev/null | grep -q '^install ok installed$' || return 1
    done
    return 0
}

refresh() {
    if [ -f "$OWN" ]; then
        # Only this one file is read: nothing under sources.list.d, and not
        # sources.list. List-Cleanup=0 keeps the other repositories' lists.
        $SUDO apt-get -o Acquire::Retries=5 -o Dir::Etc::sourcelist="$OWN" \
            -o Dir::Etc::sourceparts=- -o APT::Get::List-Cleanup=0 update -qq && return 0
        echo "ci_apt_install: refreshing the distribution's own lists failed; trying every repository" >&2
    fi
    $SUDO apt-get -o Acquire::Retries=5 update -qq && return 0
    echo "ci_apt_install: apt-get update reported a failure; going on with the lists that did refresh" >&2
    return 0
}

if all_installed "$@"; then
    echo "ci_apt_install: already installed: $*"
    exit 0
fi

try=1
while [ "$try" -le 3 ]; do
    refresh
    if $SUDO env DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y -qq "$@"; then
        if all_installed "$@"; then
            echo "ci_apt_install: installed: $* (attempt $try)"
            exit 0
        fi
        echo "ci_apt_install: apt-get install returned 0 but not every package is installed: $*" >&2
    fi
    echo "ci_apt_install: attempt $try of 3 failed for: $*" >&2
    try=$((try + 1))
    [ "$try" -le 3 ] && sleep $((try * WAIT))
done
echo "ci_apt_install: could not install: $*" >&2
exit 1
