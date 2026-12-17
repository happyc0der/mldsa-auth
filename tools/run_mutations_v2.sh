#!/bin/bash
# Generalized mutation runner for the v2 steps (V2-3 onward).
#
# Nothing here is step-specific: the mutation ids, the test to run and the
# expected failure text all come from a spec file, and every source file
# and build artifact is DISCOVERED, never enumerated. That is deliberate --
# two earlier runners hardcoded their artifact lists, and both times a
# mutation in a file outside the list left a stale object linked into a
# "clean" rebuild, so the clean-suite check silently ran mutated code.
#
#   run_mutations_v2.sh <repo> <scratch> <mutate.py> <spec-file> [build-dir]
#
# spec file: one line per mutation, ID|ctest-regex|;-separated expectations.
#   An expectation is text that must appear on a "FAIL: " line -- a named
#   check. A kill with none is refused before anything is built (audit
#   finding F90): "must fail somehow" credited nine mutations whose kills no
#   one had read, and reading them found two oracles, a scanner and a bench
#   whose messages the runner could not see.
#   "ASAN in <function>" is the one other form, for a defect only a
#   sanitizer can see (a read past a buffer that returns plausible bytes, or
#   a length that wraps inside the library): it needs an AddressSanitizer
#   ERROR report with a stack frame in <function>.
#
# A mutation that does not COMPILE is KILLED automatically (V2-4 hardening):
# a static assert or type error catches the defect earlier than any test, so
# it is the strongest outcome, not a reason to abandon the run. It is
# credited only when the first compiler error names a project source file,
# and it goes through the same restore/rebuild/clean-suite epilogue as every
# other verdict. Before this, such a mutation aborted the campaign and had
# to be driven by hand -- which is precisely how a half-built tree left
# stale objects behind and a "restored" tree reported 12 failures.
#
# Run the campaign against a SANITIZER build directory when a mutation's
# effect is memory-unsafety rather than a wrong answer: V2-4's M6 (a decoder
# length check missing a field) passes every functional oracle in a plain
# build and is caught only by ASan.
set -u
REPO="$1"; SCRATCH="$2"; MUTATE="$3"; SPEC="$4"; BUILD="${5:-build}"
# The campaign's name (mutate_v24.py -> v24) and the list of mutations whose
# compile kill is allowed to count (F79), beside the mutate script.
CAMPAIGN=$(basename "$MUTATE" .py); CAMPAIGN=${CAMPAIGN#mutate_}
ALLOWED="$(cd "$(dirname "$MUTATE")" && pwd)/compile_kills_allowed.txt"
# Mutations only Linux's privileged e2e leg can kill (V4-53): off Linux a
# listed survivor is expected, not BAD; on Linux the list changes nothing.
LINUX_ONLY="$(cd "$(dirname "$MUTATE")" && pwd)/linux_only_kills.txt"
SNAP="$SCRATCH/snapshot_v2"; LOG="$SCRATCH/mutation_v2-logs"
cd "$REPO" || exit 2
# (The old snapshot and logs are removed further down, AFTER the refusals:
# F258.)

# ---- every kill must be named (F90) --------------------------------------
# F373: every ELEMENT of the list, not only the list. `ID|regex|;` was one
# empty expectation, and the grep below finds "" in any FAIL line: a kill by
# an unrelated check was reported as the named one.
unnamed=$(awk -F'|' '$1 != "" && $1 !~ /^#/ {
    n = split($3, e, ";"); blank = (n == 0)
    for (i = 1; i <= n; i++) if (e[i] ~ /^[ \t]*$/) blank = 1
    if (blank) print $1 }' "$SPEC" | tr '\n' ' ')
[ -z "$unnamed" ] || { echo "FATAL: spec $SPEC has mutation(s) with no expected check: $unnamed"; exit 3; }
# ---- every line must be read (V4-182, F259) -------------------------------
# `read` answers false on a last line that has no newline, so the loop below
# never ran that mutation and the campaign still ended "residue: none", exit
# 0, with one row fewer than the spec has lines.
[ -s "$SPEC" ] || { echo "FATAL: spec $SPEC is empty or missing"; exit 3; }
[ -z "$(tail -c 1 "$SPEC")" ] || { echo "FATAL: spec $SPEC does not end in a newline -- its last mutation would never be run"; exit 3; }
# ---- and there must be something to run (V4-232, F322) --------------------
# A spec of comments and blank lines passed the two checks above, ran no
# mutation, and ended "residue: none", exit 0. The count is also what the
# loop is held to at the end: the loop reads the spec on stdin, and so does
# every child it starts, so a child that read from it would end the
# campaign early with fewer rows than the spec has mutations.
SPEC_N=$(awk -F'|' '$1 != "" && $1 !~ /^#/ { n++ } END { print n + 0 }' "$SPEC")
[ "$SPEC_N" -gt 0 ] || { echo "FATAL: spec $SPEC names no mutation (comments and blank lines only)"; exit 3; }

# ---- discovery (never a hardcoded list) ---------------------------------
# ---- platform shim (V3-1) ------------------------------------------------
# Duplicated per script on purpose: tools/ is deliberately NOT an installable
# unit (docs/decisions.md), so nothing here may be sourced.
case "$(uname -s)" in
  Darwin)
    MLDSA_PLATFORM="macOS"; MLDSA_TEXTTOOL="otool -X -t"
    sha256() { shasum -a 256 "$1"; }
    textdump() { otool -X -t "$1" 2>/dev/null; }
    is_exe() { case "$(file -b "$1" 2>/dev/null)" in (*Mach-O*executable*) return 0 ;; esac; return 1; } ;;
  Linux)
    MLDSA_PLATFORM="Linux"
    if command -v objdump > /dev/null 2>&1; then MLDSA_TEXTTOOL="objdump -d --section=.text"
    elif command -v llvm-objdump > /dev/null 2>&1; then MLDSA_TEXTTOOL="llvm-objdump -d --section=.text"
    else MLDSA_TEXTTOOL="(none: whole-file fingerprint)"; fi
    sha256() { sha256sum "$1"; }
    textdump() { case "$MLDSA_TEXTTOOL" in ("(none"*) cat "$1" ;; (*) $MLDSA_TEXTTOOL "$1" 2>/dev/null ;; esac; }
    is_exe() { case "$(file -b "$1" 2>/dev/null)" in (*ELF*executable*|*ELF*pie*) return 0 ;; esac; return 1; } ;;
  *) echo "FATAL: unsupported platform $(uname -s)"; exit 2 ;;
esac

sources()     { find src apps tests bench -type f \( -name '*.c' -o -name '*.h' \) | sort; }
objects()     { find "$BUILD" -path "$BUILD/_deps" -prune -o -name '*.o' -print 2>/dev/null | sort; }
archives()    { find "$BUILD" -path "$BUILD/_deps" -prune -o -name '*.a' -print 2>/dev/null | sort; }
executables() {
  find "$BUILD" -path "$BUILD/_deps" -prune -o -type f -perm -u+x -print 2>/dev/null |
    while IFS= read -r f; do is_exe "$f" && echo "$f"; done | sort
}

# ---- snapshot / restore: the whole source region, not a chosen subset ----
if grep -rl "MUTATION" $(sources) >/dev/null 2>&1; then
  echo "FATAL: refusing to snapshot -- MUTATION marker already present in: $(grep -rl MUTATION $(sources) | tr '\n' ' ')"
  exit 3
fi
# V4-182, F258: only now. This line used to stand before the refusal above,
# so a campaign restarted on a tree an interrupted one had left mutated
# deleted the old snapshot -- for an uncommitted fix, the only clean copy of
# the mutated file -- and THEN refused.
rm -rf "$SNAP" "$LOG"; mkdir -p "$SNAP" "$LOG"
while IFS= read -r f; do mkdir -p "$SNAP/$(dirname "$f")"; cp "$f" "$SNAP/$f"; done < <(sources)
SNAP_COUNT=$(find "$SNAP" -type f | wc -l | tr -d ' ')

restore() {
  local bad=0
  while IFS= read -r f; do
    cp "$SNAP/$f" "$f"
    cmp -s "$SNAP/$f" "$f" || { echo "  restore mismatch: $f"; bad=1; }
  done < <(cd "$SNAP" && find . -type f | sed 's|^\./||' | sort)
  # a mutation must never ADD a source file; if one appears, say so
  local extra
  extra=$(comm -13 <(cd "$SNAP" && find . -type f | sed 's|^\./||' | sort) <(sources))
  [ -n "$extra" ] && { echo "  unexpected new source file(s): $extra"; bad=1; }
  return $bad
}

# ---- forced build: delete EVERY project artifact, then rebuild ----------
forced_build() {
  # One path a line, as find printed it: xargs split a build directory whose
  # path holds a space, and nothing was deleted (F375).
  { objects; archives; executables; } | while IFS= read -r f; do rm -f "$f"; done
  cmake --build "$BUILD" -j8 > "$1" 2>&1
}

# ---- fingerprint: every object AND every linked binary ------------------
h()  { sha256 "$1" | cut -c1-16; }
ht() { textdump "$1" | sha256 /dev/stdin | cut -c1-16; }
fp() {
  { while IFS= read -r o; do echo "obj $o $(h "$o")"; done < <(objects)
    while IFS= read -r e; do echo "bin $e $(ht "$e")"; done < <(executables); } | sha256 /dev/stdin | cut -c1-16
}
fp_counts() { echo "$(objects | wc -l | tr -d ' ') objects, $(executables | wc -l | tr -d ' ') executables"; }

restore || exit 3
# V4-91: the nightly compiles through ccache. Both preflight builds bypass it
# (CCACHE_DISABLE; a no-op without ccache), so CLEAN is a real compile and the
# determinism check compares two real compiles -- with the cache they would be
# one compile and two lookups, and the check would be vacuous. Every later
# build may hit the cache; ccache keys on the preprocessed content and the
# command line, never on mtimes, so a hit after restore is the clean object,
# and the "restored=clean" fingerprint comparison against CLEAN proves it.
CCACHE_DISABLE=1 forced_build "$LOG/preflight1.build" || { echo "FATAL: clean tree does not build"; exit 3; }
CLEAN=$(fp)
# F375: with no hashing tool every fingerprint is "", and "" = "" passed for
# "deterministic" and for every "restored=clean".
[ "${#CLEAN}" -eq 16 ] || { echo "FATAL: no fingerprint (is the sha256 tool installed?): '$CLEAN'"; exit 3; }
CCACHE_DISABLE=1 forced_build "$LOG/preflight2.build" || exit 3
[ "$(fp)" = "$CLEAN" ] || { echo "FATAL: build is not deterministic"; exit 3; }
# --output-on-failure on both whole-suite runs (audit finding F85): without it
# a failing test leaves only ctest's one-line summary, and the V4-13a nightly
# kept nothing of the one authd_e2e failure that F84 still cannot explain.
# It adds nothing when everything passes, and the nightly uploads $LOG.
# V4-378: and which tests failed is said HERE too. The job's log ended at
# "FATAL: clean suite fails", and the names were in an artifact that had to
# be downloaded to learn that one test had met its time limit (F878).
say_failed() { grep -E '\*\*\*(Failed|Timeout|Not Run|Exception)|^FAIL: |tests failed out of' "$1" | head -40; }
ctest --test-dir "$BUILD" --output-on-failure > "$LOG/preflight.ctest" 2>&1 || { echo "FATAL: clean suite fails"; say_failed "$LOG/preflight.ctest"; exit 3; }
echo "preflight: $SNAP_COUNT sources snapshotted; fingerprint covers $(fp_counts); deterministic; clean suite PASS ($(grep -c ' Passed' "$LOG/preflight.ctest") passed) [$MLDSA_PLATFORM, text via $MLDSA_TEXTTOOL]"

overall=0

# ---- shared per-mutation epilogue ---------------------------------------
# Restore, force a full rebuild, re-run the whole suite, check for residue
# and print the row. Used by BOTH the normal path and the compile-killed
# path, so a mutation can never skip the restore/rebuild bookkeeping --
# that is what left stale objects behind when M8 had to be driven by hand.
finish_mutation() {
  local M="$1" prov="$2" res="$3" rp cs residue
  restore || { echo "$M: FATAL restore"; exit 4; }
  forced_build "$LOG/$M.rebuild" && [ "$(fp)" = "$CLEAN" ] && rp="restored=clean" || { rp="RESTORED-NOT-CLEAN(BAD)"; overall=1; }
  # V4-92: MLDSA_CLEAN_SUITE=once (the nightly) skips this suite when the
  # restore is proven clean: every mutation edits only .c/.h files, restore()
  # checks each one byte-for-byte against the snapshot, and the fingerprint
  # matches CLEAN over every object and executable -- so the suite would run
  # the very binaries and scripts the preflight suite passed. It still runs
  # whenever the restore is NOT clean, and once more at the end of the
  # campaign. The default ("each") is unchanged.
  if [ "${MLDSA_CLEAN_SUITE:-each}" = once ] && [ "$rp" = "restored=clean" ]; then
    cs="clean-suite=COVERED(fp=CLEAN)"
  else
    ctest --test-dir "$BUILD" --output-on-failure > "$LOG/$M.ctest" 2>&1 && cs="clean-suite=PASS" || { cs="CLEAN-SUITE=FAIL(BAD)"; overall=1; }
  fi
  residue=$(grep -rc "MUTATION" $(sources) 2>/dev/null | awk -F: '{s+=$2} END {print s+0}')
  printf '%-4s %-19s %-26s | %s | %s | residue=%s\n' "$M" "$prov" "$res" "$rp" "$cs" "$residue"
}

RAN=0
while IFS='|' read -r M TESTRE WANT; do
  [ -z "${M:-}" ] && continue
  case "$M" in \#*) continue ;; esac
  RAN=$((RAN + 1))
  restore || { echo "$M: FATAL pre-restore"; exit 3; }
  python3 "$MUTATE" "$REPO" "$M" > "$LOG/$M.apply" 2>&1 || { echo "$M: FATAL apply: $(cat "$LOG/$M.apply")"; overall=1; continue; }
  if ! forced_build "$LOG/$M.build"; then
    # A mutation that does not COMPILE is killed -- earlier and harder than
    # any test could manage (a static assert, a type error). It is credited
    # automatically, but only on evidence: the first compiler error must
    # name a file in the project's own source region, so an unrelated build
    # failure (full disk, broken toolchain, vendored dependency) can never
    # be laundered into a "kill". The preflight already proved the clean
    # tree builds, and finish_mutation proves it still does afterwards.
    err=$(grep -m1 -E "error:" "$LOG/$M.build" 2>/dev/null)
    echo "${err:-<no compiler error line found>}" > "$LOG/$M.killreason"
    if echo "$err" | grep -qE "/(src|apps|tests|bench)/[^ ]*:[0-9]+:[0-9]+: error:"; then
      # ...and only when the compiler IS the check (audit finding F79). A
      # mutation that deletes a use is refused by -Werror before any test
      # runs, which proves the compiler works and nothing about the property;
      # eleven sat that way, two of them catchable by no test at all. So a
      # compile kill counts only if compile_kills_allowed.txt names it.
      if grep -qE "^${CAMPAIGN} ${M}( |\$)" "$ALLOWED" 2>/dev/null; then
        finish_mutation "$M" "compile-fail" "KILLED(compile)"
      else
        finish_mutation "$M" "compile-fail" "KILLED(compile)-NOT-ALLOWED(BAD)"
        overall=1
      fi
    else
      echo "  $M: build failed with no project-source error: ${err:-<none>}"
      finish_mutation "$M" "compile-fail" "SURVIVED(BAD: unattributable build failure)"
      overall=1
    fi
    continue
  fi
  [ "$(fp)" != "$CLEAN" ] && prov="mutant-in-binaries" || { prov="MUTANT-NOT-IN-BINARY(BAD)"; overall=1; }
  ctest --test-dir "$BUILD" -R "$TESTRE" -V > "$LOG/$M.test" 2>&1; ex=$?
  missing=""
  if [ -n "${WANT:-}" ]; then
    IFS=';' read -ra WL <<< "$WANT"
    for w in "${WL[@]}"; do
      case "$w" in
        "ASAN in "*)
          fn=${w#ASAN in }
          grep -qF "ERROR: AddressSanitizer: " "$LOG/$M.test" &&
            grep -qE "#[0-9]+ 0x[0-9a-f]+ in ${fn}[ +]" "$LOG/$M.test" || missing="$missing [$w]"
          asan=1 ;;
        # -e: an expected text may begin with a dash. Without it grep read
        # "--check-config on ..." as an option, matched nothing, and two
        # mutants a test had caught by exactly that name were reported
        # SURVIVED (V4-239, F339; v142's CP2 and CP3 are the standing proof).
        *) grep -F "FAIL: " "$LOG/$M.test" | grep -qF -e "$w" || missing="$missing [$w]" ;;
      esac
    done
  fi
  how=""
  grep -qE "SegFault|SEGFAULT" "$LOG/$M.test" && how=" via SegFault"
  grep -qE "Subprocess aborted|SIGABRT" "$LOG/$M.test" && how=" via abort"
  [ "${asan:-0}" = 1 ] && how=" + ASAN"; asan=0
  n=$(grep -c "FAIL: " "$LOG/$M.test")
  if [ $ex -ne 0 ] && [ -z "$missing" ]; then res="KILLED(${n} named${how})"
  elif [ "$MLDSA_PLATFORM" != "Linux" ] && grep -qE "^${CAMPAIGN} ${M}( |\$)" "$LINUX_ONLY" 2>/dev/null; then
    res="SURVIVED(EXPECTED off Linux: linux_only_kills.txt; the nightly must kill it)"
  else res="SURVIVED(BAD:$missing)"; overall=1; fi
  finish_mutation "$M" "$prov" "$res"
done < "$SPEC"

restore; forced_build "$LOG/final.build" > /dev/null 2>&1
echo "---"
[ "$RAN" -eq "$SPEC_N" ] || { echo "rows: $RAN of the spec's $SPEC_N mutations were run (BAD)"; overall=1; }
grep -rn "MUTATION" $(sources) 2>/dev/null && { echo "residue found (BAD)"; overall=1; } || echo "residue: none"
[ "$(fp)" = "$CLEAN" ] && echo "final: all sources restored; all artifacts identical to clean fingerprints" || { echo "final: MISMATCH (BAD)"; overall=1; }
if [ "${MLDSA_CLEAN_SUITE:-each}" = once ]; then
  ctest --test-dir "$BUILD" --output-on-failure > "$LOG/final.ctest" 2>&1 \
    && echo "final: clean suite PASS ($(grep -c ' Passed' "$LOG/final.ctest") passed; MLDSA_CLEAN_SUITE=once)" \
    || { echo "final: CLEAN SUITE FAIL (BAD)"; say_failed "$LOG/final.ctest"; overall=1; }
fi
exit $overall
