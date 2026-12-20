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
#   Single campaign:
#     run_mutations_v2.sh <repo> <scratch> <mutate.py> <spec-file> [build-dir]
#   Multi-campaign shard (V4-392; one preflight and one final clean suite):
#     run_mutations_v2.sh --shard <repo> <scratch> <build-dir> <camp1> [camp2 ...]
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

SHARD_MODE=0
CAMPS=()
MUTATES=()
SPECS=()
SPEC_NS=()

if [ "${1:-}" = "--shard" ]; then
  SHARD_MODE=1
  shift
  if [ "$#" -lt 4 ]; then
    echo "FATAL: usage: run_mutations_v2.sh --shard <repo> <scratch> <build-dir> <camp1> [camp2 ...]"
    exit 2
  fi
  REPO="$(cd "$1" && pwd)" || exit 2
  SCRATCH="$2"; BUILD="$3"
  shift 3
  cd "$REPO" || exit 2
  for camp in "$@"; do
    if [ -z "$camp" ]; then
      echo "FATAL: empty campaign name in --shard"
      exit 3
    fi
    CAMPS+=("$camp")
    MUTATES+=("$REPO/tools/mutations/mutate_${camp}.py")
    SPECS+=("$REPO/tools/mutations/spec_${camp}.txt")
  done
else
  if [ "$#" -lt 4 ]; then
    echo "FATAL: usage: run_mutations_v2.sh <repo> <scratch> <mutate.py> <spec-file> [build-dir]"
    exit 2
  fi
  REPO="$(cd "$1" && pwd)" || exit 2
  SCRATCH="$2"; BUILD="${5:-build}"
  MUT_ARG="$3"; SPEC_ARG="$4"
  MUT_ABS_DIR="$(cd "$(dirname "$MUT_ARG")" && pwd)" || { echo "FATAL: mutate dir missing: $MUT_ARG"; exit 3; }
  SPEC_ABS_DIR="$(cd "$(dirname "$SPEC_ARG")" && pwd)" || { echo "FATAL: spec dir missing: $SPEC_ARG"; exit 3; }
  # The campaign's name (mutate_v24.py -> v24)
  camp=$(basename "$MUT_ARG" .py); camp=${camp#mutate_}
  CAMPS+=("$camp")
  MUTATES+=("$MUT_ABS_DIR/$(basename "$MUT_ARG")")
  SPECS+=("$SPEC_ABS_DIR/$(basename "$SPEC_ARG")")
  cd "$REPO" || exit 2
fi

SNAP="$SCRATCH/snapshot_v2"; LOG="$SCRATCH/mutation_v2-logs"
# (The old snapshot and logs are removed further down, AFTER the refusals:
# F258.)

# ---- validate every campaign and spec up front (F90, F259, F322, F373) ----
for i in "${!CAMPS[@]}"; do
  mpath="${MUTATES[$i]}"
  spath="${SPECS[$i]}"
  if [ "$SHARD_MODE" -eq 1 ] && [ ! -f "$mpath" ]; then
    echo "FATAL: mutate script missing: $mpath"
    exit 3
  fi
  # ---- every line must be read (V4-182, F259) -----------------------------
  # `read` answers false on a last line that has no newline, so the loop below
  # never ran that mutation and the campaign still ended "residue: none", exit
  # 0, with one row fewer than the spec has lines.
  [ -s "$spath" ] || { echo "FATAL: spec $spath is empty or missing"; exit 3; }
  [ -z "$(tail -c 1 "$spath")" ] || { echo "FATAL: spec $spath does not end in a newline -- its last mutation would never be run"; exit 3; }
  # ---- every kill must be named (F90) -------------------------------------
  # F373: every ELEMENT of the list, not only the list. `ID|regex|;` was one
  # empty expectation, and the grep below finds "" in any FAIL line: a kill by
  # an unrelated check was reported as the named one.
  unnamed=$(awk -F'|' '$1 != "" && $1 !~ /^#/ {
      n = split($3, e, ";"); blank = (n == 0)
      for (j = 1; j <= n; j++) if (e[j] ~ /^[ \t]*$/) blank = 1
      if (blank) print $1 }' "$spath" | tr '\n' ' ')
  [ -z "$unnamed" ] || { echo "FATAL: spec $spath has mutation(s) with no expected check: $unnamed"; exit 3; }
  # ---- and there must be something to run (V4-232, F322) ------------------
  # A spec of comments and blank lines passed the two checks above, ran no
  # mutation, and ended "residue: none", exit 0. The count is also what the
  # loop is held to at the end: the loop reads the spec on stdin, and so does
  # every child it starts, so a child that read from it would end the
  # campaign early with fewer rows than the spec has mutations.
  sn=$(awk -F'|' '$1 != "" && $1 !~ /^#/ { n++ } END { print n + 0 }' "$spath")
  [ "$sn" -gt 0 ] || { echo "FATAL: spec $spath names no mutation (comments and blank lines only)"; exit 3; }
  SPEC_NS+=("$sn")
done

# ---- discovery (never a hardcoded list) ---------------------------------
JOBS=$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 4)
case "$JOBS" in
  ''|*[!0-9]*|0) JOBS=4 ;;
esac

# ---- platform shim (V3-1, V4-392) ---------------------------------------
# Duplicated per script on purpose: tools/ is deliberately NOT an installable
# unit (docs/decisions.md), so nothing here may be sourced.
case "$(uname -s)" in
  Darwin)
    MLDSA_PLATFORM="macOS"
    MLDSA_TEXT_MODE="otool"
    MLDSA_TEXT_BIN="otool"
    MLDSA_TEXTTOOL="otool -X -t"
    MLDSA_HASH_CMD="shasum -a 256"
    sha256() { shasum -a 256 "$1"; }
    is_exe() { case "$(file -b "$1" 2>/dev/null)" in (*Mach-O*executable*) return 0 ;; esac; return 1; } ;;
  Linux)
    MLDSA_PLATFORM="Linux"
    MLDSA_HASH_CMD="sha256sum"
    if command -v objcopy > /dev/null 2>&1; then
      MLDSA_TEXT_MODE="objcopy"; MLDSA_TEXT_BIN="objcopy"
      MLDSA_TEXTTOOL="objcopy --only-section=.text -O binary"
    elif command -v llvm-objcopy > /dev/null 2>&1; then
      MLDSA_TEXT_MODE="objcopy"; MLDSA_TEXT_BIN="llvm-objcopy"
      MLDSA_TEXTTOOL="llvm-objcopy --only-section=.text -O binary"
    elif command -v objdump > /dev/null 2>&1; then
      MLDSA_TEXT_MODE="objdump"; MLDSA_TEXT_BIN="objdump"
      MLDSA_TEXTTOOL="objdump -d --section=.text"
    elif command -v llvm-objdump > /dev/null 2>&1; then
      MLDSA_TEXT_MODE="objdump"; MLDSA_TEXT_BIN="llvm-objdump"
      MLDSA_TEXTTOOL="llvm-objdump -d --section=.text"
    else
      MLDSA_TEXT_MODE="whole"; MLDSA_TEXT_BIN=""
      MLDSA_TEXTTOOL="(none: whole-file fingerprint)"
    fi
    sha256() { sha256sum "$1"; }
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

count_residue() {
  local slist
  slist=$(sources)
  [ -n "$slist" ] || { echo 0; return; }
  printf '%s\n' "$slist" | tr '\n' '\0' | xargs -0 grep -hc "MUTATION" 2>/dev/null | awk '{s+=$1} END {print s+0}'
}

list_residue() {
  local slist
  slist=$(sources)
  [ -n "$slist" ] || return 0
  printf '%s\n' "$slist" | tr '\n' '\0' | xargs -0 grep -l "MUTATION" 2>/dev/null || true
}

# ---- snapshot / restore: the whole source region, not a chosen subset ----
dirty_src=$(list_residue)
if [ -n "$dirty_src" ]; then
  echo "FATAL: refusing to snapshot -- MUTATION marker already present in: $(printf '%s' "$dirty_src" | tr '\n' ' ')"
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
  cmake --build "$BUILD" -j"$JOBS" > "$1" 2>&1
}

# ---- fingerprint: every object AND every linked binary (parallel, V4-392) -
fp() {
  (
    set -o pipefail
    ftmp=$(mktemp -d "${TMPDIR:-/tmp}/mldsa-fp.XXXXXX") || exit 1
    trap 'rm -rf "$ftmp"' EXIT
    objects > "$ftmp/objs"
    executables > "$ftmp/exes"
    n_objs=$(wc -l < "$ftmp/objs" | tr -d ' ')
    n_exes=$(wc -l < "$ftmp/exes" | tr -d ' ')

    if [ -s "$ftmp/objs" ]; then
      tr '\n' '\0' < "$ftmp/objs" | xargs -0 $MLDSA_HASH_CMD | awk '
        {
          h = substr($1, 1, 16)
          if (length(h) != 16 || h ~ /[^0-9a-f]/) { bad = 1; next }
          sub(/^[0-9a-f]+ [ *]/, "")
          print "obj " $0 " " h
        }
        END { exit bad }' | LC_ALL=C sort > "$ftmp/obj_lines" || exit 1
    else
      : > "$ftmp/obj_lines"
    fi
    n_obj_lines=$(wc -l < "$ftmp/obj_lines" | tr -d ' ')
    [ "$n_obj_lines" -eq "$n_objs" ] || exit 1

    if [ -s "$ftmp/exes" ]; then
      tr '\n' '\0' < "$ftmp/exes" | xargs -0 -P "$JOBS" -n 1 sh -c '
        mode="$1"; bin="$2"; hcmd="$3"; workdir="$4"; exe="$5"
        t=""
        cleanup() { if [ -n "$t" ]; then rm -f "$t"; fi; }
        trap cleanup EXIT INT TERM
        case "$mode" in
          objcopy)
            t=$(mktemp "$workdir/text.XXXXXX") || exit 1
            "$bin" --only-section=.text -O binary "$exe" "$t" || exit 1
            [ -s "$t" ] || exit 1
            h=$($hcmd "$t" | cut -c1-16) || exit 1
            ;;
          objdump)
            t=$(mktemp "$workdir/text.XXXXXX") || exit 1
            "$bin" -d --section=.text "$exe" > "$t" 2>/dev/null || exit 1
            [ -s "$t" ] || exit 1
            h=$($hcmd "$t" | cut -c1-16) || exit 1
            ;;
          otool)
            t=$(mktemp "$workdir/text.XXXXXX") || exit 1
            otool -X -t "$exe" > "$t" 2>/dev/null || exit 1
            [ -s "$t" ] || exit 1
            h=$($hcmd "$t" | cut -c1-16) || exit 1
            ;;
          whole)
            h=$($hcmd "$exe" | cut -c1-16) || exit 1
            ;;
          *) exit 1 ;;
        esac
        case "$h" in
          [0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]) ;;
          *) exit 1 ;;
        esac
        printf "bin %s %s\n" "$exe" "$h"
      ' _ "$MLDSA_TEXT_MODE" "$MLDSA_TEXT_BIN" "$MLDSA_HASH_CMD" "$ftmp" | LC_ALL=C sort > "$ftmp/bin_lines" || exit 1
    else
      : > "$ftmp/bin_lines"
    fi
    n_bin_lines=$(wc -l < "$ftmp/bin_lines" | tr -d ' ')
    [ "$n_bin_lines" -eq "$n_exes" ] || exit 1

    out=$(cat "$ftmp/obj_lines" "$ftmp/bin_lines" | $MLDSA_HASH_CMD | cut -c1-16) || exit 1
    case "$out" in
      [0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f])
        printf '%s\n' "$out" ;;
      *) exit 1 ;;
    esac
  )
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
CLEAN=$(fp) || CLEAN=""
# F375: with no hashing tool every fingerprint is "", and "" = "" passed for
# "deterministic" and for every "restored=clean".
[ "${#CLEAN}" -eq 16 ] || { echo "FATAL: no fingerprint (is the sha256 tool installed?): '$CLEAN'"; exit 3; }
CCACHE_DISABLE=1 forced_build "$LOG/preflight2.build" || exit 3
PRE2=$(fp) || PRE2=""
[ "$PRE2" = "$CLEAN" ] || { echo "FATAL: build is not deterministic"; exit 3; }
# --output-on-failure on both whole-suite runs (audit finding F85): without it
# a failing test leaves only ctest's one-line summary, and the V4-13a nightly
# kept nothing of the one authd_e2e failure that F84 still cannot explain.
# It adds nothing when everything passes, and the nightly uploads $LOG.
# V4-378: and which tests failed is said HERE too. The job's log ended at
# "FATAL: clean suite fails", and the names were in an artifact that had to
# be downloaded to learn that one test had met its time limit (F878).
say_failed() { grep -E '\*\*\*(Failed|Timeout|Not Run|Exception)|^FAIL: |tests failed out of' "$1" | head -40; }
ctest --test-dir "$BUILD" --output-on-failure > "$LOG/preflight.ctest" 2>&1 || { echo "FATAL: clean suite fails"; say_failed "$LOG/preflight.ctest"; exit 3; }
echo "preflight: $SNAP_COUNT sources snapshotted; fingerprint covers $(fp_counts); deterministic; clean suite PASS ($(grep -c ' Passed' "$LOG/preflight.ctest") passed) [$MLDSA_PLATFORM, text via $MLDSA_TEXTTOOL, jobs=$JOBS]"

overall=0
SHARD_FAILED=""

# ---- shared per-mutation epilogue ---------------------------------------
# Restore, force a full rebuild, re-run the whole suite, check for residue
# and print the row. Used by BOTH the normal path and the compile-killed
# path, so a mutation can never skip the restore/rebuild bookkeeping --
# that is what left stale objects behind when M8 had to be driven by hand.
finish_mutation() {
  local M="$1" prov="$2" res="$3" rp cs residue cur_fp
  restore || { echo "$M: FATAL restore"; exit 4; }
  if forced_build "$CLOG/$M.rebuild"; then
    cur_fp=$(fp) || cur_fp=""
    [ "$cur_fp" = "$CLEAN" ] && rp="restored=clean" || { rp="RESTORED-NOT-CLEAN(BAD)"; camp_overall=1; overall=1; }
  else
    rp="RESTORED-NOT-CLEAN(BAD)"; camp_overall=1; overall=1
  fi
  # V4-92: MLDSA_CLEAN_SUITE=once (the nightly) skips this suite when the
  # restore is proven clean: every mutation edits only .c/.h files, restore()
  # checks each one byte-for-byte against the snapshot, and the fingerprint
  # matches CLEAN over every object and executable -- so the suite would run
  # the very binaries and scripts the preflight suite passed. It still runs
  # whenever the restore is NOT clean, and once more at the end of the
  # run. The default ("each") is unchanged.
  if [ "${MLDSA_CLEAN_SUITE:-each}" = once ] && [ "$rp" = "restored=clean" ]; then
    cs="clean-suite=COVERED(fp=CLEAN)"
  else
    ctest --test-dir "$BUILD" --output-on-failure > "$CLOG/$M.ctest" 2>&1 && cs="clean-suite=PASS" || { cs="CLEAN-SUITE=FAIL(BAD)"; camp_overall=1; overall=1; }
  fi
  residue=$(count_residue)
  [ "$residue" -eq 0 ] || { camp_overall=1; overall=1; }
  printf '%-4s %-19s %-26s | %s | %s | residue=%s\n' "$M" "$prov" "$res" "$rp" "$cs" "$residue"
}

for ci in "${!CAMPS[@]}"; do
  CAMPAIGN="${CAMPS[$ci]}"
  MUTATE="${MUTATES[$ci]}"
  SPEC="${SPECS[$ci]}"
  SPEC_N="${SPEC_NS[$ci]}"
  MUT_DIR="$(cd "$(dirname "$MUTATE")" && pwd)"
  ALLOWED="$MUT_DIR/compile_kills_allowed.txt"
  # Mutations only Linux's privileged e2e leg can kill (V4-53): off Linux a
  # listed survivor is expected, not BAD; on Linux the list changes nothing.
  LINUX_ONLY="$MUT_DIR/linux_only_kills.txt"
  if [ "$SHARD_MODE" -eq 1 ]; then
    CLOG="$LOG/$CAMPAIGN"
    mkdir -p "$CLOG"
    [ "${GITHUB_ACTIONS:-}" = "true" ] && echo "::group::campaign $CAMPAIGN"
    echo "=== campaign $CAMPAIGN ($SPEC_N mutations) ==="
  else
    CLOG="$LOG"
  fi
  camp_overall=0
  RAN=0
  while IFS='|' read -r M TESTRE WANT; do
    [ -z "${M:-}" ] && continue
    case "$M" in \#*) continue ;; esac
    RAN=$((RAN + 1))
    restore || { echo "$M: FATAL pre-restore"; exit 3; }
    python3 "$MUTATE" "$REPO" "$M" > "$CLOG/$M.apply" 2>&1 || { echo "$M: FATAL apply: $(cat "$CLOG/$M.apply")"; camp_overall=1; overall=1; continue; }
    if ! forced_build "$CLOG/$M.build"; then
      # A mutation that does not COMPILE is killed -- earlier and harder than
      # any test could manage (a static assert, a type error). It is credited
      # automatically, but only on evidence: the first compiler error must
      # name a file in the project's own source region, so an unrelated build
      # failure (full disk, broken toolchain, vendored dependency) can never
      # be laundered into a "kill". The preflight already proved the clean
      # tree builds, and finish_mutation proves it still does afterwards.
      err=$(grep -m1 -E "error:" "$CLOG/$M.build" 2>/dev/null)
      echo "${err:-<no compiler error line found>}" > "$CLOG/$M.killreason"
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
          camp_overall=1; overall=1
        fi
      else
        echo "  $M: build failed with no project-source error: ${err:-<none>}"
        finish_mutation "$M" "compile-fail" "SURVIVED(BAD: unattributable build failure)"
        camp_overall=1; overall=1
      fi
      continue
    fi
    cur_fp=$(fp) || cur_fp=""
    [ -n "$cur_fp" ] && [ "$cur_fp" != "$CLEAN" ] && prov="mutant-in-binaries" || { prov="MUTANT-NOT-IN-BINARY(BAD)"; camp_overall=1; overall=1; }
    ctest --test-dir "$BUILD" -R "$TESTRE" -V > "$CLOG/$M.test" 2>&1; ex=$?
    missing=""
    if [ -n "${WANT:-}" ]; then
      IFS=';' read -ra WL <<< "$WANT"
      for w in "${WL[@]}"; do
        case "$w" in
          "ASAN in "*)
            fn=${w#ASAN in }
            grep -qF "ERROR: AddressSanitizer: " "$CLOG/$M.test" &&
              grep -qE "#[0-9]+ 0x[0-9a-f]+ in ${fn}[ +]" "$CLOG/$M.test" || missing="$missing [$w]"
            asan=1 ;;
          # -e: an expected text may begin with a dash. Without it grep read
          # "--check-config on ..." as an option, matched nothing, and two
          # mutants a test had caught by exactly that name were reported
          # SURVIVED (V4-239, F339; v142's CP2 and CP3 are the standing proof).
          *) grep -F "FAIL: " "$CLOG/$M.test" | grep -qF -e "$w" || missing="$missing [$w]" ;;
        esac
      done
    fi
    how=""
    grep -qE "SegFault|SEGFAULT" "$CLOG/$M.test" && how=" via SegFault"
    grep -qE "Subprocess aborted|SIGABRT" "$CLOG/$M.test" && how=" via abort"
    [ "${asan:-0}" = 1 ] && how=" + ASAN"; asan=0
    n=$(grep -c "FAIL: " "$CLOG/$M.test")
    if [ $ex -ne 0 ] && [ -z "$missing" ]; then res="KILLED(${n} named${how})"
    elif [ "$MLDSA_PLATFORM" != "Linux" ] && grep -qE "^${CAMPAIGN} ${M}( |\$)" "$LINUX_ONLY" 2>/dev/null; then
      res="SURVIVED(EXPECTED off Linux: linux_only_kills.txt; the nightly must kill it)"
    else res="SURVIVED(BAD:$missing)"; camp_overall=1; overall=1; fi
    finish_mutation "$M" "$prov" "$res"
  done < "$SPEC"

  if [ "$RAN" -ne "$SPEC_N" ]; then
    echo "rows: $RAN of the spec's $SPEC_N mutations were run (BAD)"
    camp_overall=1; overall=1
  fi
  if [ "$SHARD_MODE" -eq 1 ]; then
    if [ "$camp_overall" -ne 0 ]; then
      SHARD_FAILED="$SHARD_FAILED $CAMPAIGN"
      echo "campaign $CAMPAIGN: FAIL"
      [ "${GITHUB_ACTIONS:-}" = "true" ] && echo "::endgroup::"
      if [ -n "$(git status --porcelain 2>/dev/null)" ]; then
        if [ "${GITHUB_ACTIONS:-}" = "true" ]; then
          echo "::error::working tree is dirty after $CAMPAIGN failed; stopping shard to avoid cascading snapshots"
        else
          echo "ERROR: working tree is dirty after $CAMPAIGN failed; stopping shard to avoid cascading snapshots"
        fi
        break
      fi
    else
      echo "campaign $CAMPAIGN: OK ($RAN/$SPEC_N)"
      [ "${GITHUB_ACTIONS:-}" = "true" ] && echo "::endgroup::"
    fi
  fi
done

restore || { echo "final: FATAL restore"; overall=1; }
forced_build "$LOG/final.build" > /dev/null 2>&1 || { echo "final: FATAL rebuild"; overall=1; }
echo "---"
if [ "$SHARD_MODE" -eq 1 ] && [ -n "$SHARD_FAILED" ]; then
  echo "failed campaigns:$SHARD_FAILED"
fi
leftover=$(list_residue)
if [ -n "$leftover" ]; then
  echo "residue found (BAD): $(printf '%s' "$leftover" | tr '\n' ' ')"
  overall=1
else
  echo "residue: none"
fi
FINAL_FP=$(fp) || FINAL_FP=""
[ "$FINAL_FP" = "$CLEAN" ] && echo "final: all sources restored; all artifacts identical to clean fingerprints" || { echo "final: MISMATCH (BAD)"; overall=1; }
if [ "${MLDSA_CLEAN_SUITE:-each}" = once ]; then
  ctest --test-dir "$BUILD" --output-on-failure > "$LOG/final.ctest" 2>&1 \
    && echo "final: clean suite PASS ($(grep -c ' Passed' "$LOG/final.ctest") passed; MLDSA_CLEAN_SUITE=once)" \
    || { echo "final: CLEAN SUITE FAIL (BAD)"; say_failed "$LOG/final.ctest"; overall=1; }
fi
exit $overall
