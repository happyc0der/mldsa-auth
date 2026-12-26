#!/bin/bash
# V4-402 (audit F5): real Emscripten gcov .wasm C coverage + Node V8 JS coverage.
#
# Emscripten 6.0.9 pairs LLVM 24.0.0git (which emits/expects raw profile v11)
# with compiler-rt/lib/profile pinned to INSTR_PROF_RAW_VERSION 10, so
# -fprofile-instr-generate crashes and is rejected by llvm-profdata. This
# script builds a separate build-wasm-cov tree with -DMLDSA_COVERAGE=ON (using
# --coverage gcov + coverage-only _mldsa_cov_dump export in web/module_entry.c
# and NODERAWFS; web/exports.txt and production build-wasm-p stay untouched),
# collects .gcda counters from:
#   - build-wasm-cov/tests/test_vectors.wasm
#   - build-wasm-cov/tests/test_client_core_kat.wasm
#   - build-wasm-cov/web/mldsa_client.wasm (inline driver, plus live-daemon
#     JS suites when <native-build-dir>/tests/authd_wasm_fixture exists)
# aggregates line/function/branch coverage via `llvm-cov gcov -i -b -f`
# filtered to src/ and apps/authd/ (excluding module_entry.c), and runs the
# JS suites under NODE_V8_COVERAGE (stripping ?query strings and resolving
# nested count=0 elementary intervals before unioning across processes).
#
# Browser-only timing.mjs and IndexedDB branches in store.mjs execute in
# Chromium, not Node, and are noted explicitly in stdout.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$SCRIPT_DIR/../.." && pwd)"
BUILD="$REPO/build-p"
CLEAN=0

for arg in "$@"; do
  case "$arg" in
    --clean) CLEAN=1 ;;
    -h|--help)
      echo "usage: $0 [native-build-dir] [--clean]"
      exit 0
      ;;
    *)
      BUILD="$arg"
      ;;
  esac
done

EMSDK_LLVM="/opt/homebrew/Cellar/emscripten/6.0.9/libexec/llvm/bin"
if [ -x "$EMSDK_LLVM/llvm-cov" ]; then
  COV="$EMSDK_LLVM/llvm-cov"
else
  COV="$(command -v llvm-cov 2>/dev/null || true)"
fi
if [ -z "$COV" ]; then
  echo "FAIL: llvm-cov not found (checked $EMSDK_LLVM and PATH)"
  exit 2
fi

NODE="${MLDSA_NODE:-/Users/happyc0der/.nvm/versions/node/v24.21.0/bin/node}"
if [ ! -x "$NODE" ]; then
  NODE="$(command -v node 2>/dev/null || true)"
fi
if [ -z "$NODE" ] || [ ! -x "$NODE" ]; then
  echo "FAIL: node not found"
  exit 2
fi

command -v emcmake >/dev/null 2>&1 || { echo "FAIL: emcmake not found in PATH"; exit 2; }
DEPS="${MLDSA_DEPS_CACHE:-/Users/happyc0der/.cache/mldsa-tools/deps}"
WASM_BUILD="$REPO/build-wasm-cov"
WORK_TMP="$(mktemp -d "${TMPDIR:-/tmp}/mldsa-wasm-cov-XXXXXX")"
GCOV_DIR="$WORK_TMP/gcov"
V8_DIR="$WORK_TMP/v8"
mkdir -p "$GCOV_DIR" "$V8_DIR"

cleanup() {
  rm -rf "$WORK_TMP"
  if [ "$CLEAN" -eq 1 ]; then
    rm -rf "$WASM_BUILD"
  fi
}
trap cleanup EXIT

echo "### coverage_wasm: tools"
echo "  node:          $NODE ($("$NODE" -v 2>/dev/null || echo unknown))"
echo "  llvm-cov:      $COV (gcov mode)"
echo "  native build:  $BUILD"
echo "  wasm build:    $WASM_BUILD"

# --- Step 1: Configure & build build-wasm-cov ------------------------------
echo "### Step 1: configure & build build-wasm-cov (-DMLDSA_COVERAGE=ON, gcov)"
CMAKE_ARGS=(
  -S "$REPO"
  -B "$WASM_BUILD"
  -DCMAKE_BUILD_TYPE=Release
  -DMLDSA_COVERAGE=ON
  -DCMAKE_CROSSCOMPILING_EMULATOR="$NODE"
)
if [ -d "$DEPS" ]; then
  CMAKE_ARGS+=(-DMLDSA_DEPS_CACHE="$DEPS")
fi
emcmake cmake "${CMAKE_ARGS[@]}" || { echo "FAIL: emcmake configure failed"; exit 1; }
NCPU="$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 4)"
cmake --build "$WASM_BUILD" -j"$NCPU" || { echo "FAIL: build-wasm-cov failed"; exit 1; }

# Start from clean runtime counters while keeping compiled .gcno graphs.
find "$WASM_BUILD" -name '*.gcda' -delete

find_entry() {
  local base="$1"
  if [ -f "${base}.js" ]; then
    printf '%s\n' "${base}.js"
  elif [ -f "${base}.mjs" ]; then
    printf '%s\n' "${base}.mjs"
  fi
}

# --- Step 2: Run test_vectors and test_client_core_kat ----------------------
echo "### Step 2: run WASM unit tests (NODERAWFS=1, EXIT_RUNTIME=1 auto-writes .gcda)"
TV_JS="$(find_entry "$WASM_BUILD/tests/test_vectors")"
KAT_JS="$(find_entry "$WASM_BUILD/tests/test_client_core_kat")"
[ -n "$TV_JS" ] && [ -f "$WASM_BUILD/tests/test_vectors.wasm" ] || { echo "FAIL: test_vectors wasm output missing"; exit 1; }
[ -n "$KAT_JS" ] && [ -f "$WASM_BUILD/tests/test_client_core_kat.wasm" ] || { echo "FAIL: test_client_core_kat wasm output missing"; exit 1; }

"$NODE" "$TV_JS" || { echo "FAIL: test_vectors failed"; exit 1; }
"$NODE" "$KAT_JS" "$REPO/tests/golden/client_core_kat.txt" || { echo "FAIL: test_client_core_kat failed"; exit 1; }

# --- Step 3: Drive mldsa_client.wasm directly and dump gcov counters --------
echo "### Step 3: drive mldsa_client.wasm and dump gcov counters"
CLIENT_MJS="$WASM_BUILD/web/mldsa_client.mjs"
CLIENT_WASM="$WASM_BUILD/web/mldsa_client.wasm"
[ -f "$CLIENT_MJS" ] && [ -f "$CLIENT_WASM" ] || { echo "FAIL: mldsa_client wasm output missing"; exit 1; }

"$NODE" --input-type=module - "$CLIENT_MJS" <<'JS' || { echo "FAIL: inline mldsa_client coverage driver failed"; exit 1; }
import { pathToFileURL } from 'node:url';

const [modulePath] = process.argv.slice(2);
const { default: createMldsaClient } = await import(pathToFileURL(modulePath).href);
const M = await createMldsaClient();
if (typeof M._mldsa_cov_dump !== 'function') {
  throw new Error('mldsa_client module missing _mldsa_cov_dump export');
}

const enc = new TextEncoder();
const allocBytes = (arr) => {
  const ptr = M._malloc(Math.max(arr.length, 1));
  if (!ptr) throw new Error('malloc failed');
  M.HEAPU8.set(arr, ptr);
  return ptr;
};

if (M._ccw_init() !== 0) throw new Error('ccw_init failed');
const frameCap = M._ccw_frame_buf_bytes();
const h = M._ccw_new();
if (!h) throw new Error('ccw_new failed');

// Query helpers & diagnostics
M._ccw_state(h);
M._ccw_recv_max(h);
M._ccw_diag_stage(h);
M._ccw_diag_detail(h);
M._ccw_status_name(0);
M._ccw_status_name(1);
M._ccw_key_plan(0, 1, 0);
M._ccw_key_plan(0, 1, 1);

// Passphrase checks (refused + accepted)
const weak = enc.encode('password1234');
const strong = enc.encode('correct horse battery staple');
const pWeak = allocBytes(weak);
const pStrong = allocBytes(strong);
const pMeta = M._malloc(12);
M._ccw_passphrase_check(pWeak, weak.length, pMeta, pMeta + 4, pMeta + 8);
M._ccw_passphrase_check(pStrong, strong.length, pMeta, pMeta + 4, pMeta + 8);

// Handle + seal identity (refused + accepted)
const pHid = M._malloc(64);
if (M._ccw_new_handle(pHid) !== 0) throw new Error('ccw_new_handle failed');
let hidLen = 0;
while (hidLen < 64 && M.HEAPU8[pHid + hidLen] !== 0) hidLen++;
const ekCap = M._ccw_sealed_len(hidLen);
const pubCap = M._ccw_public_len(hidLen);
const pEk = M._malloc(ekCap);
const pPub = M._malloc(pubCap);
const pEkLen = M._malloc(4);
const pPubLen = M._malloc(4);

// Weak passphrase refused
M._ccw_seal_new_identity(pHid, hidLen, pWeak, weak.length, pEk, ekCap, pEkLen, pPub, pubCap, pPubLen);
// Strong passphrase accepted
if (M._ccw_seal_new_identity(pHid, hidLen, pStrong, strong.length, pEk, ekCap, pEkLen, pPub, pubCap, pPubLen) !== 0) {
  throw new Error('ccw_seal_new_identity failed');
}
const ekLen = M.HEAPU32[pEkLen >>> 2];
const pubLen = M.HEAPU32[pPubLen >>> 2];

// Rotation seal (wrong + matching passphrase)
const pRotEk = M._malloc(ekCap);
const pRotPub = M._malloc(pubCap);
M._ccw_seal_rotation_identity(pHid, hidLen, pEk, ekLen, pWeak, weak.length, pRotEk, ekCap, pEkLen, pRotPub, pubCap, pPubLen);
M._ccw_seal_rotation_identity(pHid, hidLen, pEk, ekLen, pStrong, strong.length, pRotEk, ekCap, pEkLen, pRotPub, pubCap, pPubLen);

// Pin, clock checks, login_begin (before clock, wrong pass, valid)
const pOut = M._malloc(frameCap);
const pOutLen = M._malloc(4);
M._ccw_pin_server_pub(h, pPub, pubLen, pHid, hidLen);
M._ccw_login_begin(h, pHid, hidLen, pEk, ekLen, pStrong, strong.length, 0, pOut, frameCap, pOutLen);
M._ccw_set_now_ms(h, -1.0);
M._ccw_set_now_ms(h, 1000.0);
M._ccw_set_now_ms(h, 900.0);
M._ccw_login_begin(h, pHid, hidLen, pEk, ekLen, pWeak, weak.length, 0, pOut, frameCap, pOutLen);
M._ccw_login_begin(h, pHid, hidLen, pEk, ekLen, pStrong, strong.length, 0, pOut, frameCap, pOutLen);
M._ccw_diag_stage(h);
M._ccw_diag_detail(h);

// Exercise negative paths on remaining exports
const pCode = M._malloc(32);
const pFlags = M._malloc(4);
const pExp = M._malloc(8);
const pErr = M._malloc(4);
M._ccw_on_server_hello(h, pOut, 8, pOut, frameCap, pOutLen);
M._ccw_on_record(h, pOut, 8, pCode, pFlags, pExp);
M._ccw_bye(h, pOut, frameCap, pOutLen);
M._ccw_rotate_build(h, pRotEk, ekLen, pStrong, strong.length, pOut, frameCap, pOutLen);
M._ccw_rotate_on_reply(h, pOut, 8, pErr);

M._ccw_free(h);
M._ccw_free(0);

for (const p of [pWeak, pStrong, pMeta, pHid, pEk, pPub, pEkLen, pPubLen, pRotEk, pRotPub, pOut, pOutLen, pCode, pFlags, pExp, pErr]) {
  M._free(p);
}

M._mldsa_cov_dump();
console.log('  dumped mldsa_client inline gcov counters');
JS

# Wrapper module so live-daemon JS suites also dump mldsa_client.wasm gcov counters on exit.
WRAPPER_MJS="$WORK_TMP/mldsa_client_cov_wrapper.mjs"
CLIENT_MJS_JSON="$(python3 -c 'import json,sys; print(json.dumps(sys.argv[1]))' "$CLIENT_MJS")" || {
  echo "FAIL: cannot encode CLIENT_MJS path"
  exit 1
}
cat > "$WRAPPER_MJS" <<EOF
import { pathToFileURL } from 'node:url';
const { default: createMldsaClient } = await import(pathToFileURL(${CLIENT_MJS_JSON}).href);

const instances = [];

const dumpAll = () => {
  for (const mod of instances) {
    if (typeof mod._mldsa_cov_dump === 'function') {
      mod._mldsa_cov_dump();
    }
  }
  instances.length = 0;
};

process.on('exit', dumpAll);

export default async function createWrapped(...args) {
  const mod = await createMldsaClient(...args);
  instances.push(mod);
  return mod;
}
EOF

# --- Step 4: Run JS suites under NODE_V8_COVERAGE + gcov wrapper -----------
echo "### Step 4: run JS suites under NODE_V8_COVERAGE (and WASM gcov wrapper when fixture exists)"
NODE_V8_COVERAGE="$V8_DIR" "$NODE" "$REPO/tests/web_pages.mjs" "$REPO" >/dev/null || {
  echo "FAIL: web_pages.mjs failed"
  exit 1
}
echo "  ran tests/web_pages.mjs"

WASM_FIXTURE="$BUILD/tests/authd_wasm_fixture"
NODE_FIXTURE="$BUILD/tests/authd_node_fixture"
if [ -x "$WASM_FIXTURE" ]; then
  NODE_V8_COVERAGE="$V8_DIR" \
    "$NODE" "$REPO/tests/wasm_interop.mjs" "$WASM_FIXTURE" "$WRAPPER_MJS" "$REPO/web/client/authd-client.mjs" >/dev/null || {
      echo "FAIL: wasm_interop.mjs failed"
      exit 1
    }
  echo "  ran tests/wasm_interop.mjs (with WASM gcov dump)"

  NODE_V8_COVERAGE="$V8_DIR" \
    "$NODE" "$REPO/tests/web_flows.mjs" "$WASM_FIXTURE" "$WRAPPER_MJS" "$REPO/web/client" >/dev/null || {
      echo "FAIL: web_flows.mjs failed"
      exit 1
    }
  echo "  ran tests/web_flows.mjs (with WASM gcov dump)"

  NODE_V8_COVERAGE="$V8_DIR" \
    "$NODE" "$REPO/tests/site_sessions.mjs" "$WASM_FIXTURE" "$WRAPPER_MJS" "$REPO" >/dev/null || {
      echo "FAIL: site_sessions.mjs failed"
      exit 1
    }
  echo "  ran tests/site_sessions.mjs (with WASM gcov dump)"
else
  echo "  NOTE: $WASM_FIXTURE not found -- skipping live-daemon JS suites (wasm_interop, web_flows, site_sessions)"
fi

if [ -x "$NODE_FIXTURE" ]; then
  NODE_V8_COVERAGE="$V8_DIR" AUTHD_FIXTURE="$NODE_FIXTURE" \
    "$NODE" --test "$REPO/examples/site-node/authd.test.mjs" >/dev/null || {
      echo "FAIL: examples/site-node/authd.test.mjs failed"
      exit 1
    }
  echo "  ran examples/site-node/authd.test.mjs"
else
  echo "  NOTE: $NODE_FIXTURE not found -- skipping examples/site-node/authd.test.mjs"
fi

# --- Step 5: Aggregate gcov .gcno/.gcda coverage (src/ and apps/authd/) ----
echo "### Step 5: Emscripten gcov .wasm C coverage report"
GCDA_COUNT="$(find "$WASM_BUILD/src" "$WASM_BUILD/apps/authd" -name '*.gcda' 2>/dev/null | wc -l | tr -d ' ')"
echo "  gcda files collected (src/ + apps/authd/): $GCDA_COUNT"
[ "$GCDA_COUNT" -gt 0 ] || { echo "FAIL: no .gcda files produced"; exit 1; }

python3 - "$COV" "$REPO" "$WASM_BUILD" "$GCOV_DIR" <<'PY' || exit 1
import glob, os, subprocess, sys

cov_bin, repo, wasm_build, gcov_dir = sys.argv[1:5]
repo_real = os.path.realpath(repo)

gcno_files = []
for sub in ("src", os.path.join("apps", "authd")):
    root = os.path.join(wasm_build, sub)
    if not os.path.isdir(root):
        continue
    for p in sorted(glob.glob(os.path.join(root, "**", "*.gcno"), recursive=True)):
        if any(tok in p for tok in ("_deps", "/tests/", "/bench/", "module_entry.c")):
            continue
        gcno_files.append(p)

if not gcno_files:
    sys.exit("FAIL: no .gcno files found under build-wasm-cov/src or build-wasm-cov/apps/authd")

def resolve_source_rel(path_str):
    if os.path.isabs(path_str):
        rp = os.path.realpath(path_str)
    else:
        rp = os.path.realpath(os.path.join(repo_real, path_str))
    if rp.startswith(repo_real + os.sep):
        return os.path.relpath(rp, repo_real).replace(os.sep, "/")
    return None

# Aggregate per repo-relative .c file (excluding headers to prevent double counting).
# Lines: line_no -> max count
# Funcs: (line_no, name) -> max count
# Branches: (line_no, idx) -> best state (taken=2, nottaken=1, notexec=0)
state_rank = {"notexec": 0, "nottaken": 1, "taken": 2}
stats = {}

for gcno in gcno_files:
    stem = gcno[:-len(".gcno")]
    obj = stem + ".o"
    gcda = stem + ".gcda"
    # Clean gcov_dir per TU so output files cannot collide across basenames.
    for old in glob.glob(os.path.join(gcov_dir, "*.gcov")):
        os.unlink(old)
    cmd = [cov_bin, "gcov", "-i", "-b", "-f", "--gcno=" + gcno]
    if os.path.exists(gcda):
        cmd.append("--gcda=" + gcda)
    cmd.append(obj if os.path.exists(obj) else os.path.basename(stem))
    res = subprocess.run(cmd, cwd=gcov_dir, capture_output=True, text=True)
    gcov_outputs = sorted(glob.glob(os.path.join(gcov_dir, "*.gcov")))
    if res.returncode != 0 or not gcov_outputs:
        sys.exit(f"FAIL: llvm-cov gcov failed for {gcno} (rc={res.returncode}): {res.stderr.strip()}")
    for gpath in gcov_outputs:
        cur_rel = None
        br_idx = {}
        with open(gpath, "r", encoding="utf-8", errors="replace") as fh:
            for raw in fh:
                line = raw.strip()
                if line.startswith("file:"):
                    rel = resolve_source_rel(line[5:])
                    if rel and rel.endswith(".c") and (rel.startswith("src/") or rel.startswith("apps/authd/")):
                        cur_rel = rel
                        stats.setdefault(cur_rel, {"lines": {}, "funcs": {}, "branches": {}})
                        br_idx = {}
                    else:
                        cur_rel = None
                elif cur_rel is None:
                    continue
                elif line.startswith("lcount:"):
                    parts = line[7:].split(",", 2)
                    lno, cnt = int(parts[0]), int(parts[1])
                    d = stats[cur_rel]["lines"]
                    if cnt > d.get(lno, -1):
                        d[lno] = cnt
                elif line.startswith("function:"):
                    parts = line[9:].split(",", 2)
                    if len(parts) == 3:
                        lno, cnt, name = int(parts[0]), int(parts[1]), parts[2]
                        key = (lno, name)
                        d = stats[cur_rel]["funcs"]
                        if cnt > d.get(key, -1):
                            d[key] = cnt
                elif line.startswith("branch:"):
                    parts = line[7:].split(",", 2)
                    lno, st = int(parts[0]), parts[1]
                    idx = br_idx.get(lno, 0)
                    br_idx[lno] = idx + 1
                    key = (lno, idx)
                    r = state_rank.get(st, 0)
                    d = stats[cur_rel]["branches"]
                    if r > d.get(key, -1):
                        d[key] = r

if not stats:
    sys.exit("FAIL: no src/ or apps/authd/ .c coverage records parsed from gcov output")

def fmt_pct(c, n):
    return f"{(100.0 * c / n) if n else 0.0:5.1f}%"

print(f"  {'file':<36} {'lines':>16} {'funcs':>10} {'br-exec':>16} {'br-taken':>16}")
area_tot = {}
for rel in sorted(stats):
    rec = stats[rel]
    lt = len(rec["lines"])
    lc = sum(1 for v in rec["lines"].values() if v > 0)
    ft = len(rec["funcs"])
    fc = sum(1 for v in rec["funcs"].values() if v > 0)
    bt = len(rec["branches"])
    be = sum(1 for v in rec["branches"].values() if v >= 1)
    bk = sum(1 for v in rec["branches"].values() if v >= 2)
    print(f"  {rel:<36} {lc:4d}/{lt:<4d} {fmt_pct(lc, lt)}  {fc:3d}/{ft:<3d}  {be:4d}/{bt:<4d} {fmt_pct(be, bt)}  {bk:4d}/{bt:<4d} {fmt_pct(bk, bt)}")
    area = "src/" if rel.startswith("src/") else "apps/authd/"
    t = area_tot.setdefault(area, [0, 0, 0, 0, 0, 0, 0])
    t[0] += lc; t[1] += lt; t[2] += fc; t[3] += ft; t[4] += be; t[5] += bk; t[6] += bt

print("  --- by area ---")
all_t = [0, 0, 0, 0, 0, 0, 0]
for area in ("src/", "apps/authd/"):
    if area not in area_tot:
        continue
    lc, lt, fc, ft, be, bk, bt = area_tot[area]
    for i in range(7):
        all_t[i] += area_tot[area][i]
    print(f"  {area:<14} lines {lc:4d}/{lt:<4d} ({fmt_pct(lc, lt).strip()})  funcs {fc:3d}/{ft:<3d} ({fmt_pct(fc, ft).strip()})  br-exec {be:4d}/{bt:<4d} ({fmt_pct(be, bt).strip()})  br-taken {bk:4d}/{bt:<4d} ({fmt_pct(bk, bt).strip()})")
lc, lt, fc, ft, be, bk, bt = all_t
print(f"  {'ALL WASM C':<14} lines {lc:4d}/{lt:<4d} ({fmt_pct(lc, lt).strip()})  funcs {fc:3d}/{ft:<3d} ({fmt_pct(fc, ft).strip()})  br-exec {be:4d}/{bt:<4d} ({fmt_pct(be, bt).strip()})  br-taken {bk:4d}/{bt:<4d} ({fmt_pct(bk, bt).strip()})")

if lc == 0:
    sys.exit("FAIL: zero covered lines in WASM C coverage (vacuous-pass guard)")
cw = stats.get("apps/authd/client_wasm.c")
if not cw or sum(1 for v in cw["lines"].values() if v > 0) == 0:
    sys.exit("FAIL: zero covered lines in apps/authd/client_wasm.c (vacuous-pass guard)")
PY

# --- Step 6: Aggregate NODE_V8_COVERAGE -------------------------------------
echo "### Step 6: Node V8 JS coverage summary (web/client/*.mjs, web/pages/*.mjs, examples/site-node/*.mjs)"
python3 - "$V8_DIR" "$REPO" <<'PY' || exit 1
import bisect, glob, heapq, json, os, re, sys
from urllib.parse import unquote, urlparse

v8_dir, repo = sys.argv[1], os.path.realpath(sys.argv[2])
prefixes = (
    ("web/client/", os.path.join(repo, "web", "client") + os.sep),
    ("web/pages/", os.path.join(repo, "web", "pages") + os.sep),
    ("examples/site-node/", os.path.join(repo, "examples", "site-node") + os.sep),
)

def norm_path(url):
    if not url:
        return None
    # Strip ?query strings (tests/web_pages.mjs appends ?load=${++loads})
    base = re.sub(r'[?#].*$', '', url)
    if base.startswith("file://"):
        p = unquote(urlparse(base).path)
    elif base.startswith("/"):
        p = base
    else:
        return None
    rp = os.path.realpath(p)
    for area, pref in prefixes:
        if rp.startswith(pref) and rp.endswith(".mjs") and not rp.endswith(".test.mjs"):
            return area, rp
    return None

def merge_intervals(intervals):
    if not intervals:
        return []
    intervals = sorted(intervals)
    out = [list(intervals[0])]
    for s, e in intervals[1:]:
        if s <= out[-1][1]:
            if e > out[-1][1]:
                out[-1][1] = e
        else:
            out.append([s, e])
    return [(s, e) for s, e in out]

def covered_elementary_intervals(all_ranges):
    """Flatten ALL ranges from one V8 script entry into elementary intervals.

    V8 emits a module-wrapper range [0, fileLen) with count=1 alongside nested
    uncalled named functions with count=0. Partitioning by every unique offset
    and picking the narrowest enclosing range (tie-breaking equal spans by max
    count) ensures count=0 overrides its wider enclosing wrapper before unioning
    across processes.
    """
    valid = [(s, e, cnt) for s, e, cnt in all_ranges if e > s]
    if not valid:
        return []
    by_start = {}
    pts = set()
    for s, e, cnt in valid:
        pts.add(s)
        pts.add(e)
        by_start.setdefault(s, []).append((e - s, -cnt, e))
    sorted_pts = sorted(pts)
    heap = []
    out = []
    for i in range(len(sorted_pts) - 1):
        p = sorted_pts[i]
        q = sorted_pts[i + 1]
        for item in by_start.get(p, ()):
            heapq.heappush(heap, item)
        while heap and heap[0][2] <= p:
            heapq.heappop(heap)
        if heap and (-heap[0][1]) > 0:
            out.append((p, q))
    return out

# Per-file: resolve nested counts inside each script entry BEFORE unioning.
files = {}
for jpath in sorted(glob.glob(os.path.join(v8_dir, "*.json"))):
    doc = json.load(open(jpath, encoding="utf-8"))
    for entry in doc.get("result", []):
        hit = norm_path(entry.get("url", ""))
        if not hit:
            continue
        area, fpath = hit
        rec = files.setdefault(fpath, {"area": area, "fn_total": set(), "fn_hit": set(), "cov_ranges": [], "br_all": set(), "br_hit": set()})
        all_ranges = []
        for fn in entry.get("functions", []):
            ranges = fn.get("ranges", [])
            if not ranges:
                continue
            outer = ranges[0]
            key = (outer["startOffset"], outer["endOffset"])
            if fn.get("functionName", "") != "":
                rec["fn_total"].add(key)
                if outer.get("count", 0) > 0:
                    rec["fn_hit"].add(key)
            for r in ranges:
                s, e, cnt = r["startOffset"], r["endOffset"], r.get("count", 0)
                if e <= s:
                    continue
                all_ranges.append((s, e, cnt))
                if fn.get("isBlockCoverage", False):
                    bkey = (key[0], key[1], s, e)
                    rec["br_all"].add(bkey)
                    if cnt > 0:
                        rec["br_hit"].add(bkey)
        rec["cov_ranges"].extend(covered_elementary_intervals(all_ranges))

if not files:
    sys.exit("FAIL: no JS coverage entries matched web/client, web/pages, or examples/site-node")

def line_stats(fpath, cov_ranges):
    src = open(fpath, "r", encoding="utf-8", errors="replace").read()
    merged = merge_intervals(cov_ranges)
    # V8 reports offsets in UTF-16 code units.
    lines = src.splitlines(keepends=True)
    off = 0
    total = 0
    covered = 0
    m_starts = [s for s, _ in merged]
    for line in lines:
        s = off
        e = off + (len(line.encode("utf-16-le")) // 2)
        off = e
        stripped = line.strip()
        if not stripped or stripped.startswith("//") or stripped.startswith("/*") or stripped.startswith("*"):
            continue
        total += 1
        # Check if any merged covered range overlaps [s, e)
        i = bisect.bisect_right(m_starts, e - 1) - 1
        if i >= 0 and merged[i][1] > s:
            covered += 1
    return covered, total

area_tot = {}
print(f"  {'file':<42} {'lines':>14} {'funcs':>12} {'blocks':>12}")
for fpath in sorted(files):
    rec = files[fpath]
    rel = os.path.relpath(fpath, repo)
    lc, lt = line_stats(fpath, rec["cov_ranges"])
    fc, ft = len(rec["fn_hit"]), len(rec["fn_total"])
    bc, bt = len(rec["br_hit"]), len(rec["br_all"])
    lp = (100.0 * lc / lt) if lt else 0.0
    print(f"  {rel:<42} {lc:4d}/{lt:<4d} {lp:5.1f}% {fc:4d}/{ft:<4d}    {bc:4d}/{bt:<4d}")
    a = rec["area"]
    t = area_tot.setdefault(a, [0, 0, 0, 0, 0, 0])
    t[0] += lc; t[1] += lt; t[2] += fc; t[3] += ft; t[4] += bc; t[5] += bt

print("  --- by area ---")
all_t = [0, 0, 0, 0, 0, 0]
for a in ("web/client/", "web/pages/", "examples/site-node/"):
    if a not in area_tot:
        continue
    lc, lt, fc, ft, bc, bt = area_tot[a]
    for i in range(6):
        all_t[i] += area_tot[a][i]
    lp = (100.0 * lc / lt) if lt else 0.0
    fp = (100.0 * fc / ft) if ft else 0.0
    bp = (100.0 * bc / bt) if bt else 0.0
    print(f"  {a:<22} lines {lc:4d}/{lt:<4d} ({lp:5.1f}%)  funcs {fc:3d}/{ft:<3d} ({fp:5.1f}%)  blocks {bc:4d}/{bt:<4d} ({bp:5.1f}%)")
lc, lt, fc, ft, bc, bt = all_t
lp = (100.0 * lc / lt) if lt else 0.0
fp = (100.0 * fc / ft) if ft else 0.0
bp = (100.0 * bc / bt) if bt else 0.0
print(f"  {'ALL JS':<22} lines {lc:4d}/{lt:<4d} ({lp:5.1f}%)  funcs {fc:3d}/{ft:<3d} ({fp:5.1f}%)  blocks {bc:4d}/{bt:<4d} ({bp:5.1f}%)")
PY

echo "NOTE: browser-only timing.mjs and IndexedDB branches in web/client/store.mjs execute in Chromium, not Node."
echo "OK: coverage_wasm.sh complete"
