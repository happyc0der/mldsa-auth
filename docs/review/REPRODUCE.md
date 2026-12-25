# Reproducing every result

Every command below was run again for V4-38 (2026-10-20), as written, in a
fresh clone at a path without spaces, on macOS 27.0.1 (arm64, Apple clang;
Homebrew LLVM for fuzzing; Homebrew gcc 16; Docker for the two scripts that
need it), and each says what it printed then. They were first run for this
packet in V4-14b. The same gates run on Linux in CI and the nightly (see the
last section), which is where a reviewer without a Mac should look first.

## Before you start

- CMake ≥ 3.20, a C11 compiler, Python 3, `curl`. Everything else — liboqs,
  libsodium, SQLite — is fetched by the build and checked against the hashes
  in `cmake/Dependencies.cmake`.
- **libsodium is built inside the build tree** (`_deps/libsodium-1.0.22-*`)
  when the tree's path has no whitespace. Its libtool cannot build under a
  path with whitespace, so such a tree builds it under `$TMPDIR` instead, or
  under `~/.cache/mldsa-auth` when `TMPDIR` is not set; never under `/tmp`
  by default (V4-229). macOS cleans its default `$TMPDIR` on its own
  schedule and takes the installed library with it, so for a tree under a
  path with whitespace configure with a durable one (no spaces, and
  writable only by you):

  ```bash
  export TMPDIR="$HOME/.cache/mldsa-tmp" && mkdir -p "$TMPDIR"
  ```

## The suite, three ways

```bash
cmake -S . -B build && cmake --build build -j8
tools/check_build_current.sh build && ctest --test-dir build
```

`OK: build is current`, then `100% tests passed out of 65` (68 with
`-DMLDSA_WASM_DIR` pointing at a wasm tree, 70 with a Chromium-family browser
found as well; V4-38's run printed two fewer of each, before V4-39 added
`backend_symbols` and V4-41 `doc_test_counts`, and one fewer before each of V4-229's
`dependency_gates`, V4-230's `gate_claims` and V4-293's `web_pages`); `ubsan_aborts` and
`fuzz_libfuzzer` report *Skipped* outside the trees they are for.

```bash
cmake -S . -B build-asan -DCMAKE_BUILD_TYPE=Debug -DENABLE_ASAN=ON && cmake --build build-asan -j8
tools/check_build_current.sh build-asan && tools/check_sanitizer_link.sh build-asan asan && ctest --test-dir build-asan
cmake -S . -B build-ubsan -DCMAKE_BUILD_TYPE=Debug -DENABLE_UBSAN=ON && cmake --build build-ubsan -j8
tools/check_build_current.sh build-ubsan && tools/check_sanitizer_link.sh build-ubsan ubsan && ctest --test-dir build-ubsan
```

Each prints `OK: … is current`, `OK: asan|ubsan instrumentation present in all
… executable(s)` -- 46 in the ASan tree, 47 in the UBSan tree, which also
builds `ubsan_canary` -- and `100% tests passed out of 65`, or 70 when
configured as this packet's trees were, with `-DMLDSA_WASM_DIR` and a browser
found (the browser section below). Since V4-14c the UBSan build aborts on
undefined behaviour (audit F94); before it, a UB report printed and the test
still passed. Since V4-24b that is a CTest, `ubsan_aborts`: a planted signed
overflow must stop the process, and `build_flags` checks that every
translation unit was told `-fno-sanitize-recover`. To see it either way:

```bash
grep -c 'runtime error' build-ubsan/Testing/Temporary/LastTest.log     # printed 1: ubsan_aborts's planted overflow, and nothing else
```

`check_build_current.sh` rebuilds the project's own objects from scratch
(never the dependencies) and fails if anything on disk differs from what that
rebuild produces, so a suite result can never come from a stale binary.

A gcc 16 Release tree (the configuration no CI job uses):

```bash
cmake -S . -B build-gcc16 -DCMAKE_C_COMPILER=gcc-16 -DCMAKE_BUILD_TYPE=Release && cmake --build build-gcc16 -j8
ctest --test-dir build-gcc16                                           # 100% tests passed out of 65
```

## The browser client

With Emscripten **6.0.9** exactly (configure refuses any other version):

```bash
emcmake cmake -S . -B build-wasm -DCMAKE_BUILD_TYPE=Release && cmake --build build-wasm -j8
ctest --test-dir build-wasm                                            # 100% tests passed out of 3
cmake -S . -B build -DMLDSA_WASM_DIR="$PWD/build-wasm" && cmake --build build -j8
ctest --test-dir build -L needs-wasm                                   # 100% tests passed out of 5
```

`wasm_module_gates` checks the module's exact export list; `test_client_core_kat`
checks that the wasm build reproduces the native known-answer golden byte for
byte; `browser_e2e` drives a real headless Chromium through enrollment, login,
the CSP and the storage rules, then scans both browser profiles on disk for
every key the browser held and for the passphrase (V4-27); `phone_timing_tool` runs `tools/phone_timing.mjs`
through a secure and a non-secure origin and checks that each timing row says
which it came from (V4-26, F119).

## Fuzzing

```bash
cmake -S . -B build-fuzz -DCMAKE_C_COMPILER=/opt/homebrew/opt/llvm/bin/clang -DMLDSA_FUZZ=ON
cmake --build build-fuzz -j8 && ctest --test-dir build-fuzz -L fuzz    # 100% tests passed out of 36
tests/fuzz/run_fuzz.sh local build-fuzz authd_config                   # 600 s; crashes=0 artifacts=0 (123,075,142 runs)
```

Every target, at 600 s each: `tests/fuzz/run_fuzz.sh local build-fuzz`. Apple
clang ships no libFuzzer runtime, hence Homebrew LLVM.

## Mutation campaigns

1048 committed mutations in 188 campaigns, each a defect the tests must catch
**by name**. One campaign, on an ASan tree -- v72's two mutations take about
twenty minutes; a larger one, such as v56's twenty, takes hours:

```bash
tools/run_mutations_v2.sh "$PWD" /tmp/mut tools/mutations/mutate_v72.py \
    tools/mutations/spec_v72.txt build-asan
```

It ends with `residue: none` and `final: all sources restored; all artifacts
identical to clean fingerprints`, and every row reads `KILLED(n named)`. A
compile failure counts only if `tools/mutations/compile_kills_allowed.txt`
lists it (one does: v24 M8). Since V4-14d every kill must be named (audit
F90): a spec line without an expected check is refused. The mutations only a
privileged Linux leg can kill are listed in `tools/mutations/linux_only_kills.txt`;
off Linux they read `SURVIVED(EXPECTED off Linux)` instead. Before editing sources,
check that every campaign still applies:

```bash
python3 tools/audit/check_mutation_anchors.py .                       # ALL ANCHORS OK (1103 anchors checked; 1048 mutations across 188 campaigns)
```

## The formal model

ProVerif 2.05, built from source (its opam package needs GTK); see
`formal/README.md`:

```bash
formal/run.sh path/to/proverif
```

It runs in the nightly job `ProVerif model + controls`. Since V4-204 it has
also been run on the machine that wrote this page, in a container holding
the same pinned ProVerif 2.05 tarball the nightly builds (2026-11-14, and
again for V4-265 on 2026-11-17 and for V4-297 on 2026-11-18). Its output: `ok the base model gives 13
results, each named below`, `ok base`, `ok reachable`, `ok leak_kem`, `ok
leak_dh`, `ok leak_c2s`, and `no longer provable (is false)` for each of
twelve controls: `ctl_sigb`, `ctl_peerid`, `ctl_kdf_nodh`, `ctl_kdf_nokem`,
`ctl_siga`, `ctl_conf`, `ctl_codeplain`, `ctl_state`, `ctl_session`, `ctl_code`,
`ctl_rot_hsid` and `ctl_rot_sigold`. (Before V4-204 the model had six
controls for seven queries and no reachability check, audit F281; before
V4-265 three controls answered "cannot be proved" and the script accepted
it, audit F406.)

## The documents, checked against the tree

```bash
bash tools/audit/check_spec_constants.sh .          # OK: every derived size appears in the specification
python3 tools/audit/check_spec_vocabularies.py .    # OK: ... log events and log fields match the daemon exactly
sh tools/audit/check_daemon_stderr.sh .             # OK: authd_main.c cannot name standard error or standard output after its includes ..., and none of the ... other sources and headers read names either
sh tools/audit/check_daemon_stderr_controls.sh .    # OK: check_daemon_stderr.sh refuses all 83 of its controls, each with the message named for it
python3 tools/audit/check_claim_map.py .            # OK: every requirement is mapped, and everything the map cites exists
```

## Scripts outside CTest

```bash
sh tests/caddy_proxy.sh      # a real Caddy in Docker, a real login through it; eleven PASS lines, "PASS: CADDY: all checks" (also a CI job since V4-22b)
sh tests/deploy_checks.sh    # systemd's own analysers on the unit (Docker); exposure 1.7, "PASS: DEPLOY: all checks"
```

## The dependency advisories

The queries behind [ADVISORIES.md](ADVISORIES.md), repeatable as written:

```bash
curl -s -X POST https://api.osv.dev/v1/query -d '{"commit":"53cad902c0e2b9104de2497c0cf2c86d1f6a2b83"}'   # liboqs 0.17.0
curl -s -X POST https://api.osv.dev/v1/query -d '{"commit":"77e1ce5d6dee871c49ef211222ba18ef0c486bda"}'   # libsodium 1.0.22
curl -s -X POST https://api.osv.dev/v1/query -d '{"commit":"b09c88c14082339b66c7b7158d609a771e64ca69"}'   # SQLite 3.53.4
curl -s -X POST https://api.osv.dev/v1/query -d '{"commit":"979a07af38c8fb1d344253f59736cbfa91bd0a66"}'   # SQLite 3.50.1: the control, returns CVE-2025-6965
curl -s "https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=liboqs"
curl -s "https://services.nvd.nist.gov/rest/json/cves/2.0?virtualMatchString=cpe:2.3:a:sqlite:sqlite:3.53.4"
gh api repos/open-quantum-safe/liboqs/security-advisories
```

On 2026-12-20 (V4-394) the three pinned commits (`liboqs 0.17.0`, `libsodium
1.0.22`, `SQLite 3.53.4`) returned `{}` on OSV and the SQLite 3.50.1 control
returned `CVE-2025-6965`. GitHub returned 12 liboqs advisories; `ADVISORIES.md`
accounts for every one (zero exposed under `OQS_MINIMAL_BUILD`). NVD returned
11 matches for `liboqs` (fixed at or before 0.17.0 or outside the minimal
build).

## On Linux, without a Mac

- **CI** (`.github/workflows/ci.yml`, every push): the suite under debug, ASan
  and UBSan on Linux and macOS, gcc, Release with the hardening check, the
  offline build (and, since V4-379, a second project built against the
  library in the same job), fuzz smoke and the secret scan, the specification checks
  (since V4-34 the mutation anchors and the stated counts too), the wasm and
  headless-browser job, `caddy proxy (Linux, Docker)`, and the runbook
  rehearsed top to bottom under systemd (V4-99; on two Ubuntus since
  V4-103). 16 jobs; run
  47035644600 on `8a94631` (V4-377): 16/16. Run 50184271714 on `32099e8`
  (V4-380), the first of V4-378 to V4-380 on a runner: 14/16, both
  rehearsals stopping at the runbook's step 21 (audit F915). Run 50189833014
  on `cb2a165` (V4-381): 14/16 again, the same two jobs at the same step;
  V4-381's fix named a user the host no longer had (audit F916, fixed in
  V4-382). Run 50323630608 on `abd0325` (V4-382): 16/16, step 21 passing
  in both rehearsals.
- **Nightly** (`.github/workflows/nightly.yml`): every committed mutation
  campaign on fresh ASan trees, 600 s on each of twelve fuzz targets, the
  ProVerif model and its controls. Run 50023853863 on `8a94631`: 196/196, all 181
  campaigns among them. Run 50326432693 on `abd0325` (V4-382), the first on
  V4-378 to V4-382: 198/198, all 183 campaigns among them (v212 and v213
  are the two new jobs).
