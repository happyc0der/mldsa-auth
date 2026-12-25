# Verification tooling

Standalone scripts, shell and Python, like `bench/run_bench.sh` and
`tests/fuzz/run_fuzz.sh`: nothing here is compiled or linked into anything.
Several are also run by a CTest, which tests them: `check_store_fault_hook.sh`
(`store_fault_hook`, `gate_claims`), `hand_control.py`
(`hand_control_selftest`), `check_backend_symbols.sh` (`backend_symbols`),
`run_mutations_v2.sh` (`mutation_runner_gate`), `rehearse_runbook.py`
(`runbook_gate`), `audit/check_spec_constants.sh` (`spec_constants_gate`),
`audit/check_hardening.sh` (`gate_claims`),
`audit/constant_time_inventory.sh` (`constant_time_sites`) and
`ci_apt_install.sh` (`ci_apt_gate`).

| Script | What it does |
|---|---|
| `run_mutations_v2.sh` | Runs a mutation campaign: applies one temporary defect at a time, forces a full rebuild, checks the defect reached the binaries, requires the named check to fail, then restores byte-exactly and re-runs the whole suite. |
| `hand_control.py` | One hand control, for a check the nightly's campaign tree cannot run (the wasm and browser tests, the tools): builds the target clean and hashes it, applies a mutation (an anchor that must match once, or a campaign's own `mutate_vNN.py`), deletes the mutated sources' objects, **the static libraries they go into**, and the executable, rebuilds, and calls a mutant whose binary equals the clean one VOID, never SURVIVED. KILLED needs a nonzero exit and the named text. It restores byte-exactly and rebuilds. V4-33's throwaway script deleted the object but not the archive, and two mutants "survived" on unmutated code (V4-34; `hand_control_selftest`). `--interpreted` (V4-64) does the same for a source nothing compiles, such as the reference site, the pages or a script: no build, the file's sha256 is the fingerprint, and the restore is checked as always |
| `rehearse_runbook.py` | Runs `deploy/RUNBOOK.md` on a disposable systemd host (V4-99): extracts every ```bash block under each numbered step and runs it **as written**, checks what each step says it prints, and applies only declared substitutions (an editor, a placeholder, a prompt), each of which must match its step's text exactly once. `--check-substitutions` runs nothing and checks that, in CI's spec job. Harness checks after a step can re-run the runbook's own blocks by marker (`@runbook:12:…`), never a copy. Refuses to run without `REHEARSAL_HOST_IS_DISPOSABLE=1`. CI's `rehearse` job, on Ubuntu 26.04 and 24.04; it found F179–F185, F188, F189 and F191 |
| `prompt_job_control.py` | Measures `authd_client --passphrase-prompt` under a real job-control shell (F203, V4-115): on a fresh pty under bash and zsh it stops and continues the prompt three ways (Ctrl-Z then `fg`; started with `&`; Ctrl-Z, `bg`, `fg`), types a passphrase, and fails if the terminal showed it or no key was written. A measurement, not a CTest: it needs interactive shells and fixed waits. The gated checks are in `tests/test_client_prompt.c` |
| `rehearsal_browser.mjs` | The rehearsal's person in a browser (V4-100, V4-106): pinned Chrome for Testing against the DEPLOYED stack (Caddy, the site as `www-data`, the daemon under systemd), enrolling, logging in over `wss`, minting recovery codes, recovering in a fresh profile, and refusing a reused code |
| `ci_apt_install.sh` | Installs distribution packages on a CI runner (V4-378, F877). `apt-get update` exits 100 when any repository the image carries fails, and one this project never reads answering 403 failed the nightly's "Install ccache" step in nine campaign jobs over five nights. This does nothing if the packages are installed; refreshes the distribution's own sources file alone where there is one, and otherwise everything, going on if that reports a failure; installs, and tries again after another refresh, three times; and fails only when the install does. Every package install in the workflows goes through it, which the CTest `ci_apt_gate` checks, together with each of those behaviours against a stand-in `apt-get`. Not for the containers the tests start: those have the distribution's sources only |
| `check_sanitizer_link.sh` | Proves a build directory is genuinely instrumented — the `ENABLE_ASAN`/`ENABLE_UBSAN` cache entry is ON *and* every project executable carries the sanitizer runtime — before any sanitizer result is reported. |
| `check_build_current.sh` | Proves a build directory's binaries were compiled from the **current** working tree — it rebuilds and requires every project object and executable to be byte-identical afterwards — before any suite result from it is reported. Since V4-13b it also reads an Emscripten tree: `.wasm` modules are its executables and are fingerprinted whole (no text section to dump, no build-id to move); a changed `client_core.c` left unbuilt is reported STALE. **It rebuilds from scratch** (every project object, archive and executable deleted first, never `_deps`): macOS's make 3.81 compares timestamps to the second, so a source restored within the second of the last link was invisible to the old no-op rebuild (F87). |
| `check_backend_symbols.sh` | Proves **one** optimized ML-DSA/ML-KEM backend is linked and no portable-C one is (Security Req 4.10, Performance Req 3) — the claim is about the binary, so it is checked in the binary. Dual-architecture: `…_AARCH64_` and `…_X86_64_` symbol families, names taken from the pinned liboqs source. Three vacuous-pass guards: no executables, no binary linking the algorithm, and no optimized family present are each a FAILURE; since V4-39 so are two optimized families, and a missing `nm` or `file`. `--expect aarch64\|x86_64\|c` names the one family every executable must link (`c` for x86_64 `generic`, which spec-v2 §3 says gives up AVX2). Prints `BACKEND_FAMILY=` for `bench.yml`'s agreement check. The CTest `backend_symbols` tests it on planted executables and runs it with `--expect` in every native tree. |
| `check_store_fault_hook.sh` | Proves the store's fault-injection hook (`MLDSA_STORE_FAULT_HOOK`) is confined to the test build: **absent** from `libmldsa_authd.a` and every shipped executable, and **present** in `test_authd_store` — the second half matters, because an absence check that no longer matches the symbol name would pass vacuously forever. A build with no artifacts is a FAILURE, not a pass. |
| `audit/check_spec_vocabularies.py` | The specification's **names**, checked against the daemon in BOTH directions: §8's error codes, §15's log events and §15's log fields. A name the daemon can emit that the spec does not define is a failure, and so is a name the spec defines that nothing emits — the second is the one no test can see, because a defined-but-unemitted name is a promise to a reader rather than a bug in the software. Exact rather than heuristic: every call site passes a string literal, and a non-literal at any of them is itself reported, so the check cannot quietly cover less than it claims. `check_spec_constants.sh` does the same job for numbers; numbers never drifted, names did (`bad-handle` was documented for eight steps and never emitted once). |
| `audit/check_daemon_stderr.sh` | Spec §16 says a daemon told to stop gives **each line it writes to standard error** a quarter of a second, which is true only of lines written through `authd_log_say()` or an event writer (F723). Since V4-353 the property is the **compiler's** to keep: `authd_main.c` says `#undef stderr` and `#pragma GCC poison stderr perror psignal syslog vsyslog` after its includes, and gcc and clang refuse every later use of those names. This script checks (1) that those two lines are in the file's code, with nothing but `#include` lines before them and no `#include`, `#pragma` or `#undef` after, and that neither it nor a header includes `cli_common.h`; (1b, V4-357) that a **second poison** follows, naming `write`, `dprintf`, `printf`, `stdout`, the `<err.h>` family, `assert`, the builtins and the rest of a list the script holds, each `#undef`'d first, so that these too are the compiler's to refuse (`--check-config`'s one line on standard output is written from `authd_cli.c`); (1c) a search of the same file for the plain spellings, as a second look; and (2) that no other C or C++ source or header under `apps/` and `src/` names standard error, or since V4-358 standard output (`stdout`, `printf`, `puts`, `putchar`), or since V4-359 calls one of `<err.h>`'s functions, glibc's `error`, `assert`, `abort` or `psiginfo`, in code, lines joined at a backslash as the compiler joins them, except the files it lists **by full path** with their reasons (the log, the command-line tools, the v2 demos). It fails if a directory cannot be listed, a file cannot be read (again since V4-357: V4-356's rewrite had lost that, F755), or one of eight named sources is not found. **It is a guard against a line added by mistake, not against someone who means to get round it**; its head says what it cannot see. **Part 2 is a search and has a search's limits**, listed at the script's head: descriptor 2 written to by number or through a copy, a `FILE*` obtained another way, a name built by a macro; and nothing covers what liboqs and the C library print on their way to `exit()` or `abort()`. Three earlier forms (V4-349, V4-350, V4-352) tried to recognise a write by reading the source; each was found a spelling it did not know (F729, F733, F740). Run by CI's `spec` job. |
| `audit/check_daemon_stderr_controls.sh` | The check above, shown red (V4-356, F748; extended in V4-357): eighty-three edits (eighty-two for root, who can read a file with no permissions), each made to a scratch copy of `apps/` and `src/`, each of which the check must refuse with the message named for that control (several share one). Among them: the poison inside a comment, a function or a `#define` above it, the second poison missing, short of a name or without its `#undef`, an `#include` or `#pragma` below it in either spelling of `#`, `cli_common.h` in quotes, in angle brackets, behind a comment and through a header, ten calls by their plain names, a name split over a backslash with and without a carriage return, `.cpp`, `.cxx`, `.inl`, `.hpp` and `.hh` files, `.cc`, `.inc` and `.hxx` files, standard output in another source by a call, by name and through a header's macro, every one of the twenty-seven calls the search holds (`warnx`, `error`, `assert`, `perror` and the rest) in another source, one control each, a symbolic link, a string continued over a line, and a file that cannot be read. A control the check passes fails this script. That the **compiler** refuses a poisoned name is not shown here: campaign v195's RV1 to RV3 are three such lines, and must not compile. Run by CI's `spec` job. |
| `mutations/list_mutants.py` | Every committed mutation as `campaign id ctest-regex files`, optionally only those that touch a file whose path contains one of the given strings. For the hand reruns a step owes: every mutant of every file it changes. It reads the campaign files the way `audit/check_mutation_anchors.py` does, without running them, so it sees all of them; the lists used from V4-343 to V4-351 came from a script that imported each campaign, and the campaigns older than V4-70 cannot be imported (they read their arguments as they load), so those lists were silently short (V4-352). Its total is the anchor check's. |
| `audit/check_mutation_anchors.py` | Every campaign's anchor still matches its target file EXACTLY once, checked statically (the mutate scripts apply on import, so they are parsed, never imported) and with coverage asserted against `spec_v*.txt`, so a table shape it cannot read is reported rather than skipped. Run it BEFORE editing a source file and again after: a step rots other steps' anchors, which has happened twice (V4-9a rotted v47 S6/S8 and v48a D4; V4-9c rotted v47 S1) and both times something downstream found it. |
| `audit/coverage.sh` | Line, region and branch coverage of `src/` and `apps/` from the whole suite, in a tree configured with `-DMLDSA_COVERAGE=ON` (it refuses any other). Prints the totals by area and the `src/` and `apps/authd/` functions under 80% region coverage, from `llvm-cov export`. A measurement, never a gate (audit F5; the first daemon figure is in `docs/v4/coverage.md`, V4-40) |
| `mutations/` | The campaigns themselves: one `mutate_<step>.py` and one `spec_<step>.txt` per step. **`tools/mutations/spec_*.txt` is the authority on the count: 1072 must-kill mutations across 191 campaigns** (v23 K1–K5+K4b, v24 M1–M8, v25 N1–N8 minus N7, v26 Q1–Q9, v27 R1–R6, v28 X1–X10, v29 Y1–Y9, v33 S1+S2b, v35 U2+U3, v46 E2–E7, v47 S1–S7 (S8 retired), v48a D1–D6+D8, v48b C1–C7, v49a T1–T5+A1–A2+X1–X2+V1–V2, v49b, v49c W1–W15 (W6 retired; there was never a W10), v49d G1–G15, v50a H1–H9, v50b J1–J13, v50c O1–O4, v51 Z1–Z5, v52 P1–P11, v53 F1–F12, v54 WA1–WA9, v55 PP1–PP12, v56 MB1–MB20, v57 HC1–HC5, v58 GA1–GA19, v59 GB1–GB10, v60 GC1–GC4, v61 SW1–SW4, v62 AO1–AO5, v63 FT1–FT2, v64 TG1–TG5, v65 RU1, v66 FW1–FW2, v67 FC1–FC2, v68 CG1–CG5, v69 SM1–SM2, v70 RK1–RK6, v71 EI1–EI5, v72 TK1–TK2, v73 RL1–RL2, v74 CK1, v75 KC1–KC5, v76 WC1–WC9, v77 SD1–SD5, v78 RP1–RP5, v79 PF1–PF7, v80 LP1–LP6, v81 SU1–SU3, v82 LC1–LC6, v83 BP1–BP6, v84 BK1, BK2, BK4, BK5, v85 RT1–RT2, v86 DG1–DG5, v87 FL1–FL6, v88 RK1–RK13, v89 OE1–OE14, v90 SC1–SC8, v91 KF1–KF4, v92 ML1–ML2, v93 MA1–MA4, v94 JC1–JC6; the list stops there, and v95 onward are in `mutations/`, one script and one spec each, with their IDs in each script's header). **IDs are a letter pair from v54 on**: v53 took F, the last free single letter, so each new campaign takes a letter pair. A pair is unique within its campaign and is always cited with it (`v104 RK1`): eighteen pairs have been used by more than one campaign (RK by v70, v88 and v104), which this row used to deny; the runner and the anchors checker treat an ID as an opaque string, so nothing else changed. Specs carry each mutation's *final* expectation string, the one that killed in its step's exit report.<br><br>**All 191 committed campaigns run nightly**: 190 architecture-independent ones on Linux against a fresh ASan tree, and v35 on macOS, because its mutations anchor inside `bench_common.c`'s `#if defined(__APPLE__)` branch and cannot even be applied on Linux — which is the point, since U2 is a defect that only ever appeared on a macOS VM. `spec_v35.txt` lists only U2/U3: U1 mutates an **x86_64-only** branch that does not compile on arm64, so it is applied by hand during `bench.yml`'s bring-up, where the agreement check kills it. **There are no exceptions left, and there is now a check instead of a habit.** `v50c` and `v51` joined in V4-11's nightly bring-up, and the same job that verifies the anchors now also asserts that every `tools/mutations/spec_*.txt` appears in a matrix and that no matrix names a campaign that does not exist. Eight campaigns — v48b, v49a–c, v49d, v50a, v50c, v51 — had each been committed with their step and then run nowhere until a bring-up was remembered; the anchors tool could never see it, because an unwired campaign's anchors match perfectly. The nightly verifies **all 1072** committed mutations.<br><br>`check_mutation_anchors.py` GATES the campaign jobs (`needs:`) rather than running beside them: a rotted anchor aborts the runner, and learning that after three hours of mutation runs costs three hours to discover what five minutes knew.<br><br>**A step's campaign is committed with the step**, and a deferral gets a stated expiry: until V3-4 these files lived only in one agent's scratch directory, which made every "re-run" claim unreproducible by anyone else, and v48b, v49a–c, v49d and v50a each waited one step for a bring-up that was named when the deferral was made. V4-10b discharged the last of them.<br><br>Six mutations are deliberately absent as documented EQUIVALENT MUTANTS, because a documented survivor cannot be a pass criterion. **v48b's C8** (the decoy/no-user-id guard before a login code is issued) survives because a decoy pin has no secret key, so no sig_A over it can ever verify and the guarded state is unreachable through the daemon's own interface; the guard stays in the code. **v48a's D7** (`conn_io_push` no longer honours the sticky `failed` flag) survives because the offending frame header is still at offset 0 and is re-read and re-refused by `note_header()` either way. **N7** (keys committed before `consume_success`) survived in V2-5 and V2-10: `fail_ctx()` wipes the keys on every post-commit failure path, so no public-API test can distinguish the reordering. **v51's absent refusal** (the daemon REFUSES to start when RLIMIT_MEMLOCK is low) is not a mutation because it is not the behaviour and deliberately so: Linux's usual 8 MiB default is already short at the default 256 slots, so refusing would turn a widespread misconfiguration into an outage — a mutation asserting the opposite would be a mutation against the design, not against a defect. **v51's absent getrlimit failure** (a failed `getrlimit` treated as OK rather than UNKNOWN) is unreachable on Linux and macOS alike, so it would survive everywhere and teach that a survivor is normal. **v50b's absent PROXY guard** (widening `note_header`'s condition to name the PROXY stage) survives because the preamble is consumed strictly inside `WS_STAGE_UPGRADE`, which the existing condition already excludes — the two versions are indistinguishable, and the argument is written next to the guard. |

Together they implement the three standing process rules recorded in
[`docs/decisions.md`](../docs/decisions.md) under **Process hardening after
V2-4**: a mutation that fails to compile is killed automatically; a sanitizer
build is not trusted until its instrumentation is proven linked; and a suite
result is not trusted until the build is proven current.

**Since V4-14a the first rule has an exception it did not have:** a compile
kill counts only when `mutations/compile_kills_allowed.txt` names the mutation
and says why the compiler IS the check (today one: v24 M8, a `_Static_assert`).
Every other compile kill is scored `KILLED(compile)-NOT-ALLOWED(BAD)` and fails
the run. Eleven mutations had been deleting a use rather than changing a value,
so `-Werror` refused them and no test was ever asked; two of them turned out to
be caught by no test at all (audit finding F79). Write a mutation so it changes
a value and keeps every use.

**Since V4-53 the runner reads a second list beside the campaigns,**
`mutations/linux_only_kills.txt`. It names the mutations only `authd_e2e`'s
privileged Linux leg can kill, each with the reason. Off Linux a listed
mutation that survives is scored `SURVIVED(EXPECTED off Linux)`, so a local
campaign can end clean; on Linux the list changes nothing, and the nightly
must kill every one. `audit/check_mutation_anchors.py` refuses an entry in
either list that names no mutation.

**Since V4-14d every kill must be named** (audit finding F90). A spec line is
`ID|ctest-regex|expectations`, where each `;`-separated expectation is text
that must appear on a `FAIL: ` line. An empty list, which used to mean "must
fail somehow", is refused before anything is built, and
`audit/check_mutation_anchors.py` refuses one in CI. The one other form is
`ASAN in <function>`, for a defect only a sanitizer can see: it needs an
AddressSanitizer ERROR report with a stack frame in that function (today v24
M6 and v26 Q2).

```sh
tools/run_mutations_v2.sh <repo> <scratch-dir> <mutate.py> <spec-file> [build-dir]
tools/check_sanitizer_link.sh <build-dir> asan|ubsan
tools/check_build_current.sh <build-dir>
```

The currency check is meant to run in the **same invocation** as the suite
whose result will be quoted, so the two are paired in the transcript:

```sh
tools/check_build_current.sh build-asan && ctest --test-dir build-asan --output-on-failure
```

On a stale tree it rebuilds, fails, and the `&&` stops the suite from running
at all — so a stale number cannot be produced. `ctest` never compiles, which
is how V2-9 came to report 15/15 from binaries built before its last edit.

## Platforms

All three run on **macOS and Linux**. Each script detects the platform with
`uname` and names the mechanism it used in its own output, so a transcript
records *what was compared*, not just the verdict:

| | macOS | Linux |
|---|---|---|
| hashing | `shasum -a 256` | `sha256sum` |
| executable code | `otool -X -t` | `objdump -d --section=.text` (or `llvm-objdump`) |
| executable discovery | `file` → Mach-O | `file` → ELF (`executable` or `pie executable`) |
| ASan linkage | `otool -L` / `nm -u` | `ldd` / `nm` |

The shim is duplicated in each script rather than sourced from a common file:
`tools/` is deliberately not an installable unit, and a shared file would make
it one.

Two guards exist because V3-1's mutations found them missing. A tree must have
**both** objects and executables — requiring merely "not both zero" let broken
executable discovery pass while silently comparing objects alone. And the text
tool is probed on a real binary before any comparison is trusted, because a
dump that silently produces nothing makes every executable compare equal.

The per-step mutation scripts and spec files these take as arguments are
written for one step's defects and are committed with that step, under
`mutations/`; the runner itself is step-agnostic, which is why it lives
here.
