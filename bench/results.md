# Benchmark results (Step 8)

Measured 2026-09-12. Reproduce with [README.md](README.md); the raw logs and
CSVs are regenerated into `build-bench/bench-results/` and are not committed.

## Headline

| | |
|---|---|
| **Full mutual handshake, in process** | **0.372 ms median** (min 0.299 ms, p99 1.064 ms) |
| **Spec §5.1 target** | < 15 ms on a modern x86_64 core |
| **Result** | **PASS with ~40× margin** — on arm64; see *Platform caveat* |
| Same handshake over TCP loopback + framing | 0.494 ms median (transport adds ~0.122 ms) |
| Record layer, 64 KiB payloads | 722 MiB/s sealing, 721 MiB/s opening |
| Record layer, 64 B payloads | 4.19 M records/s sealed (239 ns each) |

**Platform caveat.** The spec's target names "a modern x86_64 core". No
x86_64 hardware was available; everything here was measured on an Apple M4
Pro (arm64). This is therefore a real measurement on a different
architecture, **not a literal verification of Req 5.1**. The margin is large
enough (40×) that the conclusion is unlikely to depend on the architecture,
but that is an expectation, not a measurement. The spec is deliberately left
unchanged.

## Environment

| | |
|---|---|
| Machine | Apple M4 Pro, 10 performance + 4 efficiency cores |
| OS | Darwin 25.5.0 arm64 |
| Compiler | Apple clang 21.0.0 (clang-2100.1.1.101) |
| Build | `-DCMAKE_BUILD_TYPE=Release` → `-O3 -DNDEBUG -Wall -Wextra -Werror -fstack-protector-strong` |
| liboqs | 0.16.0, ML-DSA-65 **NEON-optimized (aarch64)**, selected at **run time** (`OQS_DIST_BUILD=ON`) — *changed in V2-2, see the note at the end* |
| libsodium | 1.0.22 |
| Scheduling | `QOS_CLASS_USER_INTERACTIVE` granted (performance cores) |
| Clock | `CLOCK_MONOTONIC_RAW`, measured resolution **41.0 ns** |
| Socket buffers (loopback row) | 262144 B granted per direction (required ≥ 13844 B) |

The executing ML-DSA backend is not inferred from the build configuration:
the harness calls the same `OQS_CPU_has_extension(OQS_CPU_EXT_ARM_NEON)`
predicate that liboqs itself branches on, so the recorded backend is the one
that ran.

## Method

Three repetitions of each suite; every figure below is the **median of the
three run medians**. Run-to-run spread was ≤ 4% for most rows, ≤ 8% for
ML-DSA rows, and is called out where it is larger.

- Operations faster than the clock are timed in batches of *k* iterations
  (`sample / k`), with *k* calibrated to ~20 µs per batch. Rows marked
  `k = 1` are timed one call at a time.
- Stateful operations (each handshake phase, `session_open`) rebuild their
  state in a prepare step **outside** the timed region.
- One warmup batch is discarded before sampling.
- Median is the headline; min is the least noise-contaminated estimate of
  true cost; p99 exposes scheduling noise and genuine algorithmic variance.

## Handshake breakdown

The profiling breakdown the exit criterion asks for, produced whether or not
the target is met.

| Phase | Median | Min | p99 | k |
|---|---|---|---|---|
| initiator: create ClientHello | 14.62 µs | 13.29 µs | 37.96 µs | 1 |
| responder: accept ClientHello | ~42 ns † | — | 166 ns | 1 |
| responder: create ServerHello (**sign**) | 94.58 µs | 65.50 µs | 259.54 µs | 1 |
| initiator: verify ServerHello (**verify**) | 72.79 µs | 67.58 µs | 274.54 µs | 1 |
| initiator: create ClientAuth (**sign**) | 64.83 µs | 38.62 µs | 247.21 µs | 1 |
| responder: verify ClientAuth (**verify**) | 68.83 µs | 62.33 µs | 425.29 µs | 1 |
| initiator: finish (X25519 + KDF) | 38.25 µs | 32.71 µs | 299.04 µs | 1 |
| responder: finish | 3.50 µs | 2.21 µs | 19.67 µs | 1 |
| **sum of phases** | **357.5 µs** | | | |
| **end-to-end, in process** | **371.9 µs** | 299.1 µs | 1.064 ms | 1 |

† At 42 ns this row sits at the clock's 41 ns resolution — it is a bounds
check plus a copy, with no cryptography — so read it as "below what this
harness can resolve", not as a precise figure.

**Cross-check:** the phases account for 96.1% of the end-to-end median; the
14.5 µs gap is per-sample bookkeeping outside the individual phase calls.
A large discrepancy here would mean the harness was measuring something
other than it claims.

**Where the time goes.** Two signatures (159 µs) and two verifications
(142 µs) are 81% of the handshake. X25519 accounts for most of the rest:
~14.6 µs for the initiator's ephemeral keypair and ~38 µs in `finish`
(shared secret plus both key derivations). Parsing, encoding and transcript
hashing together are under 2%. **This is a signature-bound protocol**: any
future latency work belongs in ML-DSA, not in the glue.

| Transport | Median | Min | p99 |
|---|---|---|---|
| end-to-end, in process | 371.9 µs | 299.1 µs | 1.064 ms |
| end-to-end, TCP loopback + framing | 493.8 µs | 373.2 µs | 9.319 ms |

Framing plus loopback syscalls add ~122 µs (33%). The p99 of 9.3 ms reflects
scheduler wakeups on a single-process, alternating request/response
connection, not protocol work. `loopback connect + accept` was measured at
107.6 µs median but with 330% run-to-run spread — socket setup is too noisy
here to report as a stable number.

## Per-primitive costs

| Operation | Median | Min | p99 | k |
|---|---|---|---|---|
| `mldsa_keypair_generate` | 41.42 µs | 38.75 µs | 106.38 µs | 1 |
| `mldsa_sign` (32 B message) | 64.54 µs | 37.83 µs | 235.38 µs | 1 |
| `mldsa_verify` (32 B message) | 32.17 µs | 30.62 µs | 37.75 µs | 1 |
| `kex_keypair_generate` (X25519) | 15.54 µs | 14.50 µs | 39.67 µs | 1 |
| `kex_shared_secret` (X25519) | 18.10 µs | 17.19 µs | 73.52 µs | 2 |
| `kex_build_kdf_info` | 4.9 ns | 4.7 ns | 6.3 ns | 4054 |
| `kex_derive_session_key` (HKDF) | 1.07 µs | 1.02 µs | 1.34 µs | 19 |
| `transcript_hash_server_auth` | 494.0 ns | 475.6 ns | 612.8 ns | 40 |
| `transcript_hash_client_auth` | 6.42 µs | 6.17 µs | 7.73 µs | 4 |
| `transcript_handshake_id` | 6.43 µs | 6.19 µs | 8.07 µs | 4 |
| `encode_client_hello` | 4.4 ns | 4.2 ns | 15.2 ns | 2601 |
| `decode_client_hello` | 5.6 ns | 5.2 ns | 13.7 ns | 73 |
| `encode_server_hello` | 33.7 ns | 31.3 ns | 113.3 ns | 575 |
| `decode_server_hello` | 69.6 ns | 66.8 ns | 106.1 ns | 295 |
| `encode_client_auth` | 29.9 ns | 28.9 ns | 44.9 ns | 672 |
| `decode_client_auth` | 60.4 ns | 58.2 ns | 87.2 ns | 332 |
| `demo_keys_load_identity` (MLDSASK2) | 130.58 µs | 100.42 µs | 308.75 µs | 1 |

**`mldsa_sign` is the widest distribution in the system**: median 64.5 µs,
min 37.8 µs, mean 78.3 µs, p99 235.4 µs. That is ML-DSA's rejection
sampling, not measurement noise — signing retries until the candidate
signature passes its norm checks, so the iteration count varies per call.
Latency budgets should use the mean or a high percentile, not the median.
Verification has no such loop and is correspondingly tight (30.6–37.8 µs).

`transcript_hash_client_auth` and `transcript_handshake_id` cost ~6.4 µs
against 494 ns for `transcript_hash_server_auth` because they hash the full
ServerHello including its 3309-byte signature, rather than the unsigned
prefix.

`demo_keys_load_identity` at 130.6 µs is dominated by the loader's
sign/verify self-test (~97 µs); the Step 7.1 integrity digest hashes ~6 KB
and is a small part of it. It runs once at startup in the demo apps.

## Record layer throughput

Plaintext bytes per second; each record carries 25 bytes of overhead
(9-byte header + 16-byte tag).

| Payload | Operation | Median | Throughput | Records/s |
|---|---|---|---|---|
| 64 B | `session_seal` | 238.8 ns | 255.5 MiB/s | 4.19 M |
| 64 B | `session_open` | 238.3 ns | 256.1 MiB/s | 4.20 M |
| 64 B | seal + open | 477.7 ns | 127.8 MiB/s † | 2.09 M |
| 1 KiB | `session_seal` | 1.49 µs | 655.2 MiB/s | 671 k |
| 1 KiB | `session_open` | 1.50 µs | 650.5 MiB/s | 667 k |
| 1 KiB | seal + open | 3.01 µs | 324.2 MiB/s † | 332 k |
| 64 KiB | `session_seal` | 86.62 µs | 721.5 MiB/s | 11.5 k |
| 64 KiB | `session_open` | 86.71 µs | 720.8 MiB/s | 11.5 k |
| 64 KiB | seal + open | 172.92 µs | 361.4 MiB/s † | 5.8 k |

† The round-trip rows count each plaintext byte once while doing both
operations, so they are "one message delivered", not a halved throughput.

**Record-layer overhead is negligible.** At 64 KiB, `session_seal` (86.62 µs)
is within 0.2% of raw `aead_encrypt` (86.50 µs). At 64 B the protocol adds
29 ns over raw AEAD (239 ns vs 210 ns) for associated-data construction,
sequence handling and limit checks. Small records are dominated by
per-record cost: 64 B payloads move 255 MiB/s against 722 MiB/s at 64 KiB.

## Build-time vs run-time backend selection (spec Req 3)

Req 3 asks for the optimized backend to be "selected at build time — no
runtime branching in hot paths". The default build has `OQS_DIST_BUILD=ON`:
both the reference and aarch64 backends are compiled in and each
`sign`/`verify` call takes a CPU-feature branch. A comparison build
(`OQS_DIST_BUILD=OFF`, `OQS_OPT_TARGET=native`) fixes the choice at compile
time.

| Operation | Runtime dispatch (default) | Build-time selection | Delta |
|---|---|---|---|
| `mldsa_sign` | 64.54 µs | 62.62 µs | −3.0% |
| `mldsa_verify` | 32.17 µs | 31.25 µs | −2.9% |
| `mldsa_keypair_generate` | 41.42 µs | 40.58 µs | −2.0% |
| handshake, in process | 371.9 µs | 369.8 µs | −0.6% |

**The deviation costs nothing measurable.** The differences are 0.6–3.0%,
smaller than the 7–8% run-to-run spread of the ML-DSA rows themselves, so
they are not distinguishable from noise in this data. Both builds run the
same NEON backend; the branch is one CPU-feature test per call against tens
of microseconds of lattice arithmetic.

Changing the default is therefore **not justified on performance grounds**,
and it would cost portability: a `native`, non-dist build produces binaries
tied to the build machine's CPU. The Req 3 deviation is documented in
`docs/decisions.md`; revisiting it is a separate, narrow decision.

## Build type

The project's default build type is `Debug`, and liboqs inherits it.

| Operation | Debug | Release | Ratio |
|---|---|---|---|
| `mldsa_keypair_generate` | 225.3 µs | 41.4 µs | 5.4× |
| `mldsa_sign` | 375.9 µs | 64.5 µs | 5.8× |
| `mldsa_verify` | 191.5 µs | 32.2 µs | 5.9× |
| handshake, in process | 1.481 ms | 0.372 ms | 4.0× |

A Debug handshake still meets the 15 ms target, but every Debug figure
describes an unoptimized ML-DSA. libsodium is unaffected (it is an
ExternalProject built with its own Autotools defaults), so a Debug run
misleadingly pairs slow signatures with normal-speed AEAD. **Benchmark only
Release builds.**

## What these numbers do not establish

- **Not correctness.** Speed says nothing about whether the protocol is
  right; that is what `tests/` and `tests/fuzz/` are for.
- **Not a network result.** The loopback figure includes framing and
  syscalls, and excludes latency, loss, MTU and congestion.
- **Not multi-machine.** One machine, one OS, one compiler, no contention,
  no thermal pressure beyond a minute-long run.
- **Not the spec's stated platform.** arm64 measured against an
  x86_64-worded target.

---

## Re-measured after V2-2 (2026-09-12)

V2-2 turned off liboqs's runtime backend dispatch (`OQS_DIST_BUILD=OFF`,
`OQS_OPT_TARGET=auto`) and enabled ML-KEM-768. The environment block now
reads *"NEON-optimized (aarch64), selected at build time (OQS_DIST_BUILD=OFF:
no per-call branch)"*. Three repetitions on the reconfigured `build-bench`:

| | V2-2 | Step 8 (runtime dispatch) | Step 8 (comparison build) |
|---|---|---|---|
| Handshake, in process | **0.364 ms** | 0.372 ms | 0.370 ms |
| `session_seal`, 64 KiB | 727 MiB/s | 722 MiB/s | — |
| `session_open`, 64 KiB | 727 MiB/s | 721 MiB/s | — |
| `mldsa_sign` | 63.4 µs | 64.5 µs | 62.6 µs |
| `mldsa_verify` | 31.5 µs | 32.2 µs | 31.3 µs |

As Step 8's comparison predicted, removing the per-call CPU-feature branch
is **not a measurable speed-up**: the differences are inside the 7–8%
run-to-run spread of the ML-DSA rows. The change was made for Security
Req 4.10 conformance, not performance.

These numbers still describe **v1 protocol code**; ML-KEM-768 is compiled in
but not yet called by any code path. The full v1→v2 comparison, including
the hybrid handshake and padding, is [measured below](#v2-re-measured-v2-7).

## ML-KEM-768 primitives (V2-3)

Measured on the V2-2 configuration (3 repetitions, medians of run medians).
The environment block now carries an `ml-kem backend` line alongside
`ml-dsa backend`; both read "NEON-optimized (aarch64), selected at build
time".

| Operation | Median | Min | p99 |
|---|---|---|---|
| `mlkem_keypair_generate` | 14.62 µs | 12.54 µs | 35.96 µs |
| `mlkem_encaps` | 8.96 µs | 8.64 µs | 12.26 µs |
| `mlkem_decaps` | 10.42 µs | 10.12 µs | 14.48 µs |

For scale, on the same run: `mldsa_sign` 63.0 µs, `mldsa_verify`
30.9 µs, X25519 keypair 14.8 µs, X25519 shared secret
17.6 µs. **All three ML-KEM operations together cost 34.0 µs** —
about a sixth of one ML-DSA signature, and roughly what one X25519 keypair
plus one shared secret costs. Every ML-KEM row is also far tighter than
`mldsa_sign`, which has no rejection-sampling loop to vary.

**No protocol path calls these yet at the time of this measurement.** The
handshake became hybrid in V2-5; the measured v1 → v2 comparison is
[below](#v2-re-measured-v2-7). On these figures the
hybrid handshake should gain roughly 34 µs (one keypair + one encaps
+ one decaps, split across the two peers), which would put it near 0.40 ms
against the 15 ms target — an arithmetic expectation, not a measurement.


## v2, re-measured (V2-7)

Measured 2026-09-13 on the V2-2 configuration, three repetitions:
`bench/run_bench.sh build-bench 3`. **Every figure in this section is the
median of the three run medians**, computed from
`build-bench/bench-results/run-{1,2,3}.csv` of that run; the per-run tables
are the matching `run-N.txt`. Those files are regenerated, not committed —
the provenance is recorded here so a number can be traced to the run that
produced it.

Environment block from `run-1.txt`, verbatim in the parts that changed:

```
  ml-dsa backend             NEON-optimized (aarch64), selected at build time (OQS_DIST_BUILD=OFF: no per-call branch)
  ml-kem backend             NEON-optimized (aarch64), selected at build time (OQS_DIST_BUILD=OFF: no per-call branch)
  record overhead            25 B per record (9 B header + 16 B tag + a 2 B length prefix inside the padded inner)
  pad buckets measured       1 (no padding) and 256 (the default)
  clock                      CLOCK_MONOTONIC_RAW, measured resolution 41.0 ns
```

### Headline

| | |
|---|---|
| **Full hybrid mutual handshake, in process** | **0.450 ms median** (min 0.366 ms, p99 0.794 ms) |
| **Spec-v2 §5.1 target** | < 15 ms on a modern x86_64 core |
| **Result** | **PASS with ~33× margin** — on arm64; the *Platform caveat* above still applies |
| Same handshake over TCP loopback + framing | 0.598 ms median (transport adds ~0.149 ms) |
| Record layer, 64 KiB, bucket 256 | 736 MiB/s sealing, 723 MiB/s opening |
| Record layer, 64 B, bucket 1 → 256 | 301 ns → 480 ns to seal; the cost of padding |

### v1 → v2

**The v1 column is not a fresh measurement and must not be read as one.**
v1's key schedule, wire format and handshake were deleted from `main` by
V2-4 and V2-5, so v1 cannot be re-run from this tree. Those numbers are the
**recorded V2-2 figures** (section *Re-measured after V2-2*) — same machine,
same liboqs configuration, same method, measured 2026-09-12. The v2 column
is this run.

| | v1 (V2-2, recorded) | v2 (this run) | Change |
|---|---|---|---|
| Handshake, in process | 0.364 ms | **0.450 ms** | +0.086 ms (+24%) |
| `ClientHello` on the wire | 146 B | **1 330 B** | +1 184 B (ML-KEM ek) |
| `ServerHello` on the wire | 3 457 B | **4 545 B** | +1 088 B (ML-KEM ct) |
| Empty record (default bucket) | 25 B | **281 B** | padding |
| `session_seal`, 64 KiB | 727 MiB/s | 736 MiB/s (bucket 256) | within noise |
| `session_open`, 64 KiB | 727 MiB/s | 723 MiB/s (bucket 256) | within noise |
| `mldsa_sign` | 63.4 µs | 62.8 µs | within noise |
| `mldsa_verify` | 31.5 µs | 31.1 µs | within noise |

**The handshake's +86 µs is the ML-KEM work, and it accounts for itself.**
V2-3 measured the three primitives in isolation; this run agrees:
`mlkem_keypair_generate` 14.2 µs, `mlkem_encaps` 8.7 µs, `mlkem_decaps`
10.3 µs — 33.2 µs of KEM work, split across the two peers. The rest is the
larger messages: `ClientHello` grew 9×, so both transcript hashes and both
signatures cover ~2.3 kB more than before. Nothing regressed in the
symmetric layer; ML-DSA and the record layer are unchanged within noise.

### Handshake phases (v2)

| Phase | Median | Min | p99 |
|---|---|---|---|
| initiator: create ClientHello (X25519 + **ML-KEM keygen**) | 26.33 µs | 24.21 µs | 50.17 µs |
| responder: accept ClientHello | 125 ns | 83 ns | 209 ns |
| responder: create ServerHello (**encaps** + sign) | 120.75 µs | 90.50 µs | 293.21 µs |
| initiator: verify ServerHello (verify + X25519 probe) | 84.58 µs | 79.46 µs | 107.12 µs |
| initiator: create ClientAuth (sign) | 64.04 µs | 38.46 µs | 218.42 µs |
| responder: verify ClientAuth (verify + X25519 + **hybrid KDF**) | 72.46 µs | 64.79 µs | 105.58 µs |
| initiator: finish (X25519 + **decaps** + hybrid KDF) | 57.50 µs | 49.08 µs | 83.58 µs |
| responder: finish | 3.17 µs | 1.92 µs | 20.83 µs |

The two signatures (185 µs) and two verifications (157 µs) still dominate;
the KEM adds about 33 µs across all four phases that touch it.

### What padding costs

Both buckets, same payloads, same sessions — this is the whole point of
measuring bucket 1 alongside the default.

| Payload | Operation | bucket 1 | bucket 256 | Cost of padding |
|---|---|---|---|---|
| 64 B | `session_seal` | 301.0 ns | 480.2 ns | +179 ns |
| 64 B | `session_open` | 308.6 ns | 813.8 ns | +505 ns |
| 64 B | seal + open | 605.4 ns | 1.29 µs | **+2.1×** |
| 1 KiB | seal + open | 3.13 µs | 4.04 µs | +29% |
| 64 KiB | seal + open | 173.92 µs | 175.96 µs | within noise |

**Padding is not free on small messages, and it is free on large ones.** A
64-byte message at the default bucket moves 256 bytes of inner instead of
66 — four times the AEAD work — and `session_open` pays more than
`session_seal` because it also scans the padding for nonzero bytes and
wipes the tail. At 64 KiB the content already fills the inner, so there is
nothing to pad and the two columns agree within run-to-run spread.

This is the trade the bucket exists to let an integrator make: 500 ns per
small record against an observer learning message length to within 256
bytes instead of exactly. `pad_bucket` is a per-session choice
(`--pad-bucket` on both demo binaries); 1 disables padding entirely.

### Reading these numbers

Everything the Step 8 section says about method, distribution and what
benchmarks do not establish still applies. Two v2-specific cautions:

- The handshake's run-to-run spread widened: the three repetition medians
  were 0.450, 0.464 and 0.442 ms (±2.5%), against ±1% for v1. ML-KEM
  keygen has its own rejection sampling, on top of ML-DSA's.
- `session_open` at bucket 256 has the largest padding penalty of any row
  here, and it is the one an application feels per received message. If
  small records dominate your traffic, measure bucket 1 before assuming
  the default.

## x86_64 (V3-5) — GitHub-hosted runners, which are shared VMs

The first numbers this project has ever produced on x86_64. **Read the
heading literally**: these come from `ubuntu-latest` runners, which are
4-vCPU slices of much larger Azure hosts (`virtualization  DMI vendor
Microsoft Corporation` in every block below). They are an **upper bound on
latency and a lower bound on throughput** — not bare-metal figures, and not
comparable with the M4 Pro tables above except in the loose sense recorded
here. They are produced by `.github/workflows/bench.yml`, on demand only.

**There is no "the x86_64 number", so none is given.** The fleet handed out
five different CPUs during this step alone (EPYC 7763, EPYC 9V74, Xeon
Platinum 8370C, Xeon 8573C and Xeon 6973P-C), and the two measured below
differ by 24% on the same build. Every row names its chip and its run.

### Full hybrid handshake, in process

| CPU (4 vCPU slice) | 5 repetition medians | median | vs M4 Pro 0.450 ms | vs §5.1's 15 ms |
|---|---|---|---|---|
| Xeon Platinum 8370C @ 2.80 GHz | 0.775 / 0.785 / 0.804 / 0.778 / 0.783 ms | **0.783 ms** | 1.74× slower | 19× under |
| EPYC 7763 64-Core | 1.024 / 1.019 / 1.022 / 1.034 / 1.021 ms | **1.022 ms** | 2.27× slower | 14.7× under |

Run-to-run spread within a model is ±0.7–2.0% — *narrower* than the ±2.5%
the M4 Pro shows for the same measurement, because ML-DSA's rejection
sampling dominates the variance and the VM adds less than that. A second
EPYC 7763 run (a different machine, days-equivalent apart) gave 1.015 ms,
0.7% from the first: the shared-VM penalty here is systematic, not noisy.

### Per-primitive, same runs

| Operation | Xeon 8370C | EPYC 7763 | M4 Pro |
|---|---|---|---|
| `mldsa_keypair_generate` | 54.56 µs | 91.66 µs | 40.58 µs |
| `mldsa_sign` (32 B) | 83.90 µs | 104.59 µs | 62.62 µs |
| `mldsa_verify` (32 B) | 35.37 µs | 50.07 µs | 31.25 µs |
| `mlkem_keypair_generate` | 28.42 µs | 46.51 µs | 14.2 µs |
| `mlkem_encaps` | 11.82 µs | 14.54 µs | 8.7 µs |
| `mlkem_decaps` | 15.16 µs | 18.00 µs | 10.3 µs |

`mldsa_sign`'s p99 is 3–4× its median on both chips (411 µs on the EPYC
against a 104 µs median) — rejection sampling, the same shape seen on arm64,
not a VM artefact.

### Record layer, EPYC 7763, bucket 1

| Payload | seal | open | throughput |
|---|---|---|---|
| 64 B | 538.6 ns | 528.2 ns | 113.3 / 115.6 MiB/s |
| 1 KiB | 1.22 µs | 1.21 µs | 802 / 810 MiB/s |
| 64 KiB | 70.33 µs | 49.68 µs | 889 / 1258 MiB/s |

End-to-end over TCP loopback with framing: 1.075 ms, i.e. transport adds
0.055 ms on top of the 1.020 ms in-process handshake.

### What these establish, and what they do not

They establish that **the AVX2 backends are the ones running** — proven in
the binary, not inferred: `tools/check_backend_symbols.sh` finds the
`PQCP_*_X86_64_*` families and zero portable-C symbols in all 15
executables, and `bench.yml` then requires the binary's own environment
block to name the same family before any number is recorded. Until V3-5 that
half of Security Req 4.10 had never been checked on the architecture it was
written for.

They establish that the protocol is **far inside §5.1's 15 ms target on
x86_64 as well** — by 15–19×, with enough margin that no plausible
bare-metal-versus-VM correction changes the conclusion.

They do **not** establish what this protocol does on x86_64 hardware you
control. A dedicated machine would be faster than both rows above, by an
unknown amount; nothing here measures that, and nothing here should be
quoted as if it did.

### The v1 §5.1 deviation stays open

v1's spec asked for **< 15 ms on a modern x86_64 core** and was only ever
measured on arm64 — recorded twice above. These numbers do not close it:
they measure **v2**, and v1's code was deleted from `main` in V2-4/V2-5, so
closing it would mean benchmarking a tag this repository no longer
implements. It remains an open, recorded deviation against a frozen spec.
spec-v2 §5.1 has no such gap — it names its measurement platform, and V2-7
measured it there.

## Daemon capacity (V4-12)

Measured 2026-09-21 on `build-bench-v412`, Release, `bench/bench_authd`. These
are single-run medians from one invocation, not the median of three runs the
sections above use — stated so a number is not mistaken for more than it is.
The environment block, verbatim in the parts that matter:

```
  os                         Darwin 25.5.0 arm64
  cpu                        Apple M4 Pro (10 performance + 4 efficiency cores)
  compiler                   clang 21.0.0 (clang-2100.1.1.101)
  build type                 Release
  clock                      CLOCK_MONOTONIC_RAW, measured resolution 41.0 ns
  conn slot                  6256 B (authd_conn_t)
  poll slot                  25480 B (authd_slot_t)
  pending store              18472 B inline, 147456 B external at 2048
```

### One full scan that misses

`find_slot` is a deliberate constant-time full scan with no early exit, so the
cost is linear in capacity and independent of what the store holds.

| capacity | median | min | p99 |
|---|---|---|---|
| 256 | 3.08 µs | 2.29 µs | 3.92 µs |
| 512 | 5.54 µs | 4.62 µs | 6.42 µs |
| 1024 | 9.50 µs | 9.17 µs | 10.42 µs |
| **2048** | **20.00 µs** | 18.38 µs | 22.42 µs |

V4-2's S2 measured 19.90 µs at 2048 in a container on the same architecture;
20.00 µs here is the same number. **What S2 got wrong was not the scan.**

### A whole handshake, by ledger capacity

Both rows are held at `capacity − 1` so the placement loop inside `insert()`
is a full walk in both. They vary **capacity**, not occupancy: `find_slot`
iterates `i < s->capacity` whatever the store holds, so an occupancy
comparison measures cache effects rather than the ledger. The first draft of
this suite made that mistake.

| ledger capacity | median handshake | ledger's share |
|---|---|---|
| 8 | 437.00 µs | — (baseline) |
| 1024 | 499.08 µs | **62.1 µs** |
| 2048 | 573.75 µs | **136.8 µs** (23.8 %) |

**The five-walk model understates.** A successful responder handshake performs
five full walks — sweep, `find_slot` and the placement loop in `insert()`, then
one `find_slot` each in `get_digest()` and `consume_success()` — which predicts
`5 × 20.00 = 100 µs` at capacity 2048. Measured: 137 µs. The difference is
cache: in a hot loop the 147 KB ledger stays resident, but in a real handshake
ML-DSA signing and verification sit between the walks and evict it, so every
walk is cold.

So the figure §17 used to cite has been wrong in three ways, each found by
looking rather than by reasoning: **79.6 µs** (S2, four walks, hot cache),
**~99.5 µs** (five walks, hot cache), **137 µs** (measured). Recorded as F77;
the capacity limit stays 2048 by decision, with the cost stated rather than
the budget quietly re-fitted — see spec §20 erratum 30.

### Secure allocations per handshake (audit finding F8)

**12 allocations, 12 frees.** Counted with the same counting allocator
`test_session_alloc` uses, reused rather than copied so it cannot drift from
the real one. The bench requires `allocs > 0` before trusting the balance —
`0 == 0` is also what an unwired counter reports — and fails outright if the
two ever differ, so a leak is a gate rather than a note. The register's
estimate was "~10".

### x86_64, measured (bench.yml run 35812305959)

`decisions.md` has said since V4-2 that the x86_64 figure must be measured
rather than ported. Dispatched on `main` at `3728c78`, three repetitions;
**every figure below is the median of the three run medians** from
`bench-results/run-{1,2,3}.txt` in that run's artifact. A GitHub-hosted runner
is a shared VM, so these are an upper bound on latency, not a bare-metal
figure. The environment block, verbatim in the parts that matter:

```
  os                         Linux 6.17.0-1022-azure x86_64
  cpu                        AMD EPYC 9V74 80-Core Processor (4 logical cores online)
  virtualization             DMI vendor Microsoft Corporation
  compiler                   clang 18.1.3 (1ubuntu1)
  ml-dsa backend             AVX2-optimized (x86_64), selected at build time (OQS_DIST_BUILD=OFF: no per-call branch)
  conn slot                  6256 B (authd_conn_t)
  slot total                 31736 B
```

| | arm64 (M4 Pro) | x86_64 (EPYC 9V74) |
|---|---|---|
| one scan, capacity 256 | 3.08 µs | 5.02 µs |
| one scan, capacity 1024 | 9.50 µs | 19.94 µs |
| one scan, capacity 2048 | 20.00 µs | **39.80 µs** |
| handshake, capacity 8 | 437.00 µs | 784.94 µs |
| handshake, capacity 1024 | 499.08 µs | 908.95 µs |
| handshake, capacity 2048 | 573.75 µs | 1.030 ms |
| **ledger's share at 1024** | 62.1 µs (12.4 %) | **123.3 µs (13.6 %)** |
| **ledger's share at 2048** | 136.8 µs (23.8 %) | **248.7 µs (24.0 %)** |
| secure allocations | 12 / 12 | 12 / 12 |

(The arm64 column is a single run, not a median of three; see above.)

**The absolute cost doubles; the fraction does not move.** At capacity 2048
the ledger is 24 % of a handshake on both machines, because the scan and the
ML-DSA work around it slow down together. That is the reading worth keeping,
and it answers a question erratum 30 left open: on x86_64 **even capacity 1024
exceeds V4-2's 100 µs budget** (123 µs). An absolute microsecond budget was
never going to survive the move to the deployment platform. The ledger's
share of the handshake does, which is the form §17 now states it in.

### What these numbers do not establish

They are two machines, not a population, and the x86_64 one is a **shared
VM** — its spread (p99 1.29 ms against a 1.03 ms median at capacity 2048) is
at least partly neighbours, not ledger.

The arm64 figures are also a **quiet laptop**, not a loaded VPS. The handshake medians carry
a wide spread (p99 838 µs against a 574 µs median at capacity 2048), which is
scheduling noise, not ledger cost — the ledger's share is a difference of
medians and is the stable part.

And the **sustained rate is not measured at all**: it is `capacity ÷ TTL` by
construction, because a completed handshake leaves a tombstone only expiry
reclaims (audit F1). At 2048 with the default 10 s timeout that is 205/s, up
from 25.6/s at the old 256-entry ceiling. Timing it would report an arithmetic
identity as an observation.

## The browser client in real browsers, a phone included (V4-25)

Spec §14's figures for the WebAssembly client came from Node and headless
Chromium only. Erratum 40 named the tool that would measure a phone, and
V4-13d's attempt drew no phone in three hours. These are the first figures
from real devices, run on 2026-10-19 between 20:06 and 20:14 UTC.

### Environment

- **Server side:** the development Mac (Apple M4 Pro, 14 cores, 24 GiB,
  macOS 27.0.1) running `tools/phone_timing.mjs` under Node 24.21.0. The test
  daemon (`tests/authd_wasm_fixture`) and the reference site come from a
  native tree built at main `d37470e`: `build-p`, default build type,
  fingerprint `d7e8a710c9ac77a9`, 52/52 tests including `browser_e2e`. The
  module comes from a Release Emscripten 6.0.9 tree: `build-wasm-p`,
  fingerprint `2c39f8ab7908049c`, 3/3. It is 288,109 + 13,169 = 301,278
  bytes, the size §14 states.
- **The phone:** a Xiaomi 12 Pro, named by Tailscale's device list, because
  Chromium browsers report a frozen "Android 10; K" to every site. Chrome 155
  and Edge 155.
- **The networks:** home Wi-Fi to the Mac's LAN address, and mobile data
  through Tailscale to the Mac's tailnet address. Tailscale showed the
  phone's path as direct from 25.241.208.153, a different public network from
  the Mac's 172.56.34.86, so the mobile runs did not pass through the home
  network.
- **The Mac's own browsers:** Edge 155 and Safari 27.0.1. Chrome is not
  installed.

### Method

`web/pages/timing.mjs` times two things with `performance.now()`:
- **seal:** `client.newIdentity()`, which is ML-DSA-65 keygen, then
  Argon2id(3, 64 MiB), then sealing.
- **login,** five times: `client.login()`, which is Argon2id to open the key,
  then the hybrid handshake over the WebSocket to the daemon. Each login's
  code is then spent at the site, so each was a real login.

There is one run per browser per network. The figures are what the page
reported, to the 0.1 ms it reports.

### Results

| Device, browser | Network | Seal (ms) | Logins, in order (ms) | Median login (ms) | Cores reported |
|---|---|---|---|---|---|
| Mac, Edge 155 | Wi-Fi | 109.2 | 109.9, 106.1, 104.5, 106.9, 104.2 | 106.1 | 14 |
| Mac, Safari 27.0.1 | Wi-Fi | 2,303 | 2,320, 2,332, 2,290, 2,300, 2,443 | 2,320 | 8 |
| Xiaomi 12 Pro, Edge 155 | home Wi-Fi | 392.6 | 519.6, 318.1, 697.3, 518.1, 407.2 | 518.1 | 8 |
| Xiaomi 12 Pro, Chrome 155 | home Wi-Fi | 327.5 | 537.1, 301.3, 395.9, 316.5, 719.0 | 395.9 | 8 |
| Xiaomi 12 Pro, Chrome 155 | mobile data, Tailscale | 340.2 | 570.2, 511.7, 632.9, 622.8, 587.6 | 587.6 | 8 |
| Xiaomi 12 Pro, Edge 155 | mobile data, Tailscale | 255.2 | 638.1, 638.9, 629.8, 645.0, 633.4 | 638.1 | 8 |

Safari's figures are whole milliseconds, because Safari coarsens
`performance.now()`. Safari reported 8 cores on a 14-core Mac.

### Reading these numbers

- **The phone keeps Argon2id far inside V4-2's 2,000 ms budget.** Argon2id
  dominates a new identity, and the whole new identity took 255–393 ms. That
  is 2.3–3.6× the Mac's Edge figure, and at least 5× inside the budget.
- **The network changes the login, not the computation.** A new identity,
  which uses no network, cost the same on mobile data (255–340 ms) as on
  Wi-Fi (328–393 ms). Logins over mobile data had medians of 588–638 ms,
  against 396–518 ms on Wi-Fi, and a much narrower spread. So the difference
  is the round trips through the carrier and Tailscale.
- **Safari is about 21× slower than Edge on the same Mac:** a new identity in
  2,303 ms against 109.2 ms, and a median login of 2,320 ms against 106.1 ms.
  - The ratio is the same for every timing, so it is in how the engine runs
    the module.
  - The new identity reaches or passes the Argon2id budget.
  - Lockdown Mode, which turns WebKit's JIT off, does not appear to be on: its
    global setting is unset.
  - The cause is unknown: audit **F119**. *(V4-26 found it: the origin, not
    the engine's speed. See the next section.)*

### What these numbers do not establish

- **The 50 ms criterion for a login's cryptography.** The page times the
  whole login, Argon2id and network included; V4-2 measured the cryptography
  alone at 0.556 ms in Node.
- **A population.** It is one phone model, with one run per browser per
  network, and neither its thermal state nor its battery saver was
  controlled.
- **An iPhone.** No iPhone was measured. Every iPhone browser is WebKit, the
  engine that was 21× slower on the Mac.
- **Device memory.** `navigator.deviceMemory` is only exposed to secure
  (https) pages, and the tool serves plain http by design, so memory is
  unknown for every row.

## Safari and the page's origin (V4-26)

V4-25's Safari row was about 21× Edge's on the same Mac, with the cause
unknown (F119). V4-26 found it: **Safari 27.0.1 runs a page from a
non-secure origin without its JIT**, for JavaScript and wasm alike.
`tools/phone_timing.mjs` serves plain http on an address a phone can reach,
which is such an origin. On a secure origin the same Safari runs the client
at Edge's speed.

The measurements below were run on 2026-10-20, from 04:14 to 04:26 UTC for
the probes and at 04:50 UTC for the tool.

### Environment

- **The Mac** is the same as in V4-25: Apple M4 Pro, macOS 27.0.1, Safari
  27.0.1 and Edge 155. Lockdown Mode's global key is unset.
- **The trees:**
  - `build-p` (native) and `build-wasm-p` (Release, Emscripten 6.0.9). The
    module is byte-identical to the one V4-25 measured: sha256
    `eb52f8f0d352d278…`.
  - The tool runs used the V4-26 branch: the page, site route and tool
    changes, with no C change.

### Method

- **Probes, throwaway.** Three probe pages were compiled with `emcc -O3` and
  the module's own link flags (`-sSTACK_SIZE=8MB -sALLOW_MEMORY_GROWTH=1
  -sMODULARIZE -sEXPORT_ES6 -sFILESYSTEM=0 -sDYNAMIC_EXECUTION=0`), against
  `build-wasm-p`'s libsodium and liboqs:
  - integer loops, BLAKE2b and Argon2id;
  - SHAKE256, ML-DSA-65, ML-KEM-768 and X25519;
  - the shipped `mldsa_client.wasm` with the shipped
    `web/client/authd-client.mjs`.

  A fourth page timed a pure-JavaScript loop next to a wasm loop and
  Argon2id.
- **How they were run.** Each page timed every operation with
  `performance.now()`, 3–5 times, and POSTed the times, with
  `isSecureContext`, to a collector. Safari and Edge opened it with
  `open -a … URL`.
- **Where the files are.** The sources and every raw row are kept outside
  the repository, in `jit-probe-2026-10-20/` beside it, as V4-25's rows were.
- **The tool, after V4-26.** `tools/phone_timing.mjs --auto` was run on
  `--host 127.0.0.1` and on `--host 192.168.12.123`, opened in Safari and
  then Edge. Each row now records `secure` and `jsLoopMs`.

Safari's times are whole milliseconds; it coarsens `performance.now()`. Rows
of 1–2 ms are therefore too coarse for a ratio.

### The split is the secure context (medians, ms)

| Browser | Origin | `isSecureContext` | JS loop, 10⁸ steps | wasm loop, 10⁸ steps | Argon2id 3/64 MiB |
|---|---|---|---|---|---|
| Safari | `127.0.0.1` | yes | 180 | 135 | 81 |
| Safari | `localhost` | yes | 183 | 135 | 80 |
| Safari | `probe.localhost` | yes | 180 | 136 | 86 |
| Safari | `localtest.me` (public DNS → 127.0.0.1) | **no** | 3,622 | 1,110 | 2,159 |
| Safari | `192.168.12.123` (Wi-Fi LAN) | **no** | 3,660 | 1,123 | 2,200 |
| Safari | `keshavs-macbook-pro.local` (mDNS) | **no** | 3,714 | 1,167 | 2,194 |
| Safari | `100.68.182.21` (Tailscale) | **no** | 3,656 | 1,145 | 2,195 |
| Edge | `127.0.0.1` | yes | 143.2 | 140.2 | 76.6 |
| Edge | `192.168.12.123` | no | 137.3 | 137.9 | 80.1 |

`localtest.me` is served from 127.0.0.1 and is still slow. So the network
path does not decide it; the origin's security does.

### Where the time goes in Safari, by component (medians, ms)

| Operation | Node 24 | Safari, `127.0.0.1` | Safari, LAN | LAN ÷ loopback |
|---|---|---|---|---|
| wasm integer loop, 10⁸ steps | 144.1 | 150 | 1,242 | 8.3× |
| wasm 64-bit loop, 5×10⁷ steps | 81.2 | 68 | 632 | 9.3× |
| BLAKE2b, 16 MiB | 13.4 | 63 | 278 | 4.4× |
| Argon2id 1/8 MiB | 3.3 | 3 | 87 | 29× |
| Argon2id 3/64 MiB | 98.6 | 77 | 2,238 | 29× |
| SHAKE256, 10 × 1 MiB | 12.6 | 21 | 311 | 15× |
| ML-DSA-65 sign, ×20 | 5.0 | 5 | 134 | 27× |
| ML-DSA-65 keygen, ×20 | 1.9 | 2 | 33 | — |
| ML-DSA-65 verify, ×20 | 1.2 | 1 | 34 | — |
| ML-KEM-768 keygen / encaps / decaps, ×20 | 1.4 / 0.9 / 0.5 | 1 / 1 / 1 | 11 / 14 / 16 | — |
| X25519, ×20 | 0.8 | 1 | 23 | — |

The shipped module and JS client, timed directly (median of 3):

| Where | new identity | login's first step (Argon2id open + ClientHello) |
|---|---|---|
| Node 24 | 83.2 | 83.9 |
| Safari, `127.0.0.1` | 81 | 81 |
| Safari, `127.0.0.1`, the site's CSP | 81 | 81 |
| Safari, LAN | 2,133 | 2,143 |
| Safari, LAN, the site's CSP | 2,271 | 2,253 |

### The tool itself, after V4-26

| Browser | `--host` | secure | JS loop, 10⁷ (ms) | Seal (ms) | Logins, in order (ms) | Median login (ms) |
|---|---|---|---|---|---|---|
| Safari 27.0.1 | 127.0.0.1 | yes | 62 | 94 | 100, 90, 85, 85, 86 | 86 |
| Edge 155 | 127.0.0.1 | yes | 13.3 | 88.4 | 86.0, 91.9, 84.6, 87.9, 85.4 | 86.0 |
| Safari 27.0.1 | 192.168.12.123 | **no** | 361 | 2,138 | 2,168, 2,187, 2,179, 2,191, 2,191 | 2,187 |
| Edge 155 | 192.168.12.123 | no | 13.6 | 84.4 | 91.4, 87.8, 85.9, 84.8, 84.2 | 85.9 |

Edge on `127.0.0.1` reported 16 GiB of device memory. Every non-secure row
reports none, because browsers expose `navigator.deviceMemory` only to
secure pages.

### Reading these numbers

- **Nothing in the client is slow in Safari.** On a secure origin, every
  component runs within a few percent of Node or faster, except BLAKE2b
  (4.7× Node's time) and SHAKE256 (1.7×). The whole client runs at Edge's speed: a new identity in
  94 ms against 88.4 ms, and a median login of 86 ms against 86.0 ms.
- **On a non-secure origin, everything is slow, plain JavaScript included.**
  - Integer loops are 8–9× slower.
  - Argon2id, SHAKE256 and ML-DSA signing are 15–29× slower, and BLAKE2b
    4.4×.
  - A pure-JavaScript loop is 20× slower (3,622 ms against 180 ms), and the
    page's own JS loop takes 361 ms against 62 ms.

  That is the shape of an engine running without its optimizing JIT, not of
  one slow primitive. The CSP changes nothing.
- **Edge shows no such effect.**
- **A deployment is a secure context.** Spec §7.1 puts the site behind a
  TLS proxy, so its pages are HTTPS.
- **V4-25's Safari row measured the origin, not the client.** The row
  stands as a measurement of that origin.

### What these numbers do not establish

- **Safari on a non-local HTTPS origin.** That is what a deployment is, and
  it was not measured: it needs a certificate the Mac trusts for a non-local
  name. These rows show only that the split follows `isSecureContext`, and
  such an origin is a secure context.
- **Why Safari does this.** No WebKit or Apple document describing it was
  found. Whether it is Safari 27's default or something about this Mac's
  configuration is open: this is one Mac and one Safari. Which tier still
  runs (an interpreter or a baseline compiler) cannot be seen from a page.
- **An iPhone.** Every iPhone browser is WebKit, and none was measured.
- **The phone's own origin effect.** V4-25's phone rows were taken on
  non-secure origins in Chromium. Edge on the Mac shows Chromium unaffected,
  but Chrome on Android was not timed on a secure origin.

## The decoy flow's timing (V4-65)

§7.3 promises that a ClientHello naming an unknown, revoked, superseded or
disabled handle gets the same treatment as one naming a real device: the
daemon pins a decoy key and answers with a signed ServerHello, so a prober
cannot tell which handles are enrolled. Tests check the outcomes (CLAIMS D6).
This is the first measurement of the time (audit F17). It found a difference:
**F135**.

### Method

`bench_decoy` drives the test harness's daemon in-process, over loopback TCP.
Three handles of the same length (34 bytes) are used: one enrolled, one never
seen, and one enrolled and then revoked. The daemon answers ClientHellos for
them in an order drawn at random, 4,000 a class by default and more with
`MLDSA_DECOY_SAMPLES`. A sample is the time from sending the ClientHello to
holding the whole ServerHello, and every ServerHello is verified. Two details
make the samples mean something:

- **The daemon's loop runs with a zero poll timeout while waiting.** The
  harness's usual 5 ms tick made the first draft's samples 12.5 ms of sleep,
  in 5 ms steps.
- **Each client closes with `SO_LINGER` 0.** Otherwise 8,000 connections a
  run exhausted the ephemeral ports when runs followed each other.

The harness clock moves 11 s before each sample, so every handshake meets an
empty pending ledger. A second section times the store's step alone,
in-process: `store_lookup_active`, plus the decoy key's copy on a miss.

The test is dudect's: Welch's t between two classes, on all samples and with
the slow tail cut at the 99th, 90th, 75th and 50th pooled percentiles.
|t| > 4.5 is dudect's threshold for evidence of a difference.

Apple M4 Pro, macOS 27.0.1, Apple clang 21, Release (`build-bench-p`,
fingerprint `eae0f634d9f0fcb1`).

### Results

**At the default 4,000 a class, ten runs:**

| | real vs unknown | revoked vs unknown |
|---|---|---|
| max \|t\|, largest of ten | 2.27 | 2.79 |
| max \|t\|, median of ten | 1.71 | 1.50 |
| medians, µs | real 164.8–167.5, unknown 164.9–167.5, revoked 164.8–167.8 | |

No run shows a difference.

**At 100,000 a class:**

| Run | Medians, real / unknown / revoked | real vs unknown, max \|t\| | revoked vs unknown, max \|t\| |
|---|---|---|---|
| Two-class draft | 166.8 / 166.4 / — µs | **5.40** | — |
| Three-class draft | 166.2 / 165.6 / 165.7 µs | **6.05** | 0.59 |
| Final | 166.0 / 165.4 / 165.4 µs | **4.92** | 2.79 |

In all three runs the enrolled handle is the slower one, at every cut where
the difference is large (the final run's cuts give t = +3.18, +4.73, +3.92,
+4.62 and +4.92). The medians are 0.4 to 0.6 µs apart. Revoked and unknown
handles show no difference.

**The store's step alone, in-process,** in all eleven final runs:

| | real | unknown | revoked |
|---|---|---|---|
| median, default runs | 4.38–4.88 µs | 4.08–4.54 µs | 4.08–4.54 µs |
| median, the 100,000 run | 4.79 µs | 4.50 µs | 4.50 µs |

Real vs unknown gives |t| 56 to 318 in every run. Revoked vs unknown never
exceeds 1.77. A hit costs about 0.3 µs more than a miss, because it runs the
three-table join and copies the key and the user id, while a miss ends at the
first index probe. That accounts for most of the end-to-end difference.

**Sensitivity.** The same default measurement, with a busy-wait added to the
daemon's decoy branch only, which unknown and revoked handles both take. Two
hand-control runs: the two-class draft's, and the final bench's.

| Added delay | real vs unknown, max \|t\| (draft / final) | Medians, real / unknown (final) |
|---|---|---|
| 20 µs | 39.63 / 36.37 | 172.6 / 190.8 µs |
| 5 µs | 12.75 / 9.54 | 172.5 / 176.6 µs |
| 2 µs | 5.72 / 3.53 | 172.2 / 174.5 µs |
| 1 µs | 2.29 / 1.46 | 169.8 / 170.1 µs |

So 4,000 a class shows 5 µs reliably, 2 µs sometimes, and not 1 µs. F135's
half microsecond needs about 100,000 a class.

### What these numbers do not establish

- **No difference below about 0.5 µs** is ruled out, even at 100,000 a
  class.
- **Loopback on one machine.** A remote prober sees network jitter, which
  makes a difference of this size much harder to detect, not easier. What
  F135 would give one, and at what cost, is in its audit row.
- **One path.** Req 4.9 covers every secret-dependent site; this measures
  only §7.3's flow. F17 stays open.

### With the time floor (V4-67)

V4-67 puts the pin's lookup under a 50 µs floor (spec §7.3, erratum 53):
`authd_conn_resolve_pin` does not return until 50 µs after the lookup
began. `bench_decoy` gained a third section that times that step in-process
and counts the resolutions whose lookup alone overran the floor. Same
machine and method; `build-bench-p` at fingerprint `cf0643399241a0f7`.

**End to end, ClientHello → ServerHello:**

| Run | Medians, real / unknown / revoked | real vs unknown, max \|t\| | revoked vs unknown, max \|t\| |
|---|---|---|---|
| default 1 (4,000 a class) | 219.6 / 220.1 / 219.7 µs | 0.94 | 1.56 |
| default 2 | 214.2 / 214.0 / 214.7 µs | 1.14 | 2.30 |
| default 3 | 223.5 / 221.1 / 222.3 µs | 2.45 | 2.45 |
| 100,000 a class, 1 | 217.8 / 218.0 / 218.2 µs | **2.13** | 1.15 |
| 100,000 a class, 2 | 218.4 / 218.5 / 218.6 µs | **1.80** | 0.91 |

Without the floor, the same 100,000-a-class measurement gave 5.40, 6.05 and
4.92. With it, the enrolled handle is no longer the slower one, and no run
shows a difference. Every handshake is about 50 µs later (166 → 218 µs
median).

**The floored step alone, in-process:**

| Run | Medians, all three classes | Lookups over the floor (real / unknown / revoked) | real vs unknown, max \|t\| |
|---|---|---|---|
| 100,000 a class, 1 | 49.96 µs | 16 / 6 / 7 | 3.67 |
| 100,000 a class, 2 | 49.96 µs | 13 / 8 / 7 | **8.83** |

The second run's 8.83 is real, and it is about one nanosecond. The bench's
clock ticks every 41 ns, and nearly every sample is 49.96 or 50.00 µs. The
enrolled class lands on the upper tick slightly more often: at the 50% cut,
53.1% of its samples against 56.6% of the unknown class's in run 2, and 1.5
points apart in run 1. That is a mean shift of about 1 ns. The cause is
where the wait loop exits: it reads the clock until it passes 50 µs, so its
overshoot depends on where the lookup ended in the loop's read cycle, and
the two lookups end at different points. End to end this does not show at
100,000 a class. On the measured noise, showing a 1 ns difference would
take on the order of 10^10 handshakes.

**Overruns** are lookups that alone took longer than 50 µs, which the floor
cannot hide. There were 29 enrolled, 14 unknown and 14 revoked in 200,000
resolutions a class, about 1 in 10,000. That the enrolled count is about
twice the others in both runs is suggestive at these counts, not
established: an exact binomial test of 29 against 14 gives p = 0.03,
two-sided.

**What these numbers do not establish:**
- No difference below about 1 µs end to end is ruled out by a 100,000 run.
  The in-process section shows one of about 1 ns.
- One machine. A slower host's lookups are slower. The floor holds while
  they stay under 50 µs; a Debug ASan build's lookup on this machine is
  14–15 µs.
- A lookup slower than the floor is not hidden: a cold page, a contended
  store.

### The floor on a shared server VM (V4-210, 2026-11-15)

The first run of `bench_decoy` by the bench workflow (V4-208 put it on the
runner's list): run 43695441981, one repetition, Release, on a GitHub-hosted
`ubuntu-26.04` VM, an Intel Xeon 6975P-C with 4 logical cores, clock
resolution 19 ns, 4,000 samples a class. The floor is 10 µs (V4-85).

| Section | real | unknown | revoked | real vs unknown, max \|t\| | revoked vs unknown |
|---|---|---|---|---|---|
| ClientHello → ServerHello, end to end | 223.2 µs | 220.1 µs | 220.9 µs | 3.06 | 1.53 |
| The lookup alone, no floor | 7.40 µs | 6.90 µs | 6.89 µs | **271.01** | 0.89 |
| The lookup under its floor | 10.09 µs | 10.09 µs | 10.09 µs | 1.67 | 1.38 |

Lookups that alone took longer than the floor: 48, 38 and 42 of 4,000,
about 1 in 100. The unfloored lookup's pooled 99th percentile was 12.0 µs.

What this says, and does not:

- **The floor does its work at the median.** Unfloored, the enrolled
  handle's lookup is half a microsecond slower and unmistakable (|t| 271).
  Floored, the three classes have the same median and no difference shows.
- **Its margin is thin on this hardware.** The floor's value was chosen as
  twice the lookup's 99th percentile on the bench machine, about 5 µs. On
  this VM the median is 7 µs and the 99th percentile 12 µs: above the
  floor. About one lookup in a hundred is not hidden, against about one in
  ten thousand in the 50 µs measurements above.
- **End to end nothing shows at 4,000 a class, and every cut leans the
  same way.** |t| is 3.06, below 4.5, with all five cuts positive for the
  enrolled handle. That is one run on a shared machine. The 100,000-a-class
  runs that settled this question for the bench machine have not been made
  here.
- One repetition, one VM type, neighbours unknown.

## Hardware and network matrix (V4-71, 2026-11-07)

The owner asked how the protocol performs across hardware and network
conditions. Everything below was measured on the tree at `c168f96`; V4-69
and V4-70 change only the daemon's event loop, which none of these
benchmarks exercise.

### CPU tiers: the full mutual handshake, in process

Median of three run medians (`bench_handshake`, Release).

| Machine and build | ML-DSA / ML-KEM backend | Full handshake | Create ServerHello (sign) | Verify ClientAuth |
|---|---|---|---|---|
| Apple M4 Pro, performance cores (macOS 27, Apple clang) | NEON | **0.43 ms** | 115 µs | 69 µs |
| Intel i9-12900HX, WSL2 (Linux 6.18 under Hyper-V, gcc 11.4) | AVX2 | **0.58 ms** | 137 µs | 94 µs |
| AMD EPYC 7763, GitHub-hosted shared VM (`ubuntu-26.04`, clang; Bench run 42426169611, 5 runs) | AVX2 | **0.95 ms** | 229 µs | 162 µs |
| Intel i9-12900HX, WSL2, `-DMLDSA_OQS_OPT_TARGET=generic` | portable C | **1.18 ms** | 334 µs | 158 µs |
| Apple M4 Pro under `taskpolicy -b` (efficiency cores, throttled) | NEON | **2.85 ms** | 700 µs | 487 µs |

- **The spec's < 15 ms on an x86_64 core holds on real x86_64 hardware**,
  about 26× under it with AVX2 and 13× with the portable C backend. This
  is v4's code; F15 concerns v1's, which no longer exists, so F15 stays as
  it is.
- The M4 Pro row is slower than this file's 0.372 ms headline: the load
  average was about 5 while it ran. The rows are comparable with each
  other only roughly.
- Under `taskpolicy -b` the environment block still reports
  `USER_INTERACTIVE`: the block shows the QoS class the process holds, not
  the background policy that confines and throttles it. The 6.7× slowdown
  is the policy's. This row approximates a slow, low-power core, not any
  particular device.
- WSL2 has no cpufreq interface (the block says so), so the i9's frequency
  was not under the measurement's control. The record layer on the i9:
  64 KiB sealed in 29.9 µs (about 2.1 GiB/s); 64 B in 0.31 µs.

### The browser client (WebAssembly)

`tools/phone_timing.mjs --host 127.0.0.1 --auto`, headless Chrome for
Testing 155 on the M4 Pro (a secure context), three runs of five logins
each: login medians **85.1, 83.3, 82.6 ms**; sealing the key at enrollment
**92.6–95.3 ms**. Most of a login is unlocking the key: Argon2id at the
browser's parameters costs about 67 ms per attempt (V4-69's side-channel
review), and the handshake is the rest. V4-25 has phones and other
browsers.

### Network conditions

**How.** `bench/net_matrix.sh` (committed in V4-77; this table was taken by
hand-run scripts it replaces, with the same profiles). On the i9 (WSL2),
inside an unprivileged user and network namespace (`unshare -rn`), a real
kernel `netem` qdisc on the namespace's loopback. Nothing outside the namespace was changed. Netem applies to each
direction, so RTT is twice the delay, which `ping` confirmed for every
profile. Jitter reorders packets. Each profile got a fresh demo
`auth_server`, because the demo ledger admits 16 handshakes per 30 s
(F1). A first run that reused one server had 97 of 240 logins refused
`resource-error` for exactly that reason, not for the network. Then 15
logins: `auth_client connect`, timed from process start (about 3 ms of
process start and key loading) through TCP connect, the handshake, one
authenticated echo and GOODBYE. The last column is `bench_handshake`'s
handshake on an already-open TCP connection, from a separate run of the
same profiles.

| Link | netem, each direction | RTT (ping) | Logins ok | Login median | p90 | max | Handshake on an open connection, median |
|---|---|---|---|---|---|---|---|
| none | — | 0.1 ms | 15/15 | 3.0 ms | 3.2 ms | 4.0 ms | 0.6 ms |
| LAN | delay 0.25ms | 0.8 ms | 15/15 | 5.6 ms | 6.0 ms | 6.3 ms | 1.5 ms |
| broadband | delay 10ms 1ms | 20.2 ms | 15/15 | 106.6 ms | 107.7 ms | 108.7 ms | 31.2 ms |
| continental | delay 40ms 4ms | 81.8 ms | 15/15 | 404.9 ms | 410.7 ms | 413.6 ms | 119.8 ms |
| intercontinental | delay 75ms 5ms | 149.2 ms | 15/15 | 753.9 ms | 762.9 ms | 771.4 ms | 226.9 ms |
| 4G | delay 25ms 8ms, loss 0.5%, 20 Mbit/s | 53.3 ms | 15/15 | 271.4 ms | 286.1 ms | 296.3 ms | 85.5 ms |
| 3G | delay 100ms 20ms, loss 1%, 1 Mbit/s | 187.3 ms | 15/15 | 1120.1 ms | 1739.9 ms | 4898.9 ms | 383.4 ms |
| 2G/EDGE | delay 150ms 30ms, loss 2%, 200 kbit/s | 312.1 ms | 15/15 | 2004.9 ms | 2041.9 ms | 3076.7 ms | 835.2 ms |
| GEO satellite | delay 300ms 10ms, loss 0.5%, 5 Mbit/s | 602.6 ms | 15/15 | 3036.0 ms | 3061.0 ms | 4483.3 ms | 924.7 ms |
| lossy Wi-Fi | delay 10ms, loss 5% | 20.3 ms | 15/15 | 106.4 ms | 608.1 ms | 1117.1 ms | 31.5 ms |
| very lossy | delay 10ms, loss 10% | 20.2 ms | 15/15 | 332.6 ms | 1034.9 ms | 3604.7 ms | 31.4 ms |
| hostile | delay 25ms, loss 20% | 50.2 ms | 15/15 | 1340.6 ms | 2979.5 ms | 5070.6 ms | 492.9 ms |

**Reading it.**
- **The cost is round trips, not computation.** The handshake on an open
  connection is about 1.5 RTT on every pure-latency link (31.2/20.2,
  119.8/81.8, 226.9/149.2, 924.7/602.6). The demo client's whole run is
  about 5 RTT: TCP's connect, the handshake, its echo and its GOODBYE.
  Computation is under 1 ms of any of these.
- **Bandwidth shows only at 200 kbit/s.** The three messages are at most
  9,203 bytes (ClientHello 1,330, ServerHello 4,545, ClientAuth 3,328; the
  demo's ServerHello was 4,484), about 0.37 s of serialisation
  at 2G rates, so there the handshake takes 2.7 RTT instead of 1.5.
- **Loss shows in the tail, not the median,** until it is heavy: TCP's
  retransmission timeouts (about 1 s at first) are the p90 and max. Every
  login completed, even at 20% loss, inside the demo's 10 s handshake
  timeout. In the separate `bench_handshake` run at 20% loss, its
  loopback connect/accept row failed its own deadline, which is
  connection setup under heavy loss and not the protocol.
- **Not measured here:** a deployment adds TLS 1.3 (1 RTT) and the
  WebSocket upgrade (1 RTT) in front of the daemon (spec §7.1). A browser
  login adds the key's unlock (above), and the daemon's real path adds
  the store (V4-12). The demo server is single-connection.

## Constant-time timing probes (V4-402, audit F17)

Measured 2026-12-25 via `build-p/bench/bench_ct_timing` (text and `--csv`
runs), wired into `bench_smoke` and `bench/run_bench.sh`.

- **Environment:** Apple M4 Pro (10 performance + 4 efficiency cores),
  Darwin 27.0.0 arm64, clang 21.0.0 (`-O3 -DNDEBUG -Wall -Wextra -Werror
  -fstack-protector-strong`), liboqs 0.17.0 (NEON aarch64 backend,
  `OQS_DIST_BUILD=OFF`), libsodium 1.0.22, `USER_INTERACTIVE` QoS,
  `CLOCK_MONOTONIC_RAW` (41.0 ns resolution).
- **Method:** Dudect 5-cut Welch's t-test across 100%, 99%, 90%, 75%, and
  50% pooled percentile cuts (threshold `|t| > 4.5`), `n=4000` per class
  (`mldsa_sign_fips204` capped at `n=2000` per class). `kex_shared_secret_x25519`
  compares `sk0_vs_sk1` on one hot guarded page each (an earlier prototype
  cycled 256 guarded pages for one class, creating a DTLB artifact of
  `|t|=5.913`).

| Probe | Pair | Batch | `n`/class | `max \|t\|` (text) | `max \|t\|` (csv) | Verdict |
|---|---|---|---|---|---|---|
| `sodium_memcmp_32` | `byte0_vs_byte31` | 64 | 4000 | 1.63 | 1.222 | below 4.5 |
| `sodium_memcmp_1952` | `byte0_vs_byte1951` | 8 | 4000 | 0.94 | 0.766 | below 4.5 |
| `sodium_is_zero_pad_256` | `clean_vs_byte0` | 32 | 4000 | 1.60 | 2.114 | below 4.5 |
| `sodium_is_zero_pad_256` | `byte0_vs_last` | 32 | 4000 | 0.87 | 1.277 | below 4.5 |
| `aead_decrypt_bad_tag` | `tag0_vs_tag15` | 8 | 4000 | 1.52 | 1.788 | below 4.5 |
| `mlkem_decaps_plus_kdf_v2` | `valid_vs_tampered_ct` | 1 | 4000 | 1.57 | 1.718 | below 4.5 |
| `pending_get_digest_256` | `slot0_vs_slot255` | 1 | 4000 | 1.34 | 0.799 | below 4.5 |
| `pending_get_digest_256` | `slot0_vs_absent` | 1 | 4000 | 3.05 | 1.443 | below 4.5 |
| `kex_shared_secret_x25519` | `sk0_vs_sk1` | 1 | 4000 | 1.07 | 0.344 | below 4.5 |
| `mldsa_sign_fips204` | `sk0_vs_sk1` | 1 | 2000 | 0.91 | 1.355 | below 4.5 |
| `positive_control_early_exit` | `byte0_vs_byte31` | 64 | 4000 | 695.20 | 574.088 | PASS (tripped > 4.5) |

- **Notes:** `slot0_vs_slot255` isolates `find_slot()`; `slot0_vs_absent`
  includes the post-scan early return. `mldsa_sign_fips204` runs FIPS 204
  rejection sampling, which adds high per-signature variance. Finite-N
  statistical testing is empirical evidence on this CPU and compiler, not a
  formal microarchitectural proof; `F151` and `F152` remain open.
