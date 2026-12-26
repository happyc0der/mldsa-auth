# Using the protocol library in a program of your own

The daemon, its clients and the browser client are one use of this
repository. The other is the library under `src/`: the handshake, the session
records and the primitives they are made of, as a static library you link
into a C or C++ program. This page is for that use. It says how to build it
into your project, what you must do, and what the library does not do for
you.

A complete program that does everything described here is in
[`examples/consumer/`](../examples/consumer): `handshake.c`, the same in C++
as `handshake.cpp`, and a shared object. CI builds and runs it against the
tree on every push (`tests/consumer_subproject.sh`), so it is not allowed to
go stale.

**What you get, and what you do not.** Mutual authentication with ML-DSA-65
identity keys, a hybrid X25519 + ML-KEM-768 key exchange, and an
authenticated, padded record layer, as specified in
[the protocol specification](ml-dsa-auth-protocol-spec-v2.md). You do not
get a transport, a key file format, user management or logging: those are
the daemon's, under `apps/`. The limits of the evidence behind it are stated
in [docs/review/README.md](review/README.md); in particular nobody outside
the project has reviewed it.

## 1. Building it into your project

```cmake
add_subdirectory(third_party/mldsa-auth EXCLUDE_FROM_ALL)   # a copy at a commit you chose
target_link_libraries(your_program PRIVATE mldsa::core)
```

That is all. `mldsa::core` carries its include directories and its two
dependencies, liboqs and libsodium, which this project fetches at pinned
versions, verifies and builds itself.

Keep `EXCLUDE_FROM_ALL`. Without it your project's `install` step also
installs liboqs's headers and archive, because liboqs's own install rules
come along. (With `FetchContent`, `EXCLUDE_FROM_ALL` is an argument of
`FetchContent_Declare` from CMake 3.28.)

Added this way, the project builds the library and nothing else: no daemon,
no tests, no benchmarks, no SQLite; `-Werror` is off for its sources; and it
leaves your build type and `BUILD_SHARED_LIBS` alone. The switches are
`MLDSA_BUILD_APPS`, `MLDSA_BUILD_TESTS`, `MLDSA_BUILD_BENCH` and
`MLDSA_WERROR`, each ON only when this project is the top-level one.

What you need to know about that build:

- **Requirements.** CMake 3.20 or later, a C11 compiler, `git`, and `make`
  with a shell (libsodium is built with its own `configure`). Linux and
  macOS are what is tested. The code is POSIX; nothing else has been tried.
- **The network.** The first configure downloads liboqs and libsodium. To
  build with no network, run `deploy/fetch-deps.sh <dir>` once on a machine
  that has one and set `MLDSA_DEPS_CACHE=<dir>` (environment or `-D`). The
  cache is verified like a download is.
- **Portability of the binary.** `MLDSA_OQS_OPT_TARGET` defaults to `auto`,
  which compiles liboqs for the CPU of the machine that builds it. A
  program built that way can stop with an illegal instruction on an older
  CPU. For anything you distribute, configure with
  `-DMLDSA_OQS_OPT_TARGET=generic`.
- **Build type.** The library is compiled with your project's build type. An
  unoptimised build is several times slower and needs four times the stack
  (section 7).
- **Target names.** When added as a subproject without tests
  (`MLDSA_ISOLATE_LIBOQS=ON`, the default when `NOT MLDSA_IS_TOP_LEVEL AND NOT
  MLDSA_BUILD_TESTS`), liboqs is built out-of-band via `ExternalProject_Add`
  and imported as `mldsa_oqs`: its internal CMake targets (`common`,
  `internal`, `uninstall`, and per-algorithm targets) and `install()` rules do
  not enter your build. Top-level and test builds keep `FetchContent` verbatim.
- **Shared objects and Python.** The static archives hold
  position-independent code, so the library can be linked into a shared
  object: a Python extension module written in C or C++ (CPython's API,
  pybind11, cffi), or a plugin. `examples/consumer/shared.c` is one, loaded
  with `dlopen`. No Python binding is shipped.
- **Version.** `mldsa_version.h` (or `include/mldsa/version.h`) defines
  `MLDSA_AUTH_VERSION_MAJOR` / `MINOR` / `PATCH` / `NUM` / `STRING` (`2.1.0`,
  `20100`) and declares `const char *mldsa_version_string(void)`.
- **Symbols.** The library's functions have plain names (`handshake_...`,
  `session_...`, `kex_...`, `aead_...`, `keystore_...`, `mldsa_...`,
  `mlkem_...`, `secure_mem_...`, `wire_int_...`, `encode_...`,
  `decode_...`, `transcript_...`). They are not prefixed, so they can
  collide with another library's in the same program. So can its macros
  (`MSG_TYPE_CLIENT_HELLO`, `CLIENT_HELLO_MAX_ENCODED_LEN` and the like).
  Renaming all exported symbols is deferred to Protocol v3 (F893).
- **Header names.** `mldsa::core` puts `include/` on your include path so new
  code can include namespaced forwarding headers (`<mldsa/mldsa.h>`,
  `<mldsa/handshake.h>`, `<mldsa/version.h>`, ...). The three `src/`
  directories remain on the path for compatibility with legacy
  `#include "handshake.h"` callers; they include each other by those plain
  names, so a `kex.h` or a `session.h` of your own that comes earlier on the
  path can shadow them.
- **Sanitizer options and link flags.** Prefixed options `MLDSA_ENABLE_ASAN`
  and `MLDSA_ENABLE_UBSAN` default from `ENABLE_ASAN`/`ENABLE_UBSAN` only when
  this project is top-level (avoiding option collisions in parent builds).
  Exporting ELF link hardening flags (`-Wl,-z,relro -Wl,-z,now
  -Wl,-z,noexecstack`) from `mldsa_core` is gated on
  `MLDSA_EXPORT_HARDENING_LINK_FLAGS`, ON when top-level and OFF when embedded
  (F893).
- **One libsodium.** The library is built against the libsodium it
  fetched, 1.0.22, statically. Do not also link the system's: with a
  system `libsodium.so` earlier on the link line the program links, runs,
  and uses some functions from each.

## 2. From C++

The headers are C and declare themselves `extern "C"`. Three things differ
from C:

- `session_t s = {0};` does not compile in C++, because the first member is
  an enumeration. Write `session_t s{};`. The same goes for any of the
  structs here.
- The structs own memory and must be wiped (section 4). Put each in a class
  whose destructor wipes it, as `handshake.cpp` does, so that an exception
  or an early return cannot skip it.
- **Do not copy or move a `handshake_pending_store_t`** (section 5). Delete
  the copy and move operations of the class that holds it. A `keystore_t`
  is 64 KiB and a store 18 KiB: neither belongs on a small stack.

## 3. Start-up

Call `sodium_init()` once, before anything else, and treat a negative
result as fatal. The library also calls it the first time it needs secret
memory, so a program that forgets does not crash; but a program that
installs its own random generator must do so before that first call.

Random numbers come from the operating system, through libsodium for X25519
and through liboqs for ML-DSA and ML-KEM. If the operating system's
generator fails, liboqs ends the process with `exit()`. That is its
behaviour, and it is the safe one; it means a key-generation call can end
your program.

## 4. Ownership: what you must wipe

The only memory the library keeps between calls is secret memory, and you
say when it is released.

| You have | Release it with | Note |
|---|---|---|
| `mldsa_keypair_t` from `mldsa_keypair_generate` | `mldsa_keypair_free` | the secret half is in guarded memory |
| `handshake_ctx_t` given to any `handshake_*_init` | `handshake_ctx_wipe` | **also after a failure**, see below |
| `session_t` | `session_wipe` | must be zeroed before `session_init_from_handshake` |
| `handshake_pending_store_t` | `handshake_pending_store_wipe` | |
| `keystore_t` | `keystore_wipe` | public keys only |

**Every context that was given to an init function must be wiped, whatever
happened to it.** A context whose handshake failed has already destroyed its
secrets and is still holding the guarded memory they were in. Guarded
memory is several memory mappings per block and a process has a limit on
mappings (65,530 by default on Linux), so a server that drops failed
contexts without wiping them ends, after some sixteen thousand, by refusing
every handshake with `HANDSHAKE_ERR_RESOURCE_EXHAUSTED`.
`session_init_from_handshake` wipes the context it consumes; nothing else
does it for you.

`handshake_ctx_wipe` needs a context that an init function, an earlier
wipe, or a `memset` to zero has written. Zero fresh storage when you declare
it (`handshake_ctx_t ctx = {0};` in C, `handshake_ctx_t ctx{};` in C++):
since V4-401 (F148), `handshake_ctx_t` carries a dual-word address-bound
live sentinel (`live_magic`, `live_self`), and calling `handshake_*_init` on
an already-live (including unwiped `FAILED`) context returns
`HANDSHAKE_ERR_UNEXPECTED_STATE` without modifying it. Uninitialized stack
bytes risk a false live match and MSan/Valgrind warnings. The same goes for
`mldsa_keypair_free` and the other `_free` and `_wipe` functions: zero a
struct when you declare it, and every one of them is then safe to call on it
at any time.

Free a key pair before you generate into the same struct again
(`mldsa_keypair_generate`, `kex_keypair_generate`,
`mlkem_keypair_generate`): generating over a live one loses the old secret
key without wiping or freeing it (audit findings F148 and F891).

Pointers you pass in are borrowed: the identity key pair, the keystore or
lookup callback, and the pending store must outlive every context that was
initialized with them.

To load an identity key you stored yourself, call `mldsa_keypair_load(&kp,
pk, pk_len, sk, sk_len)` (since V4-401, F893). It rejects NULL pointers,
wrong lengths, and overlapping buffers, allocates `kp->secret_key` via
`secure_mem_alloc()`, and copies both halves into `*kp`. Wipe the caller's
source buffer afterwards with `secure_mem_wipe`. How the secret key is stored
at rest is yours to design; `apps/authd/keyfile.c` is how the daemon's client
does it (a passphrase, Argon2id, an authenticated envelope).

## 5. The pending store

A responder needs one `handshake_pending_store_t`: the record of handshakes
that have sent a ServerHello and not yet received a ClientAuth. It is what
makes a ClientAuth usable once.

- One store per thread or event loop, initialized once.
- **It must not be copied or moved after it is initialized.** A store
  initialized with `handshake_pending_store_init` points into itself. A
  copy is refused by every function: an insert or a lookup through it
  returns `PENDING_ERR_INVALID_ARG`, a responder cannot be initialized over
  it, and wiping it zeroes only the copy. If you need the store somewhere
  else, wipe it and initialize a new one there.
- The inline capacity is 256 handshakes in flight. For more, up to 2,048,
  give `handshake_pending_store_init_ext` an array of your own.
- Entries expire after the time you give the store
  (`HANDSHAKE_PENDING_TTL_MS_DEFAULT` is 30 s). A full store refuses new handshakes
  with `HANDSHAKE_ERR_RESOURCE_EXHAUSTED`; it never evicts a live one. Size
  it, and limit connections in front of it, for the rate you expect.

## 6. Identities, and who the peer is

An identity is 1 to 64 bytes, compared byte for byte. The handshake proves
one thing: that the peer holds the secret key whose public half you pinned
under that identity. How public keys are exchanged the first time, and how
a key is replaced or revoked, are yours to design, and they are the whole
of the trust.

After a handshake reaches `HANDSHAKE_STATE_ESTABLISHED`,
`handshake_get_peer_id` returns the identity that was proved. Call it
before `session_init_from_handshake`, which consumes the context. Before
ESTABLISHED it returns nothing, deliberately: a responder has read a name
from the ClientHello long before it has seen a signature.

Three rules that the API cannot enforce for you:

- **The identity key signs handshakes and nothing else.** A signature in
  this protocol is made over a 32-byte SHA-256 digest of a labelled
  transcript, with ML-DSA's context string empty. If the same key also
  signs any other 32-byte value that someone else can choose -- a "sign
  this challenge" login is the usual one -- then whoever can ask for such a
  signature can ask for the one a handshake needs, and complete a handshake
  in your name without ever holding your key (audit finding F892, with a
  program that does it). `mldsa_sign` and `mldsa_verify` are exported because
  the handshake needs them, and since V4-401 they carry a deprecation warning
  for external callers (internal targets define `MLDSA_INTERNAL_BARE_SIGN`);
  do not point them at an identity key. If your program needs
  signatures for something else, use `mldsa_sign_ctx` and
  `mldsa_verify_ctx` (since V4-380). They sign under a *context string* you
  choose, 1 to 255 bytes that name the purpose
  (`"example.org/door-unlock/v1"`), which is ML-DSA's own domain separation
  (FIPS 204): a signature made under any context is not one the handshake
  accepts, whatever bytes it signs, and one made by the handshake does not
  verify under any context. Both functions refuse an empty context, because
  the empty context is the handshake's. Give each purpose its own string and
  never let a peer choose it. A second key for the second purpose is still
  the cleaner design -- revoking one use then leaves the other standing --
  but with these two functions a shared key is no longer a signing oracle
  for the handshake.
- **An initiator's ESTABLISHED is not confirmation.** The initiator has
  verified the responder's signature, so it knows who it is talking to; it
  does not yet know that the responder accepted it. Do nothing irreversible
  until the first record from the responder has been opened
  (`session_is_peer_confirmed`). A responder should send a record at once,
  even an empty one.
- **Unknown identities.** A responder whose lookup returns "no such
  identity" fails at once and cheaply; one whose lookup returns a key fails
  later, at the signature. Anyone can tell the two apart, by the error or
  by the time taken, and so learn which identities exist. If that matters,
  have your lookup callback (`handshake_responder_init_ext`) return a
  random public key that belongs to nobody for every unknown identity, so
  that both cases fail the same way at the same point. The daemon does
  this (`apps/authd/authd_conn.c`, the decoy pin). Keep the decoy fixed for
  the life of the process, and do not log which case it was on the path an
  attacker can time.

## 7. Threads, stack and memory

- Nothing here is thread-safe, and nothing takes a lock. A context, a
  session, a keystore and a pending store may each be used by one thread
  at a time. Different objects on different threads are fine.
- **Stack.** ML-DSA signing uses large local arrays. Measured on x86-64
  Linux with gcc: a thread that runs a handshake needs between 80 and
  96 KiB of stack in an optimised build, and between 320 and 384 KiB in an
  unoptimised one. Give such a thread 1 MiB; the default thread stack on
  Linux (8 MiB) is ample, a small custom or embedded stack is not.
- **Sizes.** `handshake_ctx_t` 4,000 bytes (was 3,984 before V4-401's live
  sentinel); `keystore_t` 64,552;
  `handshake_pending_store_t` 18,480; `session_t` 128. Messages:
  ClientHello at most 1,330 bytes, ServerHello 4,545, ClientAuth 3,328;
  a record at most 65,561.
- **Locked memory.** Secret memory is locked into RAM where the process's
  limit allows (`RLIMIT_MEMLOCK`). If the limit is too low the lock fails
  silently and the memory can be swapped. It still has guard pages and is
  still wiped when freed. Call `secure_mem_page_bytes()` and
  `secure_mem_mlock_check(need_bytes, &limit_out)` (since V4-401, F893, in
  `src/util/secure_mem_info.c`) to inspect the host page size and soft limit
  before allocating. A server should raise the limit or disable swap.
- **The clock.** Handshake expiry and session age use a monotonic clock
  that, on Linux, does not advance while the machine is suspended. If your
  program can be suspended and must count that time, pass a clock function
  of your own to the pending store and to `session_init_from_handshake`.

## 8. Records

`session_seal` turns content into one record; `session_open` turns a record
back into content. What is easy to get wrong:

- Size the buffer for `session_open` from the largest record you accept
  (`SESSION_OPEN_CAP_FOR(...)`), never from the content you expect. Records
  are padded by the sender, to 256 bytes by default.
- Records must be delivered in order, complete and once. A record that is
  out of order, repeated or altered ends the session; there is no
  recovery, only a new handshake. Use a reliable ordered transport and
  frame records yourself (`apps/frame.c` is the reference framing).
- Run a new handshake when `session_rekey_due` says so. A session refuses
  to go on past its hard limits.
- Padding hides the exact length of a message. It does not hide how many
  messages there were or when.

## 9. Errors

Every function reports through its return value, and none of them prints.
For the handshake, three kinds:

- **Terminal**: the context is `FAILED`; wipe it. Everything about identity,
  signatures past the retry limit, expiry, replay, key exchange failure,
  exhaustion.
- **Retryable**, responder waiting for ClientAuth only: a malformed
  ClientAuth, a wrong handshake id, and a bad signature below the limit of
  three. The context stays usable for the real one.
- **Misuse**: wrong state, a NULL argument, a buffer too small. Nothing
  changed; fix the call.

`handshake.h` lists which status is which. Treat any status you do not
recognise as terminal, and send the peer nothing that says which check
failed.
