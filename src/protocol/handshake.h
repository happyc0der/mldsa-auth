#ifndef MLDSA_AUTH_PROTOCOL_HANDSHAKE_H
#define MLDSA_AUTH_PROTOCOL_HANDSHAKE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "kex.h"
#include "keystore.h"
#include "mldsa_wrap.h"
#include "mlkem_wrap.h"
#include "transcript.h"

/* V4-379: these are C functions. Without this a C++ program that includes
 * the header compiles and then fails at the link, looking for names C++
 * has decorated. */
#ifdef __cplusplus
extern "C" {
#endif

/*
 * In-process ML-DSA-65 mutual-authentication handshake state machine
 * (spec-v2 §6.3): no transport, no session-layer traffic.
 *
 * v2 key exchange is HYBRID. Alongside the X25519 ephemeral exchange the
 * initiator generates a per-handshake ML-KEM-768 keypair and sends the
 * encapsulation key in ClientHello; the responder encapsulates when it
 * creates ServerHello, sends the ciphertext, and RETAINS the KEM shared
 * secret until ClientAuth verifies; the initiator decapsulates at finish.
 * Traffic keys come from both secrets and the transcript digest
 * (spec-v2 §6.3.7), so the session survives the failure of either
 * assumption, and neither secret is ever used alone.
 *
 * ============================================================================
 * CONCURRENCY CONTRACT (v2) -- see spec-v2 §6.3.6.
 * handshake_ctx_t, keystore_t and handshake_pending_store_t are
 * NOT thread-safe. "Atomic" anywhere in this API means logically indivisible
 * ONLY when all calls into a given pending store are serialized by the
 * caller. A transport/server integration must either:
 *   1. confine each pending store, and every responder context associated
 *      with it, to a single thread/event loop; or
 *   2. make lookup + expiry check + signature-result handling +
 *      consume_success one critical section per store.
 * The responder's retained KEM secret lives in its context between
 * ServerHello and ClientAuth and is subject to the same confinement rule.
 * No locking of any kind is implemented.
 * ============================================================================
 *
 * FAIL-CLOSED SEMANTICS
 *   "Fail closed" means: no session key is ever derived into context state,
 *   marked valid, or retrievable unless the full check sequence for that
 *   role succeeded. It does NOT mean every error is terminal:
 *   - Terminal (-> HANDSHAKE_STATE_FAILED, no recovery): identity errors,
 *     session-ID echo mismatch, sig_B failure, X25519 failure, ML-KEM
 *     encapsulation failure (a malformed encapsulation key), expiry,
 *     replay, auth-failure limit, resource exhaustion, internal errors.
 *     Every terminal failure wipes the per-handshake secrets: the X25519
 *     scalar, the ML-KEM decapsulation key (initiator) and the retained
 *     KEM shared secret (responder).
 *   - Retryable (state and ledger entry unchanged), responder awaiting
 *     ClientAuth only: malformed ClientAuth, handshake_id mismatch, and a
 *     sig_A failure below HANDSHAKE_AUTH_FAILURE_LIMIT.
 *   - API misuse (wrong state, wrong role, NULL args, output buffer too
 *     small): error returned, state unchanged, no side effects.
 *
 * INITIATOR ESTABLISHED IS OPTIMISTIC
 *   handshake_initiator_finish() can only know that ClientAuth was CREATED,
 *   not that any transport delivered it or that the responder accepted it
 *   (a 3-message flow carries no such signal). Its keys are made available
 *   optimistically; the caller is responsible for transmitting ClientAuth
 *   before using them; the initiator's ESTABLISHED is local and unconfirmed
 *   until the first record from the responder is successfully opened by the
 *   session layer. Applications MUST NOT treat it as responder confirmation
 *   or use it to authorize irreversible actions -- gate those on
 *   handshake_is_peer_confirmed(), never on the state alone. Once a session
 *   has been created from this context (session_init_from_handshake()
 *   consumes it), session_is_peer_confirmed() is the authority.
 */

#define HANDSHAKE_PENDING_MAX 256u

/* The ceiling for a CALLER-PROVIDED backing array (handshake_pending_store_init_ext).
 *
 * MEASURED, not round. find_slot is a deliberate constant-time full scan with
 * no early exit, so per-handshake cost is linear in capacity: 19.90 us per
 * scan at 2,048 and 39.88 us at 4,096 (V4-2 spike S2). A successful responder
 * handshake performs FIVE walks of the store -- sweep, find_slot and the
 * placement loop inside insert(), then one find_slot each in get_digest() and
 * consume_success() -- so 2,048 costs about 99.5 us against the 100 us budget
 * and 4,096 is far beyond it. (V4-2 recorded four walks; V4-12 counted them in
 * the code and corrected it.)
 *
 * Above this the answer is an indexed store, which v4 does not attempt. */
#define HANDSHAKE_PENDING_EXT_MAX 2048u

/* Resolves an identity to its pinned ML-DSA-65 public key, in place of a
 * keystore_t. Returns a BORROWED pointer to MLDSA_PUBLIC_KEY_BYTES that must
 * stay valid and unchanged for the lifetime of the handshake context -- the
 * same contract keystore_lookup() has (keystore.h), because ctx->peer_pk
 * aliases whatever this returns and signature verification reads through it.
 *
 * NULL means "no pin for this identity", and is the ONLY failure this API
 * has: the handshake maps it to HANDSHAKE_ERR_UNKNOWN_IDENTITY, exactly as it
 * maps every non-KEYSTORE_OK status today. A caller that must not reveal WHY
 * an identity has no pin therefore has nothing to leak through the return
 * value -- but not leaking it some other way, by timing or by logging, stays
 * the caller's job.
 *
 * Called at most once per handshake, on the responder's first message, before
 * any signature work. It must not call back into the handshake context.
 *
 * Responder only, deliberately: an initiator pins the one identity it chose
 * to dial and is a one-shot process, so it has no memory problem to solve,
 * and fewer public entry points is less to verify. The internal resolver is
 * role-agnostic, so an initiator form later is a ~10-line change. */
typedef const uint8_t *(*handshake_lookup_fn)(void *lookup_ctx,
                                              const uint8_t *id, size_t id_len);
#define HANDSHAKE_PENDING_TTL_MS_DEFAULT 30000u
#define HANDSHAKE_AUTH_FAILURE_LIMIT 3u /* N = 3 */

#define HANDSHAKE_DIR_C2S KEX_DIR_C2S /* 0x43 'C' -- alias; kex.h is the source of truth */
#define HANDSHAKE_DIR_S2C KEX_DIR_S2C /* 0x53 'S' */

#define HANDSHAKE_TRANSCRIPT_HASH_BYTES 32u

/* ----------------------------------------------------------------------------
 * Pending-handshake store (responder): a bounded, expiring, single-use
 * LEDGER of handshake_ids. It holds only handshake_id, TH_client_auth and
 * ledger metadata. It cannot route a ClientAuth to a context and cannot
 * complete a handshake: everything needed to complete one (ephemeral
 * scalar, peer X25519 key, pinned identity key, KDF inputs) lives only in
 * the responder context that created the ServerHello. In Step 4, ClientAuth
 * must be delivered to that same context; handshake_id-to-context routing
 * is deferred to transport integration.
 * ------------------------------------------------------------------------- */

/* Monotonic clock in milliseconds. NULL selects CLOCK_MONOTONIC. The
 * default clock fails CLOSED: if it cannot read the clock it reports
 * UINT64_MAX, which makes every entry read as expired. */
typedef uint64_t (*handshake_clock_fn)(void *clock_ctx);

/* The default clock above, exported so the session layer shares the same
 * fail-closed implementation. clock_ctx is ignored. */
uint64_t handshake_default_clock_ms(void *clock_ctx);

typedef enum {
    PENDING_SLOT_FREE = 0,
    PENDING_SLOT_ACTIVE,
    PENDING_SLOT_CONSUMED,
    PENDING_SLOT_AUTH_LIMITED,
    /* REPORTED-ONLY: never stored in an entry. handshake_pending_inspect()
     * reports this for an entry whose deadline has passed but which has not
     * been physically evicted yet. */
    PENDING_SLOT_EXPIRED
} pending_slot_state_t;

typedef enum {
    PENDING_OK = 0,
    PENDING_ERR_INVALID_ARG, /* also: duplicate handshake_id on insert */
    PENDING_ERR_NOT_FOUND,
    PENDING_ERR_EXPIRED,
    PENDING_ERR_CONSUMED,
    PENDING_ERR_AUTH_LIMIT,
    PENDING_ERR_FULL
} pending_status_t;

typedef struct {
    pending_slot_state_t state; /* FREE / ACTIVE / CONSUMED / AUTH_LIMITED */
    uint8_t handshake_id[WIRE_HANDSHAKE_ID_LEN];
    uint8_t th_client_auth[HANDSHAKE_TRANSCRIPT_HASH_BYTES];
    uint64_t deadline_ms; /* set once at insert; never extended */
    uint8_t failure_count;
} handshake_pending_entry_t;

typedef struct {
    /* The INLINE backing array, used by handshake_pending_store_init. It stays
     * because every existing caller declares a store and expects it usable
     * with no second object. A store initialized with _init_ext leaves it
     * unused; one store per process makes that a rounding error. */
    handshake_pending_entry_t entries[HANDSHAKE_PENDING_MAX];
    /* Where the slots ACTUALLY are: &entries[0] after _init, the caller's
     * array after _init_ext. Every access in this module goes through it, so
     * there is exactly one place the two cases differ. NULL means never
     * initialized, or wiped -- store_usable() rejects both. */
    handshake_pending_entry_t *slots;
    size_t capacity;
    uint64_t ttl_ms;
    handshake_clock_fn clock_fn;
    void *clock_ctx;
    /* V4-379: the address this store was initialized AT. A store initialized
     * with _init points into itself (slots == entries), so a copy of it -- a
     * struct assignment, a return by value, a std::vector that grew -- held
     * a pointer into the original, and used after the original was gone it
     * read and wrote freed memory. store_usable() now requires self == the
     * address it is called with, so a copy is unusable, as a wiped store
     * is. */
    const void *self;
} handshake_pending_store_t;

/* A STORE MUST NOT BE COPIED OR MOVED once it is initialized (V4-379). Keep
 * it where it was initialized and pass its address. A copy is not a second
 * store: every call on it fails (PENDING_ERR_INVALID_ARG; a responder init
 * given it fails with HANDSHAKE_ERR_INVALID_ARG; active_count is 0), and
 * wiping it zeroes the copy and nothing else. To put a store somewhere
 * else, wipe it and initialize a new one there. */

/* Initializes an empty store. 1 <= capacity <= HANDSHAKE_PENDING_MAX and
 * ttl_ms > 0, else PENDING_ERR_INVALID_ARG (store left unusable). */
pending_status_t handshake_pending_store_init(handshake_pending_store_t *s, size_t capacity,
                                              uint64_t ttl_ms, handshake_clock_fn clock_fn,
                                              void *clock_ctx);

/* Initializes a store over a CALLER-PROVIDED backing array, so capacity can
 * exceed the inline HANDSHAKE_PENDING_MAX.
 *
 *   slots     at least `capacity` entries. BORROWED: it must outlive the
 *             store, and this module never allocates or frees it. It is
 *             zeroed here, so a reused static array is safe.
 *   capacity  1 <= capacity <= HANDSHAKE_PENDING_EXT_MAX.
 *
 * NULL slots, an out-of-range capacity or ttl_ms == 0 -> PENDING_ERR_INVALID_ARG
 * with the store left UNUSABLE, not merely unchanged.
 *
 * handshake_pending_store_wipe() zeroes the caller's array as well as the
 * store. It does not free it. */
pending_status_t handshake_pending_store_init_ext(handshake_pending_store_t *s,
                                                  handshake_pending_entry_t *slots,
                                                  size_t capacity, uint64_t ttl_ms,
                                                  handshake_clock_fn clock_fn,
                                                  void *clock_ctx);

/* Zeroes the whole store (idempotent). Called on a COPY of a store, it
 * zeroes that copy alone: the array the copy points at belongs to the
 * original, or to nobody any more. */
void handshake_pending_store_wipe(handshake_pending_store_t *s);

/* Sweeps expired entries first, then inserts an ACTIVE entry with
 * deadline = now + ttl (saturating). Never evicts a live, unexpired entry
 * to make room -> PENDING_ERR_FULL. A handshake_id already present ->
 * PENDING_ERR_INVALID_ARG. An unreadable clock (UINT64_MAX) ->
 * PENDING_ERR_EXPIRED with nothing stored: an entry made then could never
 * expire once the clock read again (F250). */
pending_status_t handshake_pending_insert(handshake_pending_store_t *s,
                                          const uint8_t handshake_id[WIRE_HANDSHAKE_ID_LEN],
                                          const uint8_t th_client_auth[HANDSHAKE_TRANSCRIPT_HASH_BYTES]);

/* Checks expiry BEFORE slot state, then COPIES the digest into
 * caller-provided scratch. No borrowed pointer into the store is ever
 * returned. Expired -> PENDING_ERR_EXPIRED and the slot is physically
 * freed; CONSUMED/AUTH_LIMITED tombstones -> their status; absent ->
 * PENDING_ERR_NOT_FOUND. On every non-OK status the out buffer is zeroed,
 * so a caller that ignores the status cannot proceed on stale scratch. */
pending_status_t handshake_pending_get_digest(handshake_pending_store_t *s,
                                              const uint8_t handshake_id[WIRE_HANDSHAKE_ID_LEN],
                                              uint8_t th_client_auth_out[HANDSHAKE_TRANSCRIPT_HASH_BYTES]);

/* Read-only introspection: mutates NOTHING (never evicts, never frees,
 * never touches failure_count) but reports LOGICAL expiry: an entry past
 * its deadline reports PENDING_ERR_EXPIRED / PENDING_SLOT_EXPIRED even
 * though its slot is still physically occupied. Physical eviction is the
 * job of get_digest(), insert(), sweep() and cancel(). */
pending_status_t handshake_pending_inspect(const handshake_pending_store_t *s,
                                           const uint8_t handshake_id[WIRE_HANDSHAKE_ID_LEN],
                                           pending_slot_state_t *state_out,
                                           uint8_t *failure_count_out);

/* Records one sig_A failure. PENDING_OK while the entry stays ACTIVE;
 * PENDING_ERR_AUTH_LIMIT when THIS failure reaches the limit and
 * tombstones the entry. Never extends the deadline. */
pending_status_t handshake_pending_record_failure(handshake_pending_store_t *s,
                                                  const uint8_t handshake_id[WIRE_HANDSHAKE_ID_LEN]);

/* The commit point: tombstones an ACTIVE entry as CONSUMED ("atomic" under
 * caller serialization -- see the concurrency contract). Re-checks expiry,
 * so an entry that expired since get_digest() still fails here. */
pending_status_t handshake_pending_consume_success(handshake_pending_store_t *s,
                                                   const uint8_t handshake_id[WIRE_HANDSHAKE_ID_LEN]);

/* Applies the uniform expiry rule FIRST, then acts on what remains:
 *   ACTIVE, not expired              -> slot freed, PENDING_OK
 *   ACTIVE, expired                  -> slot freed now, PENDING_ERR_EXPIRED
 *   CONSUMED/AUTH_LIMITED, live      -> NO-OP, tombstone status returned
 *   CONSUMED/AUTH_LIMITED, expired   -> slot freed (ordinary expiry
 *                                       eviction), PENDING_ERR_EXPIRED
 *   absent                           -> PENDING_ERR_NOT_FOUND
 * An UNEXPIRED tombstone is never erased by cancel. */
pending_status_t handshake_pending_cancel(handshake_pending_store_t *s,
                                          const uint8_t handshake_id[WIRE_HANDSHAKE_ID_LEN]);

/* Number of LOGICALLY live entries: physically ACTIVE and not expired. */
size_t handshake_pending_active_count(const handshake_pending_store_t *s);

/* Physically frees every expired entry, of any state. */
void handshake_pending_sweep(handshake_pending_store_t *s);

/* ----------------------------------------------------------------------------
 * Handshake contexts
 * ------------------------------------------------------------------------- */

typedef enum { HANDSHAKE_ROLE_INITIATOR = 1, HANDSHAKE_ROLE_RESPONDER = 2 } handshake_role_t;

typedef enum {
    HANDSHAKE_STATE_NEW = 0,
    /* initiator */
    HANDSHAKE_STATE_CLIENT_HELLO_CREATED,
    HANDSHAKE_STATE_SERVER_HELLO_VERIFIED,
    HANDSHAKE_STATE_CLIENT_AUTH_CREATED,
    /* responder */
    HANDSHAKE_STATE_CLIENT_HELLO_ACCEPTED,
    HANDSHAKE_STATE_SERVER_HELLO_CREATED,
    HANDSHAKE_STATE_CLIENT_AUTH_VERIFIED,
    /* both */
    HANDSHAKE_STATE_ESTABLISHED,
    HANDSHAKE_STATE_FAILED
} handshake_state_t;

typedef enum {
    HANDSHAKE_OK = 0,
    HANDSHAKE_ERR_INVALID_ARG,
    HANDSHAKE_ERR_UNEXPECTED_STATE,
    HANDSHAKE_ERR_MALFORMED,
    HANDSHAKE_ERR_UNKNOWN_IDENTITY,
    HANDSHAKE_ERR_IDENTITY_KEY_MISMATCH,
    HANDSHAKE_ERR_PEER_IDENTITY_MISMATCH, /* responder b_id != the peer the initiator dialed */
    HANDSHAKE_ERR_SESSION_ID_MISMATCH,
    HANDSHAKE_ERR_HANDSHAKE_ID_MISMATCH,
    HANDSHAKE_ERR_REPLAY,
    HANDSHAKE_ERR_EXPIRED,
    HANDSHAKE_ERR_SIGNATURE,          /* retryable on the responder, below the limit */
    HANDSHAKE_ERR_AUTH_FAILURE_LIMIT, /* terminal: N = 3 reached */
    HANDSHAKE_ERR_KEX,                /* X25519 failure (incl. low-order point), or
                                       * ML-KEM encapsulation refusing a malformed
                                       * encapsulation key (FIPS 203 7.2) */
    HANDSHAKE_ERR_RESOURCE_EXHAUSTED,
    HANDSHAKE_ERR_INTERNAL
} handshake_status_t;

/* Storage is caller-provided (init-on-caller-storage), so the struct is
 * visible here -- but EVERY FIELD IS PRIVATE to handshake.c. Do not read
 * or write fields directly. Identity keypairs, the keystore and the
 * pending store are BORROWED and must outlive the context. The context
 * owns exactly what it allocates: the ephemeral X25519 private scalar,
 * the ML-KEM decapsulation key, the responder's retained KEM shared
 * secret and the session-key slots (all secure_mem).
 *
 * v2 retains exactly ONE shared secret across calls: the responder's
 * ss_kem, from ServerHello until ClientAuth verifies (spec-v2 §6.3.6 --
 * encapsulation happens when the ciphertext is produced, so the secret
 * cannot be recomputed later). The X25519 secret is still never retained:
 * it exists only inside the call that computes it, in a temporary
 * secure_mem buffer wiped before return. */
typedef struct {
    handshake_role_t role;
    handshake_state_t state;

    uint8_t local_id[WIRE_ID_MAX_LEN];
    uint8_t local_id_len;
    const mldsa_keypair_t *local_keypair; /* borrowed */
    /* EXACTLY ONE of these resolves the peer's pinned key: keystore is set by
     * the _init forms, lookup_fn by the _ext forms. Both are borrowed. */
    const keystore_t *keystore;           /* borrowed; NULL when lookup_fn is set */
    handshake_lookup_fn lookup_fn;        /* borrowed; NULL when keystore is set */
    void *lookup_ctx;                     /* borrowed; MAY be NULL */
    handshake_pending_store_t *pending;   /* borrowed; responder only */

    uint8_t peer_id[WIRE_ID_MAX_LEN];
    uint8_t peer_id_len;
    const uint8_t *peer_pk; /* borrowed from the keystore */

    uint8_t session_id[WIRE_SESSION_ID_LEN];
    uint8_t ch_bytes[CLIENT_HELLO_MAX_ENCODED_LEN]; /* exact wire bytes */
    size_t ch_len;
    uint8_t peer_eph_pub[KEX_PUBLIC_KEY_BYTES];
    uint8_t handshake_id[WIRE_HANDSHAKE_ID_LEN];
    uint8_t th_client_auth[HANDSHAKE_TRANSCRIPT_HASH_BYTES]; /* initiator only */

    kex_keypair_t eph; /* private_key is secure_mem; NULL when absent */

    /* INITIATOR: the per-handshake ML-KEM keypair. secret_key is the
     * 2400-byte decapsulation key in secure_mem, held from ClientHello
     * until finish() decapsulates, then wiped. NULL when absent. */
    mlkem_keypair_t kem;
    /* INITIATOR: the ciphertext received in ServerHello, public, kept
     * because spec-v2 §6.3 decapsulates at finish (decapsulation is not a
     * validation signal, so there is nothing to gain by doing it early). */
    uint8_t peer_mlkem_ct[WIRE_MLKEM_CT_LEN];
    /* RESPONDER: the KEM shared secret produced when it encapsulated,
     * secure_mem, MLKEM_SHARED_SECRET_BYTES. Held across messages; wiped
     * once the traffic keys are derived, and on every failure path. */
    uint8_t *ss_kem;

    uint8_t *session_keys; /* secure_mem, 2*KEX_SESSION_KEY_BYTES: [c2s | s2c] */
    bool keys_committed;

    /* V4-401 (F148): dual-word address-bound live sentinel. Set only on
     * successful init_common(), retained across fail_ctx() (failed contexts
     * still own secure_mem storage until wiped), and cleared by
     * handshake_ctx_wipe(). Callers must zero fresh storage ({0} in C, {} in
     * C++) so uninitialized stack bytes cannot trigger a false live match
     * (and so MSan/Valgrind do not report reads of uninitialized memory). */
    uint64_t live_magic;
    uintptr_t live_self;
} handshake_ctx_t;

/* Init must be called on zeroed (fresh `{0}`/`{}` or handshake_ctx_wipe'd)
 * storage. Passing a live (initialized and unwiped) context -- including an
 * unwiped FAILED context -- returns HANDSHAKE_ERR_UNEXPECTED_STATE without
 * modifying *ctx (F148). On success -> NEW. On failure from invalid args on
 * non-live storage the context is left FAILED and unusable (and may be
 * retried cleanly). local_keypair/keystore must outlive the context.
 *
 * EVERY CONTEXT THAT WAS GIVEN TO AN INIT FUNCTION MUST BE GIVEN TO
 * handshake_ctx_wipe(), whatever became of it (V4-379). A FAILED context
 * has wiped its secrets and still owns the memory its keys were in; only
 * the wipe returns it. Secret memory is a limited resource -- each block
 * is several mappings, and a process has a limit on those -- so a server
 * that drops failed contexts unwiped ends by refusing every handshake
 * with HANDSHAKE_ERR_RESOURCE_EXHAUSTED. (session_init_from_handshake()
 * wipes the context it consumes.)
 *
 * handshake_ctx_wipe() itself needs storage that an init function, a
 * previous wipe, or a memset to zero has written: on a context that was
 * only declared it frees whatever the stack held. */
handshake_status_t handshake_initiator_init(handshake_ctx_t *ctx,
                                            const uint8_t *local_id, size_t local_id_len,
                                            const mldsa_keypair_t *local_keypair,
                                            const keystore_t *keystore,
                                            const uint8_t *peer_id, size_t peer_id_len);

handshake_status_t handshake_responder_init(handshake_ctx_t *ctx,
                                            const uint8_t *local_id, size_t local_id_len,
                                            const mldsa_keypair_t *local_keypair,
                                            const keystore_t *keystore,
                                            handshake_pending_store_t *pending);

/* As handshake_responder_init, but the peer's pinned key comes from a
 * CALLBACK instead of a keystore_t. For a server holding one pin per
 * connection this replaces a 64,552-byte keystore_t with whatever the
 * callback closes over. lookup_fn must be non-NULL; lookup_ctx may be NULL.
 * Both are borrowed and must outlive the context. */
handshake_status_t handshake_responder_init_ext(handshake_ctx_t *ctx,
                                                const uint8_t *local_id, size_t local_id_len,
                                                const mldsa_keypair_t *local_keypair,
                                                handshake_lookup_fn lookup_fn, void *lookup_ctx,
                                                handshake_pending_store_t *pending);

/* Idempotent; wipes and frees all secrets. Also the EXPLICIT CANCELLATION
 * path: a responder wiped while in SERVER_HELLO_CREATED first cancels its
 * pending entry, so an abandoned handshake stops consuming ledger capacity
 * immediately. In every other state the ledger is left untouched. The
 * context is left FAILED afterward. */
void handshake_ctx_wipe(handshake_ctx_t *ctx);

/* HANDSHAKE_STATE_FAILED for a NULL context. */
handshake_state_t handshake_get_state(const handshake_ctx_t *ctx);

/* Role of an initialized context. NULL args -> INVALID_ARG; a context whose
 * init failed, or that was wiped, -> UNEXPECTED_STATE. */
handshake_status_t handshake_get_role(const handshake_ctx_t *ctx, handshake_role_t *role_out);

/* Copies the 16-byte handshake_id (spec §6.3.3). It is public -- ClientAuth
 * carries it in the clear -- and is retained in ESTABLISHED so the session
 * layer can bind it into every record's AD (spec §6.4). Succeeds ONLY in
 * ESTABLISHED; otherwise returns UNEXPECTED_STATE with the output zeroed. */
handshake_status_t handshake_get_handshake_id(const handshake_ctx_t *ctx,
                                              uint8_t handshake_id_out[WIRE_HANDSHAKE_ID_LEN]);

/* Copies the PEER's identity: WHO this handshake authenticated (V4-379).
 * For a responder it is the identity the ClientHello claimed and sig_A then
 * proved; for an initiator, the identity it dialed and sig_B proved. A
 * responder that serves many identities through one lookup callback has no
 * other way to learn it from this API.
 *
 * Succeeds ONLY in ESTABLISHED, where the identity has been proved: in every
 * other state it returns UNEXPECTED_STATE, with id_out zeroed and
 * *id_len_out 0, so an identity that was only claimed cannot be read by
 * mistake. id_out must hold WIRE_ID_MAX_LEN bytes; the identity is the first
 * *id_len_out of them (1..64) and is not NUL-terminated.
 *
 * Read it BEFORE session_init_from_handshake(), which consumes the context.
 * An initiator's ESTABLISHED is optimistic about delivery (see above), not
 * about identity: the responder's signature was verified before it. */
handshake_status_t handshake_get_peer_id(const handshake_ctx_t *ctx,
                                         uint8_t id_out[WIRE_ID_MAX_LEN], size_t *id_len_out);

/* --- Initiator ----------------------------------------------------------- */

/* NEW -> CLIENT_HELLO_CREATED. Generates the ephemeral X25519 keypair AND
 * the per-handshake ML-KEM-768 keypair, and writes the ClientHello
 * (carrying the encapsulation key) into out. Output buffer too small ->
 * HANDSHAKE_ERR_INVALID_ARG, state stays NEW, and BOTH keypairs are rolled
 * back. Internal failure -> FAILED. */
handshake_status_t handshake_initiator_create_client_hello(handshake_ctx_t *ctx, uint8_t *out,
                                                           size_t out_cap, size_t *out_len);

/* CLIENT_HELLO_CREATED -> SERVER_HELLO_VERIFIED. Every failure is terminal
 * (-> FAILED). Authenticates B, B's ephemeral key and the KEM ciphertext
 * (both are covered by sig_B); retains the ciphertext for finish(). Derives
 * NO traffic keys, decapsulates nothing and retains no shared secret. */
handshake_status_t handshake_initiator_verify_server_hello(handshake_ctx_t *ctx,
                                                           const uint8_t *sh, size_t sh_len);

/* SERVER_HELLO_VERIFIED -> CLIENT_AUTH_CREATED. Still no traffic keys.
 * Output buffer too small -> INVALID_ARG, state unchanged. */
handshake_status_t handshake_initiator_create_client_auth(handshake_ctx_t *ctx, uint8_t *out,
                                                          size_t out_cap, size_t *out_len);

/* CLIENT_AUTH_CREATED -> ESTABLISHED. Recomputes the X25519 shared secret,
 * DECAPSULATES the retained ciphertext for the ML-KEM secret, derives
 * c2s/s2c from both plus TH_client_auth, then wipes the temporaries, the
 * ephemeral scalar and the decapsulation key.
 *
 * Decapsulation CANNOT detect a tampered ciphertext (Security Req 4.11):
 * it succeeds and yields a different secret, so this call still returns
 * HANDSHAKE_OK and the disagreement surfaces as the first record failing
 * to authenticate. That is the designed failure mode (spec-v2 §6.3).
 *
 * OPTIMISTIC -- see "INITIATOR ESTABLISHED IS OPTIMISTIC" above;
 * handshake_is_peer_confirmed() stays false. */
handshake_status_t handshake_initiator_finish(handshake_ctx_t *ctx);

/* --- Responder ----------------------------------------------------------- */

/* NEW -> CLIENT_HELLO_ACCEPTED. Unknown initiator id -> UNKNOWN_IDENTITY,
 * FAILED, and no pending entry is created. All failures terminal. */
handshake_status_t handshake_responder_accept_client_hello(handshake_ctx_t *ctx,
                                                           const uint8_t *ch, size_t ch_len);

/* CLIENT_HELLO_ACCEPTED -> SERVER_HELLO_CREATED. ENCAPSULATES to the
 * initiator's encapsulation key (retaining ss_kem until ClientAuth
 * verifies), signs sig_B over a transcript covering the ciphertext,
 * computes TH_client_auth and handshake_id from the exact wire bytes, and
 * inserts the pending entry.
 *
 * Encapsulation runs BEFORE sig_B, so a malformed encapsulation key costs
 * no ML-DSA signature: it fails here with HANDSHAKE_ERR_KEX (terminal),
 * which is the first point at which such a key can be detected -- the
 * wire decoder validates length only (spec-v2 §6.3.5).
 *
 * Store full -> RESOURCE_EXHAUSTED, FAILED. Output buffer too small ->
 * INVALID_ARG, state unchanged, nothing inserted, and the ephemeral
 * keypair and ss_kem are rolled back. */
handshake_status_t handshake_responder_create_server_hello(handshake_ctx_t *ctx, uint8_t *out,
                                                           size_t out_cap, size_t *out_len);

/* SERVER_HELLO_CREATED -> CLIENT_AUTH_VERIFIED. ClientAuth must come to the
 * SAME context that created the ServerHello.
 *   Retryable (state + entry unchanged): MALFORMED, HANDSHAKE_ID_MISMATCH,
 *     and SIGNATURE below the failure limit (which does count a failure).
 *   Terminal: EXPIRED, REPLAY, AUTH_FAILURE_LIMIT, KEX, INTERNAL.
 * Order after a valid sig_A: X25519 and the hybrid KDF (over ss_x, the
 * retained ss_kem and the ledger's TH_client_auth) into temporary buffers,
 * THEN consume_success, THEN commit keys -- so a local failure never
 * spends the peer's entry (it cancels it instead) and no key is committed
 * for a handshake that was not committed exactly once.
 *
 * ss_kem is wiped once the keys are derived, and on every terminal path.
 * A RETRYABLE failure deliberately KEEPS it: the handshake is still live
 * and the next ClientAuth needs it. */
handshake_status_t handshake_responder_verify_client_auth(handshake_ctx_t *ctx,
                                                          const uint8_t *ca, size_t ca_len);

/* CLIENT_AUTH_VERIFIED -> ESTABLISHED. handshake_is_peer_confirmed() true. */
handshake_status_t handshake_responder_finish(handshake_ctx_t *ctx);

/* --- Keys ----------------------------------------------------------------- */

/* Borrowed pointer to a 32-byte key, valid until handshake_ctx_wipe().
 * Succeeds ONLY in ESTABLISHED; in every other state returns
 * HANDSHAKE_ERR_UNEXPECTED_STATE and sets *key_out = NULL. */
handshake_status_t handshake_session_key_c2s(const handshake_ctx_t *ctx, const uint8_t **key_out);
handshake_status_t handshake_session_key_s2c(const handshake_ctx_t *ctx, const uint8_t **key_out);

/* True only for a RESPONDER in ESTABLISHED (sig_A verified over a
 * transcript containing its own fresh nonce). False for an initiator in
 * ESTABLISHED (optimistic) and in every other state. */
bool handshake_is_peer_confirmed(const handshake_ctx_t *ctx);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* MLDSA_AUTH_PROTOCOL_HANDSHAKE_H */
