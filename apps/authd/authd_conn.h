#ifndef MLDSA_AUTHD_CONN_H
#define MLDSA_AUTHD_CONN_H

#include <stddef.h>
#include <stdint.h>

#include "handshake.h"
#include "keystore.h"
#include "mldsa_wrap.h"
#include "session.h"
#include "store.h"
#include "evloop.h"
#include "ratelimit.h"

/*
 * The per-connection protocol state machine (V4-8b).
 *
 *   AWAIT_CH -> AWAIT_CA -> SERVING -> CLOSING
 *
 * The handshake itself is the verified library's, unchanged: this layer only
 * decides WHICH public key is pinned before
 * handshake_responder_accept_client_hello() runs, feeds it the exact wire
 * bytes, and honours its retry semantics.
 *
 * THE DECOY FLOW (spec 7.3 / Req 6) is the reason the pin is chosen here
 * rather than by the library. The daemon peeks the ClientHello with
 * decode_client_hello() -- the same public decoder demo_app.c already uses --
 * asks the store, and pins EITHER the device's real key OR the store's decoy
 * key (a real ML-DSA-65 public key whose secret was discarded at store
 * creation). Unknown, revoked, superseded and disabled identities all collapse
 * to STORE_ERR_NOT_FOUND in one three-join query, so they all get the decoy
 * and all produce the SAME observable sequence as a known identity with a bad
 * signature: a real ServerHello signed by the real server key, then failure at
 * ClientAuth. accept_client_hello() can therefore never return
 * UNKNOWN_IDENTITY, which is precisely the enumeration channel being closed.
 *
 * Per-connection state is a slot in a caller-provided array; nothing is
 * allocated per connection. V4-8b spent 64,552 bytes of the ~91 KiB slot on a
 * scratch keystore_t carrying exactly one of its 32 entries -- 69 %, and
 * 264 MB of dead weight at max_slots = 4096 -- because milestone A would not
 * change the library. V4-12 changed it: the pin is now a bare 1,952-byte
 * public key resolved through handshake_lookup_fn, and a slot is ~28 KiB.
 */

/* Req 5's ceiling, not a value chosen below it by accident: a login code
 * expires in AT MOST 60 seconds. */
#define AUTHD_LOGIN_CODE_TTL_S 60u
/* B-07 / F913: interval throttle for high-rate network WARN events. */
#define AUTHD_CONN_WARN_LOG_MS 1000u
/* F911: post-verify per-handle login rate limiter (4-way set-associative,
 * 1024 entries, 60 s fixed window). */
#define AUTHD_HANDLE_LOGIN_SETS       256u
#define AUTHD_HANDLE_LOGIN_WAYS         4u
#define AUTHD_HANDLE_LOGIN_SLOTS     (AUTHD_HANDLE_LOGIN_SETS * AUTHD_HANDLE_LOGIN_WAYS)
#define AUTHD_HANDLE_LOGIN_WINDOW_MS 60000u

typedef struct {
    uint8_t  tag[8];         /* SipHash-2-4 tag of handle under login_hash_key */
    uint64_t window_start_ms;
    uint32_t count;
    uint8_t  used;
} authd_handle_login_t;

typedef enum {
    CONN_STAGE_FREE = 0,
    CONN_STAGE_AWAIT_CH,   /* expecting the ClientHello */
    CONN_STAGE_AWAIT_CA,   /* ServerHello queued; expecting ClientAuth */
    CONN_STAGE_SERVING,    /* session live, LOGIN_CODE sent; expecting BYE */
    CONN_STAGE_CLOSING
} conn_stage_t;

/* handshake_lookup_fn over ONE connection slot (V4-12).
 *
 * The pin is chosen before the handshake begins -- the device's real key or
 * the decoy, indistinguishably (spec 7.3 / Req 6) -- so this answers for
 * exactly one identity: the handle carried in THIS ClientHello.
 *
 * It COMPARES the identity rather than returning the pin unconditionally.
 * Through the wire that comparison can never fail, because the pin was taken
 * for the id in the same ClientHello the library then decodes; it is here so
 * that "this slot speaks for one identity" is a property of the function
 * rather than of its caller, and so mutation P8 has something to die on.
 *
 * It does NOT branch on c->decoy. A decoy pin and a real pin must produce
 * identical control flow here, or this function becomes the enumeration
 * channel the whole decoy flow exists to close.
 *
 * The returned pointer is into the slot, which outlives the handshake context:
 * conn_reset wipes the context first and the pin after. */
const uint8_t *authd_conn_pin_lookup(void *ctx, const uint8_t *id, size_t id_len);

typedef struct {
    conn_stage_t     stage;
    handshake_ctx_t  hs;
    session_t        sess;
    /* The ONE pinned key this connection authenticates against -- the device's
     * real key, or the store's decoy, chosen in on_client_hello before the
     * handshake begins. Resolved by authd_conn_pin_lookup below. */
    uint8_t  pin_pk[STORE_PK_BYTES];
    int      pin_set;

    uint8_t  handle[STORE_ID_MAX];
    size_t   handle_len;
    uint8_t  user_id[STORE_ID_MAX];
    size_t   user_id_len;

    /* The session's handshake_id, kept because ROTATE's digest binds to it
     * (spec 6.3) and session_init_from_handshake CONSUMES the handshake
     * context. session_t holds a copy but every field of it is private to
     * session.c, and V4 decision 3 rules out changing the library for
     * milestone A -- so this copy is paid for honestly: wiped in conn_reset,
     * probed by the wipe test, and carrying its own mutation. */
    uint8_t  handshake_id[STORE_HSID_BYTES];
    int      hsid_set;

    int      decoy;             /* 1 = the pin is the decoy, not a real key */
    int      hs_live;           /* a handshake_ctx_t needs wiping */
    int      rotated;           /* one ROTATE per session; see authd_conn.c */
    /* V4-366 (F794): when this session's login code was issued, on the app's
     * rotate clock. A ROTATE is judged against it (see on_rotate). */
    uint64_t code_at_ms;
} authd_conn_t;

/* Everything the connection layer needs that is not per-connection. One
 * instance, passed to the event loop as its user pointer. */
typedef struct {
    authd_conn_t *conns;
    size_t        n_conns;

    store_t                   *store;
    const mldsa_keypair_t     *server_kp;     /* borrowed */
    const uint8_t             *server_id;     /* borrowed */
    size_t                     server_id_len;
    handshake_pending_store_t *pending;       /* borrowed */

    /* The loop, so the API can close the connections a revocation invalidates
     * (Req 9). The daemon owns both the store and the slots, so this needs no
     * "store hook": revoking a row and closing its sessions happen in one
     * process, in one thread, in that order. */
    evloop_t *ev;

    /* The transport rate limiter (spec §7.3, ledger item A4), or NULL when no
     * listener supplies a client address. It is reached only from the address
     * callback and from the close callback, so nothing on the hot protocol
     * path pays for it. */
    ratelimit_t *rl;

    uint32_t pad_bucket;
    uint32_t rotation_due_age_s;   /* 0 = never hint; spec defines no cadence */
    uint32_t max_rotations_per_day;/* 0 = unlimited; bounded +4 headroom for --key-leaked (F644) */
    uint32_t max_logins_per_handle_per_min; /* 0 = disabled (F911) */
    uint8_t  login_hash_key[16];            /* crypto_shorthash_KEYBYTES */
    int      login_hash_ready;
    authd_handle_login_t handle_logins[AUTHD_HANDLE_LOGIN_SLOTS];
    uint64_t pin_floor_ns;         /* <= AUTHD_PIN_FLOOR_NS keeps the 10 us floor (F288) */
    uint32_t code_ttl_s;

    /* Recovery policy (V4-9d, spec §10.3). These are FIELDS rather than
     * constants for one reason: the KDF at the spec's parameters costs ~0.1 s
     * per verification, and test_authd_localapi and fuzz_localapi would each
     * spend minutes per run issuing codes. They set them to libsodium's _MIN.
     * The daemon itself assigns the spec's values from recovery.h -- which is
     * what tools/audit/check_spec_constants.sh pins, since no test can observe
     * what authd_main.c writes here. They are deliberately NOT config keys:
     * §10.3 fixes them, and an operator who could set ops=1 would be
     * configuring away the defence. */
    unsigned long long recovery_ops;
    size_t             recovery_mem;
    int                recovery_lock_threshold;
    int64_t            recovery_lock_seconds;
    uint32_t           ticket_ttl_s;
    /* V4-78 (F155): the RECOVERY-USE budget's rate and burst. The daemon
     * assigns RECOVERY_USE_PER_SEC and RECOVERY_USE_BURST; tests raise them
     * the way they lower the KDF, and one test sets the daemon's values. */
    uint32_t           recovery_use_per_sec;
    uint32_t           recovery_use_burst;
    /* F156: non-blocking reply floor after RECOVERY-USE runs KDF work
     * (0 disables; authd_main.c sets cfg.recovery_fail_floor_ms). */
    uint32_t           recovery_fail_floor_ms;
    /* F549: incremental SQLite online backup state. Zero in unit tests so
     * h_backup keeps its synchronous VACUUM INTO fallback (v179:BC1/BC2). */
    int                 backup_incremental;
    store_backup_job_t *backup_job;
    authd_slot_t       *backup_slot;
    uint64_t            backup_slot_gen;
    uint64_t started_ms;      /* for PING's uptime */
    uint64_t next_sweep_ms;

    /* TIME IS PUSHED IN, not read: the main loop sets these immediately
     * before each evloop_run_once() with the same values it gives the loop,
     * so ledger expiry, session clock and code expiry are all driven by one
     * injected clock and are exact in tests. This is also why evloop.h did
     * not need a signature change to carry the clock into the callback. */
    uint64_t now_ms;
    int64_t  now_unix;
    /* F612 (V4-329): the one call that can take longer than the clock above
     * stays true for. BACKUP copies the whole store inside one pass of the
     * loop, and whatever is served after it in that pass -- a token to
     * verify, a code to exchange -- was judged at a time as old as the copy
     * was long: expired by less than that, it was accepted. The daemon sets
     * this to read its clock again; NULL (tests) leaves the pushed time. */
    void (*clock_refresh)(void *app);
    /* V4-366 (F794): a ROTATE that arrives more than rotate_window_ms after
     * its session's login code was issued is refused. The loop's idle
     * deadline does not bound it: the loop moves every deadline forward by
     * the time its handlers spent blocked (F630), so a session held by a
     * relay while the daemon was busy outlived the idle timeout many times
     * over, and a ROTATE it carried committed after the operator had been
     * told it no longer could. The daemon sets the idle timeout here; 0 is
     * no bound. rotate_clock_ms NULL reads authd_conn.c's own clock, which
     * counts suspend and which nothing moves (V4-367, F797); a test or the
     * fuzzer sets its own. */
    uint32_t rotate_window_ms;
    uint64_t (*rotate_clock_ms)(void);

    /* counters for tests (selected totals logged on shutdown in authd_main.c) */
    uint64_t logins_issued;
    uint64_t logins_rate_limited;  /* post-verify per-handle login limiter refusals (F911) */
    uint64_t rotations;
    uint64_t recoveries_issued;
    uint64_t recoveries_used;
    /* Argon2id verifications actually performed. A locked user must add ZERO
     * to this; the error code alone cannot tell a lockout enforced before the
     * KDF from one enforced after it. */
    uint64_t recovery_kdf_calls;
    /* V4-78 (F155): the daemon-wide RECOVERY-USE budget (recovery.h); the
     * bucket fills on first use. recovery_busy counts what it refused. */
    uint32_t recovery_budget_tokens;
    uint64_t recovery_budget_at_ms;
    int      recovery_budget_live;
    uint64_t recovery_busy;
    uint64_t decoy_pins;
    uint64_t refused_no_address;   /* Req 12: a preamble that carried no client */
    uint64_t refused_rate;         /* the limiter said no */
    uint64_t handshakes_failed;
    uint64_t swept_tokens;
    uint64_t swept_codes;
    uint64_t swept_tickets;
    /* B-07 / F913: per-event WARN log throttle timestamps. DENY_TABLE (503)
     * uses its own window so peer-driven DENY_ADDR floods cannot mask it. */
    int      log_no_addr_seen;
    uint64_t log_no_addr_ms;
    int      log_rate_seen;
    uint64_t log_rate_ms;
    int      log_table_seen;
    uint64_t log_table_ms;
    int      log_ledger_seen;
    uint64_t log_ledger_ms;
    int      log_login_rl_seen;
    uint64_t log_login_rl_ms;
} authd_app_t;

/* THE PIN'S TIME FLOOR (V4-67, audit F135, spec 7.3). Resolving the pin is a
 * store lookup, and the two outcomes cost different amounts: a hit runs the
 * three-table join and copies the key and the user id, a miss ends at the
 * first index probe. V4-65's bench_decoy measured the hit about 0.3 us slower
 * in-process and half a microsecond end to end, enough at 100,000 samples a
 * class to tell an active handle from any other. So a resolution does not
 * return until AUTHD_PIN_FLOOR_NS after it began, on the monotonic clock,
 * whichever way it went.
 *
 * It only waits. Which key is pinned, and every byte and outcome after it,
 * are unchanged. What it cannot hide is a lookup slower than the floor (a cold
 * page, a busy store); bench_decoy counts those through the test hook in
 * authd_conn.c.
 *
 * Why 10 us (V4-85, the owner's choice; it was 50 us from V4-67). The
 * lookup's 99th percentile is about 5 us in a Release build on the bench
 * machine (V4-65), so 10 us is twice it. Its median is 14-15 us in a Debug
 * ASan build (V4-67), so in such a build the floor hides nothing, and on a
 * host twice as slow as the bench machine it hides little: a lookup slower
 * than the floor is not hidden (F151 counts how often). The wait is a busy
 * one: 10 us of one core a handshake, which rate_global_per_sec (default 50 a
 * second) bounds at 0.05 % of a core. */
#define AUTHD_PIN_FLOOR_NS 10000u

/* Resolves the pin for a claimed identity under the floor above: the active
 * key and its user, or -- for unknown, revoked, superseded and disabled
 * identities alike -- the store's decoy key and no user. Returns 0 for a real
 * pin, 1 for the decoy, and -1 if the decoy key could not be read. */
int authd_conn_resolve_pin(authd_app_t *app, const uint8_t *handle, size_t handle_len,
                           uint8_t pk[STORE_PK_BYTES],
                           uint8_t *user_id, size_t user_id_cap, size_t *user_id_len);

/* Clock adaptor for the pending store and the session: both take the
 * library's handshake_clock_fn and are given `app` as the context. */
uint64_t authd_app_clock(void *ctx);

/* Binds a slot to its connection record and resets it to AWAIT_CH. Called for
 * a freshly accepted slot; safe to call on a slot already bound. */
void authd_conn_bind(authd_app_t *app, authd_slot_t *slot);

/* Initializes (or resets) the post-verify per-handle login rate limiter's
 * table and SipHash-2-4 key (F911). Also called lazily on first use when
 * max_logins_per_handle_per_min > 0. */
void authd_conn_init_login_limiter(authd_app_t *app);

/* The event-loop callbacks. */
ev_action_t authd_conn_on_frame(void *user, authd_slot_t *slot, const uint8_t *payload, size_t len);
void        authd_conn_on_close(void *user, authd_slot_t *slot);

/* The address callback: Req 12's fail-closed decision and the rate limiter,
 * taken the moment the PROXY v2 preamble settles. */
ev_action_t authd_conn_on_addr(void *user, authd_slot_t *slot);

/* Closes every live protocol connection authenticated as `handle` / belonging
 * to `user`, and returns how many were closed. Req 9's "live connections MUST
 * be closed" half: revoking the row is not enough while a session is open. */
size_t authd_app_close_handle(authd_app_t *app, const uint8_t *handle, size_t handle_len);
/* Like authd_app_close_handle, but leaves `except_slot` open (used when a
 * --key-leaked ROTATE closes concurrent sessions for the same handle while
 * still delivering ROTATE_ACK on the rotating slot). */
size_t authd_app_close_handle_except(authd_app_t *app, const uint8_t *handle, size_t handle_len,
                                     const authd_slot_t *except_slot);
size_t authd_app_close_user(authd_app_t *app, const uint8_t *user_id, size_t user_id_len);

/* Runs the periodic sweep when due (TOKEN_SWEEP_INTERVAL_MS), logging the
 * counts (spec 11, 15). Cheap and idempotent; call once per loop iteration. */
void authd_app_maybe_sweep(authd_app_t *app);

#endif /* MLDSA_AUTHD_CONN_H */
