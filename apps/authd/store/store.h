#ifndef MLDSA_AUTHD_STORE_H
#define MLDSA_AUTHD_STORE_H

#include <stddef.h>
#include <stdint.h>

#include "mldsa_wrap.h"   /* MLDSA_PUBLIC_KEY_BYTES */

/*
 * The daemon's persistence layer (V4-7), over a pinned in-tree SQLite. This is
 * the STORE: schema, atomic operations (one SQLite transaction each, spec
 * §9.3 / Req 14) and the append-only audit MAC chain (§9.2.4). It is the set
 * of correct, all-or-nothing building blocks; the lifecycle POLICY that
 * sequences them (recovery lockout counting, ticket/token TTL rules, the decoy
 * flow) belongs to the daemon and the local API (V4-8/V4-9).
 *
 * Threading: the store wraps one sqlite3* built with SQLITE_THREADSAFE=0 and
 * is NOT thread-safe by construction, matching the daemon's single event loop.
 *
 * All identifiers (handles, user ids) are opaque byte strings, 1..STORE_ID_MAX.
 * Public keys are exactly MLDSA_PUBLIC_KEY_BYTES. Token/code/ticket/state
 * values are never stored in the clear: the caller passes their 32-byte
 * SHA-256 (Req 4 / §5); recovery codes are passed already hashed, as the
 * "$mrc1$..." Argon2id string recovery.c builds (spec 10.3).
 */

#define STORE_ID_MAX            64u                       /* handle / user_id max bytes (WIRE_ID_MAX_LEN) */
#define STORE_PK_BYTES          MLDSA_PUBLIC_KEY_BYTES    /* 1952 */
#define STORE_STORE_ID_BYTES    16u
#define STORE_HASH_BYTES        32u                       /* SHA-256 of a token/code/ticket/state */
#define STORE_AUDIT_MAC_BYTES   32u                       /* crypto_auth output */
#define STORE_KEK_BYTES         32u
#define STORE_LOG_KEY_BYTES     32u                       /* crypto_generichash_KEYBYTES */
#define STORE_PSEUDONYM_BYTES   8u                        /* 16 hex characters in a log line */
#define STORE_HSID_BYTES        16u                       /* WIRE_HANDSHAKE_ID_LEN */

/* The schema version this build writes and requires; PING reports it so an
 * operator can see what the running daemon expects. The DDL itself lives in
 * schema.sql.h, which stays private to the store. */
#define STORE_SCHEMA_VERSION_PUBLIC 1                       /* envelope KEK fed to store_open */

typedef enum {
    STORE_OK = 0,
    STORE_ERR_ARG,          /* bad argument (NULL, out-of-range length) */
    STORE_ERR_IO,           /* open/create/backup filesystem failure */
    STORE_ERR_DB,           /* an sqlite call failed unexpectedly */
    STORE_ERR_NOT_FOUND,    /* no matching active row */
    STORE_ERR_CONFLICT,     /* uniqueness / re-enroll-with-different-key (Req 7) */
    STORE_ERR_STATE,        /* operation illegal in the current row state */
    STORE_ERR_SCHEMA,       /* store schema newer than this build */
    STORE_ERR_CRYPTO,       /* key derivation / RNG failure */
    STORE_ERR_CORRUPT,      /* audit chain verification failed */
    STORE_ERR_DAMAGED       /* a stored value has the wrong shape (V4-61, F126): not the audit chain */
} store_status_t;

typedef enum { STORE_ROLE_OPERATOR = 0, STORE_ROLE_USER = 1 } store_role_t;

typedef struct store store_t;

const char *store_status_name(store_status_t st);

/* Opens (creating if absent) the store at `path`, sets the spec pragmas (WAL,
 * synchronous=FULL, foreign_keys=ON), creates the schema, and on first use
 * generates store_id(16) and decoy_pk(1952) into meta. `kek` is the 32-byte
 * store root key keyfile_open returns (the key sealed in a version-2 server
 * key file; for a version-1 file, the envelope KEK): key_audit = HKDF-SHA256(ikm=kek,
 * salt=store_id, info="mldsa-authd/v1/audit-mac") is derived and held in
 * secure memory for the store's lifetime. On any failure *out is NULL.
 * A file this call creates is mode 0600 whatever the umask is (F200). */
store_status_t store_open(const char *path, const uint8_t kek[STORE_KEK_BYTES], store_t **out);

/* The same, for a tool that reads a store somebody else made (V4-109): it
 * creates nothing, and since V4-213 (F290) it CHANGES nothing: the file is
 * opened read-only, its journal mode and schema are left as they are, and a
 * missing meta value is not generated. A path that names no file is
 * STORE_ERR_IO; a file that is not a store -- no meta table, or no
 * schema_version, store_id or decoy key -- is STORE_ERR_DAMAGED. It waits up
 * to five seconds for a running daemon's lock (store_open: a quarter of a
 * second). Only reads may be made through the store it returns. */
store_status_t store_open_existing(const char *path, const uint8_t kek[STORE_KEK_BYTES], store_t **out);

/* After an open answered STORE_ERR_DAMAGED because the file is not shaped as
 * this build makes a store (spec 9.2, invariant 5): the first line of the
 * file's description that differs, for the message. "" otherwise. */
const char *store_shape_note(void);

/* 1 if the open that returned `s` made the store -- found no store id and
 * generated one -- and 0 if it found a store already there (F199). The
 * daemon says so at start: a mistyped store_path is otherwise a daemon that
 * starts, on a new and empty store beside the real one. */
int store_was_created(const store_t *s);

/* 1 if the file holds, now, exactly what a creating open leaves: the three
 * meta values and no other row. F681 (V4-344): the daemon asks before it
 * removes a store its start created, since "created by this start" says
 * nothing of what another process has written to the file since. 0 on any
 * failure to ask. */
int store_is_as_created(store_t *s);

/* Closes and frees; wipes key_audit and key_log. Idempotent on NULL. */
void store_close(store_t *s);

/* meta accessors (read-only, no transaction). */
store_status_t store_get_store_id(const store_t *s, uint8_t out[STORE_STORE_ID_BYTES]);

/* The log pseudonym of an identifier (spec §15, log_identities = hashed):
 * the first STORE_PSEUDONYM_BYTES of keyed BLAKE2b(id) under
 * key_log = HKDF-SHA256(ikm=root key, salt=store_id, info="mldsa-authd/v1/log-pseudonym"),
 * which is derived in store_open and never leaves the store. Stable for the
 * life of the store and the server key; `authd_admin pseudonym` computes the
 * same value offline. On failure `out` is zeroed. */
store_status_t store_log_pseudonym(const store_t *s, const uint8_t *id, size_t id_len,
                                   uint8_t out[STORE_PSEUDONYM_BYTES]);
store_status_t store_get_decoy_pk(const store_t *s, uint8_t out[STORE_PK_BYTES]);

/* --- users ------------------------------------------------------------- */
store_status_t store_add_user(store_t *s, const uint8_t *user_id, size_t user_id_len, store_role_t role);
/* disable: user->disabled AND that user's tokens deleted, one transaction + audit.
 * enable: user->active (devices keep their own status). */
store_status_t store_disable_user(store_t *s, const uint8_t *user_id, size_t user_id_len,
                                  const char *by, const uint8_t *reason, size_t reason_len);
store_status_t store_enable_user(store_t *s, const uint8_t *user_id, size_t user_id_len, const char *by);

/* Reads one user's role and status. NOT_FOUND when absent. `status_out` (if
 * given) receives "active" or "disabled" NUL-terminated. */
store_status_t store_get_user(const store_t *s, const uint8_t *user_id, size_t user_id_len,
                              store_role_t *role_out, char *status_out, size_t status_cap);

/* --- devices / keys ---------------------------------------------------- */
/* Enroll a fresh handle with its first active key. Rejects a pk already present
 * anywhere (CONFLICT, invariant 2). A KNOWN handle with a DIFFERENT active key
 * is rejected and audited (CONFLICT, Req 7); with the SAME key it is idempotent for
 * the handle's own user (OK, no new audit row), CONFLICT for any other (F48). `via` is "site"|"recovery"|"operator". */
store_status_t store_enroll_device(store_t *s,
                                   const uint8_t *handle, size_t handle_len,
                                   const uint8_t *user_id, size_t user_id_len,
                                   const uint8_t pk[STORE_PK_BYTES],
                                   const char *via, const char *by,
                                   const uint8_t *label, size_t label_len);

/* Rotate: insert new_pk active, set the current active key superseded
 * (valid_to=now, superseded_by_hsid=hsid), optionally delete the handle's
 * tokens (drop_tokens != 0), append one audit row -- ALL OR NOTHING (§9.3).
 * new_pk must not exist anywhere (CONFLICT). */
store_status_t store_rotate_key(store_t *s,
                                const uint8_t *handle, size_t handle_len,
                                const uint8_t new_pk[STORE_PK_BYTES],
                                const uint8_t expect_old_pk[STORE_PK_BYTES],
                                const uint8_t *hsid, size_t hsid_len,
                                int drop_tokens, int64_t now,
                                int64_t *rotated_at_out, size_t *dropped_out);

/* `valid_from` of the handle's ACTIVE key, for the rotation_due hint (spec
 * 6.2). A separate read rather than an out-param on store_lookup_active,
 * because that one runs on an UNAUTHENTICATED ClientHello on the path whose
 * whole job is to look identical for a real and a decoy identity; this runs
 * after authentication. NOT_FOUND when the handle has no active key. */
store_status_t store_active_key_age(const store_t *s, const uint8_t *handle, size_t handle_len,
                                    int64_t *valid_from_out);

/* Count how many of `handle`'s keys were superseded strictly after `since_unix`
 * (read-only; used to enforce the per-handle daily rotation cap, F644). */
store_status_t store_count_recent_rotations(const store_t *s,
                                            const uint8_t *handle, size_t handle_len,
                                            int64_t since_unix, size_t *count_out);

/* The key a handle holds or last held, whatever its status or its device's
 * and user's. Handles are never reused, so this is the key any re-enrollment
 * of the handle is measured against: the daemon uses it to say WHY the store
 * refused one (Req 7's `exists-different-key` versus `pk-in-use`) on every
 * path, including those its active-only pre-check cannot see (F97). Read-only;
 * NOT_FOUND when the handle has never been enrolled. */
store_status_t store_handle_last_key(const store_t *s, const uint8_t *handle, size_t handle_len,
                                     uint8_t pk_out[STORE_PK_BYTES]);

/* Enroll a device, CREATING the user first if it does not exist, in ONE
 * transaction: either both happen or neither does. Use this rather than
 * store_add_user + store_enroll_device, which could not be made safe by
 * ordering — the caller's pre-check and the store's own Req 7 check use
 * different predicates, so a refused enrollment could leave a user behind
 * (finding F47). `role` applies only if the user is created. */
store_status_t store_enroll_device_ex(store_t *s,
                                      const uint8_t *handle, size_t handle_len,
                                      const uint8_t *user_id, size_t user_id_len,
                                      store_role_t role,
                                      const uint8_t pk[STORE_PK_BYTES],
                                      const char *via, const char *by,
                                      const uint8_t *label, size_t label_len,
                                      int *created_out, int *idempotent_out);

/* Revoke a device: device and its active key -> revoked, delete its tokens,
 * one transaction + audit. */
/* The role of the user a device belongs to, WHATEVER the device's, its key's
 * or the user's status (V4-83). OK, NOT_FOUND for no such device, or an
 * error. REVOKE-DEVICE's Req 11 check reads it: through the active-key
 * lookup a disabled operator's device looked like nobody's (F172). */
store_status_t store_device_owner_role(const store_t *s, const uint8_t *handle, size_t handle_len,
                                       store_role_t *role_out);

/* As store_revoke_device, and says whether THIS call revoked the device:
 * 1 if it did, 0 if the device was revoked already and nothing was written
 * (F742, V4-355). Set only when the answer is STORE_OK. */
store_status_t store_revoke_device_said(store_t *s,
                                        const uint8_t *handle, size_t handle_len,
                                        const char *by, const uint8_t *reason, size_t reason_len,
                                        int *revoked_now);
store_status_t store_revoke_device(store_t *s,
                                   const uint8_t *handle, size_t handle_len,
                                   const char *by, const uint8_t *reason, size_t reason_len);

/* The §9.2.3 lookup: returns the active public key ONLY when the key is active,
 * the device is active and the user is active (one query, three joins).
 * Read-only, no transaction, no audit. NOT_FOUND otherwise. On OK, pk_out and
 * (optionally) user_id_out/role_out are filled. */
store_status_t store_lookup_active(const store_t *s,
                                   const uint8_t *handle, size_t handle_len,
                                   uint8_t pk_out[STORE_PK_BYTES],
                                   uint8_t *user_id_out, size_t user_id_cap, size_t *user_id_len_out,
                                   store_role_t *role_out);

/* Record a successful handshake's last_seen (daemon calls after auth). */
store_status_t store_touch_last_seen(store_t *s, const uint8_t *handle, size_t handle_len);

/* --- tokens ------------------------------------------------------------ */
store_status_t store_add_token(store_t *s, const uint8_t token_hash[STORE_HASH_BYTES],
                               const uint8_t *user_id, size_t user_id_len,
                               const uint8_t *handle, size_t handle_len,
                               const uint8_t *hsid, size_t hsid_len,
                               int64_t issued_at, int64_t expires_at, int64_t idle_expires_at);
/* Verifies a token hash is present and unexpired at `now`; on OK updates
 * last_verified_at and slides idle_expires_at by (idle_expires_at-issued...) is
 * a policy concern -- V4-7 only refreshes last_verified_at. Fills out fields. */
/* Why a token failed. The local API reports these distinctly (spec 8's
 * VERIFY row), so the site can tell "log in again" from "your device was
 * revoked" -- and they are NOT an oracle: a caller already holding the token
 * learns only about its own session. */
typedef enum {
    STORE_TOKEN_OK = 0,
    STORE_TOKEN_UNKNOWN,
    STORE_TOKEN_EXPIRED,        /* past its absolute lifetime */
    STORE_TOKEN_IDLE_EXPIRED,
    STORE_TOKEN_DEVICE_REVOKED,
    STORE_TOKEN_USER_DISABLED
} store_token_verdict_t;

typedef struct {
    uint8_t  user_id[STORE_ID_MAX];
    size_t   user_id_len;
    uint8_t  handle[STORE_ID_MAX];
    size_t   handle_len;
    store_role_t role;
    int64_t  issued_at;
    int64_t  expires_at;
    int64_t  idle_expires_at;
} store_token_info_t;

/* Verifies a token and, on STORE_TOKEN_OK, SLIDES its idle window forward by
 * `idle_ttl_s` -- never past expires_at, so refreshing can extend a session
 * only within its absolute lifetime (spec 11). The device and user status are
 * joined in, so a revoked device or disabled user is reported as such rather
 * than as a generic failure. Pass idle_ttl_s == 0 to check without refreshing.
 *
 * Returns STORE_OK with *verdict set for every outcome the token itself
 * explains; a non-OK return means the query failed. */
store_status_t store_verify_token(store_t *s, const uint8_t token_hash[STORE_HASH_BYTES], int64_t now,
                                  uint32_t idle_ttl_s,
                                  store_token_verdict_t *verdict, store_token_info_t *info);
/* The delete calls report how many rows went, because the local API answers
 * `OK deleted=` / `OK count=` with exactly that (spec 8). `n_out` may be NULL. */
store_status_t store_delete_token(store_t *s, const uint8_t token_hash[STORE_HASH_BYTES], size_t *n_out);
/* REVOKE-TOKENS user= handle= (V4-60, F123): only `user_id`'s tokens on
 * `handle` go; a handle that belongs to another user deletes nothing. */
store_status_t store_delete_tokens_for_handle(store_t *s, const uint8_t *user_id, size_t user_id_len,
                                              const uint8_t *handle, size_t handle_len, size_t *n_out);
store_status_t store_delete_tokens_for_user(store_t *s, const uint8_t *user_id, size_t user_id_len, size_t *n_out);

/* --- sweep and enumeration ---------------------------------------------- */

typedef struct {
    size_t tokens;
    size_t login_codes;
    size_t tickets;
} store_sweep_counts_t;

/* Deletes every expired token, login code and enrollment ticket in ONE
 * transaction and reports the counts (spec 11, logged per spec 15). */
store_status_t store_sweep(store_t *s, int64_t now, store_sweep_counts_t *counts);

/* Enumeration for LIST-USERS / LIST-DEVICES / AUDIT-TAIL. Callback style, so
 * the store never allocates a result array and the caller streams straight
 * into its response buffer. Returning non-zero from the callback stops the
 * walk (used to enforce the response-size bound). */
typedef int (*store_user_fn)(void *ctx, const uint8_t *user_id, size_t user_id_len,
                             store_role_t role, const char *status, int64_t created_at);
store_status_t store_list_users(const store_t *s, store_user_fn fn, void *ctx);
/* V4-397 (F872): keyset-paginated user listing ordered strictly by user_id ASC.
 * `after_user` NULL (with len 0) starts from the beginning; otherwise rows with
 * user_id > after_user are returned. Fetches up to `limit` rows; *has_more_out
 * (if non-NULL) is set to 1 when another row exists past `limit`, else 0. */
store_status_t store_list_users_after(const store_t *s,
                                      const uint8_t *after_user, size_t after_user_len,
                                      size_t limit, store_user_fn fn, void *ctx,
                                      int *has_more_out);

typedef int (*store_device_fn)(void *ctx, const uint8_t *handle, size_t handle_len,
                               const uint8_t *label, size_t label_len, const char *status,
                               int64_t enrolled_at, int64_t last_seen,
                               const uint8_t *pk_fp, size_t pk_fp_len);
store_status_t store_list_devices(const store_t *s, const uint8_t *user_id, size_t user_id_len,
                                  store_device_fn fn, void *ctx);
/* V4-397 (F872): keyset-paginated device listing ordered strictly by handle ASC.
 * `after_handle` NULL (with len 0) starts from the beginning; when `active_only`
 * is non-zero, only rows with status='active' are returned. */
store_status_t store_list_devices_after(const store_t *s,
                                        const uint8_t *user_id, size_t user_id_len,
                                        const uint8_t *after_handle, size_t after_handle_len,
                                        int active_only, size_t limit,
                                        store_device_fn fn, void *ctx,
                                        int *has_more_out);

typedef int (*store_audit_fn)(void *ctx, int64_t seq, int64_t at, const char *event,
                              const uint8_t *user_id, size_t user_id_len,
                              const uint8_t *handle, size_t handle_len, const char *detail);
/* The LAST `n` rows, oldest-first within that window. */
store_status_t store_audit_tail(const store_t *s, size_t n, store_audit_fn fn, void *ctx);
/* V4-397 (F872): keyset-paginated audit listing WHERE seq > after_seq ORDER BY
 * seq ASC LIMIT limit. `after_seq == 0` starts from the earliest row (seq 1). */
store_status_t store_audit_after(const store_t *s, int64_t after_seq, size_t limit,
                                 store_audit_fn fn, void *ctx, int *has_more_out);

/* --- login codes ------------------------------------------------------- */
store_status_t store_add_login_code(store_t *s, const uint8_t code_hash[STORE_HASH_BYTES],
                                    const uint8_t *user_id, size_t user_id_len,
                                    const uint8_t *handle, size_t handle_len,
                                    const uint8_t *hsid, size_t hsid_len,
                                    const uint8_t state_hash[STORE_HASH_BYTES],
                                    int64_t issued_at, int64_t expires_at);
/* Why a login code could not be consumed. spec 8's EXCHANGE row distinguishes
 * these, and the site is the trusted relying party, so collapsing them would
 * make a legitimate "your code timed out, try again" indistinguishable from a
 * forged code. */
typedef enum {
    STORE_CODE_OK = 0,
    STORE_CODE_UNKNOWN,
    STORE_CODE_EXPIRED,
    STORE_CODE_USED,
    STORE_CODE_STATE_MISMATCH,
    /* V4-79 (F157): the code is genuine, but its device or its user is no
     * longer active -- revoked or disabled after the code was issued. The
     * code is spent, so it cannot be tried again once re-enabled. */
    STORE_CODE_DEVICE_REVOKED,
    STORE_CODE_USER_DISABLED
} store_code_verdict_t;

/* As store_consume_login_code, but reports WHY. On STORE_CODE_OK the code is
 * marked used in the same transaction. */
store_status_t store_consume_login_code_ex(store_t *s, const uint8_t code_hash[STORE_HASH_BYTES],
                                           const uint8_t state_hash[STORE_HASH_BYTES], int64_t now,
                                           store_code_verdict_t *verdict,
                                           uint8_t *user_id_out, size_t user_id_cap, size_t *user_id_len_out,
                                           uint8_t *handle_out, size_t handle_cap, size_t *handle_len_out);
/* The same, and the handshake id the code was issued under (F244), so the
 * token minted from it can carry it (spec 11). `*hsid_len_out` is 0 when the
 * code has none. Both may be NULL. */
store_status_t store_consume_login_code_hs(store_t *s, const uint8_t code_hash[STORE_HASH_BYTES],
                                           const uint8_t state_hash[STORE_HASH_BYTES], int64_t now,
                                           store_code_verdict_t *verdict,
                                           uint8_t *user_id_out, size_t user_id_cap, size_t *user_id_len_out,
                                           uint8_t *handle_out, size_t handle_cap, size_t *handle_len_out,
                                           uint8_t hsid_out[STORE_HSID_BYTES], size_t *hsid_len_out);

/* Single-use consume: the code must exist, be unused and unexpired at `now`,
 * and its stored state_hash must equal `state_hash` (login-CSRF binding). On OK
 * it is marked used (one transaction) and the bound user/handle/hsid returned. */
store_status_t store_consume_login_code(store_t *s, const uint8_t code_hash[STORE_HASH_BYTES],
                                        const uint8_t state_hash[STORE_HASH_BYTES], int64_t now,
                                        uint8_t *user_id_out, size_t user_id_cap, size_t *user_id_len_out,
                                        uint8_t *handle_out, size_t handle_cap, size_t *handle_len_out);

/* --- recovery codes / enrollment tickets (V4-9d, spec §10.3) ---
 *
 * These replace V4-7's four primitives (store_add_recovery_code,
 * store_mark_recovery_used, store_add_ticket, store_consume_ticket), which
 * were added as "primitives; policy in V4-9" and could not be composed into a
 * correct caller: the adder returned no code_id, the marker required one, and
 * there was no way to enumerate a user's unused codes at all -- which is the
 * one thing RECOVERY-USE must do. §9.3 makes code issue and code use exactly
 * one transaction each, so the transaction boundary belongs HERE rather than
 * in a caller that could get it wrong; leaving the old pair in place would
 * have left a second, non-atomic way to do the same thing. */

/* Lockout state (§10.3: five failures lock recovery for one hour). Read-only
 * and cheap on purpose: the caller checks this BEFORE any Argon2id work, which
 * is what bounds the cost of a guessing attempt -- for the attacker and, since
 * the daemon is single-threaded, for every other connection too. */
store_status_t store_recovery_lock_state(const store_t *s,
                                         const uint8_t *user_id, size_t user_id_len,
                                         int64_t now, int *locked_out,
                                         int64_t *locked_until_out, int *fail_count_out);

/* Iterates the user's UNUSED codes, newest first. `fn` returns non-zero to
 * stop, which is how the verify loop stops at the first match. Nothing is
 * allocated: `pwhash_str` is borrowed for the duration of the callback. */
typedef int (*store_recovery_code_fn)(void *ctx, int64_t code_id, const char *pwhash_str);
store_status_t store_list_unused_recovery_codes(const store_t *s,
                                                const uint8_t *user_id, size_t user_id_len,
                                                store_recovery_code_fn fn, void *ctx);

/* ONE transaction (§9.3): marks every currently-unused code superseded, then
 * inserts `n` new ones. Superseding is what BOUNDS the verify loop at `n`
 * forever -- without it each re-issue would lengthen the loop, and the measured
 * worst case would mean nothing. Used codes are never deleted (§10.3), so the
 * superseded rows stay as history with used_from='superseded'.
 * When `clear_lockout` is non-zero (administrative RECOVERY-ISSUE, F436),
 * recovery_fail_count and recovery_locked_until are reset in the same
 * transaction. When zero (site RECOVERY-ISSUE, F814), the lockout is kept. */
store_status_t store_recovery_replace_ex(store_t *s, const uint8_t *user_id, size_t user_id_len,
                                         const char *const *pwhash_strs, size_t n,
                                         int64_t now, int clear_lockout, size_t *superseded_out);

/* Convenience wrapper calling store_recovery_replace_ex with clear_lockout=0. */
store_status_t store_recovery_replace(store_t *s, const uint8_t *user_id, size_t user_id_len,
                                      const char *const *pwhash_strs, size_t n,
                                      int64_t now, size_t *superseded_out);

/* ONE transaction (§9.3): marks `code_id` used -- only if it is still unused
 * AND belongs to `user_id` -- clears the lockout counters and inserts the
 * ticket. The Argon2id verification happens OUTSIDE this call by design:
 * holding a write transaction open across a second of KDF work would block
 * every other store operation for that second.
 * NOT_FOUND = already used, or not this user's code. */
store_status_t store_recovery_consume(store_t *s, int64_t code_id,
                                      const uint8_t *user_id, size_t user_id_len,
                                      const uint8_t ticket_hash[STORE_HASH_BYTES],
                                      int64_t now, int64_t expires_at);

/* The same, and when `revoke_all` is set, every active device of `user_id`
 * revoked (device row, active key, tokens, audit row each) INSIDE THE SAME
 * transaction (§10.3 revoke=all; Req 14; audit finding F93). *revoked_out,
 * when non-NULL, receives how many were revoked -- set only on success. */
store_status_t store_recovery_consume_ex(store_t *s, int64_t code_id,
                                         const uint8_t *user_id, size_t user_id_len,
                                         const uint8_t ticket_hash[STORE_HASH_BYTES],
                                         int64_t now, int64_t expires_at,
                                         int revoke_all, size_t *revoked_out);

/* ONE transaction: increments the failure count and, on reaching `threshold`,
 * sets recovery_locked_until = now + lock_seconds and resets the count, so a
 * user gets a fresh allowance once the lock expires rather than re-locking on
 * their next mistake. */
store_status_t store_recovery_note_failure(store_t *s, const uint8_t *user_id, size_t user_id_len,
                                           int64_t now, int threshold, int64_t lock_seconds,
                                           int *locked_out, int64_t *locked_until_out);

/* ONE transaction: consumes `ticket_hash` AND enrolls the device, with
 * enrolled_via='recovery'. Two separate calls would burn the ticket on a
 * pk-in-use typo, in the one moment the user is already locked out of
 * everything else. Req 7 still governs: a known handle presenting a different
 * key is CONFLICT and nothing is written -- the audit row enroll_device_locked
 * appends rolls back with the rest, unlike store_enroll_device's. The daemon
 * logs the refusal to its journal, which is Req 7's log (erratum 45, F98).
 * The ticket must belong to `expect_user`, and that is checked INSIDE the
 * transaction rather than by the caller afterwards -- by then it would already
 * be spent.
 * NOT_FOUND = unknown, expired, already-used, or another user's ticket -- all
 * indistinguishable by design, which is what §8's single `ticket-invalid`
 * code means. */
store_status_t store_enroll_via_ticket(store_t *s,
                                       const uint8_t ticket_hash[STORE_HASH_BYTES],
                                       const uint8_t *expect_user, size_t expect_user_len,
                                       const uint8_t *handle, size_t handle_len,
                                       const uint8_t pk[STORE_PK_BYTES],
                                       const uint8_t *label, size_t label_len,
                                       int64_t now);
/* The same, and whether anything was enrolled (F243): `*idempotent_out` is 1
 * when the handle already held exactly this key for this user, in which case
 * nothing was written and the ticket was NOT spent. May be NULL. */
store_status_t store_enroll_via_ticket_ex(store_t *s,
                                          const uint8_t ticket_hash[STORE_HASH_BYTES],
                                          const uint8_t *expect_user, size_t expect_user_len,
                                          const uint8_t *handle, size_t handle_len,
                                          const uint8_t pk[STORE_PK_BYTES],
                                          const uint8_t *label, size_t label_len,
                                          int64_t now, int *idempotent_out);

/* --- audit chain ------------------------------------------------------- */
/* Copies the current head MAC (all-zero if the log is empty). */
store_status_t store_audit_head_mac(const store_t *s, uint8_t out[STORE_AUDIT_MAC_BYTES]);
/* Walks the whole chain, recomputing every MAC from key_audit; returns
 * STORE_ERR_CORRUPT on the first mismatch or a broken prev_mac link, else OK. */
store_status_t store_audit_verify(const store_t *s);
/* The same walk, and what it established (F230): `verified_out` is the number
 * of entries that verified before the walk stopped -- all of them on OK, and
 * on a failure the entry that failed is number verified + 1 -- and `head_out`
 * is the MAC of the last entry that verified (all-zero if none did). Both come
 * from the one statement that did the verifying, so they describe one
 * snapshot of the chain. Either may be NULL. */
store_status_t store_audit_verify_report(const store_t *s, int64_t *verified_out,
                                         uint8_t head_out[STORE_AUDIT_MAC_BYTES]);
/* Is the chain's LAST entry one this store's key wrote? One row read and one
 * MAC, so the daemon can ask at every start (F229): a store beside the wrong
 * server key answers STORE_ERR_CORRUPT here, before anything is appended to
 * a chain this key cannot verify. OK for an empty chain. It is not
 * store_audit_verify: an entry altered anywhere but the end, and a chain cut
 * short, both pass. */
store_status_t store_audit_tail_check(const store_t *s);

/* --- backup ------------------------------------------------------------ */
/* Consistent snapshot via `VACUUM INTO` to `dest_path` (must not exist). */
store_status_t store_backup(store_t *s, const char *dest_path);

/* Incremental WAL-safe SQLite Online Backup (F549). Callers drive the copy
 * across event-loop turns with store_backup_step() so other connections keep
 * being served. Caller must finish or abort an active job before calling
 * store_close(s).
 *
 * Ownership contract:
 *   - store_backup_step() returning STORE_OK with *done_out == 0 keeps `job`
 *     alive; call store_backup_step() again or store_backup_abort().
 *   - store_backup_step() returning STORE_OK with *done_out == 1, or any
 *     error status, finalizes/cleans up (unlinking dest_path if created by
 *     this job) and frees `job`. */
#define STORE_BACKUP_STEP_PAGES 64
typedef struct store_backup_job store_backup_job_t;
store_status_t store_backup_begin(store_t *s, const char *dest_path,
                                  store_backup_job_t **out);
store_status_t store_backup_step(store_backup_job_t *job, int pages_per_step,
                                 int *done_out);
void store_backup_abort(store_backup_job_t *job);

/* V4-315, F541: `fn(ctx)` is called again and again while store_backup
 * copies, about every STORE_BACKUP_TICK_OPS steps of SQLite's machine, and at
 * no other time. The copy runs inside one call, for as long as the store is
 * large; this is how the daemon goes on telling systemd it is alive. NULL
 * (the default) calls nothing. The callback must not use the store. */
#define STORE_BACKUP_TICK_OPS 1000
typedef void (*store_tick_fn)(void *ctx);
void store_set_backup_tick(store_t *s, store_tick_fn fn, void *ctx);

#endif /* MLDSA_AUTHD_STORE_H */
