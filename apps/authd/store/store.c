#include "store.h"

#include <sys/stat.h>
#include <fcntl.h>
#include <errno.h>
#include <unistd.h>
#include "schema.sql.h"

#include <sqlite3.h>
#include <sodium.h>

#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "kex.h"
#include "secure_mem.h"
#include "mldsa_wrap.h"

/*
 * See store.h for the contract. Two things in here are load-bearing and are
 * spelled out rather than left to the reader:
 *
 * 1. EVERY mutation is wrapped in exactly one transaction (Req 14). The
 *    helpers tx_begin/tx_commit/tx_rollback are used by every operation that
 *    writes more than nothing, and `rotate` -- the only genuinely multi-row
 *    case -- supersedes the old key, inserts the new one, optionally drops
 *    tokens and appends the audit row inside a single BEGIN..COMMIT. A
 *    partially applied rotation is therefore impossible; the test-only fault
 *    hook below exists to prove that, not merely to assert it.
 *
 * 2. The audit MAC chain (§9.2.4) is
 *      mac_i = crypto_auth(key_audit, prev_mac || seq || at || event || 0x00 || fields)
 *    The spec leaves "fields" abstract; this implementation fixes it to an
 *    unambiguous, length-prefixed encoding (audit_mac_input below) so the MAC
 *    is injective over the row: no two distinct rows can produce the same MAC
 *    input by shifting a delimiter. The encoding is part of the on-disk format
 *    and must not change without a schema version bump.
 */

/* Test-only fault injection (the fuzz-only-RNG precedent): compiled in ONLY
 * when MLDSA_STORE_FAULT_HOOK is defined, which the test target does and no
 * normal build does. A test arms a countdown; when it reaches zero the next
 * fault point fails, simulating a crash mid-operation. */
#ifdef MLDSA_STORE_FAULT_HOOK
static int g_store_fault_countdown = -1; /* <0 disabled */
void store_fault_arm(int n_steps);       /* declared for the test; see store_test_hook.h */
void store_fault_arm(int n_steps) { g_store_fault_countdown = n_steps; }
static int store_fault_fire(void)
{
    if (g_store_fault_countdown < 0) {
        return 0;
    }
    if (g_store_fault_countdown == 0) {
        g_store_fault_countdown = -1;
        return 1;
    }
    g_store_fault_countdown--;
    return 0;
}
#define STORE_FAULT_POINT() (store_fault_fire())

/* A second, independent countdown over every WRITING step (V4-22c, CLAIMS
 * D14). The fault points above sit after one chosen write each; this fails
 * the n-th statement that writes, wherever it is, so a test can fault every
 * write of a mutation in turn. Every row write here is a prepared statement
 * (sqlite3_exec runs only BEGIN, COMMIT, ROLLBACK, the PRAGMAs and the DDL),
 * so wrapping sqlite3_step reaches all of them; COMMIT itself it cannot.
 * The fault is SQLITE_IOERR, never SQLITE_CONSTRAINT: enrollment commits on a
 * conflict by design (Req 7), and a fake one would commit half an enrollment.
 * The names keep "store_fault_arm" in them so tools/check_store_fault_hook.sh
 * finds them, and so proves them absent from what ships. */
static int g_store_write_fault = -1;          /* <0 disarmed */
void store_fault_arm_write(int n_writes);     /* fail the n-th writing step, 0 = the first */
int store_fault_arm_write_left(void);         /* -1 once it has fired, or when disarmed */
void store_fault_arm_write(int n_writes) { g_store_write_fault = n_writes; }
int store_fault_arm_write_left(void) { return g_store_write_fault; }
static int store_fault_step(sqlite3_stmt *st)
{
    if (g_store_write_fault >= 0 && !sqlite3_stmt_readonly(st)) {
        if (g_store_write_fault == 0) {
            g_store_write_fault = -1;
            return SQLITE_IOERR;
        }
        g_store_write_fault--;
    }
    return (sqlite3_step)(st);
}
#define sqlite3_step(st) store_fault_step(st)

/* A third countdown, over COMMITs (V4-23, audit F112), which the write hook
 * above cannot reach: COMMIT runs through sqlite3_exec. When it fires,
 * tx_commit fails WITHOUT running COMMIT, so the transaction is still open
 * -- what SQLite leaves behind when COMMIT returns SQLITE_BUSY. */
static int g_store_commit_fault = -1;         /* <0 disarmed */
void store_fault_arm_commit(int n_commits);   /* fail the n-th COMMIT, 0 = the next */
int store_fault_arm_commit_left(void);        /* -1 once it has fired, or when disarmed */
void store_fault_arm_commit(int n_commits) { g_store_commit_fault = n_commits; }
int store_fault_arm_commit_left(void) { return g_store_commit_fault; }
static int store_commit_fault_fire(void)
{
    if (g_store_commit_fault < 0) {
        return 0;
    }
    if (g_store_commit_fault == 0) {
        g_store_commit_fault = -1;
        return 1;
    }
    g_store_commit_fault--;
    return 0;
}
#define STORE_COMMIT_FAULT() (store_commit_fault_fire())

/* V4-59: an observer called between VACUUM INTO and the chmod after it, so a
 * test can read the backup's mode at the one moment the copy is complete and
 * nothing has tightened it yet -- the window F24's residue was about. */
typedef void (*store_backup_observer_t)(const char *dest_path);
static store_backup_observer_t g_store_backup_observer = NULL;
void store_fault_arm_backup_observer(store_backup_observer_t fn);
void store_fault_arm_backup_observer(store_backup_observer_t fn) { g_store_backup_observer = fn; }
#define STORE_BACKUP_OBSERVE(p) do { if (g_store_backup_observer != NULL) { g_store_backup_observer(p); } } while (0)

/* V4-397 (F636): fault hook for store_backup()'s parent directory sync.
 * Keeps "store_fault_arm" in the name so tools/check_store_fault_hook.sh
 * asserts it is absent from all shipped artifacts. */
static int g_store_dirsync_fault = 0;
void store_fault_arm_dirsync(int err);
void store_fault_arm_dirsync(int err) { g_store_dirsync_fault = err; }
static int store_dirsync_fault_take(void)
{
    const int e = g_store_dirsync_fault;
    g_store_dirsync_fault = 0;
    return e;
}
#else
#define STORE_FAULT_POINT() (0)
#define STORE_COMMIT_FAULT() (0)
#define STORE_BACKUP_OBSERVE(p) ((void)0)
#define store_dirsync_fault_take() (0)
#endif

struct store {
    sqlite3 *db;
    sqlite3_stmt *stmt_lookup_active;         /* cached hot-path lookup (F151) */
    uint8_t *key_audit;                       /* secure_mem, STORE_AUDIT_MAC_BYTES */
    uint8_t *key_log;                         /* secure_mem, STORE_LOG_KEY_BYTES */
    uint8_t store_id[STORE_STORE_ID_BYTES];
    uint8_t decoy_pk[STORE_PK_BYTES];
    int created;                              /* this open gave the store its id (F199) */
    store_tick_fn backup_tick;                /* called while a backup copies (F541); may be NULL */
    void *backup_tick_ctx;
};

#define AUDIT_LABEL "mldsa-authd/v1/audit-mac"
#define LOG_LABEL   "mldsa-authd/v1/log-pseudonym"
_Static_assert(STORE_LOG_KEY_BYTES >= crypto_generichash_KEYBYTES_MIN &&
               STORE_LOG_KEY_BYTES <= crypto_generichash_KEYBYTES_MAX, "key_log is a BLAKE2b key");
_Static_assert(STORE_PSEUDONYM_BYTES <= crypto_generichash_BYTES_MIN, "the pseudonym is a prefix of the hash");

const char *store_status_name(store_status_t st)
{
    switch (st) {
    case STORE_OK:            return "ok";
    case STORE_ERR_ARG:       return "bad-argument";
    case STORE_ERR_IO:        return "io";
    case STORE_ERR_DB:        return "database-error";
    case STORE_ERR_NOT_FOUND: return "not-found";
    case STORE_ERR_CONFLICT:  return "conflict";
    case STORE_ERR_STATE:     return "illegal-state";
    case STORE_ERR_SCHEMA:    return "unsupported-schema-version";
    case STORE_ERR_CRYPTO:    return "crypto-failure";
    case STORE_ERR_CORRUPT:   return "audit-chain-corrupt";
    case STORE_ERR_DAMAGED:   return "store-corrupt";
    default:                  return "unknown";
    }
}

/* --- small helpers ------------------------------------------------------ */

static int id_ok(const uint8_t *id, size_t len)
{
    return id != NULL && len >= 1u && len <= STORE_ID_MAX;
}

static int64_t now_unix(void)
{
    return (int64_t)time(NULL);
}

static store_status_t exec_simple(sqlite3 *db, const char *sql)
{
    char *err = NULL;
    if (sqlite3_exec(db, sql, NULL, NULL, &err) != SQLITE_OK) {
        sqlite3_free(err);
        return STORE_ERR_DB;
    }
    return STORE_OK;
}

static store_status_t tx_begin(store_t *s)  { return exec_simple(s->db, "BEGIN IMMEDIATE;"); }
static void           tx_rollback(store_t *s) { (void)exec_simple(s->db, "ROLLBACK;"); }

/* A COMMIT that fails may leave its transaction open -- SQLite documents
 * that for SQLITE_BUSY -- or may already be rolled back, as SQLite did for
 * every I/O failure V4-23 tried. Either way, ROLLBACK (harmless when nothing
 * is open, and what SQLite advises): a handle left inside the transaction
 * fails every later BEGIN, and holds the write lock against every other
 * connection until it closes (audit F112). */
static store_status_t tx_commit(store_t *s)
{
    if (STORE_COMMIT_FAULT() || exec_simple(s->db, "COMMIT;") != STORE_OK) {
        tx_rollback(s);
        return STORE_ERR_DB;
    }
    return STORE_OK;
}

static const char *role_text(store_role_t r) { return r == STORE_ROLE_OPERATOR ? "operator" : "user"; }

static store_status_t role_from_text(const unsigned char *t, store_role_t *out)
{
    if (t == NULL) {
        return STORE_ERR_DB;
    }
    if (strcmp((const char *)t, "operator") == 0) { *out = STORE_ROLE_OPERATOR; return STORE_OK; }
    if (strcmp((const char *)t, "user") == 0)     { *out = STORE_ROLE_USER;     return STORE_OK; }
    return STORE_ERR_DB;
}

/* Copies a blob column into a caller buffer with an explicit capacity. */
static store_status_t copy_blob_col(sqlite3_stmt *st, int col, uint8_t *out, size_t cap, size_t *out_len)
{
    const void *p = sqlite3_column_blob(st, col);
    int n = sqlite3_column_bytes(st, col);
    if (n < 0 || (size_t)n > cap) {
        return STORE_ERR_DB;
    }
    if (out != NULL && n > 0 && p != NULL) {
        memcpy(out, p, (size_t)n);
    }
    if (out_len != NULL) {
        *out_len = (size_t)n;
    }
    return STORE_OK;
}

/* F643 (V4-338): an audit row is what its MAC was made over only if each
 * column is stored as the type it was written as. The readers below asked
 * SQLite for an integer or a string and took what its conversions gave: `at`
 * stored as the text '1795129632 (really 1999)' converts to the same number,
 * and a `detail` or `event` with a NUL in it reads as far as the NUL. So a
 * row could be made to SAY something else to every other reader of the file
 * -- the sqlite3 shell, an export -- and the chain still verified, same
 * head. Asked BEFORE any column is read: reading one converts it, and the
 * type reported afterwards is the converted one. `with_macs` is 0 for the
 * reader that selects the first six columns only. */
static int audit_text_ok(sqlite3_stmt *st, int col, int may_be_null)
{
    const int t = sqlite3_column_type(st, col);
    if (t == SQLITE_NULL) {
        return may_be_null;
    }
    if (t != SQLITE_TEXT) {
        return 0;
    }
    const unsigned char *p = sqlite3_column_text(st, col);
    const int n = sqlite3_column_bytes(st, col);
    return p != NULL && n >= 0 && strlen((const char *)p) == (size_t)n;
}

static int audit_blob_ok(sqlite3_stmt *st, int col, int may_be_null)
{
    const int t = sqlite3_column_type(st, col);
    return t == SQLITE_BLOB || (may_be_null && t == SQLITE_NULL);
}

static int audit_row_shape_ok(sqlite3_stmt *st, int with_macs)
{
    if (sqlite3_column_type(st, 0) != SQLITE_INTEGER || sqlite3_column_type(st, 1) != SQLITE_INTEGER) {
        return 0;
    }
    if (!audit_blob_ok(st, 3, 1) || !audit_blob_ok(st, 4, 1)) {
        return 0;
    }
    if (with_macs && (!audit_blob_ok(st, 6, 0) || !audit_blob_ok(st, 7, 0))) {
        return 0;
    }
    return audit_text_ok(st, 2, 0) && audit_text_ok(st, 5, 0);   /* F655: the writer never stored a NULL */
}

static void be64(uint8_t out[8], int64_t v)
{
    uint64_t u = (uint64_t)v;
    for (int i = 7; i >= 0; i--) { out[i] = (uint8_t)(u & 0xffu); u >>= 8; }
}

/* --- audit chain -------------------------------------------------------- */

/* Builds the MAC input: prev_mac(32) || seq(8 BE) || at(8 BE) || event || 0x00
 * || u8 user_id_len || user_id || u8 handle_len || handle
 * || u16 detail_len (BE) || detail. Every variable field is length-prefixed,
 * so the encoding is injective (see the file header). Returns the length, or
 * 0 if the row does not fit the caller's buffer. */
static size_t audit_mac_input(uint8_t *buf, size_t cap,
                              const uint8_t prev_mac[STORE_AUDIT_MAC_BYTES],
                              int64_t seq, int64_t at, const char *event,
                              const uint8_t *user_id, size_t user_id_len,
                              const uint8_t *handle, size_t handle_len,
                              const char *detail)
{
    size_t ev_len = (event != NULL) ? strlen(event) : 0u;
    size_t de_len = (detail != NULL) ? strlen(detail) : 0u;
    if (user_id_len > 255u || handle_len > 255u || de_len > 0xffffu) {
        return 0u;
    }
    size_t need = STORE_AUDIT_MAC_BYTES + 8u + 8u + ev_len + 1u
                + 1u + user_id_len + 1u + handle_len + 2u + de_len;
    if (need > cap) {
        return 0u;
    }
    size_t o = 0;
    memcpy(buf + o, prev_mac, STORE_AUDIT_MAC_BYTES); o += STORE_AUDIT_MAC_BYTES;
    be64(buf + o, seq); o += 8u;
    be64(buf + o, at);  o += 8u;
    if (ev_len > 0u) { memcpy(buf + o, event, ev_len); o += ev_len; }
    buf[o++] = 0x00u;
    buf[o++] = (uint8_t)user_id_len;
    if (user_id_len > 0u) { memcpy(buf + o, user_id, user_id_len); o += user_id_len; }
    buf[o++] = (uint8_t)handle_len;
    if (handle_len > 0u) { memcpy(buf + o, handle, handle_len); o += handle_len; }
    buf[o++] = (uint8_t)((de_len >> 8) & 0xffu);
    buf[o++] = (uint8_t)(de_len & 0xffu);
    if (de_len > 0u) { memcpy(buf + o, detail, de_len); o += de_len; }
    return o;
}

/* Reads the current head (seq, mac). seq 0 and an all-zero mac when empty. */
static store_status_t audit_head(const store_t *s, int64_t *seq_out, uint8_t mac_out[STORE_AUDIT_MAC_BYTES])
{
    sqlite3_stmt *st = NULL;
    store_status_t r = STORE_OK;
    memset(mac_out, 0, STORE_AUDIT_MAC_BYTES);
    *seq_out = 0;
    if (sqlite3_prepare_v2(s->db, "SELECT seq, mac FROM audit ORDER BY seq DESC LIMIT 1;", -1, &st, NULL) != SQLITE_OK) {
        return STORE_ERR_DB;
    }
    int rc = sqlite3_step(st);
    if (rc == SQLITE_ROW) {
        *seq_out = sqlite3_column_int64(st, 0);
        size_t n = 0;
        r = copy_blob_col(st, 1, mac_out, STORE_AUDIT_MAC_BYTES, &n);
        if (r == STORE_OK && n != STORE_AUDIT_MAC_BYTES) {
            r = STORE_ERR_CORRUPT;
        }
    } else if (rc != SQLITE_DONE) {
        r = STORE_ERR_DB;
    }
    sqlite3_finalize(st);
    return r;
}

/* V4-397 (F908): format audit detail for revocation/disable/enable as `<by>`
 * or `<by>:<sanitized-reason>`, capped at 96 chars (+ NUL = 97 bytes, matching
 * localapi.c's detail word[97]). Sanitized reason allows printable ASCII
 * 0x21..0x7e excluding '='; all other bytes become '.'. */
#define STORE_AUDIT_DETAIL_MAX 96u

static void format_audit_detail(char out[STORE_AUDIT_DETAIL_MAX + 1u],
                                const char *by, const uint8_t *reason, size_t reason_len)
{
    size_t n = 0;
    const char *src = (by != NULL) ? by : "";
    for (; src[0] != '\0' && n < STORE_AUDIT_DETAIL_MAX; src++) {
        out[n++] = src[0];
    }
    if (reason != NULL && reason_len > 0u && n + 1u < STORE_AUDIT_DETAIL_MAX) {
        out[n++] = ':';
        for (size_t i = 0; i < reason_len && n < STORE_AUDIT_DETAIL_MAX; i++) {
            const unsigned char ch = reason[i];
            out[n++] = (ch > 0x20u && ch <= 0x7eu && ch != '=') ? (char)ch : '.';
        }
    }
    out[n] = '\0';
}

/* Appends one audit row. MUST be called inside the caller's transaction.
 * `now` is the clock that transaction's other columns were written with, so a
 * primitive driven by the caller's clock records its audit row at the same
 * time as everything else it wrote (audit finding F45). */
static store_status_t audit_append(store_t *s, const char *event,
                                   const uint8_t *user_id, size_t user_id_len,
                                   const uint8_t *handle, size_t handle_len,
                                   const char *detail, int64_t now)
{
    int64_t prev_seq = 0;
    uint8_t prev_mac[STORE_AUDIT_MAC_BYTES];
    store_status_t r = audit_head(s, &prev_seq, prev_mac);
    if (r != STORE_OK) {
        return r;
    }
    int64_t seq = prev_seq + 1;
    int64_t at = now;

    uint8_t inbuf[1024];
    size_t in_len = audit_mac_input(inbuf, sizeof inbuf, prev_mac, seq, at, event,
                                    user_id, user_id_len, handle, handle_len, detail);
    if (in_len == 0u) {
        return STORE_ERR_ARG;
    }
    uint8_t mac[STORE_AUDIT_MAC_BYTES];
    if (crypto_auth(mac, inbuf, in_len, s->key_audit) != 0) {
        sodium_memzero(inbuf, sizeof inbuf);
        return STORE_ERR_CRYPTO;
    }
    sodium_memzero(inbuf, sizeof inbuf);

    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(s->db,
            "INSERT INTO audit(seq, at, event, user_id, handle, detail, prev_mac, mac)"
            " VALUES(?1,?2,?3,?4,?5,?6,?7,?8);", -1, &st, NULL) != SQLITE_OK) {
        return STORE_ERR_DB;
    }
    r = STORE_OK;
    if (sqlite3_bind_int64(st, 1, seq) != SQLITE_OK ||
        sqlite3_bind_int64(st, 2, at) != SQLITE_OK ||
        sqlite3_bind_text(st, 3, event ? event : "", -1, SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_bind_blob(st, 4, user_id, (int)user_id_len, SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_bind_blob(st, 5, handle, (int)handle_len, SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_bind_text(st, 6, detail ? detail : "", -1, SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_bind_blob(st, 7, prev_mac, (int)STORE_AUDIT_MAC_BYTES, SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_bind_blob(st, 8, mac, (int)STORE_AUDIT_MAC_BYTES, SQLITE_TRANSIENT) != SQLITE_OK) {
        r = STORE_ERR_DB;
    } else if (sqlite3_step(st) != SQLITE_DONE) {
        r = STORE_ERR_DB;
    } else if (sqlite3_changes(s->db) != 1) {
        r = STORE_ERR_DB;       /* F653: a row that was not written was not appended */
    }
    sqlite3_finalize(st);
    return r;
}

store_status_t store_audit_head_mac(const store_t *s, uint8_t out[STORE_AUDIT_MAC_BYTES])
{
    if (s == NULL || out == NULL) {
        return STORE_ERR_ARG;
    }
    int64_t seq = 0;
    return audit_head(s, &seq, out);
}

store_status_t store_audit_verify(const store_t *s)
{
    return store_audit_verify_report(s, NULL, NULL);
}

store_status_t store_audit_verify_report(const store_t *s, int64_t *verified_out,
                                         uint8_t head_out[STORE_AUDIT_MAC_BYTES])
{
    if (verified_out != NULL) { *verified_out = 0; }
    if (head_out != NULL) { memset(head_out, 0, STORE_AUDIT_MAC_BYTES); }
    if (s == NULL) {
        return STORE_ERR_ARG;
    }
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(s->db,
            "SELECT seq, at, event, user_id, handle, detail, prev_mac, mac FROM audit ORDER BY seq ASC;",
            -1, &st, NULL) != SQLITE_OK) {
        return STORE_ERR_DB;
    }
    uint8_t running[STORE_AUDIT_MAC_BYTES];
    memset(running, 0, sizeof running);
    int64_t expect_seq = 1;
    store_status_t r = STORE_OK;
    int rc;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        if (!audit_row_shape_ok(st, 1)) { r = STORE_ERR_CORRUPT; break; }   /* F643 */
        int64_t seq = sqlite3_column_int64(st, 0);
        int64_t at = sqlite3_column_int64(st, 1);
        const unsigned char *event = sqlite3_column_text(st, 2);
        const unsigned char *detail = sqlite3_column_text(st, 5);
        uint8_t uid[STORE_ID_MAX], hnd[STORE_ID_MAX];
        size_t uid_len = 0, hnd_len = 0;
        uint8_t stored_prev[STORE_AUDIT_MAC_BYTES], stored_mac[STORE_AUDIT_MAC_BYTES];
        size_t n_prev = 0, n_mac = 0;

        if (seq != expect_seq) { r = STORE_ERR_CORRUPT; break; }          /* gap or reorder */
        if (copy_blob_col(st, 3, uid, sizeof uid, &uid_len) != STORE_OK ||
            copy_blob_col(st, 4, hnd, sizeof hnd, &hnd_len) != STORE_OK ||
            copy_blob_col(st, 6, stored_prev, sizeof stored_prev, &n_prev) != STORE_OK ||
            copy_blob_col(st, 7, stored_mac, sizeof stored_mac, &n_mac) != STORE_OK) {
            r = STORE_ERR_CORRUPT; break;
        }
        if (n_prev != STORE_AUDIT_MAC_BYTES || n_mac != STORE_AUDIT_MAC_BYTES) { r = STORE_ERR_CORRUPT; break; }
        /* the chain link: this row's prev_mac must be the previous row's mac */
        if (sodium_memcmp(stored_prev, running, STORE_AUDIT_MAC_BYTES) != 0) { r = STORE_ERR_CORRUPT; break; }

        uint8_t inbuf[1024];
        size_t in_len = audit_mac_input(inbuf, sizeof inbuf, stored_prev, seq, at,
                                        (const char *)event, uid, uid_len, hnd, hnd_len,
                                        (const char *)detail);
        if (in_len == 0u) { r = STORE_ERR_CORRUPT; break; }
        uint8_t want[STORE_AUDIT_MAC_BYTES];
        int mac_rc = crypto_auth(want, inbuf, in_len, s->key_audit);
        sodium_memzero(inbuf, sizeof inbuf);
        if (mac_rc != 0) { r = STORE_ERR_CRYPTO; break; }
        if (sodium_memcmp(want, stored_mac, STORE_AUDIT_MAC_BYTES) != 0) { r = STORE_ERR_CORRUPT; break; }

        memcpy(running, stored_mac, STORE_AUDIT_MAC_BYTES);
        expect_seq++;
    }
    if (r == STORE_OK && rc != SQLITE_DONE && rc != SQLITE_ROW) {
        r = STORE_ERR_DB;
    }
    sqlite3_finalize(st);
    /* What was verified, from the one statement that verified it (F230): the
     * entries before the first that failed, and the MAC of the last of them. */
    if (verified_out != NULL) { *verified_out = expect_seq - 1; }
    if (head_out != NULL) { memcpy(head_out, running, STORE_AUDIT_MAC_BYTES); }
    return r;
}

store_status_t store_audit_tail_check(const store_t *s)
{
    if (s == NULL) {
        return STORE_ERR_ARG;
    }
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(s->db,
            "SELECT seq, at, event, user_id, handle, detail, prev_mac, mac FROM audit "
            "ORDER BY seq DESC LIMIT 1;", -1, &st, NULL) != SQLITE_OK) {
        return STORE_ERR_DB;
    }
    store_status_t r = STORE_OK;
    const int rc = sqlite3_step(st);
    if (rc == SQLITE_ROW && !audit_row_shape_ok(st, 1)) {
        r = STORE_ERR_CORRUPT;                                               /* F643 */
    } else if (rc == SQLITE_ROW) {
        const int64_t seq = sqlite3_column_int64(st, 0);
        const int64_t at = sqlite3_column_int64(st, 1);
        const unsigned char *event = sqlite3_column_text(st, 2);
        const unsigned char *detail = sqlite3_column_text(st, 5);
        uint8_t uid[STORE_ID_MAX], hnd[STORE_ID_MAX];
        size_t uid_len = 0, hnd_len = 0, n_prev = 0, n_mac = 0;
        uint8_t stored_prev[STORE_AUDIT_MAC_BYTES], stored_mac[STORE_AUDIT_MAC_BYTES];
        uint8_t inbuf[1024], want[STORE_AUDIT_MAC_BYTES];
        size_t in_len = 0;
        if (copy_blob_col(st, 3, uid, sizeof uid, &uid_len) != STORE_OK ||
            copy_blob_col(st, 4, hnd, sizeof hnd, &hnd_len) != STORE_OK ||
            copy_blob_col(st, 6, stored_prev, sizeof stored_prev, &n_prev) != STORE_OK ||
            copy_blob_col(st, 7, stored_mac, sizeof stored_mac, &n_mac) != STORE_OK ||
            n_prev != STORE_AUDIT_MAC_BYTES || n_mac != STORE_AUDIT_MAC_BYTES ||
            (in_len = audit_mac_input(inbuf, sizeof inbuf, stored_prev, seq, at, (const char *)event,
                                      uid, uid_len, hnd, hnd_len, (const char *)detail)) == 0u) {
            r = STORE_ERR_CORRUPT;
        } else if (crypto_auth(want, inbuf, in_len, s->key_audit) != 0) {
            r = STORE_ERR_CRYPTO;
        } else if (sodium_memcmp(want, stored_mac, STORE_AUDIT_MAC_BYTES) != 0) {
            r = STORE_ERR_CORRUPT;
        }
        sodium_memzero(inbuf, sizeof inbuf);
    } else if (rc != SQLITE_DONE) {
        r = STORE_ERR_DB;
    }
    sqlite3_finalize(st);
    return r;
}

/* --- open / close ------------------------------------------------------- */

static store_status_t meta_get(sqlite3 *db, const char *key, uint8_t *out, size_t cap, size_t *out_len, int *found)
{
    sqlite3_stmt *st = NULL;
    *found = 0;
    if (sqlite3_prepare_v2(db, "SELECT value FROM meta WHERE key=?1;", -1, &st, NULL) != SQLITE_OK) {
        return STORE_ERR_DB;
    }
    store_status_t r = STORE_OK;
    if (sqlite3_bind_text(st, 1, key, -1, SQLITE_TRANSIENT) != SQLITE_OK) {
        r = STORE_ERR_DB;
    } else {
        int rc = sqlite3_step(st);
        if (rc == SQLITE_ROW) {
            *found = 1;
            r = copy_blob_col(st, 0, out, cap, out_len);
        } else if (rc != SQLITE_DONE) {
            r = STORE_ERR_DB;
        }
    }
    sqlite3_finalize(st);
    return r;
}

static store_status_t meta_put(sqlite3 *db, const char *key, const uint8_t *val, size_t len)
{
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, "INSERT OR REPLACE INTO meta(key,value) VALUES(?1,?2);", -1, &st, NULL) != SQLITE_OK) {
        return STORE_ERR_DB;
    }
    store_status_t r = STORE_OK;
    if (sqlite3_bind_text(st, 1, key, -1, SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_bind_blob(st, 2, val, (int)len, SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_step(st) != SQLITE_DONE) {
        r = STORE_ERR_DB;
    }
    sqlite3_finalize(st);
    return r;
}

/* How long a handle waits for another connection's lock before a statement
 * fails (V4-109, F192). The daemon is one thread, so its wait is short: an
 * offline tool holds the write lock for one small transaction at open. An
 * offline tool can afford to wait out a busy daemon. Without either, the two
 * collided as `database-error` on one side and `ERR code=internal` on the
 * other. */
#define STORE_BUSY_MS_DAEMON  250
#define STORE_BUSY_MS_OFFLINE 5000

static store_status_t has_meta_table(sqlite3 *db, int *found)
{
    sqlite3_stmt *st = NULL;
    *found = 0;
    if (sqlite3_prepare_v2(db, "SELECT 1 FROM sqlite_master WHERE type='table' AND name='meta';",
                           -1, &st, NULL) != SQLITE_OK) {
        return STORE_ERR_DB;
    }
    const int rc = sqlite3_step(st);
    sqlite3_finalize(st);
    if (rc == SQLITE_ROW) { *found = 1; return STORE_OK; }
    return (rc == SQLITE_DONE) ? STORE_OK : STORE_ERR_DB;
}

/* F653 (V4-339): the store's SHAPE is checked at every open, and nothing in
 * the file runs.
 *
 * The audit chain's MACs say that the rows are the ones this daemon wrote.
 * They say nothing of what the file does when the daemon writes the next
 * one. Review 85 planted three things in a store, each with one write and
 * without the server key, and ran the library against them:
 *   - a TRIGGER that drops every `device-revoke` row before it is inserted:
 *     the revocation answers OK, no row is written, later rows chain to the
 *     head before it, and the chain verifies over a history with the
 *     revocation missing -- a valid extension of every head recorded off the
 *     host, which a truncation is not;
 *   - TRIGGERs that set a revoked device's status back: the revoke answers
 *     OK, is audited, and does nothing;
 *   - a VIEW named `audit` over the real table, renamed: verification sees
 *     the rows the view lets through and every later append is discarded.
 * And, with the table redefined so that `seq` has an index of its own, an
 * index that omits a forged row: the chain's readers walk the index and
 * every other reader of the file sees the row (F654).
 *
 * So: triggers and views are switched off on the connection, and the objects
 * in the file -- every table, index, trigger and view, each with the text
 * that defines it -- must be exactly those the schema above makes in an
 * empty database (V4-341: the definitions; V4-339 compared names and column
 * lists, and review 86 opened stores with their constraints taken out). A
 * store that differs is STORE_ERR_DAMAGED: it is not this daemon's store. */
static store_status_t schema_describe(sqlite3 *db, sqlite3_str *out)
{
    static const char *const Q[] = {
        /* F661 (V4-341): with each object's own CREATE text. Names and
         * column lists alone let through a table with its CHECKs and
         * REFERENCES taken out, the one-active-key index made non-unique or
         * given another WHERE, and a foreign key planted with ON DELETE
         * CASCADE -- which is run with triggers off (F663). The text is the
         * file's against that of an empty database the SAME statements have
         * just made in the same library, so it is equal unless someone
         * changed it; the statements have not changed since the first store
         * (V4-7).
         * F660: SQLite's own tables are not ours to judge. `ANALYZE` or
         * `PRAGMA optimize` leaves sqlite_stat1 (and sqlite_stat4 in a
         * library built for it), a dropped AUTOINCREMENT table leaves
         * sqlite_sequence; none holds anything that runs, and V4-339
         * refused the whole store for them.
         * F667 (V4-342): THOSE THREE, each with the definition SQLite gives
         * it, and nothing else. V4-341 let through every table whose name
         * began `sqlite_`, on the ground that nobody can create one. With
         * `PRAGMA writable_schema` anybody who can write the file can
         * rename one: review 87 hid a table with a foreign key into
         * `tokens` that way, the store opened and verified, and every
         * revoke, logout and sweep then failed. */
        "SELECT type, name, tbl_name, ifnull(sql, '') FROM sqlite_master "
        "WHERE NOT (type = 'table' AND tbl_name = name AND ("
        "(name = 'sqlite_stat1' AND sql = 'CREATE TABLE sqlite_stat1(tbl,idx,stat)') OR "
        "(name = 'sqlite_stat4' AND sql = 'CREATE TABLE sqlite_stat4(tbl,idx,neq,nlt,ndlt,sample)') OR "
        "(name = 'sqlite_sequence' AND sql = 'CREATE TABLE sqlite_sequence(name,seq)'))) "
        "ORDER BY type, name;",
    };
    for (size_t q = 0; q < sizeof Q / sizeof Q[0]; q++) {
        sqlite3_stmt *st = NULL;
        if (sqlite3_prepare_v2(db, Q[q], -1, &st, NULL) != SQLITE_OK) {
            return STORE_ERR_DB;
        }
        int rc;
        /* (sqlite3_step): the store's fault hook counts the steps that
         * write, and these read. */
        while ((rc = (sqlite3_step)(st)) == SQLITE_ROW) {
            const int n = sqlite3_column_count(st);
            for (int c = 0; c < n; c++) {
                const unsigned char *t = sqlite3_column_text(st, c);
                sqlite3_str_appendf(out, "%d:%s|", sqlite3_column_bytes(st, c), t != NULL ? (const char *)t : "");
            }
            sqlite3_str_appendchar(out, 1, '\n');
        }
        sqlite3_finalize(st);
        if (rc != SQLITE_DONE) {
            return STORE_ERR_DB;
        }
    }
    return (sqlite3_str_errcode(out) == SQLITE_OK) ? STORE_OK : STORE_ERR_DB;
}

/* F660: WHICH object is the first that differs, for the person reading
 * `store-corrupt`. Printable ASCII only, and short: it is the file's text.
 *
 * F670 (V4-342): said as "has" or "lacks", with the object's type and name.
 * The first form printed the file's line at the first differing byte, in
 * the encoding below. For an object that was MISSING that is the next
 * object the file does have, which is not altered at all: a dropped
 * one_active_key was reported as sqlite_autoindex_device_keys_1. Both
 * descriptions are sorted by type and name, so the lines are walked as a
 * merge: where ours sorts first, the file lacks it. */
static char g_shape_note[160];

const char *store_shape_note(void) { return g_shape_note; }

/* One line of a description is "len:type|len:name|len:tbl|len:sql|". Copies
 * "type name" out of it, printable; returns the length of the line. */
static size_t shape_line(const char *line, char *out, size_t cap)
{
    size_t len = 0;
    while (line[len] != '\0' && line[len] != '\n') { len++; }
    size_t o = 0, i = 0;
    for (int field = 0; field < 2 && i < len; field++) {
        size_t n = 0;
        while (i < len && line[i] >= '0' && line[i] <= '9') { n = n * 10u + (size_t)(line[i] - '0'); i++; }
        if (i < len && line[i] == ':') { i++; }
        if (field == 1 && o + 1u < cap) { out[o++] = ' '; }
        for (size_t k = 0; k < n && i < len; k++, i++) {
            const unsigned char c = (unsigned char)line[i];
            if (o + 1u < cap) { out[o++] = (c >= 0x20u && c <= 0x7eu) ? (char)c : '?'; }
        }
        if (i < len && line[i] == '|') { i++; }
    }
    out[o] = '\0';
    return len;
}

static void shape_note_set(const char *file, const char *ours)
{
    char f[72], o[72];
    for (;;) {
        const size_t fl = shape_line(file, f, sizeof f), ol = shape_line(ours, o, sizeof o);
        const int f_end = (fl == 0u), o_end = (ol == 0u);
        if (f_end && o_end) {
            (void)snprintf(g_shape_note, sizeof g_shape_note, "nothing that can be named");
            return;
        }
        if (!f_end && !o_end && fl == ol && memcmp(file, ours, fl) == 0) {
            file += fl + ((file[fl] == '\n') ? 1u : 0u);
            ours += ol + ((ours[ol] == '\n') ? 1u : 0u);
            continue;
        }
        const int cmp = f_end ? 1 : (o_end ? -1 : strcmp(f, o));
        if (cmp == 0) {
            (void)snprintf(g_shape_note, sizeof g_shape_note, "it has %s, defined otherwise than this build defines it", f);
        } else if (cmp < 0) {
            (void)snprintf(g_shape_note, sizeof g_shape_note, "it has %s, which this build does not make", f);
        } else {
            (void)snprintf(g_shape_note, sizeof g_shape_note, "it lacks %s", o);
        }
        return;
    }
}

static store_status_t schema_is_ours(sqlite3 *db)
{
    g_shape_note[0] = '\0';
    sqlite3 *ref = NULL;
    store_status_t r = STORE_ERR_DB;
    char *a = NULL, *b = NULL;
    if (sqlite3_open_v2(":memory:", &ref, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_MEMORY,
                        NULL) == SQLITE_OK &&
        sqlite3_exec(ref, STORE_SCHEMA_SQL, NULL, NULL, NULL) == SQLITE_OK) {
        sqlite3_str *sa = sqlite3_str_new(db), *sb = sqlite3_str_new(ref);
        const store_status_t ra = schema_describe(db, sa), rb = schema_describe(ref, sb);
        a = sqlite3_str_finish(sa);
        b = sqlite3_str_finish(sb);
        if (ra == STORE_OK && rb == STORE_OK && b != NULL) {
            /* sqlite3_str_finish() gives NULL for a string nothing was
             * appended to, and a file with no object in it describes itself
             * so. V4-342 took the description's closing mark away and such a
             * file became a database error; a reader's older gate, removed
             * in V4-343, was all that hid it. (A failed allocation is not
             * taken for emptiness: schema_describe has asked the string's
             * error code before this.) */
            const char *fa = (a != NULL) ? a : "";
            r = (strcmp(fa, b) == 0) ? STORE_OK : STORE_ERR_DAMAGED;
            if (r != STORE_OK) { shape_note_set(fa, b); }
        }
    }
    sqlite3_free(a);
    sqlite3_free(b);
    if (ref != NULL) { (void)sqlite3_close(ref); }
    return r;
}

/* Nothing stored in the file is run, and the schema is not writable through
 * this connection (F653). */
static store_status_t connection_harden(sqlite3 *db)
{
    int on = -1;
    if (sqlite3_db_config(db, SQLITE_DBCONFIG_ENABLE_TRIGGER, 0, &on) != SQLITE_OK || on != 0 ||
        sqlite3_db_config(db, SQLITE_DBCONFIG_ENABLE_VIEW, 0, &on) != SQLITE_OK || on != 0 ||
        sqlite3_db_config(db, SQLITE_DBCONFIG_DEFENSIVE, 1, &on) != SQLITE_OK || on != 1 ||
        sqlite3_db_config(db, SQLITE_DBCONFIG_TRUSTED_SCHEMA, 0, &on) != SQLITE_OK || on != 0) {
        return STORE_ERR_DB;
    }
    return STORE_OK;
}

/* F668: is there a row in any of the schema's tables? Asked once the shape
 * is known to be ours, so the names are there. */
static store_status_t rows_none(sqlite3 *db, int *none)
{
    sqlite3_stmt *st = NULL;
    *none = 0;
    if (sqlite3_prepare_v2(db,
            "SELECT EXISTS(SELECT 1 FROM meta) + EXISTS(SELECT 1 FROM users) + EXISTS(SELECT 1 FROM devices) + "
            "EXISTS(SELECT 1 FROM device_keys) + EXISTS(SELECT 1 FROM login_codes) + EXISTS(SELECT 1 FROM tokens) + "
            "EXISTS(SELECT 1 FROM recovery_codes) + EXISTS(SELECT 1 FROM enroll_tickets) + EXISTS(SELECT 1 FROM audit);",
            -1, &st, NULL) != SQLITE_OK) {
        return STORE_ERR_DB;
    }
    const int rc = (sqlite3_step)(st);
    if (rc == SQLITE_ROW) { *none = (sqlite3_column_int(st, 0) == 0); }
    sqlite3_finalize(st);
    return (rc == SQLITE_ROW) ? STORE_OK : STORE_ERR_DB;
}

/* F681 (V4-344): does the file hold exactly what a creating open leaves --
 * the three meta values and no other row? */
static store_status_t rows_as_created(sqlite3 *db, int *yes)
{
    sqlite3_stmt *st = NULL;
    *yes = 0;
    if (sqlite3_prepare_v2(db,
            "SELECT (SELECT count(*) FROM meta) = 3 AND "
            "(SELECT count(*) FROM meta WHERE key IN ('schema_version','store_id','decoy_pk')) = 3 AND "
            "EXISTS(SELECT 1 FROM users) + EXISTS(SELECT 1 FROM devices) + EXISTS(SELECT 1 FROM device_keys) + "
            "EXISTS(SELECT 1 FROM login_codes) + EXISTS(SELECT 1 FROM tokens) + EXISTS(SELECT 1 FROM recovery_codes) + "
            "EXISTS(SELECT 1 FROM enroll_tickets) + EXISTS(SELECT 1 FROM audit) = 0;",
            -1, &st, NULL) != SQLITE_OK) {
        return STORE_ERR_DB;
    }
    const int rc = (sqlite3_step)(st);
    if (rc == SQLITE_ROW) { *yes = (sqlite3_column_int(st, 0) == 1); }
    sqlite3_finalize(st);
    return (rc == SQLITE_ROW) ? STORE_OK : STORE_ERR_DB;
}

/* F680 (V4-344): a file that holds rows and lacks one of the store's three
 * meta values. Asked BEFORE the journal mode is touched, and said. */
static store_status_t meta_whole(sqlite3 *db, int *whole)
{
    sqlite3_stmt *st = NULL;
    *whole = 0;
    if (sqlite3_prepare_v2(db,
            "SELECT count(*) FROM meta WHERE key IN ('schema_version','store_id','decoy_pk');",
            -1, &st, NULL) != SQLITE_OK) {
        return STORE_ERR_DB;
    }
    const int rc = (sqlite3_step)(st);
    if (rc == SQLITE_ROW) { *whole = (sqlite3_column_int(st, 0) == 3); }
    sqlite3_finalize(st);
    return (rc == SQLITE_ROW) ? STORE_OK : STORE_ERR_DB;
}

static store_status_t count_objects(sqlite3 *db, int *n)
{
    sqlite3_stmt *st = NULL;
    *n = 0;
    if (sqlite3_prepare_v2(db, "SELECT count(*) FROM sqlite_master;", -1, &st, NULL) != SQLITE_OK) {
        return STORE_ERR_DB;
    }
    const int rc = (sqlite3_step)(st);
    if (rc == SQLITE_ROW) { *n = sqlite3_column_int(st, 0); }
    sqlite3_finalize(st);
    /* A file that is not a database at all fails here, as it did at the
     * first statement before: STORE_ERR_DB, which the callers already name. */
    return (rc == SQLITE_ROW) ? STORE_OK : STORE_ERR_DB;
}

/* Which stored schema versions this build opens: 1 up to its own, as eight
 * big-endian bytes. Anything else is STORE_ERR_SCHEMA. `ver` must be 8 bytes
 * of storage, zero-filled beyond `len`, so a short value is never read
 * together with stack bytes even if the length check went.
 *
 * Unsigned (V4-213, F291): built up in an int64_t, a value with its top bit
 * set overflowed the shift, came out negative, and passed
 * `v > STORE_SCHEMA_VERSION` as an older store. Version 0 is not a version
 * either. */
static store_status_t schema_version_known(const uint8_t ver[8], size_t len)
{
    if (len != 8u) { return STORE_ERR_SCHEMA; }
    uint64_t v = 0;
    for (size_t i = 0; i < 8u; i++) { v = (v << 8) | (uint64_t)ver[i]; }
    if (v == 0u || v > (uint64_t)STORE_SCHEMA_VERSION) { return STORE_ERR_SCHEMA; }
    return STORE_OK;
}

static int prepare_lookup_active(sqlite3 *db, sqlite3_stmt **out)
{
    /* Invariant 3: active key AND active device AND active user -- one query. */
    return sqlite3_prepare_v2(db,
            "SELECT dk.pk, u.user_id, u.role"
            " FROM device_keys dk"
            " JOIN devices d ON d.handle = dk.handle"
            " JOIN users   u ON u.user_id = d.user_id"
            " WHERE dk.handle = ?1 AND dk.status='active'"
            "   AND d.status='active' AND u.status='active' LIMIT 1;",
            -1, out, NULL);
}

static store_status_t open_impl(const char *path, const uint8_t kek[STORE_KEK_BYTES], int existing,
                                store_t **out)
{
    if (path == NULL || kek == NULL || out == NULL) {
        return STORE_ERR_ARG;
    }
    *out = NULL;
    if (sodium_init() < 0) {
        return STORE_ERR_CRYPTO;
    }

    g_shape_note[0] = '\0';     /* F677: never an earlier open's */
    store_t *s = calloc(1, sizeof *s);
    if (s == NULL) {
        return STORE_ERR_CRYPTO;
    }
    store_status_t r = STORE_OK;

    /* `existing` (store_open_existing): no SQLITE_OPEN_CREATE, so a path that
     * names no file is an I/O failure, and a file with no meta table -- an
     * empty file, some other database -- is refused before the schema below
     * would turn it into a store (F193). */
    /* ":memory:" is SQLite's name for no file at all, not a path (F246): the
     * pre-creation below made an empty file of that name in the working
     * directory for every in-memory store. */
    int was_there = 0;
    /* F694 (V4-345): the daemon's store is the file its path names, not one
     * a link there points to. Through a link the two opens below that do
     * not follow one did nothing: the store was made with the umask's mode,
     * a file that was there kept its own, and a failed start "removed" the
     * link and left the store. A tool reading a store may follow one. Only
     * the last component: directories on the way are the operator's. */
    {
        struct stat lk;
        if (!existing && lstat(path, &lk) == 0 && S_ISLNK(lk.st_mode)) {
            r = STORE_ERR_IO;
            goto fail;
        }
    }
    if (!existing && strcmp(path, ":memory:") != 0) {
        /* A store this call creates is 0600 whatever the caller's umask is
         * (F200): SQLite would create it 0644 under a shell's 022, and give
         * -wal and -shm the same mode. O_EXCL: a file that is already there
         * keeps the mode its owner gave it. Any other failure is left for
         * the open below to report. */
        const int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd >= 0) {
            (void)fchmod(fd, 0600);
            (void)close(fd);
        } else if (errno == EEXIST) {
            was_there = 1;      /* F682: and if it turns out empty, see below */
        }
    }
    /* V4-213, F290: a tool that reads a store opens it READ-ONLY. It used to
     * open read-write and then do everything a creating open does: switch the
     * file to WAL, run the whole schema, and generate and commit whatever
     * meta row was missing. `authd_admin audit-verify` on a backup rewrote
     * the backup -- its hash was different afterwards -- and a file that was
     * not a store, or was a newer build's, was altered before it was
     * refused. */
    if (sqlite3_open_v2(path, &s->db,
                        existing ? SQLITE_OPEN_READONLY : (SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE),
                        NULL) != SQLITE_OK) {
        r = STORE_ERR_IO;
        goto fail;
    }
    /* F695 (V4-345): a store the daemon cannot write is not opened. SQLite
     * falls back to a read-only handle when the file's mode refuses writing,
     * and the daemon then logged `started`, told systemd it was ready, and
     * failed every enrolment, login and sweep. */
    if (!existing && sqlite3_db_readonly(s->db, "main") == 1) {
        r = STORE_ERR_IO;
        goto fail;
    }
    if (sqlite3_busy_timeout(s->db, existing ? STORE_BUSY_MS_OFFLINE : STORE_BUSY_MS_DAEMON) != SQLITE_OK) {
        r = STORE_ERR_DB;
        goto fail;
    }
    if ((r = connection_harden(s->db)) != STORE_OK) {   /* F653 */
        goto fail;
    }
    /* (A reader's own "has it a meta table at all" stood here from V4-213.
     * Since V4-339 the shape is compared at every open, and a file with no
     * meta table is refused there, with the same status and with a note
     * that says what it lacks; the gate had become one a mutant could
     * remove unseen, v89's OE3, and went in V4-343.) */
    /* F347: a store that already says which version it is, is asked BEFORE
     * anything is done to it. The journal mode and the whole schema used to
     * go into the file first, and the version was read afterwards: an older
     * daemon started on a newer store (a downgrade) added its tables to it
     * and then refused it. Asked again inside the transaction below, where
     * the answer is the one the rest of the open relies on; both ask
     * schema_version_known(), so the rule is written once. */
    /* F669 (V4-342): by a tool's open too. A reader went straight to the
     * shape, so a newer build's store -- another version AND another table
     * -- was `store-corrupt` to audit-verify and "a newer schema" to the
     * daemon, and the runbook sends the first to an incident. */
    {
        int has_meta = 0;
        if ((r = has_meta_table(s->db, &has_meta)) != STORE_OK) { goto fail; }
        if (has_meta) {
            uint8_t pv[8] = { 0 };
            size_t pvlen = 0;
            int pfound = 0;
            if ((r = meta_get(s->db, "schema_version", pv, sizeof pv, &pvlen, &pfound)) != STORE_OK) {
                /* F672: a `meta` that cannot be read as ours (a column
                 * renamed) failed here as a database error, with no note,
                 * from the daemon; and as store-corrupt from a tool. If the
                 * shape is the reason, the shape is the answer. */
                if (r == STORE_ERR_DB && schema_is_ours(s->db) == STORE_ERR_DAMAGED) { r = STORE_ERR_DAMAGED; }
                goto fail;
            }
            if (pfound && (r = schema_version_known(pv, pvlen)) != STORE_OK) { goto fail; }
        }
    }
    /* Spec §9: WAL, durable commits, foreign keys enforced. None of it for a
     * reader (F290): the journal mode and the schema are the file's, and a
     * reader changes neither. */
    if (!existing) {
        /* F664 (V4-341): a file that already holds anything is LOOKED AT
         * before it is touched, and the schema is run only into an empty
         * one. V4-339 switched the file to WAL and ran the schema first: a
         * database that was not a store was given nine tables and then
         * refused with them in it (what F290 and F347 were fixed to stop),
         * and a store with its index dropped was quietly given it back by
         * the daemon while a tool refused the same file. */
        int objects = 0;
        if ((r = count_objects(s->db, &objects)) != STORE_OK) { goto fail; }
        if (objects > 0 && (r = schema_is_ours(s->db)) != STORE_OK) { goto fail; }
        /* F668 (V4-342): the open CREATES a store's three meta values only
         * in a file that holds no row at all. It used to write whichever
         * was missing: a store with a user, a device and an audit chain
         * whose `store_id` row had gone was given a new random id,
         * committed, and reported as "created" -- which the daemon takes as
         * leave to remove the file if the start then fails (F361, F657). A
         * store that holds anything and lacks one of the three is damaged,
         * and is left.
         * F680 (V4-344): refused HERE, before the journal mode. V4-342
         * refused it inside the transaction below, after the file had been
         * switched to WAL: a refused store in rollback mode came back with
         * its header changed and a -wal beside it. And it said only
         * `store-corrupt`. The checks in the transaction are a reader's
         * again; kept beside this one they could each be removed unseen. */
        if (objects > 0) {
            int none = 0, whole = 0;
            if ((r = rows_none(s->db, &none)) != STORE_OK || (r = meta_whole(s->db, &whole)) != STORE_OK) { goto fail; }
            if (!none && !whole) {
                (void)snprintf(g_shape_note, sizeof g_shape_note,
                               "it holds rows and lacks its store_id, its decoy key or its schema version");
                r = STORE_ERR_DAMAGED;
                goto fail;
            }
        }
        /* F682 (V4-344): a file that was there and empty is made 0600 like
         * one this open creates. It kept the mode it had -- 0644 in the
         * review's run -- and the daemon then said it had created the store,
         * which the spec says is 0600. Through a descriptor that does not
         * follow a link, as the creation above. */
        if (objects == 0 && was_there) {
            const int fd = open(path, O_RDWR | O_NOFOLLOW | O_CLOEXEC);
            if (fd >= 0) {
                (void)fchmod(fd, 0600);
                (void)close(fd);
            }
        }
        if (exec_simple(s->db, "PRAGMA journal_mode=WAL;") != STORE_OK ||
            exec_simple(s->db, "PRAGMA synchronous=FULL;") != STORE_OK ||
            exec_simple(s->db, "PRAGMA foreign_keys=ON;") != STORE_OK ||
            exec_simple(s->db, "PRAGMA cache_size=-65536;") != STORE_OK) {
            r = STORE_ERR_DB;
            goto fail;
        }
        /* In ONE transaction: a start killed half-way through the schema
         * must leave an empty file, since a file with some of the tables is
         * now refused and no longer completed. */
        if (objects == 0 &&
            (exec_simple(s->db, "BEGIN IMMEDIATE;") != STORE_OK ||
             exec_simple(s->db, STORE_SCHEMA_SQL) != STORE_OK ||
             exec_simple(s->db, "COMMIT;") != STORE_OK)) {
            (void)sqlite3_exec(s->db, "ROLLBACK;", NULL, NULL, NULL);
            r = STORE_ERR_DB;
            goto fail;
        }
    }

    /* The meta values are read in one transaction: a write transaction for
     * the open that may create them, a read transaction for a reader. */
    if ((r = existing ? exec_simple(s->db, "BEGIN;") : tx_begin(s)) != STORE_OK) {
        goto fail;
    }
    /* F653: inside it, so that what is checked is what the rest of the open
     * reads. */
    if ((r = schema_is_ours(s->db)) != STORE_OK) { goto fail_tx; }

    /* schema_version. Zeroed, so a value shorter than 8 bytes can never be
     * read together with stack bytes, even if the length check went. */
    uint8_t vbuf[8] = { 0 };
    size_t vlen = 0;
    int found = 0;
    if ((r = meta_get(s->db, "schema_version", vbuf, sizeof vbuf, &vlen, &found)) != STORE_OK) {
        goto fail_tx;
    }
    if (found) {
        if ((r = schema_version_known(vbuf, vlen)) != STORE_OK) { goto fail_tx; }
    } else if (existing) {
        r = STORE_ERR_DAMAGED;    /* a reader creates nothing (F290) */
        goto fail_tx;
    } else {
        uint8_t nv[8];
        be64(nv, (int64_t)STORE_SCHEMA_VERSION);
        if ((r = meta_put(s->db, "schema_version", nv, sizeof nv)) != STORE_OK) { goto fail_tx; }
    }

    /* store_id */
    size_t n = 0;
    if ((r = meta_get(s->db, "store_id", s->store_id, sizeof s->store_id, &n, &found)) != STORE_OK) {
        goto fail_tx;
    }
    if (!found && existing) {
        r = STORE_ERR_DAMAGED;   /* a store that was never opened by init or the daemon */
        goto fail_tx;
    }
    if (!found) {
        randombytes_buf(s->store_id, sizeof s->store_id);
        if ((r = meta_put(s->db, "store_id", s->store_id, sizeof s->store_id)) != STORE_OK) { goto fail_tx; }
        s->created = 1;
    } else if (n != sizeof s->store_id) {
        r = STORE_ERR_DAMAGED;
        goto fail_tx;
    }

    /* decoy_pk: a REAL ML-DSA public key whose secret is discarded, so an
     * unknown identity gets a ServerHello indistinguishable from a real one
     * (spec decision 4 / §5). Generated once, at first open. */
    if ((r = meta_get(s->db, "decoy_pk", s->decoy_pk, sizeof s->decoy_pk, &n, &found)) != STORE_OK) {
        goto fail_tx;
    }
    if (!found && existing) {
        r = STORE_ERR_DAMAGED;    /* a reader creates nothing (F290) */
        goto fail_tx;
    }
    if (!found) {
        mldsa_keypair_t kp;
        memset(&kp, 0, sizeof kp);
        if (mldsa_keypair_generate(&kp) != 0) { r = STORE_ERR_CRYPTO; goto fail_tx; }
        memcpy(s->decoy_pk, kp.public_key, sizeof s->decoy_pk);
        mldsa_keypair_free(&kp);   /* the secret key is wiped and dropped here */
        if ((r = meta_put(s->db, "decoy_pk", s->decoy_pk, sizeof s->decoy_pk)) != STORE_OK) { goto fail_tx; }
    } else if (n != sizeof s->decoy_pk) {
        r = STORE_ERR_DAMAGED;
        goto fail_tx;
    }

    /* F657 (V4-342): the keys BEFORE the commit. Derived after it, a
     * failure here returned an error for a store whose creation was
     * already in the file: the caller had no handle to ask whether it was
     * created, the file stayed, and the next start came up on it without
     * saying so. Now a failure rolls the creation back. */
    /* key_audit = HKDF-SHA256(ikm=root key, salt=store_id, info=label) (§9.2.4).
     * `kek` is whatever keyfile_open returned: the root key of a version-2
     * key file, the envelope KEK of a version-1 one.
     * Held in secure memory; never leaves this module. */
    s->key_audit = secure_mem_alloc(STORE_AUDIT_MAC_BYTES);
    if (s->key_audit == NULL) {
        r = STORE_ERR_CRYPTO;
        goto fail_tx;
    }
    if (kex_hkdf_sha256(s->key_audit, STORE_AUDIT_MAC_BYTES,
                        kek, STORE_KEK_BYTES,
                        s->store_id, sizeof s->store_id,
                        (const uint8_t *)AUDIT_LABEL, sizeof(AUDIT_LABEL) - 1u) != 0) {
        r = STORE_ERR_CRYPTO;
        goto fail_tx;
    }
    /* key_log = HKDF-SHA256(ikm=root key, salt=store_id, info=LOG_LABEL) (§15,
     * log_identities = hashed). The same derivation as key_audit under its own
     * label, so the pseudonyms are stable across restarts and computable
     * offline by an operator who holds the passphrase -- and by nobody else.
     * It never leaves this module: callers get a pseudonym, not the key. */
    s->key_log = secure_mem_alloc(STORE_LOG_KEY_BYTES);
    if (s->key_log == NULL) {
        r = STORE_ERR_CRYPTO;
        goto fail_tx;
    }
    if (kex_hkdf_sha256(s->key_log, STORE_LOG_KEY_BYTES,
                        kek, STORE_KEK_BYTES,
                        s->store_id, sizeof s->store_id,
                        (const uint8_t *)LOG_LABEL, sizeof(LOG_LABEL) - 1u) != 0) {
        r = STORE_ERR_CRYPTO;
        goto fail_tx;
    }

    if ((r = tx_commit(s)) != STORE_OK) {
        goto fail_tx;
    }

    if (prepare_lookup_active(s->db, &s->stmt_lookup_active) != SQLITE_OK) {
        r = STORE_ERR_DB;
        goto fail;
    }

    *out = s;
    return STORE_OK;

fail_tx:
    tx_rollback(s);
fail:
    /* F671 (V4-342): a file that is refused is not checkpointed on the way
     * out. Closing the last connection to a WAL-mode database folds the WAL
     * into the main file and deletes it: a database that was not a store,
     * left with frames in its WAL by a writer that died, came back from the
     * daemon's refusal twice the size, with another hash and no WAL, under
     * a message that said nothing in it was changed. */
    if (s->db != NULL) {
        (void)sqlite3_db_config(s->db, SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, 1, (int *)NULL);
    }
    store_close(s);
    return r;
}

store_status_t store_open(const char *path, const uint8_t kek[STORE_KEK_BYTES], store_t **out)
{
    return open_impl(path, kek, 0, out);
}

store_status_t store_open_existing(const char *path, const uint8_t kek[STORE_KEK_BYTES], store_t **out)
{
    return open_impl(path, kek, 1, out);
}

void store_close(store_t *s)
{
    if (s == NULL) {
        return;
    }
    if (s->key_audit != NULL) {
        secure_mem_free(s->key_audit, STORE_AUDIT_MAC_BYTES);
        s->key_audit = NULL;
    }
    if (s->key_log != NULL) {
        secure_mem_free(s->key_log, STORE_LOG_KEY_BYTES);
        s->key_log = NULL;
    }
    if (s->stmt_lookup_active != NULL) {
        sqlite3_finalize(s->stmt_lookup_active);
        s->stmt_lookup_active = NULL;
    }
    if (s->db != NULL) {
        sqlite3_close(s->db);
        s->db = NULL;
    }
    sodium_memzero(s->store_id, sizeof s->store_id);
    free(s);
}

int store_is_as_created(store_t *s)
{
    int yes = 0;
    if (s == NULL || s->db == NULL || rows_as_created(s->db, &yes) != STORE_OK) {
        return 0;
    }
    return yes;
}

int store_was_created(const store_t *s)
{
    return (s != NULL) ? s->created : 0;
}

store_status_t store_get_store_id(const store_t *s, uint8_t out[STORE_STORE_ID_BYTES])
{
    if (s == NULL || out == NULL) { return STORE_ERR_ARG; }
    memcpy(out, s->store_id, STORE_STORE_ID_BYTES);
    return STORE_OK;
}

store_status_t store_log_pseudonym(const store_t *s, const uint8_t *id, size_t id_len,
                                   uint8_t out[STORE_PSEUDONYM_BYTES])
{
    if (out != NULL) { memset(out, 0, STORE_PSEUDONYM_BYTES); }
    if (s == NULL || s->key_log == NULL || out == NULL || (id == NULL && id_len > 0u)) {
        return STORE_ERR_ARG;
    }
    /* Keyed BLAKE2b, 16 bytes (libsodium's minimum), of which the first
     * STORE_PSEUDONYM_BYTES are the pseudonym. Keyed, so a log reader cannot
     * test a guessed user id against it; the operator can, with the key. */
    uint8_t h[crypto_generichash_BYTES_MIN];
    if (crypto_generichash(h, sizeof h, id, id_len, s->key_log, STORE_LOG_KEY_BYTES) != 0) {
        sodium_memzero(h, sizeof h);
        return STORE_ERR_CRYPTO;
    }
    memcpy(out, h, STORE_PSEUDONYM_BYTES);
    sodium_memzero(h, sizeof h);
    return STORE_OK;
}

store_status_t store_get_decoy_pk(const store_t *s, uint8_t out[STORE_PK_BYTES])
{
    if (s == NULL || out == NULL) { return STORE_ERR_ARG; }
    memcpy(out, s->decoy_pk, STORE_PK_BYTES);
    return STORE_OK;
}

/* --- users -------------------------------------------------------------- */

static store_status_t enroll_device_locked(store_t *s,
                                           const uint8_t *handle, size_t handle_len,
                                           const uint8_t *user_id, size_t user_id_len,
                                           const uint8_t pk[STORE_PK_BYTES],
                                           const char *via, const char *by,
                                           const uint8_t *label, size_t label_len,
                                           int64_t now, int *idempotent_out);

/* The body of store_add_user, assuming a transaction is ALREADY OPEN. Factored
 * out in V4-9d so an enrollment can create the user and the device together --
 * see store_enroll_device_ex and finding F47. */
static store_status_t add_user_locked(store_t *s, const uint8_t *user_id, size_t user_id_len,
                                      store_role_t role)
{
    store_status_t r = STORE_OK;
    const int64_t now = now_unix();
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(s->db,
            "INSERT INTO users(user_id, role, status, created_at) VALUES(?1,?2,'active',?3);",
            -1, &st, NULL) != SQLITE_OK) {
        return STORE_ERR_DB;
    }
    if (sqlite3_bind_blob(st, 1, user_id, (int)user_id_len, SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_bind_text(st, 2, role_text(role), -1, SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_bind_int64(st, 3, now) != SQLITE_OK) {
        r = STORE_ERR_DB;
    } else {
        int rc = sqlite3_step(st);
        if (rc == SQLITE_CONSTRAINT) { r = STORE_ERR_CONFLICT; }
        else if (rc != SQLITE_DONE)  { r = STORE_ERR_DB; }
    }
    sqlite3_finalize(st);
    if (r == STORE_OK) { r = audit_append(s, "user-add", user_id, user_id_len, NULL, 0, role_text(role), now); }
    return r;
}

store_status_t store_add_user(store_t *s, const uint8_t *user_id, size_t user_id_len, store_role_t role)
{
    if (s == NULL || !id_ok(user_id, user_id_len)) { return STORE_ERR_ARG; }
    if (role != STORE_ROLE_OPERATOR && role != STORE_ROLE_USER) { return STORE_ERR_ARG; }
    store_status_t r = tx_begin(s);
    if (r != STORE_OK) { return r; }
    r = add_user_locked(s, user_id, user_id_len, role);
    if (r != STORE_OK) { tx_rollback(s); return r; }
    return tx_commit(s);
}

/* Enroll, creating the user first if it does not exist, in ONE transaction.
 *
 * This exists because the two-call form could not be made safe by ordering: the
 * caller's "is this handle taken" pre-check used the three-join active lookup
 * while the store's own Req 7 check uses the key row alone, so a handle whose
 * USER was disabled passed the pre-check, the user was created, and the
 * enrollment was then refused -- leaving a user behind for a request that
 * failed (F47). Two predicates that can disagree is the defect; one
 * transaction removes the class rather than the instance.
 *
 * `role` is used only if the user must be created. `created_out` reports
 * whether it was, and `idempotent_out` whether the handle already held exactly
 * this key. */
store_status_t store_enroll_device_ex(store_t *s,
                                      const uint8_t *handle, size_t handle_len,
                                      const uint8_t *user_id, size_t user_id_len,
                                      store_role_t role,
                                      const uint8_t pk[STORE_PK_BYTES],
                                      const char *via, const char *by,
                                      const uint8_t *label, size_t label_len,
                                      int *created_out, int *idempotent_out)
{
    if (s == NULL || !id_ok(handle, handle_len) || !id_ok(user_id, user_id_len) || pk == NULL) {
        return STORE_ERR_ARG;
    }
    if (role != STORE_ROLE_OPERATOR && role != STORE_ROLE_USER) { return STORE_ERR_ARG; }
    if (created_out != NULL)    { *created_out = 0; }
    if (idempotent_out != NULL) { *idempotent_out = 0; }

    store_status_t r = tx_begin(s);
    if (r != STORE_OK) { return r; }

    /* V4-215, F292: an EXISTING user is read here, inside the transaction,
     * and must be active and of the role asked for. This used to select only
     * that the user existed and leave both checks to the caller, a moment
     * earlier and outside the transaction -- the arrangement store_rotate_key
     * and the ticket enrollment were written to avoid (the daemon and
     * authd_admin are two processes on one file). STORE_ERR_STATE: the user
     * is there, and not in a state a device may be added to. */
    int exists = 0;
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(s->db, "SELECT role, status FROM users WHERE user_id=?1 LIMIT 1;", -1, &st, NULL) != SQLITE_OK) {
        tx_rollback(s);
        return STORE_ERR_DB;
    }
    if (sqlite3_bind_blob(st, 1, user_id, (int)user_id_len, SQLITE_TRANSIENT) != SQLITE_OK) {
        r = STORE_ERR_DB;
    } else {
        const int rc = sqlite3_step(st);
        if (rc == SQLITE_ROW) {
            exists = 1;
            store_role_t have = STORE_ROLE_USER;
            const unsigned char *status = sqlite3_column_text(st, 1);
            if (role_from_text(sqlite3_column_text(st, 0), &have) != STORE_OK || status == NULL) {
                r = STORE_ERR_DB;
            } else if (have != role || strcmp((const char *)status, "active") != 0) {
                r = STORE_ERR_STATE;
            }
        } else if (rc != SQLITE_DONE) {
            r = STORE_ERR_DB;
        }
    }
    sqlite3_finalize(st);
    if (r != STORE_OK) { tx_rollback(s); return r; }

    if (!exists) {
        r = add_user_locked(s, user_id, user_id_len, role);
        if (r != STORE_OK) { tx_rollback(s); return r; }
    }
    /* Fault point (V4-15a, CLAIMS D14): a user created for this request, its
     * device not yet -- F47's half-state, which must never be committed. */
    if (STORE_FAULT_POINT()) { tx_rollback(s); return STORE_ERR_DB; }

    int idempotent = 0;
    r = enroll_device_locked(s, handle, handle_len, user_id, user_id_len, pk, via, by,
                             label, label_len, now_unix(), &idempotent);
    if (idempotent) {
        /* Nothing changed -- including, deliberately, the user: a re-enrollment
         * that was going to be a no-op does not get to create one. */
        tx_rollback(s);
        if (idempotent_out != NULL) { *idempotent_out = 1; }
        return STORE_OK;
    }
    if (r == STORE_ERR_CONFLICT) {
        /* Req 7's audit row is written inside enroll_device_locked, and this is
         * where it would be kept -- but keeping it means keeping the user this
         * transaction may have created for a request that FAILED. The refusal
         * wins: nothing is written. The rejection is still logged, by the
         * daemon, to the journal (localapi.c), which is what Req 7's "rejected
         * AND logged" is actually read by. */
        tx_rollback(s);
        return STORE_ERR_CONFLICT;
    }
    if (r != STORE_OK) { tx_rollback(s); return r; }
    if (created_out != NULL) { *created_out = !exists; }
    return tx_commit(s);
}

/* V4-80 (F161, F162, F163): spends what was issued before a security event,
 * inside that event's own transaction. `handle` non-NULL: that device's unused
 * login codes. `user` non-NULL: when `user_codes`, that user's unused login
 * codes, and when `tickets`, its unused enrollment tickets -- separately,
 * because a re-issue ends tickets but not another device's login in flight
 * (V4-81). Spec 10.3's third guarantee --
 * nothing issued before it outlives it -- held for a code PRESENTED during a
 * disable (F157) but not for one held across it, nor for tickets at all. */
static store_status_t spend_outstanding_locked(store_t *s,
                                               const uint8_t *user, size_t user_len,
                                               const uint8_t *handle, size_t handle_len,
                                               int user_codes, int tickets, int64_t now)
{
    struct { const char *sql; const uint8_t *key; size_t len; int on; } q[3] = {
        { "UPDATE login_codes SET used_at=?2 WHERE used_at IS NULL AND handle=?1;", handle, handle_len, handle != NULL },
        { "UPDATE login_codes SET used_at=?2 WHERE used_at IS NULL AND user_id=?1;", user, user_len,
          user != NULL && user_codes },
        { "UPDATE enroll_tickets SET used_at=?2 WHERE used_at IS NULL AND user_id=?1;", user, user_len,
          user != NULL && tickets },
    };
    for (size_t i = 0; i < 3u; i++) {
        if (!q[i].on) { continue; }
        sqlite3_stmt *st = NULL;
        if (sqlite3_prepare_v2(s->db, q[i].sql, -1, &st, NULL) != SQLITE_OK) { return STORE_ERR_DB; }
        const int ok = sqlite3_bind_blob(st, 1, q[i].key, (int)q[i].len, SQLITE_TRANSIENT) == SQLITE_OK &&
                       sqlite3_bind_int64(st, 2, now) == SQLITE_OK &&
                       sqlite3_step(st) == SQLITE_DONE;
        sqlite3_finalize(st);
        if (!ok) { return STORE_ERR_DB; }
    }
    return STORE_OK;
}

static store_status_t set_user_status(store_t *s, const uint8_t *user_id, size_t user_id_len,
                                      const char *status, const char *by,
                                      const uint8_t *reason, size_t reason_len,
                                      int drop_tokens, const char *event)
{
    if (s == NULL || !id_ok(user_id, user_id_len)) { return STORE_ERR_ARG; }
    const int64_t now = now_unix();

    store_status_t r = tx_begin(s);
    if (r != STORE_OK) { return r; }

    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(s->db,
            /* V4-284, F471: an enable keeps the last disable's
             * time and reason. They were set to NULL, and the audit row
             * says only `local-api`, so re-enabling an account erased the
             * one record of why it had been disabled (F194's reason). */
            "UPDATE users SET status=?2, "
            "disabled_at=CASE WHEN ?2='disabled' THEN ?3 ELSE disabled_at END, "
            "disabled_reason=CASE WHEN ?2='disabled' THEN ?4 ELSE disabled_reason END "
            "WHERE user_id=?1 AND status<>?2;",
            -1, &st, NULL) != SQLITE_OK) {
        tx_rollback(s);
        return STORE_ERR_DB;
    }
    int is_disable = (strcmp(status, "disabled") == 0);
    if (sqlite3_bind_blob(st, 1, user_id, (int)user_id_len, SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_bind_text(st, 2, status, -1, SQLITE_TRANSIENT) != SQLITE_OK ||
        (is_disable ? sqlite3_bind_int64(st, 3, now) : sqlite3_bind_null(st, 3)) != SQLITE_OK ||
        (is_disable && reason != NULL
            ? sqlite3_bind_blob(st, 4, reason, (int)reason_len, SQLITE_TRANSIENT)
            : sqlite3_bind_null(st, 4)) != SQLITE_OK) {
        r = STORE_ERR_DB;
    } else if (sqlite3_step(st) != SQLITE_DONE) {
        r = STORE_ERR_DB;
    } else if (sqlite3_changes(s->db) == 0) {
        /* No row changed: no such user, or one already in this state. The
         * second is left exactly as it is -- the first disable's time and
         * reason stand, nothing is spent, nothing is audited -- and the call
         * answers OK, as a second revoke of a device does (F194; F170). */
        sqlite3_stmt *ex = NULL;
        sqlite3_finalize(st);
        if (sqlite3_prepare_v2(s->db, "SELECT 1 FROM users WHERE user_id=?1;", -1, &ex, NULL) != SQLITE_OK ||
            sqlite3_bind_blob(ex, 1, user_id, (int)user_id_len, SQLITE_TRANSIENT) != SQLITE_OK) {
            r = STORE_ERR_DB;
        } else {
            const int rc = sqlite3_step(ex);
            r = (rc == SQLITE_DONE) ? STORE_ERR_NOT_FOUND : (rc == SQLITE_ROW ? STORE_OK : STORE_ERR_DB);
        }
        sqlite3_finalize(ex);
        tx_rollback(s);
        return r;
    }
    sqlite3_finalize(st);

    /* Fault point (V4-15a, CLAIMS D14): the status is written, the tokens and
     * the audit row are not. DISABLE and ENABLE both pass here. */
    if (r == STORE_OK && STORE_FAULT_POINT()) { r = STORE_ERR_DB; }

    /* A disable also spends the user's outstanding login codes and tickets, so
     * a re-enable revives none of them (F162). drop_tokens is set exactly for
     * a disable; an enable deletes and spends nothing. */
    if (r == STORE_OK && drop_tokens) {
        r = spend_outstanding_locked(s, user_id, user_id_len, NULL, 0u, 1, 1, now);
    }
    if (r == STORE_OK && drop_tokens) {
        sqlite3_stmt *dt = NULL;
        if (sqlite3_prepare_v2(s->db, "DELETE FROM tokens WHERE user_id=?1;", -1, &dt, NULL) != SQLITE_OK) {
            r = STORE_ERR_DB;
        } else {
            if (sqlite3_bind_blob(dt, 1, user_id, (int)user_id_len, SQLITE_TRANSIENT) != SQLITE_OK ||
                sqlite3_step(dt) != SQLITE_DONE) {
                r = STORE_ERR_DB;
            }
            sqlite3_finalize(dt);
        }
    }
    if (r == STORE_OK) {
        char detail[STORE_AUDIT_DETAIL_MAX + 1u];
        format_audit_detail(detail, by, reason, reason_len);
        r = audit_append(s, event, user_id, user_id_len, NULL, 0, detail, now);
    }
    if (r != STORE_OK) { tx_rollback(s); return r; }
    return tx_commit(s);
}

store_status_t store_disable_user(store_t *s, const uint8_t *user_id, size_t user_id_len,
                                  const char *by, const uint8_t *reason, size_t reason_len)
{
    return set_user_status(s, user_id, user_id_len, "disabled", by, reason, reason_len, 1, "user-disable");
}

store_status_t store_enable_user(store_t *s, const uint8_t *user_id, size_t user_id_len, const char *by)
{
    return set_user_status(s, user_id, user_id_len, "active", by, NULL, 0, 0, "user-enable");
}

store_status_t store_get_user(const store_t *s, const uint8_t *user_id, size_t user_id_len,
                              store_role_t *role_out, char *status_out, size_t status_cap)
{
    if (s == NULL || !id_ok(user_id, user_id_len)) {
        return STORE_ERR_ARG;
    }
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(s->db, "SELECT role, status FROM users WHERE user_id=?1 LIMIT 1;",
                           -1, &st, NULL) != SQLITE_OK) {
        return STORE_ERR_DB;
    }
    store_status_t r = STORE_OK;
    if (sqlite3_bind_blob(st, 1, user_id, (int)user_id_len, SQLITE_TRANSIENT) != SQLITE_OK) {
        r = STORE_ERR_DB;
    } else {
        const int rc = sqlite3_step(st);
        if (rc == SQLITE_ROW) {
            if (role_out != NULL) {
                r = role_from_text(sqlite3_column_text(st, 0), role_out);
            }
            if (r == STORE_OK && status_out != NULL && status_cap > 0u) {
                const unsigned char *t = sqlite3_column_text(st, 1);
                snprintf(status_out, status_cap, "%s", (t != NULL) ? (const char *)t : "");
            }
        } else if (rc == SQLITE_DONE) {
            r = STORE_ERR_NOT_FOUND;
        } else {
            r = STORE_ERR_DB;
        }
    }
    sqlite3_finalize(st);
    return r;
}

/* --- devices / keys ------------------------------------------------------ */

static void pk_fingerprint(const uint8_t pk[STORE_PK_BYTES], uint8_t out[crypto_hash_sha256_BYTES])
{
    crypto_hash_sha256(out, pk, STORE_PK_BYTES);
}

/* 1 if this pk exists anywhere in device_keys, in any state (invariant 2). */
static store_status_t pk_exists(store_t *s, const uint8_t pk[STORE_PK_BYTES], int *exists)
{
    sqlite3_stmt *st = NULL;
    *exists = 0;
    if (sqlite3_prepare_v2(s->db, "SELECT 1 FROM device_keys WHERE pk=?1 LIMIT 1;", -1, &st, NULL) != SQLITE_OK) {
        return STORE_ERR_DB;
    }
    store_status_t r = STORE_OK;
    if (sqlite3_bind_blob(st, 1, pk, (int)STORE_PK_BYTES, SQLITE_TRANSIENT) != SQLITE_OK) {
        r = STORE_ERR_DB;
    } else {
        int rc = sqlite3_step(st);
        if (rc == SQLITE_ROW) { *exists = 1; }
        else if (rc != SQLITE_DONE) { r = STORE_ERR_DB; }
    }
    sqlite3_finalize(st);
    return r;
}

/* Fetches the handle's active key pk, if any. */
static store_status_t active_key_of(store_t *s, const uint8_t *handle, size_t handle_len,
                                    uint8_t pk_out[STORE_PK_BYTES], int64_t *key_id_out, int *found)
{
    sqlite3_stmt *st = NULL;
    *found = 0;
    if (sqlite3_prepare_v2(s->db,
            "SELECT key_id, pk FROM device_keys WHERE handle=?1 AND status='active' LIMIT 1;",
            -1, &st, NULL) != SQLITE_OK) {
        return STORE_ERR_DB;
    }
    store_status_t r = STORE_OK;
    if (sqlite3_bind_blob(st, 1, handle, (int)handle_len, SQLITE_TRANSIENT) != SQLITE_OK) {
        r = STORE_ERR_DB;
    } else {
        int rc = sqlite3_step(st);
        if (rc == SQLITE_ROW) {
            *found = 1;
            if (key_id_out != NULL) { *key_id_out = sqlite3_column_int64(st, 0); }
            size_t n = 0;
            r = copy_blob_col(st, 1, pk_out, STORE_PK_BYTES, &n);
            if (r == STORE_OK && n != STORE_PK_BYTES) { r = STORE_ERR_DAMAGED; }
        } else if (rc != SQLITE_DONE) {
            r = STORE_ERR_DB;
        }
    }
    sqlite3_finalize(st);
    return r;
}

/* Whether the handle's device belongs to `user_id`: SQL equality, so no
 * comparison of identifiers happens in C. */
static store_status_t device_owned_by(store_t *s, const uint8_t *handle, size_t handle_len,
                                      const uint8_t *user_id, size_t user_id_len, int *owned)
{
    *owned = 0;
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(s->db,
            "SELECT 1 FROM devices WHERE handle=?1 AND user_id=?2 LIMIT 1;",
            -1, &st, NULL) != SQLITE_OK) {
        return STORE_ERR_DB;
    }
    store_status_t r = STORE_OK;
    if (sqlite3_bind_blob(st, 1, handle, (int)handle_len, SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_bind_blob(st, 2, user_id, (int)user_id_len, SQLITE_TRANSIENT) != SQLITE_OK) {
        r = STORE_ERR_DB;
    } else {
        const int rc = sqlite3_step(st);
        if (rc == SQLITE_ROW)       { *owned = 1; }
        else if (rc != SQLITE_DONE) { r = STORE_ERR_DB; }
    }
    sqlite3_finalize(st);
    return r;
}

/* The body of an enrollment, assuming a transaction is ALREADY OPEN and
 * leaving it open. Factored out in V4-9d so store_enroll_via_ticket can put
 * the ticket consumption and the enrollment in one transaction; the caller
 * owns begin/commit/rollback and therefore owns the atomicity claim.
 *
 * `*idempotent_out` is set when the handle already holds exactly this key: the
 * caller decides what that means (store_enroll_device rolls back, since
 * nothing changed and no audit row is wanted). Req 7's different-key case
 * still writes its audit row here, and only store_enroll_device COMMITS on
 * CONFLICT and keeps it. The daemon's two paths, store_enroll_device_ex and
 * store_enroll_via_ticket, roll back: a refused enrollment writes nothing, and
 * Req 7's log there is the daemon's journal (spec erratum 45, finding F98). */
static store_status_t enroll_device_locked(store_t *s,
                                           const uint8_t *handle, size_t handle_len,
                                           const uint8_t *user_id, size_t user_id_len,
                                           const uint8_t pk[STORE_PK_BYTES],
                                           const char *via, const char *by,
                                           const uint8_t *label, size_t label_len,
                                           int64_t now, int *idempotent_out)
{
    store_status_t r = STORE_OK;
    *idempotent_out = 0;

    /* Req 7: a known handle presenting a DIFFERENT key is rejected; the audit row
     * below survives only where the caller commits on CONFLICT (see above).
     * With the identical key the call is idempotent -- for the user the handle
     * belongs to. Anyone else naming it is presenting a key already on record,
     * and is refused like any other key reuse, with no audit row (F48). */
    uint8_t cur[STORE_PK_BYTES];
    int have_active = 0;
    r = active_key_of(s, handle, handle_len, cur, NULL, &have_active);
    if (r != STORE_OK) { return r; }
    if (have_active) {
        if (sodium_memcmp(cur, pk, STORE_PK_BYTES) == 0) {
            int owned = 0;
            r = device_owned_by(s, handle, handle_len, user_id, user_id_len, &owned);
            if (r != STORE_OK) { return r; }
            if (!owned) { return STORE_ERR_CONFLICT; }
            *idempotent_out = 1;
            return STORE_OK;
        }
        r = audit_append(s, "enroll-key-mismatch", user_id, user_id_len, handle, handle_len,
                         "known handle presented a different key (Req 7)", now);
        return (r == STORE_OK) ? STORE_ERR_CONFLICT : r;
    }

    /* Invariant 2: the public key must be unused across all devices and states. */
    int dup = 0;
    r = pk_exists(s, pk, &dup);
    if (r != STORE_OK) { return r; }
    if (dup) { return STORE_ERR_CONFLICT; }

    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(s->db,
            "INSERT INTO devices(handle,user_id,label,status,enrolled_at,enrolled_via,enrolled_by)"
            " VALUES(?1,?2,?3,'active',?4,?5,?6);", -1, &st, NULL) != SQLITE_OK) {
        return STORE_ERR_DB;
    }
    if (sqlite3_bind_blob(st, 1, handle, (int)handle_len, SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_bind_blob(st, 2, user_id, (int)user_id_len, SQLITE_TRANSIENT) != SQLITE_OK ||
        (label != NULL ? sqlite3_bind_blob(st, 3, label, (int)label_len, SQLITE_TRANSIENT)
                       : sqlite3_bind_null(st, 3)) != SQLITE_OK ||
        sqlite3_bind_int64(st, 4, now) != SQLITE_OK ||
        sqlite3_bind_text(st, 5, via ? via : "", -1, SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_bind_text(st, 6, by ? by : "", -1, SQLITE_TRANSIENT) != SQLITE_OK) {
        r = STORE_ERR_DB;
    } else {
        int rc = sqlite3_step(st);
        if (rc == SQLITE_CONSTRAINT) { r = STORE_ERR_CONFLICT; }   /* unknown user_id (FK) or dup handle */
        else if (rc != SQLITE_DONE)  { r = STORE_ERR_DB; }
    }
    sqlite3_finalize(st);
    if (r != STORE_OK) { return r; }
    /* Fault point (V4-15a, CLAIMS D14): a device row, no key row yet. Every
     * enrollment path passes here; the caller owns the rollback. */
    if (STORE_FAULT_POINT()) { return STORE_ERR_DB; }

    uint8_t fp[crypto_hash_sha256_BYTES];
    pk_fingerprint(pk, fp);
    st = NULL;
    if (sqlite3_prepare_v2(s->db,
            "INSERT INTO device_keys(handle,pk,pk_fp,status,valid_from) VALUES(?1,?2,?3,'active',?4);",
            -1, &st, NULL) != SQLITE_OK) {
        return STORE_ERR_DB;
    }
    if (sqlite3_bind_blob(st, 1, handle, (int)handle_len, SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_bind_blob(st, 2, pk, (int)STORE_PK_BYTES, SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_bind_blob(st, 3, fp, (int)sizeof fp, SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_bind_int64(st, 4, now) != SQLITE_OK) {
        r = STORE_ERR_DB;
    } else {
        int rc = sqlite3_step(st);
        if (rc == SQLITE_CONSTRAINT) { r = STORE_ERR_CONFLICT; }
        else if (rc != SQLITE_DONE)  { r = STORE_ERR_DB; }
    }
    sqlite3_finalize(st);
    if (r == STORE_OK) { r = audit_append(s, "device-enroll", user_id, user_id_len, handle, handle_len, via, now); }
    return r;
}

store_status_t store_enroll_device(store_t *s,
                                   const uint8_t *handle, size_t handle_len,
                                   const uint8_t *user_id, size_t user_id_len,
                                   const uint8_t pk[STORE_PK_BYTES],
                                   const char *via, const char *by,
                                   const uint8_t *label, size_t label_len)
{
    if (s == NULL || !id_ok(handle, handle_len) || !id_ok(user_id, user_id_len) || pk == NULL) {
        return STORE_ERR_ARG;
    }
    store_status_t r = tx_begin(s);
    if (r != STORE_OK) { return r; }

    int idempotent = 0;
    r = enroll_device_locked(s, handle, handle_len, user_id, user_id_len, pk, via, by,
                             label, label_len, now_unix(), &idempotent);
    if (idempotent) { tx_rollback(s); return STORE_OK; }   /* nothing changed; no audit row */
    if (r == STORE_ERR_CONFLICT) {
        /* Req 7's audit row was written above and must survive the refusal. */
        (void)tx_commit(s);
        return STORE_ERR_CONFLICT;
    }
    if (r != STORE_OK) { tx_rollback(s); return r; }
    return tx_commit(s);
}

/* The user a handle belongs to. Used only to attribute an audit row. */
static store_status_t user_of_handle(store_t *s, const uint8_t *handle, size_t handle_len,
                                     uint8_t *out, size_t cap, size_t *out_len)
{
    *out_len = 0;
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(s->db, "SELECT user_id FROM devices WHERE handle=?1 LIMIT 1;",
                           -1, &st, NULL) != SQLITE_OK) {
        return STORE_ERR_DB;
    }
    store_status_t r = STORE_ERR_NOT_FOUND;
    if (sqlite3_bind_blob(st, 1, handle, (int)handle_len, SQLITE_TRANSIENT) != SQLITE_OK) {
        r = STORE_ERR_DB;
    } else if (sqlite3_step(st) == SQLITE_ROW) {
        const void *b = sqlite3_column_blob(st, 0);
        const int n = sqlite3_column_bytes(st, 0);
        if (b != NULL && n > 0 && (size_t)n <= cap) {
            memcpy(out, b, (size_t)n);
            *out_len = (size_t)n;
            r = STORE_OK;
        }
    }
    sqlite3_finalize(st);
    return r;
}

/* Is this handle's device AND its user active? The three-join predicate, run
 * INSIDE the caller's transaction.
 *
 * store_rotate_key used to resolve the key with active_key_of alone, which
 * joins nothing -- so it would happily rotate the key of a revoked device or a
 * disabled user, and spec 6.3's "re-read the store and confirm device and user
 * are still active" could only be honoured by a caller-side pre-check. That is
 * a cross-process TOCTOU: authd_admin writes this same file, so an operator
 * disabling a user between the daemon's check and this call would have the
 * rotation committed anyway. Req 9 says revocation is immediate; the predicate
 * belongs in the transaction that commits. */
static store_status_t device_and_user_active(store_t *s, const uint8_t *handle, size_t handle_len,
                                             int *active_out)
{
    *active_out = 0;
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(s->db,
            "SELECT 1 FROM devices d JOIN users u ON u.user_id = d.user_id "
            "WHERE d.handle=?1 AND d.status='active' AND u.status='active' LIMIT 1;",
            -1, &st, NULL) != SQLITE_OK) {
        return STORE_ERR_DB;
    }
    store_status_t r = STORE_OK;
    if (sqlite3_bind_blob(st, 1, handle, (int)handle_len, SQLITE_TRANSIENT) != SQLITE_OK) {
        r = STORE_ERR_DB;
    } else {
        const int rc = sqlite3_step(st);
        if (rc == SQLITE_ROW)       { *active_out = 1; }
        else if (rc != SQLITE_DONE) { r = STORE_ERR_DB; }
    }
    sqlite3_finalize(st);
    return r;
}

store_status_t store_rotate_key(store_t *s,
                                const uint8_t *handle, size_t handle_len,
                                const uint8_t new_pk[STORE_PK_BYTES],
                                const uint8_t expect_old_pk[STORE_PK_BYTES],
                                const uint8_t *hsid, size_t hsid_len,
                                int drop_tokens, int64_t now,
                                int64_t *rotated_at_out, size_t *dropped_out)
{
    if (rotated_at_out != NULL) { *rotated_at_out = 0; }
    if (dropped_out != NULL)    { *dropped_out = 0; }
    if (s == NULL || !id_ok(handle, handle_len) || new_pk == NULL) {
        return STORE_ERR_ARG;
    }
    /* Validated BEFORE the size_t -> int narrowing the bind below performs. */
    if (hsid != NULL && hsid_len != STORE_HSID_BYTES) {
        return STORE_ERR_ARG;
    }

    store_status_t r = tx_begin(s);
    if (r != STORE_OK) { return r; }

    int live = 0;
    r = device_and_user_active(s, handle, handle_len, &live);
    if (r != STORE_OK) { tx_rollback(s); return r; }
    /* NOT_FOUND for every not-active outcome, so the caller cannot tell a
     * revoked device from a disabled user from an unknown handle. */
    if (!live) { tx_rollback(s); return STORE_ERR_NOT_FOUND; }

    uint8_t cur[STORE_PK_BYTES];
    int64_t cur_id = 0;
    int have = 0;
    r = active_key_of(s, handle, handle_len, cur, &cur_id, &have);
    if (r != STORE_OK) { tx_rollback(s); return r; }
    if (!have) { tx_rollback(s); return STORE_ERR_NOT_FOUND; }

    /* Rotating to the key you already hold is not a rotation. Distinct from
     * CONFLICT so a unit test can tell the two refusals apart -- the daemon
     * maps both to one coarse wire code. */
    if (sodium_memcmp(cur, new_pk, STORE_PK_BYTES) == 0) {
        tx_rollback(s);
        return STORE_ERR_STATE;
    }

    /* The caller may pin WHICH key it believes it is replacing, and that is
     * checked in this transaction rather than before it.
     *
     * Spec 6.3 binds the digest to one exact old->new edge by hashing pk_old.
     * Without this check the edge is only as true as the caller's memory: a
     * session that authenticated with key A, and is still holding A as its
     * pin, could rotate AFTER some other session already moved the handle to
     * key B -- superseding B, which its signatures say nothing about. */
    if (expect_old_pk != NULL && sodium_memcmp(cur, expect_old_pk, STORE_PK_BYTES) != 0) {
        tx_rollback(s);
        return STORE_ERR_STATE;
    }

    int dup = 0;
    r = pk_exists(s, new_pk, &dup);
    if (r != STORE_OK) { tx_rollback(s); return r; }
    if (dup) { tx_rollback(s); return STORE_ERR_CONFLICT; }

    /* Supersede FIRST: the partial unique index permits only one active key per
     * handle, so the new row cannot be inserted while the old one is active. */
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(s->db,
            "UPDATE device_keys SET status='superseded', valid_to=?2, superseded_by_hsid=?3 WHERE key_id=?1;",
            -1, &st, NULL) != SQLITE_OK) {
        tx_rollback(s);
        return STORE_ERR_DB;
    }
    if (sqlite3_bind_int64(st, 1, cur_id) != SQLITE_OK ||
        sqlite3_bind_int64(st, 2, now) != SQLITE_OK ||
        (hsid != NULL ? sqlite3_bind_blob(st, 3, hsid, (int)hsid_len, SQLITE_TRANSIENT)
                      : sqlite3_bind_null(st, 3)) != SQLITE_OK ||
        sqlite3_step(st) != SQLITE_DONE) {
        r = STORE_ERR_DB;
    }
    sqlite3_finalize(st);
    if (r != STORE_OK) { tx_rollback(s); return r; }

    /* The window a non-transactional implementation would leave half-open.
     * Armed only in the test build; proves the rollback, does not create it. */
    if (STORE_FAULT_POINT()) {
        tx_rollback(s);
        return STORE_ERR_DB;
    }

    uint8_t fp[crypto_hash_sha256_BYTES];
    pk_fingerprint(new_pk, fp);
    st = NULL;
    if (sqlite3_prepare_v2(s->db,
            "INSERT INTO device_keys(handle,pk,pk_fp,status,valid_from) VALUES(?1,?2,?3,'active',?4);",
            -1, &st, NULL) != SQLITE_OK) {
        tx_rollback(s);
        return STORE_ERR_DB;
    }
    if (sqlite3_bind_blob(st, 1, handle, (int)handle_len, SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_bind_blob(st, 2, new_pk, (int)STORE_PK_BYTES, SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_bind_blob(st, 3, fp, (int)sizeof fp, SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_bind_int64(st, 4, now) != SQLITE_OK) {
        r = STORE_ERR_DB;
    } else {
        int rc = sqlite3_step(st);
        if (rc == SQLITE_CONSTRAINT) { r = STORE_ERR_CONFLICT; }
        else if (rc != SQLITE_DONE)  { r = STORE_ERR_DB; }
    }
    sqlite3_finalize(st);
    if (r != STORE_OK) { tx_rollback(s); return r; }

    /* Look up the owning user before drop_tokens so the same transaction can
     * invalidate that user's unredeemed enroll_tickets and never write an
     * anonymous key-rotate audit row if the lookup fails. */
    uint8_t uid[STORE_ID_MAX];
    size_t uid_len = 0;
    r = user_of_handle(s, handle, handle_len, uid, sizeof uid, &uid_len);
    if (r != STORE_OK) { tx_rollback(s); return r; }

    if (drop_tokens) {
        /* The old key leaked: its outstanding login codes go with its tokens
         * (F163), and the user's unredeemed enrollment tickets go with them
         * (a recovery code spent before the rotation had already become a
         * 10-minute ticket; unlike device revocation, the owner is logged in
         * on this rotating device). Other devices' login codes are left. */
        r = spend_outstanding_locked(s, uid, uid_len, handle, handle_len, 0, 1, now);
        if (r != STORE_OK) { tx_rollback(s); return r; }
        sqlite3_stmt *dt = NULL;
        if (sqlite3_prepare_v2(s->db, "DELETE FROM tokens WHERE handle=?1;", -1, &dt, NULL) != SQLITE_OK) {
            tx_rollback(s);
            return STORE_ERR_DB;
        }
        if (sqlite3_bind_blob(dt, 1, handle, (int)handle_len, SQLITE_TRANSIENT) != SQLITE_OK ||
            sqlite3_step(dt) != SQLITE_DONE) {
            r = STORE_ERR_DB;
        } else if (dropped_out != NULL) {
            *dropped_out = (size_t)sqlite3_changes(s->db);
        }
        sqlite3_finalize(dt);
        if (r != STORE_OK) { tx_rollback(s); return r; }
        /* V4-377 (F868): and the user's unused recovery codes, as revoking
         * the device ends them (F164) and for the same reason: whoever held
         * the leaked key could log in with it and mint a generation, and
         * recover with it after this rotation -- the thief enrolled a
         * device of their own that way, on a user whose key had been
         * rotated "because it leaked". Marked, never deleted; the owner
         * mints new codes after logging in with the new key. */
        sqlite3_stmt *rq = NULL;
        if (sqlite3_prepare_v2(s->db,
                "UPDATE recovery_codes SET used_at=?2, used_from='rotated-key'"
                " WHERE used_at IS NULL AND user_id=(SELECT user_id FROM devices WHERE handle=?1);",
                -1, &rq, NULL) != SQLITE_OK) {
            tx_rollback(s);
            return STORE_ERR_DB;
        }
        if (sqlite3_bind_blob(rq, 1, handle, (int)handle_len, SQLITE_TRANSIENT) != SQLITE_OK ||
            sqlite3_bind_int64(rq, 2, now) != SQLITE_OK ||
            sqlite3_step(rq) != SQLITE_DONE) {
            r = STORE_ERR_DB;
        }
        sqlite3_finalize(rq);
        if (r != STORE_OK) { tx_rollback(s); return r; }
    }

    /* The audit row carries the user, like device-enroll does: spec 15 wants
     * rotations attributable, and a NULL user_id makes them anonymous. */
    r = audit_append(s, "key-rotate", (uid_len > 0u) ? uid : NULL, uid_len,
                     handle, handle_len, drop_tokens ? "tokens-dropped" : "tokens-kept", now);
    if (r != STORE_OK) { tx_rollback(s); return r; }
    r = tx_commit(s);
    if (r == STORE_OK && rotated_at_out != NULL) { *rotated_at_out = now; }
    return r;
}

/* Revokes one device INSIDE THE CALLER'S TRANSACTION: the device row, its
 * active key and its tokens, plus the audit row. It never begins, commits or
 * rolls back -- store_revoke_device wraps it in a transaction of its own, and
 * store_recovery_consume_ex runs it for every device of the user inside the
 * transaction that also spends the code and issues the ticket (F93: those used
 * to be separate transactions, and a failure between them left a partially
 * applied recovery, which Req 14 says is impossible). `now` stamps revoked_at,
 * the key's valid_to and the audit row: the recovery's clock under revoke=all (F45). */
static store_status_t revoke_device_locked(store_t *s,
                                           const uint8_t *handle, size_t handle_len,
                                           const char *by, const uint8_t *reason, size_t reason_len,
                                           int64_t now, int *changed)
{
    store_status_t r = STORE_OK;
    if (changed != NULL) { *changed = 0; }

    /* An already-revoked device is left as it is (V4-81): revoking it again
     * answered OK and overwrote the first revocation's time, actor and
     * reason -- the record a stolen-device recovery leaves. Still OK, so the
     * API stays idempotent; nothing is written and nothing audited. */
    {
        sqlite3_stmt *q = NULL;
        int revoked = -1;
        if (sqlite3_prepare_v2(s->db, "SELECT status FROM devices WHERE handle=?1 LIMIT 1;", -1, &q, NULL) != SQLITE_OK) {
            return STORE_ERR_DB;
        }
        if (sqlite3_bind_blob(q, 1, handle, (int)handle_len, SQLITE_TRANSIENT) != SQLITE_OK) {
            r = STORE_ERR_DB;
        } else {
            const int rc = sqlite3_step(q);
            if (rc == SQLITE_ROW) {
                const unsigned char *v = sqlite3_column_text(q, 0);
                revoked = (v != NULL && strcmp((const char *)v, "revoked") == 0) ? 1 : 0;
            } else if (rc != SQLITE_DONE) {
                r = STORE_ERR_DB;
            }
        }
        sqlite3_finalize(q);
        if (r != STORE_OK) { return r; }
        if (revoked == -1) { return STORE_ERR_NOT_FOUND; }
        if (revoked == 1) { return STORE_OK; }
    }
    /* F742 (V4-355): from here on something is written. The caller was told
     * OK either way, and logged a revocation for a call that made none. */
    if (changed != NULL) { *changed = 1; }

    /* Its outstanding login codes are spent with it (F157 refuses them at
     * EXCHANGE as well; this leaves none to refuse). After the check above,
     * so a repeat revoke writes nothing by construction (V4-83). */
    r = spend_outstanding_locked(s, NULL, 0u, handle, handle_len, 0, 0, now);
    if (r != STORE_OK) { return r; }

    /* REVOKING A DEVICE ENDS ITS USER'S UNUSED RECOVERY CODES (V4-82, F164; the
     * owner's choice). Codes belong to the user, so a thief who logged in on a
     * stolen, unlocked device could mint a generation and recover with it long
     * after the device was revoked. Marked `revoked-device`, never deleted; the
     * owner mints new codes from a device still trusted. In revoke=all the
     * code being spent is already marked by then, so it is not touched. */
    {
        sqlite3_stmt *q = NULL;
        if (sqlite3_prepare_v2(s->db,
                "UPDATE recovery_codes SET used_at=?2, used_from='revoked-device'"
                " WHERE used_at IS NULL AND user_id=(SELECT user_id FROM devices WHERE handle=?1);",
                -1, &q, NULL) != SQLITE_OK) {
            return STORE_ERR_DB;
        }
        const int ok = sqlite3_bind_blob(q, 1, handle, (int)handle_len, SQLITE_TRANSIENT) == SQLITE_OK &&
                       sqlite3_bind_int64(q, 2, now) == SQLITE_OK &&
                       sqlite3_step(q) == SQLITE_DONE;
        sqlite3_finalize(q);
        if (!ok) { return STORE_ERR_DB; }
    }

    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(s->db,
            "UPDATE devices SET status='revoked', revoked_at=?2, revoked_by=?3, revoked_reason=?4"
            " WHERE handle=?1;", -1, &st, NULL) != SQLITE_OK) {
        return STORE_ERR_DB;
    }
    if (sqlite3_bind_blob(st, 1, handle, (int)handle_len, SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_bind_int64(st, 2, now) != SQLITE_OK ||
        sqlite3_bind_text(st, 3, by ? by : "", -1, SQLITE_TRANSIENT) != SQLITE_OK ||
        (reason != NULL ? sqlite3_bind_blob(st, 4, reason, (int)reason_len, SQLITE_TRANSIENT)
                        : sqlite3_bind_null(st, 4)) != SQLITE_OK ||
        sqlite3_step(st) != SQLITE_DONE) {
        r = STORE_ERR_DB;
    } else if (sqlite3_changes(s->db) == 0) {
        r = STORE_ERR_NOT_FOUND;
    }
    sqlite3_finalize(st);
    if (r != STORE_OK) { return r; }

    /* the active key goes with it */
    st = NULL;
    if (sqlite3_prepare_v2(s->db,
            "UPDATE device_keys SET status='revoked', valid_to=?2 WHERE handle=?1 AND status='active';",
            -1, &st, NULL) != SQLITE_OK) {
        return STORE_ERR_DB;
    }
    if (sqlite3_bind_blob(st, 1, handle, (int)handle_len, SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_bind_int64(st, 2, now) != SQLITE_OK ||
        sqlite3_step(st) != SQLITE_DONE) {
        r = STORE_ERR_DB;
    }
    sqlite3_finalize(st);
    if (r != STORE_OK) { return r; }

    st = NULL;
    if (sqlite3_prepare_v2(s->db, "DELETE FROM tokens WHERE handle=?1;", -1, &st, NULL) != SQLITE_OK) {
        return STORE_ERR_DB;
    }
    if (sqlite3_bind_blob(st, 1, handle, (int)handle_len, SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_step(st) != SQLITE_DONE) {
        r = STORE_ERR_DB;
    }
    sqlite3_finalize(st);
    if (r == STORE_OK) {
        char detail[STORE_AUDIT_DETAIL_MAX + 1u];
        format_audit_detail(detail, by, reason, reason_len);
        r = audit_append(s, "device-revoke", NULL, 0, handle, handle_len, detail, now);
    }
    return r;
}


store_status_t store_device_owner_role(const store_t *s, const uint8_t *handle, size_t handle_len,
                                       store_role_t *role_out)
{
    if (s == NULL || !id_ok(handle, handle_len) || role_out == NULL) { return STORE_ERR_ARG; }
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(s->db,
            "SELECT u.role FROM devices d JOIN users u ON u.user_id = d.user_id WHERE d.handle=?1 LIMIT 1;",
            -1, &st, NULL) != SQLITE_OK) {
        return STORE_ERR_DB;
    }
    store_status_t r = STORE_OK;
    if (sqlite3_bind_blob(st, 1, handle, (int)handle_len, SQLITE_TRANSIENT) != SQLITE_OK) {
        r = STORE_ERR_DB;
    } else {
        const int rc = sqlite3_step(st);
        if (rc == SQLITE_ROW)       { r = role_from_text(sqlite3_column_text(st, 0), role_out); }
        else if (rc == SQLITE_DONE) { r = STORE_ERR_NOT_FOUND; }
        else                        { r = STORE_ERR_DB; }
    }
    sqlite3_finalize(st);
    return r;
}

store_status_t store_revoke_device(store_t *s,
                                   const uint8_t *handle, size_t handle_len,
                                   const char *by, const uint8_t *reason, size_t reason_len)
{
    return store_revoke_device_said(s, handle, handle_len, by, reason, reason_len, NULL);
}

store_status_t store_revoke_device_said(store_t *s,
                                        const uint8_t *handle, size_t handle_len,
                                        const char *by, const uint8_t *reason, size_t reason_len,
                                        int *revoked_now)
{
    if (revoked_now != NULL) { *revoked_now = 0; }
    if (s == NULL || !id_ok(handle, handle_len)) { return STORE_ERR_ARG; }

    int changed = 0;
    store_status_t r = tx_begin(s);
    if (r != STORE_OK) { return r; }
    r = revoke_device_locked(s, handle, handle_len, by, reason, reason_len, now_unix(), &changed);
    if (r != STORE_OK) { tx_rollback(s); return r; }
    /* Fault point (V4-15a, CLAIMS D14): all four writes done, none committed.
     * Here and not inside revoke_device_locked, which revoke=all also runs --
     * its fault test counts the points it passes. */
    if (STORE_FAULT_POINT()) { tx_rollback(s); return STORE_ERR_DB; }
    r = tx_commit(s);
    if (r == STORE_OK && revoked_now != NULL) { *revoked_now = changed; }   /* said only once it is in the file */
    return r;
}

store_status_t store_lookup_active(const store_t *s,
                                   const uint8_t *handle, size_t handle_len,
                                   uint8_t pk_out[STORE_PK_BYTES],
                                   uint8_t *user_id_out, size_t user_id_cap, size_t *user_id_len_out,
                                   store_role_t *role_out)
{
    if (s == NULL || !id_ok(handle, handle_len) || pk_out == NULL) {
        return STORE_ERR_ARG;
    }
    sqlite3_stmt *st = s->stmt_lookup_active;
    int own = 0;
    if (st != NULL) {
        if (sqlite3_reset(st) != SQLITE_OK || sqlite3_clear_bindings(st) != SQLITE_OK) {
            return STORE_ERR_DB;
        }
    } else {
        if (prepare_lookup_active(s->db, &st) != SQLITE_OK) {
            return STORE_ERR_DB;
        }
        own = 1;
    }
    store_status_t r = STORE_OK;
    if (sqlite3_bind_blob(st, 1, handle, (int)handle_len, SQLITE_TRANSIENT) != SQLITE_OK) {
        r = STORE_ERR_DB;
    } else {
        int rc = sqlite3_step(st);
        if (rc == SQLITE_ROW) {
            size_t n = 0;
            r = copy_blob_col(st, 0, pk_out, STORE_PK_BYTES, &n);
            if (r == STORE_OK && n != STORE_PK_BYTES) { r = STORE_ERR_DAMAGED; }
            if (r == STORE_OK && user_id_out != NULL) {
                r = copy_blob_col(st, 1, user_id_out, user_id_cap, user_id_len_out);
            }
            if (r == STORE_OK && role_out != NULL) {
                r = role_from_text(sqlite3_column_text(st, 2), role_out);
            }
        } else if (rc == SQLITE_DONE) {
            r = STORE_ERR_NOT_FOUND;
        } else {
            r = STORE_ERR_DB;
        }
    }
    if (own) {
        sqlite3_finalize(st);
    } else {
        (void)sqlite3_reset(st);
        (void)sqlite3_clear_bindings(st);
    }
    return r;
}

store_status_t store_touch_last_seen(store_t *s, const uint8_t *handle, size_t handle_len)
{
    if (s == NULL || !id_ok(handle, handle_len)) { return STORE_ERR_ARG; }
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(s->db, "UPDATE devices SET last_seen=?2 WHERE handle=?1;", -1, &st, NULL) != SQLITE_OK) {
        return STORE_ERR_DB;
    }
    store_status_t r = STORE_OK;
    if (sqlite3_bind_blob(st, 1, handle, (int)handle_len, SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_bind_int64(st, 2, now_unix()) != SQLITE_OK ||
        sqlite3_step(st) != SQLITE_DONE) {
        r = STORE_ERR_DB;
    }
    sqlite3_finalize(st);
    return r;
}

/* --- tokens -------------------------------------------------------------- */

store_status_t store_add_token(store_t *s, const uint8_t token_hash[STORE_HASH_BYTES],
                               const uint8_t *user_id, size_t user_id_len,
                               const uint8_t *handle, size_t handle_len,
                               const uint8_t *hsid, size_t hsid_len,
                               int64_t issued_at, int64_t expires_at, int64_t idle_expires_at)
{
    if (s == NULL || token_hash == NULL || !id_ok(user_id, user_id_len) || !id_ok(handle, handle_len)) {
        return STORE_ERR_ARG;
    }
    store_status_t r = tx_begin(s);
    if (r != STORE_OK) { return r; }

    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(s->db,
            "INSERT INTO tokens(token_hash,user_id,handle,handshake_id,issued_at,expires_at,idle_expires_at)"
            " VALUES(?1,?2,?3,?4,?5,?6,?7);", -1, &st, NULL) != SQLITE_OK) {
        tx_rollback(s);
        return STORE_ERR_DB;
    }
    if (sqlite3_bind_blob(st, 1, token_hash, (int)STORE_HASH_BYTES, SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_bind_blob(st, 2, user_id, (int)user_id_len, SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_bind_blob(st, 3, handle, (int)handle_len, SQLITE_TRANSIENT) != SQLITE_OK ||
        (hsid != NULL ? sqlite3_bind_blob(st, 4, hsid, (int)hsid_len, SQLITE_TRANSIENT)
                      : sqlite3_bind_null(st, 4)) != SQLITE_OK ||
        sqlite3_bind_int64(st, 5, issued_at) != SQLITE_OK ||
        sqlite3_bind_int64(st, 6, expires_at) != SQLITE_OK ||
        sqlite3_bind_int64(st, 7, idle_expires_at) != SQLITE_OK) {
        r = STORE_ERR_DB;
    } else {
        int rc = sqlite3_step(st);
        if (rc == SQLITE_CONSTRAINT) { r = STORE_ERR_CONFLICT; }
        else if (rc != SQLITE_DONE)  { r = STORE_ERR_DB; }
    }
    sqlite3_finalize(st);
    if (r != STORE_OK) { tx_rollback(s); return r; }
    return tx_commit(s);
}

store_status_t store_verify_token(store_t *s, const uint8_t token_hash[STORE_HASH_BYTES], int64_t now,
                                  uint32_t idle_ttl_s,
                                  store_token_verdict_t *verdict, store_token_info_t *info)
{
    if (s == NULL || token_hash == NULL || verdict == NULL) {
        return STORE_ERR_ARG;
    }
    *verdict = STORE_TOKEN_UNKNOWN;
    if (info != NULL) {
        memset(info, 0, sizeof *info);
    }

    /* One query joins the device and the user, so the distinction between
     * "expired", "device revoked" and "user disabled" comes from the same
     * consistent read rather than three racing ones. */
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(s->db,
            "SELECT t.user_id, t.handle, t.issued_at, t.expires_at, t.idle_expires_at,"
            "       u.role, d.status, u.status"
            "  FROM tokens t"
            "  LEFT JOIN devices d ON d.handle = t.handle"
            "  LEFT JOIN users   u ON u.user_id = t.user_id"
            " WHERE t.token_hash = ?1 LIMIT 1;", -1, &st, NULL) != SQLITE_OK) {
        return STORE_ERR_DB;
    }
    store_status_t r = STORE_OK;
    int found = 0, unreadable = 0;
    int64_t expires = 0, idle = 0;
    const char *dev_status = NULL, *usr_status = NULL;
    char dev_buf[16] = {0}, usr_buf[16] = {0};

    if (sqlite3_bind_blob(st, 1, token_hash, (int)STORE_HASH_BYTES, SQLITE_TRANSIENT) != SQLITE_OK) {
        r = STORE_ERR_DB;
    } else {
        const int rc = sqlite3_step(st);
        if (rc == SQLITE_ROW) {
            found = 1;
            if (info != NULL) {
                if (copy_blob_col(st, 0, info->user_id, sizeof info->user_id, &info->user_id_len) != STORE_OK ||
                    copy_blob_col(st, 1, info->handle, sizeof info->handle, &info->handle_len) != STORE_OK) {
                    unreadable = 1;
                }
                info->issued_at = sqlite3_column_int64(st, 2);
            }
            expires = sqlite3_column_int64(st, 3);
            idle = sqlite3_column_int64(st, 4);
            if (info != NULL) {
                info->expires_at = expires;
                info->idle_expires_at = idle;
                /* F241: the status of this conversion was discarded, and the
                 * zeroed struct's role is OPERATOR. A role the store does not
                 * know left it there, and a user's valid token verified as an
                 * operator's. A row with no user (the LEFT JOIN's NULL) is
                 * the verdict's business, below; a role that IS there and
                 * cannot be read is a store that cannot answer. */
                const unsigned char *role_t = sqlite3_column_text(st, 5);
                if (role_t != NULL && role_from_text(role_t, &info->role) != STORE_OK) {
                    unreadable = 1;
                    info->role = STORE_ROLE_USER;       /* whatever happens next, not the zero */
                }
                if (role_t == NULL) { info->role = STORE_ROLE_USER; }   /* never the privileged default */
            }
            const unsigned char *d = sqlite3_column_text(st, 6);
            const unsigned char *u = sqlite3_column_text(st, 7);
            if (d != NULL) { snprintf(dev_buf, sizeof dev_buf, "%s", (const char *)d); dev_status = dev_buf; }
            if (u != NULL) { snprintf(usr_buf, sizeof usr_buf, "%s", (const char *)u); usr_status = usr_buf; }
        } else if (rc != SQLITE_DONE) {
            r = STORE_ERR_DB;
        }
    }
    sqlite3_finalize(st);
    if (r != STORE_OK) {
        return r;
    }
    if (!found) {
        *verdict = STORE_TOKEN_UNKNOWN;
        return STORE_OK;
    }

    /* Order matters and is the order the site wants to hear: a revoked device
     * or disabled user is reported even if the token also happens to have
     * expired, because that is the actionable fact. */
    if (dev_status == NULL || strcmp(dev_status, "active") != 0) {
        *verdict = STORE_TOKEN_DEVICE_REVOKED;
        return STORE_OK;
    }
    if (usr_status == NULL || strcmp(usr_status, "active") != 0) {
        *verdict = STORE_TOKEN_USER_DISABLED;
        return STORE_OK;
    }
    if (now >= expires) {
        *verdict = STORE_TOKEN_EXPIRED;
        return STORE_OK;
    }
    if (now >= idle) {
        *verdict = STORE_TOKEN_IDLE_EXPIRED;
        return STORE_OK;
    }

    /* The token would verify. A row that could not be read in full cannot be
     * answered OK (F241); the refusals above did not need it, and a revoked
     * device or a disabled user is still told as that. */
    if (unreadable) {
        if (info != NULL) {
            memset(info, 0, sizeof *info);
            info->role = STORE_ROLE_USER;
        }
        return STORE_ERR_DAMAGED;      /* the caller answers `internal` (spec 8, erratum 96) */
    }

    /* Slide the idle window, capped by the absolute lifetime. */
    int64_t new_idle = idle;
    if (idle_ttl_s > 0u) {
        new_idle = now + (int64_t)idle_ttl_s;
        if (new_idle > expires) {
            new_idle = expires;
        }
    }
    sqlite3_stmt *up = NULL;
    if (sqlite3_prepare_v2(s->db,
            "UPDATE tokens SET last_verified_at=?2, idle_expires_at=?3 WHERE token_hash=?1;",
            -1, &up, NULL) != SQLITE_OK) {
        return STORE_ERR_DB;
    }
    if (sqlite3_bind_blob(up, 1, token_hash, (int)STORE_HASH_BYTES, SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_bind_int64(up, 2, now) != SQLITE_OK ||
        sqlite3_bind_int64(up, 3, new_idle) != SQLITE_OK ||
        sqlite3_step(up) != SQLITE_DONE) {
        r = STORE_ERR_DB;
    }
    sqlite3_finalize(up);
    if (r != STORE_OK) {
        return r;
    }
    if (info != NULL) {
        info->idle_expires_at = new_idle;
    }
    *verdict = STORE_TOKEN_OK;
    return STORE_OK;
}

static store_status_t delete_where_blob(store_t *s, const char *sql, const uint8_t *key, size_t key_len,
                                        size_t *n_out)
{
    if (n_out != NULL) { *n_out = 0u; }
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(s->db, sql, -1, &st, NULL) != SQLITE_OK) {
        return STORE_ERR_DB;
    }
    store_status_t r = STORE_OK;
    if (sqlite3_bind_blob(st, 1, key, (int)key_len, SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_step(st) != SQLITE_DONE) {
        r = STORE_ERR_DB;
    } else if (n_out != NULL) {
        const int ch = sqlite3_changes(s->db);
        *n_out = (ch > 0) ? (size_t)ch : 0u;
    }
    sqlite3_finalize(st);
    return r;
}

store_status_t store_delete_token(store_t *s, const uint8_t token_hash[STORE_HASH_BYTES], size_t *n_out)
{
    if (s == NULL || token_hash == NULL) { return STORE_ERR_ARG; }
    return delete_where_blob(s, "DELETE FROM tokens WHERE token_hash=?1;", token_hash, STORE_HASH_BYTES, n_out);
}

store_status_t store_delete_tokens_for_handle(store_t *s, const uint8_t *user_id, size_t user_id_len,
                                              const uint8_t *handle, size_t handle_len, size_t *n_out)
{
    if (n_out != NULL) { *n_out = 0u; }
    if (s == NULL || !id_ok(user_id, user_id_len) || !id_ok(handle, handle_len)) { return STORE_ERR_ARG; }
    /* F123: scoped to the user as well as the handle. Before V4-60 only the
     * handle was bound, so `REVOKE-TOKENS user=` named one user and revoked
     * another user's device's tokens. */
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(s->db, "DELETE FROM tokens WHERE handle=?1 AND user_id=?2;", -1, &st, NULL) != SQLITE_OK) {
        return STORE_ERR_DB;
    }
    store_status_t r = STORE_OK;
    if (sqlite3_bind_blob(st, 1, handle, (int)handle_len, SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_bind_blob(st, 2, user_id, (int)user_id_len, SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_step(st) != SQLITE_DONE) {
        r = STORE_ERR_DB;
    } else if (n_out != NULL) {
        const int ch = sqlite3_changes(s->db);
        *n_out = (ch > 0) ? (size_t)ch : 0u;
    }
    sqlite3_finalize(st);
    return r;
}

store_status_t store_delete_tokens_for_user(store_t *s, const uint8_t *user_id, size_t user_id_len, size_t *n_out)
{
    if (s == NULL || !id_ok(user_id, user_id_len)) { return STORE_ERR_ARG; }
    return delete_where_blob(s, "DELETE FROM tokens WHERE user_id=?1;", user_id, user_id_len, n_out);
}

/* --- login codes ---------------------------------------------------------- */

store_status_t store_add_login_code(store_t *s, const uint8_t code_hash[STORE_HASH_BYTES],
                                    const uint8_t *user_id, size_t user_id_len,
                                    const uint8_t *handle, size_t handle_len,
                                    const uint8_t *hsid, size_t hsid_len,
                                    const uint8_t state_hash[STORE_HASH_BYTES],
                                    int64_t issued_at, int64_t expires_at)
{
    if (s == NULL || code_hash == NULL || state_hash == NULL ||
        !id_ok(user_id, user_id_len) || !id_ok(handle, handle_len)) {
        return STORE_ERR_ARG;
    }
    store_status_t r = tx_begin(s);
    if (r != STORE_OK) { return r; }

    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(s->db,
            "INSERT INTO login_codes(code_hash,user_id,handle,handshake_id,state_hash,issued_at,expires_at)"
            " VALUES(?1,?2,?3,?4,?5,?6,?7);", -1, &st, NULL) != SQLITE_OK) {
        tx_rollback(s);
        return STORE_ERR_DB;
    }
    if (sqlite3_bind_blob(st, 1, code_hash, (int)STORE_HASH_BYTES, SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_bind_blob(st, 2, user_id, (int)user_id_len, SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_bind_blob(st, 3, handle, (int)handle_len, SQLITE_TRANSIENT) != SQLITE_OK ||
        (hsid != NULL ? sqlite3_bind_blob(st, 4, hsid, (int)hsid_len, SQLITE_TRANSIENT)
                      : sqlite3_bind_null(st, 4)) != SQLITE_OK ||
        sqlite3_bind_blob(st, 5, state_hash, (int)STORE_HASH_BYTES, SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_bind_int64(st, 6, issued_at) != SQLITE_OK ||
        sqlite3_bind_int64(st, 7, expires_at) != SQLITE_OK) {
        r = STORE_ERR_DB;
    } else {
        int rc = sqlite3_step(st);
        if (rc == SQLITE_CONSTRAINT) { r = STORE_ERR_CONFLICT; }
        else if (rc != SQLITE_DONE)  { r = STORE_ERR_DB; }
    }
    sqlite3_finalize(st);
    if (r != STORE_OK) { tx_rollback(s); return r; }
    return tx_commit(s);
}

store_status_t store_consume_login_code_ex(store_t *s, const uint8_t code_hash[STORE_HASH_BYTES],
                                           const uint8_t state_hash[STORE_HASH_BYTES], int64_t now,
                                           store_code_verdict_t *verdict,
                                           uint8_t *user_id_out, size_t user_id_cap, size_t *user_id_len_out,
                                           uint8_t *handle_out, size_t handle_cap, size_t *handle_len_out)
{
    return store_consume_login_code_hs(s, code_hash, state_hash, now, verdict, user_id_out, user_id_cap,
                                       user_id_len_out, handle_out, handle_cap, handle_len_out, NULL, NULL);
}

store_status_t store_consume_login_code_hs(store_t *s, const uint8_t code_hash[STORE_HASH_BYTES],
                                           const uint8_t state_hash[STORE_HASH_BYTES], int64_t now,
                                           store_code_verdict_t *verdict,
                                           uint8_t *user_id_out, size_t user_id_cap, size_t *user_id_len_out,
                                           uint8_t *handle_out, size_t handle_cap, size_t *handle_len_out,
                                           uint8_t hsid_out[STORE_HSID_BYTES], size_t *hsid_len_out)
{
    if (hsid_len_out != NULL) { *hsid_len_out = 0; }
    if (s == NULL || code_hash == NULL || state_hash == NULL || verdict == NULL) {
        return STORE_ERR_ARG;
    }
    *verdict = STORE_CODE_UNKNOWN;

    store_status_t r = tx_begin(s);
    if (r != STORE_OK) { return r; }

    /* Read the row WITHOUT the used/expiry filters, so the four outcomes can
     * be told apart instead of collapsing into "not found". */
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(s->db,
            "SELECT user_id, handle, state_hash, expires_at, used_at, handshake_id FROM login_codes"
            " WHERE code_hash=?1 LIMIT 1;", -1, &st, NULL) != SQLITE_OK) {
        tx_rollback(s);
        return STORE_ERR_DB;
    }
    int found = 0, used = 0;
    int64_t expires = 0;
    uint8_t stored_state[STORE_HASH_BYTES];
    size_t n_state = 0;
    /* Read whatever the caller asked for; the status check below needs both. */
    uint8_t uid[STORE_ID_MAX], hnd[STORE_ID_MAX], hsid[STORE_HSID_BYTES];
    size_t uid_len = 0, hnd_len = 0, hsid_len = 0;

    if (sqlite3_bind_blob(st, 1, code_hash, (int)STORE_HASH_BYTES, SQLITE_TRANSIENT) != SQLITE_OK) {
        r = STORE_ERR_DB;
    } else {
        const int rc = sqlite3_step(st);
        if (rc == SQLITE_ROW) {
            found = 1;
            r = copy_blob_col(st, 0, uid, sizeof uid, &uid_len);
            if (r == STORE_OK) { r = copy_blob_col(st, 1, hnd, sizeof hnd, &hnd_len); }
            if (r == STORE_OK) { r = copy_blob_col(st, 2, stored_state, sizeof stored_state, &n_state); }
            expires = sqlite3_column_int64(st, 3);
            used = (sqlite3_column_type(st, 4) != SQLITE_NULL);
            /* The handshake the code came from (F244). A code issued without
             * one (the column allows NULL) simply has none to hand on. */
            if (r == STORE_OK && sqlite3_column_type(st, 5) != SQLITE_NULL) {
                r = copy_blob_col(st, 5, hsid, sizeof hsid, &hsid_len);
            }
        } else if (rc != SQLITE_DONE) {
            r = STORE_ERR_DB;
        }
    }
    sqlite3_finalize(st);
    if (r != STORE_OK) { tx_rollback(s); return r; }

    if (!found)            { tx_rollback(s); *verdict = STORE_CODE_UNKNOWN; return STORE_OK; }
    if (used)              { tx_rollback(s); *verdict = STORE_CODE_USED;    return STORE_OK; }
    if (now >= expires)    { tx_rollback(s); *verdict = STORE_CODE_EXPIRED; return STORE_OK; }
    if (n_state != STORE_HASH_BYTES ||
        sodium_memcmp(stored_state, state_hash, STORE_HASH_BYTES) != 0) {
        tx_rollback(s);
        *verdict = STORE_CODE_STATE_MISMATCH;   /* the login-CSRF binding (Req 5) */
        return STORE_OK;
    }

    /* THE DEVICE AND THE USER MUST STILL BE ACTIVE (V4-79, F157). A code lives
     * 60 s, and revoking a device or disabling a user deletes their tokens but
     * not a code already issued: before this check, a stolen device's code
     * held across the owner's `RECOVERY-USE revoke=all` still exchanged for a
     * token, enough to mint new recovery codes and take the account back. In
     * this transaction, so nothing can change between the check and the spend.
     * A refused code is spent too, so a later re-enable cannot revive it. */
    store_code_verdict_t inactive = STORE_CODE_OK;
    st = NULL;
    if (sqlite3_prepare_v2(s->db,
            "SELECT d.status, u.status FROM devices d JOIN users u ON u.user_id = d.user_id"
            " WHERE d.handle=?1 AND d.user_id=?2 LIMIT 1;", -1, &st, NULL) != SQLITE_OK) {
        tx_rollback(s);
        return STORE_ERR_DB;
    }
    if (sqlite3_bind_blob(st, 1, hnd, (int)hnd_len, SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_bind_blob(st, 2, uid, (int)uid_len, SQLITE_TRANSIENT) != SQLITE_OK) {
        r = STORE_ERR_DB;
    } else {
        const int rc = sqlite3_step(st);
        if (rc == SQLITE_ROW) {
            const unsigned char *ds = sqlite3_column_text(st, 0), *us = sqlite3_column_text(st, 1);
            if (us == NULL || strcmp((const char *)us, "active") != 0) {
                inactive = STORE_CODE_USER_DISABLED;
            } else if (ds == NULL || strcmp((const char *)ds, "active") != 0) {
                inactive = STORE_CODE_DEVICE_REVOKED;
            }
        } else if (rc == SQLITE_DONE) {
            inactive = STORE_CODE_DEVICE_REVOKED;      /* no such device any more */
        } else {
            r = STORE_ERR_DB;
        }
    }
    sqlite3_finalize(st);
    if (r != STORE_OK) { tx_rollback(s); return r; }

    st = NULL;
    if (sqlite3_prepare_v2(s->db, "UPDATE login_codes SET used_at=?2 WHERE code_hash=?1;", -1, &st, NULL) != SQLITE_OK) {
        tx_rollback(s);
        return STORE_ERR_DB;
    }
    if (sqlite3_bind_blob(st, 1, code_hash, (int)STORE_HASH_BYTES, SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_bind_int64(st, 2, now) != SQLITE_OK ||
        sqlite3_step(st) != SQLITE_DONE) {
        r = STORE_ERR_DB;
    }
    sqlite3_finalize(st);
    if (r != STORE_OK) { tx_rollback(s); return r; }

    r = tx_commit(s);
    if (r != STORE_OK) { return r; }
    *verdict = inactive;
    if (inactive == STORE_CODE_OK) {
        if (user_id_out != NULL) {
            if (uid_len > user_id_cap) { return STORE_ERR_ARG; }
            memcpy(user_id_out, uid, uid_len);
            if (user_id_len_out != NULL) { *user_id_len_out = uid_len; }
        }
        if (handle_out != NULL) {
            if (hnd_len > handle_cap) { return STORE_ERR_ARG; }
            memcpy(handle_out, hnd, hnd_len);
            if (handle_len_out != NULL) { *handle_len_out = hnd_len; }
        }
        if (hsid_out != NULL && hsid_len_out != NULL) {
            memcpy(hsid_out, hsid, hsid_len);
            *hsid_len_out = hsid_len;
        }
    }
    return STORE_OK;
}

/* The original coarse form, kept because V4-8b's tests pin its behaviour:
 * OK, CONFLICT for a state mismatch, NOT_FOUND for anything else. */
store_status_t store_consume_login_code(store_t *s, const uint8_t code_hash[STORE_HASH_BYTES],
                                        const uint8_t state_hash[STORE_HASH_BYTES], int64_t now,
                                        uint8_t *user_id_out, size_t user_id_cap, size_t *user_id_len_out,
                                        uint8_t *handle_out, size_t handle_cap, size_t *handle_len_out)
{
    store_code_verdict_t v = STORE_CODE_UNKNOWN;
    const store_status_t r = store_consume_login_code_ex(s, code_hash, state_hash, now, &v,
                                                         user_id_out, user_id_cap, user_id_len_out,
                                                         handle_out, handle_cap, handle_len_out);
    if (r != STORE_OK) {
        return r;
    }
    switch (v) {
    case STORE_CODE_OK:             return STORE_OK;
    case STORE_CODE_STATE_MISMATCH: return STORE_ERR_CONFLICT;
    default:                        return STORE_ERR_NOT_FOUND;
    }
}

/* --- recovery codes / tickets --------------------------------------------- */

/* ---------------------------------------------------------------------------
 * Recovery codes and enrollment tickets (V4-9d, spec §10.3, §9.3).
 *
 * Every mutation below is exactly one transaction, and the Argon2id work that
 * decides WHICH code matched happens outside them -- see store.h.
 * ------------------------------------------------------------------------- */

store_status_t store_recovery_lock_state(const store_t *s,
                                         const uint8_t *user_id, size_t user_id_len,
                                         int64_t now, int *locked_out,
                                         int64_t *locked_until_out, int *fail_count_out)
{
    if (s == NULL || !id_ok(user_id, user_id_len) || locked_out == NULL) {
        return STORE_ERR_ARG;
    }
    *locked_out = 0;
    if (locked_until_out != NULL) { *locked_until_out = 0; }
    if (fail_count_out != NULL)   { *fail_count_out = 0; }

    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(s->db,
            "SELECT recovery_fail_count, recovery_locked_until FROM users WHERE user_id=?1 LIMIT 1;",
            -1, &st, NULL) != SQLITE_OK) {
        return STORE_ERR_DB;
    }
    store_status_t r = STORE_OK;
    if (sqlite3_bind_blob(st, 1, user_id, (int)user_id_len, SQLITE_TRANSIENT) != SQLITE_OK) {
        r = STORE_ERR_DB;
    } else {
        const int rc = sqlite3_step(st);
        if (rc == SQLITE_ROW) {
            const int64_t until = sqlite3_column_int64(st, 1);
            if (fail_count_out != NULL)   { *fail_count_out = sqlite3_column_int(st, 0); }
            if (locked_until_out != NULL) { *locked_until_out = until; }
            *locked_out = (now < until) ? 1 : 0;
        } else if (rc == SQLITE_DONE) {
            r = STORE_ERR_NOT_FOUND;
        } else {
            r = STORE_ERR_DB;
        }
    }
    sqlite3_finalize(st);
    return r;
}

store_status_t store_list_unused_recovery_codes(const store_t *s,
                                                const uint8_t *user_id, size_t user_id_len,
                                                store_recovery_code_fn fn, void *ctx)
{
    if (s == NULL || !id_ok(user_id, user_id_len) || fn == NULL) {
        return STORE_ERR_ARG;
    }
    sqlite3_stmt *st = NULL;
    /* Newest first: a user who has just been re-issued codes is most likely to
     * be holding one of those. Order does not affect correctness -- every
     * unused code is tried until one verifies. */
    if (sqlite3_prepare_v2(s->db,
            "SELECT code_id, pwhash_str FROM recovery_codes"
            " WHERE user_id=?1 AND used_at IS NULL ORDER BY code_id DESC;",
            -1, &st, NULL) != SQLITE_OK) {
        return STORE_ERR_DB;
    }
    store_status_t r = STORE_OK;
    if (sqlite3_bind_blob(st, 1, user_id, (int)user_id_len, SQLITE_TRANSIENT) != SQLITE_OK) {
        r = STORE_ERR_DB;
    } else {
        int rc;
        while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
            const char *h = (const char *)sqlite3_column_text(st, 1);
            if (h == NULL) { continue; }
            if (fn(ctx, sqlite3_column_int64(st, 0), h) != 0) {
                break;                      /* the verify loop found its match */
            }
        }
        if (rc != SQLITE_ROW && rc != SQLITE_DONE) { r = STORE_ERR_DB; }
    }
    sqlite3_finalize(st);
    return r;
}

store_status_t store_recovery_replace_ex(store_t *s, const uint8_t *user_id, size_t user_id_len,
                                         const char *const *pwhash_strs, size_t n,
                                         int64_t now, int clear_lockout, size_t *superseded_out)
{
    if (s == NULL || !id_ok(user_id, user_id_len) || pwhash_strs == NULL || n == 0u) {
        return STORE_ERR_ARG;
    }
    for (size_t i = 0; i < n; i++) {
        if (pwhash_strs[i] == NULL) { return STORE_ERR_ARG; }
    }
    if (superseded_out != NULL) { *superseded_out = 0u; }

    store_status_t r = tx_begin(s);
    if (r != STORE_OK) { return r; }

    /* The user must exist: issuing codes for nobody would be a silent no-op. */
    int exists = 0;
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(s->db, "SELECT 1 FROM users WHERE user_id=?1 LIMIT 1;", -1, &st, NULL) != SQLITE_OK) {
        tx_rollback(s);
        return STORE_ERR_DB;
    }
    if (sqlite3_bind_blob(st, 1, user_id, (int)user_id_len, SQLITE_TRANSIENT) != SQLITE_OK) {
        r = STORE_ERR_DB;
    } else {
        const int rc = sqlite3_step(st);
        if (rc == SQLITE_ROW)       { exists = 1; }
        else if (rc != SQLITE_DONE) { r = STORE_ERR_DB; }
    }
    sqlite3_finalize(st);
    if (r != STORE_OK)  { tx_rollback(s); return r; }
    if (!exists)        { tx_rollback(s); return STORE_ERR_NOT_FOUND; }

    /* A new generation ends the tickets the old one minted (F161): a ticket
     * from a superseded code would otherwise still enroll for its 10 minutes. */
    r = spend_outstanding_locked(s, user_id, user_id_len, NULL, 0u, 0, 1, now);   /* tickets only */
    if (r != STORE_OK)  { tx_rollback(s); return r; }

    /* Supersede the previous generation. Marked, never deleted (§10.3), and
     * distinguishable in the audit trail from a code the user actually spent. */
    st = NULL;
    if (sqlite3_prepare_v2(s->db,
            "UPDATE recovery_codes SET used_at=?2, used_from='superseded'"
            " WHERE user_id=?1 AND used_at IS NULL;", -1, &st, NULL) != SQLITE_OK) {
        tx_rollback(s);
        return STORE_ERR_DB;
    }
    if (sqlite3_bind_blob(st, 1, user_id, (int)user_id_len, SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_bind_int64(st, 2, now) != SQLITE_OK ||
        sqlite3_step(st) != SQLITE_DONE) {
        r = STORE_ERR_DB;
    } else if (superseded_out != NULL) {
        *superseded_out = (size_t)sqlite3_changes(s->db);
    }
    sqlite3_finalize(st);
    if (r != STORE_OK) { tx_rollback(s); return r; }

    for (size_t i = 0; i < n && r == STORE_OK; i++) {
        st = NULL;
        if (sqlite3_prepare_v2(s->db,
                "INSERT INTO recovery_codes(user_id,pwhash_str,issued_at) VALUES(?1,?2,?3);",
                -1, &st, NULL) != SQLITE_OK) {
            tx_rollback(s);
            return STORE_ERR_DB;
        }
        if (sqlite3_bind_blob(st, 1, user_id, (int)user_id_len, SQLITE_TRANSIENT) != SQLITE_OK ||
            sqlite3_bind_text(st, 2, pwhash_strs[i], -1, SQLITE_TRANSIENT) != SQLITE_OK ||
            sqlite3_bind_int64(st, 3, now) != SQLITE_OK ||
            sqlite3_step(st) != SQLITE_DONE) {
            r = STORE_ERR_DB;
        }
        sqlite3_finalize(st);
    }
    if (r != STORE_OK) { tx_rollback(s); return r; }

    /* F436: administrative RECOVERY-ISSUE clears recovery lockout atomically.
     * Site RECOVERY-ISSUE passes clear_lockout=0 so callers cannot bypass it. */
    if (clear_lockout != 0) {
        st = NULL;
        if (sqlite3_prepare_v2(s->db,
                "UPDATE users SET recovery_fail_count = 0, recovery_locked_until = 0"
                " WHERE user_id = ?1;", -1, &st, NULL) != SQLITE_OK) {
            tx_rollback(s);
            return STORE_ERR_DB;
        }
        if (sqlite3_bind_blob(st, 1, user_id, (int)user_id_len, SQLITE_TRANSIENT) != SQLITE_OK ||
            sqlite3_step(st) != SQLITE_DONE) {
            r = STORE_ERR_DB;
        }
        sqlite3_finalize(st);
        if (r != STORE_OK) { tx_rollback(s); return r; }
    }

    char detail[32];
    (void)snprintf(detail, sizeof detail, "issued-%zu", n);   /* one word (F396) */
    r = audit_append(s, "recovery-issue", user_id, user_id_len, NULL, 0u, detail, now);
    if (r != STORE_OK) { tx_rollback(s); return r; }
    return tx_commit(s);
}

store_status_t store_recovery_replace(store_t *s, const uint8_t *user_id, size_t user_id_len,
                                      const char *const *pwhash_strs, size_t n,
                                      int64_t now, size_t *superseded_out)
{
    return store_recovery_replace_ex(s, user_id, user_id_len, pwhash_strs, n,
                                     now, 0, superseded_out);
}

store_status_t store_recovery_consume(store_t *s, int64_t code_id,
                                      const uint8_t *user_id, size_t user_id_len,
                                      const uint8_t ticket_hash[STORE_HASH_BYTES],
                                      int64_t now, int64_t expires_at)
{
    return store_recovery_consume_ex(s, code_id, user_id, user_id_len, ticket_hash,
                                     now, expires_at, 0, NULL);
}

store_status_t store_recovery_consume_ex(store_t *s, int64_t code_id,
                                         const uint8_t *user_id, size_t user_id_len,
                                         const uint8_t ticket_hash[STORE_HASH_BYTES],
                                         int64_t now, int64_t expires_at,
                                         int revoke_all, size_t *revoked_out)
{
    if (revoked_out != NULL) { *revoked_out = 0u; }
    if (s == NULL || !id_ok(user_id, user_id_len) || ticket_hash == NULL) {
        return STORE_ERR_ARG;
    }
    store_status_t r = tx_begin(s);
    if (r != STORE_OK) { return r; }

    /* Re-check inside the transaction what the caller checked outside it: the
     * row is still unused AND is this user's. Verification ran outside, so
     * another connection could have spent the code in the meantime. */
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(s->db,
            "UPDATE recovery_codes SET used_at=?2, used_from='recovery-use'"
            " WHERE code_id=?1 AND used_at IS NULL AND user_id=?3;", -1, &st, NULL) != SQLITE_OK) {
        tx_rollback(s);
        return STORE_ERR_DB;
    }
    if (sqlite3_bind_int64(st, 1, code_id) != SQLITE_OK ||
        sqlite3_bind_int64(st, 2, now) != SQLITE_OK ||
        sqlite3_bind_blob(st, 3, user_id, (int)user_id_len, SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_step(st) != SQLITE_DONE) {
        r = STORE_ERR_DB;
    } else if (sqlite3_changes(s->db) == 0) {
        r = STORE_ERR_NOT_FOUND;            /* already used, or not this user's */
    }
    sqlite3_finalize(st);
    if (r != STORE_OK) { tx_rollback(s); return r; }

    /* The window a non-transactional implementation would leave half-open: the
     * code is spent but no ticket exists, so the user has burned their one way
     * back in and received nothing. Armed only in the test build. */
    if (STORE_FAULT_POINT()) {
        tx_rollback(s);
        return STORE_ERR_DB;
    }

    /* A successful recovery clears the guessing counters (§10.3). */
    st = NULL;
    if (sqlite3_prepare_v2(s->db,
            "UPDATE users SET recovery_fail_count=0, recovery_locked_until=0 WHERE user_id=?1;",
            -1, &st, NULL) != SQLITE_OK) {
        tx_rollback(s);
        return STORE_ERR_DB;
    }
    if (sqlite3_bind_blob(st, 1, user_id, (int)user_id_len, SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_step(st) != SQLITE_DONE) {
        r = STORE_ERR_DB;
    }
    sqlite3_finalize(st);
    if (r != STORE_OK) { tx_rollback(s); return r; }

    /* revoke=all is the stolen-device path: every ticket and login code the
     * user had outstanding goes, BEFORE this recovery's own ticket is
     * inserted (F161). */
    if (revoke_all) {
        r = spend_outstanding_locked(s, user_id, user_id_len, NULL, 0u, 1, 1, now);
        if (r != STORE_OK) { tx_rollback(s); return r; }
    }

    st = NULL;
    if (sqlite3_prepare_v2(s->db,
            "INSERT INTO enroll_tickets(ticket_hash,user_id,issued_at,expires_at) VALUES(?1,?2,?3,?4);",
            -1, &st, NULL) != SQLITE_OK) {
        tx_rollback(s);
        return STORE_ERR_DB;
    }
    if (sqlite3_bind_blob(st, 1, ticket_hash, (int)STORE_HASH_BYTES, SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_bind_blob(st, 2, user_id, (int)user_id_len, SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_bind_int64(st, 3, now) != SQLITE_OK ||
        sqlite3_bind_int64(st, 4, expires_at) != SQLITE_OK) {
        r = STORE_ERR_DB;
    } else {
        const int rc = sqlite3_step(st);
        if (rc == SQLITE_CONSTRAINT) { r = STORE_ERR_CONFLICT; }
        else if (rc != SQLITE_DONE)  { r = STORE_ERR_DB; }
    }
    sqlite3_finalize(st);
    if (r != STORE_OK) { tx_rollback(s); return r; }

    /* revoke=all (§10.3): every active device of this user, in THIS
     * transaction, so the code, the ticket and the revocations commit together
     * or not at all (F93). One active handle at a time: each revocation takes
     * its device out of the set, so the loop ends when the set is empty.
     * V4-284, F470: it used to stop after 1024 devices and commit, answering
     * OK with the newest devices still active -- a thief who had enrolled
     * more kept theirs through the owner's revoke=all. What the guard was
     * for, a store that hands back a device it did not take out of the set,
     * is now caught as that: the same handle twice rolls the whole recovery
     * back as damaged. */
    size_t revoked = 0;
    uint8_t prev[STORE_ID_MAX];
    size_t prevn = 0;
    while (revoke_all) {
        uint8_t h[STORE_ID_MAX];
        size_t hn = 0;
        int found = 0;
        st = NULL;
        if (sqlite3_prepare_v2(s->db,
                "SELECT handle FROM devices WHERE user_id=?1 AND status='active' LIMIT 1;",
                -1, &st, NULL) != SQLITE_OK) {
            tx_rollback(s);
            return STORE_ERR_DB;
        }
        if (sqlite3_bind_blob(st, 1, user_id, (int)user_id_len, SQLITE_TRANSIENT) != SQLITE_OK) {
            r = STORE_ERR_DB;
        } else {
            const int rc = sqlite3_step(st);
            if (rc == SQLITE_ROW) {
                const int n = sqlite3_column_bytes(st, 0);
                if (n <= 0 || (size_t)n > sizeof h) {
                    r = STORE_ERR_DAMAGED;
                } else {
                    memcpy(h, sqlite3_column_blob(st, 0), (size_t)n);
                    hn = (size_t)n;
                    found = 1;
                }
            } else if (rc != SQLITE_DONE) {
                r = STORE_ERR_DB;
            }
        }
        sqlite3_finalize(st);
        if (r != STORE_OK) { tx_rollback(s); return r; }
        if (!found) { break; }
        if (hn == prevn && memcmp(h, prev, hn) == 0) { tx_rollback(s); return STORE_ERR_DAMAGED; }
        memcpy(prev, h, hn);
        prevn = hn;
        r = revoke_device_locked(s, h, hn, "recovery",
                                 (const uint8_t *)"recovery revoke=all", 19u, now, NULL);
        if (r != STORE_OK) { tx_rollback(s); return r; }
        revoked++;
        /* Between two revocations: where the separate-transaction version
         * left some devices revoked and others live. Armed only in tests. */
        if (STORE_FAULT_POINT()) {
            tx_rollback(s);
            return STORE_ERR_DB;
        }
    }

    r = audit_append(s, "recovery-use", user_id, user_id_len, NULL, 0u, "ok", now);
    if (r != STORE_OK) { tx_rollback(s); return r; }
    r = tx_commit(s);
    if (r == STORE_OK && revoked_out != NULL) { *revoked_out = revoked; }
    return r;
}

store_status_t store_recovery_note_failure(store_t *s, const uint8_t *user_id, size_t user_id_len,
                                           int64_t now, int threshold, int64_t lock_seconds,
                                           int *locked_out, int64_t *locked_until_out)
{
    if (s == NULL || !id_ok(user_id, user_id_len) || threshold < 1 || lock_seconds < 0) {
        return STORE_ERR_ARG;
    }
    if (locked_out != NULL)       { *locked_out = 0; }
    if (locked_until_out != NULL) { *locked_until_out = 0; }

    store_status_t r = tx_begin(s);
    if (r != STORE_OK) { return r; }

    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(s->db,
            "UPDATE users SET recovery_fail_count=recovery_fail_count+1 WHERE user_id=?1;",
            -1, &st, NULL) != SQLITE_OK) {
        tx_rollback(s);
        return STORE_ERR_DB;
    }
    if (sqlite3_bind_blob(st, 1, user_id, (int)user_id_len, SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_step(st) != SQLITE_DONE) {
        r = STORE_ERR_DB;
    } else if (sqlite3_changes(s->db) == 0) {
        r = STORE_ERR_NOT_FOUND;
    }
    sqlite3_finalize(st);
    if (r != STORE_OK) { tx_rollback(s); return r; }

    int count = 0;
    st = NULL;
    if (sqlite3_prepare_v2(s->db, "SELECT recovery_fail_count FROM users WHERE user_id=?1 LIMIT 1;",
                           -1, &st, NULL) != SQLITE_OK) {
        tx_rollback(s);
        return STORE_ERR_DB;
    }
    if (sqlite3_bind_blob(st, 1, user_id, (int)user_id_len, SQLITE_TRANSIENT) != SQLITE_OK) {
        r = STORE_ERR_DB;
    } else {
        const int rc = sqlite3_step(st);
        if (rc == SQLITE_ROW)       { count = sqlite3_column_int(st, 0); }
        else if (rc == SQLITE_DONE) { r = STORE_ERR_NOT_FOUND; }
        else                        { r = STORE_ERR_DB; }
    }
    sqlite3_finalize(st);
    if (r != STORE_OK) { tx_rollback(s); return r; }

    if (count >= threshold) {
        /* Lock, and zero the counter: after the lock expires the user gets a
         * fresh allowance rather than re-locking on their next mistake. */
        const int64_t until = now + lock_seconds;
        st = NULL;
        if (sqlite3_prepare_v2(s->db,
                "UPDATE users SET recovery_locked_until=?2, recovery_fail_count=0 WHERE user_id=?1;",
                -1, &st, NULL) != SQLITE_OK) {
            tx_rollback(s);
            return STORE_ERR_DB;
        }
        if (sqlite3_bind_blob(st, 1, user_id, (int)user_id_len, SQLITE_TRANSIENT) != SQLITE_OK ||
            sqlite3_bind_int64(st, 2, until) != SQLITE_OK ||
            sqlite3_step(st) != SQLITE_DONE) {
            r = STORE_ERR_DB;
        }
        sqlite3_finalize(st);
        if (r != STORE_OK) { tx_rollback(s); return r; }

        if (locked_out != NULL)       { *locked_out = 1; }
        if (locked_until_out != NULL) { *locked_until_out = until; }
        r = audit_append(s, "recovery-locked", user_id, user_id_len, NULL, 0u, "five-failures", now);   /* one word, ASCII (F396) */
    } else {
        r = audit_append(s, "recovery-use", user_id, user_id_len, NULL, 0u, "invalid", now);
    }
    if (r != STORE_OK) { tx_rollback(s); return r; }
    return tx_commit(s);
}

store_status_t store_enroll_via_ticket_ex(store_t *s,
                                       const uint8_t ticket_hash[STORE_HASH_BYTES],
                                       const uint8_t *expect_user, size_t expect_user_len,
                                       const uint8_t *handle, size_t handle_len,
                                       const uint8_t pk[STORE_PK_BYTES],
                                       const uint8_t *label, size_t label_len,
                                       int64_t now, int *idempotent_out)
{
    if (idempotent_out != NULL) { *idempotent_out = 0; }
    if (s == NULL || ticket_hash == NULL || !id_ok(handle, handle_len) || pk == NULL ||
        !id_ok(expect_user, expect_user_len)) {
        return STORE_ERR_ARG;
    }
    store_status_t r = tx_begin(s);
    if (r != STORE_OK) { return r; }

    uint8_t user[STORE_ID_MAX];
    size_t user_len = 0;
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(s->db,
            "SELECT user_id FROM enroll_tickets"
            " WHERE ticket_hash=?1 AND used_at IS NULL AND expires_at>?2 LIMIT 1;",
            -1, &st, NULL) != SQLITE_OK) {
        tx_rollback(s);
        return STORE_ERR_DB;
    }
    if (sqlite3_bind_blob(st, 1, ticket_hash, (int)STORE_HASH_BYTES, SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_bind_int64(st, 2, now) != SQLITE_OK) {
        r = STORE_ERR_DB;
    } else {
        const int rc = sqlite3_step(st);
        if (rc == SQLITE_ROW)       { r = copy_blob_col(st, 0, user, sizeof user, &user_len); }
        else if (rc == SQLITE_DONE) { r = STORE_ERR_NOT_FOUND; }  /* unknown, expired or used */
        else                        { r = STORE_ERR_DB; }
    }
    sqlite3_finalize(st);
    if (r != STORE_OK) { tx_rollback(s); return r; }

    /* The ticket must be THIS user's, checked here rather than by the caller
     * after the fact -- by then the ticket would already be spent. Folded into
     * NOT_FOUND so the four ways a ticket can be unusable stay one answer. */
    if (user_len != expect_user_len || sodium_memcmp(user, expect_user, user_len) != 0) {
        tx_rollback(s);
        return STORE_ERR_NOT_FOUND;
    }

    /* The user must still be active: a ticket is not a way past a disable. */
    char status[16] = {0};
    st = NULL;
    if (sqlite3_prepare_v2(s->db, "SELECT status FROM users WHERE user_id=?1 LIMIT 1;", -1, &st, NULL) != SQLITE_OK) {
        tx_rollback(s);
        return STORE_ERR_DB;
    }
    if (sqlite3_bind_blob(st, 1, user, (int)user_len, SQLITE_TRANSIENT) != SQLITE_OK) {
        r = STORE_ERR_DB;
    } else {
        const int rc = sqlite3_step(st);
        if (rc == SQLITE_ROW) {
            const char *v = (const char *)sqlite3_column_text(st, 0);
            (void)snprintf(status, sizeof status, "%s", v ? v : "");
        } else if (rc == SQLITE_DONE) {
            r = STORE_ERR_NOT_FOUND;
        } else {
            r = STORE_ERR_DB;
        }
    }
    sqlite3_finalize(st);
    if (r != STORE_OK) { tx_rollback(s); return r; }
    if (strcmp(status, "active") != 0) { tx_rollback(s); return STORE_ERR_STATE; }

    st = NULL;
    if (sqlite3_prepare_v2(s->db,
            "UPDATE enroll_tickets SET used_at=?2 WHERE ticket_hash=?1 AND used_at IS NULL;",
            -1, &st, NULL) != SQLITE_OK) {
        tx_rollback(s);
        return STORE_ERR_DB;
    }
    if (sqlite3_bind_blob(st, 1, ticket_hash, (int)STORE_HASH_BYTES, SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_bind_int64(st, 2, now) != SQLITE_OK ||
        sqlite3_step(st) != SQLITE_DONE) {
        r = STORE_ERR_DB;
    } else if (sqlite3_changes(s->db) == 0) {
        r = STORE_ERR_NOT_FOUND;
    }
    sqlite3_finalize(st);
    if (r != STORE_OK) { tx_rollback(s); return r; }
    /* Fault point (V4-15a, CLAIMS D14): the ticket spent, no device yet -- a
     * commit here would burn the user's one way back in for nothing. */
    if (STORE_FAULT_POINT()) { tx_rollback(s); return STORE_ERR_DB; }

    int idempotent = 0;
    r = enroll_device_locked(s, handle, handle_len, user, user_len, pk,
                             "recovery", "recovery", label, label_len, now, &idempotent);
    if (r == STORE_ERR_CONFLICT) {
        /* Nothing is kept -- not Req 7's audit row either, which rolls back
         * with the rest (the daemon logs the refusal to its journal, erratum
         * 45) -- and above all the TICKET IS NOT SPENT, so a pk-in-use typo
         * does not cost the user their one way back in. */
        tx_rollback(s);
        return STORE_ERR_CONFLICT;
    }
    if (r != STORE_OK) { tx_rollback(s); return r; }
    if (idempotent) {
        /* The handle already holds exactly this key. Nothing to do -- and the
         * ticket is NOT spent, because nothing was recovered. The caller is
         * TOLD (F243): it used to hear a plain OK and report a recovery. */
        tx_rollback(s);
        if (idempotent_out != NULL) { *idempotent_out = 1; }
        return STORE_OK;
    }
    return tx_commit(s);
}

store_status_t store_enroll_via_ticket(store_t *s,
                                       const uint8_t ticket_hash[STORE_HASH_BYTES],
                                       const uint8_t *expect_user, size_t expect_user_len,
                                       const uint8_t *handle, size_t handle_len,
                                       const uint8_t pk[STORE_PK_BYTES],
                                       const uint8_t *label, size_t label_len,
                                       int64_t now)
{
    return store_enroll_via_ticket_ex(s, ticket_hash, expect_user, expect_user_len, handle, handle_len,
                                      pk, label, label_len, now, NULL);
}

/* --- sweep and enumeration ------------------------------------------------ */

static store_status_t sweep_one(store_t *s, const char *sql, int64_t now, size_t *n)
{
    *n = 0u;
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(s->db, sql, -1, &st, NULL) != SQLITE_OK) {
        return STORE_ERR_DB;
    }
    store_status_t r = STORE_OK;
    if (sqlite3_bind_int64(st, 1, now) != SQLITE_OK || sqlite3_step(st) != SQLITE_DONE) {
        r = STORE_ERR_DB;
    } else {
        const int ch = sqlite3_changes(s->db);
        *n = (ch > 0) ? (size_t)ch : 0u;
    }
    sqlite3_finalize(st);
    return r;
}

store_status_t store_sweep(store_t *s, int64_t now, store_sweep_counts_t *counts)
{
    if (s == NULL || counts == NULL) {
        return STORE_ERR_ARG;
    }
    memset(counts, 0, sizeof *counts);

    store_status_t r = tx_begin(s);
    if (r != STORE_OK) { return r; }

    /* One transaction for all three: a sweep that half-ran would leave the
     * counts it logged disagreeing with what is actually in the store. */
    if ((r = sweep_one(s, "DELETE FROM tokens WHERE expires_at<=?1 OR idle_expires_at<=?1;",
                       now, &counts->tokens)) == STORE_OK &&
        (r = sweep_one(s, "DELETE FROM login_codes WHERE expires_at<=?1;",
                       now, &counts->login_codes)) == STORE_OK) {
        r = sweep_one(s, "DELETE FROM enroll_tickets WHERE expires_at<=?1;", now, &counts->tickets);
    }
    if (r != STORE_OK) {
        tx_rollback(s);
        memset(counts, 0, sizeof *counts);
        return r;
    }
    return tx_commit(s);
}

store_status_t store_list_users(const store_t *s, store_user_fn fn, void *ctx)
{
    if (s == NULL || fn == NULL) {
        return STORE_ERR_ARG;
    }
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(s->db,
            "SELECT user_id, role, status, created_at FROM users ORDER BY created_at ASC, user_id ASC;",
            -1, &st, NULL) != SQLITE_OK) {
        return STORE_ERR_DB;
    }
    store_status_t r = STORE_OK;
    int rc;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        uint8_t uid[STORE_ID_MAX];
        size_t uid_len = 0;
        if (copy_blob_col(st, 0, uid, sizeof uid, &uid_len) != STORE_OK) { r = STORE_ERR_DB; break; }
        store_role_t role = STORE_ROLE_USER;
        (void)role_from_text(sqlite3_column_text(st, 1), &role);
        const unsigned char *status = sqlite3_column_text(st, 2);
        if (fn(ctx, uid, uid_len, role, (const char *)status, sqlite3_column_int64(st, 3)) != 0) {
            break;                      /* caller stopped the walk (size bound) */
        }
    }
    if (r == STORE_OK && rc != SQLITE_DONE && rc != SQLITE_ROW) { r = STORE_ERR_DB; }
    sqlite3_finalize(st);
    return r;
}

store_status_t store_list_users_after(const store_t *s,
                                      const uint8_t *after_user, size_t after_user_len,
                                      size_t limit, store_user_fn fn, void *ctx,
                                      int *has_more_out)
{
    if (has_more_out != NULL) { *has_more_out = 0; }
    if (s == NULL || fn == NULL || limit == 0u || limit > (size_t)INT64_MAX - 1u) {
        return STORE_ERR_ARG;
    }
    if ((after_user == NULL && after_user_len != 0u) ||
        (after_user_len != 0u && !id_ok(after_user, after_user_len))) {
        return STORE_ERR_ARG;
    }
    const char *sql = (after_user_len > 0u)
        ? "SELECT user_id, role, status, created_at FROM users WHERE user_id > ?2 ORDER BY user_id ASC LIMIT ?1;"
        : "SELECT user_id, role, status, created_at FROM users ORDER BY user_id ASC LIMIT ?1;";
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(s->db, sql, -1, &st, NULL) != SQLITE_OK) {
        return STORE_ERR_DB;
    }
    store_status_t r = STORE_OK;
    if (sqlite3_bind_int64(st, 1, (int64_t)(limit + 1u)) != SQLITE_OK ||
        (after_user_len > 0u &&
         sqlite3_bind_blob(st, 2, after_user, (int)after_user_len, SQLITE_TRANSIENT) != SQLITE_OK)) {
        r = STORE_ERR_DB;
    } else {
        size_t seen = 0;
        int rc;
        while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
            if (seen == limit) {
                if (has_more_out != NULL) { *has_more_out = 1; }
                break;
            }
            uint8_t uid[STORE_ID_MAX];
            size_t uid_len = 0;
            if (copy_blob_col(st, 0, uid, sizeof uid, &uid_len) != STORE_OK) { r = STORE_ERR_DB; break; }
            store_role_t role = STORE_ROLE_USER;
            (void)role_from_text(sqlite3_column_text(st, 1), &role);
            const unsigned char *status = sqlite3_column_text(st, 2);
            seen++;
            if (fn(ctx, uid, uid_len, role, (const char *)status, sqlite3_column_int64(st, 3)) != 0) {
                break;
            }
        }
        if (r == STORE_OK && rc != SQLITE_DONE && rc != SQLITE_ROW) { r = STORE_ERR_DB; }
    }
    sqlite3_finalize(st);
    return r;
}

store_status_t store_list_devices(const store_t *s, const uint8_t *user_id, size_t user_id_len,
                                  store_device_fn fn, void *ctx)
{
    if (s == NULL || fn == NULL || !id_ok(user_id, user_id_len)) {
        return STORE_ERR_ARG;
    }
    sqlite3_stmt *st = NULL;
    /* The device's CURRENT key fingerprint, which is the one an operator wants
     * to compare against what their client prints. */
    if (sqlite3_prepare_v2(s->db,
            "SELECT d.handle, d.label, d.status, d.enrolled_at, d.last_seen,"
            "       (SELECT dk.pk_fp FROM device_keys dk"
            "         WHERE dk.handle = d.handle AND dk.status='active' LIMIT 1)"
            "  FROM devices d WHERE d.user_id = ?1 ORDER BY d.enrolled_at ASC;",
            -1, &st, NULL) != SQLITE_OK) {
        return STORE_ERR_DB;
    }
    store_status_t r = STORE_OK;
    if (sqlite3_bind_blob(st, 1, user_id, (int)user_id_len, SQLITE_TRANSIENT) != SQLITE_OK) {
        r = STORE_ERR_DB;
    } else {
        int rc;
        while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
            uint8_t h[STORE_ID_MAX], label[STORE_ID_MAX], fp[64];
            size_t hl = 0, ll = 0, fl = 0;
            if (copy_blob_col(st, 0, h, sizeof h, &hl) != STORE_OK) { r = STORE_ERR_DB; break; }
            if (copy_blob_col(st, 1, label, sizeof label, &ll) != STORE_OK) { ll = 0; }
            if (copy_blob_col(st, 5, fp, sizeof fp, &fl) != STORE_OK) { fl = 0; }
            const unsigned char *status = sqlite3_column_text(st, 2);
            if (fn(ctx, h, hl, label, ll, (const char *)status,
                   sqlite3_column_int64(st, 3), sqlite3_column_int64(st, 4), fp, fl) != 0) {
                break;
            }
        }
        if (r == STORE_OK && rc != SQLITE_DONE && rc != SQLITE_ROW) { r = STORE_ERR_DB; }
    }
    sqlite3_finalize(st);
    return r;
}

store_status_t store_list_devices_after(const store_t *s,
                                        const uint8_t *user_id, size_t user_id_len,
                                        const uint8_t *after_handle, size_t after_handle_len,
                                        int active_only, size_t limit,
                                        store_device_fn fn, void *ctx,
                                        int *has_more_out)
{
    if (has_more_out != NULL) { *has_more_out = 0; }
    if (s == NULL || fn == NULL || !id_ok(user_id, user_id_len) ||
        limit == 0u || limit > (size_t)INT64_MAX - 1u) {
        return STORE_ERR_ARG;
    }
    if ((after_handle == NULL && after_handle_len != 0u) ||
        (after_handle_len != 0u && !id_ok(after_handle, after_handle_len))) {
        return STORE_ERR_ARG;
    }
    const char *sql;
    if (after_handle_len > 0u && active_only) {
        sql = "SELECT d.handle, d.label, d.status, d.enrolled_at, d.last_seen,"
              "       (SELECT dk.pk_fp FROM device_keys dk"
              "         WHERE dk.handle = d.handle AND dk.status='active' LIMIT 1)"
              "  FROM devices d WHERE d.user_id = ?1 AND d.status = 'active' AND d.handle > ?2"
              "  ORDER BY d.handle ASC LIMIT ?3;";
    } else if (after_handle_len > 0u) {
        sql = "SELECT d.handle, d.label, d.status, d.enrolled_at, d.last_seen,"
              "       (SELECT dk.pk_fp FROM device_keys dk"
              "         WHERE dk.handle = d.handle AND dk.status='active' LIMIT 1)"
              "  FROM devices d WHERE d.user_id = ?1 AND d.handle > ?2"
              "  ORDER BY d.handle ASC LIMIT ?3;";
    } else if (active_only) {
        sql = "SELECT d.handle, d.label, d.status, d.enrolled_at, d.last_seen,"
              "       (SELECT dk.pk_fp FROM device_keys dk"
              "         WHERE dk.handle = d.handle AND dk.status='active' LIMIT 1)"
              "  FROM devices d WHERE d.user_id = ?1 AND d.status = 'active'"
              "  ORDER BY d.handle ASC LIMIT ?2;";
    } else {
        sql = "SELECT d.handle, d.label, d.status, d.enrolled_at, d.last_seen,"
              "       (SELECT dk.pk_fp FROM device_keys dk"
              "         WHERE dk.handle = d.handle AND dk.status='active' LIMIT 1)"
              "  FROM devices d WHERE d.user_id = ?1"
              "  ORDER BY d.handle ASC LIMIT ?2;";
    }
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(s->db, sql, -1, &st, NULL) != SQLITE_OK) {
        return STORE_ERR_DB;
    }
    store_status_t r = STORE_OK;
    int bind_ok = sqlite3_bind_blob(st, 1, user_id, (int)user_id_len, SQLITE_TRANSIENT) == SQLITE_OK;
    if (bind_ok && after_handle_len > 0u) {
        bind_ok = sqlite3_bind_blob(st, 2, after_handle, (int)after_handle_len, SQLITE_TRANSIENT) == SQLITE_OK &&
                  sqlite3_bind_int64(st, 3, (int64_t)(limit + 1u)) == SQLITE_OK;
    } else if (bind_ok) {
        bind_ok = sqlite3_bind_int64(st, 2, (int64_t)(limit + 1u)) == SQLITE_OK;
    }
    if (!bind_ok) {
        r = STORE_ERR_DB;
    } else {
        size_t seen = 0;
        int rc;
        while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
            if (seen == limit) {
                if (has_more_out != NULL) { *has_more_out = 1; }
                break;
            }
            uint8_t h[STORE_ID_MAX], label[STORE_ID_MAX], fp[64];
            size_t hl = 0, ll = 0, fl = 0;
            if (copy_blob_col(st, 0, h, sizeof h, &hl) != STORE_OK) { r = STORE_ERR_DB; break; }
            if (copy_blob_col(st, 1, label, sizeof label, &ll) != STORE_OK) { ll = 0; }
            if (copy_blob_col(st, 5, fp, sizeof fp, &fl) != STORE_OK) { fl = 0; }
            const unsigned char *status = sqlite3_column_text(st, 2);
            seen++;
            if (fn(ctx, h, hl, label, ll, (const char *)status,
                   sqlite3_column_int64(st, 3), sqlite3_column_int64(st, 4), fp, fl) != 0) {
                break;
            }
        }
        if (r == STORE_OK && rc != SQLITE_DONE && rc != SQLITE_ROW) { r = STORE_ERR_DB; }
    }
    sqlite3_finalize(st);
    return r;
}

store_status_t store_audit_tail(const store_t *s, size_t n, store_audit_fn fn, void *ctx)
{
    if (s == NULL || fn == NULL || n == 0u) {
        return STORE_ERR_ARG;
    }
    sqlite3_stmt *st = NULL;
    /* The newest n, re-ordered oldest-first so the output reads like a log. */
    if (sqlite3_prepare_v2(s->db,
            "SELECT seq, at, event, user_id, handle, detail FROM ("
            "  SELECT seq, at, event, user_id, handle, detail FROM audit ORDER BY seq DESC LIMIT ?1"
            ") ORDER BY seq ASC;", -1, &st, NULL) != SQLITE_OK) {
        return STORE_ERR_DB;
    }
    store_status_t r = STORE_OK;
    if (sqlite3_bind_int64(st, 1, (int64_t)n) != SQLITE_OK) {
        r = STORE_ERR_DB;
    } else {
        int rc;
        while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
            uint8_t uid[STORE_ID_MAX], h[STORE_ID_MAX];
            size_t ul = 0, hl = 0;
            /* F643: a row that is not stored as it was written is not shown
             * as if it were. */
            if (!audit_row_shape_ok(st, 0)) { r = STORE_ERR_CORRUPT; break; }
            (void)copy_blob_col(st, 3, uid, sizeof uid, &ul);
            (void)copy_blob_col(st, 4, h, sizeof h, &hl);
            if (fn(ctx, sqlite3_column_int64(st, 0), sqlite3_column_int64(st, 1),
                   (const char *)sqlite3_column_text(st, 2), uid, ul, h, hl,
                   (const char *)sqlite3_column_text(st, 5)) != 0) {
                break;
            }
        }
        if (r == STORE_OK && rc != SQLITE_DONE && rc != SQLITE_ROW) { r = STORE_ERR_DB; }
    }
    sqlite3_finalize(st);
    return r;
}

store_status_t store_audit_after(const store_t *s, int64_t after_seq, size_t limit,
                                 store_audit_fn fn, void *ctx, int *has_more_out)
{
    if (has_more_out != NULL) { *has_more_out = 0; }
    if (s == NULL || fn == NULL || after_seq < 0 ||
        limit == 0u || limit > (size_t)INT64_MAX - 1u) {
        return STORE_ERR_ARG;
    }
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(s->db,
            "SELECT seq, at, event, user_id, handle, detail FROM audit"
            " WHERE seq > ?2 ORDER BY seq ASC LIMIT ?1;", -1, &st, NULL) != SQLITE_OK) {
        return STORE_ERR_DB;
    }
    store_status_t r = STORE_OK;
    if (sqlite3_bind_int64(st, 1, (int64_t)(limit + 1u)) != SQLITE_OK ||
        sqlite3_bind_int64(st, 2, after_seq) != SQLITE_OK) {
        r = STORE_ERR_DB;
    } else {
        size_t seen = 0;
        int rc;
        while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
            if (audit_row_shape_ok(st, 0) == 0) { r = STORE_ERR_CORRUPT; break; }
            if (seen == limit) {
                if (has_more_out != NULL) { *has_more_out = 1; }
                break;
            }
            uint8_t uid[STORE_ID_MAX], h[STORE_ID_MAX];
            size_t ul = 0, hl = 0;
            (void)copy_blob_col(st, 3, uid, sizeof uid, &ul);
            (void)copy_blob_col(st, 4, h, sizeof h, &hl);
            seen++;
            if (fn(ctx, sqlite3_column_int64(st, 0), sqlite3_column_int64(st, 1),
                   (const char *)sqlite3_column_text(st, 2), uid, ul, h, hl,
                   (const char *)sqlite3_column_text(st, 5)) != 0) {
                break;
            }
        }
        if (r == STORE_OK && rc != SQLITE_DONE && rc != SQLITE_ROW) { r = STORE_ERR_DB; }
    }
    sqlite3_finalize(st);
    return r;
}

/* --- backup ---------------------------------------------------------------- */

void store_set_backup_tick(store_t *s, store_tick_fn fn, void *ctx)
{
    if (s != NULL) {
        s->backup_tick = fn;
        s->backup_tick_ctx = ctx;
    }
}

/* SQLite's progress handler for the length of the copy. Returning 0 lets the
 * statement go on; nothing here ever interrupts it. */
static int backup_progress(void *p)
{
    const store_t *s = p;
    if (s->backup_tick != NULL) {
        s->backup_tick(s->backup_tick_ctx);
    }
    return 0;
}

/* V4-397 (F636): fsync the backup's parent directory so the directory entry
 * is durable after VACUUM INTO completes. Ignores EINVAL/ENOTSUP/EROFS. */
static int backup_fsync_parent_dir(const char *path)
{
    if (path == NULL) {
        errno = EINVAL;
        return -1;
    }
    const char *slash = strrchr(path, '/');
    char *dir = NULL;
    const char *d = ".";
    if (slash != NULL) {
        if (slash == path) {
            d = "/";
        } else {
            const size_t n = (size_t)(slash - path);
            dir = malloc(n + 1u);
            if (dir == NULL) {
                return -1;
            }
            memcpy(dir, path, n);
            dir[n] = '\0';
            d = dir;
        }
    }
    const int dfd = open(d, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NONBLOCK);
    const int open_errno = errno;
    free(dir);
    if (dfd < 0) {
        errno = open_errno;
        return -1;
    }
    int rc = 0;
    int saved = 0;
    const int fault_err = store_dirsync_fault_take();
    const int fs_rc = (fault_err != 0) ? (errno = fault_err, -1) : fsync(dfd);
    if (fs_rc != 0) {
        if (errno != EINVAL && errno != ENOTSUP && errno != EROFS
#if defined(EOPNOTSUPP) && EOPNOTSUPP != ENOTSUP
            && errno != EOPNOTSUPP
#endif
        ) {
            saved = errno;
            rc = -1;
        }
    }
    if (close(dfd) != 0 && rc == 0) {
        saved = errno;
        rc = -1;
    }
    if (rc != 0) {
        errno = saved;
    }
    return rc;
}

store_status_t store_backup(store_t *s, const char *dest_path)
{
    if (s == NULL || dest_path == NULL) { return STORE_ERR_ARG; }
    /* V4-59 (F24's residue): the destination is created here, mode 0600,
     * before VACUUM INTO writes a byte. VACUUM INTO creates its file under the
     * process's umask, and the chmod below came only after the copy, so for
     * the length of the copy -- and for good if it failed -- the copy had the
     * umask's mode. O_EXCL keeps the no-clobber rule, O_NOFOLLOW refuses a
     * symlink at the path, and SQLite accepts an existing EMPTY file. */
    const int fd = open(dest_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) { return STORE_ERR_IO; }    /* the path exists, or cannot be created */
    /* V4-284, F472: the file is kept open, so what VACUUM INTO wrote -- it
     * opens the destination by NAME -- can be checked to be this file, and
     * its mode set on it rather than on whatever the name means by then. In
     * a directory others can rename entries in, the name could be swapped
     * for a symlink between this open and the copy. */
    struct stat made;
    if (fstat(fd, &made) != 0) { (void)close(fd); (void)unlink(dest_path); return STORE_ERR_IO; }
    /* VACUUM INTO writes a consistent, compacted snapshot. The destination is
     * bound as a parameter so a path containing a quote cannot alter the
     * statement (SQLITE_DQS=0 as well). */
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(s->db, "VACUUM INTO ?1;", -1, &st, NULL) != SQLITE_OK) {
        (void)close(fd);
        (void)unlink(dest_path);
        return STORE_ERR_DB;
    }
    store_status_t r = STORE_OK;
    /* F541: the copy is one step, as long as the store is large. The caller
     * is called back through it, and only through it: the handler is taken
     * off again before anything else runs on this connection. */
    sqlite3_progress_handler(s->db, STORE_BACKUP_TICK_OPS, backup_progress, s);
    if (sqlite3_bind_text(st, 1, dest_path, -1, SQLITE_TRANSIENT) != SQLITE_OK) {
        r = STORE_ERR_DB;
    } else if (sqlite3_step(st) != SQLITE_DONE) {
        r = STORE_ERR_IO;   /* the destination is not writable */
    }
    sqlite3_progress_handler(s->db, 0, NULL, NULL);
    sqlite3_finalize(st);
    STORE_BACKUP_OBSERVE(dest_path);
    /* VACUUM INTO creates the destination with the DAEMON'S umask, which is
     * whatever the service manager set -- 0022 in an interactive shell. A
     * backup is a byte-for-byte copy of the credential database: token hashes,
     * the audit chain and every enrolled public key. It gets the store's own
     * mode, not the umask's opinion. Found by running the V4-9b backup command
     * and looking at the file, not by reading the code. */
    /* F472: the name must still be the file created above, a regular file,
     * now holding the copy; otherwise the copy went somewhere else, and the
     * name is not removed -- it is no longer this call's. */
    struct stat now_at;
    int ours = (lstat(dest_path, &now_at) == 0 && S_ISREG(now_at.st_mode) &&
                now_at.st_dev == made.st_dev && now_at.st_ino == made.st_ino);
    if (r == STORE_OK && !ours) {
        r = STORE_ERR_IO;
    }
    if (r == STORE_OK && fchmod(fd, 0600) != 0) {
        r = STORE_ERR_IO;
    }
    (void)close(fd);
    if (r == STORE_OK && backup_fsync_parent_dir(dest_path) != 0) {
        r = STORE_ERR_IO;
    }
    /* A failed backup leaves nothing behind. The file is this call's own:
     * O_EXCL created it above, so nothing else's is removed. */
    if (r != STORE_OK && ours) {
        (void)unlink(dest_path);
    }
    return r;
}

/* --- incremental online backup (F549) ---------------------------------- */

#define STORE_BACKUP_MAX_STEPS    1000000
#define STORE_BACKUP_MAX_RESTARTS 64

struct store_backup_job {
    sqlite3        *dst;
    sqlite3_backup *bk;
    char           *dest_path;
    struct stat     made;
    int             ours;
    int             restarts;
    int             steps;
    int             last_remaining;
};

static int backup_path_matches(const char *path, const struct stat *made)
{
    struct stat now_at;
    return lstat(path, &now_at) == 0 &&
           S_ISREG(now_at.st_mode) &&
           now_at.st_dev == made->st_dev &&
           now_at.st_ino == made->st_ino;
}

static void backup_job_cleanup(store_backup_job_t *job, int unlink_dest)
{
    if (job == NULL) {
        return;
    }
    if (job->bk != NULL) {
        (void)sqlite3_backup_finish(job->bk);
        job->bk = NULL;
    }
    if (job->dst != NULL) {
        (void)sqlite3_close(job->dst);
        job->dst = NULL;
    }
    if (unlink_dest && job->ours && job->dest_path != NULL &&
        backup_path_matches(job->dest_path, &job->made)) {
        (void)unlink(job->dest_path);
    }
    free(job->dest_path);
    free(job);
}

store_status_t store_backup_begin(store_t *s, const char *dest_path,
                                  store_backup_job_t **out)
{
    if (out != NULL) {
        *out = NULL;
    }
    if (s == NULL || dest_path == NULL || dest_path[0] == '\0' || out == NULL) {
        return STORE_ERR_ARG;
    }
    store_backup_job_t *job = calloc(1, sizeof *job);
    if (job == NULL) {
        return STORE_ERR_IO;
    }
    const size_t path_len = strlen(dest_path);
    job->dest_path = malloc(path_len + 1u);
    if (job->dest_path == NULL) {
        free(job);
        return STORE_ERR_IO;
    }
    memcpy(job->dest_path, dest_path, path_len + 1u);
    job->last_remaining = -1;

    const int bfd = open(dest_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (bfd < 0) {
        backup_job_cleanup(job, 0);
        return STORE_ERR_IO;
    }
    if (fstat(bfd, &job->made) != 0) {
        (void)close(bfd);
        (void)unlink(dest_path);
        backup_job_cleanup(job, 0);
        return STORE_ERR_IO;
    }
    job->ours = 1;
    if (fchmod(bfd, 0600) != 0) {
        (void)close(bfd);
        backup_job_cleanup(job, 1);
        return STORE_ERR_IO;
    }
    if (close(bfd) != 0) {
        backup_job_cleanup(job, 1);
        return STORE_ERR_IO;
    }
    if (!backup_path_matches(dest_path, &job->made)) {
        job->ours = 0;
        backup_job_cleanup(job, 0);
        return STORE_ERR_IO;
    }
    if (sqlite3_open_v2(dest_path, &job->dst, SQLITE_OPEN_READWRITE, NULL) != SQLITE_OK) {
        backup_job_cleanup(job, 1);
        return STORE_ERR_IO;
    }
    if (!backup_path_matches(dest_path, &job->made)) {
        job->ours = 0;
        backup_job_cleanup(job, 0);
        return STORE_ERR_IO;
    }
    /* Avoid creating a temporary <dest>-journal file while copying pages. */
    if (exec_simple(job->dst, "PRAGMA journal_mode=OFF;") != STORE_OK) {
        backup_job_cleanup(job, 1);
        return STORE_ERR_DB;
    }
    job->bk = sqlite3_backup_init(job->dst, "main", s->db, "main");
    if (job->bk == NULL) {
        backup_job_cleanup(job, 1);
        return STORE_ERR_DB;
    }
    *out = job;
    return STORE_OK;
}

store_status_t store_backup_step(store_backup_job_t *job, int pages_per_step,
                                 int *done_out)
{
    if (done_out != NULL) {
        *done_out = 0;
    }
    if (job == NULL || job->bk == NULL || job->dst == NULL) {
        return STORE_ERR_ARG;
    }
    if (pages_per_step <= 0) {
        pages_per_step = STORE_BACKUP_STEP_PAGES;
    }
    const int rc = sqlite3_backup_step(job->bk, pages_per_step);
    job->steps++;
    if (rc == SQLITE_OK || rc == SQLITE_BUSY || rc == SQLITE_LOCKED) {
        const int rem = sqlite3_backup_remaining(job->bk);
        if (job->last_remaining >= 0 && rem > job->last_remaining) {
            job->restarts++;
        }
        if (rc == SQLITE_OK) {
            job->last_remaining = rem;
        }
        if (job->steps >= STORE_BACKUP_MAX_STEPS ||
            job->restarts >= STORE_BACKUP_MAX_RESTARTS) {
            backup_job_cleanup(job, 1);
            return STORE_ERR_IO;
        }
        return STORE_OK;
    }
    if (rc != SQLITE_DONE) {
        backup_job_cleanup(job, 1);
        return STORE_ERR_IO;
    }

    const int frc = sqlite3_backup_finish(job->bk);
    job->bk = NULL;
    if (frc != SQLITE_OK) {
        backup_job_cleanup(job, 1);
        return STORE_ERR_IO;
    }
    /* WAL-mode source leaves page-1 header bytes 18/19 as 2,2; reset back to
     * DELETE (1,1) so read-only opens work on read-only media/directories. */
    if (exec_simple(job->dst, "PRAGMA journal_mode=DELETE;") != STORE_OK) {
        backup_job_cleanup(job, 1);
        return STORE_ERR_IO;
    }
    const int crc = sqlite3_close(job->dst);
    job->dst = NULL;
    if (crc != SQLITE_OK) {
        backup_job_cleanup(job, 1);
        return STORE_ERR_IO;
    }

    const int fd = open(job->dest_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        backup_job_cleanup(job, 1);
        return STORE_ERR_IO;
    }
    struct stat now_at;
    if (fstat(fd, &now_at) != 0 || !S_ISREG(now_at.st_mode) ||
        now_at.st_dev != job->made.st_dev || now_at.st_ino != job->made.st_ino) {
        (void)close(fd);
        job->ours = 0;
        backup_job_cleanup(job, 0);
        return STORE_ERR_IO;
    }
    if (fchmod(fd, 0600) != 0 || fsync(fd) != 0) {
        (void)close(fd);
        backup_job_cleanup(job, 1);
        return STORE_ERR_IO;
    }
    if (close(fd) != 0) {
        backup_job_cleanup(job, 1);
        return STORE_ERR_IO;
    }
    if (backup_fsync_parent_dir(job->dest_path) != 0) {
        backup_job_cleanup(job, 1);
        return STORE_ERR_IO;
    }
    backup_job_cleanup(job, 0);
    if (done_out != NULL) {
        *done_out = 1;
    }
    return STORE_OK;
}

void store_backup_abort(store_backup_job_t *job)
{
    backup_job_cleanup(job, 1);
}

store_status_t store_active_key_age(const store_t *s, const uint8_t *handle, size_t handle_len,
                                    int64_t *valid_from_out)
{
    if (valid_from_out != NULL) { *valid_from_out = 0; }
    if (s == NULL || !id_ok(handle, handle_len) || valid_from_out == NULL) {
        return STORE_ERR_ARG;
    }
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(s->db,
            "SELECT valid_from FROM device_keys WHERE handle=?1 AND status='active' LIMIT 1;",
            -1, &st, NULL) != SQLITE_OK) {
        return STORE_ERR_DB;
    }
    store_status_t r = STORE_ERR_NOT_FOUND;
    if (sqlite3_bind_blob(st, 1, handle, (int)handle_len, SQLITE_TRANSIENT) != SQLITE_OK) {
        r = STORE_ERR_DB;
    } else if (sqlite3_step(st) == SQLITE_ROW) {
        *valid_from_out = sqlite3_column_int64(st, 0);
        r = STORE_OK;
    }
    sqlite3_finalize(st);
    return r;
}

store_status_t store_count_recent_rotations(const store_t *s,
                                            const uint8_t *handle, size_t handle_len,
                                            int64_t since_unix, size_t *count_out)
{
    if (count_out != NULL) { *count_out = 0u; }
    if (s == NULL || !id_ok(handle, handle_len) || count_out == NULL) {
        return STORE_ERR_ARG;
    }
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(s->db,
            "SELECT COUNT(*) FROM device_keys WHERE handle=?1 AND status='superseded' AND valid_to > ?2;",
            -1, &st, NULL) != SQLITE_OK) {
        return STORE_ERR_DB;
    }
    store_status_t r = STORE_ERR_DB;
    if (sqlite3_bind_blob(st, 1, handle, (int)handle_len, SQLITE_TRANSIENT) == SQLITE_OK &&
        sqlite3_bind_int64(st, 2, since_unix) == SQLITE_OK &&
        sqlite3_step(st) == SQLITE_ROW) {
        const int64_t c = sqlite3_column_int64(st, 0);
        *count_out = (c > 0) ? (size_t)c : 0u;
        r = STORE_OK;
    }
    sqlite3_finalize(st);
    return r;
}

store_status_t store_handle_last_key(const store_t *s, const uint8_t *handle, size_t handle_len,
                                     uint8_t pk_out[STORE_PK_BYTES])
{
    if (s == NULL || !id_ok(handle, handle_len) || pk_out == NULL) {
        return STORE_ERR_ARG;
    }
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(s->db,
            "SELECT pk FROM device_keys WHERE handle=?1 ORDER BY key_id DESC LIMIT 1;",
            -1, &st, NULL) != SQLITE_OK) {
        return STORE_ERR_DB;
    }
    store_status_t r = STORE_ERR_NOT_FOUND;
    if (sqlite3_bind_blob(st, 1, handle, (int)handle_len, SQLITE_TRANSIENT) != SQLITE_OK) {
        r = STORE_ERR_DB;
    } else {
        const int rc = sqlite3_step(st);
        if (rc == SQLITE_ROW) {
            size_t n = 0;
            r = copy_blob_col(st, 0, pk_out, STORE_PK_BYTES, &n);
            if (r == STORE_OK && n != STORE_PK_BYTES) { r = STORE_ERR_DAMAGED; }
        } else if (rc != SQLITE_DONE) {
            r = STORE_ERR_DB;
        }
    }
    sqlite3_finalize(st);
    return r;
}
