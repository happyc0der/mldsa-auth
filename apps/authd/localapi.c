#include "localapi.h"

#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>

#include <sodium.h>

#include "authd_conn.h"
#include "authd_log.h"
#include "base32.h"
#include "conn_io.h"
#include "recovery.h"
#include "store.h"
#include "tokens.h"

/* ------------------------------------------------------------ the request */

typedef struct {
    const char *key;
    size_t      key_len;
    const char *val;
    size_t      val_len;
} kv_t;

typedef struct {
    char   cmd[24];
    kv_t   kv[LOCALAPI_MAX_KEYS];
    size_t n_kv;
} req_t;

/* Strict by construction: anything that is not exactly `CMD (SP key=value)*`
 * is refused. There is no tolerant mode, because the only client is a program
 * and a program that sends a malformed line has a bug worth surfacing. */
static int parse_request(const uint8_t *line, size_t len, req_t *r)
{
    memset(r, 0, sizeof *r);
    if (len == 0u) {
        return -1;
    }
    /* every byte must be printable ASCII: no NUL, no control smuggling */
    for (size_t i = 0; i < len; i++) {
        if (line[i] < 0x20u || line[i] > 0x7eu) {
            return -1;
        }
    }
    size_t i = 0;
    while (i < len && line[i] != ' ') {
        i++;
    }
    if (i == 0u) {
        return -1;
    }
    if (i >= sizeof r->cmd) {
        /* V4-285, F477: a command name longer than any command is a
         * command that does not exist, which §8 answers `not-permitted`; it
         * was `malformed`. "?" matches no table entry, and is what the
         * journal's local-request line says instead of the long name. */
        memcpy(r->cmd, "?", 2u);
    } else {
        memcpy(r->cmd, line, i);
        r->cmd[i] = '\0';
    }

    while (i < len) {
        if (line[i] != ' ') {
            return -1;
        }
        while (i < len && line[i] == ' ') {
            i++;             /* tolerate runs of spaces between pairs */
        }
        if (i >= len) {
            break;
        }
        const size_t start = i;
        while (i < len && line[i] != ' ') {
            i++;
        }
        const size_t tok_len = i - start;
        const char *tok = (const char *)line + start;
        const char *eq = memchr(tok, '=', tok_len);
        if (eq == NULL || eq == tok) {
            return -1;                       /* no '=' or an empty key */
        }
        if (r->n_kv >= LOCALAPI_MAX_KEYS) {
            return -1;
        }
        const size_t klen = (size_t)(eq - tok);
        for (size_t j = 0; j < r->n_kv; j++) {
            if (r->kv[j].key_len == klen && memcmp(r->kv[j].key, tok, klen) == 0) {
                return -1;                   /* duplicate key */
            }
        }
        r->kv[r->n_kv].key = tok;
        r->kv[r->n_kv].key_len = klen;
        r->kv[r->n_kv].val = eq + 1;
        r->kv[r->n_kv].val_len = tok_len - klen - 1u;
        r->n_kv++;
    }
    return 0;
}

static const kv_t *kv_get(const req_t *r, const char *key)
{
    const size_t n = strlen(key);
    for (size_t i = 0; i < r->n_kv; i++) {
        if (r->kv[i].key_len == n && memcmp(r->kv[i].key, key, n) == 0) {
            return &r->kv[i];
        }
    }
    return NULL;
}

/* Rejects a request carrying a key this command does not define. Unknown keys
 * are malformed (spec 8) rather than ignored: silently dropping one would let
 * a caller believe an option took effect. */
static int keys_are_known(const req_t *r, const char *const *allowed, size_t n_allowed)
{
    for (size_t i = 0; i < r->n_kv; i++) {
        int ok = 0;
        for (size_t j = 0; j < n_allowed && !ok; j++) {
            const size_t n = strlen(allowed[j]);
            if (r->kv[i].key_len == n && memcmp(r->kv[i].key, allowed[j], n) == 0) {
                ok = 1;
            }
        }
        if (!ok) {
            return 0;
        }
    }
    return 1;
}

/* Hex in, bytes out. `min_len == 0` allows an empty value, which exactly one
 * key needs: EXCHANGE's `state=`, because milestone A's tunnel listener binds
 * SHA-256("") (V4-8b decision 2). */
static int get_hex(const req_t *r, const char *key, uint8_t *out, size_t cap,
                   size_t *out_len, size_t min_len)
{
    const kv_t *kv = kv_get(r, key);
    if (kv == NULL) {
        return -1;
    }
    if (kv->val_len == 0u) {
        *out_len = 0u;
        return (min_len == 0u) ? 0 : -1;
    }
    if ((kv->val_len % 2u) != 0u || (kv->val_len / 2u) > cap) {
        return -1;
    }
    size_t bin_len = 0;
    if (sodium_hex2bin(out, cap, kv->val, kv->val_len, NULL, &bin_len, NULL) != 0) {
        return -1;
    }
    if (bin_len < min_len) {
        return -1;
    }
    *out_len = bin_len;
    return 0;
}

/* An identifier after hex-decoding: 1..64 bytes and printable, matching what
 * the log and the wire already accept. */
static int id_valid(const uint8_t *p, size_t n)
{
    if (n < 1u || n > STORE_ID_MAX) {
        return 0;
    }
    for (size_t i = 0; i < n; i++) {
        if (p[i] < 0x20u || p[i] > 0x7eu) {
            return 0;
        }
    }
    return 1;
}

/* ----------------------------------------------------------- the response */

typedef struct {
    char   buf[AUTHD_FRAME_MAX];
    size_t len;
    int    overflow;
} resp_t;

static void resp_init(resp_t *r) { r->len = 0u; r->overflow = 0; }

static void resp_add(resp_t *r, const char *fmt, ...)
#if defined(__GNUC__)
    __attribute__((format(printf, 2, 3)))
#endif
    ;

static void resp_add(resp_t *r, const char *fmt, ...)
{
    if (r->overflow) {
        return;
    }
    va_list ap;
    va_start(ap, fmt);
    const int n = vsnprintf(r->buf + r->len, sizeof r->buf - r->len, fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= sizeof r->buf - r->len) {
        r->overflow = 1;
        return;
    }
    r->len += (size_t)n;
}

static void resp_hex(resp_t *r, const uint8_t *p, size_t n)
{
    if (r->overflow) {
        return;
    }
    const size_t need = n * 2u + 1u;
    if (need > sizeof r->buf - r->len) {
        r->overflow = 1;
        return;
    }
    (void)sodium_bin2hex(r->buf + r->len, sizeof r->buf - r->len, p, n);
    r->len += n * 2u;
}

/* The command being served, for the ERROR line an `internal` answer writes
 * (one request at a time: the event loop serves one slot's line to its end
 * before the next). */
static const char *g_serving_cmd = "?";

/* F432: an `internal` answer is the daemon failing -- a full disk, a store
 * another process holds locked, an allocation -- and was written to the
 * journal nowhere: the only line such a request left was its `local-request`
 * at INFO. Every one is an ERROR line naming the command and the peer. */
static void log_internal(const authd_slot_t *slot)
{
    authd_log_local(AUTHD_LOG_ERROR, "local-internal", g_serving_cmd, slot->peer.uid, slot->peer.pid,
                    slot->is_admin ? "admin" : "site");
}

static ev_action_t send_resp(authd_slot_t *slot, resp_t *r)
{
    if (r->overflow || r->len == 0u) {
        /* F582: logged like every other `internal` (spec 8, erratum 123);
         * this one was written with no line. No reply today is long enough
         * to reach it: a list is capped well inside the buffer. */
        static const char e[] = "ERR code=internal\n";
        log_internal(slot);
        (void)conn_io_queue(&slot->io, (const uint8_t *)e, sizeof e - 1u);
        return EV_ACTION_CONTINUE;
    }
    (void)conn_io_queue(&slot->io, (const uint8_t *)r->buf, r->len);
    return EV_ACTION_CONTINUE;
}

static ev_action_t send_err(authd_slot_t *slot, const char *code)
{
    if (strcmp(code, "internal") == 0) {
        log_internal(slot);
    }
    resp_t r;
    resp_init(&r);
    resp_add(&r, "ERR code=%s\n", code);
    return send_resp(slot, &r);
}

/* F433: the Argon2id a refusal spends could not be computed. Answered as the
 * real verification answers that (`internal`), and logged at ERROR. */
static ev_action_t kdf_failed(authd_slot_t *slot)
{
    authd_log_slot_detail(AUTHD_LOG_ERROR, "recovery-use", slot->index, "kdf-failed");
    return send_err(slot, "internal");
}

/* ------------------------------------------------------------- handlers */

typedef ev_action_t (*handler_fn)(authd_app_t *app, authd_slot_t *slot, const req_t *req);

static ev_action_t h_ping(authd_app_t *app, authd_slot_t *slot, const req_t *req)
{
    static const char *const allowed[] = { "" };
    if (req->n_kv != 0u) { (void)allowed; return send_err(slot, "malformed"); }
    resp_t r;
    resp_init(&r);
    resp_add(&r, "OK version=1 schema=%d uptime=%llu\n", STORE_SCHEMA_VERSION_PUBLIC,
             (unsigned long long)((app->now_ms - app->started_ms) / 1000u));
    return send_resp(slot, &r);
}

/* ENROLL / ENROLL-OPERATOR share everything but the role they create. */
/* Req 7's three journal lines. §15 lists every Req 7 rejection, with both
 * fingerprints, as always logged -- and since erratum 45 the journal is the
 * whole of "rejected AND logged": a refused enrollment writes nothing to the
 * store, the audit chain included (F47). */
static void log_req7(const authd_slot_t *slot, const uint8_t *handle, size_t handle_len,
                     const authd_fp_t *fp_old, const authd_fp_t *fp_new)
{
    authd_log_slot_id(AUTHD_LOG_WARN, "enroll-key-mismatch", slot->index, handle, handle_len);
    authd_log_fp(AUTHD_LOG_WARN, "enroll-key-mismatch-old", fp_old);
    authd_log_fp(AUTHD_LOG_WARN, "enroll-key-mismatch-new", fp_new);
}

/* The store refused an enrollment (CONFLICT) and rolled it back; this says
 * WHY, on both paths. Either the handle already exists with a different key --
 * Req 7: `exists-different-key`, logged -- or the key is enrolled elsewhere:
 * `pk-in-use`. It is not a second validator: the store has already decided.
 * Until V4-15a every CONFLICT answered `pk-in-use` in silence, so three Req 7
 * refusals went unlogged: via=recovery, a handle whose owner is disabled, and
 * a revoked device's handle -- the last two invisible to the pre-check in
 * enroll_common, which sees only ACTIVE key, device and user (F97). */
static ev_action_t refuse_conflict(authd_app_t *app, authd_slot_t *slot,
                                   const uint8_t *handle, size_t handle_len,
                                   const uint8_t pk[STORE_PK_BYTES])
{
    uint8_t last[STORE_PK_BYTES];
    const store_status_t ls = store_handle_last_key(app->store, handle, handle_len, last);
    if (ls == STORE_ERR_NOT_FOUND) {
        return send_err(slot, "pk-in-use");
    }
    if (ls != STORE_OK) {
        return send_err(slot, "internal");
    }
    if (sodium_memcmp(last, pk, STORE_PK_BYTES) != 0) {
        authd_fp_t fp_old, fp_new;
        authd_fp_of_pk(&fp_old, last);
        authd_fp_of_pk(&fp_new, pk);
        log_req7(slot, handle, handle_len, &fp_old, &fp_new);
        return send_err(slot, "exists-different-key");
    }
    return send_err(slot, "pk-in-use");
}

/* F392: Req 7 is logged whenever a known handle is presented with a different
 * key -- "always", spec 15 -- and that includes a request refused for its USER
 * first. The three user refusals below (user-exists, role-mismatch,
 * user-disabled) return before the handle is looked at, so an attempt to put
 * a new key on the handle of one's own disabled account, or on an operator's,
 * left nothing in the journal. The answer stays the user's refusal (erratum
 * 118); this only writes the two fingerprint lines. */
static void note_req7_before_refusal(authd_app_t *app, authd_slot_t *slot,
                                     const uint8_t *handle, size_t handle_len,
                                     const uint8_t pk[STORE_PK_BYTES])
{
    uint8_t known[STORE_PK_BYTES];
    if (store_handle_last_key(app->store, handle, handle_len, known) == STORE_OK &&
        sodium_memcmp(known, pk, STORE_PK_BYTES) != 0) {
        authd_fp_t fp_known, fp_given;
        authd_fp_of_pk(&fp_known, known);
        authd_fp_of_pk(&fp_given, pk);
        log_req7(slot, handle, handle_len, &fp_known, &fp_given);
    }
}

static ev_action_t enroll_common(authd_app_t *app, authd_slot_t *slot, const req_t *req,
                                 store_role_t role)
{
    static const char *const allowed[] = { "user", "handle", "pk", "label", "via", "ticket" };
    if (!keys_are_known(req, allowed, sizeof allowed / sizeof allowed[0])) {
        return send_err(slot, "malformed");
    }
    uint8_t user[STORE_ID_MAX], handle[STORE_ID_MAX], pk[STORE_PK_BYTES], label[STORE_ID_MAX];
    size_t user_len = 0, handle_len = 0, pk_len = 0, label_len = 0;

    if (get_hex(req, "user", user, sizeof user, &user_len, 1u) != 0 || !id_valid(user, user_len) ||
        get_hex(req, "handle", handle, sizeof handle, &handle_len, 1u) != 0 || !id_valid(handle, handle_len) ||
        get_hex(req, "pk", pk, sizeof pk, &pk_len, STORE_PK_BYTES) != 0 || pk_len != STORE_PK_BYTES) {
        return send_err(slot, "malformed");
    }
    if (kv_get(req, "label") != NULL &&
        get_hex(req, "label", label, sizeof label, &label_len, 0u) != 0) {
        return send_err(slot, "malformed");
    }
    const kv_t *via = kv_get(req, "via");
    if (via == NULL) {
        return send_err(slot, "malformed");
    }
    const int via_recovery = (via->val_len == 8u && memcmp(via->val, "recovery", 8) == 0);
    /* via=signup (V4-76, F145): a site enrollment for a NEW account, refused
     * `user-exists` if the user is already known. via=site stays what spec 10
     * makes it -- the site vouching for an existing person too, a lost device
     * with no codes among them -- so a site that cannot tell a signup from
     * that would otherwise let anyone who passes its signup check add a
     * device to somebody else's account. An operator is never a signup. */
    const int via_signup   = (via->val_len == 6u && memcmp(via->val, "signup", 6) == 0);
    const int via_site     = via_signup ||
                             (via->val_len == 4u && memcmp(via->val, "site", 4) == 0);
    if (!via_recovery && !via_site) {
        return send_err(slot, "malformed");
    }
    if (via_signup && role != STORE_ROLE_USER) {
        return send_err(slot, "malformed");
    }
    /* `ticket` belongs to via=recovery and to nothing else. Until V4-9d it was
     * an ALLOWED key that no code path read, so `via=site ticket=...` was
     * accepted and silently ignored -- exactly the hazard keys_are_known's own
     * comment warns about. Both halves are errors now. */
    const kv_t *ticket_kv = kv_get(req, "ticket");
    if (via_site && ticket_kv != NULL) {
        return send_err(slot, "malformed");
    }
    if (via_recovery && ticket_kv == NULL) {
        return send_err(slot, "malformed");
    }

    if (via_recovery) {
        uint8_t ticket[RECOVERY_TICKET_BYTES], thash[STORE_HASH_BYTES];
        size_t ticket_len = 0;
        if (get_hex(req, "ticket", ticket, sizeof ticket, &ticket_len, RECOVERY_TICKET_BYTES) != 0 ||
            ticket_len != RECOVERY_TICKET_BYTES) {
            sodium_memzero(ticket, sizeof ticket);   /* F115: a partly decoded ticket too */
            return send_err(slot, "malformed");
        }
        crypto_hash_sha256(thash, ticket, sizeof ticket);
        sodium_memzero(ticket, sizeof ticket);

        /* The role check the site path applies, applied here too, so recovery
         * cannot move a handle between the user and operator populations. The
         * user must already exist: recovery never CREATES one. */
        store_role_t existing_role = role;
        char ustatus[16] = {0};
        const store_status_t gu = store_get_user(app->store, user, user_len, &existing_role,
                                                 ustatus, sizeof ustatus);
        if (gu == STORE_ERR_NOT_FOUND) {
            sodium_memzero(thash, sizeof thash);
            /* V4-285, F473: Req 7 is logged whatever else refuses the
             * request, as erratum 118 has it for the user's other refusals:
             * a known handle with a different key, named by an unknown user. */
            note_req7_before_refusal(app, slot, handle, handle_len, pk);
            return send_err(slot, "ticket-invalid");
        }
        if (gu != STORE_OK) {
            sodium_memzero(thash, sizeof thash);
            return send_err(slot, "internal");
        }
        if (existing_role != role || strcmp(ustatus, "active") != 0) {
            note_req7_before_refusal(app, slot, handle, handle_len, pk);
        }
        if (existing_role != role) {
            sodium_memzero(thash, sizeof thash);
            return send_err(slot, "role-mismatch");
        }
        if (strcmp(ustatus, "active") != 0) {
            sodium_memzero(thash, sizeof thash);
            return send_err(slot, "user-disabled");
        }

        int ticket_idem = 0;
        const store_status_t es = store_enroll_via_ticket_ex(app->store, thash, user, user_len,
                                                             handle, handle_len, pk,
                                                             (label_len > 0u) ? label : NULL, label_len,
                                                             app->now_unix, &ticket_idem);
        sodium_memzero(thash, sizeof thash);
        if (es == STORE_ERR_NOT_FOUND) {
            /* F473: the store checks the ticket before the handle, so a bad
             * ticket used to hide a different key on a known handle. */
            note_req7_before_refusal(app, slot, handle, handle_len, pk);
            return send_err(slot, "ticket-invalid");
        }
        if (es == STORE_ERR_STATE)     { return send_err(slot, "user-disabled"); }
        if (es == STORE_ERR_CONFLICT)  {
            /* Req 7 or a re-used public key. The ticket is NOT spent (the whole
             * transaction rolled back), so a typo does not cost the user their
             * one way back in. */
            return refuse_conflict(app, slot, handle, handle_len, pk);
        }
        if (es != STORE_OK) { return send_err(slot, "internal"); }

        authd_fp_t rfp;
        authd_fp_of_pk(&rfp, pk);
        if (ticket_idem) {
            /* F243: the user already has this device. Nothing was enrolled and
             * the ticket is unspent; this was reported as a recovery, at WARN,
             * with a reply that did not say idempotent=1 (spec 8). */
            authd_log_slot_id(AUTHD_LOG_INFO, "enroll-idempotent", slot->index, handle, handle_len);
            authd_log_fp(AUTHD_LOG_INFO, "enroll-fp", &rfp);
        } else {
            authd_log_slot_id(AUTHD_LOG_WARN, "enroll-recovery", slot->index, handle, handle_len);
            authd_log_fp(AUTHD_LOG_WARN, "enroll-recovery-fp", &rfp);
        }

        resp_t rr;
        resp_init(&rr);
        resp_add(&rr, "OK fp=");
        resp_hex(&rr, rfp.b, sizeof rfp.b);
        resp_add(&rr, ticket_idem ? " idempotent=1\n" : "\n");
        sodium_memzero(pk, sizeof pk);
        return send_resp(slot, &rr);
    }

    /* The user is created on first enrollment (the site is the trusted
     * enroller, spec 10.1) but never silently re-roled -- and, since V4-9d,
     * never created by a request that is then REFUSED.
     *
     * The original order created the user first and checked the handle after,
     * so `ENROLL` naming a known handle with a different key left a brand-new
     * user behind (and an audit row for it) while answering
     * `exists-different-key`. fuzz_localapi's standing invariant -- a refusal
     * never advances the audit chain -- is exactly the assertion that catches
     * this, and it went uncaught only because no seed carried a full-length
     * public key, so the fuzzer had never reached this code at all. Every
     * refusal that can be known in advance is therefore decided here, before
     * anything is written. Finding F47. */
    store_role_t existing = role;
    char status[16] = {0};
    const store_status_t us = store_get_user(app->store, user, user_len, &existing, status, sizeof status);
    if (us != STORE_OK && us != STORE_ERR_NOT_FOUND) {
        return send_err(slot, "internal");
    }
    /* Whatever the existing user's role or status: a signup learns only that
     * the name is taken, which a signup form tells anyone anyway. The event
     * loop serves one request at a time, so nothing can create the user
     * between this check and the enrollment below. */
    if (us == STORE_OK && (via_signup || existing != role || strcmp(status, "active") != 0)) {
        note_req7_before_refusal(app, slot, handle, handle_len, pk);
    }
    if (via_signup && us == STORE_OK) {
        return send_err(slot, "user-exists");
    }
    if (us == STORE_OK) {
        if (existing != role) {
            return send_err(slot, "role-mismatch");
        }
        if (strcmp(status, "active") != 0) {
            return send_err(slot, "user-disabled");
        }
    }

    /* Distinguish a byte-identical re-enrollment (idempotent) from the Req 7
     * case (a known handle presenting a DIFFERENT key) before touching the
     * store, because store_enroll_device reports both as a conflict. */
    int idempotent = 0, added_to_existing = 0;
    uint8_t cur[STORE_PK_BYTES], owner[STORE_ID_MAX];
    size_t owner_len = 0;
    if (store_lookup_active(app->store, handle, handle_len, cur, owner, sizeof owner, &owner_len,
                            NULL) == STORE_OK) {
        if (sodium_memcmp(cur, pk, STORE_PK_BYTES) == 0) {
            idempotent = 1;
            /* ...but only for the user the handle belongs to. Anyone else is
             * presenting a key already on record: the store refuses that, and
             * refuse_conflict answers pk-in-use (F48, erratum 46). Until V4-20
             * this answered `OK fp= idempotent=1` to a request naming another
             * user's handle and key. */
            if (owner_len != user_len || sodium_memcmp(owner, user, user_len) != 0) {
                idempotent = 0;
            }
        } else {
            /* Req 7: rejected AND logged, with both fingerprints. */
            authd_fp_t fp_old, fp_new;
            authd_fp_of_pk(&fp_old, cur);
            authd_fp_of_pk(&fp_new, pk);
            log_req7(slot, handle, handle_len, &fp_old, &fp_new);
            return send_err(slot, "exists-different-key");
        }
    }

    if (!idempotent) {
        /* User creation and enrollment in ONE transaction, so a refused request
         * cannot leave a user behind (F47). The pre-check above still runs,
         * but only to choose the ERROR CODE: it uses the three-join active
         * lookup, the store uses the key row alone, and where they disagree
         * (a handle whose user is disabled) the store's coarser CONFLICT is
         * what the caller sees. The two predicates no longer have to agree for
         * the STORE to stay consistent -- which is the whole point, because
         * the previous version's correctness depended on exactly that. */
        int created = 0, store_idem = 0;
        const store_status_t es = store_enroll_device_ex(app->store, handle, handle_len,
                                                         user, user_len, role, pk,
                                                         "site", "local-api",
                                                         (label_len > 0u) ? label : NULL, label_len,
                                                         &created, &store_idem);
        if (es == STORE_ERR_CONFLICT) {
            return refuse_conflict(app, slot, handle, handle_len, pk);
        }
        if (es != STORE_OK) {
            return send_err(slot, "internal");
        }
        idempotent = store_idem;
        added_to_existing = (!created && !store_idem);
    }

    authd_fp_t fp;
    authd_fp_of_pk(&fp, pk);
    authd_log_slot_id(AUTHD_LOG_INFO, idempotent ? "enroll-idempotent" : "enroll", slot->index,
                      handle, handle_len);
    authd_log_fp(AUTHD_LOG_INFO, "enroll-fp", &fp);
    /* F242: a new device for a user who ALREADY EXISTS, on the site's word
     * alone -- no key of that user signed anything, no recovery code was
     * spent. Spec 10.3 has always said this is logged at WARN under its own
     * name; it was logged `enroll` at INFO, like a first signup. (A signup
     * cannot reach here with an existing user: it is refused above.) */
    if (added_to_existing) {
        authd_log_slot_id(AUTHD_LOG_WARN, "enroll-without-continuity", slot->index, handle, handle_len);
    }

    resp_t r;
    resp_init(&r);
    resp_add(&r, "OK fp=");
    resp_hex(&r, fp.b, sizeof fp.b);
    if (idempotent) {
        resp_add(&r, " idempotent=1");
    }
    resp_add(&r, "\n");
    sodium_memzero(pk, sizeof pk);
    return send_resp(slot, &r);
}

static ev_action_t h_enroll(authd_app_t *app, authd_slot_t *slot, const req_t *req)
{
    return enroll_common(app, slot, req, STORE_ROLE_USER);
}

static ev_action_t h_enroll_operator(authd_app_t *app, authd_slot_t *slot, const req_t *req)
{
    return enroll_common(app, slot, req, STORE_ROLE_OPERATOR);
}

static ev_action_t h_exchange(authd_app_t *app, authd_slot_t *slot, const req_t *req)
{
    static const char *const allowed[] = { "code", "state" };
    if (!keys_are_known(req, allowed, 2u)) {
        return send_err(slot, "malformed");
    }
    uint8_t code[64], state[256];
    size_t code_len = 0, state_len = 0;
    if (get_hex(req, "code", code, sizeof code, &code_len, 32u) != 0 || code_len != 32u) {
        sodium_memzero(code, sizeof code);   /* F115: a partly decoded code too */
        return send_err(slot, "malformed");
    }
    if (kv_get(req, "state") == NULL ||
        get_hex(req, "state", state, sizeof state, &state_len, 0u) != 0 ||
        state_len > WS_STATE_MAX) {         /* F395: no login code is bound to a longer one (spec 7.1) */
        sodium_memzero(code, sizeof code);   /* F115: a valid code was already decoded */
        return send_err(slot, "malformed");
    }

    uint8_t code_hash[STORE_HASH_BYTES], state_hash[STORE_HASH_BYTES];
    crypto_hash_sha256(code_hash, code, code_len);
    crypto_hash_sha256(state_hash, state, state_len);
    sodium_memzero(code, sizeof code);

    uint8_t user[STORE_ID_MAX], handle[STORE_ID_MAX], hsid[STORE_HSID_BYTES];
    size_t user_len = 0, handle_len = 0, hsid_len = 0;
    store_code_verdict_t v = STORE_CODE_UNKNOWN;
    if (store_consume_login_code_hs(app->store, code_hash, state_hash, app->now_unix, &v,
                                    user, sizeof user, &user_len,
                                    handle, sizeof handle, &handle_len, hsid, &hsid_len) != STORE_OK) {
        sodium_memzero(code_hash, sizeof code_hash);
        sodium_memzero(state_hash, sizeof state_hash);   /* F115 */
        return send_err(slot, "internal");
    }
    sodium_memzero(code_hash, sizeof code_hash);
    sodium_memzero(state_hash, sizeof state_hash);

    switch (v) {
    case STORE_CODE_OK:             break;
    case STORE_CODE_EXPIRED:        return send_err(slot, "expired");
    case STORE_CODE_USED:           return send_err(slot, "used");
    case STORE_CODE_STATE_MISMATCH: return send_err(slot, "state-mismatch");
    case STORE_CODE_DEVICE_REVOKED: return send_err(slot, "device-revoked");   /* F157 */
    case STORE_CODE_USER_DISABLED:  return send_err(slot, "user-disabled");    /* F157 */
    default:                        return send_err(slot, "unknown");
    }

    /* The role sets the token's two lifetimes, so a role that could not be
     * read is not a role to guess (F228): the status was dropped here, and a
     * user whose record would not read -- an operator among them -- was issued
     * a token with a user's 12 h and 1 h. The code is already spent; the
     * answer is `internal` (spec 8, erratum 96) and the user logs in again. */
    store_role_t role = STORE_ROLE_USER;
    if (store_get_user(app->store, user, user_len, &role, NULL, 0u) != STORE_OK) {
        return send_err(slot, "internal");
    }

    uint8_t token[TOKEN_BYTES];
    int64_t issued = 0, expires = 0;
    /* F244: the token carries the handshake id of the code it was minted
     * from (spec 11). NULL was passed here, so the column was always empty. */
    if (tokens_issue(app->store, role, user, user_len, handle, handle_len,
                     (hsid_len > 0u) ? hsid : NULL, hsid_len,
                     app->now_unix, token, &issued, &expires) != STORE_OK) {
        return send_err(slot, "internal");
    }

    resp_t r;
    resp_init(&r);
    resp_add(&r, "OK token=");
    resp_hex(&r, token, sizeof token);
    sodium_memzero(token, sizeof token);      /* the plaintext lives only in the reply now */
    resp_add(&r, " user=");
    resp_hex(&r, user, user_len);
    resp_add(&r, " handle=");
    resp_hex(&r, handle, handle_len);
    resp_add(&r, " role=%s issued=%lld expires=%lld\n",
             (role == STORE_ROLE_OPERATOR) ? "operator" : "user",
             (long long)issued, (long long)expires);
    authd_log_slot_id(AUTHD_LOG_INFO, "exchange", slot->index, handle, handle_len);
    /* The reply holds the token in hex. It is copied into the slot's out
     * buffer, which conn_io wipes once sent; this copy on the stack was left
     * as it was (F329), where the two recovery replies below are wiped. */
    const ev_action_t act = send_resp(slot, &r);
    sodium_memzero(&r, sizeof r);
    return act;
}

static ev_action_t h_verify(authd_app_t *app, authd_slot_t *slot, const req_t *req)
{
    static const char *const allowed[] = { "token" };
    if (!keys_are_known(req, allowed, 1u)) {
        return send_err(slot, "malformed");
    }
    uint8_t token[64];
    size_t token_len = 0;
    if (get_hex(req, "token", token, sizeof token, &token_len, TOKEN_BYTES) != 0 ||
        token_len != TOKEN_BYTES) {
        sodium_memzero(token, sizeof token);   /* F115: a partly decoded token too */
        return send_err(slot, "malformed");
    }
    uint8_t token_hash[STORE_HASH_BYTES];
    crypto_hash_sha256(token_hash, token, token_len);
    sodium_memzero(token, sizeof token);

    /* Peek the role first so the idle window slides by the ROLE's interval. */
    store_token_verdict_t v = STORE_TOKEN_UNKNOWN;
    store_token_info_t info;
    if (store_verify_token(app->store, token_hash, app->now_unix, 0u, &v, &info) != STORE_OK) {
        sodium_memzero(token_hash, sizeof token_hash);
        return send_err(slot, "internal");
    }
    if (v == STORE_TOKEN_OK) {
        /* F222: a failed call leaves the verdict at UNKNOWN. Dropping its
         * status answered `unknown` for a valid token, and a site ends the
         * session on that; a store failure is `internal`. */
        if (store_verify_token(app->store, token_hash, app->now_unix,
                               tokens_idle_ttl_s(info.role), &v, &info) != STORE_OK) {
            sodium_memzero(token_hash, sizeof token_hash);
            return send_err(slot, "internal");
        }
    }
    sodium_memzero(token_hash, sizeof token_hash);

    switch (v) {
    case STORE_TOKEN_OK:             break;
    case STORE_TOKEN_EXPIRED:        return send_err(slot, "expired");
    case STORE_TOKEN_IDLE_EXPIRED:   return send_err(slot, "idle-expired");
    case STORE_TOKEN_DEVICE_REVOKED: return send_err(slot, "device-revoked");
    case STORE_TOKEN_USER_DISABLED:  return send_err(slot, "user-disabled");
    default:                         return send_err(slot, "unknown");
    }

    resp_t r;
    resp_init(&r);
    resp_add(&r, "OK user=");
    resp_hex(&r, info.user_id, info.user_id_len);
    resp_add(&r, " handle=");
    resp_hex(&r, info.handle, info.handle_len);
    resp_add(&r, " role=%s issued=%lld expires=%lld\n",
             (info.role == STORE_ROLE_OPERATOR) ? "operator" : "user",
             (long long)info.issued_at, (long long)info.expires_at);
    return send_resp(slot, &r);
}

static ev_action_t h_logout(authd_app_t *app, authd_slot_t *slot, const req_t *req)
{
    static const char *const allowed[] = { "token" };
    if (!keys_are_known(req, allowed, 1u)) {
        return send_err(slot, "malformed");
    }
    uint8_t token[64];
    size_t token_len = 0;
    if (get_hex(req, "token", token, sizeof token, &token_len, TOKEN_BYTES) != 0 ||
        token_len != TOKEN_BYTES) {
        sodium_memzero(token, sizeof token);   /* F115: a partly decoded token too */
        return send_err(slot, "malformed");
    }
    uint8_t token_hash[STORE_HASH_BYTES];
    crypto_hash_sha256(token_hash, token, token_len);
    sodium_memzero(token, sizeof token);

    size_t n = 0;
    const store_status_t s = store_delete_token(app->store, token_hash, &n);
    sodium_memzero(token_hash, sizeof token_hash);
    if (s != STORE_OK) {
        return send_err(slot, "internal");
    }
    resp_t r;
    resp_init(&r);
    resp_add(&r, "OK deleted=%zu\n", n);
    return send_resp(slot, &r);
}

static ev_action_t h_revoke_tokens(authd_app_t *app, authd_slot_t *slot, const req_t *req)
{
    static const char *const allowed[] = { "user", "handle" };
    if (!keys_are_known(req, allowed, 2u)) {
        return send_err(slot, "malformed");
    }
    uint8_t user[STORE_ID_MAX], handle[STORE_ID_MAX];
    size_t user_len = 0, handle_len = 0;
    if (get_hex(req, "user", user, sizeof user, &user_len, 1u) != 0 || !id_valid(user, user_len)) {
        return send_err(slot, "malformed");
    }
    if (kv_get(req, "handle") != NULL) {
        if (get_hex(req, "handle", handle, sizeof handle, &handle_len, 1u) != 0 ||
            !id_valid(handle, handle_len)) {
            return send_err(slot, "malformed");
        }
    }
    /* F419: an operator's tokens are ended from admin.sock only, matching
     * REVOKE-DEVICE (F171/F172), RECOVERY-ISSUE and RECOVERY-USE. */
    if (!slot->is_admin) {
        store_role_t role = STORE_ROLE_USER;
        char status[16];
        const store_status_t ur = store_get_user(app->store, user, user_len, &role, status, sizeof status);
        if (ur != STORE_OK && ur != STORE_ERR_NOT_FOUND) {
            return send_err(slot, "internal");
        }
        if (ur == STORE_OK && role == STORE_ROLE_OPERATOR) {
            return send_err(slot, "not-permitted");
        }
    }
    size_t n = 0;
    store_status_t s;
    if (kv_get(req, "handle") != NULL) {
        s = store_delete_tokens_for_handle(app->store, user, user_len, handle, handle_len, &n);   /* F123 */
    } else {
        s = store_delete_tokens_for_user(app->store, user, user_len, &n);
    }
    if (s != STORE_OK) {
        return send_err(slot, "internal");
    }
    /* F745 (V4-355): whose. The journal had the command's name and nothing
     * more, for the one revocation that leaves no audit entry either: the
     * site ended an operator's session and nothing said which. Said when
     * tokens were ended, with how many. */
    if (n > 0u) {
        authd_log_slot_id(AUTHD_LOG_WARN, "tokens-revoked", slot->index, user, user_len);
        authd_log_num(AUTHD_LOG_INFO, "tokens-revoked", "count", (uint64_t)n);
    }
    resp_t r;
    resp_init(&r);
    resp_add(&r, "OK count=%zu\n", n);
    return send_resp(slot, &r);
}

static ev_action_t h_revoke_device(authd_app_t *app, authd_slot_t *slot, const req_t *req)
{
    static const char *const allowed[] = { "handle", "reason" };
    if (!keys_are_known(req, allowed, 2u)) {
        return send_err(slot, "malformed");
    }
    uint8_t handle[STORE_ID_MAX], reason[256];
    size_t handle_len = 0, reason_len = 0;
    if (get_hex(req, "handle", handle, sizeof handle, &handle_len, 1u) != 0 ||
        !id_valid(handle, handle_len)) {
        return send_err(slot, "malformed");
    }
    if (kv_get(req, "reason") != NULL &&
        get_hex(req, "reason", reason, sizeof reason, &reason_len, 0u) != 0) {
        return send_err(slot, "malformed");
    }
    /* Req 11, extended to revocation (V4-82, F171; the owner's choice): an
     * OPERATOR's device is revoked from admin.sock only, as its recovery is.
     * A compromised site could otherwise lock the operators out. The role is
     * the device's user's, whatever the device's or the user's status: asked
     * of the active key (V4-82), a DISABLED operator's devices looked like
     * nobody's and could be revoked, ending its recovery codes too (F172).
     * And it fails CLOSED: a store error refuses rather than revoking. */
    if (!slot->is_admin) {
        store_role_t role = STORE_ROLE_USER;
        const store_status_t rr = store_device_owner_role(app->store, handle, handle_len, &role);
        if (rr == STORE_ERR_NOT_FOUND) {
            return send_err(slot, "unknown");
        }
        if (rr != STORE_OK) {
            return send_err(slot, "internal");
        }
        if (role == STORE_ROLE_OPERATOR) {
            return send_err(slot, "not-permitted");
        }
    }
    int revoked_now = 0;
    const char *by = slot->is_admin ? "admin.sock" : "site.sock";   /* V4-397 (F908) */
    const store_status_t s = store_revoke_device_said(app->store, handle, handle_len, by,
                                                      (reason_len > 0u) ? reason : NULL, reason_len, &revoked_now);
    if (s == STORE_ERR_NOT_FOUND) {
        return send_err(slot, "unknown");
    }
    if (s != STORE_OK) {
        return send_err(slot, "internal");
    }
    /* Req 9: the live connections go too, not just the rows. */
    const size_t closed = authd_app_close_handle(app, handle, handle_len);
    /* F742 (V4-355): said when a device was revoked, and not when one that
     * was revoked already was named again. The store writes nothing then,
     * the answer is OK all the same, and the journal used to gain a WARN
     * `device-revoked` that the audit chain has no entry for -- as many as a
     * site process cared to ask for. */
    if (revoked_now) {
        authd_log_slot_id(AUTHD_LOG_WARN, "device-revoked", slot->index, handle, handle_len);
        authd_log_num(AUTHD_LOG_INFO, "device-revoked", "closed", (uint64_t)closed);
    }

    resp_t r;
    resp_init(&r);
    resp_add(&r, "OK\n");
    return send_resp(slot, &r);
}

static ev_action_t set_user_status(authd_app_t *app, authd_slot_t *slot, const req_t *req, int disable)
{
    static const char *const allowed[] = { "user", "reason" };
    if (!keys_are_known(req, allowed, disable ? 2u : 1u)) {
        return send_err(slot, "malformed");
    }
    uint8_t user[STORE_ID_MAX], reason[256];
    size_t user_len = 0, reason_len = 0;
    if (get_hex(req, "user", user, sizeof user, &user_len, 1u) != 0 || !id_valid(user, user_len)) {
        return send_err(slot, "malformed");
    }
    if (disable && kv_get(req, "reason") != NULL &&
        get_hex(req, "reason", reason, sizeof reason, &reason_len, 0u) != 0) {
        return send_err(slot, "malformed");
    }
    const char *by = slot->is_admin ? "admin.sock" : "site.sock";   /* V4-397 (F908) */
    const store_status_t s = disable
        ? store_disable_user(app->store, user, user_len, by,
                             (reason_len > 0u) ? reason : NULL, reason_len)
        : store_enable_user(app->store, user, user_len, by);
    if (s == STORE_ERR_NOT_FOUND) {
        return send_err(slot, "unknown");
    }
    if (s != STORE_OK) {
        return send_err(slot, "internal");
    }
    /* V4-285, F475: who, in the journal. §15 logs every status change of
     * a user; the line named no user, and an enable wrote none at all. */
    if (disable) {
        const size_t closed = authd_app_close_user(app, user, user_len);
        authd_log_slot_id(AUTHD_LOG_WARN, "user-disabled", slot->index, user, user_len);
        authd_log_num(AUTHD_LOG_WARN, "user-disabled", "closed", (uint64_t)closed);
    } else {
        authd_log_slot_id(AUTHD_LOG_WARN, "user-enabled", slot->index, user, user_len);
    }
    resp_t r;
    resp_init(&r);
    resp_add(&r, "OK\n");
    return send_resp(slot, &r);
}

static ev_action_t h_disable_user(authd_app_t *app, authd_slot_t *slot, const req_t *req)
{ return set_user_status(app, slot, req, 1); }
static ev_action_t h_enable_user(authd_app_t *app, authd_slot_t *slot, const req_t *req)
{ return set_user_status(app, slot, req, 0); }

/* --- list responses ------------------------------------------------------ */

typedef struct {
    resp_t *r;
    size_t  n;
    int     too_many;
} list_ctx_t;

/* V4-380, F895: a status and an audit event are words this daemon wrote, and
 * they were sent as the store gave them. The store is a file: one put back
 * from a copy somebody else kept, or written by anything that runs as the
 * service's user, can hold other bytes there -- the schema's CHECK on status
 * binds only a writer that leaves checks on, and `event` has none. A line
 * feed in one added lines to the reply (a second DEVICE, an END, an OK), and
 * an escape sequence went through authd_admin, which prints replies as they
 * come, to root's terminal. So each is sent as ONE word, by the rule F396
 * gave `detail`: a byte that is not printable ASCII, a space or '=' is a
 * '.', and a value with nothing in it is '?'. */
static void list_word(const char *s, char *out, size_t cap)
{
    size_t n = 0;
    for (const char *p = (s != NULL) ? s : ""; *p != '\0' && n + 1u < cap; p++) {
        const unsigned char ch = (unsigned char)*p;
        out[n++] = (ch > 0x20u && ch <= 0x7eu && ch != '=') ? (char)ch : '.';
    }
    if (n == 0u && cap > 1u) {
        out[n++] = '?';
    }
    out[n] = '\0';
}

static int on_device(void *ctx, const uint8_t *handle, size_t handle_len,
                     const uint8_t *label, size_t label_len, const char *status,
                     int64_t enrolled_at, int64_t last_seen,
                     const uint8_t *pk_fp, size_t pk_fp_len)
{
    list_ctx_t *c = (list_ctx_t *)ctx;
    if (c->n >= AUTHD_LIST_MAX) { c->too_many = 1; return 1; }
    resp_add(c->r, "DEVICE handle=");
    resp_hex(c->r, handle, handle_len);
    resp_add(c->r, " label=");
    resp_hex(c->r, label, label_len);
    char st_word[33];
    list_word(status, st_word, sizeof st_word);       /* F895: a device's */
    resp_add(c->r, " status=%s enrolled=%lld last_seen=%lld fp=",
             st_word, (long long)enrolled_at, (long long)last_seen);
    resp_hex(c->r, pk_fp, pk_fp_len);
    resp_add(c->r, "\n");
    c->n++;
    return c->r->overflow ? 1 : 0;
}

static int on_user(void *ctx, const uint8_t *user_id, size_t user_id_len,
                   store_role_t role, const char *status, int64_t created_at)
{
    list_ctx_t *c = (list_ctx_t *)ctx;
    if (c->n >= AUTHD_LIST_MAX) { c->too_many = 1; return 1; }
    resp_add(c->r, "USER user=");
    resp_hex(c->r, user_id, user_id_len);
    char st_word[33];
    list_word(status, st_word, sizeof st_word);       /* F895: a user's */
    resp_add(c->r, " role=%s status=%s created=%lld\n",
             (role == STORE_ROLE_OPERATOR) ? "operator" : "user",
             st_word, (long long)created_at);
    c->n++;
    return c->r->overflow ? 1 : 0;
}

static int on_audit(void *ctx, int64_t seq, int64_t at, const char *event,
                    const uint8_t *user_id, size_t user_id_len,
                    const uint8_t *handle, size_t handle_len, const char *detail)
{
    list_ctx_t *c = (list_ctx_t *)ctx;
    if (c->n >= AUTHD_LIST_MAX) { c->too_many = 1; return 1; }
    char ev_word[65];
    list_word(event, ev_word, sizeof ev_word);        /* F895 */
    resp_add(c->r, "AUDIT seq=%lld at=%lld event=%s user=", (long long)seq, (long long)at,
             ev_word);
    resp_hex(c->r, user_id, user_id_len);
    resp_add(c->r, " handle=");
    resp_hex(c->r, handle, handle_len);
    /* F396: one word, like every other value on this protocol. A detail is
     * free text in the store ("issued 5", a revocation's reason), and printed
     * as it was it added tokens to the line. Bytes that are not printable
     * ASCII, spaces and '=' are shown as '.'. */
    char word[97];
    size_t wn = 0;
    for (const char *d = (detail != NULL) ? detail : ""; *d != '\0' && wn + 1u < sizeof word; d++) {
        const unsigned char ch = (unsigned char)*d;
        word[wn++] = (ch > 0x20u && ch <= 0x7eu && ch != '=') ? (char)ch : '.';
    }
    word[wn] = '\0';
    resp_add(c->r, " detail=%s\n", word);
    c->n++;
    return c->r->overflow ? 1 : 0;
}

/* A list is built into one buffer and sent as one reply, so the item body is
 * built first and the `OK count=` header prepended once the count is known. */
static ev_action_t finish_list(authd_slot_t *slot, resp_t *body, list_ctx_t *c)
{
    if (c->too_many) {
        return send_err(slot, "too-many");
    }
    resp_t out;
    resp_init(&out);
    resp_add(&out, "OK count=%zu\n", c->n);
    if (out.overflow || body->overflow || body->len > sizeof out.buf - out.len - 5u) {
        return send_err(slot, "too-many");
    }
    memcpy(out.buf + out.len, body->buf, body->len);
    out.len += body->len;
    resp_add(&out, "END\n");
    return send_resp(slot, &out);
}

/* V4-397 (F872): keyset-paginated list reply carrying `more=0|1`. */
static ev_action_t finish_list_paged(authd_slot_t *slot, resp_t *body, list_ctx_t *c, int has_more)
{
    if (c->too_many) {
        return send_err(slot, "too-many");
    }
    resp_t out;
    resp_init(&out);
    resp_add(&out, "OK count=%zu more=%d\n", c->n, has_more ? 1 : 0);
    if (out.overflow || body->overflow || body->len > sizeof out.buf - out.len - 5u) {
        return send_err(slot, "too-many");
    }
    memcpy(out.buf + out.len, body->buf, body->len);
    out.len += body->len;
    resp_add(&out, "END\n");
    return send_resp(slot, &out);
}

/* Strict non-negative decimal integer (0..max_v), rejecting leading zeros on
 * multi-digit values ("01" -> malformed, F395). Returns 0 on success. */
static int parse_cursor_seq(const kv_t *kv, uint64_t max_v, int64_t *out)
{
    if (kv == NULL || kv->val_len == 0u || kv->val_len > 19u) {
        return -1;
    }
    if (kv->val_len > 1u && kv->val[0] == '0') {
        return -1;
    }
    uint64_t v = 0;
    for (size_t i = 0; i < kv->val_len; i++) {
        if (kv->val[i] < '0' || kv->val[i] > '9') {
            return -1;
        }
        const uint64_t d = (uint64_t)(kv->val[i] - '0');
        if (v > (max_v - d) / 10u) {
            return -1;
        }
        v = v * 10u + d;
    }
    *out = (int64_t)v;
    return 0;
}

static ev_action_t h_list_devices(authd_app_t *app, authd_slot_t *slot, const req_t *req)
{
    static const char *const allowed[] = { "user", "after", "active" };
    if (!keys_are_known(req, allowed, 3u)) {
        return send_err(slot, "malformed");
    }
    uint8_t user[STORE_ID_MAX];
    size_t user_len = 0;
    if (get_hex(req, "user", user, sizeof user, &user_len, 1u) != 0 || !id_valid(user, user_len)) {
        return send_err(slot, "malformed");
    }
    const kv_t *after_kv = kv_get(req, "after");
    const int has_after = (after_kv != NULL);
    uint8_t after[STORE_ID_MAX];
    size_t after_len = 0;
    if (has_after) {
        if (get_hex(req, "after", after, sizeof after, &after_len, 0u) != 0 ||
            (after_len > 0u && !id_valid(after, after_len))) {
            return send_err(slot, "malformed");
        }
    }
    const kv_t *active_kv = kv_get(req, "active");
    int active_only = 0;
    if (active_kv != NULL) {
        if (active_kv->val_len != 1u || active_kv->val[0] != '1') {
            return send_err(slot, "malformed");
        }
        active_only = 1;
    }
    /* F419: an operator's devices are listed from admin.sock only. */
    if (!slot->is_admin) {
        store_role_t role = STORE_ROLE_USER;
        char status[16];
        const store_status_t ur = store_get_user(app->store, user, user_len, &role, status, sizeof status);
        if (ur != STORE_OK && ur != STORE_ERR_NOT_FOUND) {
            return send_err(slot, "internal");
        }
        if (ur == STORE_OK && role == STORE_ROLE_OPERATOR) {
            return send_err(slot, "not-permitted");
        }
    }
    resp_t body;
    resp_init(&body);
    list_ctx_t c = { &body, 0u, 0 };
    if (has_after || active_only) {
        int has_more = 0;
        if (store_list_devices_after(app->store, user, user_len,
                                     (after_len > 0u) ? after : NULL, after_len,
                                     active_only, AUTHD_LIST_MAX, on_device, &c,
                                     &has_more) != STORE_OK) {
            return send_err(slot, "internal");
        }
        return finish_list_paged(slot, &body, &c, has_more);
    }
    if (store_list_devices(app->store, user, user_len, on_device, &c) != STORE_OK) {
        return send_err(slot, "internal");
    }
    return finish_list(slot, &body, &c);
}

static ev_action_t h_list_users(authd_app_t *app, authd_slot_t *slot, const req_t *req)
{
    static const char *const allowed[] = { "after" };
    if (!keys_are_known(req, allowed, 1u)) {
        return send_err(slot, "malformed");
    }
    const kv_t *after_kv = kv_get(req, "after");
    if (after_kv != NULL) {
        uint8_t after[STORE_ID_MAX];
        size_t after_len = 0;
        if (get_hex(req, "after", after, sizeof after, &after_len, 0u) != 0 ||
            (after_len > 0u && !id_valid(after, after_len))) {
            return send_err(slot, "malformed");
        }
        resp_t body;
        resp_init(&body);
        list_ctx_t c = { &body, 0u, 0 };
        int has_more = 0;
        if (store_list_users_after(app->store,
                                   (after_len > 0u) ? after : NULL, after_len,
                                   AUTHD_LIST_MAX, on_user, &c, &has_more) != STORE_OK) {
            return send_err(slot, "internal");
        }
        return finish_list_paged(slot, &body, &c, has_more);
    }
    resp_t body;
    resp_init(&body);
    list_ctx_t c = { &body, 0u, 0 };
    if (store_list_users(app->store, on_user, &c) != STORE_OK) {
        return send_err(slot, "internal");
    }
    return finish_list(slot, &body, &c);
}

static ev_action_t h_audit_tail(authd_app_t *app, authd_slot_t *slot, const req_t *req)
{
    static const char *const allowed[] = { "n", "after" };
    if (!keys_are_known(req, allowed, 2u)) {
        return send_err(slot, "malformed");
    }
    const kv_t *kv = kv_get(req, "n");
    if (kv == NULL || kv->val_len == 0u || kv->val_len > 4u ||
        kv->val[0] == '0') {                /* F395: one spelling per number; 0 is refused below anyway */
        return send_err(slot, "malformed");
    }
    size_t n = 0;
    for (size_t i = 0; i < kv->val_len; i++) {
        if (kv->val[i] < '0' || kv->val[i] > '9') {
            return send_err(slot, "malformed");
        }
        n = n * 10u + (size_t)(kv->val[i] - '0');
    }
    if (n == 0u || n > AUTHD_LIST_MAX) {
        return send_err(slot, "malformed");
    }
    const kv_t *after_kv = kv_get(req, "after");
    if (after_kv != NULL) {
        int64_t after_seq = 0;
        if (parse_cursor_seq(after_kv, (uint64_t)INT64_MAX, &after_seq) != 0) {
            return send_err(slot, "malformed");
        }
        resp_t body;
        resp_init(&body);
        list_ctx_t c = { &body, 0u, 0 };
        int has_more = 0;
        if (store_audit_after(app->store, after_seq, n, on_audit, &c, &has_more) != STORE_OK) {
            return send_err(slot, "internal");
        }
        return finish_list_paged(slot, &body, &c, has_more);
    }
    resp_t body;
    resp_init(&body);
    list_ctx_t c = { &body, 0u, 0 };
    if (store_audit_tail(app->store, n, on_audit, &c) != STORE_OK) {
        return send_err(slot, "internal");
    }
    return finish_list(slot, &body, &c);
}

/* A handler that can outlast the pass of the loop it runs in says so when it
 * is done: BACKUP (the whole store, F612) and the recovery commands (up to
 * sixteen slow hashes, F625). */
static void served_late(authd_app_t *app)
{
    if (app->clock_refresh != NULL) {
        app->clock_refresh(app);          /* F612: the copy took as long as it took */
    }
    evloop_note_time(app->ev, app->now_ms);   /* F619: and the loop's deadlines count from now */
}

static void clear_backup_job(authd_app_t *app, int abort_job)
{
    if (app == NULL) {
        return;
    }
    if (app->backup_slot != NULL && app->backup_slot->gen == app->backup_slot_gen) {
        app->backup_slot->held = 0;
    }
    if (abort_job && app->backup_job != NULL) {
        store_backup_abort(app->backup_job);
    }
    app->backup_job = NULL;
    app->backup_slot = NULL;
    app->backup_slot_gen = 0u;
}

static int backup_peer_gone(const authd_slot_t *slot)
{
    if (slot == NULL || slot->fd < 0) {
        return 0;
    }
    uint8_t b = 0;
    ssize_t r;
    do {
        r = recv(slot->fd, &b, 1u, MSG_PEEK | MSG_DONTWAIT);
    } while (r < 0 && errno == EINTR);
    if (r == 0) {
        return 1;
    }
    return (r < 0 && errno != EAGAIN && errno != EWOULDBLOCK) ? 1 : 0;
}

int localapi_has_idle_work(void *user)
{
    const authd_app_t *app = (const authd_app_t *)user;
    return (app != NULL && app->backup_job != NULL) ? 1 : 0;
}

void localapi_idle_step(void *user, uint64_t now_ms)
{
    authd_app_t *app = (authd_app_t *)user;
    if (app == NULL || app->backup_job == NULL) {
        return;
    }
    authd_slot_t *slot = app->backup_slot;
    if (slot == NULL || slot->state != SLOT_ACTIVE || slot->gen != app->backup_slot_gen) {
        clear_backup_job(app, 1);
        return;
    }
    if (backup_peer_gone(slot)) {
        clear_backup_job(app, 1);
        evloop_close_slot(app->ev, slot);
        return;
    }
    int done = 0;
    store_backup_job_t *job = app->backup_job;
    const store_status_t st = store_backup_step(job, STORE_BACKUP_STEP_PAGES, &done);
    if (st != STORE_OK || done) {
        /* store_backup_step() finalized/cleaned up and freed `job`. */
        clear_backup_job(app, 0);
        served_late(app);
        if (app->ev != NULL && app->ev->idle_timeout_ms > 0u) {
            const uint64_t base = (app->now_ms > now_ms) ? app->now_ms : now_ms;
            slot->deadline_ms = base + (uint64_t)app->ev->idle_timeout_ms;
        }
        if (st != STORE_OK) {
            (void)send_err(slot, "internal");
        } else {
            resp_t r;
            resp_init(&r);
            resp_add(&r, "OK\n");
            (void)send_resp(slot, &r);
        }
    }
}

void localapi_on_close(void *user, authd_slot_t *slot)
{
    authd_app_t *app = (authd_app_t *)user;
    if (app == NULL || slot == NULL || app->backup_job == NULL) {
        return;
    }
    if (slot == app->backup_slot && slot->gen == app->backup_slot_gen) {
        clear_backup_job(app, 1);
    }
}

static ev_action_t h_backup(authd_app_t *app, authd_slot_t *slot, const req_t *req)
{
    static const char *const allowed[] = { "path" };
    if (!keys_are_known(req, allowed, 1u)) {
        return send_err(slot, "malformed");
    }
    uint8_t path[AUTHD_BACKUP_PATH_MAX + 1u];
    size_t path_len = 0;
    if (get_hex(req, "path", path, sizeof path - 1u, &path_len, 1u) != 0) {
        return send_err(slot, "malformed");
    }
    for (size_t i = 0; i < path_len; i++) {
        if (path[i] < 0x20u || path[i] > 0x7eu) {
            return send_err(slot, "malformed");
        }
    }
    path[path_len] = 0;
    /* V4-380, F898: not onto a name SQLite reads as part of a database. A
     * file called <database>-journal is, to the next program that opens
     * <database>, a transaction that was cut short: one that only reads
     * (authd_admin audit-verify, the hourly check) fails on it, and the next
     * start of this daemon deletes it. `BACKUP path=<store>-journal` was
     * answered OK. The store's own path is not known here, and need not be:
     * no copy of a store should carry any of the three endings. */
    if (authd_backup_name_is_sidecar((const char *)path)) {
        return send_err(slot, "malformed");
    }
    if (app->backup_incremental) {
        if (app->backup_job != NULL) {
            return send_err(slot, "busy");
        }
        store_backup_job_t *job = NULL;
        const store_status_t bs = store_backup_begin(app->store, (const char *)path, &job);
        if (bs != STORE_OK) {
            return send_err(slot, "internal");
        }
        app->backup_job = job;
        app->backup_slot = slot;
        app->backup_slot_gen = slot->gen;
        slot->held = 1;
        return EV_ACTION_CONTINUE;
    }
    const store_status_t bs = store_backup(app->store, (const char *)path);
    served_late(app);
    if (bs != STORE_OK) {
        return send_err(slot, "internal");
    }
    resp_t r;
    resp_init(&r);
    resp_add(&r, "OK\n");
    return send_resp(slot, &r);
}

/* --- recovery (V4-9d, spec §8 + §10.3) ----------------------------------- */

static ev_action_t h_recovery_issue(authd_app_t *app, authd_slot_t *slot, const req_t *req)
{
    static const char *const allowed[] = { "user", "count" };
    if (!keys_are_known(req, allowed, 2u)) {
        return send_err(slot, "malformed");
    }
    uint8_t user[STORE_ID_MAX];
    size_t user_len = 0;
    if (get_hex(req, "user", user, sizeof user, &user_len, 1u) != 0 || !id_valid(user, user_len)) {
        return send_err(slot, "malformed");
    }
    const kv_t *kv = kv_get(req, "count");
    if (kv == NULL || kv->val_len == 0u || kv->val_len > 2u ||
        kv->val[0] == '0') {                /* F395: `count=07` is not a second spelling of 7 */
        return send_err(slot, "malformed");
    }
    size_t count = 0;
    for (size_t i = 0; i < kv->val_len; i++) {
        if (kv->val[i] < '0' || kv->val[i] > '9') {
            return send_err(slot, "malformed");
        }
        count = count * 10u + (size_t)(kv->val[i] - '0');
    }
    if (count == 0u || count > RECOVERY_CODES_MAX) {
        return send_err(slot, "malformed");
    }

    store_role_t role = STORE_ROLE_USER;
    char status[16] = {0};
    const store_status_t us = store_get_user(app->store, user, user_len, &role, status, sizeof status);
    if (us == STORE_ERR_NOT_FOUND) {
        /* `invalid`, as §8 gives it for RECOVERY-ISSUE (it once defined no
         * code for this command, and the word was borrowed from
         * RECOVERY-USE's). V4-285, F474: every refusal of a
         * well-formed RECOVERY-ISSUE writes a recovery-issue line, as every
         * refusal of RECOVERY-USE does (F393). */
        authd_log_slot_id(AUTHD_LOG_WARN, "recovery-issue", slot->index, user, user_len);
        authd_log_slot_detail(AUTHD_LOG_WARN, "recovery-issue", slot->index, "invalid");
        return send_err(slot, "invalid");
    }
    if (us != STORE_OK) {
        return send_err(slot, "internal");
    }
    /* Req 11, extended to recovery. RECOVERY-ISSUE and RECOVERY-USE live in
     * the SITE table because the site is what a locked-out user reaches -- but
     * an OPERATOR's recovery is an administrative act. Without this, a
     * compromised site process could issue itself an operator's recovery
     * codes, spend one, and redeem the ticket for a device it controls, which
     * is exactly the escalation ENROLL-OPERATOR's absence from the site table
     * is there to prevent. The ticket's role check alone is not enough,
     * because it only refuses at the last step; refusing here means no code is
     * ever minted. Discloses nothing new: the site socket can already learn a
     * user's role from ENROLL's role-mismatch. */
    if (role == STORE_ROLE_OPERATOR && !slot->is_admin) {
        /* F474: a site minting an operator's codes is F43's escalation. */
        authd_log_slot_id(AUTHD_LOG_WARN, "recovery-issue", slot->index, user, user_len);
        authd_log_slot_detail(AUTHD_LOG_WARN, "recovery-issue", slot->index, "not-permitted");
        return send_err(slot, "not-permitted");
    }
    /* The role is asked before the status (F394): an operator is not the
     * site's to recover, disabled or not, as REVOKE-DEVICE has answered
     * since F172. */
    if (strcmp(status, "active") != 0) {
        authd_log_slot_id(AUTHD_LOG_WARN, "recovery-issue", slot->index, user, user_len);
        authd_log_slot_detail(AUTHD_LOG_WARN, "recovery-issue", slot->index, "user-disabled");
        return send_err(slot, "user-disabled");
    }

    /* The plaintext codes live only in `codes`, which is wiped at the single
     * exit below -- after the reply has been built, never before. */
    char codes[RECOVERY_CODES_MAX][BASE32_CODE_CHARS + 1u];
    char hashes[RECOVERY_CODES_MAX][crypto_pwhash_STRBYTES];
    const char *hp[RECOVERY_CODES_MAX];
    memset(codes, 0, sizeof codes);
    memset(hashes, 0, sizeof hashes);

    ev_action_t act;
    resp_t r;
    resp_init(&r);
    size_t made = 0;
    uint8_t salt[crypto_pwhash_SALTBYTES];
    recovery_new_salt(salt);                 /* one per generation (F143) */
    for (; made < count; made++) {
        if (recovery_make_code(codes[made], hashes[made], salt, app->recovery_ops, app->recovery_mem) != 0) {
            act = send_err(slot, "internal");
            goto done;
        }
        hp[made] = hashes[made];
    }

    size_t superseded = 0;
    const int clear_lockout = slot->is_admin ? 1 : 0;
    const store_status_t rs = store_recovery_replace_ex(app->store, user, user_len, hp, count,
                                                        app->now_unix, clear_lockout, &superseded);
    if (rs == STORE_ERR_NOT_FOUND) {
        /* V4-369 (F813): the user went between the check and the write
         * (another writer); logged like every other refusal (spec 8). */
        authd_log_slot_id(AUTHD_LOG_WARN, "recovery-issue", slot->index, user, user_len);
        authd_log_slot_detail(AUTHD_LOG_WARN, "recovery-issue", slot->index, "invalid");
        act = send_err(slot, "invalid");
        goto done;
    }
    if (rs != STORE_OK)            { act = send_err(slot, "internal"); goto done; }

    resp_add(&r, "OK codes=");
    for (size_t i = 0; i < count; i++) {
        resp_add(&r, "%s%s", (i > 0u) ? "," : "", codes[i]);
    }
    resp_add(&r, "\n");

    app->recoveries_issued++;
    authd_log_slot_id(AUTHD_LOG_WARN, "recovery-issue", slot->index, user, user_len);
    authd_log_num(AUTHD_LOG_INFO, "recovery-issue", "count", (uint64_t)count);
    authd_log_num(AUTHD_LOG_INFO, "recovery-issue", "superseded", (uint64_t)superseded);
    act = send_resp(slot, &r);

done:
    sodium_memzero(codes, sizeof codes);
    sodium_memzero(hashes, sizeof hashes);
    sodium_memzero(&r, sizeof r);
    return act;
}

/* The daemon-wide RECOVERY-USE budget (V4-78, F155): a token bucket on the
 * injected clock, so tests are exact. Returns 1 if an attempt may proceed. */
static int recovery_budget_take(authd_app_t *app)
{
    const uint64_t now = app->now_ms;
    if (app->recovery_use_burst == 0u || app->recovery_use_per_sec == 0u) {
        return 0;                              /* unconfigured: refuse, never unbounded */
    }
    if (!app->recovery_budget_live) {
        app->recovery_budget_live = 1;
        app->recovery_budget_tokens = app->recovery_use_burst;
        app->recovery_budget_at_ms = now;
    }
    if (now > app->recovery_budget_at_ms) {
        const uint64_t add = (now - app->recovery_budget_at_ms) * app->recovery_use_per_sec / 1000u;
        if (add > 0u) {
            const uint64_t t = (uint64_t)app->recovery_budget_tokens + add;
            app->recovery_budget_tokens = (t > app->recovery_use_burst) ? app->recovery_use_burst : (uint32_t)t;
            /* Rounded UP (V4-80, F165): at a rate above 1000 a second the
             * floor was 0, the clock never advanced, and the same elapsed
             * millisecond refilled again on every call. Never past `now`:
             * add <= elapsed * rate / 1000. */
            app->recovery_budget_at_ms += (add * 1000u + app->recovery_use_per_sec - 1u) / app->recovery_use_per_sec;
        }
    }
    if (app->recovery_budget_tokens == app->recovery_use_burst) {
        app->recovery_budget_at_ms = now;     /* a full bucket accrues nothing */
    }
    if (app->recovery_budget_tokens == 0u) {
        return 0;
    }
    app->recovery_budget_tokens--;
    return 1;
}

static ev_action_t h_recovery_use(authd_app_t *app, authd_slot_t *slot, const req_t *req)
{
    static const char *const allowed[] = { "user", "code", "revoke" };
    if (!keys_are_known(req, allowed, 3u)) {
        return send_err(slot, "malformed");
    }
    uint8_t user[STORE_ID_MAX];
    size_t user_len = 0;
    if (get_hex(req, "user", user, sizeof user, &user_len, 1u) != 0 || !id_valid(user, user_len)) {
        return send_err(slot, "malformed");
    }
    /* `code` is TEXT, not hex: §8 specifies base32 here, and the Crockford
     * charset plus its tolerated confusables ([0-9A-Za-z-]) contains no comma,
     * space, LF or '=', so it needs no escaping rule. Length is bounded
     * generously because grouping hyphens are allowed. */
    const kv_t *code = kv_get(req, "code");
    if (code == NULL || code->val_len == 0u || code->val_len > 64u) {
        return send_err(slot, "malformed");
    }
    int revoke_all = 0;
    const kv_t *rv = kv_get(req, "revoke");
    if (rv != NULL) {
        if (rv->val_len == 3u && memcmp(rv->val, "all", 3) == 0) {
            revoke_all = 1;
        } else if (!(rv->val_len == 4u && memcmp(rv->val, "none", 4) == 0)) {
            return send_err(slot, "malformed");
        }
    }

    /* THE BUDGET COMES FIRST (V4-78, F155): before the user is looked up and
     * before any hashing, so a refusal for it costs nothing and says nothing
     * about who was named. */
    if (!slot->is_admin && !recovery_budget_take(app)) {
        app->recovery_busy++;
        /* F393: every use is logged, "success or failure" (spec 15). Only a
         * locked user, a wrong code and a success used to be. */
        authd_log_slot_detail(AUTHD_LOG_WARN, "recovery-use", slot->index, "busy");
        return send_err(slot, "busy");
    }

    /* EVERY REFUSAL COSTS ONE ARGON2ID COMPUTATION (V4-76, F143), the same as a
     * verification: an unknown user, a disabled one, an operator on the site
     * socket, a locked one. Until V4-76 these answered at once while a user
     * with codes cost one computation per code, so the time of one request
     * told anyone which usernames existed and how many codes each had. One
     * computation, not RECOVERY_CODES_MAX: the daemon is single-threaded, and
     * a refusal costing sixteen would let any visitor stall it. */
    store_role_t role = STORE_ROLE_USER;
    char status[16] = {0};
    const store_status_t us = store_get_user(app->store, user, user_len, &role, status, sizeof status);
    if (us != STORE_OK && us != STORE_ERR_NOT_FOUND) { return send_err(slot, "internal"); }
    if (us == STORE_ERR_NOT_FOUND) {
        if (recovery_spend_one(app->recovery_ops, app->recovery_mem) != 0) { return kdf_failed(slot); }
        app->recovery_kdf_calls++;
        authd_log_slot_id(AUTHD_LOG_WARN, "recovery-use", slot->index, user, user_len);
        authd_log_slot_detail(AUTHD_LOG_WARN, "recovery-use", slot->index, "invalid");
        return send_err(slot, "invalid");
    }
    /* Req 11, extended to recovery. RECOVERY-ISSUE and RECOVERY-USE live in
     * the SITE table because the site is what a locked-out user reaches -- but
     * an OPERATOR's recovery is an administrative act. Without this, a
     * compromised site process could issue itself an operator's recovery
     * codes, spend one, and redeem the ticket for a device it controls, which
     * is exactly the escalation ENROLL-OPERATOR's absence from the site table
     * is there to prevent. The ticket's role check alone is not enough,
     * because it only refuses at the last step; refusing here means no code is
     * ever minted. Discloses nothing new: the site socket can already learn a
     * user's role from ENROLL's role-mismatch. */
    if (role == STORE_ROLE_OPERATOR && !slot->is_admin) {
        if (recovery_spend_one(app->recovery_ops, app->recovery_mem) != 0) { return kdf_failed(slot); }
        app->recovery_kdf_calls++;
        authd_log_slot_id(AUTHD_LOG_WARN, "recovery-use", slot->index, user, user_len);
        authd_log_slot_detail(AUTHD_LOG_WARN, "recovery-use", slot->index, "not-permitted");
        return send_err(slot, "not-permitted");
    }
    /* After the role (F394), as in RECOVERY-ISSUE. */
    if (strcmp(status, "active") != 0) {
        if (recovery_spend_one(app->recovery_ops, app->recovery_mem) != 0) { return kdf_failed(slot); }
        app->recovery_kdf_calls++;
        authd_log_slot_id(AUTHD_LOG_WARN, "recovery-use", slot->index, user, user_len);
        authd_log_slot_detail(AUTHD_LOG_WARN, "recovery-use", slot->index, "user-disabled");
        return send_err(slot, "user-disabled");
    }

    /* THE LOCKOUT IS CHECKED FIRST, before the code is looked at: a locked user
     * is refused without its codes being tried, so no guess counts. It costs
     * the one computation every refusal costs (F143) -- a locked user that
     * answered at once would tell anyone the account exists -- and no more.
     * recovery_kdf_calls is what makes the cost observable. */
    int locked = 0;
    int64_t locked_until = 0;
    if (store_recovery_lock_state(app->store, user, user_len, app->now_unix,
                                  &locked, &locked_until, NULL) != STORE_OK) {
        return send_err(slot, "internal");
    }
    if (locked) {
        if (recovery_spend_one(app->recovery_ops, app->recovery_mem) != 0) { return kdf_failed(slot); }
        app->recovery_kdf_calls++;
        authd_log_slot_id(AUTHD_LOG_WARN, "recovery-use", slot->index, user, user_len);   /* F476 */
        authd_log_slot_detail(AUTHD_LOG_WARN, "recovery-use", slot->index, "locked");
        return send_err(slot, "locked");
    }

    int64_t code_id = 0;
    size_t tried = 0;
    const int m = recovery_find_match(app->store, user, user_len,
                                      (const char *)code->val, code->val_len,
                                      app->recovery_ops, app->recovery_mem, &code_id, &tried);
    app->recovery_kdf_calls += (uint64_t)tried;
    if (m < 0) {
        return send_err(slot, "internal");
    }
    if (m == 0) {
        int now_locked = 0;
        int64_t until = 0;
        /* F223: a wrong code that was not counted is not answered `invalid`,
         * or the lockout would not see the guess. */
        if (store_recovery_note_failure(app->store, user, user_len, app->now_unix,
                                        app->recovery_lock_threshold, app->recovery_lock_seconds,
                                        &now_locked, &until) != STORE_OK) {
            return send_err(slot, "internal");
        }
        authd_log_slot_id(AUTHD_LOG_WARN, "recovery-use", slot->index, user, user_len);
        authd_log_slot_detail(AUTHD_LOG_WARN, "recovery-use", slot->index,
                              now_locked ? "invalid-locked" : "invalid");
        return send_err(slot, "invalid");
    }

    uint8_t ticket[RECOVERY_TICKET_BYTES], thash[STORE_HASH_BYTES];
    recovery_make_ticket(ticket, thash);
    const int64_t expires = app->now_unix + (int64_t)app->ticket_ttl_s;

    ev_action_t act;
    resp_t r;
    resp_init(&r);
    /* revoke=all happens INSIDE the transaction that spends the code and
     * issues the ticket (§10.3; Req 14; audit finding F93). It used to be a
     * loop of separate revocations after the consume had committed, so a
     * failure part-way left the code spent and only some devices revoked. */
    size_t revoked = 0, closed = 0;
    const store_status_t cs = store_recovery_consume_ex(app->store, code_id, user, user_len,
                                                        thash, app->now_unix, expires,
                                                        revoke_all, &revoked);
    if (cs == STORE_ERR_NOT_FOUND) {
        /* Verification ran outside the transaction, and the store is not
         * the daemon's alone: another writer may have spent this code or
         * removed the user in between. Indistinguishable from a wrong code,
         * which is the right answer to give. V4-369 (F813): logged like
         * every other refusal of a well-formed request (spec 8). */
        authd_log_slot_id(AUTHD_LOG_WARN, "recovery-use", slot->index, user, user_len);
        authd_log_slot_detail(AUTHD_LOG_WARN, "recovery-use", slot->index, "invalid");
        act = send_err(slot, "invalid");
        goto done;
    }
    if (cs != STORE_OK) {
        act = send_err(slot, "internal");
        goto done;
    }

    if (revoke_all) {
        /* Live sessions close only once the revocations have committed. */
        closed = authd_app_close_user(app, user, user_len);
    }

    resp_add(&r, "OK ticket=");
    resp_hex(&r, ticket, sizeof ticket);
    resp_add(&r, " expires=%lld\n", (long long)expires);

    app->recoveries_used++;
    authd_log_slot_id(AUTHD_LOG_WARN, "recovery-use", slot->index, user, user_len);
    authd_log_slot_detail(AUTHD_LOG_WARN, "recovery-use", slot->index, revoke_all ? "ok-revoke-all" : "ok");
    if (revoke_all) {
        authd_log_num(AUTHD_LOG_WARN, "recovery-use", "revoked", (uint64_t)revoked);
        authd_log_num(AUTHD_LOG_INFO, "recovery-use", "closed", (uint64_t)closed);
    }
    act = send_resp(slot, &r);

done:
    /* The ticket is a bearer credential exactly like a token: it exists in
     * plaintext only here and in the reply. It and its HASH are 32 bytes, the
     * width of a fingerprint; until V4-21 authd_log_fp took a bare 32-byte
     * pointer, so either would have type-checked and leaked. It takes an
     * authd_fp_t now (F41), so only an explicit cast could log them -- the
     * shape mutation v49d G12 keeps, and the log scan kills. */
    sodium_memzero(ticket, sizeof ticket);
    sodium_memzero(thash, sizeof thash);
    sodium_memzero(&r, sizeof r);
    return act;
}

/* --------------------------------------------------------------- dispatch */

typedef struct {
    const char *cmd;
    handler_fn  fn;
} entry_t;

/* Two tables. An admin command is ABSENT from the site table, not refused by
 * a flag inside a shared one -- Req 11 by construction (spec 8). */
static const entry_t SITE_TABLE[] = {
    { "PING",            h_ping },
    { "ENROLL",          h_enroll },
    { "EXCHANGE",        h_exchange },
    { "VERIFY",          h_verify },
    { "LOGOUT",          h_logout },
    { "REVOKE-TOKENS",   h_revoke_tokens },
    { "REVOKE-DEVICE",   h_revoke_device },
    { "LIST-DEVICES",    h_list_devices },
    { "RECOVERY-ISSUE",  h_recovery_issue },
    { "RECOVERY-USE",    h_recovery_use },
};

static const entry_t ADMIN_TABLE[] = {
    { "PING",            h_ping },
    { "ENROLL",          h_enroll },
    { "EXCHANGE",        h_exchange },
    { "VERIFY",          h_verify },
    { "LOGOUT",          h_logout },
    { "REVOKE-TOKENS",   h_revoke_tokens },
    { "REVOKE-DEVICE",   h_revoke_device },
    { "LIST-DEVICES",    h_list_devices },
    { "RECOVERY-ISSUE",  h_recovery_issue },
    { "RECOVERY-USE",    h_recovery_use },
    { "ENROLL-OPERATOR", h_enroll_operator },
    { "DISABLE-USER",    h_disable_user },
    { "ENABLE-USER",     h_enable_user },
    { "LIST-USERS",      h_list_users },
    { "AUDIT-TAIL",      h_audit_tail },
    { "BACKUP",          h_backup },
};

/* Is anything waiting on the socket behind the line being served? One byte,
 * looked at and left where it is. A slot with no descriptor (a harness) has
 * nothing waiting; a peer that has closed has sent nothing more. */
static int more_is_waiting(const authd_slot_t *slot)
{
    if (slot->fd < 0) {
        return 0;
    }
    uint8_t b = 0;
    ssize_t r;
    do {
        r = recv(slot->fd, &b, 1u, MSG_PEEK | MSG_DONTWAIT);
    } while (r < 0 && errno == EINTR);
    return r > 0;
}

ev_action_t localapi_on_line(void *user, authd_slot_t *slot, const uint8_t *line, size_t len)
{
    authd_app_t *app = (authd_app_t *)user;
    if (app == NULL || slot == NULL || line == NULL) {
        return EV_ACTION_CLOSE;
    }

    /* ONE REQUEST IN FLIGHT on the site socket (§8, erratum 73; V4-94). Bytes
     * already buffered behind this line were sent before its reply, so the
     * peer is pipelining. A site that is lock-step never does; a site that
     * forwards a line break inside a value does exactly this (F178), and the
     * second "request" would run with the site's authority. So neither line
     * runs: the connection gets one refusal and is closed. Nothing of the
     * line is logged, as for a malformed one. The admin socket's clients are
     * the operator's own tools and are not affected.
     *
     * "Already sent" is asked of the SOCKET as well as of the buffer (F333).
     * The loop reads 4096 bytes a turn, so a first line of exactly 4096 or
     * 8192 bytes ends where a read ends: nothing of the second line was in
     * the buffer, the first was served, and the second then ran as if the
     * peer had waited. Whoever smuggles a line break into a value also
     * chooses the value's length. */
    if (!slot->is_admin && (conn_io_line_rest(&slot->io) > 0u || more_is_waiting(slot))) {
        authd_log_local(AUTHD_LOG_WARN, "local-request", "?", slot->peer.uid, slot->peer.pid, "pipelined");
        (void)send_err(slot, "pipelined");
        return EV_ACTION_CLOSE;
    }

    req_t req;
    if (parse_request(line, len, &req) != 0) {
        /* The COMMAND is not logged here: a malformed line is attacker-shaped
         * and echoing any of it into the journal is how log injection starts. */
        authd_log_local(AUTHD_LOG_WARN, "local-request", "?", slot->peer.uid, slot->peer.pid, "malformed");
        return send_err(slot, "malformed");
    }

    const entry_t *table = slot->is_admin ? ADMIN_TABLE : SITE_TABLE;
    const size_t n = slot->is_admin ? (sizeof ADMIN_TABLE / sizeof ADMIN_TABLE[0])
                                    : (sizeof SITE_TABLE / sizeof SITE_TABLE[0]);

    /* Spec 8: every request is logged with the peer's uid and pid. The VALUES
     * never are -- a token or a login code would reach the journal. */
    authd_log_local(AUTHD_LOG_INFO, "local-request", req.cmd, slot->peer.uid, slot->peer.pid,
                    slot->is_admin ? "admin" : "site");
    g_serving_cmd = req.cmd;

    for (size_t i = 0; i < n; i++) {
        if (strcmp(req.cmd, table[i].cmd) == 0) {
            const uint64_t t0_ms = app->now_ms;
            const uint64_t kdf_before = app->recovery_kdf_calls;
            const ev_action_t act = table[i].fn(app, slot, &req);
            /* F625: the slow hashes of a recovery command are time too. One
             * is under a second; a pass serves every site connection that is
             * readable, and seven issuing sixteen codes each are six. */
            if (table[i].fn == h_recovery_issue || table[i].fn == h_recovery_use) {
                served_late(app);
            }
            /* F156: non-blocking reply floor after RECOVERY-USE runs KDF work
             * so other slots keep being served during the pacing window. */
            if (table[i].fn == h_recovery_use && app->recovery_fail_floor_ms > 0u &&
                app->recovery_kdf_calls > kdf_before && slot->state == SLOT_ACTIVE) {
                const uint64_t due = t0_ms + (uint64_t)app->recovery_fail_floor_ms;
                if (due > app->now_ms) {
                    slot->reply_not_before_ms = due;
                }
            }
            g_serving_cmd = "?";      /* req is this frame's; nothing may keep it */
            return act;
        }
    }
    g_serving_cmd = "?";
    /* Either genuinely unknown, or an admin command on the site socket. Both
     * answer the same thing, so the site socket does not become an oracle for
     * which administrative commands exist. */
    return send_err(slot, "not-permitted");
}
