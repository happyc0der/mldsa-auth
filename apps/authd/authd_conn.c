#include "authd_conn.h"

#include <string.h>
#include <time.h>

#include <sodium.h>

#include "authd_log.h"
#include "authmsg.h"
#include "conn_io.h"
#include "transcript.h"
#include "tokens.h"

uint64_t authd_app_clock(void *ctx)
{
    const authd_app_t *app = (const authd_app_t *)ctx;
    return (app != NULL) ? app->now_ms : 0u;
}

/* V4-366 (F794): the clock a ROTATE's age is read on. It must count time the
 * host spent suspended, which Linux's CLOCK_MONOTONIC does not and its
 * CLOCK_BOOTTIME does; macOS's CLOCK_MONOTONIC does. It is read when asked,
 * not pushed, so a pass that a slow handler made long does not make a ROTATE
 * served later in it look younger than it is. V4-367 (F797): this is the
 * default, here and not in the daemon's main, so that a daemon that sets no
 * hook still reads it; the loop's pushed now_ms is never the fallback. */
#if defined(__linux__) && !defined(CLOCK_BOOTTIME)
#error "Linux without CLOCK_BOOTTIME: the late-ROTATE bound would not count suspend (F807)"
#endif
static uint64_t rotate_clock_real(void)
{
    struct timespec ts;
#if defined(__linux__)
    if (clock_gettime(CLOCK_BOOTTIME, &ts) == 0) {
        return (uint64_t)ts.tv_sec * 1000u + (uint64_t)(ts.tv_nsec / 1000000);
    }
#endif
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
        return (uint64_t)ts.tv_sec * 1000u + (uint64_t)(ts.tv_nsec / 1000000);
    }
    return 0u;
}

static uint64_t rotate_clock(const authd_app_t *app)
{
    return (app->rotate_clock_ms != NULL) ? app->rotate_clock_ms() : rotate_clock_real();
}

static authd_conn_t *conn_of(authd_app_t *app, authd_slot_t *slot)
{
    /* Only a PROTOCOL slot has a connection. The local-API pool numbers its
     * slots from 0 too, so without the kind check a site.sock connection
     * closing reset whichever login held the protocol slot with its index
     * (V4-70, F139). */
    if (app == NULL || slot == NULL || slot->kind != SLOT_KIND_PROTO || slot->index >= app->n_conns) {
        return NULL;
    }
    return &app->conns[slot->index];
}

/* Wipes every secret a connection can be holding. Ordered so nothing is
 * observable afterwards: the session first (it owns the traffic keys), then
 * the handshake (which cancels a still-live ledger entry -- see
 * handshake_ctx_wipe's contract), then the scratch pin and the identifiers. */
/* See authd_conn.h for why this compares the identity and why it must not
 * branch on c->decoy. */
const uint8_t *authd_conn_pin_lookup(void *ctx, const uint8_t *id, size_t id_len)
{
    const authd_conn_t *c = (const authd_conn_t *)ctx;
    if (c == NULL || !c->pin_set || id == NULL || id_len == 0u || id_len != c->handle_len) {
        return NULL;
    }
    if (sodium_memcmp(id, c->handle, id_len) != 0) {
        return NULL;
    }
    return c->pin_pk;
}

/* V4-12's result, asserted rather than remembered: a connection slot must
 * never regrow a keystore-sized field. 64 KiB is a ceiling with room, not the
 * measured size -- bench_authd prints the exact number. */
_Static_assert(sizeof(authd_conn_t) < 64u * 1024u,
               "a connection slot must not carry a keystore again");

static void conn_reset(authd_conn_t *c)
{
    if (c == NULL) {
        return;
    }
    session_wipe(&c->sess);
    if (c->hs_live) {
        handshake_ctx_wipe(&c->hs);
        c->hs_live = 0;
    }
    sodium_memzero(c->pin_pk, sizeof c->pin_pk);
    c->pin_set = 0;
    sodium_memzero(c->handle, sizeof c->handle);
    sodium_memzero(c->user_id, sizeof c->user_id);
    sodium_memzero(c->handshake_id, sizeof c->handshake_id);
    c->handle_len = 0;
    c->user_id_len = 0;
    c->hsid_set = 0;
    c->decoy = 0;
    c->rotated = 0;
    c->code_at_ms = 0;
    c->stage = CONN_STAGE_FREE;
}

void authd_conn_bind(authd_app_t *app, authd_slot_t *slot)
{
    authd_conn_t *c = conn_of(app, slot);
    if (c == NULL) {
        return;
    }
    conn_reset(c);
    memset(&c->sess, 0, sizeof c->sess);
    c->stage = CONN_STAGE_AWAIT_CH;
    slot->user = c;
}

/* --- the client address, and what it is allowed to do (V4-10b) ----------- */

/* B-07 / F913: emit high-rate network WARN lines at most once per interval. */
static int warn_may_say(int *seen, uint64_t *last_ms, uint64_t now_ms)
{
    if (!*seen || now_ms < *last_ms || now_ms - *last_ms >= (uint64_t)AUTHD_CONN_WARN_LOG_MS) {
        *seen = 1;
        *last_ms = now_ms;
        return 1;
    }
    return 0;
}

void authd_conn_init_login_limiter(authd_app_t *app)
{
    if (app == NULL) {
        return;
    }
    memset(app->handle_logins, 0, sizeof app->handle_logins);
    crypto_shorthash_keygen(app->login_hash_key);
    app->login_hash_ready = 1;
}

/* F911: 4-way set-associative post-verify per-handle login rate limiter.
 * Returns 1 if the login is allowed, 0 if the handle exceeded its limit for
 * the current 60 s window. Evicts the lowest-count (tie-break oldest) way
 * when a set is full so abusive high-count handles stay capped. */
static int login_rate_allow(authd_app_t *app, const uint8_t *handle, size_t handle_len)
{
    if (app->max_logins_per_handle_per_min == 0u || handle == NULL || handle_len == 0u) {
        return 1;
    }
    if (!app->login_hash_ready) {
        authd_conn_init_login_limiter(app);
    }
    uint8_t tag[crypto_shorthash_BYTES];
    crypto_shorthash(tag, handle, handle_len, app->login_hash_key);
    uint64_t set_hash = 0u;
    for (size_t i = 0; i < sizeof tag; i++) {
        set_hash = (set_hash << 8) | (uint64_t)tag[i];
    }
    const size_t base = (size_t)(set_hash % (uint64_t)AUTHD_HANDLE_LOGIN_SETS) *
                        (size_t)AUTHD_HANDLE_LOGIN_WAYS;
    size_t match = (size_t)AUTHD_HANDLE_LOGIN_WAYS;
    size_t free_way = (size_t)AUTHD_HANDLE_LOGIN_WAYS;
    size_t min_way = 0u;
    for (size_t w = 0; w < (size_t)AUTHD_HANDLE_LOGIN_WAYS; w++) {
        authd_handle_login_t *hl = &app->handle_logins[base + w];
        if (!hl->used) {
            if (free_way == (size_t)AUTHD_HANDLE_LOGIN_WAYS) {
                free_way = w;
            }
            continue;
        }
        if (memcmp(hl->tag, tag, sizeof hl->tag) == 0) {
            match = w;
            break;
        }
        const int expired = (app->now_ms < hl->window_start_ms ||
                             app->now_ms - hl->window_start_ms >= (uint64_t)AUTHD_HANDLE_LOGIN_WINDOW_MS);
        if (expired && free_way == (size_t)AUTHD_HANDLE_LOGIN_WAYS) {
            free_way = w;
        }
        authd_handle_login_t *mw = &app->handle_logins[base + min_way];
        if (!mw->used || hl->count < mw->count ||
            (hl->count == mw->count && hl->window_start_ms < mw->window_start_ms)) {
            min_way = w;
        }
    }
    authd_handle_login_t *entry = NULL;
    if (match != (size_t)AUTHD_HANDLE_LOGIN_WAYS) {
        entry = &app->handle_logins[base + match];
        const int expired = (app->now_ms < entry->window_start_ms ||
                             app->now_ms - entry->window_start_ms >= (uint64_t)AUTHD_HANDLE_LOGIN_WINDOW_MS);
        if (expired) {
            entry->window_start_ms = app->now_ms;
            entry->count = 0u;
        }
    } else if (free_way != (size_t)AUTHD_HANDLE_LOGIN_WAYS) {
        entry = &app->handle_logins[base + free_way];
        memcpy(entry->tag, tag, sizeof entry->tag);
        entry->window_start_ms = app->now_ms;
        entry->count = 0u;
        entry->used = 1u;
    } else {
        entry = &app->handle_logins[base + min_way];
        memcpy(entry->tag, tag, sizeof entry->tag);
        entry->window_start_ms = app->now_ms;
        entry->count = 0u;
        entry->used = 1u;
    }
    if (entry->count >= app->max_logins_per_handle_per_min) {
        return 0;
    }
    entry->count++;
    return 1;
}

ev_action_t authd_conn_on_addr(void *user, authd_slot_t *slot)
{
    authd_app_t *app = (authd_app_t *)user;
    if (app == NULL || slot == NULL) {
        return EV_ACTION_CLOSE;
    }
    const authd_addr_t *addr = conn_io_client_addr(&slot->io);

    /* Req 12, and the only implementable reading of §7.2's "fails closed":
     * close the connection. Nothing can be SAID here that carries meaning --
     * spec §6.5's ERROR is a sealed record and no session exists -- and the
     * one thing that could be said, an HTTP status, would tell a prober that
     * its preamble was structurally fine. A well-formed preamble with no
     * client in it (a LOCAL health check, or AF_UNIX) is the normal way this
     * happens, so the log says which rather than shouting "malformed". */
    if (addr->family == 0u) {
        app->refused_no_address++;
        if (warn_may_say(&app->log_no_addr_seen, &app->log_no_addr_ms, app->now_ms)) {
            authd_log_slot_addr(AUTHD_LOG_WARN, "refused-no-client-address", slot->index,
                                addr, "fail-closed");
        }
        conn_io_ws_silence(&slot->io);
        return EV_ACTION_CLOSE;
    }

    if (app->rl == NULL) {
        authd_log_slot_addr(AUTHD_LOG_INFO, "client-address", slot->index, addr, "unlimited");
        return EV_ACTION_CONTINUE;
    }

    const ratelimit_verdict_t v = ratelimit_admit(app->rl, addr, app->now_ms);
    if (v != RATELIMIT_ALLOW) {
        app->refused_rate++;
        if (v == RATELIMIT_DENY_TABLE) {
            if (warn_may_say(&app->log_table_seen, &app->log_table_ms, app->now_ms)) {
                authd_log_slot_addr(AUTHD_LOG_WARN, "refused-rate-limited", slot->index,
                                    addr, ratelimit_verdict_name(v));
            }
        } else if (warn_may_say(&app->log_rate_seen, &app->log_rate_ms, app->now_ms)) {
            authd_log_slot_addr(AUTHD_LOG_WARN, "refused-rate-limited", slot->index,
                                addr, ratelimit_verdict_name(v));
        }
        /* 429 for "you, slow down"; 503 for "we have run out of room to track
         * addresses", which is our capacity problem and not the caller's rate. */
        (void)conn_io_ws_refuse(&slot->io, (v == RATELIMIT_DENY_TABLE) ? 503u : 429u);
        return EV_ACTION_CLOSE;
    }
    slot->addr_admitted = 1;
    authd_log_slot_addr(AUTHD_LOG_INFO, "client-address", slot->index, addr, "admitted");
    return EV_ACTION_CONTINUE;
}

void authd_conn_on_close(void *user, authd_slot_t *slot)
{
    authd_app_t *app = (authd_app_t *)user;
    authd_conn_t *c = conn_of(app, slot);
    if (c != NULL) {
        conn_reset(c);
    }
    if (slot != NULL) {
        /* Give back exactly what admission counted. The loop calls this before
         * it resets the slot or the connection's buffers, so both the flag and
         * the address are still readable here -- and a slot that was never
         * admitted (refused, or a listener with no preamble at all) has
         * nothing to give back, which is why the flag exists rather than an
         * unconditional release. */
        if (slot->addr_admitted && app != NULL && app->rl != NULL) {
            ratelimit_release(app->rl, conn_io_client_addr(&slot->io));
            slot->addr_admitted = 0;
        }
        slot->user = NULL;
    }
}

/* Seals `content` into one record and queues it as this slot's reply.
 * Returns 0 on success. The record buffer is a local, not per-slot state:
 * it exists only for the duration of the call. */
static int queue_sealed(authd_slot_t *slot, session_t *sess, const uint8_t *content, size_t content_len)
{
    uint8_t rec[AUTHD_MAX_RECORD];
    size_t rec_len = 0;
    const session_status_t ss = session_seal(sess, content, content_len, rec, sizeof rec, &rec_len);
    if (ss != SESSION_OK) {
        sodium_memzero(rec, sizeof rec);
        return -1;
    }
    const conn_io_status_t cs = conn_io_queue(&slot->io, rec, rec_len);
    sodium_memzero(rec, sizeof rec);
    return (cs == CONN_IO_OK) ? 0 : -1;
}

/* Seals an ERROR and asks the loop to close once it has gone out. The caller
 * logs: what the journal says differs by where this is used. */
static ev_action_t close_with_error(authd_slot_t *slot, authd_conn_t *c, uint8_t code)
{
    uint8_t content[AUTHMSG_ERROR_CONTENT_LEN];
    size_t n = 0;
    if (authmsg_encode_error(content, sizeof content, &n, code) == AUTHMSG_OK) {
        (void)queue_sealed(slot, &c->sess, content, n);
    }
    c->stage = CONN_STAGE_CLOSING;
    return EV_ACTION_CLOSE;
}

static ev_action_t fail_with_error(authd_slot_t *slot, authd_conn_t *c, uint8_t code, const char *why)
{
    authd_log_slot_detail(AUTHD_LOG_INFO, "record-refused", slot->index, why);
    return close_with_error(slot, c, code);
}

/* --- the pin's time floor (V4-67, F135; see authd_conn.h) ---------------- */

/* Test hooks, both NULL in the daemon: the clock the floor reads (NULL means
 * CLOCK_MONOTONIC), and an observer that sees each resolution's time before
 * and after the wait. The clock is a hook because a real lookup in a slow
 * build can take longer than the floor, and then no real-clock check can see
 * whether the wait is there (V4-67's first campaign: FL2 survived under ASan). */
typedef int (*authd_pin_clock_t)(uint64_t *now_ns);
typedef void (*authd_pin_observer_t)(uint64_t before_ns, uint64_t after_ns, int decoy);
static authd_pin_clock_t g_pin_clock = NULL;
static authd_pin_observer_t g_pin_observer = NULL;
void authd_conn_arm_pin_clock(authd_pin_clock_t fn);
void authd_conn_arm_pin_clock(authd_pin_clock_t fn) { g_pin_clock = fn; }
void authd_conn_arm_pin_observer(authd_pin_observer_t fn);
void authd_conn_arm_pin_observer(authd_pin_observer_t fn) { g_pin_observer = fn; }

/* The floor's clock. On macOS CLOCK_MONOTONIC moves in 1 us steps, so a
 * 10 us floor was quantized to ten ticks (audit F153); CLOCK_UPTIME_RAW is
 * the same monotonic counter at the hardware tick (42 ns on the machine that
 * measured it). It does not advance while the machine sleeps, which no
 * 10 us wait can notice. Linux keeps CLOCK_MONOTONIC (ns steps). */
#if defined(__APPLE__) && defined(CLOCK_UPTIME_RAW)
#define AUTHD_PIN_CLOCK_ID CLOCK_UPTIME_RAW
#else
#define AUTHD_PIN_CLOCK_ID CLOCK_MONOTONIC
#endif

static int mono_ns(uint64_t *out)
{
    struct timespec ts;
    if (clock_gettime(AUTHD_PIN_CLOCK_ID, &ts) != 0) {
        return -1;
    }
    *out = (uint64_t)ts.tv_sec * 1000000000u + (uint64_t)ts.tv_nsec;
    return 0;
}

/* Test hook: the floor's own clock, read once (V4-96). */
int authd_conn_pin_clock_now(uint64_t *now_ns);
int authd_conn_pin_clock_now(uint64_t *now_ns) { return mono_ns(now_ns); }

/* What the last pin lookup answered (F239). The decoy is pinned for every
 * answer but "found", a failed read among them, and that is right on the
 * wire; the caller reads this to SAY that a read failed, which nothing did. */
static store_status_t g_pin_lookup = STORE_OK;

int authd_conn_resolve_pin(authd_app_t *app, const uint8_t *handle, size_t handle_len,
                           uint8_t pk[STORE_PK_BYTES],
                           uint8_t *user_id, size_t user_id_cap, size_t *user_id_len)
{
    const authd_pin_clock_t now = (g_pin_clock != NULL) ? g_pin_clock : mono_ns;
    uint64_t t0 = 0, t = 0;
    const int timed = (now(&t0) == 0);
    int pin;
    g_pin_lookup = store_lookup_active(app->store, handle, handle_len, pk, user_id, user_id_cap, user_id_len, NULL);
    if (g_pin_lookup == STORE_OK) {
        pin = 0;
    } else if (store_get_decoy_pk(app->store, pk) == STORE_OK) {
        *user_id_len = 0;
        pin = 1;
    } else {
        return -1;
    }
    /* The floor. A clock that fails ends the wait rather than spinning on. */
    if (timed && now(&t) == 0) {
        const uint64_t before = t - t0;
        while (t - t0 < AUTHD_PIN_FLOOR_NS && now(&t) == 0) {
            /* wait */
        }
        if (app->pin_floor_ns > (uint64_t)AUTHD_PIN_FLOOR_NS) {
            while (t - t0 < app->pin_floor_ns && now(&t) == 0) {
                /* wait */
            }
        }
        if (g_pin_observer != NULL) {
            g_pin_observer(before, t - t0, pin);
        }
    }
    return pin;
}

/* --- AWAIT_CH ------------------------------------------------------------ */

static ev_action_t on_client_hello(authd_app_t *app, authd_slot_t *slot, authd_conn_t *c,
                                   const uint8_t *payload, size_t len)
{
    /* Peek the claimed identity. This decode is advisory: the library decodes
     * the same bytes again, strictly, inside accept_client_hello(). */
    client_hello_t ch;
    size_t consumed = 0;
    if (decode_client_hello(payload, len, &ch, &consumed) != 0) {
        authd_log_slot(AUTHD_LOG_INFO, "client-hello-malformed", slot->index);
        app->handshakes_failed++;
        return EV_ACTION_CLOSE;   /* no session exists yet: nothing to reply with */
    }

    /* Resolve the pin, under its time floor (F135). Every not-active outcome
     * -- unknown, revoked, superseded, disabled -- gets the decoy. */
    uint8_t pk[STORE_PK_BYTES];
    const int pin = authd_conn_resolve_pin(app, ch.id, ch.id_len, pk,
                                           c->user_id, sizeof c->user_id, &c->user_id_len);
    if (pin < 0) {
        authd_log_slot(AUTHD_LOG_ERROR, "decoy-unavailable", slot->index);
        return EV_ACTION_CLOSE;
    }
    /* F239: "not found" is an answer; anything else that is not "found" is a
     * store that could not be read. The handshake goes on with the decoy, as
     * for any handle that is not active -- the wire must not say which -- and
     * the journal says what happened, which it did not: an enrolled device
     * was refused as client-auth-failed with no store error anywhere. */
    if (g_pin_lookup != STORE_OK && g_pin_lookup != STORE_ERR_NOT_FOUND) {
        authd_log_slot_detail(AUTHD_LOG_ERROR, "store-read-failed", slot->index, store_status_name(g_pin_lookup));
    }
    if (pin == 0) {
        c->decoy = 0;
    } else {
        c->decoy = 1;
        c->user_id_len = 0;
        app->decoy_pins++;
    }
    memcpy(c->handle, ch.id, ch.id_len);
    c->handle_len = ch.id_len;
    /* Identities are logged (they are not secret); the field is escaped and
     * truncated by authd_log_slot_id. The decoy branch is NOT distinguished
     * in the log -- that would reopen the channel this whole flow closes. */
    authd_log_slot_id(AUTHD_LOG_INFO, "client-hello", slot->index, ch.id, ch.id_len);
    sodium_memzero(&ch, sizeof ch);

    /* c->handle / c->handle_len were set above, and MUST stay above this:
     * authd_conn_pin_lookup answers by comparing against them, so a reorder
     * would make every handshake fail with UNKNOWN_IDENTITY and nothing else
     * would say why. */
    memcpy(c->pin_pk, pk, sizeof c->pin_pk);
    c->pin_set = 1;
    sodium_memzero(pk, sizeof pk);

    if (handshake_responder_init_ext(&c->hs, app->server_id, app->server_id_len,
                                     app->server_kp, authd_conn_pin_lookup, c,
                                     app->pending) != HANDSHAKE_OK) {
        authd_log_slot(AUTHD_LOG_ERROR, "responder-init-failed", slot->index);
        return EV_ACTION_CLOSE;
    }
    c->hs_live = 1;

    handshake_status_t hst = handshake_responder_accept_client_hello(&c->hs, payload, len);
    if (hst != HANDSHAKE_OK) {
        /* With the decoy pinned this can no longer be UNKNOWN_IDENTITY. */
        authd_log_slot(AUTHD_LOG_INFO, "client-hello-rejected", slot->index);
        app->handshakes_failed++;
        return EV_ACTION_CLOSE;
    }

    uint8_t sh[AUTHD_FRAME_MAX];
    size_t sh_len = 0;
    hst = handshake_responder_create_server_hello(&c->hs, sh, sizeof sh, &sh_len);
    if (hst != HANDSHAKE_OK) {
        sodium_memzero(sh, sizeof sh);
        /* RESOURCE_EXHAUSTED here is the pending ledger at capacity -- a real
         * operating condition, not a peer error, so it is logged as such. */
        if (hst != HANDSHAKE_ERR_RESOURCE_EXHAUSTED ||
            warn_may_say(&app->log_ledger_seen, &app->log_ledger_ms, app->now_ms)) {
            authd_log_slot_detail(AUTHD_LOG_WARN, "server-hello-failed", slot->index,
                                  (hst == HANDSHAKE_ERR_RESOURCE_EXHAUSTED) ? "ledger-full" : "kex");
        }
        app->handshakes_failed++;
        return EV_ACTION_CLOSE;
    }
    const conn_io_status_t cs = conn_io_queue(&slot->io, sh, sh_len);
    sodium_memzero(sh, sizeof sh);
    if (cs != CONN_IO_OK) {
        return EV_ACTION_CLOSE;
    }
    c->stage = CONN_STAGE_AWAIT_CA;
    return EV_ACTION_CONTINUE;
}

/* --- AWAIT_CA ------------------------------------------------------------ */

/* Is this device's active key older than the configured cadence?
 *
 * The threshold is CONFIG, not a constant: spec 6.2 defines the flag but
 * neither 10.2 nor 17 defines a cadence, so rather than invent a number and
 * bury it in a comment the daemon takes one from the operator, with 0 meaning
 * "never hint". The read happens here, AFTER authentication -- not in
 * store_lookup_active, which runs on an unauthenticated ClientHello on the
 * path whose whole job (7.3, Req 6) is to look identical for a real and a
 * decoy identity. */
static int rotation_due(const authd_app_t *app, const authd_conn_t *c)
{
    if (app->rotation_due_age_s == 0u) {
        return 0;
    }
    int64_t valid_from = 0;
    if (store_active_key_age(app->store, c->handle, c->handle_len, &valid_from) != STORE_OK) {
        return 0;
    }
    return (app->now_unix - valid_from) >= (int64_t)app->rotation_due_age_s;
}

/* Turns the finished handshake into the session. It is its own step, ahead of
 * the store (V4-312, F431): the peer has proved its key by now, and a store
 * that then fails is answered with a sealed ERROR, which needs the session. */
static int begin_session(authd_app_t *app, authd_conn_t *c)
{
    uint8_t hsid[WIRE_HANDSHAKE_ID_LEN];
    if (handshake_get_handshake_id(&c->hs, hsid) != HANDSHAKE_OK) {
        return -1;
    }

    session_limits_t lim;
    session_default_limits(&lim);
    lim.pad_bucket = app->pad_bucket;
    if (session_init_from_handshake(&c->sess, &c->hs, &lim, authd_app_clock, app) != SESSION_OK) {
        sodium_memzero(hsid, sizeof hsid);
        return -1;
    }
    /* session_init consumed (wiped) the handshake context. */
    c->hs_live = 0;
    /* Kept for ROTATE's digest: after this point the handshake context is gone
     * and session_t's copy is private to session.c. */
    memcpy(c->handshake_id, hsid, sizeof c->handshake_id);
    c->hsid_set = 1;
    sodium_memzero(hsid, sizeof hsid);
    return 0;
}

/* Issues the login code as the session's FIRST record. spec-v2 6.4.4 allows
 * the responder's confirmation record to carry content, and spec 6.2 makes it
 * this message -- so confirmation and the login code are one record, not two.
 * The session exists already (begin_session). */
static int issue_login_code(authd_app_t *app, authd_slot_t *slot, authd_conn_t *c)
{
    uint8_t hsid[WIRE_HANDSHAKE_ID_LEN];
    memcpy(hsid, c->handshake_id, sizeof hsid);

    authmsg_login_code_t m;
    memset(&m, 0, sizeof m);
    m.flags = rotation_due(app, c) ? AUTHMSG_FLAG_ROTATION_DUE : 0u;
    randombytes_buf(m.code, sizeof m.code);
    m.code_expires = (uint64_t)(app->now_unix + (int64_t)app->code_ttl_s);

    /* Req 4: the store never sees the code, only its SHA-256. Req 5: it is
     * bound to {user, handle, handshake_id, SHA-256(state)}.
     *
     * The `state` comes from the WebSocket URL (§7.1) and lives in the slot's
     * conn_io, which is where the upgrade parser put it -- so there is no
     * second copy to keep in step and nothing extra to wipe: conn_io_reset
     * already zeroes it when the slot is released. On the raw/tunnel listener
     * there is no URL and the value is the empty string, exactly as V4-8b
     * fixed it; that is now a property of the slot's MODE rather than of the
     * whole daemon. */
    const uint8_t *state = (const uint8_t *)"";
    size_t state_len = 0u;
    if (slot->io.mode == CONN_IO_MODE_WS) {
        state = slot->io.ws.state;
        state_len = slot->io.ws.state_len;
    }

    uint8_t code_hash[STORE_HASH_BYTES];
    uint8_t state_hash[STORE_HASH_BYTES];
    crypto_hash_sha256(code_hash, m.code, sizeof m.code);
    crypto_hash_sha256(state_hash, state, state_len);

    int rc = -1;
    if (store_add_login_code(app->store, code_hash,
                             c->user_id, c->user_id_len,
                             c->handle, c->handle_len,
                             hsid, sizeof hsid,
                             state_hash,
                             app->now_unix, (int64_t)m.code_expires) == STORE_OK) {
        uint8_t content[AUTHMSG_LOGIN_CODE_CONTENT_LEN];
        size_t n = 0;
        if (authmsg_encode_login_code(content, sizeof content, &n, &m) == AUTHMSG_OK &&
            queue_sealed(slot, &c->sess, content, n) == 0) {
            rc = 0;
        }
        sodium_memzero(content, sizeof content);
    }

    sodium_memzero(&m, sizeof m);          /* the code exists nowhere else now */
    sodium_memzero(code_hash, sizeof code_hash);
    sodium_memzero(state_hash, sizeof state_hash);
    sodium_memzero(hsid, sizeof hsid);
    return rc;
}

static ev_action_t on_client_auth(authd_app_t *app, authd_slot_t *slot, authd_conn_t *c,
                                  const uint8_t *payload, size_t len)
{
    const handshake_status_t hst = handshake_responder_verify_client_auth(&c->hs, payload, len);

    if (hst != HANDSHAKE_OK) {
        /* EVERY ClientAuth failure closes the connection (V4-93, F149;
         * spec-v2 §8 item 4). The library still reports a bad signature, a
         * malformed ClientAuth or a handshake-id mismatch as retryable below
         * its N = 3 limit -- that is for transports where a forged message
         * can arrive beside the genuine one -- but this connection is one
         * stream: whoever can inject bytes into it can already reset it, so
         * a second ClientAuth would only buy a bad peer more ML-DSA verifies
         * and more time. Closing wipes the context (the ledger entry and the
         * retained ss_kem) on the slot's way out. A decoy connection always
         * ends here too, which is what keeps it indistinguishable from a
         * wrong signature. */
        authd_log_slot(AUTHD_LOG_INFO, "client-auth-failed", slot->index);
        app->handshakes_failed++;
        return EV_ACTION_CLOSE;
    }

    if (handshake_responder_finish(&c->hs) != HANDSHAKE_OK || !handshake_is_peer_confirmed(&c->hs)) {
        app->handshakes_failed++;
        return EV_ACTION_CLOSE;
    }

    /* Defence in depth: a decoy connection cannot reach here (its secret was
     * discarded, so no valid sig_A exists), but if it ever did, no code. */
    if (c->decoy || c->user_id_len == 0u) {
        authd_log_slot(AUTHD_LOG_ERROR, "authenticated-without-identity", slot->index);
        return EV_ACTION_CLOSE;
    }

    /* The session, before the store is asked anything (V4-312, F431). */
    if (begin_session(app, c) != 0) {
        authd_log_slot(AUTHD_LOG_ERROR, "login-code-failed", slot->index);
        return EV_ACTION_CLOSE;
    }

    /* THE PINNED KEY MUST STILL BE THE ACTIVE ONE (V4-79, F158). The pin is
     * taken at ClientHello, and a ROTATE, a revocation or a disable can land
     * between that and this ClientAuth -- up to handshake_timeout_ms. Without
     * this, a handshake begun under a rotated-away key still got a login
     * code. The store is authoritative (Req 9), so it is asked again, here,
     * for the same handle, its owner and its key. */
    {
        uint8_t cur[STORE_PK_BYTES], owner[STORE_ID_MAX];
        size_t owner_len = 0;
        const store_status_t ls = store_lookup_active(app->store, c->handle, c->handle_len, cur,
                                                      owner, sizeof owner, &owner_len, NULL);
        const int same = (ls == STORE_OK && sodium_memcmp(cur, c->pin_pk, STORE_PK_BYTES) == 0 &&
                          owner_len == c->user_id_len &&
                          sodium_memcmp(owner, c->user_id, owner_len) == 0);
        sodium_memzero(cur, sizeof cur);
        if (ls != STORE_OK && ls != STORE_ERR_NOT_FOUND) {
            /* F239: a read that failed is not a key that changed. F431: and
             * the peer is told so. It proved its key, so ERROR(0x05) discloses
             * nothing; a bare close read to it as that key being refused. */
            authd_log_slot_detail(AUTHD_LOG_ERROR, "store-read-failed", slot->index, store_status_name(ls));
            app->handshakes_failed++;
            return close_with_error(slot, c, AUTHMSG_ERR_INTERNAL);
        }
        if (!same) {
            authd_log_slot(AUTHD_LOG_INFO, "client-auth-key-changed", slot->index);
            app->handshakes_failed++;
            return EV_ACTION_CLOSE;
        }
    }

    /* F911: post-verify per-handle login rate limit. Enforced after ClientAuth
     * verifies and the active key is re-checked, so unauthenticated probes
     * cannot consume a victim handle's budget. Emits sealed ERROR(0x04) without
     * issuing a login code, incrementing logins_issued, or refunding. */
    if (!login_rate_allow(app, c->handle, c->handle_len)) {
        app->logins_rate_limited++;
        app->handshakes_failed++;
        if (warn_may_say(&app->log_login_rl_seen, &app->log_login_rl_ms, app->now_ms)) {
            authd_log_slot_id(AUTHD_LOG_WARN, "login-rate-limited", slot->index, c->handle, c->handle_len);
        }
        return close_with_error(slot, c, AUTHMSG_ERR_RATE_LIMITED);
    }

    if (issue_login_code(app, slot, c) != 0) {
        /* F431: the code could not be stored. The same answer. */
        authd_log_slot(AUTHD_LOG_ERROR, "login-code-failed", slot->index);
        return close_with_error(slot, c, AUTHMSG_ERR_INTERNAL);
    }
    (void)store_touch_last_seen(app->store, c->handle, c->handle_len);

    app->logins_issued++;
    /* F81: an authenticated login is not a probe, so it does not keep the
     * token it paid at admission. Here and nowhere else: after ClientAuth has
     * verified against an ACTIVE key and a code exists -- a decoy cannot get
     * this far (above) -- and once, because a connection carries exactly one
     * handshake. See ratelimit_refund. */
    if (slot->addr_admitted && app->rl != NULL) {
        ratelimit_refund_for(app->rl, conn_io_client_addr(&slot->io),
                             c->handle, c->handle_len, app->now_ms);
    }
    authd_log_slot_id(AUTHD_LOG_INFO, "login-code-issued", slot->index, c->handle, c->handle_len);
    c->code_at_ms = rotate_clock(app);
    c->stage = CONN_STAGE_SERVING;
    slot->established = 1;   /* the idle deadline applies from here (evloop) */
    return EV_ACTION_CONTINUE;
}

/* --- SERVING -------------------------------------------------------------- */

/* --- ROTATE (spec 6.3) ---------------------------------------------------- */

/* Handles one ROTATE, already decrypted into `pt`.
 *
 * ACCEPTANCE ORDER is the spec's (6.3, erratum 102), first failure wins,
 * nothing written until all of it passes: decode, handle, sig_old, sig_new,
 * and only then the store, which makes its own checks inside one
 * transaction. What the PEER learns is one bit: it failed. Every
 * rejection below answers ERROR(0x03 REJECTED) -- handle mismatch, key in use,
 * either signature, the store's refusals -- because a distinct code for "that
 * public key is already enrolled" would hand any authenticated user an oracle
 * for the whole deployment's key set: the cross-device twin of the enumeration
 * 7.3's decoy flow exists to close. The fine-grained reason goes to the
 * operator's journal through `why`, which never reaches the wire.
 *
 * Both signatures are verified BEFORE the store is asked anything about
 * pk_new. With the store first, "that key is in use" was distinguishable by
 * TIMING even with a uniform code (audit F37); in this order the question is
 * reached only with a valid sig_new, which needs pk_new's private half. */
static ev_action_t on_rotate(authd_app_t *app, authd_slot_t *slot, authd_conn_t *c,
                             const uint8_t *pt, size_t pt_len)
{
    const char *why = "rotate-rejected";
    uint8_t code = AUTHMSG_ERR_REJECTED;

    /* One ROTATE per session. The spec does not say so, and without it the
     * holder of the key being rotated AWAY from can keep rotating: sig_old is
     * still valid because the slot still pins that key. Recorded as errata. */
    if (c->rotated) {
        return fail_with_error(slot, c, AUTHMSG_ERR_NOT_PERMITTED, "rotate-already-done");
    }
    if (!c->hsid_set || c->decoy) {
        return fail_with_error(slot, c, AUTHMSG_ERR_NOT_PERMITTED, "rotate-no-session-binding");
    }

    authmsg_rotate_t m;
    const authmsg_status_t ds = authmsg_decode_rotate(pt, pt_len, &m);
    if (ds != AUTHMSG_OK) {
        return fail_with_error(slot, c, AUTHMSG_ERR_MALFORMED, "rotate-malformed");
    }
    /* V4-366 (F794): a ROTATE older than the window is refused, so that "no
     * ROTATE of a session that got no reply can land more than the idle
     * timeout after it", which the client and the runbook tell an operator
     * before a staged key is removed by hand, is true of a busy daemon too.
     * REJECTED, like every refusal below, and nothing is written. Both
     * clients keep .ek.next on any refusal, since a refusal proves nothing
     * either way. A late ROTATE shares 0x03 with a key the daemon will not
     * take, and the client's advice for that one is safe for it too: it
     * waits out the same ten minutes (V4-367, F799). */
    if (app->rotate_window_ms != 0u) {
        /* Unsigned: a clock that reads before the code's time wraps to an
         * age far past any window, and is refused with the rest. */
        const uint64_t age = rotate_clock(app) - c->code_at_ms;
        if (age > (uint64_t)app->rotate_window_ms) {
            return fail_with_error(slot, c, AUTHMSG_ERR_REJECTED, "rotate-late");
        }
    }

    /* The pinned key that authenticated this session IS pk_old: it is what
     * sig_old must verify under, and what the digest binds to. Taking it from
     * the store instead would let a rotation that happened underneath this
     * session be signed by a key that is no longer current. */
    /* Resolved through the SAME callback the handshake used, not a second copy
     * of the rule: a pin the handshake would refuse must not be one ROTATE
     * accepts. */
    const uint8_t *pk_old = authd_conn_pin_lookup(c, c->handle, c->handle_len);
    if (pk_old == NULL) {
        return fail_with_error(slot, c, AUTHMSG_ERR_INTERNAL, "rotate-no-pin");
    }

    ev_action_t act;
    uint8_t digest[crypto_hash_sha256_BYTES];
    authd_fp_t fp_old, fp_new;
    int64_t rotated_at = 0;
    size_t dropped = 0;

    if (m.handle_len != c->handle_len ||
        sodium_memcmp(m.handle, c->handle, c->handle_len) != 0) {
        why = "rotate-wrong-handle";
        goto reject;
    }
    /* sig_old under the OLD label, against the session's pinned key. */
    if (authmsg_rotate_digest(digest, AUTHMSG_LABEL_ROTATE_OLD, c->handshake_id, m.flags,
                              c->handle, c->handle_len, pk_old, m.pk_new) != AUTHMSG_OK) {
        why = "rotate-digest";
        goto reject;
    }
    if (mldsa_verify(digest, sizeof digest, m.sig_old, m.sig_old_len, pk_old) != 0) {
        why = "rotate-sig-old";
        goto reject;
    }
    /* sig_new under the NEW label, against the INCOMING key -- proof the peer
     * holds the private half of what it is asking us to trust. */
    if (authmsg_rotate_digest(digest, AUTHMSG_LABEL_ROTATE_NEW, c->handshake_id, m.flags,
                              c->handle, c->handle_len, pk_old, m.pk_new) != AUTHMSG_OK) {
        why = "rotate-digest";
        goto reject;
    }
    if (mldsa_verify(digest, sizeof digest, m.sig_new, m.sig_new_len, m.pk_new) != 0) {
        why = "rotate-sig-new";
        goto reject;
    }

    /* F644: bound per-handle rotation store growth over the trailing 24 h.
     * Emergency drop-tokens (--key-leaked) rotations get bounded +4 headroom,
     * never an unbounded bypass. */
    if (app->max_rotations_per_day > 0u) {
        const int drop_tokens = (m.flags & AUTHMSG_FLAG_ROTATE_DROP_TOKENS) != 0;
        uint64_t cap = (uint64_t)app->max_rotations_per_day;
        if (drop_tokens) {
            cap += 4u;
        }
        const int64_t since = (app->now_unix > 86400) ? (app->now_unix - 86400) : 0;
        size_t recent = 0u;
        const store_status_t cr = store_count_recent_rotations(app->store, c->handle, c->handle_len,
                                                               since, &recent);
        if (cr != STORE_OK) {
            code = AUTHMSG_ERR_INTERNAL;
            why = "rotate-store-error";
            authd_log_slot_detail(AUTHD_LOG_ERROR, "rotate-store-failed", slot->index, store_status_name(cr));
            goto reject;
        }
        if ((uint64_t)recent >= cap) {
            why = "rotate-limit";
            goto reject;
        }
    }

    /* store_rotate_key re-reads device and user status INSIDE its transaction
     * and rejects a duplicate or unchanged key there, so the daemon does not
     * duplicate either check: a second copy here would be a branch no test
     * could distinguish, and a pre-check would be a race with authd_admin. */
    {
        const int drop = (m.flags & AUTHMSG_FLAG_ROTATE_DROP_TOKENS) != 0;
        /* pk_old is pinned: the store commits only if the handle's active key
         * is still the one this session authenticated with and signed over. */
        const store_status_t rs = store_rotate_key(app->store, c->handle, c->handle_len,
                                                   m.pk_new, pk_old, c->handshake_id,
                                                   sizeof c->handshake_id, drop,
                                                   app->now_unix, &rotated_at, &dropped);
        if (rs != STORE_OK) {
            /* F389: a refusal is one of the three answers the store gives
             * about THIS request -- the handle is gone, the session's key is
             * no longer the active one, the new key is already enrolled.
             * Every other status is the store failing (a damaged key row, a
             * broken audit head, sqlite, the MAC), and only STORE_ERR_DB
             * used to be told apart: a correctly signed ROTATE against a
             * damaged store was answered "rejected" and journalled at INFO
             * as a refusal, with nothing at ERROR. */
            const int declined = (rs == STORE_ERR_NOT_FOUND || rs == STORE_ERR_STATE || rs == STORE_ERR_CONFLICT);
            why = declined ? "rotate-store-refused" : "rotate-store-error";
            if (!declined) {
                code = AUTHMSG_ERR_INTERNAL;
                authd_log_slot_detail(AUTHD_LOG_ERROR, "rotate-store-failed", slot->index, store_status_name(rs));
            }
            goto reject;
        }
    }

    /* Spec 15: every rotation is logged, with the handle and both
     * fingerprints. The handshake_id 15 also asks for has no carrier in
     * authd_log.h -- recorded as errata rather than widened here, because the
     * never-list is a property of that API's shape. */
    authd_fp_of_pk(&fp_old, pk_old);
    authd_log_fp(AUTHD_LOG_INFO, "rotate-fp-old", &fp_old);
    authd_fp_of_pk(&fp_new, m.pk_new);
    authd_log_fp(AUTHD_LOG_INFO, "rotate-fp-new", &fp_new);
    authd_log_slot_id(AUTHD_LOG_INFO, "rotate", slot->index, c->handle, c->handle_len);
    if (dropped > 0u) {
        authd_log_num(AUTHD_LOG_INFO, "rotate-tokens-dropped", "count", (uint64_t)dropped);
    }
    if ((m.flags & AUTHMSG_FLAG_ROTATE_DROP_TOKENS) != 0) {
        /* Concurrent sessions authenticated with the leaked key must not keep
         * serving after ROTATE --key-leaked succeeds; preserve `slot` so its
         * ROTATE_ACK is still sent. */
        (void)authd_app_close_handle_except(app, c->handle, c->handle_len, slot);
    }

    {
        uint8_t ack[AUTHMSG_ROTATE_ACK_CONTENT_LEN(STORE_ID_MAX)];
        size_t n = 0;
        if (authmsg_encode_rotate_ack(ack, sizeof ack, &n, c->handle, c->handle_len, fp_new.b,
                                      (uint64_t)rotated_at) != AUTHMSG_OK ||
            queue_sealed(slot, &c->sess, ack, n) != 0) {
            sodium_memzero(ack, sizeof ack);
            act = fail_with_error(slot, c, AUTHMSG_ERR_INTERNAL, "rotate-ack-failed");
            goto done;
        }
        sodium_memzero(ack, sizeof ack);
    }
    c->rotated = 1;
    app->rotations++;
    act = EV_ACTION_CONTINUE;
    goto done;

reject:
    act = fail_with_error(slot, c, code, why);
done:
    sodium_memzero(digest, sizeof digest);
    sodium_memzero(&m, sizeof m);
    return act;
}

static ev_action_t on_record(authd_app_t *app, authd_slot_t *slot, authd_conn_t *c,
                             const uint8_t *payload, size_t len)
{
    if (len > AUTHD_MAX_RECORD) {
        return fail_with_error(slot, c, AUTHMSG_ERR_MALFORMED, "record-over-cap");
    }
    uint8_t pt[AUTHD_MAX_RECORD];
    size_t pt_len = 0;
    const session_status_t ss = session_open(&c->sess, payload, len, pt, sizeof pt, &pt_len);
    if (ss != SESSION_OK) {
        /* Every session_open failure worth naming is terminal, and the session
         * is already dead -- so there is nothing left to seal an ERROR with. */
        sodium_memzero(pt, sizeof pt);
        authd_log_slot(AUTHD_LOG_INFO, "record-rejected", slot->index);
        c->stage = CONN_STAGE_CLOSING;
        return EV_ACTION_CLOSE;
    }

    /* ONE exit, ONE wipe. The ROTATE handler has eight rejection paths; if each
     * returned directly, each would be a separate place to forget this
     * memzero, and a mutation deleting one of them would be unkillable by any
     * test and invisible to a sanitizer. */
    ev_action_t act;
    uint8_t op = 0;
    const authmsg_status_t as = authmsg_peek_op(pt, pt_len, &op);
    if (as != AUTHMSG_OK) {
        act = fail_with_error(slot, c, AUTHMSG_ERR_MALFORMED, "empty-content");
    } else if (op == AUTHMSG_OP_BYE) {
        if (pt_len != AUTHMSG_BYE_CONTENT_LEN) {
            act = fail_with_error(slot, c, AUTHMSG_ERR_MALFORMED, "bye-bad-length");
        } else {
            authd_log_slot(AUTHD_LOG_INFO, "bye", slot->index);
            c->stage = CONN_STAGE_CLOSING;
            act = EV_ACTION_CLOSE;
        }
    } else if (op == AUTHMSG_OP_ROTATE) {
        act = on_rotate(app, slot, c, pt, pt_len);
    } else {
        act = fail_with_error(slot, c, AUTHMSG_ERR_NOT_PERMITTED, "op-not-permitted");
    }
    sodium_memzero(pt, sizeof pt);
    return act;
}

/* --- dispatch ------------------------------------------------------------- */

ev_action_t authd_conn_on_frame(void *user, authd_slot_t *slot, const uint8_t *payload, size_t len)
{
    authd_app_t *app = (authd_app_t *)user;
    authd_conn_t *c = conn_of(app, slot);
    if (c == NULL || payload == NULL) {
        return EV_ACTION_CLOSE;
    }
    if (slot->user != c || c->stage == CONN_STAGE_FREE) {
        authd_conn_bind(app, slot);   /* first frame on a freshly accepted slot */
    }

    switch (c->stage) {
    case CONN_STAGE_AWAIT_CH: return on_client_hello(app, slot, c, payload, len);
    case CONN_STAGE_AWAIT_CA: return on_client_auth(app, slot, c, payload, len);
    case CONN_STAGE_SERVING:  return on_record(app, slot, c, payload, len);
    default:                  return EV_ACTION_CLOSE;
    }
}

/* --- revocation reaches live sessions, not just rows --------------------- */

static size_t close_matching(authd_app_t *app, const uint8_t *id, size_t id_len, int by_user,
                             const authd_slot_t *except_slot)
{
    if (app == NULL || app->ev == NULL || id == NULL || id_len == 0u) {
        return 0u;
    }
    size_t closed = 0u;
    for (size_t i = 0; i < app->n_conns && i < app->ev->n_slots; i++) {
        if (except_slot != NULL && &app->ev->slots[i] == except_slot) {
            continue;
        }
        authd_conn_t *c = &app->conns[i];
        /* Only a SESSION is closed: a connection whose peer has proved it
         * holds the key (V4-197, F275). `handle` and `user_id` are filled at
         * the ClientHello, which anyone can send, so matching every stage
         * closed a connection that had merely NAMED an enrolled handle the
         * instant that handle was revoked -- while one naming an unknown
         * handle sat until its deadline. That told a peer with no key which
         * handles exist, when each was revoked and which share a user (Req
         * 6). A connection still waiting for its ClientAuth needs no help:
         * the store is asked again there, and a revoked or disabled identity
         * is refused like any other failure (F158). */
        if (c->stage != CONN_STAGE_SERVING) {
            continue;
        }
        const uint8_t *have = by_user ? c->user_id : c->handle;
        const size_t have_len = by_user ? c->user_id_len : c->handle_len;
        if (have_len != id_len || sodium_memcmp(have, id, id_len) != 0) {
            continue;
        }
        evloop_close_slot(app->ev, &app->ev->slots[i]);
        closed++;
    }
    return closed;
}

size_t authd_app_close_handle(authd_app_t *app, const uint8_t *handle, size_t handle_len)
{
    return close_matching(app, handle, handle_len, 0, NULL);
}

size_t authd_app_close_handle_except(authd_app_t *app, const uint8_t *handle, size_t handle_len,
                                     const authd_slot_t *except_slot)
{
    return close_matching(app, handle, handle_len, 0, except_slot);
}

size_t authd_app_close_user(authd_app_t *app, const uint8_t *user_id, size_t user_id_len)
{
    return close_matching(app, user_id, user_id_len, 1, NULL);
}

void authd_app_maybe_sweep(authd_app_t *app)
{
    if (app == NULL || app->store == NULL) {
        return;
    }
    if (app->next_sweep_ms != 0u && app->now_ms < app->next_sweep_ms) {
        return;
    }
    app->next_sweep_ms = app->now_ms + (uint64_t)TOKEN_SWEEP_INTERVAL_MS;
    if (app->rl != NULL) {
        ratelimit_sweep(app->rl, app->now_ms);
    }

    store_sweep_counts_t sc;
    if (store_sweep(app->store, app->now_unix, &sc) != STORE_OK) {
        authd_log_event(AUTHD_LOG_WARN, "sweep-failed");
        return;
    }
    app->swept_tokens += sc.tokens;
    app->swept_codes += sc.login_codes;
    app->swept_tickets += sc.tickets;
    if (sc.tokens != 0u || sc.login_codes != 0u || sc.tickets != 0u) {
        /* spec 15: the sweep counts are logged. */
        authd_log_num(AUTHD_LOG_INFO, "swept", "tokens", (uint64_t)sc.tokens);
        authd_log_num(AUTHD_LOG_INFO, "swept", "codes", (uint64_t)sc.login_codes);
        authd_log_num(AUTHD_LOG_INFO, "swept", "tickets", (uint64_t)sc.tickets);
    }
}
