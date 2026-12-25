/*
 * V4-8b: the daemon's connection state machine -- the first step at which the
 * daemon actually serves a login.
 *
 * The daemon runs IN-PROCESS here (the same evloop + authd_app the binary
 * builds) rather than as a subprocess, so the test controls its clock exactly
 * and can read its counters and slot state directly. The client is the real
 * library initiator over a real loopback socket, so nothing about the
 * handshake is simulated.
 *
 * Two habits carried forward deliberately:
 *  - pump-until-condition, never a fixed iteration count. V4-8a's fixed pumps
 *    are the one timing risk on record (memory: evloop-test-timing-risk);
 *    this file does not repeat them.
 *  - present canaries. Every "X is absent" check is preceded by proof that X
 *    was observable in the first place.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <errno.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/stat.h>

#include <sodium.h>
#include <sqlite3.h>

#include "authd_conn.h"
#include "authd_log.h"
#include "authmsg.h"
#include "conn_io.h"
#include "evloop.h"
#include "journal_scan.h"
#include "key_windows.h"
#include "listener.h"
#include "store.h"
#include "handshake.h"
#include "keystore.h"
#include "session.h"
#include "transcript.h"

static int g_fail = 0;
static int g_checks = 0;
static void check(int ok, const char *what)
{
    g_checks++;
    if (!ok) { printf("FAIL: %s\n", what); g_fail = 1; }
}
#define CHECK(c, what) check((c) ? 1 : 0, (what))

static char g_dir[256];

static const uint8_t SERVER_ID[] = { 'a','u','t','h','d' };
static const uint8_t USER1[]     = { 'u','1' };
static const uint8_t HANDLE1[]   = { 'd','1','a','a' };
static const uint8_t HANDLE_UNK[]= { 'd','1','z','z' };
static const uint8_t KEK[32] = {
    1,2,3,4,5,6,7,8, 9,10,11,12,13,14,15,16, 17,18,19,20,21,22,23,24, 25,26,27,28,29,30,31,32 };

/* ----------------------------------------------------------- the daemon */

typedef struct {
    evloop_t                  ev;
    authd_app_t               app;
    authd_slot_t             *slots;
    authd_conn_t             *conns;
    handshake_pending_store_t pending;
    store_t                  *store;
    mldsa_keypair_t           server_kp;
    int                       lfd;
    uint16_t                  port;
    size_t                    nslots;
} daemon_t;

/* One statement run by a second connection to the store's file (V4-260). */
static int raw_sql(const char *db, const char *sql)
{
    sqlite3 *h = NULL;
    if (sqlite3_open_v2(db, &h, SQLITE_OPEN_READWRITE, NULL) != SQLITE_OK) {
        if (h) { sqlite3_close(h); }
        return -1;
    }
    char *err = NULL;
    const int rc = sqlite3_exec(h, sql, NULL, NULL, &err);
    if (err) { sqlite3_free(err); }
    sqlite3_close(h);
    return rc == SQLITE_OK ? 0 : -1;
}

static int daemon_start(daemon_t *d, size_t nslots, const char *dbname)
{
    memset(d, 0, sizeof *d);
    d->nslots = nslots;
    d->lfd = -1;
    if (mldsa_keypair_generate(&d->server_kp) != 0) { return -1; }

    char db[512];
    snprintf(db, sizeof db, "%s/%s", g_dir, dbname);
    (void)unlink(db);
    if (store_open(db, KEK, &d->store) != STORE_OK) { return -1; }

    d->slots = calloc(nslots, sizeof *d->slots);
    d->conns = calloc(nslots, sizeof *d->conns);
    if (d->slots == NULL || d->conns == NULL) { return -1; }

    d->app.conns = d->conns;
    d->app.n_conns = nslots;
    d->app.store = d->store;
    d->app.server_kp = &d->server_kp;
    d->app.server_id = SERVER_ID;
    d->app.server_id_len = sizeof SERVER_ID;
    d->app.pad_bucket = 256u;
    d->app.code_ttl_s = AUTHD_LOGIN_CODE_TTL_S;
    d->app.now_ms = 1000u;
    d->app.now_unix = 1700000000;

    if (handshake_pending_store_init(&d->pending, nslots < 256u ? nslots : 256u,
                                     10000u, authd_app_clock, &d->app) != PENDING_OK) { return -1; }
    d->app.pending = &d->pending;

    if (evloop_init(&d->ev, d->slots, nslots, 10000u, 60000u,
                    authd_conn_on_frame, authd_conn_on_close, &d->app) != 0) { return -1; }
    d->app.ev = &d->ev;
    if (listener_open_loopback(0, 16, &d->lfd, &d->port) != LISTENER_OK) { return -1; }
    if (evloop_add_listener(&d->ev, d->lfd, (uid_t)-1) != 0) { return -1; }
    return 0;
}

static void daemon_stop(daemon_t *d)
{
    evloop_close_all(&d->ev);
    listener_close(&d->lfd, NULL);
    handshake_pending_store_wipe(&d->pending);
    if (d->store != NULL) { store_close(d->store); }
    mldsa_keypair_free(&d->server_kp);
    free(d->slots);
    free(d->conns);
}

static void daemon_tick(daemon_t *d) { (void)evloop_run_once(&d->ev, 5, d->app.now_ms); }

/* ---------------------------------------------------- framed client I/O */

static void put_be32(uint8_t *p, uint32_t v)
{ p[0]=(uint8_t)(v>>24); p[1]=(uint8_t)(v>>16); p[2]=(uint8_t)(v>>8); p[3]=(uint8_t)v; }
static uint32_t get_be32(const uint8_t *p)
{ return ((uint32_t)p[0]<<24)|((uint32_t)p[1]<<16)|((uint32_t)p[2]<<8)|p[3]; }

static int dial(uint16_t port)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) { return -1; }
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET; a.sin_port = htons(port); a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (connect(fd, (const struct sockaddr *)&a, sizeof a) != 0) { (void)close(fd); return -1; }
    return fd;
}

static int send_frame(int fd, const uint8_t *p, size_t n)
{
    uint8_t hdr[4]; put_be32(hdr, (uint32_t)n);
    if (write(fd, hdr, 4) != 4) { return -1; }
    return (write(fd, p, n) == (ssize_t)n) ? 0 : -1;
}

/* Reads one frame, ticking the daemon until the bytes appear. Bounded by a
 * generous ceiling so a genuine hang still fails rather than spinning. */
static int recv_frame(daemon_t *d, int fd, uint8_t *out, size_t cap, size_t *out_len)
{
    uint8_t hdr[4];
    size_t got = 0;
    for (int i = 0; i < 2000 && got < 4u; i++) {
        daemon_tick(d);
        const ssize_t n = recv(fd, hdr + got, 4u - got, MSG_DONTWAIT);
        if (n > 0) { got += (size_t)n; }
        else if (n == 0) { return -1; }
    }
    if (got != 4u) { return -1; }
    const uint32_t len = get_be32(hdr);
    if (len == 0u || (size_t)len > cap) { return -1; }
    got = 0;
    for (int i = 0; i < 4000 && got < (size_t)len; i++) {
        daemon_tick(d);
        const ssize_t n = recv(fd, out + got, (size_t)len - got, MSG_DONTWAIT);
        if (n > 0) { got += (size_t)n; }
        else if (n == 0) { return -1; }
    }
    if (got != (size_t)len) { return -1; }
    *out_len = got;
    return 0;
}

/* Ticks until `pred` or the ceiling; returns 1 if the predicate held. */
#define PUMP_UNTIL(d, pred) ({ int _ok = 0; for (int _i = 0; _i < 2000; _i++) { \
    if (pred) { _ok = 1; break; } daemon_tick(d); } _ok; })

/* --------------------------------------------------------- the client */

typedef struct {
    int             fd;
    handshake_ctx_t hs;
    session_t       sess;
    keystore_t      pins;
    int             established;
    /* Captured BEFORE session_init consumes the handshake context, because
     * ROTATE's digest binds to it and nothing else can hand it back. */
    uint8_t         hsid[STORE_HSID_BYTES];
    /* The ServerHello's payload length, as received: Req 6 is about what an
     * observer sees, and size is the first thing one sees (V4-15b). */
    size_t          sh_len;
} client_t;

/* Runs the handshake as the real library initiator. `kp` is the device key it
 * signs with -- pass a key the daemon does not know to exercise the decoy and
 * wrong-key paths. Returns 0 if the handshake completed on the client side
 * (which, per spec-v2, is OPTIMISTIC: the server may still reject sig_A). */
static int client_handshake(daemon_t *d, client_t *c, const uint8_t *handle, size_t handle_len,
                            const mldsa_keypair_t *kp)
{
    memset(c, 0, sizeof *c);
    keystore_init(&c->pins);
    if (keystore_add(&c->pins, SERVER_ID, sizeof SERVER_ID, d->server_kp.public_key) != KEYSTORE_OK) {
        return -1;
    }
    c->fd = dial(d->port);
    if (c->fd < 0) { return -1; }
    if (!PUMP_UNTIL(d, evloop_active(&d->ev) >= 1u)) { return -1; }

    if (handshake_initiator_init(&c->hs, handle, handle_len, kp, &c->pins,
                                 SERVER_ID, sizeof SERVER_ID) != HANDSHAKE_OK) { return -1; }

    uint8_t buf[AUTHD_FRAME_MAX];
    size_t n = 0;
    if (handshake_initiator_create_client_hello(&c->hs, buf, sizeof buf, &n) != HANDSHAKE_OK) { return -1; }
    if (send_frame(c->fd, buf, n) != 0) { return -1; }

    size_t sh_len = 0;
    if (recv_frame(d, c->fd, buf, sizeof buf, &sh_len) != 0) { return -1; }
    c->sh_len = sh_len;
    if (handshake_initiator_verify_server_hello(&c->hs, buf, sh_len) != HANDSHAKE_OK) { return -2; }

    if (handshake_initiator_create_client_auth(&c->hs, buf, sizeof buf, &n) != HANDSHAKE_OK) { return -1; }
    if (send_frame(c->fd, buf, n) != 0) { return -1; }
    if (handshake_initiator_finish(&c->hs) != HANDSHAKE_OK) { return -1; }
    if (handshake_get_handshake_id(&c->hs, c->hsid) != HANDSHAKE_OK) { return -1; }

    session_limits_t lim;
    session_default_limits(&lim);
    lim.pad_bucket = 256u;
    if (session_init_from_handshake(&c->sess, &c->hs, &lim, NULL, NULL) != SESSION_OK) { return -1; }
    c->established = 1;
    return 0;
}

static void client_close(client_t *c)
{
    if (c->fd >= 0) { (void)close(c->fd); c->fd = -1; }
    session_wipe(&c->sess);
    handshake_ctx_wipe(&c->hs);
    keystore_wipe(&c->pins);
}

/* --------------------------------------------------------------- tests */

static void enroll(daemon_t *d, const uint8_t *handle, size_t hl, const mldsa_keypair_t *kp)
{
    (void)store_add_user(d->store, USER1, sizeof USER1, STORE_ROLE_USER);
    CHECK(store_enroll_device(d->store, handle, hl, USER1, sizeof USER1,
                              kp->public_key, "site", "test", NULL, 0) == STORE_OK, "fixture: enroll");
}

/* The happy path, and everything the login code must satisfy. */
static void test_login(void)
{
    daemon_t d; client_t c;
    mldsa_keypair_t kp;
    CHECK(daemon_start(&d, 4, "login.sqlite3") == 0, "login: daemon starts");
    CHECK(mldsa_keypair_generate(&kp) == 0, "login: device key");
    enroll(&d, HANDLE1, sizeof HANDLE1, &kp);

    CHECK(client_handshake(&d, &c, HANDLE1, sizeof HANDLE1, &kp) == 0, "login: handshake completes");

    uint8_t rec[AUTHD_MAX_RECORD];
    size_t rec_len = 0;
    CHECK(recv_frame(&d, c.fd, rec, sizeof rec, &rec_len) == 0, "login: first record arrives");
    CHECK(rec_len == 281u, "login: the first record is 281 bytes (spec 6.2 at bucket 256)");

    uint8_t pt[AUTHD_MAX_RECORD];
    size_t pt_len = 0;
    CHECK(session_open(&c.sess, rec, rec_len, pt, sizeof pt, &pt_len) == SESSION_OK,
          "login: the first record authenticates");
    CHECK(pt_len == AUTHMSG_LOGIN_CODE_CONTENT_LEN, "login: content is 43 bytes");
    CHECK(pt_len > 0 && pt[0] == AUTHMSG_OP_LOGIN_CODE, "login: the first record is LOGIN_CODE (0x10)");

    authmsg_login_code_t m;
    CHECK(authmsg_decode_login_code(pt, pt_len, &m) == AUTHMSG_OK, "login: LOGIN_CODE decodes");
    CHECK(m.flags == 0u, "login: rotation_due is clear (V4-9 policy)");
    CHECK(m.code_expires > (uint64_t)d.app.now_unix &&
          m.code_expires - (uint64_t)d.app.now_unix <= 60u,
          "login: the code expires in at most 60 s (Req 5)");
    { int nz = 0; for (size_t i = 0; i < sizeof m.code; i++) { if (m.code[i]) nz = 1; }
      CHECK(nz, "login: the code is not all-zero"); }
    CHECK(d.app.logins_issued == 1u, "login: one login counted");
    CHECK(d.app.decoy_pins == 0u, "login: a known identity did NOT get the decoy");
    /* V4-69: the login completed the handshake, so the slot is established
     * and on the IDLE deadline; before this it kept the handshake deadline. */
    { const authd_slot_t *s = NULL;
      for (size_t i = 0; i < d.nslots; i++) {
          if (d.slots[i].state == SLOT_ACTIVE && d.slots[i].kind == SLOT_KIND_PROTO) { s = &d.slots[i]; }
      }
      CHECK(s != NULL && s->established == 1 && s->deadline_ms == d.app.now_ms + 60000u,
            "login: once the code is issued the slot is established, on the idle deadline (V4-69)"); }

    /* Req 4 + Req 5: the store holds SHA-256(code), bound to this handshake
     * and to SHA-256(state). Consuming proves both halves. */
    uint8_t code_hash[STORE_HASH_BYTES], state_ok[STORE_HASH_BYTES], state_bad[STORE_HASH_BYTES];
    crypto_hash_sha256(code_hash, m.code, sizeof m.code);
    crypto_hash_sha256(state_ok, (const uint8_t *)"", 0u);
    crypto_hash_sha256(state_bad, (const uint8_t *)"other", 5u);

    uint8_t uid[STORE_ID_MAX], hnd[STORE_ID_MAX];
    size_t uidl = 0, hndl = 0;
    CHECK(store_consume_login_code(d.store, code_hash, state_bad, d.app.now_unix,
                                   uid, sizeof uid, &uidl, hnd, sizeof hnd, &hndl) == STORE_ERR_CONFLICT,
          "login: the code is REFUSED against a different state (login-CSRF binding)");
    CHECK(store_consume_login_code(d.store, code_hash, state_ok, d.app.now_unix,
                                   uid, sizeof uid, &uidl, hnd, sizeof hnd, &hndl) == STORE_OK &&
          uidl == sizeof USER1 && memcmp(uid, USER1, uidl) == 0 &&
          hndl == sizeof HANDLE1 && memcmp(hnd, HANDLE1, hndl) == 0,
          "login: the code is bound to the right user and handle");
    CHECK(store_consume_login_code(d.store, code_hash, state_ok, d.app.now_unix,
                                   NULL, 0, NULL, NULL, 0, NULL) == STORE_ERR_NOT_FOUND,
          "login: the code is single-use (Req 5)");

    /* BYE closes cleanly. */
    uint8_t bye[AUTHMSG_BYE_CONTENT_LEN]; size_t bl = 0;
    CHECK(authmsg_encode_bye(bye, sizeof bye, &bl) == AUTHMSG_OK, "login: encode BYE");
    size_t out_len = 0;
    CHECK(session_seal(&c.sess, bye, bl, rec, sizeof rec, &out_len) == SESSION_OK, "login: seal BYE");
    CHECK(send_frame(c.fd, rec, out_len) == 0, "login: send BYE");
    CHECK(PUMP_UNTIL(&d, evloop_active(&d.ev) == 0u), "login: the daemon closes the connection on BYE");

    sodium_memzero(&m, sizeof m);
    client_close(&c);
    mldsa_keypair_free(&kp);
    daemon_stop(&d);
}

/* Req 6: unknown / revoked identities are indistinguishable from a known
 * identity whose signature is wrong. */
static void test_uniform_responder(void)
{
    daemon_t d;
    mldsa_keypair_t good, other;
    CHECK(daemon_start(&d, 4, "decoy.sqlite3") == 0, "decoy: daemon starts");
    CHECK(mldsa_keypair_generate(&good) == 0 && mldsa_keypair_generate(&other) == 0, "decoy: keys");
    enroll(&d, HANDLE1, sizeof HANDLE1, &good);

    /* Every case's ServerHello is measured against what the wire format fixes:
     * SH_unsigned for this server id, sig_len, and a 3309-byte ML-DSA-65
     * signature. Until V4-15b the two lengths compared below were constants
     * set to 1 (CLAIMS D6). */
    const size_t want_sh = transcript_server_hello_unsigned_len((uint8_t)sizeof SERVER_ID) + 2u +
                           MLDSA_SIGNATURE_MAX_BYTES;
    size_t sh_known = 0, sh_unknown = 0;
    int rc_known = 0, rc_unknown = 0;

    /* (a) a KNOWN handle signing with the WRONG key */
    {
        client_t c;
        rc_known = client_handshake(&d, &c, HANDLE1, sizeof HANDLE1, &other);
        sh_known = c.sh_len;
        uint8_t rec[AUTHD_MAX_RECORD]; size_t n = 0;
        CHECK(recv_frame(&d, c.fd, rec, sizeof rec, &n) != 0,
              "decoy: a wrong-key client receives NO record");
        client_close(&c);
        CHECK(PUMP_UNTIL(&d, evloop_active(&d.ev) == 0u), "decoy: wrong-key connection closed");
    }
    /* (b) an UNKNOWN handle */
    {
        client_t c;
        rc_unknown = client_handshake(&d, &c, HANDLE_UNK, sizeof HANDLE_UNK, &other);
        sh_unknown = c.sh_len;
        uint8_t rec[AUTHD_MAX_RECORD]; size_t n = 0;
        CHECK(recv_frame(&d, c.fd, rec, sizeof rec, &n) != 0,
              "decoy: an unknown-handle client receives NO record");
        client_close(&c);
        CHECK(PUMP_UNTIL(&d, evloop_active(&d.ev) == 0u), "decoy: unknown-handle connection closed");
    }

    CHECK(rc_known == rc_unknown && sh_known == sh_unknown,
          "decoy: known-wrong-key and unknown-handle reach the SAME client-side outcome");
    CHECK(d.app.decoy_pins == 1u, "decoy: exactly the unknown handle got the decoy pin");
    CHECK(d.app.logins_issued == 0u, "decoy: neither connection was issued a login code");

    /* Present canary: the decoy path really did produce a full, verifiable
     * ServerHello -- otherwise "indistinguishable" would be trivially true
     * because neither side got anything. */
    CHECK(rc_unknown == 0, "decoy: the unknown handle still got a VERIFIABLE ServerHello (canary)");

    /* Req 6's other not-active cases (V4-15b). A DISABLED user's device is
     * served the decoy, as an unknown handle is. A SUPERSEDED key is not: its
     * handle is active under the new key, which is what gets pinned, so the
     * old key's signature fails exactly as (a)'s does -- the same sequence,
     * by the other route. A REVOKED device gets the decoy (test_revoked).
     * Last, the known-good case, whose length every other must equal. */
    size_t sh_disabled = 0, sh_superseded = 0, sh_revoked = 0, sh_good = 0;
    {
        static const uint8_t U2[] = { 'u','2' }, H2[] = { 'd','2','b','b' }, H3[] = { 'd','3','c','c' },
                             H4[] = { 'd','4','d','d' };
        mldsa_keypair_t k2, k3, k3n, k4;
        CHECK(mldsa_keypair_generate(&k2) == 0 && mldsa_keypair_generate(&k3) == 0 &&
                  mldsa_keypair_generate(&k3n) == 0 && mldsa_keypair_generate(&k4) == 0,
              "decoy: keys for the other cases");
        int64_t at = 0;
        CHECK(store_add_user(d.store, U2, sizeof U2, STORE_ROLE_USER) == STORE_OK &&
                  store_enroll_device(d.store, H2, sizeof H2, U2, sizeof U2, k2.public_key,
                                      "site", "test", NULL, 0) == STORE_OK &&
                  store_disable_user(d.store, U2, sizeof U2, "test", NULL, 0) == STORE_OK,
              "decoy: fixture -- a disabled user's device");
        enroll(&d, H3, sizeof H3, &k3);
        CHECK(store_rotate_key(d.store, H3, sizeof H3, k3n.public_key, k3.public_key, NULL, 0, 0,
                               d.app.now_unix, &at, NULL) == STORE_OK,
              "decoy: fixture -- a key superseded by a rotation");
        enroll(&d, H4, sizeof H4, &k4);
        CHECK(store_revoke_device(d.store, H4, sizeof H4, "test", NULL, 0) == STORE_OK,
              "decoy: fixture -- a revoked device");

        const uint64_t pins0 = d.app.decoy_pins;
        client_t c;
        uint8_t rec[AUTHD_MAX_RECORD]; size_t n = 0;
        (void)client_handshake(&d, &c, H2, sizeof H2, &k2);
        sh_disabled = c.sh_len;
        CHECK(recv_frame(&d, c.fd, rec, sizeof rec, &n) != 0, "decoy: a disabled user's device gets no login code");
        client_close(&c);
        (void)PUMP_UNTIL(&d, evloop_active(&d.ev) == 0u);
        CHECK(d.app.decoy_pins == pins0 + 1u, "decoy: a DISABLED user's device is served the decoy (Req 6)");

        (void)client_handshake(&d, &c, H3, sizeof H3, &k3);
        sh_superseded = c.sh_len;
        CHECK(recv_frame(&d, c.fd, rec, sizeof rec, &n) != 0, "decoy: a superseded key gets no login code");
        client_close(&c);
        (void)PUMP_UNTIL(&d, evloop_active(&d.ev) == 0u);
        CHECK(d.app.decoy_pins == pins0 + 1u,
              "decoy: a SUPERSEDED key is refused on the known-handle path -- the new key is pinned, not the decoy");

        (void)client_handshake(&d, &c, H4, sizeof H4, &k4);
        sh_revoked = c.sh_len;
        client_close(&c);
        (void)PUMP_UNTIL(&d, evloop_active(&d.ev) == 0u);

        CHECK(client_handshake(&d, &c, HANDLE1, sizeof HANDLE1, &good) == 0, "decoy: the known-good login (canary)");
        sh_good = c.sh_len;
        client_close(&c);
        (void)PUMP_UNTIL(&d, evloop_active(&d.ev) == 0u);
        mldsa_keypair_free(&k2); mldsa_keypair_free(&k3); mldsa_keypair_free(&k3n); mldsa_keypair_free(&k4);
    }
    CHECK(sh_good == want_sh && sh_known == want_sh && sh_unknown == want_sh && sh_disabled == want_sh &&
              sh_superseded == want_sh && sh_revoked == want_sh,
          "decoy: good, wrong-key, unknown, disabled, superseded and revoked all get a ServerHello of the "
          "same length (Req 6)");

    mldsa_keypair_free(&good); mldsa_keypair_free(&other);
    daemon_stop(&d);
}

/* Req 9's "next handshake" half: a revoked device fails exactly like unknown. */
/* V4-93 (F149, spec-v2 §8 item 4): the FIRST failed ClientAuth closes the
 * connection. Until V4-93 the daemon kept it open after a bad signature, a
 * malformed ClientAuth or a handshake-id mismatch, for up to N = 3 verifies;
 * the client below never closes its own end before the checks, so only the
 * daemon can have ended it. */
static void test_client_auth_failure_closes(void)
{
    daemon_t d;
    mldsa_keypair_t good, other;
    CHECK(daemon_start(&d, 4, "cafail.sqlite3") == 0, "ca-close: daemon starts");
    CHECK(mldsa_keypair_generate(&good) == 0 && mldsa_keypair_generate(&other) == 0, "ca-close: keys");
    enroll(&d, HANDLE1, sizeof HANDLE1, &good);
    const uint64_t failed0 = d.app.handshakes_failed;

    client_t c;
    CHECK(client_handshake(&d, &c, HANDLE1, sizeof HANDLE1, &other) == 0,
          "ca-close: a wrong-key ClientAuth is sent (the client side completes optimistically)");
    CHECK(PUMP_UNTIL(&d, evloop_active(&d.ev) == 0u),
          "ca-close: the daemon closes the connection on the FIRST failed ClientAuth, client still open");
    CHECK(d.app.handshakes_failed == failed0 + 1u,
          "ca-close: ...and counts one failed handshake");
    uint8_t b[8];
    ssize_t r = -1;
    for (int i = 0; i < 2000; i++) {
        r = recv(c.fd, b, sizeof b, MSG_DONTWAIT);
        if (r >= 0 || (errno != EAGAIN && errno != EWOULDBLOCK)) { break; }
        daemon_tick(&d);
    }
    CHECK(r == 0, "ca-close: the client reads end-of-stream, no record and no alert");
    client_close(&c);

    /* Canary: the right key still logs in, so the close is about the
     * failure, not about every ClientAuth. */
    CHECK(client_handshake(&d, &c, HANDLE1, sizeof HANDLE1, &good) == 0, "ca-close: the right key's handshake");
    uint8_t rec[AUTHD_MAX_RECORD]; size_t n = 0;
    CHECK(recv_frame(&d, c.fd, rec, sizeof rec, &n) == 0, "ca-close: ...gets its record (canary)");
    client_close(&c);
    mldsa_keypair_free(&good);
    mldsa_keypair_free(&other);
    daemon_stop(&d);
}

static void test_revoked(void)
{
    daemon_t d; client_t c;
    mldsa_keypair_t kp;
    CHECK(daemon_start(&d, 4, "revoked.sqlite3") == 0, "revoked: daemon starts");
    CHECK(mldsa_keypair_generate(&kp) == 0, "revoked: key");
    enroll(&d, HANDLE1, sizeof HANDLE1, &kp);

    CHECK(client_handshake(&d, &c, HANDLE1, sizeof HANDLE1, &kp) == 0, "revoked: first login works");
    uint8_t rec[AUTHD_MAX_RECORD]; size_t n = 0;
    CHECK(recv_frame(&d, c.fd, rec, sizeof rec, &n) == 0, "revoked: code issued before revocation (canary)");
    client_close(&c);
    (void)PUMP_UNTIL(&d, evloop_active(&d.ev) == 0u);

    CHECK(store_revoke_device(d.store, HANDLE1, sizeof HANDLE1, "test", NULL, 0) == STORE_OK,
          "revoked: revoke the device");

    const uint64_t decoys_before = d.app.decoy_pins;
    client_t c2;
    (void)client_handshake(&d, &c2, HANDLE1, sizeof HANDLE1, &kp);
    CHECK(recv_frame(&d, c2.fd, rec, sizeof rec, &n) != 0,
          "revoked: after revocation the SAME key gets no login code");
    CHECK(d.app.decoy_pins == decoys_before + 1u,
          "revoked: a revoked device is served the decoy, exactly like an unknown one");
    CHECK(d.app.logins_issued == 1u, "revoked: still only the pre-revocation login");
    client_close(&c2);
    mldsa_keypair_free(&kp);
    daemon_stop(&d);
}

/* --- the pin's time floor (V4-67, audit F135, spec 7.3 erratum 53) ------ */

/* The floor spec 7.3 states. The tree's constant is checked against it, so a
 * floor quietly lowered fails here, not only in the spec gate. */
#define SPEC_PIN_FLOOR_NS 10000u
/* A pin lookup prepares and runs a three-table query, several microseconds on
 * every machine this suite has run on. A resolution whose time before the
 * wait is under this did not start the floor's clock before the lookup. */
#define LOOKUP_AT_LEAST_NS 500u

typedef int (*authd_pin_clock_t)(uint64_t *now_ns);
typedef void (*authd_pin_observer_t)(uint64_t before_ns, uint64_t after_ns, int decoy);
void authd_conn_arm_pin_clock(authd_pin_clock_t fn);
void authd_conn_arm_pin_observer(authd_pin_observer_t fn);

static struct { int calls, decoys; uint64_t min_before_ns, min_after_ns, last_before_ns, last_after_ns; } g_pins;
static void pin_observer(uint64_t before_ns, uint64_t after_ns, int decoy)
{
    g_pins.calls++;
    g_pins.decoys += (decoy != 0);
    if (before_ns < g_pins.min_before_ns) { g_pins.min_before_ns = before_ns; }
    if (after_ns < g_pins.min_after_ns) { g_pins.min_after_ns = after_ns; }
    g_pins.last_before_ns = before_ns;
    g_pins.last_after_ns = after_ns;
}

/* A clock that reads 1 us later each time it is read. */
static uint64_t g_step_ns;
static int stepped_clock(uint64_t *now_ns)
{
    *now_ns = g_step_ns;
    g_step_ns += 1000u;
    return 0;
}

static uint64_t mono_now_ns(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) { return 0u; }
    return (uint64_t)ts.tv_sec * 1000000000u + (uint64_t)ts.tv_nsec;
}

/* V4-96 (audit F153): the floor's clock ticks finer than 1 us. On macOS
 * CLOCK_MONOTONIC moved in 1 us steps, which quantized the 10 us floor; the
 * smallest step seen between two reads that differ must be under that. */
int authd_conn_pin_clock_now(uint64_t *now_ns);
static void test_pin_clock_resolution(void)
{
    uint64_t min_step = UINT64_MAX;
    int ok = 1;
    for (int i = 0; i < 20000 && ok; i++) {
        uint64_t a = 0, b = 0;
        ok = (authd_conn_pin_clock_now(&a) == 0);
        for (int j = 0; j < 100000 && ok; j++) {
            ok = (authd_conn_pin_clock_now(&b) == 0);
            if (b != a) { break; }
        }
        if (ok && b > a && b - a < min_step) { min_step = b - a; }
    }
    CHECK(ok, "floor-clock: the floor's clock reads");
    CHECK(min_step < 1000u, "floor-clock: its smallest step is under 1 us, so the 10 us floor is not quantized (F153)");
    if (min_step >= 1000u) { printf("  floor-clock: smallest step %llu ns\n", (unsigned long long)min_step); }
}

static void test_pin_floor(void)
{
    static const uint8_t HANDLE_REV[] = { 'd','1','r','r' };
    daemon_t d;
    mldsa_keypair_t good, other, rev;
    CHECK(daemon_start(&d, 4, "floor.sqlite3") == 0, "floor: daemon starts");
    CHECK(mldsa_keypair_generate(&good) == 0 && mldsa_keypair_generate(&other) == 0 &&
          mldsa_keypair_generate(&rev) == 0, "floor: keys");
    enroll(&d, HANDLE1, sizeof HANDLE1, &good);
    enroll(&d, HANDLE_REV, sizeof HANDLE_REV, &rev);
    CHECK(store_revoke_device(d.store, HANDLE_REV, sizeof HANDLE_REV, "test", NULL, 0) == STORE_OK,
          "floor: the second device is revoked");
    CHECK(AUTHD_PIN_FLOOR_NS == SPEC_PIN_FLOOR_NS, "floor: the tree's floor is spec 7.3's 10 us");

    /* (1) Through the daemon: three ClientHellos for the enrolled handle and
     * three for an unknown one, each resolving its pin through the floor. */
    memset(&g_pins, 0, sizeof g_pins);
    g_pins.min_before_ns = UINT64_MAX;
    g_pins.min_after_ns = UINT64_MAX;
    authd_conn_arm_pin_observer(pin_observer);
    for (int i = 0; i < 3; i++) {
        client_t c;
        (void)client_handshake(&d, &c, HANDLE1, sizeof HANDLE1, &good);
        client_close(&c);
        (void)PUMP_UNTIL(&d, evloop_active(&d.ev) == 0u);
        (void)client_handshake(&d, &c, HANDLE_UNK, sizeof HANDLE_UNK, &other);
        client_close(&c);
        (void)PUMP_UNTIL(&d, evloop_active(&d.ev) == 0u);
    }
    authd_conn_arm_pin_observer(NULL);
    CHECK(g_pins.calls == 6 && g_pins.decoys == 3,
          "floor: all 6 ClientHellos, 3 enrolled and 3 unknown, resolved their pin through the floor");
    CHECK(g_pins.calls > 0 && g_pins.min_after_ns >= SPEC_PIN_FLOOR_NS,
          "floor: no resolution, real or decoy, returned before 10 us");
    CHECK(g_pins.calls > 0 && g_pins.min_before_ns >= LOOKUP_AT_LEAST_NS,
          "floor: the floor's clock started before the lookup, not after it");

    /* (2) Called directly and timed from outside: each kind of handle pins
     * what it must and takes at least the floor. */
    static const struct { const uint8_t *h; size_t hl; int want; const char *what; } cases[] = {
        { HANDLE1, sizeof HANDLE1, 0,
          "floor: an enrolled handle pins its own key and user, and takes at least 10 us" },
        { HANDLE_UNK, sizeof HANDLE_UNK, 1,
          "floor: an unknown handle pins the decoy key and no user, and takes at least 10 us" },
        { HANDLE_REV, sizeof HANDLE_REV, 1,
          "floor: a revoked handle pins the decoy key and no user, and takes at least 10 us" },
    };
    uint8_t decoy[STORE_PK_BYTES];
    CHECK(store_get_decoy_pk(d.store, decoy) == STORE_OK, "floor: the store's decoy key reads");
    for (size_t k = 0; k < sizeof cases / sizeof cases[0]; k++) {
        uint8_t pk[STORE_PK_BYTES], uid[STORE_ID_MAX];
        size_t uid_len = 99u;
        const uint64_t t0 = mono_now_ns();
        const int pin = authd_conn_resolve_pin(&d.app, cases[k].h, cases[k].hl, pk, uid, sizeof uid, &uid_len);
        const uint64_t t1 = mono_now_ns();
        const int pinned_right = (cases[k].want == 0)
            ? (memcmp(pk, good.public_key, STORE_PK_BYTES) == 0 &&
               uid_len == sizeof USER1 && memcmp(uid, USER1, sizeof USER1) == 0)
            : (memcmp(pk, decoy, STORE_PK_BYTES) == 0 && uid_len == 0u);
        CHECK(pin == cases[k].want && pinned_right && t0 != 0u && t1 - t0 >= SPEC_PIN_FLOOR_NS, cases[k].what);
    }

    /* (3) Under a stepped clock the wait shows whatever the build's speed: a
     * resolution reads the clock before the lookup (0) and after it (1 us),
     * then must go on reading it until exactly the floor. In a Debug ASan
     * build a real lookup takes 14-15 us, longer than the floor once was, and
     * then no real-clock check could see whether the wait was there. */
    authd_conn_arm_pin_clock(stepped_clock);
    authd_conn_arm_pin_observer(pin_observer);
    static const struct { const uint8_t *h; size_t hl; const char *what; } stepped[] = {
        { HANDLE1, sizeof HANDLE1, "floor: under a stepped clock, an enrolled handle's resolution waits to exactly 10 us" },
        { HANDLE_UNK, sizeof HANDLE_UNK, "floor: under a stepped clock, an unknown handle's resolution waits to exactly 10 us" },
    };
    for (size_t k = 0; k < sizeof stepped / sizeof stepped[0]; k++) {
        uint8_t pk[STORE_PK_BYTES], uid[STORE_ID_MAX];
        size_t uid_len = 0;
        memset(&g_pins, 0, sizeof g_pins);
        g_step_ns = 0;
        (void)authd_conn_resolve_pin(&d.app, stepped[k].h, stepped[k].hl, pk, uid, sizeof uid, &uid_len);
        CHECK(g_pins.calls == 1 && g_pins.last_before_ns == 1000u && g_pins.last_after_ns == SPEC_PIN_FLOOR_NS,
              stepped[k].what);
    }
    /* (3b) V4-396 (F288): extended pin_floor_ns (> 10 us) waits to that value. */
    d.app.pin_floor_ns = 50000u;
    for (size_t k = 0; k < sizeof stepped / sizeof stepped[0]; k++) {
        uint8_t pk[STORE_PK_BYTES], uid[STORE_ID_MAX];
        size_t uid_len = 0;
        memset(&g_pins, 0, sizeof g_pins);
        g_step_ns = 0;
        (void)authd_conn_resolve_pin(&d.app, stepped[k].h, stepped[k].hl, pk, uid, sizeof uid, &uid_len);
        CHECK(g_pins.calls == 1 && g_pins.last_before_ns == 1000u && g_pins.last_after_ns == 50000u,
              "floor: extended pin_floor_ns waits to 50 us on injected clock (F288)");
    }
    d.app.pin_floor_ns = 0u;
    authd_conn_arm_pin_observer(NULL);
    authd_conn_arm_pin_clock(NULL);

    mldsa_keypair_free(&good);
    mldsa_keypair_free(&other);
    mldsa_keypair_free(&rev);
    daemon_stop(&d);
}

/* After LOGIN_CODE only BYE is permitted; ROTATE is V4-9's and is refused. */
static void test_not_permitted(void)
{
    daemon_t d; client_t c;
    mldsa_keypair_t kp;
    CHECK(daemon_start(&d, 4, "notperm.sqlite3") == 0, "notperm: daemon starts");
    CHECK(mldsa_keypair_generate(&kp) == 0, "notperm: key");
    enroll(&d, HANDLE1, sizeof HANDLE1, &kp);
    CHECK(client_handshake(&d, &c, HANDLE1, sizeof HANDLE1, &kp) == 0, "notperm: handshake");

    uint8_t rec[AUTHD_MAX_RECORD]; size_t n = 0;
    CHECK(recv_frame(&d, c.fd, rec, sizeof rec, &n) == 0, "notperm: login code received");
    uint8_t pt[AUTHD_MAX_RECORD]; size_t pl = 0;
    CHECK(session_open(&c.sess, rec, n, pt, sizeof pt, &pl) == SESSION_OK, "notperm: open it");

    /* LOGIN_CODE is daemon->client ONLY, so a client sending one is a state
     * error, not a malformed message. This used to be ROTATE; V4-9c serves
     * ROTATE, so the check moved to an op that is still genuinely not
     * permitted -- the property being guarded is unchanged. */
    uint8_t notp[AUTHMSG_LOGIN_CODE_CONTENT_LEN];
    memset(notp, 0, sizeof notp);
    notp[0] = AUTHMSG_OP_LOGIN_CODE; notp[1] = 0x01u;
    size_t out_len = 0;
    CHECK(session_seal(&c.sess, notp, sizeof notp, rec, sizeof rec, &out_len) == SESSION_OK,
          "notperm: seal a client-sent LOGIN_CODE");
    CHECK(send_frame(c.fd, rec, out_len) == 0, "notperm: send it");

    size_t er = 0;
    CHECK(recv_frame(&d, c.fd, rec, sizeof rec, &er) == 0, "notperm: the daemon replies");
    CHECK(session_open(&c.sess, rec, er, pt, sizeof pt, &pl) == SESSION_OK, "notperm: the reply authenticates");
    uint8_t code = 0;
    CHECK(authmsg_decode_error(pt, pl, &code) == AUTHMSG_OK && code == AUTHMSG_ERR_NOT_PERMITTED,
          "notperm: a daemon-only op from the client is refused with ERROR(0x02), not served");
    CHECK(PUMP_UNTIL(&d, evloop_active(&d.ev) == 0u), "notperm: the connection is closed after ERROR");

    client_close(&c);
    mldsa_keypair_free(&kp);
    daemon_stop(&d);
}

/* Secrets do not outlive the connection. */
/*
 * The pin resolver, tested DIRECTLY. Through the wire its identity comparison
 * can never fail -- the pin is taken for the id in the same ClientHello the
 * library then decodes -- so the only way to show the comparison exists at all
 * is to call it. Mutation P8 removes it and dies here and nowhere else.
 */
static void test_pin_lookup(void)
{
    authd_conn_t c;
    memset(&c, 0, sizeof c);
    uint8_t pk[STORE_PK_BYTES];
    memset(pk, 0xC3, sizeof pk);
    memcpy(c.handle, HANDLE1, sizeof HANDLE1);
    c.handle_len = sizeof HANDLE1;
    memcpy(c.pin_pk, pk, sizeof c.pin_pk);
    c.pin_set = 1;

    CHECK(authd_conn_pin_lookup(&c, HANDLE1, sizeof HANDLE1) == c.pin_pk,
          "conn: the pin lookup answers for THIS connection's handle (canary)");

    uint8_t other[sizeof HANDLE1];
    memcpy(other, HANDLE1, sizeof HANDLE1);
    other[0] = (uint8_t)(other[0] ^ 0x01u);
    CHECK(authd_conn_pin_lookup(&c, other, sizeof other) == NULL,
          "conn: the pin lookup refuses an id that is not this connection's handle");
    CHECK(authd_conn_pin_lookup(&c, HANDLE1, sizeof HANDLE1 - 1u) == NULL,
          "conn: the pin lookup refuses a PREFIX of its handle");
    CHECK(authd_conn_pin_lookup(&c, HANDLE1, 0) == NULL,
          "conn: the pin lookup refuses a zero-length id");
    CHECK(authd_conn_pin_lookup(&c, NULL, sizeof HANDLE1) == NULL,
          "conn: the pin lookup refuses a NULL id");
    CHECK(authd_conn_pin_lookup(NULL, HANDLE1, sizeof HANDLE1) == NULL,
          "conn: the pin lookup refuses a NULL connection");

    c.pin_set = 0;
    CHECK(authd_conn_pin_lookup(&c, HANDLE1, sizeof HANDLE1) == NULL,
          "conn: the pin lookup answers nothing before a pin is set");
    sodium_memzero(&c, sizeof c);
}

static void test_wipe_on_close(void)
{
    daemon_t d; client_t c;
    mldsa_keypair_t kp;
    CHECK(daemon_start(&d, 2, "wipe.sqlite3") == 0, "wipe: daemon starts");
    CHECK(mldsa_keypair_generate(&kp) == 0, "wipe: key");
    enroll(&d, HANDLE1, sizeof HANDLE1, &kp);
    CHECK(client_handshake(&d, &c, HANDLE1, sizeof HANDLE1, &kp) == 0, "wipe: handshake");
    uint8_t rec[AUTHD_MAX_RECORD]; size_t n = 0;
    CHECK(recv_frame(&d, c.fd, rec, sizeof rec, &n) == 0, "wipe: login code received");

    /* present canary: the connection really is holding live state */
    int live = 0;
    for (size_t i = 0; i < d.nslots; i++) {
        if (d.conns[i].stage == CONN_STAGE_SERVING &&
            session_get_state(&d.conns[i].sess) == SESSION_STATE_ACTIVE &&
            d.conns[i].handle_len == sizeof HANDLE1) { live = 1; }
    }
    CHECK(live, "wipe: a serving connection holds an ACTIVE session and its handle (canary)");

    /* V4-12: the pin is a slot field now, not a keystore. Its own canary --
     * the key really IS there while the connection lives -- so the residue
     * check below cannot pass by the pin never having been stored. */
    {
        int pinned = 0;
        for (size_t i = 0; i < d.nslots; i++) {
            if (d.conns[i].pin_set &&
                memcmp(d.conns[i].pin_pk, kp.public_key, sizeof d.conns[i].pin_pk) == 0) {
                pinned = 1;
            }
        }
        CHECK(pinned, "wipe: the live connection holds the device's pinned key (canary)");
    }

    client_close(&c);
    (void)PUMP_UNTIL(&d, evloop_active(&d.ev) == 0u);
    evloop_close_all(&d.ev);

    int residue = 0;
    for (size_t i = 0; i < d.nslots; i++) {
        if (d.conns[i].stage != CONN_STAGE_FREE) { residue = 1; }
        if (d.conns[i].handle_len != 0u || d.conns[i].user_id_len != 0u) { residue = 1; }
        if (session_get_state(&d.conns[i].sess) != SESSION_STATE_EMPTY) { residue = 1; }
        if (memmem(d.conns[i].handle, sizeof d.conns[i].handle, HANDLE1, sizeof HANDLE1) != NULL) { residue = 1; }
    }
    CHECK(!residue, "wipe: closing a connection clears its session, handle and identity");

    int pin_residue = 0;
    for (size_t i = 0; i < d.nslots; i++) {
        if (d.conns[i].pin_set) { pin_residue = 1; }
        if (memmem(d.conns[i].pin_pk, sizeof d.conns[i].pin_pk,
                   kp.public_key, sizeof kp.public_key) != NULL) { pin_residue = 1; }
    }
    CHECK(!pin_residue, "wipe: the slot's pinned key is zero after close");

    mldsa_keypair_free(&kp);
    daemon_stop(&d);
}

/* The wipe above runs on a SUCCESSFUL connection -- where
 * session_init_from_handshake has already consumed the handshake context, so
 * conn_reset's handshake_ctx_wipe is a no-op and cannot be distinguished.
 * The path where it matters is a connection abandoned MID-HANDSHAKE: the
 * context is still live, and wiping it is what CANCELS its pending-ledger
 * entry (handshake_ctx_wipe's documented cancellation behaviour). Without
 * that, an abandoned handshake holds ledger capacity until its TTL -- which
 * at 256 entries is a denial-of-service lever, not a tidiness question. */
static void test_abandoned_handshake_frees_ledger(void)
{
    daemon_t d;
    mldsa_keypair_t kp;
    CHECK(daemon_start(&d, 4, "abandon.sqlite3") == 0, "abandon: daemon starts");
    CHECK(mldsa_keypair_generate(&kp) == 0, "abandon: key");
    enroll(&d, HANDLE1, sizeof HANDLE1, &kp);

    CHECK(handshake_pending_active_count(&d.pending) == 0u, "abandon: ledger starts empty");

    /* Send ONLY the ClientHello, then walk away. */
    client_t c;
    memset(&c, 0, sizeof c);
    keystore_init(&c.pins);
    CHECK(keystore_add(&c.pins, SERVER_ID, sizeof SERVER_ID, d.server_kp.public_key) == KEYSTORE_OK,
          "abandon: pin the server");
    c.fd = dial(d.port);
    CHECK(c.fd >= 0, "abandon: connect");
    CHECK(PUMP_UNTIL(&d, evloop_active(&d.ev) >= 1u), "abandon: accepted");
    CHECK(handshake_initiator_init(&c.hs, HANDLE1, sizeof HANDLE1, &kp, &c.pins,
                                   SERVER_ID, sizeof SERVER_ID) == HANDSHAKE_OK, "abandon: init");
    uint8_t buf[AUTHD_FRAME_MAX];
    size_t n = 0;
    CHECK(handshake_initiator_create_client_hello(&c.hs, buf, sizeof buf, &n) == HANDSHAKE_OK,
          "abandon: build ClientHello");
    CHECK(send_frame(c.fd, buf, n) == 0, "abandon: send ClientHello");

    /* The ServerHello comes back, which means the entry is in the ledger. */
    size_t sh = 0;
    CHECK(recv_frame(&d, c.fd, buf, sizeof buf, &sh) == 0, "abandon: ServerHello received");
    CHECK(handshake_pending_active_count(&d.pending) == 1u,
          "abandon: the handshake occupies one ledger entry (canary)");

    /* Now abandon it. */
    client_close(&c);
    CHECK(PUMP_UNTIL(&d, evloop_active(&d.ev) == 0u), "abandon: the daemon closes the connection");
    CHECK(handshake_pending_active_count(&d.pending) == 0u,
          "abandon: closing mid-handshake RELEASES the ledger entry immediately");

    mldsa_keypair_free(&kp);
    daemon_stop(&d);
}

/* --- rotation (spec 6.3) -------------------------------------------------- */

/* Builds a ROTATE the daemon should accept, then lets the caller corrupt it.
 * `sign_flags` is what goes INTO the digest and `wire_flags` what goes on the
 * wire -- normally equal; differing them is how the flags binding is tested.
 * The digests always name old_kp's public key; `sig_old_signer` is who signs
 * the first of them, which build_rotate fixes to old_kp (V4-22a, CLAIMS D8). */
static size_t build_rotate_ex(uint8_t *out, size_t cap,
                              const uint8_t hsid[STORE_HSID_BYTES],
                              uint8_t sign_flags, uint8_t wire_flags,
                              const uint8_t *handle, size_t hl,
                              const mldsa_keypair_t *old_kp, const mldsa_keypair_t *new_kp,
                              const mldsa_keypair_t *sig_old_signer,
                              const mldsa_keypair_t *sig_new_signer,
                              const char *label_old, const char *label_new)
{
    uint8_t d_old[32], d_new[32];
    uint8_t s_old[MLDSA_SIGNATURE_MAX_BYTES], s_new[MLDSA_SIGNATURE_MAX_BYTES];
    size_t sol = 0, snl = 0, n = 0;
    if (authmsg_rotate_digest(d_old, label_old, hsid, sign_flags, handle, hl,
                              old_kp->public_key, new_kp->public_key) != AUTHMSG_OK ||
        authmsg_rotate_digest(d_new, label_new, hsid, sign_flags, handle, hl,
                              old_kp->public_key, new_kp->public_key) != AUTHMSG_OK) {
        return 0;
    }
    if (mldsa_sign(s_old, &sol, d_old, sizeof d_old, sig_old_signer) != 0 ||
        mldsa_sign(s_new, &snl, d_new, sizeof d_new, sig_new_signer) != 0) {
        return 0;
    }
    if (authmsg_encode_rotate(out, cap, &n, wire_flags, handle, hl, new_kp->public_key,
                              s_old, sol, s_new, snl) != AUTHMSG_OK) {
        return 0;
    }
    return n;
}

static size_t build_rotate(uint8_t *out, size_t cap,
                           const uint8_t hsid[STORE_HSID_BYTES],
                           uint8_t sign_flags, uint8_t wire_flags,
                           const uint8_t *handle, size_t hl,
                           const mldsa_keypair_t *old_kp, const mldsa_keypair_t *new_kp,
                           const mldsa_keypair_t *sig_new_signer,
                           const char *label_old, const char *label_new)
{
    return build_rotate_ex(out, cap, hsid, sign_flags, wire_flags, handle, hl, old_kp, new_kp,
                           old_kp, sig_new_signer, label_old, label_new);
}

/* Sends `content` as a sealed record and returns the daemon's decrypted reply.
 * Returns the reply length, or 0 if nothing came back. */
static size_t exchange_record(daemon_t *d, client_t *c, const uint8_t *content, size_t len,
                              uint8_t *reply, size_t reply_cap)
{
    uint8_t rec[AUTHD_MAX_RECORD];
    size_t n = 0, got = 0, pl = 0;
    if (session_seal(&c->sess, content, len, rec, sizeof rec, &n) != SESSION_OK) { return 0; }
    if (send_frame(c->fd, rec, n) != 0) { return 0; }
    if (recv_frame(d, c->fd, rec, sizeof rec, &got) != 0) { return 0; }
    if (session_open(&c->sess, rec, got, reply, reply_cap, &pl) != SESSION_OK) { return 0; }
    return pl;
}

/* exchange_record, keeping the bytes on the wire: the sealed record sent and
 * the sealed reply received (V4-24a: the journal is searched for them). */
static size_t exchange_record_wire(daemon_t *d, client_t *c, const uint8_t *content, size_t len,
                                   uint8_t *sent, size_t *sent_len, uint8_t *got, size_t *got_len,
                                   uint8_t *reply, size_t reply_cap)
{
    size_t pl = 0;
    *sent_len = 0;
    *got_len = 0;
    if (session_seal(&c->sess, content, len, sent, AUTHD_MAX_RECORD, sent_len) != SESSION_OK) { return 0; }
    if (send_frame(c->fd, sent, *sent_len) != 0) { return 0; }
    if (recv_frame(d, c->fd, got, AUTHD_MAX_RECORD, got_len) != 0) { return 0; }
    if (session_open(&c->sess, got, *got_len, reply, reply_cap, &pl) != SESSION_OK) { return 0; }
    return pl;
}

static uint8_t reply_error_code(const uint8_t *pt, size_t len)
{
    uint8_t code = 0xffu;
    if (authmsg_decode_error(pt, len, &code) != AUTHMSG_OK) { return 0xfeu; }
    return code;
}

/* A fresh session, through the login code, ready to send one application
 * record. Every rejected ROTATE is TERMINAL -- fail_with_error closes the
 * connection -- so each negative case needs its own session; reusing one would
 * write into a closed socket. */
static int rotate_session(daemon_t *d, client_t *c, const mldsa_keypair_t *kp)
{
    if (client_handshake(d, c, HANDLE1, sizeof HANDLE1, kp) != 0) { return -1; }
    uint8_t rec[AUTHD_MAX_RECORD], pt[AUTHD_MAX_RECORD];
    size_t n = 0, pl = 0;
    if (recv_frame(d, c->fd, rec, sizeof rec, &n) != 0) { return -1; }
    if (session_open(&c->sess, rec, n, pt, sizeof pt, &pl) != SESSION_OK) { return -1; }
    sodium_memzero(pt, sizeof pt);
    return 0;
}

static void test_rotate(void)
{
    daemon_t d; client_t c;
    mldsa_keypair_t old_kp, new_kp, other_kp, spare_kp;
    static const uint8_t HANDLE2[] = { 'd','1','b','b' };
        /* Room for a session PER CASE. Each rejected ROTATE is terminal, and the
     * injected clock never advances, so a consumed ledger entry is never
     * reclaimed -- capacity has to cover every handshake this test makes. */
    CHECK(daemon_start(&d, 32, "rotate.sqlite3") == 0, "rotate: daemon starts");
    CHECK(mldsa_keypair_generate(&old_kp) == 0, "rotate: old key");
    CHECK(mldsa_keypair_generate(&new_kp) == 0, "rotate: new key");
    CHECK(mldsa_keypair_generate(&other_kp) == 0, "rotate: a third key");
    CHECK(mldsa_keypair_generate(&spare_kp) == 0, "rotate: a fourth key, enrolled nowhere");
    enroll(&d, HANDLE1, sizeof HANDLE1, &old_kp);
    enroll(&d, HANDLE2, sizeof HANDLE2, &other_kp);

    uint8_t pt[AUTHD_MAX_RECORD];
    uint8_t rot[AUTHMSG_ROTATE_MAX_CONTENT];
    size_t pl = 0, rl = 0;

    /* The digest, against a vector built HERE from the spec's field order and
     * literal label bytes -- not by calling the function under test. A round
     * trip proves only that both sides agree; this proves they agree with the
     * SPEC, which is the only thing that matters when both sides share one
     * implementation. */
    CHECK(rotate_session(&d, &c, &old_kp) == 0, "rotate: session for the digest vector");
    {
        static const char lo[] = { 'm','l','d','s','a','-','a','u','t','h','d','/','v','1','/',
                                   'r','o','t','a','t','e','-','o','l','d' };
        uint8_t want[32], got_d[32], other_d[32];
        const uint8_t sep = 0x00, flags = 0x00u, hl = (uint8_t)sizeof HANDLE1;
        crypto_hash_sha256_state st;
        crypto_hash_sha256_init(&st);
        crypto_hash_sha256_update(&st, (const unsigned char *)lo, sizeof lo);
        crypto_hash_sha256_update(&st, &sep, 1);
        crypto_hash_sha256_update(&st, c.hsid, sizeof c.hsid);
        crypto_hash_sha256_update(&st, &flags, 1);
        crypto_hash_sha256_update(&st, &hl, 1);
        crypto_hash_sha256_update(&st, HANDLE1, sizeof HANDLE1);
        crypto_hash_sha256_update(&st, old_kp.public_key, MLDSA_PUBLIC_KEY_BYTES);
        crypto_hash_sha256_update(&st, new_kp.public_key, MLDSA_PUBLIC_KEY_BYTES);
        crypto_hash_sha256_final(&st, want);
        CHECK(authmsg_rotate_digest(got_d, AUTHMSG_LABEL_ROTATE_OLD, c.hsid, 0u,
                                    HANDLE1, sizeof HANDLE1,
                                    old_kp.public_key, new_kp.public_key) == AUTHMSG_OK &&
              memcmp(got_d, want, 32) == 0,
              "rotate: the digest matches the hand-built spec 6.3 vector for both labels");
        CHECK(authmsg_rotate_digest(other_d, AUTHMSG_LABEL_ROTATE_NEW, c.hsid, 0u,
                                    HANDLE1, sizeof HANDLE1,
                                    old_kp.public_key, new_kp.public_key) == AUTHMSG_OK &&
              memcmp(other_d, want, 32) != 0,
              "rotate: the two labels produce different digests");
        /* V4-200, F278: the NEW label has its own literal vector. The check
         * above is named "for both labels" and built one; the other label was
         * only required to differ, which any string but rotate-old's does. */
        static const char ln[] = { 'm','l','d','s','a','-','a','u','t','h','d','/','v','1','/',
                                   'r','o','t','a','t','e','-','n','e','w' };
        uint8_t want_n[32];
        crypto_hash_sha256_init(&st);
        crypto_hash_sha256_update(&st, (const unsigned char *)ln, sizeof ln);
        crypto_hash_sha256_update(&st, &sep, 1);
        crypto_hash_sha256_update(&st, c.hsid, sizeof c.hsid);
        crypto_hash_sha256_update(&st, &flags, 1);
        crypto_hash_sha256_update(&st, &hl, 1);
        crypto_hash_sha256_update(&st, HANDLE1, sizeof HANDLE1);
        crypto_hash_sha256_update(&st, old_kp.public_key, MLDSA_PUBLIC_KEY_BYTES);
        crypto_hash_sha256_update(&st, new_kp.public_key, MLDSA_PUBLIC_KEY_BYTES);
        crypto_hash_sha256_final(&st, want_n);
        CHECK(memcmp(other_d, want_n, 32) == 0,
              "rotate: the rotate-new digest matches its own hand-built spec 6.3 vector (F278)");
    }
    client_close(&c);

#define ROT_CASE(desc_ok, sign_f, wire_f, hnd, hlen, signer, lab_o, lab_n, extra, want_code, msg) \
    do {                                                                                     \
        CHECK(rotate_session(&d, &c, &old_kp) == 0, desc_ok);                                 \
        rl = build_rotate(rot, sizeof rot, c.hsid, (sign_f), (wire_f), (hnd), (hlen),         \
                          &old_kp, &new_kp, (signer), (lab_o), (lab_n));                      \
        CHECK(rl > 0, desc_ok);                                                               \
        rl += (size_t)(extra);                                                                \
        pl = exchange_record(&d, &c, rot, rl, pt, sizeof pt);                                 \
        CHECK(pl > 0 && reply_error_code(pt, pl) == (want_code), msg);                        \
        client_close(&c);                                                                     \
    } while (0)

    /* flags changed after signing: the wire flags are what the daemon digests,
     * so a signature over different flags must fail. The ONLY check that can
     * see `flags` leaving the digest. */
    ROT_CASE("rotate: session (flags)", 0x00u, AUTHMSG_FLAG_ROTATE_DROP_TOKENS,
             HANDLE1, sizeof HANDLE1, &new_kp,
             AUTHMSG_LABEL_ROTATE_OLD, AUTHMSG_LABEL_ROTATE_NEW, 0, AUTHMSG_ERR_REJECTED,
             "rotate: a ROTATE whose flags byte changed after signing is REJECTED");

    /* V4-198 (spec erratum 102): the ORDER of the checks. Both signatures are
     * verified before the store is asked anything about pk_new. A ROTATE
     * naming a key that is already enrolled, with a sig_new that does not
     * verify, is therefore refused for its signature: the journal says
     * rotate-sig-new and nothing about the store. With the store asked first
     * (the order spec 6.3 used to state) an authenticated peer could time
     * "that key is enrolled somewhere" without holding the key; in this
     * order reaching that check needs a valid sig_new, which needs the key. */
    {
        char lpath[512];
        snprintf(lpath, sizeof lpath, "%s/rotate_order.log", g_dir);
        FILE *lf = fopen(lpath, "w+");
        CHECK(lf != NULL, "rotate: order capture file");
        if (lf != NULL) { authd_log_init(lf, AUTHD_LOG_INFO); }
        CHECK(rotate_session(&d, &c, &old_kp) == 0, "rotate: session (order)");
        uint8_t dig_o[32], so[MLDSA_SIGNATURE_MAX_BYTES], sn[MLDSA_SIGNATURE_MAX_BYTES];
        size_t sol = 0, snl = 0;
        (void)authmsg_rotate_digest(dig_o, AUTHMSG_LABEL_ROTATE_OLD, c.hsid, 0u,
                                    HANDLE1, sizeof HANDLE1, old_kp.public_key, other_kp.public_key);
        /* sig_new by the WRONG key (the old one): well-formed, does not verify
         * under other_kp, whose public half is the in-use pk_new. */
        CHECK(mldsa_sign(so, &sol, dig_o, sizeof dig_o, &old_kp) == 0 &&
              mldsa_sign(sn, &snl, dig_o, sizeof dig_o, &old_kp) == 0, "rotate: sign for the order check");
        CHECK(authmsg_encode_rotate(rot, sizeof rot, &rl, 0u, HANDLE1, sizeof HANDLE1,
                                    other_kp.public_key, so, sol, sn, snl) == AUTHMSG_OK,
              "rotate: encode for the order check");
        pl = exchange_record(&d, &c, rot, rl, pt, sizeof pt);
        CHECK(pl > 0 && reply_error_code(pt, pl) == AUTHMSG_ERR_REJECTED,
              "rotate: an in-use key with a sig_new that does not verify is refused (the canary)");
        client_close(&c);
        authd_log_init(stderr, AUTHD_LOG_ERROR);
        char *lb = NULL;
        long sz = 0;
        if (lf != NULL && fflush(lf) == 0 && fseek(lf, 0, SEEK_END) == 0 && (sz = ftell(lf)) > 0 &&
            fseek(lf, 0, SEEK_SET) == 0) {
            lb = (char *)calloc((size_t)sz + 1u, 1u);
            if (lb != NULL && fread(lb, 1, (size_t)sz, lf) != (size_t)sz) { free(lb); lb = NULL; }
        }
        CHECK(lb != NULL && strstr(lb, "rotate-sig-new") != NULL,
              "rotate: ...for its signature: the journal says rotate-sig-new (erratum 102)");
        CHECK(lb != NULL && strstr(lb, "rotate-store-refused") == NULL && strstr(lb, "rotate-store-error") == NULL,
              "rotate: ...and the store was not asked about the key first (erratum 102)");
        free(lb);
        if (lf != NULL) { (void)fclose(lf); }
    }
    /* (Placed BEFORE the cases a missing sig_new check breaks, V4-202: with
     * that check removed, the first of them accepts a ROTATE and every later
     * session in this test starts from a changed key. On Linux the test did
     * not get as far as this block -- the nightly's v126 RO1 "survived" for
     * want of its named line. Here nothing has been accepted yet.) */

    /* sig_new by the OLD key: no proof of possession of the incoming key. */
    ROT_CASE("rotate: session (sig_new by old)", 0u, 0u, HANDLE1, sizeof HANDLE1, &old_kp,
             AUTHMSG_LABEL_ROTATE_OLD, AUTHMSG_LABEL_ROTATE_NEW, 0, AUTHMSG_ERR_REJECTED,
             "rotate: a ROTATE whose sig_new is by the OLD key is REJECTED");

    /* sig_old ALONE wrong: the old key signed the rotate-NEW digest, so sig_new
     * is valid and pk_old is the session's pin, and only the proof of the
     * OUTGOING key fails. Every other rejection here also breaks sig_new or
     * trips the store's pin, so until V4-15a nothing isolated this check
     * (CLAIMS D8). The journal names the check that fired, so the REJECTED
     * cannot be coming from somewhere else. */
    { char lpath[512];
      snprintf(lpath, sizeof lpath, "%s/sigold.log", g_dir);
      FILE *lf = fopen(lpath, "w+");
      CHECK(lf != NULL, "rotate: sig_old capture file");
      if (lf != NULL) { authd_log_init(lf, AUTHD_LOG_INFO); }
      ROT_CASE("rotate: session (sig_old alone)", 0u, 0u, HANDLE1, sizeof HANDLE1, &new_kp,
               AUTHMSG_LABEL_ROTATE_NEW, AUTHMSG_LABEL_ROTATE_NEW, 0, AUTHMSG_ERR_REJECTED,
               "rotate: a ROTATE whose ONLY defect is sig_old is REJECTED (possession of the outgoing key)");
      authd_log_init(stderr, AUTHD_LOG_ERROR);
      char *buf = NULL;
      long sz = 0;
      if (lf != NULL && fflush(lf) == 0 && fseek(lf, 0, SEEK_END) == 0 && (sz = ftell(lf)) > 0 &&
          fseek(lf, 0, SEEK_SET) == 0) {
          buf = (char *)calloc((size_t)sz + 1u, 1u);
          if (buf != NULL && fread(buf, 1u, (size_t)sz, lf) != (size_t)sz) { buf[0] = '\0'; }
      }
      CHECK(buf != NULL && strstr(buf, "detail=rotate-sig-old") != NULL,
            "rotate: the journal names sig_old as the check that refused it");
      free(buf);
      if (lf != NULL) { (void)fclose(lf); } }

    /* sig_old by a key OTHER than the old one, over the CORRECT rotate-old
     * digest (V4-22a, CLAIMS D8). The case above varies the digest and keeps
     * the signer, so a verifier that accepted the right digest under the
     * wrong key would pass it. Two signers: a key enrolled nowhere, and the
     * INCOMING key -- an attacker who holds only the key it wants installed
     * signs both halves. Each is refused, and the journal says by sig_old.
     * The incoming key goes last: if it were wrongly accepted the rotation
     * would happen, and every later session under old_kp would fail too. */
    {
        const mldsa_keypair_t *const signers[2] = { &spare_kp, &new_kp };
        const char *const m1s[2] = {
            "rotate: a ROTATE whose sig_old is by a key enrolled nowhere, over the right digest, is REJECTED",
            "rotate: a ROTATE whose sig_old is by the INCOMING key, over the right digest, is REJECTED" };
        const char *const m2s[2] = {
            "rotate: the journal names sig_old as refusing a key enrolled nowhere",
            "rotate: the journal names sig_old as refusing the INCOMING key" };
        for (size_t k = 0; k < 2u; k++) {
            char lpath[512];
            const char *const m1 = m1s[k], *const m2 = m2s[k];
            snprintf(lpath, sizeof lpath, "%s/sigold3_%zu.log", g_dir, k);
            FILE *lf = fopen(lpath, "w+");
            CHECK(lf != NULL, "rotate: third-key capture file");
            if (lf != NULL) { authd_log_init(lf, AUTHD_LOG_INFO); }
            CHECK(rotate_session(&d, &c, &old_kp) == 0, "rotate: session (sig_old by another key)");
            rl = build_rotate_ex(rot, sizeof rot, c.hsid, 0u, 0u, HANDLE1, sizeof HANDLE1,
                                 &old_kp, &new_kp, signers[k], &new_kp,
                                 AUTHMSG_LABEL_ROTATE_OLD, AUTHMSG_LABEL_ROTATE_NEW);
            CHECK(rl > 0, "rotate: built a ROTATE with sig_old by another key");
            pl = exchange_record(&d, &c, rot, rl, pt, sizeof pt);
            CHECK(pl > 0 && reply_error_code(pt, pl) == AUTHMSG_ERR_REJECTED, m1);
            client_close(&c);
            authd_log_init(stderr, AUTHD_LOG_ERROR);
            char *buf = NULL;
            long sz = 0;
            if (lf != NULL && fflush(lf) == 0 && fseek(lf, 0, SEEK_END) == 0 && (sz = ftell(lf)) > 0 &&
                fseek(lf, 0, SEEK_SET) == 0) {
                buf = (char *)calloc((size_t)sz + 1u, 1u);
                if (buf != NULL && fread(buf, 1u, (size_t)sz, lf) != (size_t)sz) { buf[0] = '\0'; }
            }
            CHECK(buf != NULL && strstr(buf, "detail=rotate-sig-old") != NULL, m2);
            free(buf);
            if (lf != NULL) { (void)fclose(lf); }
        }
    }

    /* Both signatures under the same label: the separation is what stops one
     * key's signature standing in for the other's. */
    ROT_CASE("rotate: session (same label)", 0u, 0u, HANDLE1, sizeof HANDLE1, &new_kp,
             AUTHMSG_LABEL_ROTATE_OLD, AUTHMSG_LABEL_ROTATE_OLD, 0, AUTHMSG_ERR_REJECTED,
             "rotate: sig_new signed under the rotate-old label is REJECTED");

    /* A different handle that EXISTS and is ACTIVE, so the refusal comes from
     * the handle check rather than from the store failing to find it. */
    ROT_CASE("rotate: session (wrong handle)", 0u, 0u, HANDLE2, sizeof HANDLE2, &new_kp,
             AUTHMSG_LABEL_ROTATE_OLD, AUTHMSG_LABEL_ROTATE_NEW, 0, AUTHMSG_ERR_REJECTED,
             "rotate: a ROTATE naming a DIFFERENT enrolled handle is REJECTED");

    /* One trailing byte. Strict decode, spec 6. */
    ROT_CASE("rotate: session (trailing byte)", 0u, 0u, HANDLE1, sizeof HANDLE1, &new_kp,
             AUTHMSG_LABEL_ROTATE_OLD, AUTHMSG_LABEL_ROTATE_NEW, 1, AUTHMSG_ERR_MALFORMED,
             "rotate: a ROTATE with one trailing byte is REJECTED");
#undef ROT_CASE

    /* A ROTATE captured from one session, replayed on another. handshake_id is
     * what makes it useless elsewhere (Req 8) -- the code-side twin of the
     * model's rot_hsid control. */
    {
        client_t a, b;
        CHECK(rotate_session(&d, &a, &old_kp) == 0, "rotate: session A for the replay");
        rl = build_rotate(rot, sizeof rot, a.hsid, 0u, 0u, HANDLE1, sizeof HANDLE1,
                          &old_kp, &new_kp, &new_kp,
                          AUTHMSG_LABEL_ROTATE_OLD, AUTHMSG_LABEL_ROTATE_NEW);
        CHECK(rl > 0, "rotate: built a ROTATE bound to session A");
        CHECK(rotate_session(&d, &b, &old_kp) == 0, "rotate: session B for the replay");
        pl = exchange_record(&d, &b, rot, rl, pt, sizeof pt);
        CHECK(pl > 0 && reply_error_code(pt, pl) == AUTHMSG_ERR_REJECTED,
              "rotate: a ROTATE captured from one session is REJECTED on a second");
        client_close(&b);
        client_close(&a);
    }

    /* Rotating to a key that is already enrolled elsewhere answers the SAME
     * code as a bad signature -- otherwise an authenticated peer could probe
     * the deployment's whole key set. The rejections above are the canary that
     * 0x03 really is what a bad signature produces. */
    {
        CHECK(rotate_session(&d, &c, &old_kp) == 0, "rotate: session (pk in use)");
        uint8_t dig_o[32], dig_n[32], so[MLDSA_SIGNATURE_MAX_BYTES], sn[MLDSA_SIGNATURE_MAX_BYTES];
        size_t sol = 0, snl = 0;
        (void)authmsg_rotate_digest(dig_o, AUTHMSG_LABEL_ROTATE_OLD, c.hsid, 0u,
                                    HANDLE1, sizeof HANDLE1, old_kp.public_key, other_kp.public_key);
        (void)authmsg_rotate_digest(dig_n, AUTHMSG_LABEL_ROTATE_NEW, c.hsid, 0u,
                                    HANDLE1, sizeof HANDLE1, old_kp.public_key, other_kp.public_key);
        CHECK(mldsa_sign(so, &sol, dig_o, sizeof dig_o, &old_kp) == 0 &&
              mldsa_sign(sn, &snl, dig_n, sizeof dig_n, &other_kp) == 0, "rotate: sign for pk-in-use");
        CHECK(authmsg_encode_rotate(rot, sizeof rot, &rl, 0u, HANDLE1, sizeof HANDLE1,
                                    other_kp.public_key, so, sol, sn, snl) == AUTHMSG_OK,
              "rotate: encode for pk-in-use");
        pl = exchange_record(&d, &c, rot, rl, pt, sizeof pt);
        CHECK(pl > 0 && reply_error_code(pt, pl) == AUTHMSG_ERR_REJECTED,
              "rotate: pk-in-use and bad-signature produce the SAME error code");
        client_close(&c);
    }

    /* The happy path LAST: it changes the active key, so nothing after it can
     * authenticate with old_kp. */
    {
        CHECK(rotate_session(&d, &c, &old_kp) == 0, "rotate: session for the happy path");
        rl = build_rotate(rot, sizeof rot, c.hsid, 0u, 0u, HANDLE1, sizeof HANDLE1,
                          &old_kp, &new_kp, &new_kp,
                          AUTHMSG_LABEL_ROTATE_OLD, AUTHMSG_LABEL_ROTATE_NEW);
        CHECK(rl > 0, "rotate: built a valid ROTATE");
        pl = exchange_record(&d, &c, rot, rl, pt, sizeof pt);
        authmsg_rotate_ack_t ack;
        CHECK(pl > 0 && authmsg_decode_rotate_ack(pt, pl, &ack) == AUTHMSG_OK,
              "rotate: the daemon answers ROTATE_ACK");
        uint8_t fp[32];
        crypto_hash_sha256(fp, new_kp.public_key, MLDSA_PUBLIC_KEY_BYTES);
        CHECK(ack.handle_len == sizeof HANDLE1 &&
              memcmp(ack.handle, HANDLE1, sizeof HANDLE1) == 0 &&
              memcmp(ack.fp_new, fp, 32) == 0,
              "rotate: the ACK names this handle and the NEW key's fingerprint");
        CHECK(ack.rotated_at == (uint64_t)d.app.now_unix,
              "rotate: ROTATE_ACK's rotated_at equals the daemon's injected clock");

        uint8_t active[STORE_PK_BYTES];
        CHECK(store_lookup_active(d.store, HANDLE1, sizeof HANDLE1, active, NULL, 0, NULL, NULL)
                  == STORE_OK && memcmp(active, new_kp.public_key, STORE_PK_BYTES) == 0,
              "rotate: the NEW key is the active one afterwards");

        /* A second ROTATE on the same session. Without this the holder of the
         * key being rotated AWAY from could keep rotating: sig_old still
         * verifies, because the slot still pins that key. */
        uint8_t rot2[AUTHMSG_ROTATE_MAX_CONTENT];
        const size_t r2 = build_rotate(rot2, sizeof rot2, c.hsid, 0u, 0u,
                                       HANDLE1, sizeof HANDLE1, &old_kp, &other_kp, &other_kp,
                                       AUTHMSG_LABEL_ROTATE_OLD, AUTHMSG_LABEL_ROTATE_NEW);
        CHECK(r2 > 0, "rotate: built a second ROTATE");
        pl = exchange_record(&d, &c, rot2, r2, pt, sizeof pt);
        CHECK(pl > 0 && reply_error_code(pt, pl) == AUTHMSG_ERR_NOT_PERMITTED,
              "rotate: a SECOND ROTATE on the same session is refused with ERROR(0x02)");
        client_close(&c);
    }


    /* A session that authenticated BEFORE someone else rotated the handle must
     * not be able to rotate afterwards. Its signatures name an old->new edge
     * the store is no longer on, so committing them would supersede a key they
     * say nothing about. The store pins the expected old key inside its OWN
     * transaction, so this is not a race with another process either.
     *
     * Runs after the happy path because a superseded key can never be
     * reinstated (pk is unique forever), so the fixture cannot be rewound. */
    {
        client_t stale;
        int64_t at = 0;
        CHECK(rotate_session(&d, &stale, &new_kp) == 0, "rotate: a session before the rotation");
        CHECK(store_rotate_key(d.store, HANDLE1, sizeof HANDLE1, spare_kp.public_key,
                               new_kp.public_key, NULL, 0, 0, d.app.now_unix, &at, NULL)
                  == STORE_OK, "rotate: the handle moves under the live session");
        {
            mldsa_keypair_t yet;
            CHECK(mldsa_keypair_generate(&yet) == 0, "rotate: a key for the stale attempt");
            rl = build_rotate(rot, sizeof rot, stale.hsid, 0u, 0u, HANDLE1, sizeof HANDLE1,
                              &new_kp, &yet, &yet,
                              AUTHMSG_LABEL_ROTATE_OLD, AUTHMSG_LABEL_ROTATE_NEW);
            CHECK(rl > 0, "rotate: built a ROTATE from the stale session");
            pl = exchange_record(&d, &stale, rot, rl, pt, sizeof pt);
            CHECK(pl > 0 && reply_error_code(pt, pl) == AUTHMSG_ERR_REJECTED,
                  "rotate: after the active key changes under a live session, "
                  "that session's ROTATE is REJECTED");
            mldsa_keypair_free(&yet);
        }
        client_close(&stale);
    }

    /* V4-260 (F389, erratum 117): a store that FAILS is not a store that
     * refuses. The audit chain's head is damaged from a second connection
     * (its MAC cut to 31 bytes), so the rotation's own audit row cannot be
     * chained: store_rotate_key answers STORE_ERR_CORRUPT, which is not one
     * of its three verdicts on the request. A correctly signed ROTATE must
     * then be told "internal", and the journal must say so at ERROR; it was
     * told "rejected", with one INFO line. The head is put back afterwards
     * and the same ROTATE, on a new session, is acknowledged. */
    {
        char dbp[512], lpath[512];
        snprintf(dbp, sizeof dbp, "%s/rotate.sqlite3", g_dir);
        snprintf(lpath, sizeof lpath, "%s/rotate_damaged.log", g_dir);
        FILE *lf = fopen(lpath, "w+");
        CHECK(lf != NULL, "rotate: damaged-store capture file");
        mldsa_keypair_t fresh;
        client_t dc;
        CHECK(mldsa_keypair_generate(&fresh) == 0, "rotate: a key for the damaged-store attempt");
        CHECK(rotate_session(&d, &dc, &spare_kp) == 0, "rotate: session (damaged store)");
        CHECK(raw_sql(dbp, "CREATE TABLE zz_head AS SELECT seq, mac FROM audit ORDER BY seq DESC LIMIT 1;"
                           "UPDATE audit SET mac = substr(mac, 1, 31) WHERE seq = (SELECT seq FROM zz_head);") == 0,
              "rotate: the audit head is damaged from a second connection");
        if (lf != NULL) { authd_log_init(lf, AUTHD_LOG_INFO); }
        rl = build_rotate(rot, sizeof rot, dc.hsid, 0u, 0u, HANDLE1, sizeof HANDLE1,
                          &spare_kp, &fresh, &fresh, AUTHMSG_LABEL_ROTATE_OLD, AUTHMSG_LABEL_ROTATE_NEW);
        pl = exchange_record(&d, &dc, rot, rl, pt, sizeof pt);
        authd_log_init(stderr, AUTHD_LOG_ERROR);
        CHECK(rl > 0 && pl > 0 && reply_error_code(pt, pl) == AUTHMSG_ERR_INTERNAL,
              "rotate: a correctly signed ROTATE against a damaged store is answered internal, not rejected (F389)");
        client_close(&dc);
        char *lb = NULL;
        long sz = 0;
        if (lf != NULL && fflush(lf) == 0 && fseek(lf, 0, SEEK_END) == 0 && (sz = ftell(lf)) > 0 &&
            fseek(lf, 0, SEEK_SET) == 0) {
            lb = (char *)calloc((size_t)sz + 1u, 1u);
            if (lb != NULL && fread(lb, 1, (size_t)sz, lf) != (size_t)sz) { free(lb); lb = NULL; }
        }
        CHECK(lb != NULL && strstr(lb, "error event=rotate-store-failed") != NULL &&
                  strstr(lb, "detail=audit-chain-corrupt") != NULL,
              "rotate: ...and the journal says rotate-store-failed at ERROR, with the store's status (F389)");
        CHECK(lb != NULL && strstr(lb, "rotate-store-refused") == NULL,
              "rotate: ...and does not call it a refusal (F389)");
        free(lb);
        if (lf != NULL) { (void)fclose(lf); }
        CHECK(raw_sql(dbp, "UPDATE audit SET mac = (SELECT mac FROM zz_head) WHERE seq = (SELECT seq FROM zz_head);"
                           "DROP TABLE zz_head;") == 0,
              "rotate: the audit head is put back");
        /* The three verdicts are still refusals: a key that is already
         * enrolled (other_kp), correctly signed, is REJECTED and not logged
         * as a failure of the store. */
        CHECK(rotate_session(&d, &dc, &spare_kp) == 0, "rotate: session (in-use key)");
        rl = build_rotate(rot, sizeof rot, dc.hsid, 0u, 0u, HANDLE1, sizeof HANDLE1,
                          &spare_kp, &other_kp, &other_kp, AUTHMSG_LABEL_ROTATE_OLD, AUTHMSG_LABEL_ROTATE_NEW);
        pl = exchange_record(&d, &dc, rot, rl, pt, sizeof pt);
        CHECK(rl > 0 && pl > 0 && reply_error_code(pt, pl) == AUTHMSG_ERR_REJECTED,
              "rotate: a key that is already enrolled is still REJECTED, a verdict and not a failure (F389)");
        client_close(&dc);
        mldsa_keypair_free(&fresh);
    }

    /* And the old key no longer authenticates at all: there is no overlap
     * window in which two keys work (spec 10.2). */
    {
        /* The client cannot be TOLD that its key is stale -- Req 6 makes a
         * superseded key indistinguishable from an unknown one, so the
         * ServerHello still verifies and the handshake still completes on this
         * side. What it never gets is a login code: the daemon pinned the
         * decoy, so ClientAuth fails there and the session is abandoned. That
         * is exactly the "no overlap window" spec 10.2 promises, observed the
         * only way an honest client can observe it. */
        client_t z;
        CHECK(rotate_session(&d, &z, &old_kp) != 0,
              "rotate: the OLD key gets no login code after the rotation (no overlap window)");
        client_close(&z);
    }

    mldsa_keypair_free(&old_kp);
    mldsa_keypair_free(&new_kp);
    mldsa_keypair_free(&other_kp);
    mldsa_keypair_free(&spare_kp);
    daemon_stop(&d);
}

/* ----------------------------------- V4-46 (audit F122 item 5): the record path */

/* A ROTATE carrying the drop-tokens flag deletes the device's tokens in the
 * same transaction, and the journal says how many went. V4-40's coverage run
 * found that branch had never run: no test rotated a device that held a
 * token, so a daemon that ignored the flag passed every check. Two devices
 * of one user hold tokens; a rotation without the flag keeps them (the
 * canary), one with it drops the rotated device's and only those. */
static int token_ok(daemon_t *d, const uint8_t h[STORE_HASH_BYTES])
{
    store_token_verdict_t v = STORE_TOKEN_UNKNOWN;
    store_token_info_t info;
    return store_verify_token(d->store, h, d->app.now_unix, 0u, &v, &info) == STORE_OK && v == STORE_TOKEN_OK;
}

static void test_rotate_drop_tokens(void)
{
    daemon_t d; client_t c;
    mldsa_keypair_t k1, k2, k3, kb;
    static const uint8_t HANDLE2[] = { 'd','1','b','b' };
    CHECK(daemon_start(&d, 8, "rotdrop.sqlite3") == 0, "rotate-drop: daemon starts");
    CHECK(mldsa_keypair_generate(&k1) == 0 && mldsa_keypair_generate(&k2) == 0 &&
          mldsa_keypair_generate(&k3) == 0 && mldsa_keypair_generate(&kb) == 0, "rotate-drop: keys");
    enroll(&d, HANDLE1, sizeof HANDLE1, &k1);
    enroll(&d, HANDLE2, sizeof HANDLE2, &kb);
    uint8_t t1[STORE_HASH_BYTES], t2[STORE_HASH_BYTES], t3[STORE_HASH_BYTES];
    randombytes_buf(t1, sizeof t1); randombytes_buf(t2, sizeof t2); randombytes_buf(t3, sizeof t3);
    const int64_t now = d.app.now_unix;
    static const uint8_t HS[] = { 'h','s' };
    CHECK(store_add_token(d.store, t1, USER1, sizeof USER1, HANDLE1, sizeof HANDLE1, HS, sizeof HS, now, now + 3600, now + 3600) == STORE_OK &&
          store_add_token(d.store, t2, USER1, sizeof USER1, HANDLE1, sizeof HANDLE1, HS, sizeof HS, now, now + 3600, now + 3600) == STORE_OK &&
          store_add_token(d.store, t3, USER1, sizeof USER1, HANDLE2, sizeof HANDLE2, HS, sizeof HS, now, now + 3600, now + 3600) == STORE_OK,
          "rotate-drop: two tokens for the device, one for another device of the same user");

    uint8_t pt[AUTHD_MAX_RECORD];
    uint8_t rot[AUTHMSG_ROTATE_MAX_CONTENT];
    authmsg_rotate_ack_t ack;
    size_t pl = 0, rl = 0;

    CHECK(rotate_session(&d, &c, &k1) == 0, "rotate-drop: session (no flag)");
    rl = build_rotate(rot, sizeof rot, c.hsid, 0u, 0u, HANDLE1, sizeof HANDLE1, &k1, &k2, &k2,
                      AUTHMSG_LABEL_ROTATE_OLD, AUTHMSG_LABEL_ROTATE_NEW);
    pl = exchange_record(&d, &c, rot, rl, pt, sizeof pt);
    CHECK(rl > 0 && pl > 0 && authmsg_decode_rotate_ack(pt, pl, &ack) == AUTHMSG_OK &&
          token_ok(&d, t1) && token_ok(&d, t2) && token_ok(&d, t3),
          "rotate-drop: a rotation without the flag keeps every token -- the canary");
    client_close(&c);

    char lpath[512];
    snprintf(lpath, sizeof lpath, "%s/rotdrop.log", g_dir);
    FILE *lf = fopen(lpath, "w+");
    if (lf != NULL) { authd_log_init(lf, AUTHD_LOG_INFO); }
    CHECK(rotate_session(&d, &c, &k2) == 0, "rotate-drop: session (drop flag)");
    client_t c_other;
    CHECK(rotate_session(&d, &c_other, &k2) == 0, "rotate-drop: concurrent session on same handle");
    const size_t open_before = evloop_active(&d.ev);
    rl = build_rotate(rot, sizeof rot, c.hsid, AUTHMSG_FLAG_ROTATE_DROP_TOKENS, AUTHMSG_FLAG_ROTATE_DROP_TOKENS,
                      HANDLE1, sizeof HANDLE1, &k2, &k3, &k3, AUTHMSG_LABEL_ROTATE_OLD, AUTHMSG_LABEL_ROTATE_NEW);
    pl = exchange_record(&d, &c, rot, rl, pt, sizeof pt);
    authd_log_init(stderr, AUTHD_LOG_ERROR);
    CHECK(rl > 0 && pl > 0 && authmsg_decode_rotate_ack(pt, pl, &ack) == AUTHMSG_OK,
          "rotate-drop: a rotation with the drop-tokens flag is acknowledged");
    CHECK(evloop_active(&d.ev) + 1u == open_before,
          "v384 rotate-drop: concurrent session on the rotated handle is closed while the rotating slot stays open");
    client_close(&c_other);
    CHECK(!token_ok(&d, t1) && !token_ok(&d, t2),
          "rotate-drop: the rotated device's tokens are gone after a rotation with the drop-tokens flag");
    CHECK(token_ok(&d, t3),
          "rotate-drop: the other device's token survives -- the drop is the rotated device's only");
    char *buf = NULL;
    long sz = 0;
    if (lf != NULL && fflush(lf) == 0 && fseek(lf, 0, SEEK_END) == 0 && (sz = ftell(lf)) > 0 &&
        fseek(lf, 0, SEEK_SET) == 0) {
        buf = (char *)calloc((size_t)sz + 1u, 1u);
        if (buf != NULL && fread(buf, 1u, (size_t)sz, lf) != (size_t)sz) { buf[0] = '\0'; }
    }
    CHECK(buf != NULL && strstr(buf, "event=rotate-tokens-dropped count=2\n") != NULL,
          "rotate-drop: the journal says the rotation dropped 2 tokens");
    free(buf);
    if (lf != NULL) { (void)fclose(lf); }
    client_close(&c);
    mldsa_keypair_free(&k1); mldsa_keypair_free(&k2); mldsa_keypair_free(&k3); mldsa_keypair_free(&kb);
    daemon_stop(&d);
}

/* V4-366 (F794): a ROTATE is refused once more than the window has passed
 * since its session's login code was issued, on the rotate clock, which the
 * test sets. The loop's idle deadline did not bound it (it is moved forward
 * for time handlers spend blocked), and the client and the runbook tell an
 * operator that a session that got no reply cannot land after it. */
static uint64_t g_rot_clock;
static uint64_t fake_rot_clock(void) { return g_rot_clock; }

static void test_rotate_late(void)
{
    daemon_t d; client_t c;
    mldsa_keypair_t k1, k2, k3, k4;
    CHECK(daemon_start(&d, 8, "rotlate.sqlite3") == 0, "rotate-late: daemon starts");
    CHECK(mldsa_keypair_generate(&k1) == 0 && mldsa_keypair_generate(&k2) == 0 &&
          mldsa_keypair_generate(&k3) == 0 && mldsa_keypair_generate(&k4) == 0, "rotate-late: keys");
    enroll(&d, HANDLE1, sizeof HANDLE1, &k1);
    d.app.rotate_window_ms = 1000u;
    d.app.rotate_clock_ms = fake_rot_clock;
    g_rot_clock = 50000u;

    uint8_t pt[AUTHD_MAX_RECORD];
    uint8_t rot[AUTHMSG_ROTATE_MAX_CONTENT];
    authmsg_rotate_ack_t ack;
    size_t pl = 0, rl = 0;
    char lpath[512];
    snprintf(lpath, sizeof lpath, "%s/rotlate.log", g_dir);
    FILE *lf = fopen(lpath, "w+");
    if (lf != NULL) { authd_log_init(lf, AUTHD_LOG_INFO); }

    /* One millisecond past the window: refused, nothing written. */
    const uint64_t before = d.app.rotations;
    CHECK(rotate_session(&d, &c, &k1) == 0, "rotate-late: session (late)");
    g_rot_clock += 1001u;
    rl = build_rotate(rot, sizeof rot, c.hsid, 0u, 0u, HANDLE1, sizeof HANDLE1, &k1, &k2, &k2,
                      AUTHMSG_LABEL_ROTATE_OLD, AUTHMSG_LABEL_ROTATE_NEW);
    pl = exchange_record(&d, &c, rot, rl, pt, sizeof pt);
    CHECK(rl > 0 && pl > 0 && reply_error_code(pt, pl) == AUTHMSG_ERR_REJECTED && d.app.rotations == before,
          "rotate-late: a ROTATE more than the window after its login code is REJECTED and commits nothing (F794)");
    client_close(&c);

    /* The clock behind the code's own time: refused too. */
    CHECK(rotate_session(&d, &c, &k1) == 0, "rotate-late: session (clock behind)");
    g_rot_clock -= 1u;
    rl = build_rotate(rot, sizeof rot, c.hsid, 0u, 0u, HANDLE1, sizeof HANDLE1, &k1, &k2, &k2,
                      AUTHMSG_LABEL_ROTATE_OLD, AUTHMSG_LABEL_ROTATE_NEW);
    pl = exchange_record(&d, &c, rot, rl, pt, sizeof pt);
    CHECK(rl > 0 && pl > 0 && reply_error_code(pt, pl) == AUTHMSG_ERR_REJECTED && d.app.rotations == before,
          "rotate-late: a ROTATE whose clock reads before its login code is REJECTED (F794)");
    client_close(&c);

    /* V4-367 (F798): late AND signed by a key that is not the session's.
     * Section 6.3 puts the age before both verifies, so it is refused as
     * late: one of the journal's four rotate-late, not a bad signature. */
    CHECK(rotate_session(&d, &c, &k1) == 0, "rotate-late: session (late, bad signature)");
    g_rot_clock += 1001u;
    rl = build_rotate(rot, sizeof rot, c.hsid, 0u, 0u, HANDLE1, sizeof HANDLE1, &k3, &k2, &k2,
                      AUTHMSG_LABEL_ROTATE_OLD, AUTHMSG_LABEL_ROTATE_NEW);
    pl = exchange_record(&d, &c, rot, rl, pt, sizeof pt);
    CHECK(rl > 0 && pl > 0 && reply_error_code(pt, pl) == AUTHMSG_ERR_REJECTED && d.app.rotations == before,
          "rotate-late: a late ROTATE with a bad signature is REJECTED (F798)");
    client_close(&c);

    /* Exactly the window: accepted, so the bound is the window and no less. */
    CHECK(rotate_session(&d, &c, &k1) == 0, "rotate-late: session (at the window)");
    g_rot_clock += 1000u;
    rl = build_rotate(rot, sizeof rot, c.hsid, 0u, 0u, HANDLE1, sizeof HANDLE1, &k1, &k3, &k3,
                      AUTHMSG_LABEL_ROTATE_OLD, AUTHMSG_LABEL_ROTATE_NEW);
    pl = exchange_record(&d, &c, rot, rl, pt, sizeof pt);
    CHECK(rl > 0 && pl > 0 && authmsg_decode_rotate_ack(pt, pl, &ack) == AUTHMSG_OK && d.app.rotations == before + 1u,
          "rotate-late: a ROTATE exactly the window after its login code is acknowledged (F794)");
    client_close(&c);

    /* V4-367 (F797): no hook, the daemon's case. The window is judged on
     * authd_conn.c's own clock, not on the loop's pushed now_ms, which here
     * stands still as it does for a pass a slow handler made long. In time
     * first (the clock is a clock), then 1.2 s late with now_ms unmoved. */
    d.app.rotate_clock_ms = NULL;
    const uint64_t frozen = d.app.now_ms;
    CHECK(rotate_session(&d, &c, &k3) == 0, "rotate-late: session (real clock, in time)");
    rl = build_rotate(rot, sizeof rot, c.hsid, 0u, 0u, HANDLE1, sizeof HANDLE1, &k3, &k2, &k2,
                      AUTHMSG_LABEL_ROTATE_OLD, AUTHMSG_LABEL_ROTATE_NEW);
    pl = exchange_record(&d, &c, rot, rl, pt, sizeof pt);
    CHECK(rl > 0 && pl > 0 && authmsg_decode_rotate_ack(pt, pl, &ack) == AUTHMSG_OK && d.app.rotations == before + 2u,
          "rotate-late: with no hook, a ROTATE at once after its login code is acknowledged (F797)");
    client_close(&c);
    CHECK(rotate_session(&d, &c, &k2) == 0, "rotate-late: session (real clock, late)");
    /* V4-368 (F808): the whole 1.2 s, however often the sleep is woken. */
    struct timespec nap = { 1, 200000000L }, left;
    while (nanosleep(&nap, &left) != 0 && errno == EINTR) { nap = left; }   /* F812 */
    CHECK(d.app.now_ms == frozen, "rotate-late: nothing in this harness moved now_ms across the sleep (F797)");
    rl = build_rotate(rot, sizeof rot, c.hsid, 0u, 0u, HANDLE1, sizeof HANDLE1, &k2, &k4, &k4,
                      AUTHMSG_LABEL_ROTATE_OLD, AUTHMSG_LABEL_ROTATE_NEW);
    pl = exchange_record(&d, &c, rot, rl, pt, sizeof pt);
    CHECK(rl > 0 && pl > 0 && reply_error_code(pt, pl) == AUTHMSG_ERR_REJECTED && d.app.rotations == before + 2u,
          "rotate-late: with no hook, a ROTATE 1.2 s after its login code is REJECTED though now_ms stood still (F797)");
    client_close(&c);
    authd_log_init(stderr, AUTHD_LOG_ERROR);

    char *buf = NULL;
    long sz = 0;
    if (lf != NULL && fflush(lf) == 0 && fseek(lf, 0, SEEK_END) == 0 && (sz = ftell(lf)) > 0 &&
        fseek(lf, 0, SEEK_SET) == 0) {
        buf = (char *)calloc((size_t)sz + 1u, 1u);
        if (buf != NULL && fread(buf, 1u, (size_t)sz, lf) != (size_t)sz) { buf[0] = '\0'; }
    }
    CHECK(buf != NULL && strstr(buf, "detail=rotate-late") != NULL,
          "rotate-late: the journal names the refusal rotate-late (F794)");
    int nlate = 0;
    for (const char *q = buf; q != NULL && (q = strstr(q, "detail=rotate-late")) != NULL; q++) { nlate++; }
    CHECK(nlate == 4,
          "rotate-late: a late ROTATE with a bad signature is refused as late, before either signature is checked (F798)");
    free(buf);
    if (lf != NULL) { (void)fclose(lf); }
    mldsa_keypair_free(&k1); mldsa_keypair_free(&k2); mldsa_keypair_free(&k3); mldsa_keypair_free(&k4);
    daemon_stop(&d);
}

/* V4-396 (F644): per-handle daily rotation cap and bounded drop_tokens headroom. */
static void test_v396_rotate_cap(void)
{
    daemon_t d; client_t c;
    mldsa_keypair_t kp[8];
    CHECK(daemon_start(&d, 8, "rotcap.sqlite3") == 0, "rotcap: daemon starts");
    for (size_t i = 0; i < 8; i++) {
        CHECK(mldsa_keypair_generate(&kp[i]) == 0, "rotcap: key generated");
    }
    enroll(&d, HANDLE1, sizeof HANDLE1, &kp[0]);
    d.app.max_rotations_per_day = 2u;
    d.app.now_unix = 1700000000;

    uint8_t pt[AUTHD_MAX_RECORD];
    uint8_t rot[AUTHMSG_ROTATE_MAX_CONTENT];
    authmsg_rotate_ack_t ack;
    size_t rl = 0, pl = 0;
    size_t cur = 0;

    char lpath[512];
    snprintf(lpath, sizeof lpath, "%s/rotcap.log", g_dir);
    FILE *lf = fopen(lpath, "w+");
    if (lf != NULL) { authd_log_init(lf, AUTHD_LOG_INFO); }

    /* First 2 plain rotations succeed. */
    for (size_t i = 0; i < 2; i++) {
        CHECK(rotate_session(&d, &c, &kp[cur]) == 0, "rotcap: session (plain ok)");
        rl = build_rotate(rot, sizeof rot, c.hsid, 0u, 0u, HANDLE1, sizeof HANDLE1,
                          &kp[cur], &kp[cur + 1], &kp[cur + 1],
                          AUTHMSG_LABEL_ROTATE_OLD, AUTHMSG_LABEL_ROTATE_NEW);
        pl = exchange_record(&d, &c, rot, rl, pt, sizeof pt);
        CHECK(rl > 0 && pl > 0 && authmsg_decode_rotate_ack(pt, pl, &ack) == AUTHMSG_OK,
              "rotcap: rotation within daily cap succeeds (F644)");
        client_close(&c);
        cur++;
    }

    /* 3rd plain rotation is blocked with REJECTED and logged as rotate-limit. */
    const uint64_t rot_at_cap = d.app.rotations;
    CHECK(rotate_session(&d, &c, &kp[cur]) == 0, "rotcap: session (plain blocked)");
    rl = build_rotate(rot, sizeof rot, c.hsid, 0u, 0u, HANDLE1, sizeof HANDLE1,
                      &kp[cur], &kp[cur + 1], &kp[cur + 1],
                      AUTHMSG_LABEL_ROTATE_OLD, AUTHMSG_LABEL_ROTATE_NEW);
    pl = exchange_record(&d, &c, rot, rl, pt, sizeof pt);
    CHECK(rl > 0 && pl > 0 && reply_error_code(pt, pl) == AUTHMSG_ERR_REJECTED &&
          d.app.rotations == rot_at_cap,
          "rotcap: plain rotation at cap is refused AUTHMSG_ERR_REJECTED (F644)");
    client_close(&c);

    /* drop_tokens (--key-leaked) allows bounded +4 headroom (up to 6 total). */
    for (size_t i = 0; i < 4; i++) {
        CHECK(rotate_session(&d, &c, &kp[cur]) == 0, "rotcap: session (drop_tokens headroom)");
        rl = build_rotate(rot, sizeof rot, c.hsid,
                          AUTHMSG_FLAG_ROTATE_DROP_TOKENS, AUTHMSG_FLAG_ROTATE_DROP_TOKENS,
                          HANDLE1, sizeof HANDLE1, &kp[cur], &kp[cur + 1], &kp[cur + 1],
                          AUTHMSG_LABEL_ROTATE_OLD, AUTHMSG_LABEL_ROTATE_NEW);
        pl = exchange_record(&d, &c, rot, rl, pt, sizeof pt);
        CHECK(rl > 0 && pl > 0 && authmsg_decode_rotate_ack(pt, pl, &ack) == AUTHMSG_OK,
              "rotcap: drop_tokens rotation succeeds within bounded +4 headroom (F644)");
        client_close(&c);
        cur++;
    }

    /* At cap + 4 (= 6), even drop_tokens is refused. */
    const uint64_t rot_at_max = d.app.rotations;
    CHECK(rotate_session(&d, &c, &kp[cur]) == 0, "rotcap: session (drop_tokens blocked)");
    rl = build_rotate(rot, sizeof rot, c.hsid,
                      AUTHMSG_FLAG_ROTATE_DROP_TOKENS, AUTHMSG_FLAG_ROTATE_DROP_TOKENS,
                      HANDLE1, sizeof HANDLE1, &kp[cur], &kp[cur + 1], &kp[cur + 1],
                      AUTHMSG_LABEL_ROTATE_OLD, AUTHMSG_LABEL_ROTATE_NEW);
    pl = exchange_record(&d, &c, rot, rl, pt, sizeof pt);
    CHECK(rl > 0 && pl > 0 && reply_error_code(pt, pl) == AUTHMSG_ERR_REJECTED &&
          d.app.rotations == rot_at_max,
          "rotcap: drop_tokens rotation is blocked at cap + 4 (F644)");
    client_close(&c);

    /* After 24 h + 1 s, plain rotation is allowed again. */
    d.app.now_unix += 86401;
    d.app.now_ms += 86401000u;
    CHECK(rotate_session(&d, &c, &kp[cur]) == 0, "rotcap: session (after 24h)");
    rl = build_rotate(rot, sizeof rot, c.hsid, 0u, 0u, HANDLE1, sizeof HANDLE1,
                      &kp[cur], &kp[cur + 1], &kp[cur + 1],
                      AUTHMSG_LABEL_ROTATE_OLD, AUTHMSG_LABEL_ROTATE_NEW);
    pl = exchange_record(&d, &c, rot, rl, pt, sizeof pt);
    CHECK(rl > 0 && pl > 0 && authmsg_decode_rotate_ack(pt, pl, &ack) == AUTHMSG_OK &&
          d.app.rotations == rot_at_max + 1u,
          "rotcap: rotation succeeds again after 24 h window expires (F644)");
    client_close(&c);

    authd_log_init(stderr, AUTHD_LOG_ERROR);
    char *buf = NULL;
    long sz = 0;
    if (lf != NULL && fflush(lf) == 0 && fseek(lf, 0, SEEK_END) == 0 && (sz = ftell(lf)) > 0 &&
        fseek(lf, 0, SEEK_SET) == 0) {
        buf = (char *)calloc((size_t)sz + 1u, 1u);
        if (buf != NULL && fread(buf, 1u, (size_t)sz, lf) != (size_t)sz) { buf[0] = '\0'; }
    }
    int nlim = 0;
    for (const char *q = buf; q != NULL && (q = strstr(q, "detail=rotate-limit")) != NULL; q++) { nlim++; }
    CHECK(nlim == 2, "rotcap: journal logged detail=rotate-limit for both refused rotations (F644)");
    free(buf);
    if (lf != NULL) { (void)fclose(lf); }

    for (size_t i = 0; i < 8; i++) { mldsa_keypair_free(&kp[i]); }
    daemon_stop(&d);
}

/* A BYE is exactly one byte of content (its opcode). One with a byte after it
 * is refused as MALFORMED, not taken as a goodbye; V4-40's coverage run found
 * that refusal had never run. The well-formed BYE is test_login's. */
static void test_bye_length(void)
{
    daemon_t d; client_t c;
    mldsa_keypair_t k;
    CHECK(daemon_start(&d, 4, "byelen.sqlite3") == 0, "bye-length: daemon starts");
    CHECK(mldsa_keypair_generate(&k) == 0, "bye-length: key");
    enroll(&d, HANDLE1, sizeof HANDLE1, &k);
    CHECK(rotate_session(&d, &c, &k) == 0, "bye-length: an authenticated session");
    uint8_t bye[AUTHMSG_BYE_CONTENT_LEN + 1u];
    size_t bl = 0;
    CHECK(authmsg_encode_bye(bye, sizeof bye, &bl) == AUTHMSG_OK && bl == AUTHMSG_BYE_CONTENT_LEN, "bye-length: encode BYE");
    bye[bl] = 0x00u;
    uint8_t pt[AUTHD_MAX_RECORD];
    const size_t pl = exchange_record(&d, &c, bye, bl + 1u, pt, sizeof pt);
    CHECK(pl > 0 && reply_error_code(pt, pl) == AUTHMSG_ERR_MALFORMED,
          "bye-length: a BYE with a byte after its opcode is refused as MALFORMED, not taken as a goodbye");
    client_close(&c);
    mldsa_keypair_free(&k);
    daemon_stop(&d);
}

/* ---------------------------------------------- the journal holds no key */

/* sk_window_is_secret: F105's rule for which key windows count, in
 * key_windows.h (shared with test_authd_cli and envelope_key_scan, V4-27). */

/* scan_hit, span_t, in_spans, log_holds_window(_skip): tests/journal_scan.h
 * since V4-29, shared with test_authd_localapi, where the escaped id= field
 * joined hex and base64 among the forms looked for. */

/* An ML-DSA-65 signature is c~ (48) || z (5 x 640) || h (55 + 6). h is mostly
 * zero padding, and a window of zeros is evidence of nothing, so only c~ || z
 * is looked for: every byte of it is high-entropy. */
#define SIG_SCANNED (48u + 5u * 640u)
_Static_assert(SIG_SCANNED + 55u + 6u == MLDSA_SIGNATURE_MAX_BYTES, "ML-DSA-65: c~ || z || h");

/* Spec 15's never-list names key material, shared secrets, session keys,
 * signatures and nonces; only codes, tokens, tickets and the passphrase had
 * ever been searched for (V4-15c, CLAIMS D13). Here the journal is captured
 * across a login, a ROTATE and a BYE, and every secret the connection touched
 * is looked for in it -- the short-lived ones snapshotted by a stepwise
 * handshake before the library wipes them. */
static void test_journal_holds_no_key_material(void)
{
    char path[512];
    snprintf(path, sizeof path, "%s/journal.log", g_dir);
    FILE *lf = fopen(path, "w+");
    CHECK(lf != NULL, "journal: capture file");
    if (lf == NULL) { return; }

    daemon_t d;
    mldsa_keypair_t kp, new_kp;
    CHECK(daemon_start(&d, 4, "journal.sqlite3") == 0, "journal: daemon starts");
    CHECK(mldsa_keypair_generate(&kp) == 0 && mldsa_keypair_generate(&new_kp) == 0, "journal: keys");
    enroll(&d, HANDLE1, sizeof HANDLE1, &kp);
    authd_log_init(lf, AUTHD_LOG_INFO);

    static uint8_t ch[AUTHD_FRAME_MAX], sh[AUTHD_FRAME_MAX], ca[AUTHD_FRAME_MAX];
    size_t chl = 0, shl = 0, cal = 0;
    uint8_t x_priv[KEX_PRIVATE_KEY_BYTES], ss_kem[MLKEM_SHARED_SECRET_BYTES];
    uint8_t keys_c[64], keys_s[64];
    int snap_x = 0, snap_ss = 0, snap_keys = 0;
    /* V4-24a: the records on the wire and the payloads they carried, kept
     * for the scan (CLAIMS D13 had searched for neither). */
    static uint8_t code_rec[AUTHD_MAX_RECORD], code_pt[AUTHD_MAX_RECORD], rot[AUTHD_MAX_RECORD],
        rot_rec[AUTHD_MAX_RECORD], ack_rec[AUTHD_MAX_RECORD], ack[AUTHD_MAX_RECORD], bye_rec[AUTHD_MAX_RECORD];
    size_t code_n = 0, code_pl = 0, rl = 0, rot_n = 0, ack_n = 0, ackl = 0, bye_n = 0;

    client_t c;
    memset(&c, 0, sizeof c);
    keystore_init(&c.pins);
    CHECK(keystore_add(&c.pins, SERVER_ID, sizeof SERVER_ID, d.server_kp.public_key) == KEYSTORE_OK,
          "journal: pin the server");
    c.fd = dial(d.port);
    CHECK(c.fd >= 0 && PUMP_UNTIL(&d, evloop_active(&d.ev) >= 1u), "journal: connected");
    CHECK(handshake_initiator_init(&c.hs, HANDLE1, sizeof HANDLE1, &kp, &c.pins, SERVER_ID, sizeof SERVER_ID)
              == HANDSHAKE_OK &&
              handshake_initiator_create_client_hello(&c.hs, ch, sizeof ch, &chl) == HANDSHAKE_OK &&
              send_frame(c.fd, ch, chl) == 0,
          "journal: ClientHello sent");
    if (c.hs.eph.private_key != NULL) { memcpy(x_priv, c.hs.eph.private_key, sizeof x_priv); snap_x = 1; }
    CHECK(recv_frame(&d, c.fd, sh, sizeof sh, &shl) == 0, "journal: ServerHello received");
    for (size_t i = 0; i < d.nslots; i++) {   /* the responder's ss_kem lives until ClientAuth verifies */
        if (d.conns[i].stage == CONN_STAGE_AWAIT_CA && d.conns[i].hs.ss_kem != NULL) {
            memcpy(ss_kem, d.conns[i].hs.ss_kem, sizeof ss_kem);
            snap_ss = 1;
        }
    }
    CHECK(handshake_initiator_verify_server_hello(&c.hs, sh, shl) == HANDSHAKE_OK &&
              handshake_initiator_create_client_auth(&c.hs, ca, sizeof ca, &cal) == HANDSHAKE_OK &&
              send_frame(c.fd, ca, cal) == 0 && handshake_initiator_finish(&c.hs) == HANDSHAKE_OK &&
              handshake_get_handshake_id(&c.hs, c.hsid) == HANDSHAKE_OK,
          "journal: ClientAuth sent, handshake finished");
    session_limits_t lim;
    session_default_limits(&lim);
    lim.pad_bucket = 256u;
    CHECK(session_init_from_handshake(&c.sess, &c.hs, &lim, NULL, NULL) == SESSION_OK, "journal: session");
    CHECK(recv_frame(&d, c.fd, code_rec, sizeof code_rec, &code_n) == 0 &&
              session_open(&c.sess, code_rec, code_n, code_pt, sizeof code_pt, &code_pl) == SESSION_OK,
          "journal: the login code arrives");
    memcpy(keys_c, c.sess.keys, sizeof keys_c);
    for (size_t i = 0; i < d.nslots; i++) {
        if (d.conns[i].stage == CONN_STAGE_SERVING) { memcpy(keys_s, d.conns[i].sess.keys, sizeof keys_s); snap_keys = 1; }
    }
    CHECK(snap_x && snap_ss && snap_keys,
          "journal: the X25519 private key, the ML-KEM shared secret and both session keys were snapshotted");

    /* the ROTATE, then the BYE */
    {
        rl = build_rotate(rot, sizeof rot, c.hsid, 0u, 0u, HANDLE1, sizeof HANDLE1,
                          &kp, &new_kp, &new_kp, AUTHMSG_LABEL_ROTATE_OLD, AUTHMSG_LABEL_ROTATE_NEW);
        ackl = exchange_record_wire(&d, &c, rot, rl, rot_rec, &rot_n, ack_rec, &ack_n, ack, sizeof ack);
        CHECK(rl > 0 && ackl > 0 && reply_error_code(ack, ackl) == 0xfeu, "journal: the ROTATE is acknowledged");
        uint8_t bye[AUTHMSG_BYE_CONTENT_LEN];
        size_t bl = 0;
        CHECK(authmsg_encode_bye(bye, sizeof bye, &bl) == AUTHMSG_OK &&
                  session_seal(&c.sess, bye, bl, bye_rec, sizeof bye_rec, &bye_n) == SESSION_OK &&
                  send_frame(c.fd, bye_rec, bye_n) == 0 && PUMP_UNTIL(&d, evloop_active(&d.ev) == 0u),
              "journal: BYE closes the connection");
    }
    authd_log_init(stderr, AUTHD_LOG_ERROR);

    char *log = NULL;
    long sz = 0;
    if (fflush(lf) == 0 && fseek(lf, 0, SEEK_END) == 0 && (sz = ftell(lf)) > 0 && fseek(lf, 0, SEEK_SET) == 0) {
        log = (char *)calloc((size_t)sz + 1u, 1u);
        if (log != NULL && fread(log, 1u, (size_t)sz, lf) != (size_t)sz) { log[0] = '\0'; }
    }
    CHECK(log != NULL && strstr(log, "event=login-code-issued") != NULL && strstr(log, "event=rotate ") != NULL,
          "journal: it records the login and the rotation (the canary: not an empty log)");
    const size_t sig_len = MLDSA_SIGNATURE_MAX_BYTES;
    CHECK(log != NULL && shl > sig_len && cal > sig_len && chl > WIRE_NONCE_LEN &&
              !log_holds_window(log, "server sk", d.server_kp.secret_key, MLDSA_SECRET_KEY_BYTES, 1) &&
              !log_holds_window(log, "device sk", kp.secret_key, MLDSA_SECRET_KEY_BYTES, 1) &&
              !log_holds_window(log, "rotated-to sk", new_kp.secret_key, MLDSA_SECRET_KEY_BYTES, 1),
          "journal: no window of the server's, the device's or the rotated-to secret key");
    CHECK(log != NULL && !log_holds_window(log, "keys_c", keys_c, sizeof keys_c, 0) &&
              !log_holds_window(log, "keys_s", keys_s, sizeof keys_s, 0) &&
              !log_holds_window(log, "x_priv", x_priv, sizeof x_priv, 0) &&
              !log_holds_window(log, "ss_kem", ss_kem, sizeof ss_kem, 0),
          "journal: no window of either side's session keys, the X25519 private key or the ML-KEM shared secret");
    CHECK(log != NULL && !log_holds_window(log, "sig_B", sh + shl - sig_len, SIG_SCANNED, 0) &&
              !log_holds_window(log, "sig_A", ca + cal - sig_len, SIG_SCANNED, 0) &&
              !log_holds_window(log, "CH nonce", ch + chl - WIRE_NONCE_LEN, WIRE_NONCE_LEN, 0),
          "journal: no window of either signature or of the ClientHello's nonce");

    /* V4-24a. Every byte the connection put on the wire, and every payload a
     * record carried, decrypted -- in both directions. Two kinds of window
     * are not looked for: those wholly inside a signature's hint, mostly zero
     * padding and evidence of nothing (as above), and those wholly inside the
     * ROTATE_ACK's fp_new, which the journal records on purpose
     * (event=rotate-fp-new). BYE's payload is one byte, below any window;
     * its record is searched. */
    const size_t hint = sig_len - SIG_SCANNED;
    authmsg_rotate_t rm;
    memset(&rm, 0, sizeof rm);
    const int rot_ok = rl > 0 && authmsg_decode_rotate(rot, rl, &rm) == AUTHMSG_OK &&
                       rm.sig_old_len == sig_len && rm.sig_new_len == sig_len;
    authmsg_rotate_ack_t am;
    memset(&am, 0, sizeof am);
    const uint8_t *fp_at = (ackl > 0 && authmsg_decode_rotate_ack(ack, ackl, &am) == AUTHMSG_OK)
                               ? (const uint8_t *)memmem(ack, ackl, am.fp_new, sizeof am.fp_new) : NULL;
    const span_t sh_hint[1] = { { shl - hint, shl } };
    const span_t ca_hint[1] = { { cal - hint, cal } };
    span_t rot_hints[2] = { { 0, 0 }, { 0, 0 } };
    span_t ack_fp[1] = { { 0, 0 } };
    if (rot_ok) {
        const size_t o = (size_t)(rm.sig_old - rot), n2 = (size_t)(rm.sig_new - rot);
        rot_hints[0] = (span_t){ o + SIG_SCANNED, o + sig_len };
        rot_hints[1] = (span_t){ n2 + SIG_SCANNED, n2 + sig_len };
    }
    if (fp_at != NULL) {
        const size_t o = (size_t)(fp_at - ack);
        ack_fp[0] = (span_t){ o, o + sizeof am.fp_new };
    }
    CHECK(log != NULL && code_n > 0 && rot_n > 0 && ack_n > 0 && bye_n > 0 &&
              !log_holds_window_skip(log, "ClientHello", ch, chl, 0, NULL, 0u) &&
              !log_holds_window_skip(log, "ServerHello", sh, shl, 0, sh_hint, 1u) &&
              !log_holds_window_skip(log, "ClientAuth", ca, cal, 0, ca_hint, 1u) &&
              !log_holds_window(log, "the login-code record", code_rec, code_n, 0) &&
              !log_holds_window(log, "the ROTATE record", rot_rec, rot_n, 0) &&
              !log_holds_window(log, "the ROTATE_ACK record", ack_rec, ack_n, 0) &&
              !log_holds_window(log, "the BYE record", bye_rec, bye_n, 0),
          "journal: no window of any raw frame of the connection");
    CHECK(log != NULL && code_pl > 0 && rot_ok && fp_at != NULL &&
              !log_holds_window(log, "the login-code payload", code_pt, code_pl, 0) &&
              !log_holds_window_skip(log, "the ROTATE payload", rot, rl, 0, rot_hints, 2u) &&
              !log_holds_window_skip(log, "the ROTATE_ACK payload", ack, ackl, 0, ack_fp, 1u),
          "journal: no window of any decrypted payload");
    CHECK(log != NULL && rot_ok && !log_holds_window(log, "sig_old", rm.sig_old, SIG_SCANNED, 0) &&
              !log_holds_window(log, "sig_new", rm.sig_new, SIG_SCANNED, 0),
          "journal: no window of the ROTATE's own signatures");

    free(log);
    sodium_memzero(code_pt, sizeof code_pt);
    sodium_memzero(x_priv, sizeof x_priv);
    sodium_memzero(ss_kem, sizeof ss_kem);
    sodium_memzero(keys_c, sizeof keys_c);
    sodium_memzero(keys_s, sizeof keys_s);
    client_close(&c);
    mldsa_keypair_free(&kp);
    mldsa_keypair_free(&new_kp);
    daemon_stop(&d);
    (void)fclose(lf);
}

/* The login code must not reach the journal.
 *
 * This used to be argued rather than tested: authd_log.h had no function
 * taking a byte buffer, so the leak was said to be unrepresentable. V4-9a
 * added authd_log_fp(lvl, event, const uint8_t fp[32]) -- and in C that
 * parameter is a POINTER, while a login code is exactly 32 bytes, so
 * authd_log_fp(..., m.code) compiled and dumped it. The argument stopped being
 * true and nothing noticed, because it lived in prose. Now it is a check --
 * and since V4-21 (F41) the sink takes an authd_fp_t, so the leak needs an
 * explicit cast, which is the shape v49c W12 keeps for this check to kill. */
static void test_log_has_no_code(void)
{
    char path[512];
    snprintf(path, sizeof path, "%s/daemon.log", g_dir);
    FILE *lf = fopen(path, "w+");
    CHECK(lf != NULL, "logscan: capture file");
    if (lf == NULL) { return; }
    authd_log_init(lf, AUTHD_LOG_INFO);

    daemon_t d; client_t c;
    mldsa_keypair_t kp;
    CHECK(daemon_start(&d, 4, "logscan.sqlite3") == 0, "logscan: daemon starts");
    CHECK(mldsa_keypair_generate(&kp) == 0, "logscan: key");
    enroll(&d, HANDLE1, sizeof HANDLE1, &kp);
    CHECK(client_handshake(&d, &c, HANDLE1, sizeof HANDLE1, &kp) == 0, "logscan: handshake");

    uint8_t rec[AUTHD_MAX_RECORD], pt[AUTHD_MAX_RECORD];
    size_t n = 0, pl = 0;
    CHECK(recv_frame(&d, c.fd, rec, sizeof rec, &n) == 0, "logscan: login code");
    CHECK(session_open(&c.sess, rec, n, pt, sizeof pt, &pl) == SESSION_OK, "logscan: open it");
    authmsg_login_code_t m;
    CHECK(authmsg_decode_login_code(pt, pl, &m) == AUTHMSG_OK, "logscan: decode it");

    char hex[65];
    (void)sodium_bin2hex(hex, sizeof hex, m.code, sizeof m.code);
    fflush(lf);

    /* Present canary: the log DOES carry this connection's identity, so a
     * "code not found" result cannot be explained by an empty log. */
    long sz = 0;
    char *buf = NULL;
    if (fseek(lf, 0, SEEK_END) == 0 && (sz = ftell(lf)) > 0 && fseek(lf, 0, SEEK_SET) == 0) {
        buf = (char *)calloc((size_t)sz + 1u, 1u);
        if (buf != NULL && fread(buf, 1u, (size_t)sz, lf) != (size_t)sz) { buf[0] = '\0'; }
    }
    CHECK(buf != NULL && strstr(buf, "event=login") != NULL,
          "logscan: the log records the login (canary: it is not empty)");
    CHECK(buf != NULL && strstr(buf, hex) == NULL,
          "logscan: the login code never appears in the daemon's log");

    free(buf);
    sodium_memzero(&m, sizeof m);
    sodium_memzero(hex, sizeof hex);
    client_close(&c);
    mldsa_keypair_free(&kp);
    daemon_stop(&d);
    (void)fclose(lf);
    authd_log_init(stderr, AUTHD_LOG_ERROR);
}

/* V4-399 (F911): post-verify per-handle login rate limit returns sealed
 * ERROR(0x04) without issuing a login code, incrementing logins_issued, or
 * refunding the per-address rate-limit token. Spoofed/failed ClientAuth does
 * not consume the victim handle's budget; a second handle is unaffected. */
static void test_v399_login_ratelimit(void)
{
    static const uint8_t HANDLE2[] = { 'd','2','b','b' };
    daemon_t d;
    mldsa_keypair_t kp1, kp2, other;
    CHECK(daemon_start(&d, 8, "loginrl.sqlite3") == 0, "loginrl: daemon starts");
    CHECK(mldsa_keypair_generate(&kp1) == 0 &&
          mldsa_keypair_generate(&kp2) == 0 &&
          mldsa_keypair_generate(&other) == 0,
          "loginrl: keys generated");
    enroll(&d, HANDLE1, sizeof HANDLE1, &kp1);
    enroll(&d, HANDLE2, sizeof HANDLE2, &kp2);

    ratelimit_t rl;
    static ratelimit_entry_t rl_entries[RATELIMIT_ENTRIES];
    ratelimit_init(&rl, rl_entries, RATELIMIT_ENTRIES, 1u, 10u, 100u, 10u, d.app.now_ms);
    d.app.rl = &rl;
    CHECK(evloop_set_on_addr(&d.ev, authd_conn_on_addr) == 0, "loginrl: on_addr installed");

    d.app.max_logins_per_handle_per_min = 2u;
    authd_conn_init_login_limiter(&d.app);

    char lpath[512];
    snprintf(lpath, sizeof lpath, "%s/loginrl.log", g_dir);
    FILE *lf = fopen(lpath, "w+");
    if (lf != NULL) { authd_log_init(lf, AUTHD_LOG_WARN); }

    /* Spoofed/failed ClientAuth for HANDLE1 must NOT consume HANDLE1's budget. */
    {
        client_t c;
        CHECK(client_handshake(&d, &c, HANDLE1, sizeof HANDLE1, &other) == 0,
              "loginrl: spoofed ClientAuth sent");
        CHECK(PUMP_UNTIL(&d, evloop_active(&d.ev) == 0u),
              "loginrl: spoofed ClientAuth closed by daemon");
        client_close(&c);
        CHECK(d.app.logins_issued == 0u && d.app.logins_rate_limited == 0u && rl.refunded == 0u,
              "loginrl: failed ClientAuth does not consume login budget or refund (F911)");
    }

    /* First 2 verified logins for HANDLE1 succeed and are refunded. */
    for (size_t i = 0; i < 2; i++) {
        client_t c;
        uint8_t rec[AUTHD_MAX_RECORD], pt[AUTHD_MAX_RECORD];
        size_t rec_len = 0, pt_len = 0;
        authmsg_login_code_t m;
        CHECK(client_handshake(&d, &c, HANDLE1, sizeof HANDLE1, &kp1) == 0 &&
              recv_frame(&d, c.fd, rec, sizeof rec, &rec_len) == 0 &&
              session_open(&c.sess, rec, rec_len, pt, sizeof pt, &pt_len) == SESSION_OK &&
              authmsg_decode_login_code(pt, pt_len, &m) == AUTHMSG_OK,
              "loginrl: login within per-handle limit issues LOGIN_CODE (F911)");
        client_close(&c);
        CHECK(PUMP_UNTIL(&d, evloop_active(&d.ev) == 0u), "loginrl: allowed slot closed");
    }
    CHECK(d.app.logins_issued == 2u && d.app.logins_rate_limited == 0u && rl.refunded == 2u,
          "loginrl: allowed logins incremented logins_issued and refunded tokens (F911)");

    /* 3rd verified login for HANDLE1 is refused with sealed ERROR(0x04),
     * no login code, no logins_issued bump, and no refund. */
    {
        client_t c;
        uint8_t rec[AUTHD_MAX_RECORD], pt[AUTHD_MAX_RECORD];
        size_t rec_len = 0, pt_len = 0;
        const uint64_t fail_before = d.app.handshakes_failed;
        CHECK(client_handshake(&d, &c, HANDLE1, sizeof HANDLE1, &kp1) == 0 &&
              recv_frame(&d, c.fd, rec, sizeof rec, &rec_len) == 0 &&
              session_open(&c.sess, rec, rec_len, pt, sizeof pt, &pt_len) == SESSION_OK,
              "loginrl: 3rd login receives a sealed record");
        CHECK(reply_error_code(pt, pt_len) == AUTHMSG_ERR_RATE_LIMITED,
              "loginrl: 3rd login answered sealed ERROR(0x04) AUTHMSG_ERR_RATE_LIMITED (F911)");
        CHECK(d.app.logins_issued == 2u && d.app.logins_rate_limited == 1u &&
              d.app.handshakes_failed == fail_before + 1u && rl.refunded == 2u,
              "loginrl: rate-limited login issues no code, bumps counter, and does not refund (F911)");
        client_close(&c);
        CHECK(PUMP_UNTIL(&d, evloop_active(&d.ev) == 0u), "loginrl: limited slot closed");
    }

    /* A second distinct handle is unaffected. */
    {
        client_t c;
        uint8_t rec[AUTHD_MAX_RECORD], pt[AUTHD_MAX_RECORD];
        size_t rec_len = 0, pt_len = 0;
        authmsg_login_code_t m;
        CHECK(client_handshake(&d, &c, HANDLE2, sizeof HANDLE2, &kp2) == 0 &&
              recv_frame(&d, c.fd, rec, sizeof rec, &rec_len) == 0 &&
              session_open(&c.sess, rec, rec_len, pt, sizeof pt, &pt_len) == SESSION_OK &&
              authmsg_decode_login_code(pt, pt_len, &m) == AUTHMSG_OK,
              "loginrl: second distinct handle still logs in while HANDLE1 is capped (F911)");
        client_close(&c);
        CHECK(PUMP_UNTIL(&d, evloop_active(&d.ev) == 0u), "loginrl: HANDLE2 slot closed");
    }
    CHECK(d.app.logins_issued == 3u && rl.refunded == 3u,
          "loginrl: HANDLE2 login issued and refunded (F911)");

    /* After 60 s window expires, HANDLE1 may log in again. */
    d.app.now_ms += (uint64_t)AUTHD_HANDLE_LOGIN_WINDOW_MS;
    {
        client_t c;
        uint8_t rec[AUTHD_MAX_RECORD], pt[AUTHD_MAX_RECORD];
        size_t rec_len = 0, pt_len = 0;
        authmsg_login_code_t m;
        CHECK(client_handshake(&d, &c, HANDLE1, sizeof HANDLE1, &kp1) == 0 &&
              recv_frame(&d, c.fd, rec, sizeof rec, &rec_len) == 0 &&
              session_open(&c.sess, rec, rec_len, pt, sizeof pt, &pt_len) == SESSION_OK &&
              authmsg_decode_login_code(pt, pt_len, &m) == AUTHMSG_OK,
              "loginrl: HANDLE1 logs in again after 60 s window (F911)");
        client_close(&c);
        CHECK(PUMP_UNTIL(&d, evloop_active(&d.ev) == 0u), "loginrl: post-window slot closed");
    }

    authd_log_init(stderr, AUTHD_LOG_ERROR);
    char *buf = NULL;
    long sz = 0;
    if (lf != NULL && fflush(lf) == 0 && fseek(lf, 0, SEEK_END) == 0 && (sz = ftell(lf)) > 0 &&
        fseek(lf, 0, SEEK_SET) == 0) {
        buf = (char *)calloc((size_t)sz + 1u, 1u);
        if (buf != NULL && fread(buf, 1u, (size_t)sz, lf) != (size_t)sz) { buf[0] = '\0'; }
    }
    CHECK(buf != NULL && strstr(buf, "event=login-rate-limited") != NULL,
          "loginrl: journal logged WARN event=login-rate-limited (F911)");
    free(buf);
    if (lf != NULL) { (void)fclose(lf); }
    mldsa_keypair_free(&kp1);
    mldsa_keypair_free(&kp2);
    mldsa_keypair_free(&other);
    daemon_stop(&d);
}

int main(void)
{
    /* Unbuffered, so every PASS/FAIL line already reported survives even if a
     * later check crashes the process. Under ctest stdout is a pipe and fully
     * buffered, and Linux ASan exits without flushing it: v52's P4 lost its
     * named failure that way on the nightly while macOS kept it. */
    setvbuf(stdout, NULL, _IONBF, 0);
    if (sodium_init() < 0) { printf("FAIL: sodium_init\n"); return 1; }
    authd_log_init(stderr, AUTHD_LOG_ERROR);   /* keep daemon chatter out of the output */
    /* mkdtemp, not a pid-keyed name (audit F114): a run that crashes leaves its
     * directory behind, and a later run that drew the same pid stopped at once. */
    snprintf(g_dir, sizeof g_dir, "authd-conn-XXXXXX");
    if (mkdtemp(g_dir) == NULL) { printf("FAIL: mkdtemp\n"); return 1; }

    test_login();
    test_uniform_responder();
    test_client_auth_failure_closes();
    test_revoked();
    test_pin_clock_resolution();
    test_pin_floor();
    test_not_permitted();
    test_rotate();
    test_rotate_drop_tokens();
    test_rotate_late();
    test_v396_rotate_cap();
    test_v399_login_ratelimit();
    test_bye_length();
    test_journal_holds_no_key_material();
    test_log_has_no_code();
    test_pin_lookup();
    test_wipe_on_close();
    test_abandoned_handshake_frees_ledger();

    { char cmd[512]; snprintf(cmd, sizeof cmd, "rm -rf '%s'", g_dir);
      /* Best-effort cleanup. The result IS consumed: gcc declares system()
       * warn_unused_result and a (void) cast does not silence it -- the same
       * portability trap V4-5 fixed for symlink() (audit finding F0). */
      if (system(cmd) != 0) { /* the scratch dir outlives the run; harmless */ } }
    printf("%s: test_authd_conn (%d checks)\n", g_fail ? "FAIL" : "PASS", g_checks);
    return g_fail ? 1 : 0;
}
