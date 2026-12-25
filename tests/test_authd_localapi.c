/*
 * V4-9a: the local socket protocol (spec §8), tokens (§11) and the revocation
 * that reaches live sessions (Req 9).
 *
 * The daemon runs in-process via tests/authd_harness.h -- the same assembly
 * authd_main.c performs -- so the test owns the clock and can drive token
 * expiry, idle windows and the sweep exactly rather than by sleeping.
 *
 * The habits that earned their place in V4-8: pump-until-condition, never a
 * fixed count; and a present canary before every absence check.
 */
#include <poll.h>
#include <time.h>
#include <stdio.h>
#include <stdlib.h>
#include <errno.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>

#include <sqlite3.h>

#include "authd_harness.h"
#include "authmsg.h"
#include "journal_scan.h"

static int g_fail = 0;
static int g_checks = 0;
static void check(int ok, const char *what)
{
    g_checks++;
    if (!ok) { printf("FAIL: %s\n", what); g_fail = 1; }
}
#define CHECK(c, what) check((c) ? 1 : 0, (what))

static char g_dir[256];

static const uint8_t U1[]      = { 'u','1' };
static const uint8_t HANDLE1[] = { 'd','1','a','a' };

/* hex helpers for building request lines */
static void hx(char *out, size_t cap, const uint8_t *p, size_t n) { h_hex(out, cap, p, n); }

static int starts(const char *s, const char *p) { return strncmp(s, p, strlen(p)) == 0; }

/* Enrolls a device through the store directly (the API path is tested
 * separately) and returns its keypair. */
static void enroll_direct(h_daemon_t *d, const uint8_t *handle, size_t hl, mldsa_keypair_t *kp)
{
    CHECK(mldsa_keypair_generate(kp) == 0, "fixture: device key");
    (void)store_add_user(d->store, U1, sizeof U1, STORE_ROLE_USER);
    CHECK(store_enroll_device(d->store, handle, hl, U1, sizeof U1,
                              kp->public_key, "site", "test", NULL, 0) == STORE_OK,
          "fixture: enroll");
}

/* The store's bytes as they are on disk: the database AND its WAL. In WAL mode
 * a just-written row is in the -wal file, so reading the database alone would
 * be a vacuous pass -- the recovery scan below failed exactly that way when it
 * was written, which is why every scan here carries a present canary. */
static char g_blob[8u * 1024u * 1024u];

static size_t read_store_files(const char *db, char *blob, size_t cap)
{
    size_t got = 0;
    const char *sfx[] = { "", "-wal" };
    for (size_t k = 0; k < 2u; k++) {
        char path[512];
        snprintf(path, sizeof path, "%s/%s%s", g_dir, db, sfx[k]);
        FILE *f = fopen(path, "rb");
        if (f == NULL) { continue; }
        got += fread(blob + got, 1, cap - got - 1u, f);
        fclose(f);
    }
    blob[got] = '\0';
    return got;
}

/* Req 4 for a 32-byte secret (a login code, a token, a ticket): the store
 * keeps only its SHA-256. Absent: every 16-byte window of the raw bytes, every
 * 32-character window of the hex in lower AND upper case, and every 12-byte
 * window in standard and URL-safe base64 -- the journal scans' encodings
 * (test_authd_conn's log_holds_window), added here in V4-22a (CLAIMS D4) --
 * so half a secret parked in some other column is found too, in the text
 * forms a careless write would use. */
static int secret_absent(const char *blob, size_t n, const uint8_t secret[32])
{
    for (size_t i = 0; i + 16u <= 32u; i++) {
        if (memmem(blob, n, secret + i, 16u) != NULL) { return 0; }
    }
    char hex[65], up[65];
    hx(hex, sizeof hex, secret, 32u);
    for (size_t i = 0; i < sizeof up; i++) {
        up[i] = (hex[i] >= 'a' && hex[i] <= 'f') ? (char)(hex[i] - 'a' + 'A') : hex[i];
    }
    for (size_t i = 0; i + 32u <= 64u; i++) {
        if (memmem(blob, n, hex + i, 32u) != NULL || memmem(blob, n, up + i, 32u) != NULL) { return 0; }
    }
    char b64[32];
    for (size_t w = 0; w + 12u <= 32u; w++) {
        (void)sodium_bin2base64(b64, sizeof b64, secret + w, 12u, sodium_base64_VARIANT_ORIGINAL_NO_PADDING);
        if (memmem(blob, n, b64, 16u) != NULL) { return 0; }
        (void)sodium_bin2base64(b64, sizeof b64, secret + w, 12u, sodium_base64_VARIANT_URLSAFE_NO_PADDING);
        if (memmem(blob, n, b64, 16u) != NULL) { return 0; }
    }
    return 1;
}

/* A backup is the credential database again (VACUUM INTO copies every row),
 * so Req 4 holds for it too (V4-22a, CLAIMS D4). Writes one next to the store
 * and reads it back the way read_store_files reads the store; a fresh name
 * each time, since store_backup refuses to overwrite. */
static size_t backup_and_read(h_daemon_t *d, const char *name, char *blob, size_t cap)
{
    char path[512];
    snprintf(path, sizeof path, "%s/%s", g_dir, name);
    if (store_backup(d->store, path) != STORE_OK) { blob[0] = '\0'; return 0; }
    return read_store_files(name, blob, cap);
}

/* The present canary for secret_absent: the SHA-256 the store should hold. */
static int secret_hash_present(const char *blob, size_t n, const uint8_t secret[32])
{
    uint8_t h[crypto_hash_sha256_BYTES];
    crypto_hash_sha256(h, secret, 32u);
    return memmem(blob, n, h, sizeof h) != NULL;
}

/* Live connections, counted by owner. SERVING only: a closed slot is FREE. */
static size_t serving_for(const h_daemon_t *d, const uint8_t *user, size_t user_len)
{
    size_t n = 0;
    for (size_t i = 0; i < d->nslots; i++) {
        const authd_conn_t *c = &d->conns[i];
        if (c->stage == CONN_STAGE_SERVING && c->user_id_len == user_len &&
            memcmp(c->user_id, user, user_len) == 0) {
            n++;
        }
    }
    return n;
}

/* ------------------------------------------------------------- grammar */

static void test_grammar(void)
{
    h_daemon_t d;
    CHECK(h_start(&d, g_dir, "grammar.sqlite3", 1) == 0, "grammar: daemon starts");
    int fd = h_dial_unix(d.site_path);
    CHECK(fd >= 0, "grammar: connect to site.sock");

    char resp[16384];
    CHECK(h_local_cmd(&d, fd, "PING", resp, sizeof resp) == 0 && starts(resp, "OK version=1 schema=1"),
          "grammar: PING answers OK with version and schema");

    CHECK(h_local_cmd(&d, fd, "NOSUCHCOMMAND", resp, sizeof resp) == 0 &&
          starts(resp, "ERR code=not-permitted"),
          "grammar: an unknown command is refused");
    CHECK(h_local_cmd(&d, fd, "PING extra=1", resp, sizeof resp) == 0 && starts(resp, "ERR code=malformed"),
          "grammar: a key on a command that takes none is malformed");
    CHECK(h_local_cmd(&d, fd, "VERIFY", resp, sizeof resp) == 0 && starts(resp, "ERR code=malformed"),
          "grammar: a missing required key is malformed");
    CHECK(h_local_cmd(&d, fd, "VERIFY token=zz", resp, sizeof resp) == 0 && starts(resp, "ERR code=malformed"),
          "grammar: a non-hex value is malformed");
    CHECK(h_local_cmd(&d, fd, "VERIFY token=abc", resp, sizeof resp) == 0 && starts(resp, "ERR code=malformed"),
          "grammar: an odd-length hex value is malformed");
    /* Both of the next two use a WELL-FORMED token, so the duplication (resp.
     * the unknown key) is the only thing wrong with the request. With a short
     * value the answer would be `malformed` for the value's sake and the check
     * would pass even if the rule were removed -- which is exactly what the
     * first version did, and both mutations survived it. */
    {
        static const char T64[] = "VERIFY token="
            "0000000000000000000000000000000000000000000000000000000000000000";
        char line[512];
        snprintf(line, sizeof line, "%s token="
                 "1111111111111111111111111111111111111111111111111111111111111111", T64);
        CHECK(h_local_cmd(&d, fd, line, resp, sizeof resp) == 0 && starts(resp, "ERR code=malformed"),
              "grammar: a duplicate key is malformed");
        /* the same request WITHOUT the duplicate is refused for a different
         * reason, which is what makes the check above discriminating */
        CHECK(h_local_cmd(&d, fd, T64, resp, sizeof resp) == 0 && starts(resp, "ERR code=unknown"),
              "grammar: the same token alone is merely unknown (canary for the check above)");

        snprintf(line, sizeof line, "%s nosuchkey=aa", T64);
        CHECK(h_local_cmd(&d, fd, line, resp, sizeof resp) == 0 && starts(resp, "ERR code=malformed"),
              "grammar: an unknown key is malformed, not ignored");
    }
    CHECK(h_local_cmd(&d, fd, "LOGOUT token=", resp, sizeof resp) == 0 && starts(resp, "ERR code=malformed"),
          "grammar: an empty value is refused where the key requires bytes");

    /* The 8192-byte line cap, from both sides. */
    {
        char big[9000];
        memset(big, 'a', sizeof big);
        /* a line that is long but still terminates under the cap */
        size_t under = 8000;
        big[under] = '\0';
        char req[9100];
        snprintf(req, sizeof req, "VERIFY token=%s", big);
        CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "ERR code=malformed"),
              "grammar: a long-but-legal line is parsed (and refused on its value)");
        (void)close(fd);

        /* over the cap: the connection is dropped rather than answered */
        fd = h_dial_unix(d.site_path);
        CHECK(fd >= 0, "grammar: reconnect for the over-cap case");
        memset(big, 'a', sizeof big);
        const size_t over = 8600;
        CHECK(h_write_all(&d, fd, "VERIFY token=", 13) == 0, "grammar: send the over-cap prefix");
        CHECK(h_write_all(&d, fd, big, over) == 0, "grammar: send over-cap bytes with no LF");
        CHECK(H_PUMP_UNTIL(&d, evloop_local_active(&d.ev) == 0u),
              "grammar: a line over 8192 bytes closes the connection");
    }
    (void)close(fd);
    h_stop(&d);
}

/* --------------------------------------------- the two sockets and Req 11 */

static void test_two_tables(void)
{
    h_daemon_t d;
    CHECK(h_start(&d, g_dir, "tables.sqlite3", 1) == 0, "tables: daemon starts");
    char resp[16384];

    int site = h_dial_unix(d.site_path);
    int adm  = h_dial_unix(d.admin_path);
    CHECK(site >= 0 && adm >= 0, "tables: both sockets accept a connection");

    /* Present canary: the site socket DOES serve its own table. */
    CHECK(h_local_cmd(&d, site, "PING", resp, sizeof resp) == 0 && starts(resp, "OK"),
          "tables: the site socket serves site commands (canary)");

    CHECK(h_local_cmd(&d, site, "LIST-USERS", resp, sizeof resp) == 0 &&
          starts(resp, "ERR code=not-permitted"),
          "tables: an ADMIN command on site.sock is refused (Req 11, by construction)");
    CHECK(h_local_cmd(&d, adm, "LIST-USERS", resp, sizeof resp) == 0 && starts(resp, "OK count="),
          "tables: the same command on admin.sock is served");
    CHECK(h_local_cmd(&d, site, "ENROLL-OPERATOR", resp, sizeof resp) == 0 &&
          starts(resp, "ERR code=not-permitted"),
          "tables: ENROLL-OPERATOR is unreachable from the site socket");

    /* Refusal is indistinguishable from an unknown command, so the site socket
     * is not an oracle for which admin commands exist. */
    char a[64], b[64];
    CHECK(h_local_cmd(&d, site, "LIST-USERS", a, sizeof a) == 0 &&
          h_local_cmd(&d, site, "NOSUCHTHING", b, sizeof b) == 0 && strcmp(a, b) == 0,
          "tables: an admin command and a nonsense command give the SAME answer");

    /* V4-321, review 72: EVERY administrative command, by name. The two
     * checks above name two of the six; a single row added to the site's
     * table by mistake passed them. Each answers exactly as a nonsense
     * command does. */
    { static const char *const ADMIN_ONLY[] = { "ENROLL-OPERATOR", "DISABLE-USER", "ENABLE-USER",
                                                "LIST-USERS", "AUDIT-TAIL", "BACKUP" };
      int all = 1;
      for (size_t i = 0; i < sizeof ADMIN_ONLY / sizeof ADMIN_ONLY[0]; i++) {
          char got[64];
          if (h_local_cmd(&d, site, ADMIN_ONLY[i], got, sizeof got) != 0 || strcmp(got, b) != 0) {
              all = 0;
              printf("  %s on site.sock answered: %s", ADMIN_ONLY[i], got);
          }
      }
      CHECK(all, "tables: each of the six administrative commands is refused on site.sock as a nonsense command is (Req 11)"); }

    (void)close(site); (void)close(adm);
    h_stop(&d);
}

/* V4-94 (erratum 73): one request in flight on the site socket. Two lines in
 * ONE write -- what a site that forwards a line break inside a value sends
 * (F178) -- get one refusal and a closed connection; the admin socket and a
 * lock-step site are unaffected. */
static int read_to_eof(h_daemon_t *d, int fd, char *out, size_t cap, int *eof)
{
    size_t got = 0;
    out[0] = '\0';
    *eof = 0;
    for (int i = 0; i < 5000; i++) {
        h_tick(d);
        char buf[512];
        const ssize_t r = recv(fd, buf, sizeof buf, MSG_DONTWAIT);
        if (r > 0) {
            if (got + (size_t)r >= cap) { return -1; }
            memcpy(out + got, buf, (size_t)r);
            got += (size_t)r;
            out[got] = '\0';
        } else if (r == 0) {
            *eof = 1;
            return 0;
        }
    }
    return 0;
}

static void test_pipelined(void)
{
    h_daemon_t d;
    CHECK(h_start(&d, g_dir, "pipe.sqlite3", 1) == 0, "pipelined: daemon starts");
    char resp[4096];
    int eof = 0;

    int site = h_dial_unix(d.site_path);
    CHECK(site >= 0 && h_write_all(&d, site, "PING\nPING\n", 10) == 0,
          "pipelined: two requests in one write to site.sock");
    CHECK(read_to_eof(&d, site, resp, sizeof resp, &eof) == 0 && strcmp(resp, "ERR code=pipelined\n") == 0,
          "pipelined: site.sock answers ONE refusal, ERR code=pipelined, and runs neither line");
    CHECK(eof, "pipelined: ...and closes the connection");
    if (site >= 0) { (void)close(site); }

    /* F333: a first line whose newline is the last byte of one of the
     * daemon's reads. The loop reads 4096 bytes a turn, so with a first line
     * of exactly 4096 bytes (or 8192, the longest line there is) nothing of
     * the second line is in the buffer when the first is served, and "bytes
     * already buffered behind this line" saw a lock-step peer. The length of
     * a value is the sender's to choose. 4095 and 4097 were always refused. */
    {
        static const size_t firsts[] = { 4095u, 4096u, 4097u, 8192u };
        static char two[8192 + 8];
        for (size_t i = 0; i < sizeof firsts / sizeof firsts[0]; i++) {
            const size_t n = firsts[i];
            memcpy(two, "PING x=", 7);
            memset(two + 7, 'a', n - 8u);
            two[n - 1u] = '\n';
            memcpy(two + n, "PING\n", 5);
            site = h_dial_unix(d.site_path);
            eof = 0;
            resp[0] = '\0';
            const int sent = (site >= 0) ? h_write_all(&d, site, two, n + 5u) : -1;
            const int got = (sent == 0) ? read_to_eof(&d, site, resp, sizeof resp, &eof) : -1;
            char what[160];
            snprintf(what, sizeof what,
                     "pipelined: a %zu-byte first line and a second in one write get ONE refusal, pipelined, and EOF",
                     n);
            CHECK(got == 0 && strcmp(resp, "ERR code=pipelined\n") == 0 && eof, what);
            if (site >= 0) { (void)close(site); }
        }
    }

    site = h_dial_unix(d.site_path);
    CHECK(site >= 0 && h_local_cmd(&d, site, "PING", resp, sizeof resp) == 0 && starts(resp, "OK") &&
          h_local_cmd(&d, site, "PING", resp, sizeof resp) == 0 && starts(resp, "OK"),
          "pipelined: a lock-step site, one request per reply, is served (canary)");
    if (site >= 0) { (void)close(site); }
    /* A peer that sends one request and closes its side at once has sent
     * nothing more: the end of the stream is not a second request. */
    site = h_dial_unix(d.site_path);
    eof = 0;
    CHECK(site >= 0 && h_write_all(&d, site, "PING\n", 5) == 0 && shutdown(site, SHUT_WR) == 0 &&
          read_to_eof(&d, site, resp, sizeof resp, &eof) == 0 && starts(resp, "OK version="),
          "pipelined: one request followed at once by the peer's close is served, not refused");
    if (site >= 0) { (void)close(site); }

    int adm = h_dial_unix(d.admin_path);
    CHECK(adm >= 0 && h_write_all(&d, adm, "PING\nPING\n", 10) == 0,
          "pipelined: two requests in one write to admin.sock");
    size_t ok = 0;
    for (int i = 0; i < 5000 && ok < 2u; i++) {
        h_tick(&d);
        char buf[512];
        const ssize_t r = recv(adm, buf, sizeof buf - 1u, MSG_DONTWAIT);
        if (r > 0) {
            buf[r] = '\0';
            for (const char *q = buf; (q = strstr(q, "OK version=")) != NULL; q++) { ok++; }
        } else if (r == 0) { break; }
    }
    CHECK(ok == 2u, "pipelined: admin.sock still serves both, in turn (the operator's tools are not affected)");
    if (adm >= 0) { (void)close(adm); }
    h_stop(&d);
}

/* ------------------------------------------------- exchange, verify, tokens */

static void test_exchange_verify(void)
{
    h_daemon_t d;
    mldsa_keypair_t kp;
    CHECK(h_start(&d, g_dir, "exch.sqlite3", 1) == 0, "exch: daemon starts");
    enroll_direct(&d, HANDLE1, sizeof HANDLE1, &kp);

    h_client_t c;
    uint8_t code[32];
    CHECK(h_login(&d, &c, HANDLE1, sizeof HANDLE1, &kp) == 0, "exch: login");
    CHECK(h_get_login_code(&d, &c, code) == 0, "exch: login code received");

    int fd = h_dial_unix(d.site_path);
    CHECK(fd >= 0, "exch: connect to site.sock");

    char hexcode[80], req[512], resp[16384];
    hx(hexcode, sizeof hexcode, code, sizeof code);

    /* wrong state first: the code must survive a failed exchange */
    snprintf(req, sizeof req, "EXCHANGE code=%s state=6f74686572", hexcode);   /* "other" */
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "ERR code=state-mismatch"),
          "exch: a code presented with the WRONG state is refused (login-CSRF binding)");

    snprintf(req, sizeof req, "EXCHANGE code=%s state=", hexcode);
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "OK token="),
          "exch: the right (empty) state yields a token");

    /* pull the token out of the reply */
    char token_hex[80] = {0};
    { const char *p = strstr(resp, "token=");
      CHECK(p != NULL, "exch: the reply carries a token");
      if (p != NULL) { sscanf(p + 6, "%79[0-9a-f]", token_hex); } }
    CHECK(strlen(token_hex) == 64u, "exch: the token is 32 bytes of hex");
    CHECK(strstr(resp, "role=user") != NULL, "exch: the reply names the role");

    /* Req 4 (CLAIMS D4): the store holds the login code and the live token
     * only as SHA-256 -- which the canary checks first, so an empty read
     * cannot pass for a clean one. */
    { uint8_t token[32];
      size_t tl = 0;
      CHECK(sodium_hex2bin(token, sizeof token, token_hex, strlen(token_hex), NULL, &tl, NULL) == 0 &&
            tl == 32u, "exch: the token decodes");
      const size_t n = read_store_files("exch.sqlite3", g_blob, sizeof g_blob);
      CHECK(secret_hash_present(g_blob, n, code) && secret_hash_present(g_blob, n, token),
            "exch: the store holds the SHA-256 of the login code and of the token (the present canary)");
      CHECK(secret_absent(g_blob, n, code), "exch: the plaintext login code is NOT in the store (Req 4)");
      CHECK(secret_absent(g_blob, n, token), "exch: the plaintext token is NOT in the store (Req 4)");
      const size_t nb = backup_and_read(&d, "exch-backup.sqlite3", g_blob, sizeof g_blob);
      CHECK(secret_hash_present(g_blob, nb, code) && secret_hash_present(g_blob, nb, token),
            "exch: a backup holds the same two SHA-256s (the present canary)");
      CHECK(secret_absent(g_blob, nb, code) && secret_absent(g_blob, nb, token),
            "exch: neither plaintext is in a backup of the store (Req 4)");
      sodium_memzero(token, sizeof token); }

    /* single use */
    snprintf(req, sizeof req, "EXCHANGE code=%s state=", hexcode);
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "ERR code=used"),
          "exch: a code is single-use, and says so");

    /* an unknown code is distinguishable from a used one */
    { uint8_t other[32]; memset(other, 0xAB, sizeof other);
      char oh[80]; hx(oh, sizeof oh, other, sizeof other);
      snprintf(req, sizeof req, "EXCHANGE code=%s state=", oh);
      CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "ERR code=unknown"),
            "exch: an unknown code is reported as unknown, not as used"); }

    /* VERIFY */
    snprintf(req, sizeof req, "VERIFY token=%s", token_hex);
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "OK user="),
          "verify: a fresh token verifies");
    CHECK(strstr(resp, "handle=") != NULL && strstr(resp, "expires=") != NULL,
          "verify: the reply carries the handle and expiry");

    /* The idle window, with its lower bound -- and, crucially, a point that
     * ONLY a token whose window was actually slid can survive.
     *
     * Advancing past the original window and asserting expiry proves nothing:
     * an unrefreshed token expires there too. The distinguishing moment is
     * AFTER the original window but INSIDE the refreshed one. */
    d.app.now_unix += (int64_t)TOKEN_IDLE_TTL_USER_S - 5;
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "OK user="),
          "verify: the token is STILL valid just before its idle window ends");
    d.app.now_unix += 100;   /* past the ORIGINAL window, inside the refreshed one */
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "OK user="),
          "verify: the token survives past its ORIGINAL idle window, so VERIFY really slid it");
    d.app.now_unix += (int64_t)TOKEN_IDLE_TTL_USER_S + 5;   /* past the refreshed window too */
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "ERR code=idle-expired"),
          "verify: once the idle window passes, the token is idle-expired");

    /* LOGOUT reports what it did */
    CHECK(h_local_cmd(&d, fd, "LOGOUT token=00", resp, sizeof resp) == 0 &&
          starts(resp, "ERR code=malformed"), "logout: a short token is malformed");
    { char lo[512];
      snprintf(lo, sizeof lo, "LOGOUT token=%s", token_hex);
      CHECK(h_local_cmd(&d, fd, lo, resp, sizeof resp) == 0 && starts(resp, "OK deleted=1"),
            "logout: deletes the token and reports deleted=1");
      CHECK(h_local_cmd(&d, fd, lo, resp, sizeof resp) == 0 && starts(resp, "OK deleted=0"),
            "logout: a second logout reports deleted=0"); }

    (void)close(fd);
    h_client_close(&c);
    mldsa_keypair_free(&kp);
    h_stop(&d);
}

/* A login code expires 60 s after it is issued (Req 5), and it is the STORE
 * that refuses it at EXCHANGE -- before V4-15a the only check was the TTL
 * LOGIN_CODE advertises on the wire (CLAIMS D5). The harness clock is
 * app.now_unix, fixed while the code is issued, so both sides of the boundary
 * can be hit exactly: expires_at = issue + 60, refused when now >= expires_at. */
static void test_exchange_expiry(void)
{
    h_daemon_t d;
    mldsa_keypair_t kp;
    CHECK(h_start(&d, g_dir, "expiry.sqlite3", 1) == 0, "expiry: daemon starts");
    enroll_direct(&d, HANDLE1, sizeof HANDLE1, &kp);
    const int64_t t0 = d.app.now_unix;

    h_client_t c;
    uint8_t code[32];
    CHECK(h_login(&d, &c, HANDLE1, sizeof HANDLE1, &kp) == 0, "expiry: login");
    CHECK(h_get_login_code(&d, &c, code) == 0, "expiry: login code received");
    int fd = h_dial_unix(d.site_path);
    CHECK(fd >= 0, "expiry: connect to site.sock");

    char hexcode[80], req[512], resp[16384];
    hx(hexcode, sizeof hexcode, code, sizeof code);
    snprintf(req, sizeof req, "EXCHANGE code=%s state=", hexcode);

    d.app.now_unix = t0 + (int64_t)AUTHD_LOGIN_CODE_TTL_S;
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "ERR code=expired"),
          "expiry: at exactly 60 s the login code is refused at EXCHANGE as expired (Req 5)");
    d.app.now_unix = t0 + (int64_t)AUTHD_LOGIN_CODE_TTL_S - 1;
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "OK token="),
          "expiry: one second earlier the same code exchanges -- the expired attempt did not spend it");

    (void)close(fd);
    h_client_close(&c);
    mldsa_keypair_free(&kp);
    h_stop(&d);
}

/* V4-329 (F612): the clock is read again after a BACKUP. The daemon reads it
 * once per pass of its loop, and BACKUP copies the whole store inside one:
 * what was served after it in that pass was judged at a time as old as the
 * copy was long, so a code expired by less than that was exchanged. Here the
 * "copy" takes a hundred seconds: the refresh the daemon would make is
 * stood in for by one that moves the harness's clock on. */
static unsigned g_refreshes;
static void refresh_plus_100(void *ctx)
{
    authd_app_t *app = ctx;
    app->now_unix += 100;
    app->now_ms += 100000u;             /* longer than the harness's idle timeout, 60 s (F619) */
    g_refreshes++;
}

static void test_backup_refreshes_clock(void)
{
    h_daemon_t d;
    mldsa_keypair_t kp;
    CHECK(h_start(&d, g_dir, "bkclock.sqlite3", 1) == 0, "backup clock: daemon starts");
    enroll_direct(&d, HANDLE1, sizeof HANDLE1, &kp);
    const int64_t t0 = d.app.now_unix;

    h_client_t c;
    uint8_t code[32];
    CHECK(h_login(&d, &c, HANDLE1, sizeof HANDLE1, &kp) == 0, "backup clock: login");
    CHECK(h_get_login_code(&d, &c, code) == 0, "backup clock: login code received");
    const int site = h_dial_unix(d.site_path), adm = h_dial_unix(d.admin_path);
    CHECK(site >= 0 && adm >= 0, "backup clock: both sockets connect");

    char hexcode[80], ex[512], bk[1400], path[512], hexpath[1100], resp[16384], resp0[256];
    /* Served once, so the site connection's idle deadline is a real one. */
    CHECK(h_local_cmd(&d, site, "PING", resp0, sizeof resp0) == 0, "backup clock: the site connection is served once");
    hx(hexcode, sizeof hexcode, code, sizeof code);
    snprintf(ex, sizeof ex, "EXCHANGE code=%s state=", hexcode);
    snprintf(path, sizeof path, "%s/bkclock.bak", g_dir);
    (void)unlink(path);
    hx(hexpath, sizeof hexpath, (const uint8_t *)path, strlen(path));
    snprintf(bk, sizeof bk, "BACKUP path=%s", hexpath);

    /* One second of the code's life is left when the backup begins. */
    d.app.now_unix = t0 + (int64_t)AUTHD_LOGIN_CODE_TTL_S - 1;
    g_refreshes = 0;
    d.app.clock_refresh = refresh_plus_100;
    CHECK(h_local_cmd(&d, adm, bk, resp, sizeof resp) == 0 && starts(resp, "OK"),
          "backup clock: the backup is written (the canary)");
    CHECK(g_refreshes == 1u && d.app.now_unix == t0 + (int64_t)AUTHD_LOGIN_CODE_TTL_S + 99,
          "backup clock: the daemon reads its clock again once a BACKUP has been written (F612)");
    /* V4-332 (F623): on a connection that was open, and idle, all through
     * the hundred seconds. They are not charged to it: the daemon read
     * nothing meanwhile. V4-330 closed it. */
    h_tick(&d);
    char peek0;
    const int site_open = (recv(site, &peek0, 1, MSG_DONTWAIT | MSG_PEEK) < 0 && (errno == EAGAIN || errno == EWOULDBLOCK));
    CHECK(site_open,
          "backup clock: a connection that was idle while a long backup ran is not closed for it (F623)");
    CHECK(site_open && h_local_cmd(&d, site, ex, resp, sizeof resp) == 0 && starts(resp, "ERR code=expired"),
          "backup clock: a code that expired while the backup was written is refused after it (F612)");
    /* V4-330 (F619): the loop is told too. Its idle deadline for the
     * connection that asked was counted from before the copy -- a hundred
     * seconds ago, against sixty of idle time -- and the connection was
     * closed on the next turn. Turns have passed (the EXCHANGE above); it
     * is still open. Asked of the socket, not by writing to it: a write to
     * a connection the daemon closed ends this test with a signal. */
    h_tick(&d);
    char peeked;
    const ssize_t pk = recv(adm, &peeked, 1, MSG_DONTWAIT | MSG_PEEK);
    const int adm_open = (pk < 0 && (errno == EAGAIN || errno == EWOULDBLOCK));
    CHECK(adm_open,
          "backup clock: the connection that asked for a long backup is not closed on a deadline counted from before it (F619)");
    if (adm_open) {
        /* A backup that FAILS took its time too: the destination exists now. */
        CHECK(h_local_cmd(&d, adm, bk, resp, sizeof resp) == 0 && starts(resp, "ERR code=internal"),
              "backup clock: a second backup onto the same file is refused (the canary)");
        CHECK(g_refreshes == 2u,
              "backup clock: the clock is read again after a BACKUP that failed as well (F612)");
        /* No other command asks: the pass's own reading is theirs. */
        CHECK(h_local_cmd(&d, adm, "LIST-USERS", resp, sizeof resp) == 0 && g_refreshes == 2u,
              "backup clock: a command that does not block leaves the clock as the pass read it (F612)");
    }
    /* V4-332 (F625): the recovery commands run a slow hash, up to sixteen
     * times, and say so the same way. Neither request here gets as far as
     * a hash (the first has no count= and is malformed, the second names
     * nobody): what is counted is the request, whatever it is answered. */
    if (site_open) {
        const unsigned r0 = g_refreshes;
        CHECK(h_local_cmd(&d, site, "RECOVERY-ISSUE user=6e6f626f6479", resp, sizeof resp) == 0 && g_refreshes == r0 + 1u,
              "backup clock: the clock is read again after a RECOVERY-ISSUE (F625)");
        CHECK(h_local_cmd(&d, site, "RECOVERY-USE user=6e6f626f6479 code=AAAA", resp, sizeof resp) == 0 && g_refreshes == r0 + 2u,
              "backup clock: and after a RECOVERY-USE (F625)");
        CHECK(h_local_cmd(&d, site, "PING", resp, sizeof resp) == 0 && g_refreshes == r0 + 2u,
              "backup clock: and not after a PING (F625)");
    }
    d.app.clock_refresh = NULL;
    (void)unlink(path);

    (void)close(site); (void)close(adm);
    h_client_close(&c);
    mldsa_keypair_free(&kp);
    h_stop(&d);
}

/* V4-333 (F629): a handshake that waits through a BACKUP. Its connection's
 * deadline is moved on by the copy (F623); the pending ledger's entry is
 * not -- its lifetime is the daemon's clock, and is the bound on how long a
 * ServerHello can be answered. So a block shorter than the handshake timeout
 * (10 s here) costs the login nothing, and a longer one costs it the login,
 * refused as expired, with the connection left to its peer. Both are pinned:
 * F623's row said the second no longer happened. */
static unsigned long g_block_ms;
static void refresh_block(void *ctx)
{
    authd_app_t *app = ctx;
    app->now_unix += (int64_t)(g_block_ms / 1000u);
    app->now_ms += g_block_ms;
}

static void handshake_across_backup(unsigned long block_ms, int want_login)
{
    h_daemon_t d;
    mldsa_keypair_t kp;
    char name[64], what[200];
    snprintf(name, sizeof name, "hsbk%lu.sqlite3", block_ms);
    CHECK(h_start(&d, g_dir, name, 1) == 0, "handshake/backup: daemon starts");
    enroll_direct(&d, HANDLE1, sizeof HANDLE1, &kp);

    h_client_t c;
    memset(&c, 0, sizeof c);
    keystore_init(&c.pins);
    (void)keystore_add(&c.pins, H_SERVER_ID, sizeof H_SERVER_ID, d.server_kp.public_key);
    c.fd = h_dial(d.port);
    (void)H_PUMP_UNTIL(&d, evloop_active(&d.ev) >= 1u);
    (void)handshake_initiator_init(&c.hs, HANDLE1, sizeof HANDLE1, &kp, &c.pins, H_SERVER_ID, sizeof H_SERVER_ID);
    static uint8_t buf[AUTHD_FRAME_MAX];
    size_t n = 0, sh = 0;
    (void)handshake_initiator_create_client_hello(&c.hs, buf, sizeof buf, &n);
    (void)h_send_frame(c.fd, buf, n);
    const int got_sh = (h_recv_frame(&d, c.fd, buf, sizeof buf, &sh) == 0 &&
                        handshake_initiator_verify_server_hello(&c.hs, buf, sh) == HANDSHAKE_OK);
    CHECK(got_sh, "handshake/backup: the client has its ServerHello");
    (void)handshake_initiator_create_client_auth(&c.hs, buf, sizeof buf, &n);
    const uint64_t dl0 = d.slots[0].deadline_ms;

    const int adm = h_dial_unix(d.admin_path);
    char path[512], hexpath[1100], bk[1400], resp[4096];
    snprintf(path, sizeof path, "%s/hsbk%lu.bak", g_dir, block_ms);
    (void)unlink(path);
    hx(hexpath, sizeof hexpath, (const uint8_t *)path, strlen(path));
    snprintf(bk, sizeof bk, "BACKUP path=%s", hexpath);
    g_block_ms = block_ms;
    d.app.clock_refresh = refresh_block;
    const int brc = h_local_cmd(&d, adm, bk, resp, sizeof resp);
    d.app.clock_refresh = NULL;
    h_tick(&d);
    snprintf(what, sizeof what, "handshake/backup: a handshake in flight is not closed on a deadline by a backup of %lu ms; its deadline moves by as much (F623)", block_ms);
    CHECK(got_sh && brc == 0 && starts(resp, "OK") && d.ev.closed_deadline == 0u &&
          d.slots[0].state != SLOT_FREE && d.slots[0].deadline_ms == dl0 + block_ms, what);

    const uint64_t failed0 = d.app.handshakes_failed, ok0 = d.app.logins_issued;
    (void)h_send_frame(c.fd, buf, n);
    (void)H_PUMP_UNTIL(&d, d.app.handshakes_failed > failed0 || d.app.logins_issued > ok0);
    if (want_login) {
        CHECK(d.app.logins_issued == ok0 + 1u && d.app.handshakes_failed == failed0,
              "handshake/backup: a login whose ClientAuth waited through a backup shorter than the handshake timeout completes (F629)");
    } else {
        CHECK(d.app.logins_issued == ok0 && d.app.handshakes_failed == failed0 + 1u && d.ev.closed_deadline == 0u,
              "handshake/backup: one that waited longer than the handshake timeout is refused by the ledger, not closed on a deadline (F629)");
    }
    (void)close(adm); (void)close(c.fd);
    (void)unlink(path);
    mldsa_keypair_free(&kp);
    h_stop(&d);
}

static void test_handshake_across_backup(void)
{
    handshake_across_backup(3000u, 1);
    handshake_across_backup(15000u, 0);
}

/* ------------------------------------------- revocation reaches live sessions */

/* V4-355: how many lines of the daemon's log, captured in `f`, hold `needle`. */
static int log_lines(FILE *f, const char *needle)
{
    char line[512];
    int n = 0;
    if (f == NULL) { return -1; }
    (void)fflush(f);
    rewind(f);
    while (fgets(line, sizeof line, f) != NULL) {
        if (strstr(line, needle) != NULL) { n++; }
    }
    return n;
}

static void test_revocation_closes_sessions(void)
{
    h_daemon_t d;
    mldsa_keypair_t kp;
    CHECK(h_start(&d, g_dir, "revoke.sqlite3", 1) == 0, "revoke: daemon starts");
    enroll_direct(&d, HANDLE1, sizeof HANDLE1, &kp);

    h_client_t c;
    uint8_t code[32];
    CHECK(h_login(&d, &c, HANDLE1, sizeof HANDLE1, &kp) == 0, "revoke: login");
    CHECK(h_get_login_code(&d, &c, code) == 0, "revoke: code received");

    /* Present canary: the session really is live and SERVING. */
    int serving = 0;
    for (size_t i = 0; i < d.nslots; i++) {
        if (d.conns[i].stage == CONN_STAGE_SERVING) { serving = 1; }
    }
    CHECK(serving, "revoke: a live SERVING connection exists before the revoke (canary)");

    int fd = h_dial_unix(d.site_path);
    CHECK(fd >= 0, "revoke: connect to site.sock");
    char req[512], resp[16384], hh[160];
    hx(hh, sizeof hh, HANDLE1, sizeof HANDLE1);
    /* F742 (V4-355): the journal, for the three revocations of one device
     * that follow. */
    FILE *rlog = tmpfile();
    if (rlog != NULL) { authd_log_init(rlog, AUTHD_LOG_INFO); }
    snprintf(req, sizeof req, "REVOKE-DEVICE handle=%s reason=6c656166", hh);
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "OK"),
          "revoke: REVOKE-DEVICE succeeds");
    CHECK(log_lines(rlog, "warn event=device-revoked") == 1,
          "revoke: the revocation is in the journal, once (the canary)");

    int still = 0;
    for (size_t i = 0; i < d.nslots; i++) {
        if (d.conns[i].stage != CONN_STAGE_FREE) { still = 1; }
    }
    CHECK(!still, "revoke: the live session was CLOSED, not just the row updated (Req 9)");

    /* V4-79, F157: the login code the device was given before the revoke --
     * still within its 60 s -- does not exchange for a token after it. */
    { char hexcode[80];
      hx(hexcode, sizeof hexcode, code, sizeof code);
      snprintf(req, sizeof req, "EXCHANGE code=%s state=", hexcode);
      CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "ERR code=used"),
            "revoke: a login code issued before the revoke does not exchange -- the revoke spent it (F157, V4-80)"); }

    snprintf(req, sizeof req, "REVOKE-DEVICE handle=%s reason=00", hh);
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "OK"),
          "revoke: revoking again is still OK (idempotent at the API)");
    /* Erratum 113: reason= may be left out, and is still checked when given. */
    snprintf(req, sizeof req, "REVOKE-DEVICE handle=%s", hh);
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "OK"),
          "revoke: REVOKE-DEVICE with no reason= is taken, as one with an empty reason (erratum 113)");
    snprintf(req, sizeof req, "REVOKE-DEVICE handle=%s reason=zz", hh);
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "ERR code=malformed"),
          "revoke: a reason= that is not hex is malformed, though the key is optional");
    /* F742: two of those named a device that was revoked already. The store
     * wrote nothing for them and the audit chain has one entry; the journal
     * had three WARN lines. */
    CHECK(log_lines(rlog, "warn event=device-revoked") == 1 && log_lines(rlog, "event=device-revoked closed=") == 1,
          "revoke: revoking a device that is already revoked is not logged as a revocation (F742)");
    authd_log_init(stderr, AUTHD_LOG_ERROR);
    if (rlog != NULL) { (void)fclose(rlog); }

    (void)close(fd);
    h_client_close(&c);
    mldsa_keypair_free(&kp);
    h_stop(&d);
}

/* Req 9 for DISABLE-USER: the user's live session is closed, not just the row
 * updated -- and ONLY that user's, which the second user's session shows.
 * Until V4-15a only REVOKE-DEVICE had a live-session check (CLAIMS D9). */
static void test_disable_closes_sessions(void)
{
    h_daemon_t d;
    mldsa_keypair_t kp, kp2;
    CHECK(h_start(&d, g_dir, "disable.sqlite3", 1) == 0, "disable: daemon starts");
    enroll_direct(&d, HANDLE1, sizeof HANDLE1, &kp);
    const uint8_t U3[] = { 'u','3' }, H5[] = { 'd','3','c','c' };
    CHECK(mldsa_keypair_generate(&kp2) == 0, "disable: a second user's key");
    CHECK(store_add_user(d.store, U3, sizeof U3, STORE_ROLE_USER) == STORE_OK &&
          store_enroll_device(d.store, H5, sizeof H5, U3, sizeof U3, kp2.public_key,
                              "site", "test", NULL, 0) == STORE_OK,
          "disable: fixture -- a second user with a device");

    h_client_t c1, c2;
    uint8_t code[32], code_u1[32];
    CHECK(h_login(&d, &c1, HANDLE1, sizeof HANDLE1, &kp) == 0 && h_get_login_code(&d, &c1, code_u1) == 0,
          "disable: u1 logs in");
    CHECK(h_login(&d, &c2, H5, sizeof H5, &kp2) == 0 && h_get_login_code(&d, &c2, code) == 0,
          "disable: u3 logs in");
    CHECK(serving_for(&d, U1, sizeof U1) == 1u && serving_for(&d, U3, sizeof U3) == 1u,
          "disable: both users have a live SERVING session before the disable (canary)");

    int adm = h_dial_unix(d.admin_path);
    CHECK(adm >= 0, "disable: connect to admin.sock");
    char uh[160], req[512], resp[16384];
    hx(uh, sizeof uh, U1, sizeof U1);
    snprintf(req, sizeof req, "DISABLE-USER user=%s", uh);
    CHECK(h_local_cmd(&d, adm, req, resp, sizeof resp) == 0 && starts(resp, "OK"),
          "disable: DISABLE-USER succeeds");
    CHECK(serving_for(&d, U1, sizeof U1) == 0u,
          "disable: the disabled user's live session was CLOSED, not just the row updated (Req 9)");
    CHECK(serving_for(&d, U3, sizeof U3) == 1u,
          "disable: another user's live session is untouched");

    /* V4-79, F157: u1's login code from before the disable does not become a
     * token -- not while disabled, and not after a re-enable either. */
    { int site = h_dial_unix(d.site_path);
      char hexcode[80];
      hx(hexcode, sizeof hexcode, code_u1, sizeof code_u1);
      char xreq[256];
      snprintf(xreq, sizeof xreq, "EXCHANGE code=%s state=", hexcode);
      CHECK(site >= 0 && h_local_cmd(&d, site, xreq, resp, sizeof resp) == 0 && starts(resp, "ERR code=used"),
            "disable: a login code issued before the disable does not exchange -- the disable spent it (F157, V4-80)");
      snprintf(req, sizeof req, "ENABLE-USER user=%s", uh);
      CHECK(h_local_cmd(&d, adm, req, resp, sizeof resp) == 0 && starts(resp, "OK") &&
            h_local_cmd(&d, site, xreq, resp, sizeof resp) == 0 && starts(resp, "ERR code=used"),
            "disable: ...and after ENABLE-USER it is spent, not revived");
      (void)close(site); }

    (void)close(adm);
    h_client_close(&c1);
    h_client_close(&c2);
    mldsa_keypair_free(&kp);
    mldsa_keypair_free(&kp2);
    h_stop(&d);
}

/* ------------------------------------------------------- enroll via the API */

static void test_enroll(void)
{
    h_daemon_t d;
    mldsa_keypair_t kp, kp2;
    CHECK(h_start(&d, g_dir, "enroll.sqlite3", 1) == 0, "enroll: daemon starts");
    CHECK(mldsa_keypair_generate(&kp) == 0 && mldsa_keypair_generate(&kp2) == 0, "enroll: keys");

    int fd = h_dial_unix(d.site_path);
    CHECK(fd >= 0, "enroll: connect");
    char req[9000], resp[16384], uh[160], hh[160], pkh[4000], pk2h[4000];
    hx(uh, sizeof uh, U1, sizeof U1);
    hx(hh, sizeof hh, HANDLE1, sizeof HANDLE1);
    hx(pkh, sizeof pkh, kp.public_key, sizeof kp.public_key);
    hx(pk2h, sizeof pk2h, kp2.public_key, sizeof kp2.public_key);

    snprintf(req, sizeof req, "ENROLL user=%s handle=%s pk=%s via=site", uh, hh, pkh);
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "OK fp="),
          "enroll: a new device enrolls and returns its fingerprint");
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && strstr(resp, "idempotent=1") != NULL,
          "enroll: a byte-identical re-enrollment is idempotent");

    snprintf(req, sizeof req, "ENROLL user=%s handle=%s pk=%s via=site", uh, hh, pk2h);
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "ERR code=exists-different-key"),
          "enroll: the same handle with a DIFFERENT key is refused (Req 7)");

    { uint8_t h2[] = { 'd','1','b','b' }; char h2h[160];
      hx(h2h, sizeof h2h, h2, sizeof h2);
      snprintf(req, sizeof req, "ENROLL user=%s handle=%s pk=%s via=site", uh, h2h, pkh);
      CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "ERR code=pk-in-use"),
            "enroll: a public key already in use cannot be enrolled elsewhere"); }

    snprintf(req, sizeof req, "ENROLL user=%s handle=%s pk=%s via=recovery", uh, hh, pkh);
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "ERR code=malformed"),
          "enroll: via=recovery without a ticket is malformed (the ticket is the authorisation)");

    /* V4-76, F145: via=signup is a NEW account. It enrolls a user who does not
     * exist, and refuses `user-exists` for one who does -- the user U1 above --
     * leaving the store as it was. */
    { mldsa_keypair_t kp3; char pk3h[4000], nh[160], h3h[160];
      static const uint8_t NEWU[] = { 'f','r','e','s','h' }, H3[] = { 'd','3','c','c' };
      CHECK(mldsa_keypair_generate(&kp3) == 0, "signup: a key");
      hx(pk3h, sizeof pk3h, kp3.public_key, sizeof kp3.public_key);
      hx(nh, sizeof nh, NEWU, sizeof NEWU);
      hx(h3h, sizeof h3h, H3, sizeof H3);
      snprintf(req, sizeof req, "ENROLL user=%s handle=%s pk=%s via=signup", uh, h3h, pk3h);
      CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "ERR code=user-exists"),
            "signup: via=signup naming an existing user is refused `user-exists`");
      { uint8_t cur[STORE_PK_BYTES], own[STORE_ID_MAX]; size_t ol = 0;
        CHECK(store_lookup_active(d.store, H3, sizeof H3, cur, own, sizeof own, &ol, NULL) == STORE_ERR_NOT_FOUND,
              "signup: ...and the refused device was not enrolled"); }
      snprintf(req, sizeof req, "ENROLL user=%s handle=%s pk=%s via=signup", nh, h3h, pk3h);
      CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "OK fp="),
            "signup: via=signup for a new user enrolls it");
      snprintf(req, sizeof req, "ENROLL user=%s handle=%s pk=%s via=signup ticket=00", nh, h3h, pk3h);
      CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "ERR code=malformed"),
            "signup: via=signup with a ticket is malformed");
      mldsa_keypair_free(&kp3); }

    /* F47: a REFUSED enrollment must leave the store exactly as it was. The
     * original order created the user first and checked the handle after, so
     * naming a fresh user with an already-taken handle answered
     * `exists-different-key` and left that user behind. Both refusals are
     * checked, because they refuse at different points. */
    { uint8_t fresh1[] = { 'n','e','w','1' }, fresh2[] = { 'n','e','w','2' };
      char f1h[160], f2h[160], h9h[160];
      uint8_t h9[] = { 'd','1','z','z' };
      hx(f1h, sizeof f1h, fresh1, sizeof fresh1);
      hx(f2h, sizeof f2h, fresh2, sizeof fresh2);
      hx(h9h, sizeof h9h, h9, sizeof h9);
      char users_before[16384], users_after[16384];
      int adm0 = h_dial_unix(d.admin_path);
      CHECK(adm0 >= 0, "enroll: connect to admin.sock for the user census");
      CHECK(h_local_cmd(&d, adm0, "LIST-USERS", users_before, sizeof users_before) == 0,
            "enroll: user census before the refusals");

      /* (a) a known handle, a different key -- Req 7 */
      snprintf(req, sizeof req, "ENROLL user=%s handle=%s pk=%s via=site", f1h, hh, pk2h);
      CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "ERR code=exists-different-key"),
            "enroll: a fresh user with an already-enrolled handle is refused (Req 7)");
      /* (b) a fresh handle, but a key already in use elsewhere */
      snprintf(req, sizeof req, "ENROLL user=%s handle=%s pk=%s via=site", f2h, h9h, pkh);
      CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "ERR code=pk-in-use"),
            "enroll: a fresh user with an already-used public key is refused");

      /* A fresh connection for the second census: the slot the first one used
       * has since been reclaimed, and reusing it would measure the transport
       * rather than the store. */
      (void)close(adm0);
      int adm1 = h_dial_unix(d.admin_path);
      CHECK(adm1 >= 0, "enroll: connect to admin.sock for the second census");
      CHECK(h_local_cmd(&d, adm1, "LIST-USERS", users_after, sizeof users_after) == 0,
            "enroll: user census after the refusals");
      CHECK(strcmp(users_before, users_after) == 0,
            "enroll: NEITHER refusal created a user -- a refused request changes nothing (F47)");
      (void)close(adm1); }

    /* an operator cannot be created from the site socket, and the role of an
     * existing user is never silently changed */
    int adm = h_dial_unix(d.admin_path);
    CHECK(adm >= 0, "enroll: connect to admin.sock");
    { uint8_t h3[] = { 'd','1','c','c' }; char h3h[160]; mldsa_keypair_t kp3;
      CHECK(mldsa_keypair_generate(&kp3) == 0, "enroll: third key");
      char pk3h[4000]; hx(pk3h, sizeof pk3h, kp3.public_key, sizeof kp3.public_key);
      hx(h3h, sizeof h3h, h3, sizeof h3);
      snprintf(req, sizeof req, "ENROLL-OPERATOR user=%s handle=%s pk=%s via=site", uh, h3h, pk3h);
      CHECK(h_local_cmd(&d, adm, req, resp, sizeof resp) == 0 && starts(resp, "ERR code=role-mismatch"),
            "enroll: an existing `user` is not silently promoted to operator");
      mldsa_keypair_free(&kp3); }

    /* F47, the case the fuzzer actually found: a FRESH user name plus a handle
     * whose USER has been disabled. The daemon's pre-check is the three-join
     * active lookup and the store's Req 7 check is the key row alone, so this
     * is exactly where the two disagree -- the pre-check misses, and the old
     * code created the user before the store refused. */
    { snprintf(req, sizeof req, "DISABLE-USER user=%s", uh);
      CHECK(h_local_cmd(&d, adm, req, resp, sizeof resp) == 0 && starts(resp, "OK"),
            "enroll: the handle's user is disabled");
      char before[16384], after[16384];
      int a1 = h_dial_unix(d.admin_path);
      CHECK(a1 >= 0 && h_local_cmd(&d, a1, "LIST-USERS", before, sizeof before) == 0,
            "enroll: census before the disabled-user refusal");
      (void)close(a1);

      mldsa_keypair_t kp4;
      CHECK(mldsa_keypair_generate(&kp4) == 0, "enroll: a fourth, unused key");
      char pk4h[4000], f3h[160];
      uint8_t fresh3[] = { 'n','e','w','3' };
      hx(pk4h, sizeof pk4h, kp4.public_key, sizeof kp4.public_key);
      hx(f3h, sizeof f3h, fresh3, sizeof fresh3);
      snprintf(req, sizeof req, "ENROLL user=%s handle=%s pk=%s via=site", f3h, hh, pk4h);
      CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "ERR code="),
            "enroll: a fresh user with a DISABLED user's handle is refused");

      int a2 = h_dial_unix(d.admin_path);
      CHECK(a2 >= 0 && h_local_cmd(&d, a2, "LIST-USERS", after, sizeof after) == 0,
            "enroll: census after the disabled-user refusal");
      CHECK(strcmp(before, after) == 0,
            "enroll: that refusal created no user either -- the pre-check and the store may disagree, the store may not be left half-changed (F47)");
      (void)close(a2);
      mldsa_keypair_free(&kp4); }

    (void)close(fd); (void)close(adm);
    mldsa_keypair_free(&kp); mldsa_keypair_free(&kp2);
    h_stop(&d);
}

/* ------------------------------------------------------------------ sweep */

static void test_sweep(void)
{
    h_daemon_t d;
    mldsa_keypair_t kp;
    CHECK(h_start(&d, g_dir, "sweep.sqlite3", 1) == 0, "sweep: daemon starts");
    enroll_direct(&d, HANDLE1, sizeof HANDLE1, &kp);

    h_client_t c;
    uint8_t code[32];
    CHECK(h_login(&d, &c, HANDLE1, sizeof HANDLE1, &kp) == 0, "sweep: login");
    CHECK(h_get_login_code(&d, &c, code) == 0, "sweep: code received");

    /* Present canary: the unexpired code is NOT swept. */
    authd_app_maybe_sweep(&d.app);
    CHECK(d.app.swept_codes == 0u, "sweep: an unexpired login code is left alone (canary)");

    /* past the code's 60 s life, and past the sweep interval */
    d.app.now_unix += 120;
    d.app.now_ms += (uint64_t)TOKEN_SWEEP_INTERVAL_MS + 1000u;
    authd_app_maybe_sweep(&d.app);
    CHECK(d.app.swept_codes == 1u, "sweep: an expired login code is removed and counted");

    /* the interval is honoured: an immediate second sweep does nothing */
    const uint64_t before = d.app.swept_codes + d.app.swept_tokens;
    authd_app_maybe_sweep(&d.app);
    CHECK(d.app.swept_codes + d.app.swept_tokens == before,
          "sweep: it does not run again before its interval elapses");

    h_client_close(&c);
    mldsa_keypair_free(&kp);
    h_stop(&d);
}

/* ------------------------------------------------- logging: uid/pid, no secrets */

static void test_log_hygiene(void)
{
    char *buf = NULL;
    size_t len = 0;
    FILE *f = open_memstream(&buf, &len);
    if (f == NULL) { printf("SKIP: open_memstream unavailable\n"); return; }

    h_daemon_t d;
    mldsa_keypair_t kp;
    CHECK(h_start(&d, g_dir, "loghyg.sqlite3", 1) == 0, "log: daemon starts");
    enroll_direct(&d, HANDLE1, sizeof HANDLE1, &kp);

    h_client_t c;
    uint8_t code[32];
    CHECK(h_login(&d, &c, HANDLE1, sizeof HANDLE1, &kp) == 0, "log: login");
    CHECK(h_get_login_code(&d, &c, code) == 0, "log: code received");

    authd_log_init(f, AUTHD_LOG_INFO);          /* capture from here on */

    int fd = h_dial_unix(d.site_path);
    CHECK(fd >= 0, "log: connect");
    char hexcode[80], req[512], resp[16384];
    hx(hexcode, sizeof hexcode, code, sizeof code);
    snprintf(req, sizeof req, "EXCHANGE code=%s state=", hexcode);
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "OK token="),
          "log: exchange succeeds");
    fflush(f);

    /* PRESENT CANARY: the request IS logged, with the peer's uid. */
    CHECK(strstr(buf, "event=local-request") != NULL && strstr(buf, "cmd=EXCHANGE") != NULL,
          "log: the request is logged with its command name (canary)");
    { char uidpat[64];
      snprintf(uidpat, sizeof uidpat, "uid=%lu", (unsigned long)getuid());
      CHECK(strstr(buf, uidpat) != NULL, "log: the peer's uid is logged (spec 8)"); }
    CHECK(strstr(buf, "pid=") != NULL, "log: the peer's pid is logged (spec 8)");

    /* ...and the secrets are NOT. */
    CHECK(strstr(buf, hexcode) == NULL, "log: the login code never appears in the log");
    { char *tk = strstr(resp, "token=");
      char token_hex[80] = {0};
      if (tk != NULL) { sscanf(tk + 6, "%79[0-9a-f]", token_hex); }
      CHECK(strlen(token_hex) == 64u && strstr(buf, token_hex) == NULL,
            "log: the issued token never appears in the log");
      /* V4-29: and in no other form either -- base64, or printed as the
       * escaped id= field authd_log_slot_id writes (tests/journal_scan.h). */
      uint8_t tok[32];
      size_t tokn = 0;
      CHECK(sodium_hex2bin(tok, sizeof tok, token_hex, strlen(token_hex), NULL, &tokn, NULL) == 0 &&
                tokn == sizeof tok && !log_holds_window(buf, "the token", tok, sizeof tok, 0),
            "log: no window of the issued token in any form -- hex, base64, an escaped id= field (V4-29)");
      /* V4-321, review 72: and where the token is PRESENTED, which is every
       * later request a site makes. The scan above saw only the request
       * that issued it. */
      char rq[160], rs[512];
      (void)snprintf(rq, sizeof rq, "VERIFY token=%s", token_hex);
      const int v_ok = (h_local_cmd(&d, fd, rq, rs, sizeof rs) == 0 && starts(rs, "OK user="));
      (void)snprintf(rq, sizeof rq, "LOGOUT token=%s", token_hex);
      const int l_ok = (h_local_cmd(&d, fd, rq, rs, sizeof rs) == 0 && starts(rs, "OK"));
      fflush(f);
      CHECK(v_ok && l_ok && strstr(buf, "cmd=VERIFY") != NULL && strstr(buf, "cmd=LOGOUT") != NULL,
            "log: VERIFY and LOGOUT with the token are served and logged by name (the canary)");
      CHECK(tokn == sizeof tok && strstr(buf, token_hex) == NULL && !log_holds_window(buf, "the token", tok, sizeof tok, 0),
            "log: a token presented to VERIFY and LOGOUT never appears in the log, in any form (D13)"); }
    CHECK(!log_holds_window(buf, "the login code", code, sizeof code, 0),
          "log: no window of the login code in any form -- hex, base64, an escaped id= field (V4-29)");

    authd_log_init(stderr, AUTHD_LOG_ERROR);
    (void)close(fd);
    h_client_close(&c);
    mldsa_keypair_free(&kp);
    h_stop(&d);
    fclose(f);
    free(buf);
}

/* ------------------------- the state binding, with a state (V4-14a, F79) */

/* Every other EXCHANGE check logs in over the RAW listener, whose state is the
 * empty string by definition (spec 7.1) -- so a daemon that bound SHA-256("")
 * instead of SHA-256(state) passed them all. v48b's C4 mutates exactly that,
 * and scored KILLED(compile) for months, so nobody saw that no test could kill
 * it. Here the login is over the WebSocket with a real state: the empty state
 * must be refused, and only the page's own state yields a token. */
static void test_state_binding_ws(void)
{
    h_daemon_t d;
    mldsa_keypair_t kp;
    CHECK(h_start(&d, g_dir, "stbind.sqlite3", 1) == 0, "state: daemon starts");
    enroll_direct(&d, HANDLE1, sizeof HANDLE1, &kp);

    h_client_t c;
    uint8_t code[32];
    CHECK(h_login_on(&d, &c, HANDLE1, sizeof HANDLE1, &kp, "stbind") == 0, "state: login over the WebSocket");
    CHECK(h_get_login_code(&d, &c, code) == 0, "state: login code received");
    int fd = h_dial_unix(d.site_path);
    char hexcode[80], req[512], resp[16384];
    hx(hexcode, sizeof hexcode, code, sizeof code);

    snprintf(req, sizeof req, "EXCHANGE code=%s state=", hexcode);
    CHECK(fd >= 0 && h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "ERR code=state-mismatch"),
          "state: a WebSocket login's code is refused with the EMPTY state");
    snprintf(req, sizeof req, "EXCHANGE code=%s state=737462696e64", hexcode);      /* "stbind" */
    CHECK(fd >= 0 && h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "OK token="),
          "state: ...and exchanges with the state the page put in the WebSocket URL");

    if (fd >= 0) { (void)close(fd); }
    h_client_close(&c);
    mldsa_keypair_free(&kp);
    h_stop(&d);
}

/* ---------------------------- logging: the privacy switches (V4-13d, F14) */

/* The daemon's own wiring, as authd_main does it: the store computes the
 * pseudonym, so the key never reaches the logger. */
static int store_pseudonym_cb(void *ctx, const uint8_t *id, size_t id_len,
                              uint8_t out[AUTHD_LOG_PSEUDONYM_BYTES])
{
    return store_log_pseudonym((const store_t *)ctx, id, id_len, out) == STORE_OK ? 0 : -1;
}

/* A whole login through the deployed path -- PROXY v2 from 203.0.113.7, the
 * WebSocket listener, EXCHANGE on the site socket -- with log_identities =
 * hashed and log_client_ip = prefix. Every line that would have carried the
 * handle carries the store's pseudonym instead, and every address its /24. */
static void test_log_privacy(void)
{
    char *buf = NULL;
    size_t len = 0;
    FILE *f = open_memstream(&buf, &len);
    if (f == NULL) { printf("SKIP: open_memstream unavailable\n"); return; }

    h_daemon_t d;
    mldsa_keypair_t kp;
    CHECK(h_start_opts(&d, g_dir, "logpriv.sqlite3", 1, 1, 0) == 0, "privacy: daemon starts behind PROXY v2");
    enroll_direct(&d, HANDLE1, sizeof HANDLE1, &kp);

    uint8_t p[STORE_PSEUDONYM_BYTES];
    char want[64], hexp[2u * STORE_PSEUDONYM_BYTES + 1u];
    CHECK(store_log_pseudonym(d.store, HANDLE1, sizeof HANDLE1, p) == STORE_OK, "privacy: the store's pseudonym");
    h_hex(hexp, sizeof hexp, p, sizeof p);
    snprintf(want, sizeof want, "idh=%s", hexp);

    CHECK(authd_log_set_privacy(AUTHD_LOG_IDS_HASHED, AUTHD_LOG_IP_PREFIX,
                                store_pseudonym_cb, d.store) == 0, "privacy: hashed + prefix applied");
    authd_log_init(f, AUTHD_LOG_INFO);

    h_client_t c;
    uint8_t code[32];
    CHECK(h_login_on(&d, &c, HANDLE1, sizeof HANDLE1, &kp, "stpriv") == 0, "privacy: login over PROXY v2");
    CHECK(h_get_login_code(&d, &c, code) == 0, "privacy: code received");
    int fd = h_dial_unix(d.site_path);
    char hexcode[80], req[512], resp[16384];
    hx(hexcode, sizeof hexcode, code, sizeof code);
    snprintf(req, sizeof req, "EXCHANGE code=%s state=737470726976", hexcode);   /* "stpriv" */
    CHECK(fd >= 0 && h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "OK token="),
          "privacy: exchange succeeds");
    fflush(f);

    /* canaries: the events are there, so absence below means something */
    CHECK(strstr(buf, "event=client-hello") != NULL && strstr(buf, "event=login-code-issued") != NULL &&
          strstr(buf, "event=exchange") != NULL && strstr(buf, "event=client-address") != NULL,
          "privacy: client-hello, login-code-issued, exchange and client-address are logged (canary)");
    { size_t n = 0;
      for (const char *q = buf; (q = strstr(q, want)) != NULL; q++) { n++; }
      CHECK(n >= 3u, "privacy: the handle's lines carry the STORE's pseudonym (client-hello, login-code-issued, exchange)"); }
    CHECK(strstr(buf, " id=") == NULL, "privacy: no line carries id=");
    CHECK(strstr(buf, "src=203.0.113.0/24 ") != NULL, "privacy: the client address is logged as its /24");
    CHECK(strstr(buf, "203.0.113.7") == NULL, "privacy: the client's full address appears nowhere");

    (void)authd_log_set_privacy(AUTHD_LOG_IDS_FULL, AUTHD_LOG_IP_FULL, NULL, NULL);
    authd_log_init(stderr, AUTHD_LOG_ERROR);
    if (fd >= 0) { (void)close(fd); }
    h_client_close(&c);
    mldsa_keypair_free(&kp);
    h_stop(&d);
    fclose(f);
    free(buf);
}

/* ------------------------------------------------------------- recovery */

/* Pulls code number `idx` (from 0) out of an `OK codes=c1,c2,...` reply. */
static void nth_code(const char *resp, size_t idx, char out[BASE32_CODE_CHARS + 1u])
{
    memset(out, 0, BASE32_CODE_CHARS + 1u);
    const char *p = strstr(resp, "codes=");
    if (p == NULL) { return; }
    p += 6;
    for (size_t k = 0; k < idx; k++) {
        while (*p != '\0' && *p != ',' && *p != '\n') { p++; }
        if (*p != ',') { return; }
        p++;
    }
    size_t i = 0;
    while (i < BASE32_CODE_CHARS && p[i] != '\0' && p[i] != ',' && p[i] != '\n') { out[i] = p[i]; i++; }
}

static void first_code(const char *resp, char out[BASE32_CODE_CHARS + 1u]) { nth_code(resp, 0u, out); }

/* Is any of the three issued codes in `blob`, in canonical form? Until V4-24c
 * only the first was looked for (audit F117). */
static int any_code_in(const void *blob, size_t n, char gen[3][BASE32_CODE_CHARS + 1u])
{
    for (size_t k = 0; k < 3u; k++) {
        if (memmem(blob, n, gen[k], BASE32_CODE_CHARS) != NULL) { return 1; }
    }
    return 0;
}

static size_t count_codes(const char *resp)
{
    const char *p = strstr(resp, "codes=");
    if (p == NULL) { return 0u; }
    size_t n = 1u;
    for (p += 6; *p != '\0' && *p != '\n'; p++) { if (*p == ',') { n++; } }
    return n;
}

/* The Crockford codec, pinned against LITERAL vectors. A round trip cannot
 * catch a wrong alphabet -- encode and decode would agree with each other -- so
 * the expected strings here are computed by hand from the 5-bit groups. */
static void test_base32(void)
{
    char out[40];

    /* 0x00.. -> all zeros; 0xff.. -> all Z (value 31). */
    { const uint8_t z[BASE32_CODE_BYTES] = {0};
      CHECK(base32_encode(z, sizeof z, out, sizeof out) == 0 &&
            strcmp(out, "0000000000000000") == 0, "base32: ten zero bytes encode to sixteen '0'"); }
    { uint8_t f[BASE32_CODE_BYTES]; memset(f, 0xff, sizeof f);
      CHECK(base32_encode(f, sizeof f, out, sizeof out) == 0 &&
            strcmp(out, "ZZZZZZZZZZZZZZZZ") == 0, "base32: ten 0xff bytes encode to sixteen 'Z'"); }
    /* 0x00 0x44 0x32 0x14 0xc7 = 00000 00001 00010 00011 00100 00101 00110 00111
     *                          =   0     1     2     3     4     5     6     7  */
    { const uint8_t v[5] = { 0x00, 0x44, 0x32, 0x14, 0xc7 };
      CHECK(base32_encode(v, sizeof v, out, sizeof out) == 0 && strcmp(out, "01234567") == 0,
            "base32: the literal five-byte vector encodes to 01234567"); }
    /* The alphabet itself, so a single wrong symbol is named rather than
     * hidden inside a longer string: values 0..31 in order. */
    { const uint8_t all[20] = { 0x00,0x44,0x32,0x14,0xc7,0x42,0x54,0xb6,0x35,0xcf,
                                0x84,0x65,0x3a,0x56,0xd7,0xc6,0x75,0xbe,0x77,0xdf };
      CHECK(base32_encode(all, sizeof all, out, sizeof out) == 0 &&
            strcmp(out, "0123456789ABCDEFGHJKMNPQRSTVWXYZ") == 0,
            "base32: values 0..31 render as Crockford's alphabet, in order"); }

    char n[BASE32_CODE_CHARS + 1u];
    CHECK(base32_normalize("0123456789ABCDEF", 16, n) == 0 && strcmp(n, "0123456789ABCDEF") == 0,
          "base32: a canonical code normalises to itself");
    CHECK(base32_normalize("0123456789abcdef", 16, n) == 0 && strcmp(n, "0123456789ABCDEF") == 0,
          "base32: lower case normalises to upper");
    CHECK(base32_normalize("0123-4567-89AB-CDEF", 19, n) == 0 && strcmp(n, "0123456789ABCDEF") == 0,
          "base32: grouping hyphens are ignored");
    CHECK(base32_normalize("O123456789ABCDEi", 16, n) == 0 && strcmp(n, "0123456789ABCDE1") == 0,
          "base32: the confusables O and i normalise to 0 and 1");
    CHECK(base32_normalize("0123456789ABCDEl", 16, n) == 0 && strcmp(n, "0123456789ABCDE1") == 0,
          "base32: the confusable l normalises to 1");
    CHECK(base32_normalize("0123456789ABCDEU", 16, n) != 0, "base32: U is not in the alphabet");
    CHECK(base32_normalize("0123456789ABCDE", 15, n) != 0, "base32: fifteen symbols is not a code");
    CHECK(base32_normalize("0123456789ABCDEFG", 17, n) != 0, "base32: seventeen symbols is not a code");
    CHECK(base32_normalize("0123456789ABCDE!", 16, n) != 0, "base32: a character outside the set is refused");
    { char dirty[BASE32_CODE_CHARS + 1u];
      memset(dirty, 'X', sizeof dirty);
      CHECK(base32_normalize("0123456789ABCDE!", 16, dirty) != 0 && dirty[0] == '\0',
            "base32: a refused code leaves no partial result in the output"); }
}

static void test_recovery(void)
{
    h_daemon_t d;
    CHECK(h_start(&d, g_dir, "recovery.sqlite3", 1) == 0, "recovery: daemon starts");
    int fd = h_dial_unix(d.site_path);
    CHECK(fd >= 0, "recovery: connect to site.sock");

    mldsa_keypair_t kp;
    enroll_direct(&d, HANDLE1, sizeof HANDLE1, &kp);

    char uh[160], req[8192], resp[16384];
    hx(uh, sizeof uh, U1, sizeof U1);

    /* --- issue --- */
    snprintf(req, sizeof req, "RECOVERY-ISSUE user=%s count=0", uh);
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "ERR code=malformed"),
          "recovery: count=0 is malformed");
    snprintf(req, sizeof req, "RECOVERY-ISSUE user=%s count=17", uh);
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "ERR code=malformed"),
          "recovery: count above the §10.3 maximum of 16 is malformed");
    { uint8_t nobody[] = { 'n','o' }; char nh[160]; hx(nh, sizeof nh, nobody, sizeof nobody);
      snprintf(req, sizeof req, "RECOVERY-ISSUE user=%s count=2", nh);
      CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "ERR code=invalid"),
            "recovery: issuing for an unknown user is refused"); }

    snprintf(req, sizeof req, "RECOVERY-ISSUE user=%s count=3", uh);
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "OK codes="),
          "recovery: RECOVERY-ISSUE returns codes");
    CHECK(count_codes(resp) == 3u, "recovery: exactly `count` codes come back");
    char gen1[BASE32_CODE_CHARS + 1u];
    first_code(resp, gen1);
    CHECK(strlen(gen1) == BASE32_CODE_CHARS, "recovery: a code is sixteen base32 characters");
    char gen[3][BASE32_CODE_CHARS + 1u];
    for (size_t k = 0; k < 3u; k++) { nth_code(resp, k, gen[k]); }
    CHECK(strlen(gen[0]) == BASE32_CODE_CHARS && strlen(gen[1]) == BASE32_CODE_CHARS &&
          strlen(gen[2]) == BASE32_CODE_CHARS && strcmp(gen[0], gen1) == 0 &&
          strcmp(gen[0], gen[1]) != 0 && strcmp(gen[0], gen[2]) != 0 && strcmp(gen[1], gen[2]) != 0,
          "recovery: all three issued codes were extracted and are distinct (the canary)");
    { char norm[BASE32_CODE_CHARS + 1u];
      CHECK(base32_normalize(gen1, strlen(gen1), norm) == 0 && strcmp(norm, gen1) == 0,
            "recovery: an issued code is already canonical"); }

    /* The plaintext is returned once and stored only as an Argon2id hash. */
    /* WAL mode: a just-written row is in the -wal file, not the database, so
     * scanning only the database would be a vacuous pass. The canary below is
     * what makes that impossible -- it failed exactly this way when written. */
    { const size_t got = read_store_files("recovery.sqlite3", g_blob, sizeof g_blob);
      CHECK(memmem(g_blob, got, "$mrc1$", 6) != NULL,
            "recovery: the store holds the code's $mrc1$ Argon2id hash (the present canary)");
      CHECK(!any_code_in(g_blob, got, gen),
            "recovery: the plaintext code is NOT in the store (Req 4)"); }

    /* --- use --- */
    snprintf(req, sizeof req, "RECOVERY-USE user=%s code=%s", uh, "0000000000000000");
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "ERR code=invalid"),
          "recovery: a wrong code is invalid");

    /* A code typed the way a human would get it wrong still works: lower case,
     * hyphenated, and with the letter O for the digit zero. */
    char typed[64];
    { size_t j = 0;
      for (size_t i = 0; i < BASE32_CODE_CHARS; i++) {
          if (i > 0u && (i % 4u) == 0u) { typed[j++] = '-'; }
          char ch = gen1[i];
          if (ch >= 'A' && ch <= 'Z') { ch = (char)(ch + ('a' - 'A')); }
          if (ch == '0') { ch = 'o'; }
          if (ch == '1') { ch = 'l'; }
          typed[j++] = ch;
      }
      typed[j] = '\0'; }
    CHECK(strcmp(typed, gen1) != 0, "recovery: the mistyped form really does differ from the issued one");

    const uint64_t kdf_before = d.app.recovery_kdf_calls;
    snprintf(req, sizeof req, "RECOVERY-USE user=%s code=%s", uh, typed);
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "OK ticket="),
          "recovery: a lower-case, hyphenated, O-for-0 code is ACCEPTED");
    CHECK(d.app.recovery_kdf_calls > kdf_before,
          "recovery: a verification attempt performs Argon2id (the canary for the locked case)");

    char ticket_hex[80] = {0};
    { const char *t = strstr(resp, "ticket=");
      if (t != NULL) { sscanf(t + 7, "%79[0-9a-f]", ticket_hex); } }
    CHECK(strlen(ticket_hex) == 64u, "recovery: the ticket is 32 bytes of hex");

    /* single use -- asked HERE, while gen1's generation is still the live one
     * (V4-270, F422). It was asked after the log block below, whose
     * RECOVERY-ISSUE replaces the whole generation: gen1 was then refused as
     * a code of a replaced generation, and would have been had spent codes
     * never been marked. The response is copied first: the ticket's expiry
     * is read from it below. */
    { char again[8192], ans[4096];
      snprintf(again, sizeof again, "RECOVERY-USE user=%s code=%s", uh, gen1);
      CHECK(h_local_cmd(&d, fd, again, ans, sizeof ans) == 0 && starts(ans, "ERR code=invalid"),
            "recovery: a code cannot be used twice, within its own live generation (F422)"); }
    long long expires = 0;
    { const char *e = strstr(resp, "expires=");
      if (e != NULL) { sscanf(e + 8, "%lld", &expires); } }
    CHECK(expires == d.app.now_unix + RECOVERY_TICKET_TTL_S,
          "recovery: the ticket expires ten minutes out (§10.3)");

    /* ...and the ticket it bought: stored only as SHA-256 (Req 4, CLAIMS D4). */
    { uint8_t ticket[32];
      size_t tl = 0;
      CHECK(sodium_hex2bin(ticket, sizeof ticket, ticket_hex, strlen(ticket_hex), NULL, &tl, NULL) == 0 &&
            tl == 32u, "recovery: the ticket decodes");
      const size_t n = read_store_files("recovery.sqlite3", g_blob, sizeof g_blob);
      CHECK(secret_hash_present(g_blob, n, ticket),
            "recovery: the store holds the ticket's SHA-256 (the present canary)");
      CHECK(secret_absent(g_blob, n, ticket), "recovery: the plaintext ticket is NOT in the store (Req 4)");
      const size_t nb = backup_and_read(&d, "recovery-backup.sqlite3", g_blob, sizeof g_blob);
      CHECK(secret_hash_present(g_blob, nb, ticket) && memmem(g_blob, nb, "$mrc1$", 6) != NULL,
            "recovery: a backup holds the ticket's SHA-256 and the code's Argon2id hash (the present canary)");
      CHECK(secret_absent(g_blob, nb, ticket) && !any_code_in(g_blob, nb, gen),
            "recovery: neither the ticket nor the code is in a backup of the store (Req 4)");
      sodium_memzero(ticket, sizeof ticket); }

    /* §15's never-list, for the ticket: it and its hash are 32 bytes, the
     * width of a fingerprint. Until V4-21 `authd_log_fp(..., thash)` compiled;
     * since F41's fix only a cast to authd_fp_t can, and this scan is what
     * catches that (v49d G12). The present canary is that identities DO
     * appear. */
    { char logp[512]; snprintf(logp, sizeof logp, "%s/reclog.txt", g_dir);
      FILE *lf = fopen(logp, "w+");
      CHECK(lf != NULL, "recovery: log capture opens");
      if (lf != NULL) {
          authd_log_init(lf, AUTHD_LOG_INFO);
          char req2[8192], resp2[16384];
          snprintf(req2, sizeof req2, "RECOVERY-ISSUE user=%s count=1", uh);
          (void)h_local_cmd(&d, fd, req2, resp2, sizeof resp2);
          char c2[BASE32_CODE_CHARS + 1u];
          first_code(resp2, c2);
          snprintf(req2, sizeof req2, "RECOVERY-USE user=%s code=%s", uh, c2);
          (void)h_local_cmd(&d, fd, req2, resp2, sizeof resp2);
          char t2[80] = {0};
          { const char *t = strstr(resp2, "ticket=");
            if (t != NULL) { sscanf(t + 7, "%79[0-9a-f]", t2); } }
          authd_log_init(stderr, AUTHD_LOG_ERROR);
          fflush(lf);
          long n = ftell(lf); if (n < 0) { n = 0; }
          rewind(lf);
          char *buf = (char *)calloc((size_t)n + 1u, 1u);
          if (buf != NULL) { if (fread(buf, 1, (size_t)n, lf) != (size_t)n) { buf[0] = '\0'; } }
          CHECK(buf != NULL && strstr(buf, "recovery-issue") != NULL &&
                strstr(buf, "recovery-use") != NULL,
                "recovery: issue and use ARE logged (§15, the present canary)");
          /* authd_log_slot_id renders an identity as printable text, not hex. */
          CHECK(buf != NULL && strstr(buf, "id=u1") != NULL,
                "recovery: the user id IS logged (identities are not secret)");
          CHECK(buf != NULL && strlen(c2) == BASE32_CODE_CHARS && strstr(buf, c2) == NULL,
                "recovery: the recovery CODE never appears in the log (§15)");
          CHECK(buf != NULL && strlen(t2) == 64u && strstr(buf, t2) == NULL,
                "recovery: the enrollment TICKET never appears in the log (§15)");
          { uint8_t tk[32];
            size_t tkn = 0;
            CHECK(buf != NULL && sodium_hex2bin(tk, sizeof tk, t2, strlen(t2), NULL, &tkn, NULL) == 0 &&
                      tkn == sizeof tk && !log_holds_window(buf, "the ticket", tk, sizeof tk, 0),
                  "recovery: no window of the enrollment TICKET in any form -- hex, base64, an escaped id= field (V4-29)"); }
          /* The RECOVERY-ISSUE above ended the first ticket (V4-80, F161), so
           * the enrollment below presents the one this block's recovery minted. */
          if (strlen(t2) == 64u) { memcpy(ticket_hex, t2, 65u); }
          free(buf); fclose(lf); } }

    /* --- enroll against the ticket --- */
    mldsa_keypair_t kp2;
    CHECK(mldsa_keypair_generate(&kp2) == 0, "recovery: replacement device key");
    char pk2h[4000], h2h[160];
    const uint8_t HANDLE2[] = { 'd','1','n','e','w' };
    hx(pk2h, sizeof pk2h, kp2.public_key, sizeof kp2.public_key);
    hx(h2h, sizeof h2h, HANDLE2, sizeof HANDLE2);

    snprintf(req, sizeof req, "ENROLL user=%s handle=%s pk=%s via=site ticket=%s", uh, h2h, pk2h, ticket_hex);
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "ERR code=malformed"),
          "enroll: via=site with a ticket is malformed, not silently ignored");
    snprintf(req, sizeof req, "ENROLL user=%s handle=%s pk=%s via=recovery", uh, h2h, pk2h);
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "ERR code=malformed"),
          "enroll: via=recovery without a ticket is malformed");
    { char bogus[80]; memset(bogus, '0', 64); bogus[64] = '\0';
      snprintf(req, sizeof req, "ENROLL user=%s handle=%s pk=%s via=recovery ticket=%s", uh, h2h, pk2h, bogus);
      CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "ERR code=ticket-invalid"),
            "enroll: an unknown ticket is ticket-invalid"); }

    /* F243 (V4-169): the ticket presented with the device the user ALREADY
     * has. The store enrolls nothing and keeps the ticket, which is right;
     * the daemon answered a plain `OK fp=` and logged `enroll-recovery` at
     * WARN, as if a device had been recovered. Spec 8: a byte-identical
     * re-enrollment by the handle's own user is `OK fp= idempotent=1`. */
    { char h1h[160], pk1h[4000];
      char *lb = NULL; size_t ln = 0;
      FILE *lf = open_memstream(&lb, &ln);
      hx(h1h, sizeof h1h, HANDLE1, sizeof HANDLE1);
      hx(pk1h, sizeof pk1h, kp.public_key, sizeof kp.public_key);
      if (lf != NULL) { authd_log_init(lf, AUTHD_LOG_INFO); }
      snprintf(req, sizeof req, "ENROLL user=%s handle=%s pk=%s via=recovery ticket=%s", uh, h1h, pk1h, ticket_hex);
      CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "OK fp=") &&
            strstr(resp, "idempotent=1") != NULL,
            "enroll: via=recovery naming the device the user already has answers idempotent=1 (F243)");
      if (lf != NULL) {
          fflush(lf);
          CHECK(strstr(lb, "enroll-recovery") == NULL && strstr(lb, "event=enroll-idempotent") != NULL,
                "enroll: and it is logged as an idempotent enrollment, not as a recovery (F243)");
          authd_log_init(stderr, AUTHD_LOG_ERROR);
          (void)fclose(lf); free(lb);
      } }
    /* ...and the ticket was not spent on it: the enrollment below uses it. */

    snprintf(req, sizeof req, "ENROLL user=%s handle=%s pk=%s via=recovery ticket=%s", uh, h2h, pk2h, ticket_hex);
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "OK fp="),
          "enroll: via=recovery with a valid ticket enrolls the new device");
    { uint8_t seen[STORE_PK_BYTES];
      CHECK(store_lookup_active(d.store, HANDLE2, sizeof HANDLE2, seen, NULL, 0, NULL, NULL) == STORE_OK &&
            memcmp(seen, kp2.public_key, STORE_PK_BYTES) == 0,
            "enroll: the recovered device is active with the NEW key"); }
    /* V4-30 (CLAIMS D4): and once the ticket is SPENT. The scans above ran
     * when it was issued; ENROLL holds the plaintext until it hashes it, and
     * keeps a free-form label, and nothing looked at the store after. The
     * canary: the store read here holds the recovered device's new key, so
     * the read sees what that enrollment wrote. */
    { uint8_t ticket[32];
      size_t tl = 0;
      const int dec = sodium_hex2bin(ticket, sizeof ticket, ticket_hex, strlen(ticket_hex), NULL, &tl, NULL) == 0 &&
                      tl == 32u;
      const size_t n = read_store_files("recovery.sqlite3", g_blob, sizeof g_blob);
      CHECK(memmem(g_blob, n, kp2.public_key, 32u) != NULL,
            "recovery: the store read after the spend holds the recovered device's key (the present canary)");
      CHECK(dec && secret_absent(g_blob, n, ticket),
            "recovery: after the ticket is spent, the plaintext ticket is NOT in the store (Req 4)");
      const size_t nb = backup_and_read(&d, "recovery-spent-backup.sqlite3", g_blob, sizeof g_blob);
      CHECK(memmem(g_blob, nb, kp2.public_key, 32u) != NULL && dec && secret_absent(g_blob, nb, ticket),
            "recovery: after the ticket is spent, it is NOT in a backup of the store (Req 4)"); }

    snprintf(req, sizeof req, "ENROLL user=%s handle=%s pk=%s via=recovery ticket=%s", uh, h2h, pk2h, ticket_hex);
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "ERR code=ticket-invalid"),
          "enroll: a ticket is single-use");

    (void)close(fd);
    mldsa_keypair_free(&kp);
    mldsa_keypair_free(&kp2);
    h_stop(&d);
}

/* Supersede, lockout and its expiry: each needs its own store, because they
 * are about counters that the happy path deliberately clears. */
static void test_recovery_policy(void)
{
    h_daemon_t d;
    CHECK(h_start(&d, g_dir, "recovery2.sqlite3", 1) == 0, "policy: daemon starts");
    int fd = h_dial_unix(d.site_path);
    CHECK(fd >= 0, "policy: connect to site.sock");

    mldsa_keypair_t kp;
    enroll_direct(&d, HANDLE1, sizeof HANDLE1, &kp);

    char uh[160], req[8192], resp[16384];
    hx(uh, sizeof uh, U1, sizeof U1);

    /* --- superseding bounds the verify loop --- */
    snprintf(req, sizeof req, "RECOVERY-ISSUE user=%s count=2", uh);
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "OK codes="),
          "policy: first generation issued");
    char old_code[BASE32_CODE_CHARS + 1u];
    first_code(resp, old_code);

    snprintf(req, sizeof req, "RECOVERY-ISSUE user=%s count=2", uh);
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "OK codes="),
          "policy: second generation issued");
    char new_code[BASE32_CODE_CHARS + 1u];
    first_code(resp, new_code);

    const uint64_t before = d.app.recovery_kdf_calls;
    snprintf(req, sizeof req, "RECOVERY-USE user=%s code=%s", uh, old_code);
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "ERR code=invalid"),
          "policy: a code from the PREVIOUS generation is refused after re-issue");
    CHECK(d.app.recovery_kdf_calls - before == 1u,
          "policy: one Argon2id for the attempt -- the current generation hashed once, the superseded one not at all (F143)");

    snprintf(req, sizeof req, "RECOVERY-USE user=%s code=%s", uh, new_code);
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "OK ticket="),
          "policy: the current generation still works");

    /* --- lockout --- */
    char wrong[BASE32_CODE_CHARS + 1u];
    memset(wrong, '0', BASE32_CODE_CHARS); wrong[BASE32_CODE_CHARS] = '\0';
    for (int i = 0; i < RECOVERY_LOCK_THRESHOLD; i++) {
        snprintf(req, sizeof req, "RECOVERY-USE user=%s code=%s", uh, wrong);
        CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "ERR code=invalid"),
              "policy: each of the first five wrong codes answers `invalid`");
    }
    const uint64_t kdf_at_lock = d.app.recovery_kdf_calls;
    snprintf(req, sizeof req, "RECOVERY-USE user=%s code=%s", uh, wrong);
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "ERR code=locked"),
          "policy: the sixth attempt is refused with `locked` (§10.3)");
    CHECK(d.app.recovery_kdf_calls == kdf_at_lock + 1u,
          "policy: a LOCKED user's attempt costs exactly the ONE Argon2id every refusal costs (F143)");

    /* Even the right code is refused while locked. */
    snprintf(req, sizeof req, "RECOVERY-ISSUE user=%s count=1", uh);
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "OK codes="),
          "policy: issuing still works while recovery is locked");
    char fresh[BASE32_CODE_CHARS + 1u];
    first_code(resp, fresh);
    snprintf(req, sizeof req, "RECOVERY-USE user=%s code=%s", uh, fresh);
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "ERR code=locked"),
          "policy: issuing new codes does NOT lift the lockout");

    /* ...and it lifts on its own clock, with a lower bound so "it expired"
     * cannot pass for "it was never enforced". */
    d.app.now_unix += RECOVERY_LOCK_SECONDS - 1;
    snprintf(req, sizeof req, "RECOVERY-USE user=%s code=%s", uh, fresh);
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "ERR code=locked"),
          "policy: one second before the hour is up, still locked");
    d.app.now_unix += 1;
    snprintf(req, sizeof req, "RECOVERY-USE user=%s code=%s", uh, fresh);
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "OK ticket="),
          "policy: an hour later the lock has lifted and the code works");

    /* --- an operator's recovery is administrative (Req 11) --- */
    int adm = h_dial_unix(d.admin_path);
    CHECK(adm >= 0, "policy: connect to admin.sock");
    { const uint8_t OP[] = { 'o','p' }; char oph[160];
      hx(oph, sizeof oph, OP, sizeof OP);
      CHECK(store_add_user(d.store, OP, sizeof OP, STORE_ROLE_OPERATOR) == STORE_OK,
            "policy: an operator user exists");
      snprintf(req, sizeof req, "RECOVERY-ISSUE user=%s count=1", oph);
      CHECK(h_local_cmd(&d, adm, req, resp, sizeof resp) == 0 && starts(resp, "OK codes="),
            "policy: an operator CAN be issued recovery codes from admin.sock (present canary)");
      CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "ERR code=not-permitted"),
            "policy: an operator's recovery codes are NOT mintable from site.sock (Req 11)");
      snprintf(req, sizeof req, "RECOVERY-USE user=%s code=0000000000000000", oph);
      CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "ERR code=not-permitted"),
            "policy: an operator cannot be recovered from site.sock either");
      /* V4-82, F171: nor can an operator's device be revoked from site.sock. */
      { mldsa_keypair_t ok; static const uint8_t OPH[] = { 'o','p','d','1' }; char ophh[64];
        CHECK(mldsa_keypair_generate(&ok) == 0 &&
              store_enroll_device(d.store, OPH, sizeof OPH, OP, sizeof OP, ok.public_key, "site", "admin", NULL, 0) == STORE_OK,
              "policy: the operator has a device");
        hx(ophh, sizeof ophh, OPH, sizeof OPH);
        snprintf(req, sizeof req, "REVOKE-DEVICE handle=%s reason=00", ophh);
        CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "ERR code=not-permitted"),
              "policy: an operator's device cannot be revoked from site.sock (F171)");
        /* V4-394 (F419): nor can site.sock list an operator's devices or revoke its tokens. */
        { uint8_t opth[STORE_HASH_BYTES]; memset(opth, 0xA9, sizeof opth);
          char lreq[256], treq[256], threq[256];
          CHECK(store_add_token(d.store, opth, OP, sizeof OP, OPH, sizeof OPH, NULL, 0,
                                d.app.now_unix, d.app.now_unix + 3600, d.app.now_unix + 3600) == STORE_OK,
                "f419: token added for operator device");
          snprintf(lreq, sizeof lreq, "LIST-DEVICES user=%s", oph);
          snprintf(treq, sizeof treq, "REVOKE-TOKENS user=%s", oph);
          snprintf(threq, sizeof threq, "REVOKE-TOKENS user=%s handle=%s", oph, ophh);
          CHECK(h_local_cmd(&d, fd, lreq, resp, sizeof resp) == 0 && starts(resp, "ERR code=not-permitted"),
                "f419: active operator LIST-DEVICES on site.sock is refused not-permitted");
          CHECK(h_local_cmd(&d, fd, treq, resp, sizeof resp) == 0 && starts(resp, "ERR code=not-permitted"),
                "f419: active operator REVOKE-TOKENS on site.sock is refused not-permitted");
          CHECK(h_local_cmd(&d, fd, threq, resp, sizeof resp) == 0 && starts(resp, "ERR code=not-permitted"),
                "f419: active operator REVOKE-TOKENS handle= on site.sock is refused not-permitted");
          store_token_verdict_t tv = STORE_TOKEN_UNKNOWN;
          CHECK(store_verify_token(d.store, opth, d.app.now_unix, 0u, &tv, NULL) == STORE_OK && tv == STORE_TOKEN_OK,
                "f419: operator token remains valid after refused site.sock REVOKE-TOKENS");
          CHECK(h_local_cmd(&d, adm, lreq, resp, sizeof resp) == 0 && starts(resp, "OK count=1\n"),
                "f419: admin.sock LIST-DEVICES still works for operator");
          CHECK(h_local_cmd(&d, fd, "LIST-DEVICES user=6e6f626f6479", resp, sizeof resp) == 0 &&
                starts(resp, "OK count=0\n"),
                "f419: unknown user LIST-DEVICES on site.sock still returns OK count=0");
          CHECK(h_local_cmd(&d, fd, "REVOKE-TOKENS user=6e6f626f6479", resp, sizeof resp) == 0 &&
                starts(resp, "OK count=0\n"),
                "f419: unknown user REVOKE-TOKENS on site.sock still returns OK count=0");
          { char badreq[256];
            snprintf(badreq, sizeof badreq, "REVOKE-TOKENS user=%s handle=zz", oph);
            CHECK(h_local_cmd(&d, fd, badreq, resp, sizeof resp) == 0 && starts(resp, "ERR code=malformed"),
                  "f419: malformed handle is rejected before operator role check"); }
          CHECK(h_local_cmd(&d, adm, treq, resp, sizeof resp) == 0 && starts(resp, "OK count=1\n"),
                "f419: admin.sock REVOKE-TOKENS still works for operator"); }
        /* V4-83, F172: nor when the operator is DISABLED -- whose key the
         * active-key lookup no longer returns. */
        { char ope[160], dreq[256], lreq[256], treq[256];
          hx(ope, sizeof ope, OP, sizeof OP);
          snprintf(dreq, sizeof dreq, "DISABLE-USER user=%s", ope);
          snprintf(lreq, sizeof lreq, "LIST-DEVICES user=%s", ope);
          snprintf(treq, sizeof treq, "REVOKE-TOKENS user=%s", ope);
          CHECK(h_local_cmd(&d, adm, dreq, resp, sizeof resp) == 0 && starts(resp, "OK"), "policy: the operator is disabled");
          CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "ERR code=not-permitted"),
                "policy: a DISABLED operator's device cannot be revoked from site.sock either (F172)");
          CHECK(h_local_cmd(&d, fd, lreq, resp, sizeof resp) == 0 && starts(resp, "ERR code=not-permitted"),
                "f419: disabled operator LIST-DEVICES on site.sock is refused not-permitted");
          CHECK(h_local_cmd(&d, fd, treq, resp, sizeof resp) == 0 && starts(resp, "ERR code=not-permitted"),
                "f419: disabled operator REVOKE-TOKENS on site.sock is refused not-permitted");
          snprintf(dreq, sizeof dreq, "ENABLE-USER user=%s", ope);
          CHECK(h_local_cmd(&d, adm, dreq, resp, sizeof resp) == 0 && starts(resp, "OK"), "policy: re-enabled"); }
        CHECK(h_local_cmd(&d, adm, req, resp, sizeof resp) == 0 && starts(resp, "OK"),
              "policy: ...and can be from admin.sock");
        mldsa_keypair_free(&ok); } }

    /* V4-394 (F436): admin.sock RECOVERY-ISSUE clears an active recovery lockout. */
    { for (int i = 0; i < RECOVERY_LOCK_THRESHOLD; i++) {
          snprintf(req, sizeof req, "RECOVERY-USE user=%s code=%s", uh, wrong);
          CHECK(h_local_cmd(&d, adm, req, resp, sizeof resp) == 0 && starts(resp, "ERR code=invalid"),
                "f436: wrong code counted toward re-lock");
      }
      snprintf(req, sizeof req, "RECOVERY-USE user=%s code=%s", uh, wrong);
      CHECK(h_local_cmd(&d, adm, req, resp, sizeof resp) == 0 && starts(resp, "ERR code=locked"),
            "f436: user is locked again before admin RECOVERY-ISSUE");
      snprintf(req, sizeof req, "RECOVERY-ISSUE user=%s count=1", uh);
      CHECK(h_local_cmd(&d, adm, req, resp, sizeof resp) == 0 && starts(resp, "OK codes="),
            "f436: admin.sock RECOVERY-ISSUE succeeds while locked");
      char unlocked[BASE32_CODE_CHARS + 1u];
      first_code(resp, unlocked);
      snprintf(req, sizeof req, "RECOVERY-USE user=%s code=%s", uh, unlocked);
      CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "OK ticket="),
            "f436: admin.sock RECOVERY-ISSUE clears the recovery lockout"); }

    /* --- a disabled user --- */
    snprintf(req, sizeof req, "DISABLE-USER user=%s", uh);
    CHECK(h_local_cmd(&d, adm, req, resp, sizeof resp) == 0 && starts(resp, "OK"),
          "policy: the user is disabled");
    snprintf(req, sizeof req, "RECOVERY-ISSUE user=%s count=1", uh);
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "ERR code=user-disabled"),
          "policy: a disabled user cannot be issued codes");
    snprintf(req, sizeof req, "RECOVERY-USE user=%s code=%s", uh, fresh);
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "ERR code=user-disabled"),
          "policy: a disabled user cannot recover");

    (void)close(fd); (void)close(adm);
    mldsa_keypair_free(&kp);
    h_stop(&d);
}

/* `revoke=all` is the stolen-device case: the most destructive thing the site
 * socket can do, so it gets a present canary on both sides. */
static void test_recovery_revoke_all(void)
{
    h_daemon_t d;
    CHECK(h_start(&d, g_dir, "recovery3.sqlite3", 1) == 0, "revoke-all: daemon starts");
    int fd = h_dial_unix(d.site_path);
    CHECK(fd >= 0, "revoke-all: connect to site.sock");

    mldsa_keypair_t kp;
    enroll_direct(&d, HANDLE1, sizeof HANDLE1, &kp);

    char uh[160], req[8192], resp[16384];
    hx(uh, sizeof uh, U1, sizeof U1);

    { uint8_t seen[STORE_PK_BYTES];
      CHECK(store_lookup_active(d.store, HANDLE1, sizeof HANDLE1, seen, NULL, 0, NULL, NULL) == STORE_OK,
            "revoke-all: the old device is active BEFORE recovery (present canary)"); }

    /* Req 9 reaches live sessions here too (CLAIMS D9): a session is open
     * through both recoveries, and only revoke=all may close it. */
    h_client_t c;
    { uint8_t lc[32];
      CHECK(h_login(&d, &c, HANDLE1, sizeof HANDLE1, &kp) == 0 && h_get_login_code(&d, &c, lc) == 0,
            "revoke-all: the old device has a live session"); }
    snprintf(req, sizeof req, "RECOVERY-ISSUE user=%s count=1", uh);
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "OK codes="),
          "revoke-all: codes issued for the revoke=none recovery");
    { char c0[BASE32_CODE_CHARS + 1u];
      first_code(resp, c0);
      snprintf(req, sizeof req, "RECOVERY-USE user=%s code=%s revoke=none", uh, c0);
      CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "OK ticket="),
            "revoke-all: a revoke=none recovery succeeds");
      CHECK(serving_for(&d, U1, sizeof U1) == 1u,
            "revoke-all: revoke=none leaves the user's live session open"); }

    snprintf(req, sizeof req, "RECOVERY-ISSUE user=%s count=1", uh);
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "OK codes="),
          "revoke-all: codes issued");
    char code[BASE32_CODE_CHARS + 1u];
    first_code(resp, code);

    snprintf(req, sizeof req, "RECOVERY-USE user=%s code=%s revoke=bogus", uh, code);
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "ERR code=malformed"),
          "revoke-all: an unknown revoke= value is malformed, not treated as `none`");

    snprintf(req, sizeof req, "RECOVERY-USE user=%s code=%s revoke=all", uh, code);
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "OK ticket="),
          "revoke-all: recovery with revoke=all succeeds");
    { uint8_t seen[STORE_PK_BYTES];
      CHECK(store_lookup_active(d.store, HANDLE1, sizeof HANDLE1, seen, NULL, 0, NULL, NULL) == STORE_ERR_NOT_FOUND,
            "revoke-all: the lost device is revoked -- its next handshake gets the decoy"); }
    CHECK(serving_for(&d, U1, sizeof U1) == 0u,
          "revoke-all: the lost device's live session was CLOSED, not just revoked in the store (Req 9)");

    (void)close(fd);
    h_client_close(&c);
    mldsa_keypair_free(&kp);
    h_stop(&d);
}

/* ------------------------------------------- Req 7: rejected AND logged */

/* Runs one request with the journal captured at INFO and returns what was
 * logged (the caller frees it), so each path's lines are checked against that
 * request alone rather than found anywhere in a shared log. */
static char *logged_cmd(h_daemon_t *d, int fd, const char *req, char *resp, size_t cap)
{
    char path[512];
    snprintf(path, sizeof path, "%s/req7.log", g_dir);
    FILE *lf = fopen(path, "w+");
    if (lf == NULL) { resp[0] = '\0'; return NULL; }
    authd_log_init(lf, AUTHD_LOG_INFO);
    if (h_local_cmd(d, fd, req, resp, cap) != 0) { resp[0] = '\0'; }
    authd_log_init(stderr, AUTHD_LOG_ERROR);
    fflush(lf);
    long n = ftell(lf);
    if (n < 0) { n = 0; }
    rewind(lf);
    char *buf = (char *)calloc((size_t)n + 1u, 1u);
    if (buf != NULL && fread(buf, 1, (size_t)n, lf) != (size_t)n) { buf[0] = '\0'; }
    fclose(lf);
    return buf;
}

/* The three lines §15 requires for every Req 7 rejection: the event with the
 * handle, then the fingerprint of the key the handle holds and of the key that
 * was presented -- each compared with a SHA-256 computed here. */
static int req7_logged(const char *log, const char *id, const uint8_t *old_pk, const uint8_t *new_pk)
{
    if (log == NULL || strstr(log, "event=enroll-key-mismatch slot=") == NULL) { return 0; }
    char want[256], hex[crypto_hash_sha256_BYTES * 2u + 1u];
    uint8_t fp[crypto_hash_sha256_BYTES];
    snprintf(want, sizeof want, "id=%s", id);
    if (strstr(log, want) == NULL) { return 0; }
    crypto_hash_sha256(fp, old_pk, STORE_PK_BYTES);
    hx(hex, sizeof hex, fp, sizeof fp);
    snprintf(want, sizeof want, "event=enroll-key-mismatch-old fp=%s", hex);
    if (strstr(log, want) == NULL) { return 0; }
    crypto_hash_sha256(fp, new_pk, STORE_PK_BYTES);
    hx(hex, sizeof hex, fp, sizeof fp);
    snprintf(want, sizeof want, "event=enroll-key-mismatch-new fp=%s", hex);
    return strstr(log, want) != NULL;
}

static int head_is(const h_daemon_t *d, const uint8_t want[STORE_AUDIT_MAC_BYTES])
{
    uint8_t now[STORE_AUDIT_MAC_BYTES];
    return store_audit_head_mac(d->store, now) == STORE_OK && memcmp(now, want, sizeof now) == 0;
}

/* Req 7 (spec §5): re-registering an existing handle with a different key is
 * rejected AND logged -- the logging half is this daemon's own obligation, and
 * §15 lists every Req 7 rejection, with both fingerprints, as always logged.
 * Erratum 45: the journal is that log; a refused enrollment writes nothing to
 * the store, the audit chain included (F47).
 *
 * Four paths refuse a known handle's different key. Until V4-15a only the
 * first logged anything (F97): the other three answered `pk-in-use` in
 * silence, because the daemon's pre-check (a three-join over ACTIVE key,
 * device and user) cannot see them and the store's CONFLICT did not say why. */
static void test_req7_logged(void)
{
    h_daemon_t d;
    CHECK(h_start(&d, g_dir, "req7.sqlite3", 1) == 0, "req7: daemon starts");
    int fd = h_dial_unix(d.site_path);
    CHECK(fd >= 0, "req7: connect to site.sock");

    mldsa_keypair_t kp, other;
    enroll_direct(&d, HANDLE1, sizeof HANDLE1, &kp);
    CHECK(mldsa_keypair_generate(&other) == 0, "req7: the key presented against known handles");

    char uh[160], hh[160], pkh[4000], req[8192], resp[16384];
    uint8_t head[STORE_AUDIT_MAC_BYTES];
    hx(uh, sizeof uh, U1, sizeof U1);
    hx(hh, sizeof hh, HANDLE1, sizeof HANDLE1);
    hx(pkh, sizeof pkh, other.public_key, sizeof other.public_key);

    /* (a) via=site against an active device: the daemon's own pre-check. */
    CHECK(store_audit_head_mac(d.store, head) == STORE_OK, "req7: audit head read");
    snprintf(req, sizeof req, "ENROLL user=%s handle=%s pk=%s via=site", uh, hh, pkh);
    { char *log = logged_cmd(&d, fd, req, resp, sizeof resp);
      CHECK(starts(resp, "ERR code=exists-different-key"),
            "req7(site): a known handle with a different key is refused");
      CHECK(req7_logged(log, "d1aa", kp.public_key, other.public_key),
            "req7(site): the refusal is logged with both key fingerprints");
      CHECK(head_is(&d, head), "req7(site): the refusal wrote nothing to the audit chain (erratum 45)");
      free(log); }

    /* (b) via=site naming a handle whose OWNER is disabled. The request names
     *     another user -- naming the disabled owner is refused earlier, as
     *     user-disabled -- so the three-join misses the handle and the store
     *     refuses it. */
    { const uint8_t U2[] = { 'u','2' }, H2[] = { 'd','2','b','b' }, NEWU[] = { 'n','u' };
      mldsa_keypair_t kp2;
      char h2h[160], nuh[160];
      CHECK(mldsa_keypair_generate(&kp2) == 0, "req7: the disabled owner's key");
      CHECK(store_add_user(d.store, U2, sizeof U2, STORE_ROLE_USER) == STORE_OK &&
            store_enroll_device(d.store, H2, sizeof H2, U2, sizeof U2, kp2.public_key,
                                "site", "test", NULL, 0) == STORE_OK &&
            store_disable_user(d.store, U2, sizeof U2, "test", (const uint8_t *)"x", 1u) == STORE_OK,
            "req7: fixture -- u2's device is enrolled, then u2 is disabled");
      hx(h2h, sizeof h2h, H2, sizeof H2);
      hx(nuh, sizeof nuh, NEWU, sizeof NEWU);
      CHECK(store_audit_head_mac(d.store, head) == STORE_OK, "req7: audit head read");
      snprintf(req, sizeof req, "ENROLL user=%s handle=%s pk=%s via=site", nuh, h2h, pkh);
      char *log = logged_cmd(&d, fd, req, resp, sizeof resp);
      CHECK(starts(resp, "ERR code=exists-different-key"),
            "req7(disabled owner): the handle's different key is refused as exists-different-key");
      CHECK(req7_logged(log, "d2bb", kp2.public_key, other.public_key),
            "req7(disabled owner): the refusal is logged with both key fingerprints");
      CHECK(head_is(&d, head), "req7(disabled owner): the refusal wrote nothing to the audit chain");
      { store_role_t r; char st[16];
        CHECK(store_get_user(d.store, NEWU, sizeof NEWU, &r, st, sizeof st) == STORE_ERR_NOT_FOUND,
              "req7(disabled owner): the refused request created no user (F47)"); }
      free(log);
      mldsa_keypair_free(&kp2); }

    /* (c) via=site naming a REVOKED device's handle. Handles are never reused,
     *     so no key but the one it had can ever be registered under it. */
    { const uint8_t H3[] = { 'd','1','r','v' };
      mldsa_keypair_t kp3;
      char h3h[160];
      CHECK(mldsa_keypair_generate(&kp3) == 0, "req7: the revoked device's key");
      CHECK(store_enroll_device(d.store, H3, sizeof H3, U1, sizeof U1, kp3.public_key,
                                "site", "test", NULL, 0) == STORE_OK &&
            store_revoke_device(d.store, H3, sizeof H3, "test", (const uint8_t *)"x", 1u) == STORE_OK,
            "req7: fixture -- d1rv is enrolled, then revoked");
      hx(h3h, sizeof h3h, H3, sizeof H3);
      CHECK(store_audit_head_mac(d.store, head) == STORE_OK, "req7: audit head read");
      snprintf(req, sizeof req, "ENROLL user=%s handle=%s pk=%s via=site", uh, h3h, pkh);
      char *log = logged_cmd(&d, fd, req, resp, sizeof resp);
      CHECK(starts(resp, "ERR code=exists-different-key"),
            "req7(revoked handle): a new key under a revoked handle is refused as exists-different-key");
      CHECK(req7_logged(log, "d1rv", kp3.public_key, other.public_key),
            "req7(revoked handle): the refusal is logged with both key fingerprints");
      CHECK(head_is(&d, head), "req7(revoked handle): the refusal wrote nothing to the audit chain");
      free(log);
      mldsa_keypair_free(&kp3); }

    /* (d) via=recovery: a ticket authorises a NEW device, never a new key for
     *     a known handle -- and the refusal must not spend it. */
    { snprintf(req, sizeof req, "RECOVERY-ISSUE user=%s count=1", uh);
      CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "OK codes="),
            "req7: recovery codes issued");
      char code[BASE32_CODE_CHARS + 1u];
      first_code(resp, code);
      snprintf(req, sizeof req, "RECOVERY-USE user=%s code=%s", uh, code);
      CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "OK ticket="),
            "req7: a ticket is issued");
      char ticket_hex[80] = {0};
      { const char *t = strstr(resp, "ticket=");
        if (t != NULL) { sscanf(t + 7, "%79[0-9a-f]", ticket_hex); } }
      CHECK(store_audit_head_mac(d.store, head) == STORE_OK, "req7: audit head read");
      snprintf(req, sizeof req, "ENROLL user=%s handle=%s pk=%s via=recovery ticket=%s",
               uh, hh, pkh, ticket_hex);
      char *log = logged_cmd(&d, fd, req, resp, sizeof resp);
      CHECK(starts(resp, "ERR code=exists-different-key"),
            "req7(recovery): a known handle with a different key is refused as exists-different-key");
      CHECK(req7_logged(log, "d1aa", kp.public_key, other.public_key),
            "req7(recovery): the refusal is logged with both key fingerprints");
      CHECK(head_is(&d, head), "req7(recovery): the refusal wrote nothing to the audit chain");
      free(log);
      const uint8_t H4[] = { 'd','1','n','w' };
      char h4h[160];
      hx(h4h, sizeof h4h, H4, sizeof H4);
      snprintf(req, sizeof req, "ENROLL user=%s handle=%s pk=%s via=recovery ticket=%s",
               uh, h4h, pkh, ticket_hex);
      CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "OK fp="),
            "req7(recovery): the refusal did not spend the ticket -- it still enrolls a new device"); }

    (void)close(fd);
    mldsa_keypair_free(&kp);
    mldsa_keypair_free(&other);
    h_stop(&d);
}

/* V4-20, audit finding F48: a byte-identical re-enrollment is idempotent only
 * for the user the handle belongs to. The pre-check compared the key and never
 * the owner, so `ENROLL user=u2 handle=<u1's> pk=<u1's>` answered
 * `OK fp= idempotent=1` -- a site could conclude it had enrolled a device for
 * u2 -- and via=recovery answered a plain `OK fp=` without spending the
 * ticket. Each is the key-reuse refusal now: `pk-in-use`. */
static void test_enroll_other_users_handle(void)
{
    h_daemon_t d;
    CHECK(h_start(&d, g_dir, "owner.sqlite3", 1) == 0, "owner: daemon starts");
    int fd = h_dial_unix(d.site_path);
    CHECK(fd >= 0, "owner: connect to site.sock");

    mldsa_keypair_t kp, fresh;
    enroll_direct(&d, HANDLE1, sizeof HANDLE1, &kp);
    CHECK(mldsa_keypair_generate(&fresh) == 0, "owner: a fresh key for u2's own device");
    const uint8_t U2[] = { 'u','2' }, NEWU[] = { 'n','u' }, H2[] = { 'd','2','o','w' };
    CHECK(store_add_user(d.store, U2, sizeof U2, STORE_ROLE_USER) == STORE_OK, "owner: u2 exists");

    char uh[160], u2h[160], nuh[160], hh[160], h2h[160], pkh[4000], freshh[4000];
    char req[9000], resp[16384];
    uint8_t head[STORE_AUDIT_MAC_BYTES];
    hx(uh, sizeof uh, U1, sizeof U1);
    hx(u2h, sizeof u2h, U2, sizeof U2);
    hx(nuh, sizeof nuh, NEWU, sizeof NEWU);
    hx(hh, sizeof hh, HANDLE1, sizeof HANDLE1);
    hx(h2h, sizeof h2h, H2, sizeof H2);
    hx(pkh, sizeof pkh, kp.public_key, sizeof kp.public_key);
    hx(freshh, sizeof freshh, fresh.public_key, sizeof fresh.public_key);

    /* the canary: the owner's own re-enrollment is still idempotent */
    snprintf(req, sizeof req, "ENROLL user=%s handle=%s pk=%s via=site", uh, hh, pkh);
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && strstr(resp, "idempotent=1") != NULL,
          "owner(canary): u1 re-enrolling its own handle and key is idempotent");

    CHECK(store_audit_head_mac(d.store, head) == STORE_OK, "owner: audit head read");
    snprintf(req, sizeof req, "ENROLL user=%s handle=%s pk=%s via=site", u2h, hh, pkh);
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "ERR code=pk-in-use"),
          "owner(site): another user naming the handle and its key is refused as pk-in-use");
    snprintf(req, sizeof req, "ENROLL user=%s handle=%s pk=%s via=site", nuh, hh, pkh);
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "ERR code=pk-in-use"),
          "owner(site, new user): a request naming a fresh user is refused as pk-in-use");
    { store_role_t r; char st[16];
      CHECK(store_get_user(d.store, NEWU, sizeof NEWU, &r, st, sizeof st) == STORE_ERR_NOT_FOUND,
            "owner(site, new user): the refused request created no user (F47)"); }
    CHECK(head_is(&d, head), "owner(site): the refusals wrote nothing to the audit chain");

    /* via=recovery, with a ticket of u2's own */
    snprintf(req, sizeof req, "RECOVERY-ISSUE user=%s count=1", u2h);
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "OK codes="),
          "owner: recovery codes issued to u2");
    char code[BASE32_CODE_CHARS + 1u];
    first_code(resp, code);
    snprintf(req, sizeof req, "RECOVERY-USE user=%s code=%s", u2h, code);
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "OK ticket="),
          "owner: u2 is issued a ticket");
    char ticket_hex[80] = {0};
    { const char *t = strstr(resp, "ticket=");
      if (t != NULL) { sscanf(t + 7, "%79[0-9a-f]", ticket_hex); } }
    CHECK(store_audit_head_mac(d.store, head) == STORE_OK, "owner: audit head read");
    snprintf(req, sizeof req, "ENROLL user=%s handle=%s pk=%s via=recovery ticket=%s",
             u2h, hh, pkh, ticket_hex);
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "ERR code=pk-in-use"),
          "owner(recovery): u2's ticket naming u1's handle and key is refused as pk-in-use");
    CHECK(head_is(&d, head), "owner(recovery): the refusal wrote nothing to the audit chain");
    { uint8_t got[STORE_PK_BYTES], uid[STORE_ID_MAX];
      size_t uid_len = 0;
      CHECK(store_lookup_active(d.store, HANDLE1, sizeof HANDLE1, got, uid, sizeof uid, &uid_len, NULL)
                == STORE_OK && uid_len == sizeof U1 && memcmp(uid, U1, sizeof U1) == 0,
            "owner: the handle still belongs to u1"); }
    snprintf(req, sizeof req, "ENROLL user=%s handle=%s pk=%s via=recovery ticket=%s",
             u2h, h2h, freshh, ticket_hex);
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "OK fp="),
          "owner(recovery): the refusal did not spend the ticket -- it still enrolls u2's new device");

    (void)close(fd);
    mldsa_keypair_free(&kp);
    mldsa_keypair_free(&fresh);
    h_stop(&d);
}

/* V4-60 (audit F123): REVOKE-TOKENS user= handle= revokes only that user's
 * tokens on that handle. Before, only the handle was bound: a request naming
 * one user and another user's device revoked the other user's tokens and
 * counted them. Nothing had ever sent the handle= form. */
static void test_revoke_tokens_scope(void)
{
    h_daemon_t d;
    mldsa_keypair_t kp;
    CHECK(h_start(&d, g_dir, "rvscope.sqlite3", 1) == 0, "rvscope: daemon starts");
    enroll_direct(&d, HANDLE1, sizeof HANDLE1, &kp);                 /* HANDLE1 is u1's */
    static const uint8_t U2[] = { 'u','2' };
    CHECK(store_add_user(d.store, U2, sizeof U2, STORE_ROLE_USER) == STORE_OK, "rvscope: a second user");
    uint8_t th[STORE_HASH_BYTES];
    memset(th, 0x5A, sizeof th);
    const int64_t now = d.app.now_unix;
    CHECK(store_add_token(d.store, th, U1, sizeof U1, HANDLE1, sizeof HANDLE1, NULL, 0,
                          now, now + 3600, now + 3600) == STORE_OK, "rvscope: a token for u1's device");
    store_token_verdict_t v = STORE_TOKEN_UNKNOWN;

    int fd = h_dial_unix(d.site_path);
    CHECK(fd >= 0, "rvscope: connect to site.sock");
    char uh1[16], uh2[16], hh[16], req[256], resp[512];
    hx(uh1, sizeof uh1, U1, sizeof U1);
    hx(uh2, sizeof uh2, U2, sizeof U2);
    hx(hh, sizeof hh, HANDLE1, sizeof HANDLE1);

    /* F745 (V4-355): and the journal says whose tokens were ended. */
    FILE *tlog = tmpfile();
    if (tlog != NULL) { authd_log_init(tlog, AUTHD_LOG_INFO); }
    snprintf(req, sizeof req, "REVOKE-TOKENS user=%s handle=%s", uh2, hh);
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "OK count=0\n"),
          "rvscope: naming another user with this handle revokes nothing: OK count=0 (F123)");
    CHECK(log_lines(tlog, "event=tokens-revoked") == 0, "rvscope: and a request that ended no token logs no revocation (F745)");
    CHECK(store_verify_token(d.store, th, now, 0u, &v, NULL) == STORE_OK && v == STORE_TOKEN_OK,
          "rvscope: ...and u1's token on the handle still verifies (F123)");
    snprintf(req, sizeof req, "REVOKE-TOKENS user=%s handle=%s", uh1, hh);
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "OK count=1\n"),
          "rvscope: the handle's own user revokes its token: OK count=1 (the canary)");
    CHECK(store_verify_token(d.store, th, now, 0u, &v, NULL) == STORE_OK && v == STORE_TOKEN_UNKNOWN,
          "rvscope: ...and the token is gone");
    { char want[96];
      (void)snprintf(want, sizeof want, "warn event=tokens-revoked slot=");
      char idline[96];
      (void)snprintf(idline, sizeof idline, " id=%.*s\n", (int)sizeof U1, (const char *)U1);   /* as the log writes an id: its bytes */
      int named = 0;
      if (tlog != NULL) {
          char line[512];
          (void)fflush(tlog); rewind(tlog);
          while (fgets(line, sizeof line, tlog) != NULL) {
              if (strstr(line, want) != NULL && strstr(line, idline) != NULL) { named++; }
          }
      }
      CHECK(named == 1 && log_lines(tlog, "info event=tokens-revoked count=1") == 1,
            "rvscope: the revocation is in the journal with the user it was about and how many tokens (F745)"); }
    authd_log_init(stderr, AUTHD_LOG_ERROR);
    if (tlog != NULL) { (void)fclose(tlog); }

    (void)close(fd);
    mldsa_keypair_free(&kp);
    h_stop(&d);
}


/* V4-80: what was issued before a security event must not outlive it (spec
 * 10.3's third guarantee). Recovery tickets and login codes, across the events
 * that are meant to end them: a re-issue of recovery codes, a `revoke=all`, a
 * disable and re-enable, and a rotation that drops tokens. */
static int ticket_of(const char *resp, char out[80])
{
    const char *p = strstr(resp, "ticket=");
    if (p == NULL) { return -1; }
    p += 7;
    size_t n = 0;
    while (n < 79u && p[n] != '\0' && p[n] != ' ' && p[n] != '\n') { out[n] = p[n]; n++; }
    out[n] = '\0';
    return (n == 64u) ? 0 : -1;
}

static int fresh_device_req(char *req, size_t cap, const char *uh, const char *tag, const char *ticket)
{
    mldsa_keypair_t k;
    if (mldsa_keypair_generate(&k) != 0) { return -1; }
    static char pkh[4000];
    char hh[64];
    hx(pkh, sizeof pkh, k.public_key, sizeof k.public_key);
    hx(hh, sizeof hh, (const uint8_t *)tag, strlen(tag));
    snprintf(req, cap, "ENROLL user=%s handle=%s pk=%s via=recovery ticket=%s", uh, hh, pkh, ticket);
    mldsa_keypair_free(&k);
    return 0;
}

static void test_issued_before_outlives(void)
{
    h_daemon_t d;
    mldsa_keypair_t kp;
    CHECK(h_start(&d, g_dir, "outlive.sqlite3", 1) == 0, "outlive: daemon starts");
    enroll_direct(&d, HANDLE1, sizeof HANDLE1, &kp);
    int fd = h_dial_unix(d.site_path), adm = h_dial_unix(d.admin_path);
    CHECK(fd >= 0 && adm >= 0, "outlive: connect");
    static char req[9000], resp[16384];
    char uh[160], c1[BASE32_CODE_CHARS + 1u], c2[BASE32_CODE_CHARS + 1u], t1[80], t2[80];
    hx(uh, sizeof uh, U1, sizeof U1);

    /* 1. A ticket from before a RECOVERY-ISSUE. */
    snprintf(req, sizeof req, "RECOVERY-ISSUE user=%s count=2", uh);
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "OK codes="), "outlive: codes issued");
    first_code(resp, c1);
    snprintf(req, sizeof req, "RECOVERY-USE user=%s code=%s", uh, c1);
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && ticket_of(resp, t1) == 0, "outlive: a ticket");
    snprintf(req, sizeof req, "RECOVERY-ISSUE user=%s count=2", uh);
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "OK codes="), "outlive: codes re-issued");
    nth_code(resp, 0u, c1); nth_code(resp, 1u, c2);
    CHECK(fresh_device_req(req, sizeof req, uh, "dA", t1) == 0 &&
          h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "ERR code=ticket-invalid"),
          "outlive: a ticket from before a RECOVERY-ISSUE does not enroll after it");

    /* 2. A ticket from before a revoke=all (the stolen-device path). */
    snprintf(req, sizeof req, "RECOVERY-USE user=%s code=%s", uh, c1);
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && ticket_of(resp, t1) == 0, "outlive: a ticket (2)");
    snprintf(req, sizeof req, "RECOVERY-USE user=%s code=%s revoke=all", uh, c2);
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && ticket_of(resp, t2) == 0, "outlive: revoke=all's own ticket");
    CHECK(fresh_device_req(req, sizeof req, uh, "dB", t1) == 0 &&
          h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "ERR code=ticket-invalid"),
          "outlive: a ticket from before a revoke=all does not enroll after it");
    CHECK(fresh_device_req(req, sizeof req, uh, "dC", t2) == 0 &&
          h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "OK fp="),
          "outlive: ...while revoke=all's own ticket does (the canary)");

    /* 3. A ticket held across DISABLE-USER and ENABLE-USER. */
    snprintf(req, sizeof req, "RECOVERY-ISSUE user=%s count=1", uh);
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "OK codes="), "outlive: codes (3)");
    first_code(resp, c1);
    snprintf(req, sizeof req, "RECOVERY-USE user=%s code=%s", uh, c1);
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && ticket_of(resp, t1) == 0, "outlive: a ticket (3)");
    snprintf(req, sizeof req, "DISABLE-USER user=%s", uh);
    CHECK(h_local_cmd(&d, adm, req, resp, sizeof resp) == 0 && starts(resp, "OK"), "outlive: disabled");
    snprintf(req, sizeof req, "ENABLE-USER user=%s", uh);
    CHECK(h_local_cmd(&d, adm, req, resp, sizeof resp) == 0 && starts(resp, "OK"), "outlive: re-enabled");
    CHECK(fresh_device_req(req, sizeof req, uh, "dD", t1) == 0 &&
          h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "ERR code=ticket-invalid"),
          "outlive: a ticket held across a disable does not enroll after the re-enable");

    (void)close(fd); (void)close(adm);
    mldsa_keypair_free(&kp);
    h_stop(&d);
}

static void test_codes_outlive(void)
{
    char uh[160], req[512], resp[4096], hexcode[80];
    hx(uh, sizeof uh, U1, sizeof U1);

    /* 4. A login code held across DISABLE-USER and ENABLE-USER, never shown in between. */
    { h_daemon_t d; mldsa_keypair_t kp; h_client_t c; uint8_t code[32];
      CHECK(h_start(&d, g_dir, "outlive2.sqlite3", 1) == 0, "outlive: daemon starts (codes)");
      enroll_direct(&d, HANDLE1, sizeof HANDLE1, &kp);
      int fd = h_dial_unix(d.site_path), adm = h_dial_unix(d.admin_path);
      CHECK(h_login(&d, &c, HANDLE1, sizeof HANDLE1, &kp) == 0 && h_get_login_code(&d, &c, code) == 0,
            "outlive: a login code is held");
      h_client_close(&c);
      snprintf(req, sizeof req, "DISABLE-USER user=%s", uh);
      CHECK(h_local_cmd(&d, adm, req, resp, sizeof resp) == 0 && starts(resp, "OK"), "outlive: disabled (codes)");
      snprintf(req, sizeof req, "ENABLE-USER user=%s", uh);
      CHECK(h_local_cmd(&d, adm, req, resp, sizeof resp) == 0 && starts(resp, "OK"), "outlive: re-enabled (codes)");
      hx(hexcode, sizeof hexcode, code, sizeof code);
      snprintf(req, sizeof req, "EXCHANGE code=%s state=", hexcode);
      CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "ERR"),
            "outlive: a login code held across a disable and re-enable does not exchange");
      (void)close(fd); (void)close(adm);
      mldsa_keypair_free(&kp);
      h_stop(&d); }

    /* 4b. V4-81: a RECOVERY-ISSUE ends tickets, not another device's login in
     * flight -- the code held here still exchanges. */
    { h_daemon_t d; mldsa_keypair_t kp; h_client_t c; uint8_t code[32];
      CHECK(h_start(&d, g_dir, "outlive4.sqlite3", 1) == 0, "outlive: daemon starts (re-issue)");
      enroll_direct(&d, HANDLE1, sizeof HANDLE1, &kp);
      int fd = h_dial_unix(d.site_path);
      CHECK(h_login(&d, &c, HANDLE1, sizeof HANDLE1, &kp) == 0 && h_get_login_code(&d, &c, code) == 0,
            "outlive: a login code is held (re-issue)");
      h_client_close(&c);
      snprintf(req, sizeof req, "RECOVERY-ISSUE user=%s count=1", uh);
      CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "OK codes="), "outlive: codes re-issued");
      hx(hexcode, sizeof hexcode, code, sizeof code);
      snprintf(req, sizeof req, "EXCHANGE code=%s state=", hexcode);
      CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "OK token="),
            "outlive: a RECOVERY-ISSUE leaves another login's code usable (V4-81)");
      (void)close(fd);
      mldsa_keypair_free(&kp);
      h_stop(&d); }

    /* 5. A login code held across a rotation that drops tokens (the key leaked). */
    { h_daemon_t d; mldsa_keypair_t kp, kp2; h_client_t c; uint8_t code[32];
      CHECK(h_start(&d, g_dir, "outlive3.sqlite3", 1) == 0, "outlive: daemon starts (rotate)");
      enroll_direct(&d, HANDLE1, sizeof HANDLE1, &kp);
      CHECK(mldsa_keypair_generate(&kp2) == 0, "outlive: new key");
      int fd = h_dial_unix(d.site_path);
      CHECK(h_login(&d, &c, HANDLE1, sizeof HANDLE1, &kp) == 0 && h_get_login_code(&d, &c, code) == 0,
            "outlive: a login code is held (rotate)");
      h_client_close(&c);
      static const uint8_t HSID[STORE_HSID_BYTES] = { 9 };
      CHECK(store_rotate_key(d.store, HANDLE1, sizeof HANDLE1, kp2.public_key, kp.public_key,
                             HSID, sizeof HSID, 1, d.app.now_unix, NULL, NULL) == STORE_OK,
            "outlive: the key rotates, dropping tokens (it leaked)");
      hx(hexcode, sizeof hexcode, code, sizeof code);
      snprintf(req, sizeof req, "EXCHANGE code=%s state=", hexcode);
      CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "ERR"),
            "outlive: a login code from before a token-dropping rotation does not exchange");
      (void)close(fd);
      mldsa_keypair_free(&kp); mldsa_keypair_free(&kp2);
      h_stop(&d); }
}

/* V4-377, F868: a rotation that drops tokens (the key leaked) ends the
 * user's unused recovery codes too; one that keeps tokens leaves them. */
static void test_leaked_rotation_ends_codes(void)
{
    h_daemon_t d;
    mldsa_keypair_t kp, kp2, kp3;
    CHECK(h_start(&d, g_dir, "rotcodes.sqlite3", 1) == 0, "rotcodes: daemon starts");
    enroll_direct(&d, HANDLE1, sizeof HANDLE1, &kp);
    CHECK(mldsa_keypair_generate(&kp2) == 0 && mldsa_keypair_generate(&kp3) == 0, "rotcodes: two new keys");
    int fd = h_dial_unix(d.site_path);
    static char req[9000], resp[16384];
    char uh[160], c1[BASE32_CODE_CHARS + 1u], c2[BASE32_CODE_CHARS + 1u];
    hx(uh, sizeof uh, U1, sizeof U1);
    /* Extend for V4-384: U1 pre-minted enroll_ticket survives drop_tokens=0,
     * is invalidated by drop_tokens=1, and U2's unused recovery code and
     * pre-minted enroll_ticket both remain valid after U1's drop_tokens=1. */
    static const uint8_t U2[] = { 'u', '2', 'r', 'o', 't' };
    static const uint8_t H2[] = { 'd', '2', 'r', 'o', 't' };
    static const uint8_t HN1[] = { 'd', '1', 't', 'k', 'n' };
    static const uint8_t HN2[] = { 'd', '2', 't', 'k', 'n' };
    static const uint8_t HN3[] = { 'd', '1', 'k', 'e', 'p' };
    mldsa_keypair_t kp_u2, kp_n1, kp_n2, kp_n3;
    CHECK(mldsa_keypair_generate(&kp_u2) == 0 && mldsa_keypair_generate(&kp_n1) == 0 &&
          mldsa_keypair_generate(&kp_n2) == 0 && mldsa_keypair_generate(&kp_n3) == 0, "rotcodes: u2/new keys");
    CHECK(store_add_user(d.store, U2, sizeof U2, STORE_ROLE_USER) == STORE_OK &&
          store_enroll_device(d.store, H2, sizeof H2, U2, sizeof U2, kp_u2.public_key,
                              "site", "u2", NULL, 0) == STORE_OK, "rotcodes: u2 enrolled");
    char u2h[160], u2c1[BASE32_CODE_CHARS + 1u], u2c2[BASE32_CODE_CHARS + 1u], c3[BASE32_CODE_CHARS + 1u];
    char t_u1_pre[80] = {0}, t_u1_leak[80] = {0}, t_u2[80] = {0};
    char hn1[160], hn2[160], hn3[160];
    static char pk1h[2u * MLDSA_PUBLIC_KEY_BYTES + 1u], pk2h[2u * MLDSA_PUBLIC_KEY_BYTES + 1u], pk3h[2u * MLDSA_PUBLIC_KEY_BYTES + 1u];
    hx(u2h, sizeof u2h, U2, sizeof U2);
    hx(hn1, sizeof hn1, HN1, sizeof HN1);
    hx(hn2, sizeof hn2, HN2, sizeof HN2);
    hx(hn3, sizeof hn3, HN3, sizeof HN3);
    hx(pk1h, sizeof pk1h, kp_n1.public_key, MLDSA_PUBLIC_KEY_BYTES);
    hx(pk2h, sizeof pk2h, kp_n2.public_key, MLDSA_PUBLIC_KEY_BYTES);
    hx(pk3h, sizeof pk3h, kp_n3.public_key, MLDSA_PUBLIC_KEY_BYTES);
    snprintf(req, sizeof req, "RECOVERY-ISSUE user=%s count=3", uh);
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "OK codes="), "rotcodes: codes issued");
    nth_code(resp, 0u, c1); nth_code(resp, 1u, c2); nth_code(resp, 2u, c3);
    snprintf(req, sizeof req, "RECOVERY-ISSUE user=%s count=2", u2h);
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "OK codes="), "rotcodes: u2 codes issued");
    nth_code(resp, 0u, u2c1); nth_code(resp, 1u, u2c2);
    snprintf(req, sizeof req, "RECOVERY-USE user=%s code=%s", uh, c3);
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "OK ticket="), "rotcodes: u1 pre-rotation ticket");
    { const char *t = strstr(resp, "ticket="); if (t != NULL) { sscanf(t + 7, "%79[0-9a-f]", t_u1_pre); } }
    snprintf(req, sizeof req, "RECOVERY-USE user=%s code=%s", u2h, u2c1);
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "OK ticket="), "rotcodes: u2 pre-rotation ticket");
    { const char *t = strstr(resp, "ticket="); if (t != NULL) { sscanf(t + 7, "%79[0-9a-f]", t_u2); } }
    static const uint8_t HS1[STORE_HSID_BYTES] = { 21 }, HS2[STORE_HSID_BYTES] = { 22 };
    CHECK(store_rotate_key(d.store, HANDLE1, sizeof HANDLE1, kp2.public_key, kp.public_key,
                           HS1, sizeof HS1, 0, d.app.now_unix, NULL, NULL) == STORE_OK,
          "rotcodes: the key rotates, keeping tokens");
    snprintf(req, sizeof req, "ENROLL user=%s handle=%s pk=%s via=recovery ticket=%s", uh, hn3, pk3h, t_u1_pre);
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "OK fp="),
          "v384 rotcodes: a ticket from before a drop_tokens=0 rotation still enrolls (canary)");
    snprintf(req, sizeof req, "RECOVERY-USE user=%s code=%s", uh, c1);
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "OK ticket="),
          "rotcodes: a recovery code still recovers after a rotation that keeps tokens -- the canary");
    { const char *t = strstr(resp, "ticket="); if (t != NULL) { sscanf(t + 7, "%79[0-9a-f]", t_u1_leak); } }
    CHECK(store_rotate_key(d.store, HANDLE1, sizeof HANDLE1, kp3.public_key, kp2.public_key,
                           HS2, sizeof HS2, 1, d.app.now_unix, NULL, NULL) == STORE_OK,
          "rotcodes: the key rotates again, dropping tokens (it leaked)");
    snprintf(req, sizeof req, "RECOVERY-USE user=%s code=%s", uh, c2);
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "ERR code=invalid"),
          "rotcodes: a recovery code from before a token-dropping rotation no longer recovers (F868)");
    snprintf(req, sizeof req, "ENROLL user=%s handle=%s pk=%s via=recovery ticket=%s", uh, hn1, pk1h, t_u1_leak);
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "ERR code=ticket-invalid"),
          "v384 rotcodes: an enroll ticket from before a token-dropping rotation is invalidated (F917)");
    snprintf(req, sizeof req, "RECOVERY-USE user=%s code=%s", u2h, u2c2);
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "OK ticket="),
          "v384 rotcodes: another user's unused recovery code survives U1's token-dropping rotation (ARH-07)");
    snprintf(req, sizeof req, "ENROLL user=%s handle=%s pk=%s via=recovery ticket=%s", u2h, hn2, pk2h, t_u2);
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "OK fp="),
          "v384 rotcodes: another user's pre-minted enroll ticket survives U1's token-dropping rotation (F917)");
    (void)close(fd);
    mldsa_keypair_free(&kp); mldsa_keypair_free(&kp2); mldsa_keypair_free(&kp3);
    mldsa_keypair_free(&kp_u2); mldsa_keypair_free(&kp_n1); mldsa_keypair_free(&kp_n2); mldsa_keypair_free(&kp_n3);
    h_stop(&d);
}

/* V4-82, F164 (the owner's choice): revoking a device ends its user's unused
 * recovery codes -- a thief's generation minted on a stolen device with them. */
static void test_revoke_ends_codes(void)
{
    h_daemon_t d;
    mldsa_keypair_t kp;
    CHECK(h_start(&d, g_dir, "revcodes.sqlite3", 1) == 0, "revcodes: daemon starts");
    enroll_direct(&d, HANDLE1, sizeof HANDLE1, &kp);
    int fd = h_dial_unix(d.site_path);
    static char req[9000], resp[16384];
    char uh[160], hh[160], c1[BASE32_CODE_CHARS + 1u], c2[BASE32_CODE_CHARS + 1u], c3[BASE32_CODE_CHARS + 1u];
    hx(uh, sizeof uh, U1, sizeof U1);
    hx(hh, sizeof hh, HANDLE1, sizeof HANDLE1);

    snprintf(req, sizeof req, "RECOVERY-ISSUE user=%s count=1", uh);
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "OK codes="), "revcodes: codes issued");
    first_code(resp, c1);
    snprintf(req, sizeof req, "REVOKE-DEVICE handle=%s reason=00", hh);
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "OK"), "revcodes: the device is revoked");
    snprintf(req, sizeof req, "RECOVERY-USE user=%s code=%s", uh, c1);
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "ERR code=invalid"),
          "revcodes: a recovery code from before a device revocation no longer recovers (F164)");

    /* revoke=all still works -- the code it spends is marked first -- and
     * the generation's other codes end with the devices it revokes. */
    { mldsa_keypair_t k2; char pk2h[4000];
      static const uint8_t H2[] = { 'd','2','x','x' };
      CHECK(mldsa_keypair_generate(&k2) == 0, "revcodes: a second device key");
      CHECK(store_enroll_device(d.store, H2, sizeof H2, U1, sizeof U1, k2.public_key, "site", "test", NULL, 0) == STORE_OK,
            "revcodes: a second device");
      (void)pk2h;
      mldsa_keypair_free(&k2); }
    snprintf(req, sizeof req, "RECOVERY-ISSUE user=%s count=2", uh);
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "OK codes="), "revcodes: a new generation");
    nth_code(resp, 0u, c2); nth_code(resp, 1u, c3);
    snprintf(req, sizeof req, "RECOVERY-USE user=%s code=%s revoke=all", uh, c2);
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "OK ticket="),
          "revcodes: revoke=all still recovers");
    snprintf(req, sizeof req, "RECOVERY-USE user=%s code=%s", uh, c3);
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "ERR code=invalid"),
          "revcodes: ...and the generation's other code ended with the revoked devices");

    (void)close(fd);
    mldsa_keypair_free(&kp);
    h_stop(&d);
}

/* V4-79, F158: a handshake whose pinned key stops being the handle's active key
 * between its ClientHello and its ClientAuth -- a rotation, here, as a second
 * session would do it -- gets no login code. */
static void test_key_changed_mid_handshake(void)
{
    h_daemon_t d;
    mldsa_keypair_t kp, kp_new;
    CHECK(h_start(&d, g_dir, "midhs.sqlite3", 1) == 0, "midhs: daemon starts");
    enroll_direct(&d, HANDLE1, sizeof HANDLE1, &kp);
    CHECK(mldsa_keypair_generate(&kp_new) == 0, "midhs: the new key");

    h_client_t c;
    memset(&c, 0, sizeof c);
    keystore_init(&c.pins);
    CHECK(keystore_add(&c.pins, H_SERVER_ID, sizeof H_SERVER_ID, d.server_kp.public_key) == KEYSTORE_OK,
          "midhs: client pins the server");
    c.fd = h_dial(d.port);
    CHECK(c.fd >= 0 && H_PUMP_UNTIL(&d, evloop_active(&d.ev) >= 1u), "midhs: a protocol connection");
    CHECK(handshake_initiator_init(&c.hs, HANDLE1, sizeof HANDLE1, &kp, &c.pins,
                                   H_SERVER_ID, sizeof H_SERVER_ID) == HANDSHAKE_OK, "midhs: initiator");
    uint8_t buf[AUTHD_FRAME_MAX];
    size_t n = 0, sh = 0;
    CHECK(handshake_initiator_create_client_hello(&c.hs, buf, sizeof buf, &n) == HANDSHAKE_OK &&
          h_send_frame(c.fd, buf, n) == 0 && h_recv_frame(&d, c.fd, buf, sizeof buf, &sh) == 0 &&
          handshake_initiator_verify_server_hello(&c.hs, buf, sh) == HANDSHAKE_OK,
          "midhs: the ClientHello is answered under the current key (the pin is taken)");

    static const uint8_t HSID[STORE_HSID_BYTES] = { 7 };
    CHECK(store_rotate_key(d.store, HANDLE1, sizeof HANDLE1, kp_new.public_key, kp.public_key,
                           HSID, sizeof HSID, 0, d.app.now_unix, NULL, NULL) == STORE_OK,
          "midhs: the handle's key rotates before this handshake's ClientAuth");

    const uint64_t issued = d.app.logins_issued;
    CHECK(handshake_initiator_create_client_auth(&c.hs, buf, sizeof buf, &n) == HANDSHAKE_OK &&
          h_send_frame(c.fd, buf, n) == 0, "midhs: ClientAuth under the old key is sent");
    CHECK(H_PUMP_UNTIL(&d, evloop_active(&d.ev) == 0u) && d.app.logins_issued == issued,
          "midhs: the connection is closed and NO login code is issued (F158)");

    h_client_close(&c);
    mldsa_keypair_free(&kp);
    mldsa_keypair_free(&kp_new);
    h_stop(&d);
}

/* V4-78, F155: RECOVERY-USE on site.sock has a daemon-wide budget, taken before
 * any lookup or hashing, at the daemon's own rate and burst. */
static void test_recovery_budget(void)
{
    h_daemon_t d;
    CHECK(h_start(&d, g_dir, "recovery-budget.sqlite3", 1) == 0, "budget: daemon starts");
    d.app.recovery_use_per_sec = RECOVERY_USE_PER_SEC;
    d.app.recovery_use_burst = RECOVERY_USE_BURST;
    int fd = h_dial_unix(d.site_path), adm = h_dial_unix(d.admin_path);
    CHECK(fd >= 0 && adm >= 0, "budget: connect to site.sock and admin.sock");
    char req[256], resp[4096], h[64];
    static const uint8_t GHOST[] = "nobody";
    hx(h, sizeof h, GHOST, sizeof GHOST - 1u);
    snprintf(req, sizeof req, "RECOVERY-USE user=%s code=0000000000000000", h);
    int ok = 1;
    for (unsigned i = 0; i < RECOVERY_USE_BURST; i++) {
        ok &= h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "ERR code=invalid");
    }
    CHECK(ok, "budget: the burst's attempts are served (refused `invalid`, each with its computation)");
    const uint64_t kdf = d.app.recovery_kdf_calls;
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "ERR code=busy") &&
          d.app.recovery_kdf_calls == kdf && d.app.recovery_busy == 1u,
          "budget: one past the burst is `busy`, with NO Argon2id");
    CHECK(h_local_cmd(&d, adm, req, resp, sizeof resp) == 0 && starts(resp, "ERR code=invalid"),
          "budget: admin.sock is not counted");
    d.app.now_ms += 1000u / RECOVERY_USE_PER_SEC - 1u;
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "ERR code=busy"),
          "budget: one ms before a token has accrued, still `busy`");
    d.app.now_ms += 1u;
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "ERR code=invalid"),
          "budget: once one has accrued, one attempt is served");
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "ERR code=busy"),
          "budget: ...and only one");
    /* V4-80 (F165): a rate above 1000 a second must not refill again within
     * the same millisecond. */
    d.app.recovery_use_per_sec = 1500u;
    d.app.recovery_use_burst = 2u;    /* 2: a full bucket resets the clock, which would hide it */
    d.app.recovery_budget_live = 0;
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "ERR code=invalid") &&
          h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "ERR code=invalid"),
          "budget: at 1500/s, the burst of two is served");
    d.app.now_ms += 1u;
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "ERR code=invalid"),
          "budget: at 1500/s, a millisecond later one more has accrued");
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "ERR code=busy"),
          "budget: at 1500/s, but not a second one in the same millisecond (F165)");
    (void)close(fd); (void)close(adm);
    h_stop(&d);
}

/* V4-76, F143: every RECOVERY-USE costs exactly one Argon2id computation,
 * whatever the user's state, so the time of the answer says nothing about
 * whether the user exists, how many codes it has, or its role. Counted, not
 * timed: recovery_kdf_calls is the computations actually performed. */
static void test_recovery_uniform_cost(void)
{
    h_daemon_t d;
    CHECK(h_start(&d, g_dir, "recovery-cost.sqlite3", 1) == 0, "cost: daemon starts");
    int fd = h_dial_unix(d.site_path), adm = h_dial_unix(d.admin_path);
    CHECK(fd >= 0 && adm >= 0, "cost: connect to site.sock and admin.sock");
    static const uint8_t U_NONE[] = "none", U_ONE[] = "one", U_SIXTEEN[] = "sixteen",
                         U_OFF[] = "off", U_OP[] = "op", U_LOCK[] = "lock", U_GHOST[] = "ghost";
    CHECK(store_add_user(d.store, U_NONE, sizeof U_NONE - 1u, STORE_ROLE_USER) == STORE_OK &&
          store_add_user(d.store, U_ONE, sizeof U_ONE - 1u, STORE_ROLE_USER) == STORE_OK &&
          store_add_user(d.store, U_SIXTEEN, sizeof U_SIXTEEN - 1u, STORE_ROLE_USER) == STORE_OK &&
          store_add_user(d.store, U_OFF, sizeof U_OFF - 1u, STORE_ROLE_USER) == STORE_OK &&
          store_add_user(d.store, U_OP, sizeof U_OP - 1u, STORE_ROLE_OPERATOR) == STORE_OK &&
          store_add_user(d.store, U_LOCK, sizeof U_LOCK - 1u, STORE_ROLE_USER) == STORE_OK,
          "cost: the users exist");
    char req[512], resp[16384], h[160];
    struct { const uint8_t *u; size_t n; const char *count; int admin; } issue[] = {
        { U_ONE, sizeof U_ONE - 1u, "1", 0 }, { U_SIXTEEN, sizeof U_SIXTEEN - 1u, "16", 0 },
        { U_OFF, sizeof U_OFF - 1u, "3", 0 }, { U_OP, sizeof U_OP - 1u, "3", 1 },
        { U_LOCK, sizeof U_LOCK - 1u, "3", 0 } };
    int issued = 1;
    for (size_t i = 0; i < sizeof issue / sizeof issue[0]; i++) {
        hx(h, sizeof h, issue[i].u, issue[i].n);
        snprintf(req, sizeof req, "RECOVERY-ISSUE user=%s count=%s", h, issue[i].count);
        issued &= (h_local_cmd(&d, issue[i].admin ? adm : fd, req, resp, sizeof resp) == 0 &&
                   starts(resp, "OK codes="));
    }
    CHECK(issued, "cost: codes issued (1, 16, and 3 to the users that will refuse)");
    hx(h, sizeof h, U_OFF, sizeof U_OFF - 1u);
    snprintf(req, sizeof req, "DISABLE-USER user=%s", h);
    CHECK(h_local_cmd(&d, adm, req, resp, sizeof resp) == 0 && starts(resp, "OK"), "cost: one user disabled");
    hx(h, sizeof h, U_LOCK, sizeof U_LOCK - 1u);
    for (int i = 0; i < RECOVERY_LOCK_THRESHOLD; i++) {
        snprintf(req, sizeof req, "RECOVERY-USE user=%s code=0000000000000000", h);
        (void)h_local_cmd(&d, fd, req, resp, sizeof resp);
    }
    snprintf(req, sizeof req, "RECOVERY-USE user=%s code=0000000000000000", h);
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "ERR code=locked"),
          "cost: one user locked (canary)");

    struct { const uint8_t *u; size_t n; const char *code; const char *want; const char *what; } c[] = {
        { U_GHOST, sizeof U_GHOST - 1u, "0000000000000000", "ERR code=invalid", "an unknown user" },
        { U_NONE, sizeof U_NONE - 1u, "0000000000000000", "ERR code=invalid", "a user with no codes" },
        { U_ONE, sizeof U_ONE - 1u, "0000000000000000", "ERR code=invalid", "a user with one code" },
        { U_SIXTEEN, sizeof U_SIXTEEN - 1u, "0000000000000000", "ERR code=invalid", "a user with sixteen codes" },
        { U_SIXTEEN, sizeof U_SIXTEEN - 1u, "not-a-code", "ERR code=invalid", "a string that is not a code" },
        { U_OFF, sizeof U_OFF - 1u, "0000000000000000", "ERR code=user-disabled", "a disabled user" },
        { U_OP, sizeof U_OP - 1u, "0000000000000000", "ERR code=not-permitted", "an operator, from site.sock" },
        { U_LOCK, sizeof U_LOCK - 1u, "0000000000000000", "ERR code=locked", "a locked user" },
    };
    for (size_t i = 0; i < sizeof c / sizeof c[0]; i++) {
        hx(h, sizeof h, c[i].u, c[i].n);
        snprintf(req, sizeof req, "RECOVERY-USE user=%s code=%s", h, c[i].code);
        const uint64_t before = d.app.recovery_kdf_calls;
        const int ok = h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, c[i].want);
        char what[160];
        snprintf(what, sizeof what, "cost: %s is refused with exactly ONE Argon2id", c[i].what);
        CHECK(ok && d.app.recovery_kdf_calls - before == 1u, what);
    }

    /* A generation issued before V4-76 -- crypto_pwhash_str, a salt per code --
     * still verifies, one computation per code, until it is re-issued. */
    { static const uint8_t U_OLD[] = "old";
      CHECK(store_add_user(d.store, U_OLD, sizeof U_OLD - 1u, STORE_ROLE_USER) == STORE_OK, "cost: a legacy user");
      static const char *const codes[2] = { "0123456789ABCDEF", "GHJKMNPQRSTVWXYZ" };
      char hs[2][crypto_pwhash_STRBYTES];
      const char *hp[2] = { hs[0], hs[1] };
      int made = 1;
      for (int i = 0; i < 2; i++) {
          made &= crypto_pwhash_str(hs[i], codes[i], BASE32_CODE_CHARS, d.app.recovery_ops,
                                    d.app.recovery_mem) == 0;
      }
      CHECK(made && store_recovery_replace(d.store, U_OLD, sizeof U_OLD - 1u, hp, 2, d.app.now_unix, NULL) == STORE_OK,
            "cost: two legacy $argon2id$ codes stored");
      hx(h, sizeof h, U_OLD, sizeof U_OLD - 1u);
      snprintf(req, sizeof req, "RECOVERY-USE user=%s code=%s", h, codes[1]);
      const uint64_t before = d.app.recovery_kdf_calls;
      CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "OK ticket=") &&
            d.app.recovery_kdf_calls - before == 2u,
            "cost: a legacy code still recovers, one verification per legacy code"); }

    (void)close(fd); (void)close(adm);
    h_stop(&d);
}

/* V4-70, F139: a local-API connection closing leaves the login that holds the
 * protocol slot with the same index alone. The two pools both number their
 * slots from 0, and the close callback used to map ANY slot to conns[index]. */
static void test_local_close_spares_proto(void)
{
    h_daemon_t d;
    mldsa_keypair_t kp;
    CHECK(h_start(&d, g_dir, "pools.sqlite3", 1) == 0, "pools: daemon starts");
    enroll_direct(&d, HANDLE1, sizeof HANDLE1, &kp);

    h_client_t c;
    memset(&c, 0, sizeof c);
    keystore_init(&c.pins);
    CHECK(keystore_add(&c.pins, H_SERVER_ID, sizeof H_SERVER_ID, d.server_kp.public_key) == KEYSTORE_OK,
          "pools: client pins the server");
    c.fd = h_dial(d.port);
    CHECK(c.fd >= 0 && H_PUMP_UNTIL(&d, evloop_active(&d.ev) >= 1u), "pools: a protocol connection");
    CHECK(handshake_initiator_init(&c.hs, HANDLE1, sizeof HANDLE1, &kp, &c.pins,
                                   H_SERVER_ID, sizeof H_SERVER_ID) == HANDSHAKE_OK, "pools: initiator");
    uint8_t buf[AUTHD_FRAME_MAX];
    size_t n = 0, sh = 0;
    CHECK(handshake_initiator_create_client_hello(&c.hs, buf, sizeof buf, &n) == HANDSHAKE_OK &&
          h_send_frame(c.fd, buf, n) == 0 && h_recv_frame(&d, c.fd, buf, sizeof buf, &sh) == 0 &&
          handshake_initiator_verify_server_hello(&c.hs, buf, sh) == HANDSHAKE_OK,
          "pools: ClientHello answered with a ServerHello that verifies");

    size_t p = d.nslots;
    for (size_t i = 0; i < d.nslots; i++) {
        if (d.slots[i].state == SLOT_ACTIVE) { p = i; }
    }
    CHECK(p < d.nslots && d.conns[p].stage == CONN_STAGE_AWAIT_CA,
          "pools: the login waits for its ClientAuth (canary)");

    /* A site.sock connection that takes the local slot with the SAME index,
     * is served, and closes. */
    int fd = h_dial_unix(d.site_path);
    char resp[256];
    CHECK(fd >= 0 && h_local_cmd(&d, fd, "PING", resp, sizeof resp) == 0 && starts(resp, "OK"),
          "pools: a site.sock PING is served");
    CHECK(p < H_MAX_LOCAL && d.local_slots[p].state == SLOT_ACTIVE,
          "pools: it holds the local slot with the login's index (canary)");
    (void)close(fd);
    CHECK(H_PUMP_UNTIL(&d, d.local_slots[p].state == SLOT_FREE), "pools: the site.sock connection is released");

    CHECK(d.conns[p].stage == CONN_STAGE_AWAIT_CA,
          "pools: the login is still waiting for its ClientAuth after the local slot closed");
    CHECK(handshake_initiator_create_client_auth(&c.hs, buf, sizeof buf, &n) == HANDSHAKE_OK &&
          h_send_frame(c.fd, buf, n) == 0 && handshake_initiator_finish(&c.hs) == HANDSHAKE_OK,
          "pools: ClientAuth sent");
    session_limits_t lim;
    session_default_limits(&lim);
    lim.pad_bucket = 256u;
    uint8_t code[32];
    CHECK(session_init_from_handshake(&c.sess, &c.hs, &lim, NULL, NULL) == SESSION_OK &&
          h_get_login_code(&d, &c, code) == 0,
          "pools: ...and the login completes with a login code");

    h_client_close(&c);
    mldsa_keypair_free(&kp);
    h_stop(&d);
}

/* V4-197, F275: revoking a device, or disabling its user, closes that
 * device's SESSIONS. It also closed every connection that had so far only
 * CLAIMED the handle: a ClientHello naming it, answered, and no proof of the
 * key yet. Anyone can send that. Such a connection for an unknown handle sat
 * until its deadline; for an enrolled one it was closed the instant an
 * operator revoked it. Holding a few of them open told a peer with no key
 * which handles are enrolled, when each is revoked, and (disable closes by
 * user) which handles belong to one person. */
static void test_revoke_spares_unproven(void)
{
    for (int by_user = 0; by_user < 2; by_user++) {
        h_daemon_t d;
        mldsa_keypair_t kp;
        CHECK(h_start(&d, g_dir, by_user ? "unproven-u.sqlite3" : "unproven-h.sqlite3", 1) == 0, "unproven: daemon starts");
        enroll_direct(&d, HANDLE1, sizeof HANDLE1, &kp);

        h_client_t c;
        memset(&c, 0, sizeof c);
        keystore_init(&c.pins);
        CHECK(keystore_add(&c.pins, H_SERVER_ID, sizeof H_SERVER_ID, d.server_kp.public_key) == KEYSTORE_OK,
              "unproven: client pins the server");
        c.fd = h_dial(d.port);
        CHECK(c.fd >= 0 && H_PUMP_UNTIL(&d, evloop_active(&d.ev) >= 1u), "unproven: a protocol connection");
        CHECK(handshake_initiator_init(&c.hs, HANDLE1, sizeof HANDLE1, &kp, &c.pins,
                                       H_SERVER_ID, sizeof H_SERVER_ID) == HANDSHAKE_OK, "unproven: initiator");
        uint8_t buf[AUTHD_FRAME_MAX];
        size_t n = 0, sh = 0;
        CHECK(handshake_initiator_create_client_hello(&c.hs, buf, sizeof buf, &n) == HANDSHAKE_OK &&
              h_send_frame(c.fd, buf, n) == 0 && h_recv_frame(&d, c.fd, buf, sizeof buf, &sh) == 0 &&
              handshake_initiator_verify_server_hello(&c.hs, buf, sh) == HANDSHAKE_OK,
              "unproven: ClientHello answered with a ServerHello");
        size_t p = d.nslots;
        for (size_t i = 0; i < d.nslots; i++) {
            if (d.slots[i].state == SLOT_ACTIVE) { p = i; }
        }
        CHECK(p < d.nslots && d.conns[p].stage == CONN_STAGE_AWAIT_CA,
              "unproven: the connection has claimed the handle and proved nothing (canary)");

        int fd = h_dial_unix(d.admin_path);
        char req[512], resp[1024], hh[160];
        if (by_user) {
            hx(hh, sizeof hh, U1, sizeof U1);
            snprintf(req, sizeof req, "DISABLE-USER user=%s", hh);
        } else {
            hx(hh, sizeof hh, HANDLE1, sizeof HANDLE1);
            snprintf(req, sizeof req, "REVOKE-DEVICE handle=%s reason=00", hh);
        }
        CHECK(fd >= 0 && h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "OK"),
              by_user ? "unproven: DISABLE-USER succeeds" : "unproven: REVOKE-DEVICE succeeds");
        for (int i = 0; i < 20; i++) { (void)evloop_run_once(&d.ev, 5, d.app.now_ms); }
        CHECK(p < d.nslots && d.slots[p].state == SLOT_ACTIVE && d.conns[p].stage == CONN_STAGE_AWAIT_CA,
              by_user ? "unproven: disabling the user does not close a connection that only claimed its handle (F275)"
                      : "unproven: revoking the device does not close a connection that only claimed its handle (F275)");

        /* ...and it gains nothing by having stayed: its ClientAuth, valid
         * for the key it pinned, is refused, and no login code is issued. */
        const uint64_t issued = d.app.logins_issued;
        CHECK(handshake_initiator_create_client_auth(&c.hs, buf, sizeof buf, &n) == HANDSHAKE_OK &&
              h_send_frame(c.fd, buf, n) == 0, "unproven: ClientAuth sent after the revocation");
        CHECK(H_PUMP_UNTIL(&d, evloop_active(&d.ev) == 0u) && d.app.logins_issued == issued,
              "unproven: the ClientAuth is refused and no login code is issued (the canary for Req 9)");

        (void)close(fd);
        h_client_close(&c);
        mldsa_keypair_free(&kp);
        h_stop(&d);
    }
}

/* V4-205, F282: a local peer that arrives while every local slot is taken
 * WAITS; it is not accepted and closed. The daemon is single-threaded and a
 * recovery KDF holds it for about 0.1 s; measured on Linux, any site
 * connections beyond the pool that arrived in that time were closed at
 * once (388 refusals in one burst test), and a site that opens a connection
 * per request answered each of them 503. The peer is the site or the
 * operator, not a stranger: its connection now stays in the listener's queue
 * until a slot is free. */
static void test_local_pool_full_waits(void)
{
    h_daemon_t d;
    CHECK(h_start(&d, g_dir, "localwait.sqlite3", 1) == 0, "localwait: daemon starts");
    /* F421 (V4-309): the site may hold every local slot but ONE, which is
     * kept for the administrative socket. So the pool is "full" to the site
     * at H_MAX_LOCAL - 1, and that is where its next peer waits. */
    enum { SITE_MAX = H_MAX_LOCAL - 1u };
    int held[H_MAX_LOCAL];
    int all = 1;
    for (size_t i = 0; i < H_MAX_LOCAL; i++) { held[i] = -1; }
    for (size_t i = 0; i < SITE_MAX; i++) {
        held[i] = h_dial_unix(d.site_path);
        all = all && held[i] >= 0;
    }
    CHECK(all && H_PUMP_UNTIL(&d, evloop_local_active(&d.ev) == SITE_MAX),
          "localwait: every local slot the site may hold is held by an idle connection (the canary)");

    int late = h_dial_unix(d.site_path);
    CHECK(late >= 0 && write(late, "PING\n", 5) == 5, "localwait: one more peer connects and asks");
    /* V4-328 (F609): measured three times, and the SHORTEST is what is
     * checked. A loop that spins returns from 40 turns at once; one stall
     * of 100 ms inside a single measurement made that look like sleeping
     * (campaign v129, LW2). Three stalls, one in each, would be needed now. */
    long waited_ms = 0;
    for (int m = 0; m < 3; m++) {
        struct timespec w0, w1;
        (void)clock_gettime(CLOCK_MONOTONIC, &w0);
        for (int i = 0; i < 40; i++) { (void)evloop_run_once(&d.ev, 5, d.app.now_ms); }
        (void)clock_gettime(CLOCK_MONOTONIC, &w1);
        const long one = (long)(w1.tv_sec - w0.tv_sec) * 1000L + (w1.tv_nsec - w0.tv_nsec) / 1000000L;
        if (m == 0 || one < waited_ms) { waited_ms = one; }
    }
    /* 40 turns of a 5 ms poll with nothing to do are about 200 ms. A listener
     * left in the poll set while it cannot be accepted from stays readable,
     * and the 40 turns return at once: the loop would spin a core for as long
     * as the pool stayed full. */
    CHECK(waited_ms >= 100, "localwait: while the peer waits the loop sleeps in poll, it does not spin (F282)");
    char b[256];
    struct pollfd pf = { late, POLLIN, 0 };
    const int ready = poll(&pf, 1, 0);
    CHECK(ready == 0,
          "localwait: with the pool full the late peer is neither answered nor closed: it waits (F282)");
    CHECK(evloop_local_active(&d.ev) == SITE_MAX, "localwait: and the pool still holds exactly its own connections (F282)");

    /* F421: the slot the site could not take is the administrator's. With the
     * site holding all it may and a site peer waiting, authd_admin is served. */
    { const int adm = h_dial_unix(d.admin_path);
      CHECK(adm >= 0 && write(adm, "PING\n", 5) == 5, "localwait: an administrative peer connects and asks");
      struct pollfd af = { adm, POLLIN, 0 };
      ssize_t an = 0;
      char ab[256];
      for (int i = 0; i < 400 && an <= 0; i++) {
          (void)evloop_run_once(&d.ev, 5, d.app.now_ms);
          af.revents = 0;
          if (poll(&af, 1, 0) == 1) { an = read(adm, ab, sizeof ab - 1u); }
      }
      ab[(an > 0) ? an : 0] = '\0';
      CHECK(an > 0 && starts(ab, "OK version="),
            "localwait: with the site holding every slot it may, the administrative socket is still served (F421)");
      pf.revents = 0;
      CHECK(poll(&pf, 1, 0) == 0,
            "localwait: and the waiting site peer did not get the administrator's slot (F421)");
      (void)close(adm);
      CHECK(H_PUMP_UNTIL(&d, evloop_local_active(&d.ev) == SITE_MAX), "localwait: the administrative slot is free again");
      for (int i = 0; i < 10; i++) { (void)evloop_run_once(&d.ev, 5, d.app.now_ms); }
      pf.revents = 0;
      CHECK(poll(&pf, 1, 0) == 0 && evloop_local_active(&d.ev) == SITE_MAX,
            "localwait: nor does the site peer take it once the administrator has gone (F421)"); }

    (void)close(held[0]);
    held[0] = -1;
    ssize_t n = 0;
    for (int i = 0; i < 400 && n <= 0; i++) {
        (void)evloop_run_once(&d.ev, 5, d.app.now_ms);
        pf.revents = 0;
        if (poll(&pf, 1, 0) == 1) { n = read(late, b, sizeof b - 1u); }
    }
    b[(n > 0) ? n : 0] = '\0';
    CHECK(n > 0 && starts(b, "OK version="),
          "localwait: when a slot is released the late peer is accepted and its PING answered (F282)");

    (void)close(late);
    for (size_t i = 0; i < H_MAX_LOCAL; i++) { if (held[i] >= 0) { (void)close(held[i]); held[i] = -1; } }
    CHECK(H_PUMP_UNTIL(&d, evloop_local_active(&d.ev) == 0u), "localwait: the pool empties");

    /* Two peers in ONE turn of the loop, with one slot left: the accept loop
     * takes the first and must stop there. The poll set cannot help -- the
     * pool was not full when the turn began. */
    for (size_t i = 0; i + 1u < SITE_MAX; i++) { held[i] = h_dial_unix(d.site_path); }
    CHECK(H_PUMP_UNTIL(&d, evloop_local_active(&d.ev) == SITE_MAX - 1u),
          "localwait: all the site's slots but one are held (the canary)");
    int two[2];
    two[0] = h_dial_unix(d.site_path);
    two[1] = h_dial_unix(d.site_path);
    CHECK(two[0] >= 0 && two[1] >= 0 && write(two[0], "PING\n", 5) == 5 && write(two[1], "PING\n", 5) == 5,
          "localwait: two peers connect and ask before the loop turns");
    for (int i = 0; i < 40; i++) { (void)evloop_run_once(&d.ev, 5, d.app.now_ms); }
    int answered = 0, closed = 0, waiting = 0, first = -1;
    for (int k = 0; k < 2; k++) {
        struct pollfd q = { two[k], POLLIN, 0 };
        if (poll(&q, 1, 0) == 1) {
            const ssize_t r = read(two[k], b, sizeof b - 1u);
            if (r > 0) { answered++; first = k; } else { closed++; }
        } else {
            waiting++;
        }
    }
    CHECK(answered == 1 && waiting == 1 && closed == 0,
          "localwait: of two peers arriving in one turn with one slot free, one is answered and the other waits; neither is closed (F282)");
    if (first >= 0) {
        (void)close(two[first]);
        const int other = 1 - first;
        struct pollfd q = { two[other], POLLIN, 0 };
        n = 0;
        for (int i = 0; i < 400 && n <= 0; i++) {
            (void)evloop_run_once(&d.ev, 5, d.app.now_ms);
            q.revents = 0;
            if (poll(&q, 1, 0) == 1) { n = read(two[other], b, sizeof b - 1u); }
        }
        b[(n > 0) ? n : 0] = '\0';
        CHECK(n > 0 && starts(b, "OK version="), "localwait: and the one that waited is answered once the first has gone (F282)");
        (void)close(two[other]);
    } else {
        (void)close(two[0]); (void)close(two[1]);
    }
    for (size_t i = 0; i < H_MAX_LOCAL; i++) { if (held[i] >= 0) { (void)close(held[i]); } }
    h_stop(&d);
}

/* Run one statement on the store from a second connection, as a writer beside
 * the daemon would. */
/* V4-339 (F653): a write of the daemon's is made to fail by HOLDING THE
 * WRITE LOCK from a second connection, for as long as the request takes.
 * These tests used to plant a trigger that raised; the daemon's connection
 * no longer runs anything the file holds, which is the point of F653, so a
 * planted trigger now does nothing at all. The daemon waits its busy timeout
 * (a quarter of a second) and the write fails, as it would behind a stuck
 * backup or a second writer. Readers are not held: the store is in WAL. */
void store_fault_arm_write(int n_writes);   /* test-only, from store.c under the hook: fail the n-th writing step */
int store_fault_arm_write_left(void);       /* -1 once that fault has fired */

static sqlite3 *store_lock(const char *db)
{
    char path[512];
    snprintf(path, sizeof path, "%s/%s", g_dir, db);
    sqlite3 *h = NULL;
    if (sqlite3_open_v2(path, &h, SQLITE_OPEN_READWRITE, NULL) != SQLITE_OK ||
        sqlite3_busy_timeout(h, 2000) != SQLITE_OK ||
        sqlite3_exec(h, "BEGIN IMMEDIATE;", NULL, NULL, NULL) != SQLITE_OK) {
        (void)sqlite3_close(h);
        return NULL;
    }
    return h;
}

static int store_unlock(sqlite3 *h)
{
    if (h == NULL) { return -1; }
    const int ok = sqlite3_exec(h, "ROLLBACK;", NULL, NULL, NULL) == SQLITE_OK;
    (void)sqlite3_close(h);
    return ok ? 0 : -1;
}

static int store_exec(const char *db, const char *sql)
{
    char path[512];
    snprintf(path, sizeof path, "%s/%s", g_dir, db);
    sqlite3 *h = NULL;
    int ok = sqlite3_open_v2(path, &h, SQLITE_OPEN_READWRITE, NULL) == SQLITE_OK &&
             sqlite3_busy_timeout(h, 2000) == SQLITE_OK &&
             sqlite3_exec(h, sql, NULL, NULL, NULL) == SQLITE_OK;
    (void)sqlite3_close(h);
    return ok ? 0 : -1;
}

/* One integer from the store, read by a second connection. -1 if it cannot
 * be read. */
static long long store_int(const char *db, const char *sql)
{
    char path[512];
    snprintf(path, sizeof path, "%s/%s", g_dir, db);
    sqlite3 *h = NULL;
    sqlite3_stmt *st = NULL;
    long long v = -1;
    if (sqlite3_open_v2(path, &h, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK &&
        sqlite3_busy_timeout(h, 2000) == SQLITE_OK &&
        sqlite3_prepare_v2(h, sql, -1, &st, NULL) == SQLITE_OK && sqlite3_step(st) == SQLITE_ROW) {
        v = sqlite3_column_int64(st, 0);
    }
    (void)sqlite3_finalize(st);
    (void)sqlite3_close(h);
    return v;
}

/* F222, F223 (V4-143): a store write that fails is `internal`, never a verdict.
 *
 * VERIFY reads the token twice: once to learn the role, once to slide the idle
 * window by that role's interval. The status of the second call was dropped,
 * and a failed call leaves the verdict at "unknown" -- so a valid token was
 * answered `ERR code=unknown`, which a site must treat as a refusal and end
 * the session (spec §14). RECOVERY-USE dropped the status of the write that
 * counts a wrong code, and answered `invalid` for a guess it had not counted.
 *
 * The sliding write is failed by the store's own fault hook (the second
 * write of the request; the first, which does not slide, goes through), and
 * the count's by a second connection holding the write lock (V4-339; both
 * were planted triggers). Each half ends by removing the obstacle and
 * showing the ordinary answer, so `internal` is the obstacle's doing. */
static void test_store_write_failure(void)
{
    static const char DB[] = "wfail.sqlite3";
    h_daemon_t d;
    mldsa_keypair_t kp;
    CHECK(h_start(&d, g_dir, DB, 1) == 0, "wfail: daemon starts");
    enroll_direct(&d, HANDLE1, sizeof HANDLE1, &kp);

    h_client_t c;
    uint8_t code[32];
    CHECK(h_login(&d, &c, HANDLE1, sizeof HANDLE1, &kp) == 0, "wfail: login");
    CHECK(h_get_login_code(&d, &c, code) == 0, "wfail: login code received");
    int fd = h_dial_unix(d.site_path);
    CHECK(fd >= 0, "wfail: connect to site.sock");

    char hexcode[80], req[8192], resp[16384], vreq[512];
    hx(hexcode, sizeof hexcode, code, sizeof code);
    snprintf(req, sizeof req, "EXCHANGE code=%s state=", hexcode);
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "OK token="),
          "wfail: a token is issued");
    char token_hex[80] = {0};
    { const char *p = strstr(resp, "token=");
      if (p != NULL) { sscanf(p + 6, "%79[0-9a-f]", token_hex); } }
    CHECK(strlen(token_hex) == 64u, "wfail: the token is 32 bytes of hex");
    /* F244 (V4-170): spec 11 says a token is bound to {user, handle,
     * handshake_id, ...}. The tokens table has the column and EXCHANGE never
     * filled it: every token's handshake_id was NULL, so a token could not be
     * traced to the handshake that produced it. One code and one token exist
     * in this store at this point. */
    CHECK(store_int(DB, "SELECT count(*) FROM tokens;") == 1 && store_int(DB, "SELECT count(*) FROM login_codes;") == 1,
          "wfail: one login code and one token in the store (the control)");
    CHECK(store_int(DB, "SELECT length(handshake_id) FROM tokens;") == 16,
          "exchange: the token row carries a 16-byte handshake id (F244)");
    CHECK(store_int(DB, "SELECT (SELECT handshake_id FROM tokens) = (SELECT handshake_id FROM login_codes);") == 1,
          "exchange: and it is the handshake id of the login code that was exchanged for it (F244)");
    snprintf(vreq, sizeof vreq, "VERIFY token=%s", token_hex);

    d.app.now_unix += 10;   /* so that sliding the window changes its value */
    /* V4-339: the store's own test hook fails the next step that WRITES,
     * counted from 0: a VERIFY writes twice, once when it looks up the role
     * and once to slide the window, and it is the SECOND that F222 is about.
     * It was a planted trigger, which the daemon no longer runs (F653). The
     * held lock used below will not do for this one: it fails the first
     * write, and campaign v102's SW1 and SW2 (the second's status is
     * dropped) then pass. */
    store_fault_arm_write(1);
    { char *log = logged_cmd(&d, fd, vreq, resp, sizeof resp);
      CHECK(starts(resp, "ERR code=internal"),
            "wfail: VERIFY whose sliding write fails answers internal, not a verdict (F222)");
      CHECK(log != NULL && strstr(log, "error event=local-internal") != NULL && strstr(log, "cmd=VERIFY") != NULL,
            "wfail: ...and the journal says so at ERROR, naming the command (F432)");
      free(log); }
    CHECK(store_fault_arm_write_left() == -1, "wfail: the write that was made to fail was reached (the control)");
    store_fault_arm_write(-1);
    sqlite3 *held = NULL;
    CHECK(h_local_cmd(&d, fd, vreq, resp, sizeof resp) == 0 && starts(resp, "OK user="),
          "wfail: the same token verifies once the write can succeed");

    /* RECOVERY-USE: a wrong code that could not be counted */
    char uh[160];
    hx(uh, sizeof uh, U1, sizeof U1);
    snprintf(req, sizeof req, "RECOVERY-ISSUE user=%s count=2", uh);
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "OK codes="),
          "wfail: recovery codes issued");
    char wrong[BASE32_CODE_CHARS + 1u];
    memset(wrong, '0', BASE32_CODE_CHARS); wrong[BASE32_CODE_CHARS] = '\0';
    snprintf(req, sizeof req, "RECOVERY-USE user=%s code=%s", uh, wrong);
    held = store_lock(DB);
    CHECK(held != NULL, "wfail: the write lock is held again, so the failure cannot be counted");
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "ERR code=internal"),
          "wfail: a wrong recovery code that could not be counted answers internal (F223)");
    CHECK(store_unlock(held) == 0, "wfail: the lock is let go again");
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "ERR code=invalid"),
          "wfail: the same wrong code is invalid once it can be counted");

    /* EXCHANGE (F228): the role decides the token's two lifetimes, and it is
     * read after the code is consumed. The status of that read was dropped and
     * the role left at its default, so a user whose record could not be read
     * -- an operator among them -- was issued a token with a user's 12 h and
     * 1 h instead of being answered `internal`. The read is failed by a role
     * the store does not know, written from the second connection. */
    { h_client_t c2;
      uint8_t code2[32];
      CHECK(h_login(&d, &c2, HANDLE1, sizeof HANDLE1, &kp) == 0, "wfail: a second login");
      CHECK(h_get_login_code(&d, &c2, code2) == 0, "wfail: a second login code");
      hx(hexcode, sizeof hexcode, code2, sizeof code2);
      snprintf(req, sizeof req, "EXCHANGE code=%s state=", hexcode);
      CHECK(store_exec(DB, "PRAGMA ignore_check_constraints=ON; UPDATE users SET role='root';") == 0,
            "wfail: the user's role is made unreadable");
      CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && !starts(resp, "OK token="),
            "wfail: EXCHANGE issues no token when the user's role cannot be read (F228)");
      CHECK(starts(resp, "ERR code=internal"),
            "wfail: EXCHANGE whose role lookup fails answers internal (F228)");
      /* VERIFY (F241), on the same unreadable role, with the token issued at
       * the top of this test. store_verify_token discarded the status of the
       * role's conversion and left the role at the zeroed struct's value --
       * which is OPERATOR. An ordinary user's valid token was answered
       * `role=operator`: the more privileged guess, to a site that grants
       * by it. */
      CHECK(h_local_cmd(&d, fd, vreq, resp, sizeof resp) == 0 && strstr(resp, "role=operator") == NULL,
            "wfail: VERIFY does not answer role=operator for a user whose role cannot be read (F241)");
      CHECK(starts(resp, "ERR code=internal"),
            "wfail: VERIFY whose role cannot be read answers internal, not a verdict (F241)");
      CHECK(store_exec(DB, "UPDATE users SET role='user';") == 0, "wfail: the role is restored");
      CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "ERR code=used"),
            "wfail: the code that met the failure is spent; the user logs in again");
      CHECK(h_local_cmd(&d, fd, vreq, resp, sizeof resp) == 0 && starts(resp, "OK user=") &&
            strstr(resp, " role=user ") != NULL,
            "wfail: with the role readable again the same token verifies as role=user (the canary)");
      h_client_close(&c2); }

    (void)close(fd);
    h_client_close(&c);
    mldsa_keypair_free(&kp);
    h_stop(&d);
}

static size_t count_of(const char *hay, const char *needle)
{
    size_t n = 0;
    for (const char *q = hay; (q = strstr(q, needle)) != NULL; q += strlen(needle)) { n++; }
    return n;
}

/* F242 (V4-167): the journal marks a device added on the site's word alone.
 *
 * Spec 10.3 has said since V4-3 that `ENROLL via=site` for a person who has
 * lost their device "is logged at WARN as enroll-without-continuity, because
 * it is the one path with no cryptographic continuity at all". No such event
 * existed: a second device added to an existing account by the site was
 * logged `enroll` at INFO, exactly like a first signup. The first device of a
 * new user has no continuity to break and is not warned about; neither is an
 * idempotent repeat, which enrolls nothing. */
static void test_enroll_without_continuity(void)
{
    char *buf = NULL;
    size_t len = 0;
    FILE *f = open_memstream(&buf, &len);
    if (f == NULL) { printf("SKIP: open_memstream unavailable\n"); return; }

    h_daemon_t d;
    mldsa_keypair_t kp, kp2;
    CHECK(h_start(&d, g_dir, "nocont.sqlite3", 1) == 0, "nocont: daemon starts");
    CHECK(mldsa_keypair_generate(&kp) == 0 && mldsa_keypair_generate(&kp2) == 0, "nocont: keys");
    int fd = h_dial_unix(d.site_path);
    CHECK(fd >= 0, "nocont: connect");
    static const uint8_t H2[] = { 'd','1','n','c' };
    char req[9000], resp[16384], uh[160], hh[160], h2h[160], pkh[4000], pk2h[4000];
    hx(uh, sizeof uh, U1, sizeof U1);
    hx(hh, sizeof hh, HANDLE1, sizeof HANDLE1);
    hx(h2h, sizeof h2h, H2, sizeof H2);
    hx(pkh, sizeof pkh, kp.public_key, sizeof kp.public_key);
    hx(pk2h, sizeof pk2h, kp2.public_key, sizeof kp2.public_key);

    authd_log_init(f, AUTHD_LOG_INFO);
    snprintf(req, sizeof req, "ENROLL user=%s handle=%s pk=%s via=site", uh, hh, pkh);
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "OK fp="), "nocont: a new user's first device enrolls");
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && strstr(resp, "idempotent=1") != NULL,
          "nocont: and its repeat is idempotent");
    fflush(f);
    CHECK(strstr(buf, "enroll-without-continuity") == NULL,
          "nocont: a new user's first device, and its idempotent repeat, are not warned about (F242)");
    snprintf(req, sizeof req, "ENROLL user=%s handle=%s pk=%s via=site", uh, h2h, pk2h);
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "OK fp="),
          "nocont: the site adds a second device to the existing user");
    fflush(f);
    CHECK(strstr(buf, "warn event=enroll-without-continuity") != NULL,
          "nocont: a device added to an existing user on the site's word is logged at WARN as enroll-without-continuity (F242)");
    authd_log_init(stderr, AUTHD_LOG_ERROR);
    (void)fclose(f);
    free(buf);
    (void)close(fd);
    mldsa_keypair_free(&kp);
    mldsa_keypair_free(&kp2);
    h_stop(&d);
}

/* F239 (V4-163): a store READ that fails during a handshake is said.
 *
 * At ClientHello the daemon looks the handle up; anything but "found" pinned
 * the decoy, a failed read included. On the wire that is right -- the answer
 * must not say whether the handle exists -- but nothing was logged either:
 * an enrolled device was refused as `client-auth-failed`, like a wrong key,
 * and a store that could not be read left no trace in the journal. The read
 * is failed here by a key column of the wrong length, written from a second
 * connection. */
static void test_store_read_failure(void)
{
    static const char DB[] = "rfail.sqlite3";
    static const char DAMAGE[] =
        "PRAGMA ignore_check_constraints=ON; UPDATE device_keys SET pk = x'00' WHERE status='active';";
    char *buf = NULL;
    size_t len = 0;
    FILE *f = open_memstream(&buf, &len);
    if (f == NULL) { printf("SKIP: open_memstream unavailable\n"); return; }

    h_daemon_t d;
    mldsa_keypair_t kp;
    uint8_t code[32];
    CHECK(h_start(&d, g_dir, DB, 1) == 0, "rfail: daemon starts");
    enroll_direct(&d, HANDLE1, sizeof HANDLE1, &kp);
    /* The canary, run to its END: a login the daemon has not finished is the
     * second case below, and left half way it would be mistaken for the
     * first (it was: two mutants survived the first form of this test). */
    { h_client_t c0;
      CHECK(h_login(&d, &c0, HANDLE1, sizeof HANDLE1, &kp) == 0 && h_get_login_code(&d, &c0, code) == 0,
            "rfail: the device logs in while the store reads (the canary)");
      h_client_close(&c0); }

    authd_log_init(f, AUTHD_LOG_INFO);

    /* At ClientAuth. The handshake's first lookup succeeds; the store is
     * damaged before the daemon reads the ClientAuth, so the SECOND lookup
     * (F158's re-check) is the one that fails. It used to be logged as a key
     * that had changed. */
    h_client_t c1;
    CHECK(h_login(&d, &c1, HANDLE1, sizeof HANDLE1, &kp) == 0, "rfail: a handshake reaches ClientAuth on the whole store");
    CHECK(store_exec(DB, DAMAGE) == 0, "rfail: the active key's column is made unreadable");
    /* V4-312 (F431): and the device is told. It proved its key, so the answer
     * is a sealed ERROR(0x05), not a close it would read as a refusal. */
    { uint8_t first[64];
      size_t fl = 0;
      const int got = h_first_record(&d, &c1, first, sizeof first, &fl);
      CHECK(!(got == 0 && fl == 43u && first[0] == AUTHMSG_OP_LOGIN_CODE),
            "rfail: no login code when the re-check cannot read the store");
      CHECK(got == 0 && fl == AUTHMSG_ERROR_CONTENT_LEN && first[0] == AUTHMSG_OP_ERROR &&
            first[2] == AUTHMSG_ERR_INTERNAL,
            "rfail: a store read that fails at ClientAuth is answered ERROR(0x05) under the session (F431)"); }
    fflush(f);
    CHECK(count_of(buf, "error event=store-read-failed") == 1u && strstr(buf, "detail=store-corrupt") != NULL &&
          strstr(buf, "client-auth-key-changed") == NULL,
          "rfail: a store read that fails at ClientAuth is logged as that, not as a changed key (F239)");
    h_client_close(&c1);

    /* At ClientHello, on the same damaged store. */
    h_client_t c;
    const int hs = h_login(&d, &c, HANDLE1, sizeof HANDLE1, &kp);
    CHECK(hs == 0, "rfail: the handshake is answered as for any handle that is not active: a ServerHello comes (the decoy) (F239)");
    CHECK(hs != 0 || h_get_login_code(&d, &c, code) != 0,
          "rfail: no login code is issued on a key that cannot be read");
    fflush(f);
    CHECK(count_of(buf, "error event=store-read-failed") == 2u && count_of(buf, "detail=store-corrupt") == 2u,
          "rfail: a store read that fails at ClientHello is logged as an error, with the store's status (F239)");
    CHECK(strstr(buf, "event=client-auth-failed") != NULL,
          "rfail: and it ends where a wrong key ends, at ClientAuth");
    authd_log_init(stderr, AUTHD_LOG_ERROR);
    (void)fclose(f);
    free(buf);
    h_client_close(&c);
    mldsa_keypair_free(&kp);
    h_stop(&d);
}

/* V4-312 (F431): a login code the store will not take is answered, not
 * dropped. The peer has proved its key by then; a bare close read to both
 * clients as that key being refused, and with a pending rotation as "an
 * administrator must re-enrol this device". The insert is failed by a second
 * connection holding the write lock (V4-339; it was a planted trigger). */
static void test_login_code_not_stored(void)
{
    static const char DB[] = "nocode.sqlite3";
    char *buf = NULL;
    size_t len = 0;
    FILE *f = open_memstream(&buf, &len);
    if (f == NULL) { printf("SKIP: open_memstream unavailable\n"); return; }

    h_daemon_t d;
    mldsa_keypair_t kp;
    uint8_t code[32];
    CHECK(h_start(&d, g_dir, DB, 1) == 0, "nocode: daemon starts");
    enroll_direct(&d, HANDLE1, sizeof HANDLE1, &kp);
    { h_client_t c0;
      CHECK(h_login(&d, &c0, HANDLE1, sizeof HANDLE1, &kp) == 0 && h_get_login_code(&d, &c0, code) == 0,
            "nocode: the device logs in while the store takes the code (the canary)");
      h_client_close(&c0); }

    authd_log_init(f, AUTHD_LOG_INFO);
    sqlite3 *held = store_lock(DB);
    CHECK(held != NULL, "nocode: the store is made to refuse a new login code");
    { h_client_t c1;
      uint8_t first[64];
      size_t fl = 0;
      CHECK(h_login(&d, &c1, HANDLE1, sizeof HANDLE1, &kp) == 0, "nocode: the handshake completes");
      const int got = h_first_record(&d, &c1, first, sizeof first, &fl);
      CHECK(got == 0 && fl == AUTHMSG_ERROR_CONTENT_LEN && first[0] == AUTHMSG_OP_ERROR &&
            first[2] == AUTHMSG_ERR_INTERNAL,
            "nocode: a login code the store will not take is answered ERROR(0x05) under the session (F431)");
      /* ... and that record is the last: the connection is closed after it. */
      uint8_t more[AUTHD_MAX_RECORD];
      size_t ml = 0;
      CHECK(h_recv_frame(&d, c1.fd, more, sizeof more, &ml) != 0,
            "nocode: the connection closes after the ERROR; nothing is served on it");
      h_client_close(&c1); }
    fflush(f);
    CHECK(count_of(buf, "error event=login-code-failed") == 1u && strstr(buf, "login-code-issued") == NULL &&
          strstr(buf, "record-refused") == NULL,
          "nocode: the journal still says login-code-failed, once, and nothing else about it");
    CHECK(store_int(DB, "SELECT COUNT(*) FROM login_codes;") == 1,
          "nocode: no code was stored (the canary's is the only one)");

    CHECK(store_unlock(held) == 0, "nocode: the obstacle is removed");
    { h_client_t c2;
      CHECK(h_login(&d, &c2, HANDLE1, sizeof HANDLE1, &kp) == 0 && h_get_login_code(&d, &c2, code) == 0,
            "nocode: and the same device then logs in");
      h_client_close(&c2); }
    authd_log_init(stderr, AUTHD_LOG_ERROR);
    (void)fclose(f);
    free(buf);
    mldsa_keypair_free(&kp);
    h_stop(&d);
}

/* V4-262 (F392 to F396): the local API against spec 8, 10 and 15, clause by
 * clause -- what the thirty-eighth review found. */
static int audit_lines_are_words(const char *resp)
{
    /* Every token of every AUDIT line is key=value. */
    int lines = 0;
    for (const char *l = resp; l != NULL && *l != '\0'; ) {
        const char *e = strchr(l, '\n');
        const size_t n = (e != NULL) ? (size_t)(e - l) : strlen(l);
        if (n > 6u && memcmp(l, "AUDIT ", 6) == 0) {
            lines++;
            size_t i = 6;
            while (i < n) {
                size_t j = i;
                int eq = 0;
                while (j < n && l[j] != ' ') { if (l[j] == '=') { eq = 1; } j++; }
                if (!eq || j == i) { return 0; }
                i = (j < n) ? j + 1u : j;
            }
        }
        l = (e != NULL) ? e + 1 : NULL;
    }
    return lines;
}

static void test_spec_clauses_v262(void)
{
    h_daemon_t d;
    CHECK(h_start(&d, g_dir, "clauses262.sqlite3", 1) == 0, "clauses: daemon starts");
    int fd = h_dial_unix(d.site_path), adm = h_dial_unix(d.admin_path);
    CHECK(fd >= 0 && adm >= 0, "clauses: connect to site.sock and admin.sock");
    static const uint8_t U3[] = { 'u','3' }, H3[] = { 'd','3','c','c' }, U4[] = { 'u','4' }, H4[] = { 'd','4','d','d' },
                         H5[] = { 'd','5','e','e' }, OP[] = { 'o','p' }, GHOST[] = { 'n','o','b','o','d','y' };
    mldsa_keypair_t k3, k4, other;
    CHECK(mldsa_keypair_generate(&k3) == 0 && mldsa_keypair_generate(&k4) == 0 && mldsa_keypair_generate(&other) == 0,
          "clauses: keys");
    CHECK(store_add_user(d.store, U3, sizeof U3, STORE_ROLE_USER) == STORE_OK &&
          store_enroll_device(d.store, H3, sizeof H3, U3, sizeof U3, k3.public_key, "site", "test", NULL, 0) == STORE_OK &&
          store_add_user(d.store, U4, sizeof U4, STORE_ROLE_USER) == STORE_OK &&
          store_enroll_device(d.store, H4, sizeof H4, U4, sizeof U4, k4.public_key, "site", "test", NULL, 0) == STORE_OK &&
          store_add_user(d.store, OP, sizeof OP, STORE_ROLE_OPERATOR) == STORE_OK &&
          store_disable_user(d.store, U3, sizeof U3, "two words=x", (const uint8_t *)"r", 1u) == STORE_OK,
          "clauses: fixture -- u3 (disabled, with a device), u4 (active, with a device), an operator");
    static char req[8192], resp[16384], pkh[STORE_PK_BYTES * 2u + 1u];
    char u3h[32], h3h[32], u4h[32], h4h[32], h5h[32], oph[32], gh[32];
    hx(pkh, sizeof pkh, other.public_key, STORE_PK_BYTES);
    hx(u3h, sizeof u3h, U3, sizeof U3); hx(h3h, sizeof h3h, H3, sizeof H3);
    hx(u4h, sizeof u4h, U4, sizeof U4); hx(h4h, sizeof h4h, H4, sizeof H4);
    hx(h5h, sizeof h5h, H5, sizeof H5); hx(oph, sizeof oph, OP, sizeof OP); hx(gh, sizeof gh, GHOST, sizeof GHOST);
    uint8_t head[STORE_AUDIT_MAC_BYTES];

    /* F392: Req 7 is logged though the request is refused for its user. */
    CHECK(store_audit_head_mac(d.store, head) == STORE_OK, "clauses: audit head read");
    snprintf(req, sizeof req, "ENROLL user=%s handle=%s pk=%s via=site", u3h, h3h, pkh);
    { char *log = logged_cmd(&d, fd, req, resp, sizeof resp);
      CHECK(starts(resp, "ERR code=user-disabled"),
            "req7(own disabled user): the answer is still the user's refusal (erratum 118)");
      CHECK(req7_logged(log, "d3cc", k3.public_key, other.public_key),
            "req7(own disabled user): a different key for the handle is logged with both fingerprints (F392)");
      CHECK(head_is(&d, head), "req7(own disabled user): nothing was written to the audit chain");
      free(log); }
    snprintf(req, sizeof req, "ENROLL user=%s handle=%s pk=%s via=signup", u4h, h4h, pkh);
    { char *log = logged_cmd(&d, fd, req, resp, sizeof resp);
      CHECK(starts(resp, "ERR code=user-exists") && req7_logged(log, "d4dd", k4.public_key, other.public_key),
            "req7(signup, known user): user-exists, and the handle's different key is logged (F392)");
      free(log); }
    snprintf(req, sizeof req, "ENROLL-OPERATOR user=%s handle=%s pk=%s via=site", u4h, h4h, pkh);
    { char *log = logged_cmd(&d, adm, req, resp, sizeof resp);
      CHECK(starts(resp, "ERR code=role-mismatch") && req7_logged(log, "d4dd", k4.public_key, other.public_key),
            "req7(wrong role): role-mismatch, and the handle's different key is logged (F392)");
      free(log); }
    snprintf(req, sizeof req, "ENROLL user=%s handle=%s pk=%s via=site", u3h, h5h, pkh);
    { char *log = logged_cmd(&d, fd, req, resp, sizeof resp);
      CHECK(starts(resp, "ERR code=user-disabled") && log != NULL && strstr(log, "enroll-key-mismatch") == NULL,
            "req7(own disabled user, a NEW handle): refused, and nothing is logged as Req 7 (the control)");
      free(log); }

    /* F393: every RECOVERY-USE that fails says so in the journal. F394: an
     * operator is refused as one, disabled or not. */
    snprintf(req, sizeof req, "RECOVERY-USE user=%s code=0000000000000000", gh);
    { char *log = logged_cmd(&d, fd, req, resp, sizeof resp);
      CHECK(starts(resp, "ERR code=invalid") && log != NULL &&
            strstr(log, "event=recovery-use slot=") != NULL && strstr(log, "detail=invalid\n") != NULL,
            "recovery-use: an unknown user's attempt is logged recovery-use detail=invalid (F393)");
      free(log); }
    snprintf(req, sizeof req, "RECOVERY-USE user=%s code=0000000000000000", u3h);
    { char *log = logged_cmd(&d, fd, req, resp, sizeof resp);
      CHECK(starts(resp, "ERR code=user-disabled") && log != NULL && strstr(log, "event=recovery-use") != NULL &&
            strstr(log, "detail=user-disabled\n") != NULL,
            "recovery-use: a disabled user's attempt is logged recovery-use detail=user-disabled (F393)");
      free(log); }
    snprintf(req, sizeof req, "RECOVERY-USE user=%s code=0000000000000000", oph);
    { char *log = logged_cmd(&d, fd, req, resp, sizeof resp);
      CHECK(starts(resp, "ERR code=not-permitted") && log != NULL && strstr(log, "event=recovery-use") != NULL &&
            strstr(log, "detail=not-permitted\n") != NULL,
            "recovery-use: an operator named on site.sock is logged recovery-use detail=not-permitted (F393)");
      free(log); }
    CHECK(store_disable_user(d.store, OP, sizeof OP, "test", (const uint8_t *)"x", 1u) == STORE_OK,
          "clauses: the operator is disabled");
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "ERR code=not-permitted"),
          "recovery-use: a DISABLED operator on site.sock is still not-permitted, not user-disabled (F394)");
    snprintf(req, sizeof req, "RECOVERY-ISSUE user=%s count=1", oph);
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "ERR code=not-permitted"),
          "recovery-issue: a DISABLED operator on site.sock is still not-permitted, not user-disabled (F394)");
    CHECK(h_local_cmd(&d, adm, req, resp, sizeof resp) == 0 && starts(resp, "ERR code=user-disabled"),
          "recovery-issue: on admin.sock the same operator is user-disabled (the control)");
    d.app.recovery_use_per_sec = 1u;
    d.app.recovery_use_burst = 1u;
    d.app.recovery_budget_live = 0;
    snprintf(req, sizeof req, "RECOVERY-USE user=%s code=0000000000000000", gh);
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "ERR code=invalid"),
          "recovery-use: the one attempt in the budget is served");
    { char *log = logged_cmd(&d, fd, req, resp, sizeof resp);
      CHECK(starts(resp, "ERR code=busy") && log != NULL && strstr(log, "event=recovery-use") != NULL &&
            strstr(log, "detail=busy\n") != NULL,
            "recovery-use: an attempt past the budget is logged recovery-use detail=busy (F393)");
      free(log); }

    /* F395: one spelling of a number; a state no login code can be bound to. */
    CHECK(h_local_cmd(&d, adm, "AUDIT-TAIL n=01", resp, sizeof resp) == 0 && starts(resp, "ERR code=malformed"),
          "grammar: AUDIT-TAIL n=01 is malformed, not a second spelling of 1 (F395)");
    snprintf(req, sizeof req, "RECOVERY-ISSUE user=%s count=02", u4h);
    CHECK(h_local_cmd(&d, adm, req, resp, sizeof resp) == 0 && starts(resp, "ERR code=malformed"),
          "grammar: RECOVERY-ISSUE count=02 is malformed (F395)");
    { char st[2u * 65u + 1u];
      memset(st, 0, sizeof st);
      memset(st, '6', 2u * 65u);
      snprintf(req, sizeof req, "EXCHANGE code=%064d state=%s", 0, st);
      CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "ERR code=malformed"),
            "grammar: EXCHANGE with a 65-byte state is malformed (spec 7.1, F395)");
      st[2u * 64u] = '\0';
      snprintf(req, sizeof req, "EXCHANGE code=%064d state=%s", 0, st);
      CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "ERR code=") &&
            !starts(resp, "ERR code=malformed"),
            "grammar: EXCHANGE with a 64-byte state is well formed (the control)"); }

    /* F396: an AUDIT line is key=value words, whatever the store's detail. */
    snprintf(req, sizeof req, "RECOVERY-ISSUE user=%s count=2", u4h);
    CHECK(h_local_cmd(&d, adm, req, resp, sizeof resp) == 0 && starts(resp, "OK"), "audit: two codes issued");
    CHECK(h_local_cmd(&d, adm, "AUDIT-TAIL n=1", resp, sizeof resp) == 0 && strstr(resp, " detail=issued-2\n") != NULL,
          "audit: a recovery issue's detail is one word, issued-2 (F396)");
    CHECK(h_local_cmd(&d, adm, "AUDIT-TAIL n=20", resp, sizeof resp) == 0 && strstr(resp, " detail=two.words.x:r\n") != NULL &&
          audit_lines_are_words(resp) >= 5,
          "audit: every token of every AUDIT line is key=value, a detail of two words and an '=' included (F396)");

    (void)close(fd); (void)close(adm);
    mldsa_keypair_free(&k3); mldsa_keypair_free(&k4); mldsa_keypair_free(&other);
    h_stop(&d);
}

/* V4-380 (F895, F898). A list reply is lines of key=value words whatever the
 * store holds: a status or an audit event with a line feed, a space, an '='
 * or an escape in it is sent as one word. And BACKUP does not write onto a
 * name SQLite reads as part of a database. */
static int list_shape_ok(const char *resp, const char *item, size_t want_items)
{
    /* `OK count=N`, then N lines that start with `item` and are key=value
     * words, then `END`, and nothing after it; no byte outside printable
     * ASCII and the line feed anywhere. */
    for (const char *p = resp; *p != '\0'; p++) {
        const unsigned char ch = (unsigned char)*p;
        if (ch != '\n' && (ch < 0x20u || ch > 0x7eu)) { return 0; }
    }
    char head[32];
    snprintf(head, sizeof head, "OK count=%zu\n", want_items);
    if (strncmp(resp, head, strlen(head)) != 0) { return 0; }
    const char *l = resp + strlen(head);
    const size_t in = strlen(item);
    for (size_t k = 0; k < want_items; k++) {
        const char *e = strchr(l, '\n');
        if (e == NULL || (size_t)(e - l) <= in || memcmp(l, item, in) != 0) { return 0; }
        size_t i = in;
        const size_t n = (size_t)(e - l);
        while (i < n) {
            size_t j = i;
            int eq = 0;
            while (j < n && l[j] != ' ') { if (l[j] == '=') { eq++; } j++; }
            if (eq != 1 || j == i) { return 0; }
            i = (j < n) ? j + 1u : j;
        }
        l = e + 1;
    }
    return strcmp(l, "END\n") == 0;
}

static void test_list_words_v380(void)
{
    h_daemon_t d;
    CHECK(h_start(&d, g_dir, "words380.sqlite3", 1) == 0, "list words: daemon starts");
    int fd = h_dial_unix(d.site_path), adm = h_dial_unix(d.admin_path);
    CHECK(fd >= 0 && adm >= 0, "list words: connect to site.sock and admin.sock");
    static const uint8_t U[] = { 'w','1' }, H[] = { 'w','1','d','d' };
    mldsa_keypair_t k;
    CHECK(mldsa_keypair_generate(&k) == 0, "list words: a key");
    CHECK(store_add_user(d.store, U, sizeof U, STORE_ROLE_USER) == STORE_OK &&
          store_enroll_device(d.store, H, sizeof H, U, sizeof U, k.public_key, "site", "test", NULL, 0) == STORE_OK,
          "list words: one user with one device");
    char uh[2u * sizeof U + 1u], req[256], resp[8192];
    hx(uh, sizeof uh, U, sizeof U);
    snprintf(req, sizeof req, "LIST-DEVICES user=%s", uh);

    /* The control: with the store as the daemon wrote it, the three lists
     * have the shape the check below asks for, and say what is there. */
    CHECK(h_local_cmd(&d, adm, "LIST-USERS", resp, sizeof resp) == 0 && list_shape_ok(resp, "USER ", 1) &&
          strstr(resp, " status=active ") != NULL,
          "list words: control: LIST-USERS is one USER line of key=value words, status=active");
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && list_shape_ok(resp, "DEVICE ", 1) &&
          strstr(resp, " status=active ") != NULL,
          "list words: control: LIST-DEVICES is one DEVICE line of key=value words, status=active");
    CHECK(h_local_cmd(&d, adm, "AUDIT-TAIL n=1", resp, sizeof resp) == 0 && list_shape_ok(resp, "AUDIT ", 1) &&
          strstr(resp, " event=device-enroll ") != NULL,
          "list words: control: AUDIT-TAIL is one AUDIT line of key=value words, event=device-enroll");

    /* What a store somebody else wrote can hold: a line feed, a forged END
     * and OK, a space, an '=', and an escape sequence. 15 bytes. */
    CHECK(store_exec("words380.sqlite3",
                     "PRAGMA ignore_check_constraints=ON;"
                     "UPDATE users SET status = 'a' || char(10) || 'END' || char(10) || 'OK z=1 ' || char(27) || '[';"
                     "UPDATE devices SET status = 'a' || char(10) || 'END' || char(10) || 'OK z=1 ' || char(27) || '[';"
                     "UPDATE audit SET event = 'a' || char(10) || 'END' || char(10) || 'OK z=1 ' || char(27) || '[' "
                     "  WHERE seq = (SELECT max(seq) FROM audit);") == 0 &&
          store_int("words380.sqlite3", "SELECT count(*) FROM users WHERE instr(status, char(27)) > 0;") == 1 &&
          store_int("words380.sqlite3", "SELECT count(*) FROM devices WHERE instr(status, char(27)) > 0;") == 1 &&
          store_int("words380.sqlite3", "SELECT count(*) FROM audit WHERE instr(event, char(27)) > 0;") == 1,
          "list words: a status of each kind and an audit event are rewritten in the store, as a restored copy could hold them");

    CHECK(h_local_cmd(&d, adm, "LIST-USERS", resp, sizeof resp) == 0 && list_shape_ok(resp, "USER ", 1) &&
          strstr(resp, " status=a.END.OK.z.1..[ ") != NULL,
          "list words: LIST-USERS sends a status with a line feed, a space, an '=' and an escape in it as one word (F895)");
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && list_shape_ok(resp, "DEVICE ", 1) &&
          strstr(resp, " status=a.END.OK.z.1..[ ") != NULL,
          "list words: LIST-DEVICES sends such a device status as one word (F895)");
    CHECK(h_local_cmd(&d, adm, "AUDIT-TAIL n=1", resp, sizeof resp) == 0 && list_shape_ok(resp, "AUDIT ", 1) &&
          strstr(resp, " event=a.END.OK.z.1..[ ") != NULL,
          "list words: AUDIT-TAIL sends such an event as one word (F895)");
    CHECK(store_exec("words380.sqlite3", "PRAGMA ignore_check_constraints=ON; UPDATE users SET status = '';") == 0 &&
          h_local_cmd(&d, adm, "LIST-USERS", resp, sizeof resp) == 0 && list_shape_ok(resp, "USER ", 1) &&
          strstr(resp, " status=? ") != NULL,
          "list words: an empty status is sent as '?', not as a key with no value (F895)");

    /* F898: the three names SQLite keeps beside a database. */
    static const char *const ends[] = { "-journal", "-wal", "-shm" };
    int refused = 0, absent = 0;
    char path[512], hexpath[1100], bk[1400];
    for (size_t i = 0; i < 3u; i++) {
        snprintf(path, sizeof path, "%s/words380.copy%s", g_dir, ends[i]);
        (void)unlink(path);
        hx(hexpath, sizeof hexpath, (const uint8_t *)path, strlen(path));
        snprintf(bk, sizeof bk, "BACKUP path=%s", hexpath);
        refused += (h_local_cmd(&d, adm, bk, resp, sizeof resp) == 0 && starts(resp, "ERR code=malformed")) ? 1 : 0;
        absent += (access(path, F_OK) != 0) ? 1 : 0;
    }
    CHECK(refused == 3 && absent == 3,
          "list words: BACKUP to a name ending -journal, -wal or -shm is refused and writes nothing (F898)");
    snprintf(path, sizeof path, "%s/words380.copy-journal.bak", g_dir);
    (void)unlink(path);
    hx(hexpath, sizeof hexpath, (const uint8_t *)path, strlen(path));
    snprintf(bk, sizeof bk, "BACKUP path=%s", hexpath);
    CHECK(h_local_cmd(&d, adm, bk, resp, sizeof resp) == 0 && starts(resp, "OK") && access(path, F_OK) == 0,
          "list words: control: BACKUP to a name that only CONTAINS -journal is made");
    (void)unlink(path);

    (void)close(fd); (void)close(adm);
    mldsa_keypair_free(&k);
    h_stop(&d);
}

/* V4-272 (F433): when the Argon2id a recovery spends cannot be computed, the
 * answer is `internal` whoever is named. The memory limit is set past what
 * libsodium accepts, so every computation fails at once, as one that could not
 * get its memory does. It used to be ignored on the refusal paths: an unknown
 * user was answered `invalid` at once while a user with codes was answered
 * `internal`. */
/* V4-285 (F473 to F477): the local API's journal, read whole again -- what
 * the fifty-second review found. */
static int has_line(const char *log, const char *event, const char *tail)
{
    char want[128];
    snprintf(want, sizeof want, "event=%s slot=", event);
    for (const char *p = log; p != NULL && (p = strstr(p, want)) != NULL; p++) {
        const char *e = strchr(p, '\n');
        const size_t n = (e != NULL) ? (size_t)(e - p) : strlen(p);
        const size_t tn = strlen(tail);
        if (n >= tn && memcmp(p + n - tn, tail, tn) == 0) { return 1; }
    }
    return 0;
}

static void test_spec_clauses_v285(void)
{
    h_daemon_t d;
    CHECK(h_start(&d, g_dir, "clauses285.sqlite3", 1) == 0, "clauses285: daemon starts");
    int fd = h_dial_unix(d.site_path), adm = h_dial_unix(d.admin_path);
    CHECK(fd >= 0 && adm >= 0, "clauses285: connect to site.sock and admin.sock");
    static const uint8_t U5[] = { 'u','5' }, H6[] = { 'd','6','f','f' }, H7[] = { 'd','7','a','a' },
                         OQ[] = { 'o','q' }, U7[] = { 'u','7' }, GHOST[] = { 'g','h','o','s','t' };
    mldsa_keypair_t k5, other;
    CHECK(mldsa_keypair_generate(&k5) == 0 && mldsa_keypair_generate(&other) == 0, "clauses285: keys");
    CHECK(store_add_user(d.store, U5, sizeof U5, STORE_ROLE_USER) == STORE_OK &&
          store_enroll_device(d.store, H6, sizeof H6, U5, sizeof U5, k5.public_key, "site", "test", NULL, 0) == STORE_OK &&
          store_add_user(d.store, OQ, sizeof OQ, STORE_ROLE_OPERATOR) == STORE_OK &&
          store_add_user(d.store, U7, sizeof U7, STORE_ROLE_USER) == STORE_OK &&
          store_disable_user(d.store, U7, sizeof U7, "test", (const uint8_t *)"r", 1u) == STORE_OK,
          "clauses285: fixture -- u5 with a device, an operator, u7 disabled");
    static char req[8192], resp[16384], pkh[STORE_PK_BYTES * 2u + 1u];
    char u5h[32], h6h[32], h7h[32], oqh[32], u7h[32], gh[32], tk[2u * RECOVERY_TICKET_BYTES + 1u];
    hx(pkh, sizeof pkh, other.public_key, STORE_PK_BYTES);
    hx(u5h, sizeof u5h, U5, sizeof U5); hx(h6h, sizeof h6h, H6, sizeof H6); hx(h7h, sizeof h7h, H7, sizeof H7);
    hx(oqh, sizeof oqh, OQ, sizeof OQ); hx(u7h, sizeof u7h, U7, sizeof U7); hx(gh, sizeof gh, GHOST, sizeof GHOST);
    memset(tk, '7', sizeof tk - 1u); tk[sizeof tk - 1u] = '\0';

    /* F473: a different key on a known handle is Req 7, whatever refuses the
     * request -- a user that does not exist, or a ticket that does not. */
    snprintf(req, sizeof req, "ENROLL user=%s handle=%s pk=%s via=recovery ticket=%s", gh, h6h, pkh, tk);
    { char *log = logged_cmd(&d, fd, req, resp, sizeof resp);
      CHECK(starts(resp, "ERR code=ticket-invalid") && req7_logged(log, "d6ff", k5.public_key, other.public_key),
            "req7(recovery, unknown user): ticket-invalid, and the handle's different key is logged (F473)");
      free(log); }
    snprintf(req, sizeof req, "ENROLL user=%s handle=%s pk=%s via=recovery ticket=%s", u5h, h6h, pkh, tk);
    { char *log = logged_cmd(&d, fd, req, resp, sizeof resp);
      CHECK(starts(resp, "ERR code=ticket-invalid") && req7_logged(log, "d6ff", k5.public_key, other.public_key),
            "req7(recovery, no such ticket): ticket-invalid, and the handle's different key is logged (F473)");
      free(log); }
    snprintf(req, sizeof req, "ENROLL user=%s handle=%s pk=%s via=recovery ticket=%s", u5h, h7h, pkh, tk);
    { char *log = logged_cmd(&d, fd, req, resp, sizeof resp);
      CHECK(starts(resp, "ERR code=ticket-invalid") && log != NULL && strstr(log, "enroll-key-mismatch") == NULL,
            "req7(recovery, a NEW handle): refused, and nothing is logged as Req 7 (the control)");
      free(log); }

    /* F474: every refused RECOVERY-ISSUE is in the journal, with its user. */
    const struct { int sock; const char *user, *code, *id, *what; } iss[] = {
        { 0, oqh, "not-permitted", " id=oq", "an operator on site.sock" },
        { 0, gh,  "invalid",       " id=ghost", "an unknown user" },
        { 0, u7h, "user-disabled", " id=u7", "a disabled user" },
    };
    for (size_t i = 0; i < sizeof iss / sizeof iss[0]; i++) {
        snprintf(req, sizeof req, "RECOVERY-ISSUE user=%s count=2", iss[i].user);
        char *log = logged_cmd(&d, fd, req, resp, sizeof resp);
        char want_resp[64], want_detail[64];
        snprintf(want_resp, sizeof want_resp, "ERR code=%s", iss[i].code);
        snprintf(want_detail, sizeof want_detail, " detail=%s", iss[i].code);
        CHECK(starts(resp, want_resp) && has_line(log, "recovery-issue", iss[i].id) &&
              has_line(log, "recovery-issue", want_detail),
              iss[i].sock == 0 && i == 0 ? "recovery-issue: an operator's codes asked for on site.sock are refused and logged, "
                                           "with the user and detail=not-permitted (F474)"
            : i == 1 ? "recovery-issue: an unknown user's refusal is logged with the user and detail=invalid (F474)"
                     : "recovery-issue: a disabled user's refusal is logged with the user and detail=user-disabled (F474)");
        free(log);
    }

    /* F475: who was disabled, and who enabled again. */
    snprintf(req, sizeof req, "DISABLE-USER user=%s reason=%s", u5h, "73746f6c656e");
    { char *log = logged_cmd(&d, adm, req, resp, sizeof resp);
      CHECK(starts(resp, "OK") && has_line(log, "user-disabled", " id=u5"),
            "status: DISABLE-USER's user-disabled line names the user (F475)");
      free(log); }
    snprintf(req, sizeof req, "ENABLE-USER user=%s", u5h);
    { char *log = logged_cmd(&d, adm, req, resp, sizeof resp);
      CHECK(starts(resp, "OK") && has_line(log, "user-enabled", " id=u5"),
            "status: ENABLE-USER writes a user-enabled line naming the user (F475)");
      free(log); }

    /* F476: a locked attempt names its user, as every other refusal does. */
    int locked = 0;
    CHECK(store_recovery_note_failure(d.store, U5, sizeof U5, d.app.now_unix, 1, 3600, &locked, NULL) == STORE_OK &&
          locked == 1, "clauses285: u5's recovery is locked");
    snprintf(req, sizeof req, "RECOVERY-USE user=%s code=0000000000000000", u5h);
    { char *log = logged_cmd(&d, fd, req, resp, sizeof resp);
      CHECK(starts(resp, "ERR code=locked") && has_line(log, "recovery-use", " id=u5") &&
            has_line(log, "recovery-use", " detail=locked"),
            "recovery-use: a locked user's attempt is logged with the user and detail=locked (F476)");
      free(log); }

    /* F477: a command too long to be one does not exist. */
    CHECK(h_local_cmd(&d, fd, "ABCDEFGHIJKLMNOPQRSTUVWXYZ", resp, sizeof resp) == 0 && starts(resp, "ERR code=not-permitted"),
          "grammar: a 26-character command name answers not-permitted, as any command that does not exist (F477)");
    CHECK(h_local_cmd(&d, fd, "ABCDEFGHIJKLMNOPQRSTUVW", resp, sizeof resp) == 0 && starts(resp, "ERR code=not-permitted"),
          "grammar: a 23-character one does too (the control)");
    CHECK(h_local_cmd(&d, fd, "ABCDEFGHIJKLMNOPQRSTUVWXYZ =zz", resp, sizeof resp) == 0 && starts(resp, "ERR code=malformed"),
          "grammar: a long name with an empty key is still malformed (the line is parsed whole)");

    if (fd >= 0) { close(fd); }
    if (adm >= 0) { close(adm); }
    mldsa_keypair_free(&k5); mldsa_keypair_free(&other);
    h_stop(&d);
}

/* V4-299 (F513): a stored code is computed at the daemon's own parameters
 * and no other. The codes below are issued at this harness's parameters;
 * the daemon is then told other ones, as a store written with different
 * parameters (or edited) would present them. The same right code must
 * match nothing, at no Argon2id cost beyond the one every refusal spends;
 * told its own parameters again, it works. */
static void test_recovery_params_v299(void)
{
    h_daemon_t d;
    CHECK(h_start(&d, g_dir, "recovery299.sqlite3", 1) == 0, "params: daemon starts");
    int fd = h_dial_unix(d.site_path);
    CHECK(fd >= 0, "params: connect to site.sock");
    mldsa_keypair_t kp;
    enroll_direct(&d, HANDLE1, sizeof HANDLE1, &kp);
    char uh[160], req[8192], resp[16384];
    hx(uh, sizeof uh, U1, sizeof U1);
    snprintf(req, sizeof req, "RECOVERY-ISSUE user=%s count=2", uh);
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "OK codes="), "params: codes issued");
    char code[BASE32_CODE_CHARS + 1u];
    first_code(resp, code);

    const unsigned long long ops = d.app.recovery_ops;
    d.app.recovery_ops = ops + 1u;                 /* not the parameters the rows were written at */
    const uint64_t before = d.app.recovery_kdf_calls;
    snprintf(req, sizeof req, "RECOVERY-USE user=%s code=%s", uh, code);
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "ERR code=invalid"),
          "params: a code whose stored parameters are not the daemon's matches nothing (F513)");
    CHECK(d.app.recovery_kdf_calls - before == 1u,
          "params: and costs the one Argon2id every refusal costs, not one at the stored parameters (F513)");
    d.app.recovery_ops = ops;
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "OK ticket="),
          "params: the same code at the daemon's own parameters works (the control)");
    (void)close(fd);
    mldsa_keypair_free(&kp);
    h_stop(&d);
}

static void test_recovery_kdf_failure(void)
{
    h_daemon_t d;
    CHECK(h_start(&d, g_dir, "kdffail.sqlite3", 1) == 0, "kdf-failure: daemon starts");
    int fd = h_dial_unix(d.site_path), adm = h_dial_unix(d.admin_path);
    CHECK(fd >= 0 && adm >= 0, "kdf-failure: connect to site.sock and admin.sock");
    static const uint8_t U[] = { 'k','u' }, GHOST[] = { 'n','o','b','o','d','y' };
    char uh[32], gh[32], req[512], resp[8192];
    hx(uh, sizeof uh, U, sizeof U); hx(gh, sizeof gh, GHOST, sizeof GHOST);
    CHECK(store_add_user(d.store, U, sizeof U, STORE_ROLE_USER) == STORE_OK, "kdf-failure: a user exists");
    snprintf(req, sizeof req, "RECOVERY-ISSUE user=%s count=1", uh);
    CHECK(h_local_cmd(&d, adm, req, resp, sizeof resp) == 0 && starts(resp, "OK"), "kdf-failure: the user has a code");
    snprintf(req, sizeof req, "RECOVERY-USE user=%s code=0000000000000000", gh);
    CHECK(h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "ERR code=invalid"),
          "kdf-failure: with Argon2id working, an unknown user is invalid (the control)");
    const size_t saved = d.app.recovery_mem;
    d.app.recovery_mem = (size_t)crypto_pwhash_MEMLIMIT_MAX + 1u;
    char *log = logged_cmd(&d, fd, req, resp, sizeof resp);
    CHECK(starts(resp, "ERR code=internal") && log != NULL && strstr(log, "error event=recovery-use") != NULL &&
          strstr(log, "detail=kdf-failed") != NULL,
          "kdf-failure: when Argon2id cannot be computed an unknown user is internal, logged at error, not invalid (F433)");
    free(log);
    /* Since V4-299 (F513) a user's codes are computed only at the daemon's
     * own parameters: with them broken, the codes match nothing and the one
     * Argon2id every refusal spends cannot be computed either, so a user
     * with codes is `internal`, logged at ERROR (the matcher's own failure,
     * F432's local-internal) -- not verified at a cost the stored row chose. */
    snprintf(req, sizeof req, "RECOVERY-USE user=%s code=0000000000000000", uh);
    { char *log2 = logged_cmd(&d, fd, req, resp, sizeof resp);
      CHECK(starts(resp, "ERR code=internal") && log2 != NULL && strstr(log2, "error event=local-internal") != NULL,
            "kdf-failure: a user with codes fails as the unknown user does, at the daemon's parameters (F433, F513)");
      free(log2); }
    d.app.recovery_mem = saved;
    (void)close(fd); (void)close(adm);
    h_stop(&d);
}

/* V4-397 (F872, F908, F398): keyset pagination, socket:reason audit detail,
 * and byte-identical via=signup retry returning ERR code=user-exists. */
static void test_v397_paging_audit_signup(void)
{
    h_daemon_t d;
    CHECK(h_start(&d, g_dir, "v397.sqlite3", 1) == 0, "v397: daemon starts");
    int fd = h_dial_unix(d.site_path), adm = h_dial_unix(d.admin_path);
    CHECK(fd >= 0 && adm >= 0, "v397: connect to site.sock and admin.sock");

    uint8_t pk[STORE_PK_BYTES];
    int seeded = 1;
    for (int i = 0; i < 25; i++) {
        char ub[16];
        snprintf(ub, sizeof ub, "pu%02d", i);
        if (store_add_user(d.store, (const uint8_t *)ub, 4u, STORE_ROLE_USER) != STORE_OK) { seeded = 0; }
    }
    for (int i = 0; i < 25; i++) {
        char hb[16];
        snprintf(hb, sizeof hb, "pd%02d", i);
        memset(pk, (unsigned char)(i + 0x40), sizeof pk);
        if (store_enroll_device(d.store, (const uint8_t *)hb, 4u, (const uint8_t *)"pu00", 4u,
                                pk, "site", "test", NULL, 0) != STORE_OK) { seeded = 0; }
    }
    CHECK(seeded, "v397: seeded 25 users and 25 devices");

    char resp[16384], req[512];
    /* F872: LIST-USERS legacy -> too-many; paged -> 24 + 1. */
    const int u_legacy_tm = (h_local_cmd(&d, adm, "LIST-USERS", resp, sizeof resp) == 0 &&
                             starts(resp, "ERR code=too-many"));
    const int u_p1 = (h_local_cmd(&d, adm, "LIST-USERS after=", resp, sizeof resp) == 0 &&
                      starts(resp, "OK count=24 more=1\n"));
    char last_u[32] = {0};
    const char *lu = strstr(resp, "USER user=");
    while (lu != NULL) {
        const char *nx = strstr(lu + 10, "USER user=");
        if (nx == NULL) {
            const char *sp = strchr(lu + 10, ' ');
            if (sp != NULL && (size_t)(sp - (lu + 10)) < sizeof last_u) {
                memcpy(last_u, lu + 10, (size_t)(sp - (lu + 10)));
                last_u[sp - (lu + 10)] = '\0';
            }
        }
        lu = nx;
    }
    snprintf(req, sizeof req, "LIST-USERS after=%s", last_u);
    const int u_p2 = (last_u[0] != '\0' && h_local_cmd(&d, adm, req, resp, sizeof resp) == 0 &&
                      starts(resp, "OK count=1 more=0\n"));
    CHECK(u_legacy_tm && u_p1 && u_p2,
          "v397 page: LIST-USERS legacy returns too-many at 25 users; after= pages 24+1 (F872)");

    /* F908: revoke pd00 via site.sock with reason containing '=' and space. */
    char h0[16], rh[64], u0h[16];
    hx(h0, sizeof h0, (const uint8_t *)"pd00", 4u);
    hx(u0h, sizeof u0h, (const uint8_t *)"pu00", 4u);
    hx(rh, sizeof rh, (const uint8_t *)"lost=it now", 11u);
    snprintf(req, sizeof req, "REVOKE-DEVICE handle=%s reason=%s", h0, rh);
    const int rev_site = (h_local_cmd(&d, fd, req, resp, sizeof resp) == 0 && starts(resp, "OK\n"));
    char h1[16];
    hx(h1, sizeof h1, (const uint8_t *)"pd01", 4u);
    snprintf(req, sizeof req, "REVOKE-DEVICE handle=%s reason=%s", h1, rh);
    const int rev_adm = (h_local_cmd(&d, adm, req, resp, sizeof resp) == 0 && starts(resp, "OK\n"));

    /* F872: LIST-DEVICES active=1 filters the 2 revoked rows (23 active, more=0); active=0 malformed. */
    snprintf(req, sizeof req, "LIST-DEVICES user=%s active=1", u0h);
    const int d_act = (h_local_cmd(&d, adm, req, resp, sizeof resp) == 0 &&
                       starts(resp, "OK count=23 more=0\n") &&
                       strstr(resp, " status=revoked ") == NULL);
    snprintf(req, sizeof req, "LIST-DEVICES user=%s active=0", u0h);
    const int d_bad = (h_local_cmd(&d, adm, req, resp, sizeof resp) == 0 &&
                       starts(resp, "ERR code=malformed"));
    CHECK(d_act && d_bad,
          "v397 page: LIST-DEVICES active=1 filters revoked; malformed active=0 rejected (F872)");

    /* F872: AUDIT-TAIL after=0 walks 52 rows (25 user-add + 25 device-enroll +
     * 2 device-revoke: 24 + 24 + 4); after=01 and after= rejected. */
    const int a_p1 = (h_local_cmd(&d, adm, "AUDIT-TAIL n=24 after=0", resp, sizeof resp) == 0 &&
                      starts(resp, "OK count=24 more=1\n"));
    const int a_p2 = (h_local_cmd(&d, adm, "AUDIT-TAIL n=24 after=24", resp, sizeof resp) == 0 &&
                      starts(resp, "OK count=24 more=1\n"));
    const int a_p3 = (h_local_cmd(&d, adm, "AUDIT-TAIL n=24 after=48", resp, sizeof resp) == 0 &&
                      starts(resp, "OK count=4 more=0\n"));
    const int a_site = (strstr(resp, " detail=site.sock:lost.it.now\n") != NULL);
    const int a_adm = (strstr(resp, " detail=admin.sock:lost.it.now\n") != NULL);
    const int a_bad1 = (h_local_cmd(&d, adm, "AUDIT-TAIL n=5 after=01", resp, sizeof resp) == 0 &&
                        starts(resp, "ERR code=malformed"));
    const int a_bad2 = (h_local_cmd(&d, adm, "AUDIT-TAIL n=5 after=", resp, sizeof resp) == 0 &&
                        starts(resp, "ERR code=malformed"));
    CHECK(a_p1 && a_p2 && a_p3 && a_bad1 && a_bad2,
          "v397 page: AUDIT-TAIL after=0 walks >24 rows; after=01 and empty rejected (F872)");
    CHECK(rev_site && rev_adm && a_site && a_adm && store_audit_verify(d.store) == STORE_OK,
          "v397 audit: admin.sock and site.sock + sanitized reason recorded under MAC chain (F908)");

    /* F398: byte-identical via=signup retry returns ERR code=user-exists. */
    mldsa_keypair_t kp;
    CHECK(mldsa_keypair_generate(&kp) == 0, "v397 signup: keygen");
    static const uint8_t SU[] = "s398u", SH[] = "s398h";
    char suh[16], shh[16], pkh[STORE_PK_BYTES * 2u + 1u];
    hx(suh, sizeof suh, SU, 5u);
    hx(shh, sizeof shh, SH, 5u);
    hx(pkh, sizeof pkh, kp.public_key, STORE_PK_BYTES);
    char sreq[STORE_PK_BYTES * 2u + 128u];
    snprintf(sreq, sizeof sreq, "ENROLL user=%s handle=%s pk=%s via=signup", suh, shh, pkh);
    const int first_ok = (h_local_cmd(&d, fd, sreq, resp, sizeof resp) == 0 && starts(resp, "OK fp="));
    const int retry_exists = (h_local_cmd(&d, fd, sreq, resp, sizeof resp) == 0 &&
                              starts(resp, "ERR code=user-exists"));
    CHECK(first_ok && retry_exists,
          "v397 signup: byte-identical via=signup retry returns ERR code=user-exists (F398)");
    mldsa_keypair_free(&kp);

    (void)close(fd); (void)close(adm);
    h_stop(&d);
}

static void v400_on_close(void *user, authd_slot_t *slot)
{
    if (slot != NULL && slot->kind == SLOT_KIND_LOCAL) {
        localapi_on_close(user, slot);
    }
    authd_conn_on_close(user, slot);
}

static int v400_read_line(h_daemon_t *d, int fd, char *out, size_t cap, int max_ticks)
{
    size_t used = 0;
    for (int i = 0; i < max_ticks && used + 1u < cap; i++) {
        h_tick(d);
        ssize_t n = read(fd, out + used, cap - 1u - used);
        if (n > 0) {
            used += (size_t)n;
            out[used] = '\0';
            if (memchr(out, '\n', used) != NULL) {
                return 0;
            }
        }
    }
    return -1;
}

static void test_v400_backup_and_recovery_floor(void)
{
    h_daemon_t d;
    CHECK(h_start(&d, g_dir, "v400.sqlite3", 1) == 0, "v400: daemon starts");
    d.ev.on_close = v400_on_close;
    d.app.backup_incremental = 1;
    evloop_set_idle_step(&d.ev, localapi_has_idle_work, localapi_idle_step);

    /* Seed >320 devices (~750 KiB, ~190+ pages) so incremental BACKUP at 64
     * pages/step spans multiple loop turns even while interleaving commands. */
    uint8_t pk[STORE_PK_BYTES];
    int seeded = (store_add_user(d.store, (const uint8_t *)"buser", 5u, STORE_ROLE_USER) == STORE_OK);
    for (int i = 0; i < 320 && seeded; i++) {
        char hb[16];
        snprintf(hb, sizeof hb, "bk%03d", i);
        memset(pk, 0, sizeof pk);
        pk[0] = (uint8_t)(i & 0xff);
        pk[1] = (uint8_t)((i >> 8) & 0xff);
        if (store_enroll_device(d.store, (const uint8_t *)hb, 5u, (const uint8_t *)"buser", 5u,
                                pk, "site", "seed", NULL, 0) != STORE_OK) {
            seeded = 0;
        }
    }
    CHECK(seeded, "v400: seeded 320 devices (>190 pages)");

    int adm1 = h_dial_unix(d.admin_path), adm2 = h_dial_unix(d.admin_path);
    int site = h_dial_unix(d.site_path);
    CHECK(adm1 >= 0 && adm2 >= 0 && site >= 0, "v400: dial sockets");

    char bk1[512], bk2[512], bk3[512];
    snprintf(bk1, sizeof bk1, "%s/v400-bk1.sqlite3", g_dir);
    snprintf(bk2, sizeof bk2, "%s/v400-bk2.sqlite3", g_dir);
    snprintf(bk3, sizeof bk3, "%s/v400-bk3.sqlite3", g_dir);
    (void)unlink(bk1); (void)unlink(bk2); (void)unlink(bk3);
    char bk1h[1024], bk2h[1024], bk3h[1024], req[1152], resp[4096];
    hx(bk1h, sizeof bk1h, (const uint8_t *)bk1, strlen(bk1));
    hx(bk2h, sizeof bk2h, (const uint8_t *)bk2, strlen(bk2));
    hx(bk3h, sizeof bk3h, (const uint8_t *)bk3, strlen(bk3));

    /* Start incremental BACKUP on adm1; verify it stays in flight across turns. */
    snprintf(req, sizeof req, "BACKUP path=%s\n", bk1h);
    CHECK(write(adm1, req, strlen(req)) == (ssize_t)strlen(req), "v400: send backup");
    (void)H_PUMP_UNTIL(&d, d.app.backup_job != NULL);
    CHECK(d.app.backup_job != NULL, "v400 backup: spans multiple loop turns (F549)");

    /* Interleave LIST-USERS and a second BACKUP on adm2 while adm1 is held. */
    CHECK(h_local_cmd(&d, adm2, "LIST-USERS", resp, sizeof resp) == 0 &&
          starts(resp, "OK count=1\n"),
          "v400 backup: LIST-USERS completes mid-backup (F549)");
    snprintf(req, sizeof req, "BACKUP path=%s", bk2h);
    CHECK(h_local_cmd(&d, adm2, req, resp, sizeof resp) == 0 &&
          starts(resp, "ERR code=busy\n"),
          "v400 backup: concurrent BACKUP returns ERR code=busy (F549)");

    /* Drain adm1 to completion and verify backup opens read-only. */
    CHECK(v400_read_line(&d, adm1, resp, sizeof resp, 500) == 0 && strcmp(resp, "OK\n") == 0,
          "v400 backup: incremental BACKUP replies OK (F549)");
    store_t *bs = NULL;
    CHECK(store_open_existing(bk1, H_KEK, &bs) == STORE_OK &&
          store_audit_verify(bs) == STORE_OK,
          "v400 backup: completed backup verifies cleanly (F549)");
    if (bs != NULL) { store_close(bs); }

    /* Peer disconnect mid-backup aborts and unlinks partial file. */
    int adm3 = h_dial_unix(d.admin_path);
    snprintf(req, sizeof req, "BACKUP path=%s\n", bk3h);
    CHECK(adm3 >= 0 && write(adm3, req, strlen(req)) == (ssize_t)strlen(req), "v400: send bk3");
    (void)H_PUMP_UNTIL(&d, d.app.backup_job != NULL);
    (void)close(adm3);
    (void)H_PUMP_UNTIL(&d, d.app.backup_job == NULL);
    CHECK(d.app.backup_job == NULL && access(bk3, F_OK) != 0,
          "v400 backup: peer disconnect aborts and unlinks partial backup (F549)");

    /* F156: recovery_fail_floor_ms sets reply_not_before_ms when KDF runs,
     * and does NOT set it on malformed requests. */
    d.app.recovery_fail_floor_ms = 250u;
    d.app.now_ms = 10000u;
    char buh[32];
    hx(buh, sizeof buh, (const uint8_t *)"buser", 5u);
    snprintf(req, sizeof req, "RECOVERY-ISSUE user=%s count=2", buh);
    CHECK(h_local_cmd(&d, adm2, req, resp, sizeof resp) == 0 && starts(resp, "OK codes="),
          "v400 floor: issued recovery codes");
    CHECK(h_local_cmd(&d, site, "RECOVERY-USE", resp, sizeof resp) == 0 &&
          starts(resp, "ERR code=malformed\n"),
          "v400 floor: malformed RECOVERY-USE returns immediately without floor (F156)");
    for (size_t i = 0; i < H_MAX_LOCAL; i++) {
        CHECK(d.local_slots[i].reply_not_before_ms == 0u,
              "v400 floor: malformed did not arm reply_not_before_ms (F156)");
    }

    const char badcode[] = "0000000000000000";
    snprintf(req, sizeof req, "RECOVERY-USE user=%s code=%s\n", buh, badcode);
    const uint64_t kdf0 = d.app.recovery_kdf_calls;
    CHECK(write(site, req, strlen(req)) == (ssize_t)strlen(req), "v400 floor: send bad code");
    int armed = 0;
    for (int i = 0; i < 100 && !armed; i++) {
        h_tick(&d);
        for (size_t j = 0; j < H_MAX_LOCAL; j++) {
            if (d.local_slots[j].reply_not_before_ms == 10250u) {
                armed = 1;
            }
        }
    }
    CHECK(d.app.recovery_kdf_calls > kdf0 && armed,
          "v400 floor: RECOVERY-USE with KDF arms reply_not_before_ms = t0 + floor (F156)");
    d.app.now_ms = 10250u;
    CHECK(v400_read_line(&d, site, resp, sizeof resp, 100) == 0 &&
          starts(resp, "ERR code=invalid\n"),
          "v400 floor: paced reply drains at due time (F156)");

    (void)close(adm1); (void)close(adm2); (void)close(site);
    h_stop(&d);
}

int main(void)
{
    /* Unbuffered, so every PASS/FAIL line already reported survives even if a
     * later check crashes the process. Under ctest stdout is a pipe and fully
     * buffered, and Linux ASan exits without flushing it: v52's P4 lost its
     * named failure that way on the nightly while macOS kept it. */
    setvbuf(stdout, NULL, _IONBF, 0);
    if (sodium_init() < 0) { printf("FAIL: sodium_init\n"); return 1; }
    authd_log_init(stderr, AUTHD_LOG_ERROR);
    /* mkdtemp, not a pid-keyed name (audit F114): a run that crashes leaves its
     * directory behind, and a later run that drew the same pid stopped at once. */
    snprintf(g_dir, sizeof g_dir, "/tmp/authd-localapi-XXXXXX");
    if (mkdtemp(g_dir) == NULL) { printf("FAIL: mkdtemp\n"); return 1; }

    test_grammar();
    test_two_tables();
    test_pipelined();
    test_exchange_verify();
    test_exchange_expiry();
    test_backup_refreshes_clock();
    test_handshake_across_backup();
    test_revocation_closes_sessions();
    test_disable_closes_sessions();
    test_enroll();
    test_sweep();
    test_log_hygiene();
    test_log_privacy();
    test_state_binding_ws();
    test_base32();
    test_recovery();
    test_recovery_policy();
    test_recovery_revoke_all();
    test_req7_logged();
    test_enroll_other_users_handle();
    test_revoke_tokens_scope();
    test_local_close_spares_proto();
    test_recovery_uniform_cost();
    test_recovery_budget();
    test_key_changed_mid_handshake();
    test_revoke_spares_unproven();
    test_local_pool_full_waits();
    test_issued_before_outlives();
    test_codes_outlive();
    test_revoke_ends_codes();
    test_leaked_rotation_ends_codes();
    test_store_write_failure();
    test_store_read_failure();
    test_login_code_not_stored();
    test_enroll_without_continuity();
    test_spec_clauses_v262();
    test_recovery_kdf_failure();
    test_spec_clauses_v285();
    test_list_words_v380();
    test_recovery_params_v299();
    test_v397_paging_audit_signup();
    test_v400_backup_and_recovery_floor();

    { char cmd[512]; snprintf(cmd, sizeof cmd, "rm -rf '%s'", g_dir);
      if (system(cmd) != 0) { /* best-effort cleanup */ } }
    printf("%s: test_authd_localapi (%d checks)\n", g_fail ? "FAIL" : "PASS", g_checks);
    return g_fail ? 1 : 0;
}
