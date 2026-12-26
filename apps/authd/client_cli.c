/*
 * authd_client -- the device's tool (spec 13): keygen, login, rotate, rewrap.
 *
 * Split out of authd_cli.c in V4-13a and rebuilt on client_core.c, the same
 * bytes-in/bytes-out core the browser build runs. What stays HERE is only
 * what a browser does differently: sockets (Unix or TCP), the PROXY v2
 * preamble, the WebSocket upgrade, files with custody rules, passphrase
 * files, and the words printed on stderr -- which are unchanged, line for
 * line, because the core reports its failures in the stages this file has
 * always printed (cc_diag_t).
 *
 * The binary links no store and no sqlite3: tests/CMakeLists.txt's
 * client_links_no_sqlite proves it on every build.
 */
#include "client_cli.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include <sodium.h>

#include "authd_secret.h"
#include "authmsg.h"
#include "cli_common.h"
#include "cli_prompt.h"
#include "client_core.h"
#include "demo_app.h"
#include "demo_keys.h"
#include "frame.h"
#include "keyfile.h"
#include "mldsa_wrap.h"
#include "net_io.h"
#include "passphrase.h"
#include "secure_mem.h"
#include "ws.h"

#define LOGIN_TIMEOUT_MS  20000u

/* ---- one authenticated session, shared by login and rotate --------------- */

/* The core is ~135 KB and there is only ever one session at a time (the
 * rotation-recovery probes run one after another), so it is static here --
 * where the browser build heap-allocates it. */
static cc_t g_cc;

typedef struct {
    net_conn_t  conn;
    cc_t       *cc;
    uint64_t    deadline;
    authmsg_login_code_t code;
    int         live;
    /* The proxy-facing Unix socket speaks WebSocket (spec §7.1); the loopback
     * port an operator tunnels to speaks the frame stream raw. Which one this
     * is decides how a frame is put on the wire, and nothing else -- the
     * handshake, the session and every message above are identical. */
    int         ws;
} client_session_t;

/* ---- the WebSocket carrier, client side -------------------------------- */

/* Announces 127.0.0.1 as the client in a PROXY v2 preamble (spec §7.2). The
 * layout is the one proxy_v2.c parses; building it here rather than exporting
 * a writer from that file keeps the parser a pure decoder with nothing in it
 * that can emit. */
static int write_proxy_v2_local(client_session_t *cs)
{
    static const uint8_t sig[12] = {
        0x0du, 0x0au, 0x0du, 0x0au, 0x00u, 0x0du, 0x0au, 0x51u, 0x55u, 0x49u, 0x54u, 0x0au };
    uint8_t hdr[28];
    memcpy(hdr, sig, sizeof sig);
    hdr[12] = 0x21u;                    /* version 2, command PROXY */
    hdr[13] = 0x11u;                    /* AF_INET, SOCK_STREAM */
    hdr[14] = 0x00u; hdr[15] = 0x0cu;   /* a 12-byte IPv4 address block */
    hdr[16] = 127u; hdr[17] = 0u; hdr[18] = 0u; hdr[19] = 1u;   /* source */
    hdr[20] = 127u; hdr[21] = 0u; hdr[22] = 0u; hdr[23] = 1u;   /* destination */
    hdr[24] = 0u; hdr[25] = 0u;         /* source port: unknown, and unused */
    hdr[26] = 0u; hdr[27] = 0u;
    return (net_write_all(&cs->conn, hdr, sizeof hdr, cs->deadline) == NET_OK) ? 0 : -1;
}

/* Completes the RFC 6455 opening handshake. The accept value is CHECKED: a
 * client that skipped it would happily "upgrade" with something that never
 * read its key. */
static int ws_do_upgrade(client_session_t *cs, const char *state)
{
    uint8_t nonce[16];
    randombytes_buf(nonce, sizeof nonce);

    char req[512];
    size_t req_len = 0;
    char expect[WS_ACCEPT_B64_LEN + 1u];
    if (ws_client_request(req, sizeof req, &req_len, "/authd/v1", state, nonce, expect) != 0) {
        return -1;
    }
    if (net_write_all(&cs->conn, (const uint8_t *)req, req_len, cs->deadline) != NET_OK) {
        return -1;
    }

    /* The response header block is small and bounded; reading it a byte at a
     * time keeps this to one primitive (net_read_exact) and cannot over-read
     * into the first WebSocket frame. */
    uint8_t resp[1024];
    size_t n = 0;
    while (n < sizeof resp) {
        size_t got = 0;
        if (net_read_exact(&cs->conn, resp + n, 1u, cs->deadline, &got) != NET_OK) {
            return -1;
        }
        n++;
        if (n >= 4u && memcmp(resp + n - 4u, "\r\n\r\n", 4) == 0) {
            break;
        }
    }
    return ws_client_check_101(resp, n, expect);
}

/* The shared reader in ws.c, over this session's socket. */
static int cs_read_exact(void *ctx, uint8_t *buf, size_t n)
{
    client_session_t *cs = (client_session_t *)ctx;
    size_t got = 0;
    const net_status_t ns = net_read_exact(&cs->conn, buf, n, cs->deadline, &got);
    if (ns == NET_OK)  { return 0; }
    if (ns == NET_EOF && got == 0u) { return 1; }   /* clean EOF at a boundary */
    return -1;
}

/* frame_send/frame_recv, or the same thing inside a WebSocket message. The
 * callers below are identical either way, which is the point. */
static frame_status_t cs_send(client_session_t *cs, uint8_t *buf, size_t payload_len)
{
    if (!cs->ws) {
        /* frame_send, not cs_send: V4-10a wrote the latter here and the raw
         * transport recursed into itself forever (audit finding F55). Nothing
         * caught it because every test and every e2e leg used --unix, where
         * cs->ws is 1 and this branch is dead -- so the operator's own SSH
         * tunnel, the thing milestone A exists for, crashed on its first
         * frame. The e2e now logs in over BOTH transports. */
        return frame_send(&cs->conn, buf, payload_len, cs->deadline);
    }
    frame_put_header(buf, (uint32_t)payload_len);
    static uint8_t wf[WS_SRV_HDR_MAX + 4u + FRAME_BUF_BYTES];
    uint8_t mask[4];
    randombytes_buf(mask, sizeof mask);
    const size_t n = ws_client_frame(wf, sizeof wf, buf, FRAME_HEADER_BYTES + payload_len, mask);
    if (n == 0u) { return FRAME_INVALID_ARG; }
    const net_status_t ns = net_write_all(&cs->conn, wf, n, cs->deadline);
    sodium_memzero(wf, n);
    return (ns == NET_OK) ? FRAME_OK : FRAME_IO;
}

static frame_status_t cs_recv(client_session_t *cs, uint8_t *buf, size_t min_len, size_t max_len,
                              size_t *payload_len)
{
    if (!cs->ws) {
        return frame_recv(&cs->conn, buf, min_len, max_len, payload_len, cs->deadline);
    }
    *payload_len = 0u;
    size_t msg = 0u;
    const ws_client_status_t ws = ws_client_read_message(cs_read_exact, cs, buf,
                                                         FRAME_HEADER_BYTES + max_len, &msg);
    if (ws == WS_CLIENT_CLOSED)   { return FRAME_EOF; }
    if (ws == WS_CLIENT_IO)       { return FRAME_IO; }
    if (ws != WS_CLIENT_OK)       { return FRAME_BAD_LENGTH; }
    if (msg < FRAME_HEADER_BYTES) { return FRAME_TRUNCATED; }
    const uint32_t plen = frame_get_header(buf);
    if ((size_t)plen != msg - FRAME_HEADER_BYTES || plen < min_len || plen > max_len) {
        return FRAME_BAD_LENGTH;
    }
    /* frame_recv's contract: payload at buf + FRAME_HEADER_BYTES. It already is. */
    *payload_len = plen;
    return FRAME_OK;
}

static void client_session_close(client_session_t *cs)
{
    sodium_memzero(&cs->code, sizeof cs->code);
    if (cs->cc != NULL) {
        cc_wipe(cs->cc);
    }
    net_close(&cs->conn);
    cs->live = 0;
}

/* The exit status for a --key that could not be used (F451; spec 13). */
static int client_key_exit(keyfile_status_t ks)
{
    return (ks == KEYFILE_ERR_CRYPTO) ? EX_FAIL : EX_CONFIG;
}

/* The same for --server-pub (F551; erratum 144): a file named on the command
 * line that cannot be used is 3, and only a failure inside this program 1. */
static int client_pub_exit(demo_keys_status_t ps)
{
    return (ps == DEMO_KEYS_ERR_CRYPTO || ps == DEMO_KEYS_ERR_ARG) ? EX_FAIL : EX_CONFIG;
}

/* And for the key's directory, which a run locks (F551). The directory is
 * part of the path the operator gave: one that is missing, is not a
 * directory or may not be opened is 3. Anything else that stops the lock --
 * no descriptors, no locks left -- is this program's, 1. `err` is errno as
 * client_key_lock left it. */
static int client_lock_exit(int err)
{
    return (err == ENOENT || err == ENOTDIR || err == EACCES || err == ELOOP || err == ENAMETOOLONG)
               ? EX_CONFIG : EX_FAIL;
}

/* Prints a core failure exactly as the pre-core client printed it. */
static void report(const char *prog, const char *sub, const cc_diag_t *d)
{
    if (d->kind == CC_DIAG_HANDSHAKE || d->kind == CC_DIAG_MESSAGE) {
        fprintf(stderr, "%s %s: %s: %s\n", prog, sub, d->stage, d->detail);
    }
    if (d->kind != CC_DIAG_HANDSHAKE) {
        fprintf(stderr, "%s %s: failed at %s\n", prog, sub, d->stage);
    }
}

/* One inbound frame, bounded by what the core expects next, handed over whole
 * (header included) -- frame_recv and the WebSocket reader both leave the
 * header in buf[0..3]. */
static frame_status_t cs_recv_for_core_status(client_session_t *cs, uint8_t *buf, size_t *msg_len)
{
    size_t lo = 0, hi = 0, len = 0;
    cc_recv_bounds(cs->cc, &lo, &hi);
    if (hi == 0u) {
        return FRAME_BAD_LENGTH;
    }
    const frame_status_t fs = cs_recv(cs, buf, lo, hi, &len);
    if (fs != FRAME_OK) {
        return fs;
    }
    frame_put_header(buf, (uint32_t)len);
    *msg_len = FRAME_HEADER_BYTES + len;
    return FRAME_OK;
}

static int cs_recv_for_core(client_session_t *cs, uint8_t *buf, size_t *msg_len)
{
    return (cs_recv_for_core_status(cs, buf, msg_len) == FRAME_OK) ? 0 : -1;
}

/* Why the last client_open_session_ex failed, for a caller that asked it to
 * be quiet (F225). `g_open_judged` is set only when the failure came AFTER
 * ClientAuth was sent: that is the one point at which the daemon has seen
 * the key and can have refused it. Everything earlier -- no connection, no
 * upgrade, a ServerHello that did not arrive or did not verify -- says
 * nothing about whether the key is live, and `g_open_why` says what it was. */
static int g_open_judged;
static int g_open_unanswered;   /* F431: the daemon had the key and could not record the login */
/* F591: the last client_resolve_key gave back the key in .ek.next WITHOUT
 * promoting it, because the .pub could not be replaced (F583). A login goes
 * ahead with that key; a rotation must not. */
static int g_resolve_kept_next;
/* An earlier rotation was finished by client_resolve_key; its --key-leaked
 * status must be reported instead of claiming tokens and recovery codes are
 * still valid. */
static int g_resolve_completed;

/* Persistent, digest-bound marker beside .ek.next recording whether a
 * --key-leaked rotation asked the daemon to end tokens/codes/tickets.
 * File name: <key>.next.leaked, holding "<64-hex-digest> first\n" (or
 * " late\n" when the flag was added only on a re-offer). Nothing secret is in
 * it. Return values from leak_mark_read():
 *   -1  unreadable, unsafe, symlink, non-regular, bad size/format, or overflow
 *       (errno preserved)
 *    0  absent (ENOENT) or valid marker bound to a different staged key digest
 *    1  "first" -- staged with --key-leaked before any ROTATE left
 *    2  "late"  -- --key-leaked added on a later re-offer */
#define LEAK_MARK_HEX (2u * KEYFILE_DIGEST_BYTES)
#define LEAK_MARK_FIRST_LEN (LEAK_MARK_HEX + 7u) /* " first\n" */
#define LEAK_MARK_LATE_LEN  (LEAK_MARK_HEX + 6u) /* " late\n" */
static int leak_mark_path(const char *next_path, char *out, size_t cap)
{
    const int n = snprintf(out, cap, "%s.leaked", next_path);
    if (n < 0 || (size_t)n >= cap) {
        errno = ENAMETOOLONG;
        return -1;
    }
    return 0;
}

static int leak_mark_read(const char *next_path, const uint8_t digest[KEYFILE_DIGEST_BYTES])
{
    char path[PATH_MAX], want[LEAK_MARK_HEX + 1u], got[LEAK_MARK_FIRST_LEN + 2u];
    if (leak_mark_path(next_path, path, sizeof path) != 0) {
        return -1;
    }
    const int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
        if (errno == ENOENT) { return 0; }
        return -1;
    }
    struct stat st;
    if (fstat(fd, &st) != 0) {
        const int e = errno;
        (void)close(fd);
        errno = e;
        return -1;
    }
    if (!S_ISREG(st.st_mode)) {
        (void)close(fd);
        errno = EINVAL;
        return -1;
    }
    if (st.st_uid != geteuid() || (st.st_mode & 077) != 0) {
        (void)close(fd);
        errno = EPERM;
        return -1;
    }
    if (st.st_size != (off_t)LEAK_MARK_FIRST_LEN && st.st_size != (off_t)LEAK_MARK_LATE_LEN) {
        (void)close(fd);
        errno = EINVAL;
        return -1;
    }
    const size_t expect_len = (size_t)st.st_size;
    memset(got, 0, sizeof got);
    size_t have = 0;
    for (;;) {
        const ssize_t r = read(fd, got + have, sizeof got - have);
        if (r < 0 && errno == EINTR) { continue; }
        if (r < 0) {
            const int e = errno;
            (void)close(fd);
            errno = e;
            return -1;
        }
        if (r == 0) { break; }
        have += (size_t)r;
        if (have >= sizeof got) { break; }
    }
    (void)close(fd);
    if (have != expect_len) {
        errno = EINVAL;
        return -1;
    }
    for (size_t i = 0; i < LEAK_MARK_HEX; i++) {
        const char ch = got[i];
        if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f'))) {
            errno = EINVAL;
            return -1;
        }
    }
    int kind = 0;
    if (have == LEAK_MARK_FIRST_LEN && memcmp(got + LEAK_MARK_HEX, " first\n", 7u) == 0) {
        kind = 1;
    } else if (have == LEAK_MARK_LATE_LEN && memcmp(got + LEAK_MARK_HEX, " late\n", 6u) == 0) {
        kind = 2;
    } else {
        errno = EINVAL;
        return -1;
    }
    (void)sodium_bin2hex(want, sizeof want, digest, KEYFILE_DIGEST_BYTES);
    if (memcmp(got, want, LEAK_MARK_HEX) != 0) {
        return 0;
    }
    return kind;
}

static void leak_mark_clear(const char *prog, const char *next_path)
{
    const int saved = errno;
    char path[PATH_MAX];
    if (leak_mark_path(next_path, path, sizeof path) == 0) {
        if (unlink(path) != 0 && errno != ENOENT) {
            fprintf(stderr, "%s: warning: could not remove %s (%s)\n", prog, path, strerror(errno));
        }
    }
    errno = saved;
}

/* Write <key>.next.leaked atomically via temp file + fsync + close + rename +
 * parent dir fsync. Returns 0 on success, -1 on failure with errno preserved. */
static int leak_mark_write(const char *next_path, const uint8_t digest[KEYFILE_DIGEST_BYTES], int late)
{
    char path[PATH_MAX], tmp[PATH_MAX + 64], line[LEAK_MARK_FIRST_LEN + 1u];
    if (leak_mark_path(next_path, path, sizeof path) != 0) {
        return -1;
    }
    const int tn = snprintf(tmp, sizeof tmp, "%s.tmp.%ld", path, (long)getpid());
    if (tn < 0 || (size_t)tn >= sizeof tmp) {
        errno = ENAMETOOLONG;
        return -1;
    }
    (void)sodium_bin2hex(line, LEAK_MARK_HEX + 1u, digest, KEYFILE_DIGEST_BYTES);
    const char *suffix = late ? " late\n" : " first\n";
    const size_t slen = strlen(suffix);
    memcpy(line + LEAK_MARK_HEX, suffix, slen);
    const size_t len = LEAK_MARK_HEX + slen;

    int fd = -1;
    for (int attempt = 0; attempt < 2 && fd < 0; attempt++) {
        fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd < 0 && (errno != EEXIST || unlink(tmp) != 0)) {
            break;
        }
    }
    if (fd < 0) {
        return -1;
    }
    int saved = 0;
    int bad = 0;
    size_t done = 0;
    while (done < len) {
        const ssize_t w = write(fd, line + done, len - done);
        if (w < 0 && errno == EINTR) { continue; }
        if (w <= 0) {
            saved = (w < 0) ? errno : EIO;
            bad = 1;
            break;
        }
        done += (size_t)w;
    }
    if (!bad && fsync(fd) != 0) {
        saved = errno;
        bad = 1;
    }
    if (close(fd) != 0 && !bad) {
        saved = errno;
        bad = 1;
    }
    if (bad) {
        (void)unlink(tmp);
        errno = saved;
        return -1;
    }
    if (rename(tmp, path) != 0) {
        saved = errno;
        (void)unlink(tmp);
        errno = saved;
        return -1;
    }
    if (keyfile_fsync_parent_dir(path) != 0) {
        return -1;
    }
    return 0;
}

/* Remove a stale marker once the staged key it described is gone. */
static void leak_mark_tidy(const char *prog, const char *next_path)
{
    const int e = errno;
    struct stat st;
    if (lstat(next_path, &st) != 0 && errno == ENOENT) {
        leak_mark_clear(prog, next_path);
    }
    errno = e;
}
static char g_open_why[96];

static void open_failed_before_key(const char *what, const char *detail)
{
    g_open_judged = 0;
    (void)snprintf(g_open_why, sizeof g_open_why, "%s%s%s", what,
                   (detail != NULL) ? ": " : "", (detail != NULL) ? detail : "");
}

/* Handshake, then receive the LOGIN_CODE the daemon sends as its first record.
 * Returns EX_OK with `cs` live, or an exit status with everything wiped.
 *
 * `quiet` suppresses the diagnostics, because rotate PROBES with keys it fully
 * expects to fail -- a probe that printed an error for every attempt would
 * make a normal interrupted-rename recovery look like a fault.
 *
 * `kp` is lent to the core, which stops referring to it once ClientAuth is
 * signed (or, with CC_KEEP_FOR_ROTATE, once ROTATE is). */
static int client_open_session_ex(const char *prog, const char *sub, int quiet,
                                  const mldsa_keypair_t *kp,
                                  const uint8_t *hid, size_t hid_len,
                                  const uint8_t *sid, size_t sid_len,
                                  const uint8_t *server_pk,
                                  const char *unix_path, uint16_t port,
                                  const char *state, int proxy_v2, int force_ws,
                                  unsigned flags, client_session_t *cs)
{
    memset(cs, 0, sizeof *cs);
    net_conn_init(&cs->conn);
    cs->cc = &g_cc;
    cc_init(cs->cc, NULL, NULL);
    cs->deadline = net_deadline_in(LOGIN_TIMEOUT_MS);
    g_open_judged = 0;
    g_open_unanswered = 0;
    g_open_why[0] = '\0';

    if (cc_pin_server(cs->cc, sid, sid_len, server_pk) != CC_OK) {
        open_failed_before_key("the server's public key was not accepted", NULL);
        cc_wipe(cs->cc);
        return EX_FAIL;
    }
    const net_status_t ns = (unix_path != NULL)
                                ? net_connect_unix(unix_path, cs->deadline, &cs->conn)
                                : net_connect_loopback(port, cs->deadline, &cs->conn);
    if (ns != NET_OK) {
        if (!quiet) {
            fprintf(stderr, "%s %s: cannot connect: %s [fault=%s]\n", prog, sub,
                    net_status_name(ns), CLI_FAULT_CANNOT_CONNECT);
        }
        open_failed_before_key("cannot connect", net_status_name(ns));
        cc_wipe(cs->cc);
        return EX_FAIL;
    }

    /* The Unix socket IS the proxy-facing listener, and that one speaks
     * WebSocket (spec §7.1). The loopback port is the operator's tunnel and
     * stays raw. Nothing above this line knows the difference. */
    cs->ws = (unix_path != NULL) || force_ws;
    /* The PROXY v2 preamble goes first, before a byte of HTTP: that ordering is
     * the whole security property -- the client never gets to write ahead of
     * the statement about who it is. */
    if (cs->ws && proxy_v2 && write_proxy_v2_local(cs) != 0) {
        if (!quiet) {
            fprintf(stderr, "%s %s: could not send the PROXY v2 preamble\n", prog, sub);
        }
        open_failed_before_key("could not send the PROXY v2 preamble", NULL);
        net_close(&cs->conn);
        cc_wipe(cs->cc);
        return EX_FAIL;
    }
    if (cs->ws && ws_do_upgrade(cs, state) != 0) {
        if (!quiet) {
            fprintf(stderr, "%s %s: WebSocket upgrade failed\n", prog, sub);
        }
        open_failed_before_key("WebSocket upgrade failed", NULL);
        net_close(&cs->conn);
        cc_wipe(cs->cc);
        return EX_FAIL;
    }

    static uint8_t tx[FRAME_BUF_BYTES];
    static uint8_t rx[FRAME_BUF_BYTES];
    size_t n = 0, m = 0;
    const char *io_stage = "client-hello";   /* where a transport failure is reported */
    int sh_eof = 0;

    open_failed_before_key("failed at", io_stage);
    if (cc_login_begin(cs->cc, hid, hid_len, kp, flags, tx, sizeof tx, &n) != CC_OK) {
        goto fail_core;
    }
    if (cs_send(cs, tx, n - FRAME_HEADER_BYTES) != FRAME_OK) { goto fail_io; }
    io_stage = "server-hello";
    open_failed_before_key("failed at", io_stage);
    {
        const frame_status_t sh_fs = cs_recv_for_core_status(cs, rx, &m);
        if (sh_fs != FRAME_OK) {
            sh_eof = (sh_fs == FRAME_EOF);
            goto fail_io;
        }
    }
    /* Spec 4: the core refuses a ServerHello not signed by the pinned key, and
     * then there is no ClientAuth to send -- this device authenticates to
     * nobody but the server it pinned. */
    if (cc_login_on_server_hello(cs->cc, rx, m, tx, sizeof tx, &n) != CC_OK) {
        goto fail_core;
    }
    io_stage = "client-auth";
    open_failed_before_key("failed at", io_stage);
    if (cs_send(cs, tx, n - FRAME_HEADER_BYTES) != FRAME_OK) { goto fail_io; }
    io_stage = "login-code";
    g_open_judged = 1;   /* the daemon has the key now; a failure is its answer */
    if (cs_recv_for_core(cs, rx, &m) != 0) {
        /* F402: unless it never answered. A daemon that stalled after
         * ClientAuth ran both recovery probes to their deadline, and the
         * client then said "neither key authenticates ... an administrator
         * must re-enrol this device" of two keys nobody had refused. */
        if (!client_failure_is_refusal(1, net_now_ms(), cs->deadline)) {
            open_failed_before_key("the daemon did not answer by the deadline at", io_stage);
        }
        goto fail_io;
    }
    {
        const cc_status_t ls = cc_login_on_record(cs->cc, rx, m, &cs->code);
        if (ls == CC_ERR_UNANSWERED) {
            /* F431: the daemon took the key and could not record the login.
             * That is not its answer about the key, so it is not judged. */
            open_failed_before_key("the daemon could not record the login (its store failed) at", io_stage);
            g_open_unanswered = 1;
        }
        if (ls != CC_OK) {
            goto fail_core;
        }
    }
    cs->live = 1;
    return EX_OK;

fail_core:
    if (cc_diag(cs->cc)->kind == CC_DIAG_NONE) {
        goto fail_io;   /* a misuse the core refused without a diagnosis */
    }
    if (!quiet) {
        report(prog, sub, cc_diag(cs->cc));
    }
    client_session_close(cs);
    return EX_FAIL;
fail_io:
    if (!quiet) {
        fprintf(stderr, "%s %s: failed at %s\n", prog, sub, io_stage);
        if (sh_eof) {
            fprintf(stderr,
                    "%s %s: connection closed before ServerHello (is the daemon stopped or the SSH tunnel target down?) [fault=%s]\n",
                    prog, sub, CLI_FAULT_CLOSED_BEFORE_SH);
        }
    }
    client_session_close(cs);
    return EX_FAIL;
}

static int client_open_session(const char *prog, const char *sub, int quiet,
                               const mldsa_keypair_t *kp,
                               const uint8_t *hid, size_t hid_len,
                               const uint8_t *sid, size_t sid_len,
                               const uint8_t *server_pk,
                               const char *unix_path, uint16_t port,
                               const char *state, int proxy_v2, int force_ws,
                               client_session_t *cs)
{
    return client_open_session_ex(prog, sub, quiet, kp, hid, hid_len, sid, sid_len, server_pk,
                                  unix_path, port, state, proxy_v2, force_ws, 0u, cs);
}

/* Sends BYE so the daemon releases the slot now rather than at its idle
 * deadline, then closes. Best effort: nothing depends on it arriving. */
static void client_say_bye(client_session_t *cs)
{
    static uint8_t tx[FRAME_BUF_BYTES];
    size_t n = 0;
    if (cs->live && cc_bye(cs->cc, tx, sizeof tx, &n) == CC_OK) {
        (void)cs_send(cs, tx, n - FRAME_HEADER_BYTES);
    }
    client_session_close(cs);
}

/* Generates a keypair for `hid` in the core, then writes the sealed MLDSAEK1
 * envelope at `ek_path` and the MLDSAPK1 public half at `pub_path`, both
 * atomically and never over an existing file. No plaintext secret key is
 * ever written anywhere (spec Req 10): the core seals in memory, and
 * keyfile_write_sealed refuses anything that is not a well-formed envelope.
 * `pk_out`, when non-NULL, receives the public key. */
static int client_seal_new_identity(const char *prog, const char *sub, const char *ek_path,
                                    const char *pub_path, const uint8_t *hid, size_t hid_len,
                                    const char *pass, size_t pass_len, uint8_t *pk_out)
{
    static uint8_t ek[8192];
    static uint8_t pub[4096];
    uint8_t pk[MLDSA_PUBLIC_KEY_BYTES];
    size_t el = 0, pl = 0;
    cc_diag_t dg;
    const cc_status_t st = cc_seal_new_identity(hid, hid_len, pass, pass_len, KDF_OPS_OPERATOR, KDF_MEM_256MIB,
                                                ek, sizeof ek, &el, pub, sizeof pub, &pl, pk, &dg);
    if (st != CC_OK) {
        const int on_pub = (dg.stage != NULL && strcmp(dg.stage, "public-key") == 0);
        return failed(prog, sub, on_pub ? pub_path : ek_path, dg.detail != NULL ? dg.detail : cc_status_name(st));
    }
    const keyfile_status_t ks = keyfile_write_sealed(ek_path, ek, el);
    if (ks != KEYFILE_OK) {
        return failed(prog, sub, ek_path, keyfile_status_name(ks));
    }
    const demo_keys_status_t ps = demo_keys_write_public(pub_path, hid, hid_len, pk);
    if (ps != DEMO_KEYS_OK) {
        /* V4-282, F469: the key this run just sealed is nobody's yet -- no
         * daemon has seen it, and the run fails without naming it -- so it
         * is not left behind: an orphan .ek beside no .pub after keygen, a
         * staged .ek.next every later login probed after rotate. */
        (void)unlink(ek_path);
        return failed(prog, sub, pub_path, demo_keys_status_name(ps));
    }
    if (pk_out != NULL) {
        memcpy(pk_out, pk, MLDSA_PUBLIC_KEY_BYTES);
    }
    return EX_OK;
}

/* A passphrase from a FILE or from the TERMINAL (V4-13d) -- never argv or the
 * environment (spec 12). The terminal is /dev/tty, opened here, so neither the
 * prompt nor the passphrase goes near stdin or stdout: stdout carries the
 * handle or the login code a script may be capturing. `fresh` asks for a NEW
 * passphrase: typed twice and held to the policy (cli_prompt_new). */
static int get_pass(const char *prog, const char *sub, const char *path, int prompt,
                    const char *what, int fresh, uint8_t **out, size_t *out_len)
{
    if (!prompt) {
        const int r = read_pass(prog, sub, path, out, out_len);
        /* V4-282, F465: one trailing newline is stripped from a file; a
         * CRLF file kept the carriage return, which the prompt drops. A key
         * made from such a file then opened from that file only, never from
         * --passphrase-prompt with the same words. A NEW passphrase is refused
         * by name; an existing key's file is read as it always was, since a
         * key already sealed under it opens with nothing else. */
        if (r == EX_OK && fresh && *out_len > 0u && (*out)[*out_len - 1u] == '\r') {
            authd_secret_free(*out, *out_len);
            *out = NULL;
            *out_len = 0;
            fprintf(stderr, "%s %s: %s: passphrase-ends-in-cr (a CRLF line ending; --passphrase-prompt "
                            "would not give the same passphrase -- remove the carriage return)\n",
                    prog, sub, path);
            return EX_CONFIG;
        }
        if (r == EX_OK && fresh) {
            for (size_t i = 0; i < *out_len; i++) {
                if ((*out)[i] < 0x20u || (*out)[i] == 0x7Fu) {
                    authd_secret_free(*out, *out_len);
                    *out = NULL;
                    *out_len = 0;
                    fprintf(stderr, "%s %s: %s: passphrase-has-control-byte (control characters cannot be "
                                    "typed at --passphrase-prompt; remove them)\n", prog, sub, path);
                    return EX_CONFIG;
                }
            }
        }
        return r;
    }
    const int fd = open("/dev/tty", O_RDWR | O_NOCTTY | O_CLOEXEC);
    if (fd < 0) {
        fprintf(stderr, "%s %s: --passphrase-prompt: %s (use --passphrase-file)\n", prog, sub,
                cli_prompt_status_name(CLI_PROMPT_ERR_NOT_TTY));
        return EX_CONFIG;
    }
    char who[96];
    (void)snprintf(who, sizeof who, "%s %s", prog, sub);
    cli_prompt_status_t st;
    if (fresh) {
        st = cli_prompt_new(fd, who, out, out_len);
    } else {
        char line[160];
        (void)snprintf(line, sizeof line, "Passphrase for %s: ", what);
        st = cli_prompt_read(fd, line, out, out_len);
    }
    (void)close(fd);
    if (st != CLI_PROMPT_OK) {
        fprintf(stderr, "%s %s: --passphrase-prompt: %s\n", prog, sub, cli_prompt_status_name(st));
        return (st == CLI_PROMPT_ERR_NOT_TTY) ? EX_CONFIG : EX_FAIL;
    }
    return EX_OK;
}

/* F552 (V4-317): a flag given twice is a usage error, as it is in
 * authd_admin (F537). The last one used to win without a word: `rotate --key
 * A.ek --key B.ek` rotated B. Unlike authd_admin's, some of this tool's flags
 * take no value, so the arguments are walked: `valued` lists the flags whose
 * next argument is their value, which is skipped and never compared, so a
 * value spelled like a flag is still a value. Returns the repeated flag, or
 * NULL. */
static const char *client_repeated_flag(int argc, char **argv, const char *const *valued)
{
    for (int i = 2; i < argc; i++) {
        int takes = 0;
        for (size_t v = 0; valued[v] != NULL; v++) {
            if (strcmp(argv[i], valued[v]) == 0) { takes = 1; }
        }
        for (int j = 2; j < i; j++) {
            int j_takes = 0;
            for (size_t v = 0; valued[v] != NULL; v++) {
                if (strcmp(argv[j], valued[v]) == 0) { j_takes = 1; }
            }
            if (strcmp(argv[i], argv[j]) == 0) {
                return argv[i];
            }
            if (j_takes) { j++; }
        }
        if (takes) { i++; }
    }
    return NULL;
}

static int client_refuse_repeat(int argc, char **argv, const char *prog, const char *sub,
                                const char *const *valued)
{
    const char *twice = client_repeated_flag(argc, argv, valued);
    if (twice == NULL) {
        return EX_OK;
    }
    fprintf(stderr, "%s %s: %s is given more than once\n", prog, sub, twice);
    return EX_USAGE;
}

static int cmd_client_keygen(int argc, char **argv, const char *prog)
{
    const char *dir = NULL, *pass_path = NULL;
    int prompt = 0;
    {
        static const char *const valued[] = { "--dir", "--passphrase-file", NULL };
        if (client_refuse_repeat(argc, argv, prog, "keygen", valued) != EX_OK) { return EX_USAGE; }
    }
    for (int i = 2; i < argc; i++) {
        const int has = (i + 1 < argc);
        if (strcmp(argv[i], "--dir") == 0 && has)                  { dir = argv[++i]; }
        else if (strcmp(argv[i], "--passphrase-file") == 0 && has) { pass_path = argv[++i]; }
        else if (strcmp(argv[i], "--passphrase-prompt") == 0)      { prompt = 1; }
        else { return unexpected(prog, "keygen", argv[i]); }
    }
    if (dir == NULL || (pass_path == NULL) == (prompt == 0)) {
        return need(prog, "keygen", "--dir DIR (--passphrase-file PATH | --passphrase-prompt)");
    }

    /* Spec 3.1: the handle comes from the core, from 16 random bytes, made
     * HERE with the keypair -- no round trip is needed to learn an identity. */
    char handle[CC_HANDLE_BUF];
    cc_new_handle(handle);

    char ek[PATH_MAX], pub[PATH_MAX];
    char ek_name[64], pub_name[64];
    (void)snprintf(ek_name, sizeof ek_name, "%s.ek", handle);
    (void)snprintf(pub_name, sizeof pub_name, "%s.pub", handle);
    if (join(ek, sizeof ek, dir, ek_name) != 0 || join(pub, sizeof pub, dir, pub_name) != 0) {
        return need(prog, "keygen", "--dir DIR (--passphrase-file PATH | --passphrase-prompt)");
    }
    if (mkdir(dir, 0700) != 0 && errno != EEXIST) {
        return failed(prog, "keygen", dir, "cannot-create-directory");
    }
    uint8_t *pass = NULL;
    size_t pass_len = 0;
    int rc = get_pass(prog, "keygen", pass_path, prompt, NULL, 1, &pass, &pass_len);
    if (rc != EX_OK) {
        return rc;
    }
    /* ONE policy for every new passphrase (passphrase.h), whichever way it
     * arrived: the prompt has already applied it, a file has not. Only keygen
     * checks -- rotate re-seals under the SAME passphrase, and refusing there
     * would strand an existing identity that predates the policy. */
    {
        pp_report_t rep;
        const pp_verdict_t v = pp_check(pass, pass_len, &rep);
        if (v != PP_OK) {
            char why[160];
            (void)pp_explain(v, &rep, why, sizeof why);
            authd_secret_free(pass, pass_len);
            fprintf(stderr, "%s keygen: failed: passphrase-policy: %s\n", prog, why);
            return EX_FAIL;
        }
    }
    uint8_t pk[MLDSA_PUBLIC_KEY_BYTES];
    rc = client_seal_new_identity(prog, "keygen", ek, pub, (const uint8_t *)handle, strlen(handle),
                                  (const char *)pass, pass_len, pk);
    authd_secret_free(pass, pass_len);
    if (rc != EX_OK) {
        return rc;
    }
    uint8_t fp[crypto_hash_sha256_BYTES];
    char fp_hex[crypto_hash_sha256_BYTES * 2u + 1u];
    crypto_hash_sha256(fp, pk, sizeof pk);
    (void)sodium_bin2hex(fp_hex, sizeof fp_hex, fp, sizeof fp);
    printf("%s\n", handle);
    fprintf(stderr, "%s keygen: wrote %s (MLDSAEK1, mode 0600) and %s (fp=%s)\n", prog, ek, pub, fp_hex);
    fprintf(stderr, "%s keygen: give %s to an administrator, who runs:\n"
                    "  authd_admin enroll-operator --socket ADMIN.SOCK --user YOU "
                    "--handle %s --pub %s --expect-fp %s\n"
                    "The secret key never leaves this machine.\n", prog, pub_name, handle, pub_name, fp_hex);
    return EX_OK;
}

/* Shared option parsing for login and rotate: they take the same connection
 * and identity arguments, and differ only in what they do with the session. */
typedef struct {
    const uint8_t *hid; size_t hid_len;
    const uint8_t *sid; size_t sid_len;
    const char *key_path;
    const char *pass_path;
    int pass_prompt;              /* --passphrase-prompt instead of a file */
    const char *server_pub;
    const char *unix_path;
    uint16_t port;
    /* §7.1: the opaque value the site put in its pre-login session. It rides
     * the WebSocket URL, so it means nothing on the raw tunnel listener --
     * which is exactly why the daemon binds SHA-256("") there. */
    const char *state;
    /* Speak PROXY protocol v2 before the upgrade (spec §7.2), announcing
     * 127.0.0.1 as the client.
     *
     * A deployed daemon's proxy-facing socket has `proxy_protocol = v2` and
     * Caddy supplies the preamble; this flag exists so the end-to-end test can
     * drive that same configuration with the shipped binaries instead of only
     * a container. It is not a way to forge a client address: the listener's
     * uid allowlist (Req 11) is what decides who may state one at all. */
    int proxy_v2;
    /* Speak WebSocket over the TCP listener too.
     *
     * A browser reaches the daemon as WebSocket over TCP over TLS, through the
     * site's proxy -- and until this existed nothing in the tree could take
     * that shape: --unix implied WebSocket and --port implied raw frames, so
     * the one arrangement a real deployment uses could only be tested by
     * pretending the proxy was a Unix client. tests/caddy_proxy.sh puts a real
     * Caddy in front of the daemon and drives it with this. */
    int ws;
    /* V4-377 (F868): rotate only. The key being replaced is believed to be
     * in someone else's hands, so the daemon is asked to end what that key
     * obtained: its tokens, its unexchanged login codes and the user's
     * unused recovery codes (ROTATE flags bit 0; spec 10.2). No client set
     * the bit, and the runbook told an operator that a plain rotation was
     * the answer to a stolen copy. */
    int key_leaked;
} client_args_t;

static int parse_client_args(int argc, char **argv, const char *prog, const char *sub,
                             client_args_t *a)
{
    const char *handle = NULL, *server_id = NULL, *port_s = NULL;
    memset(a, 0, sizeof *a);
    {
        static const char *const valued[] = { "--handle", "--key", "--passphrase-file", "--server-id",
                                              "--server-pub", "--unix", "--state", "--port", NULL };
        if (client_refuse_repeat(argc, argv, prog, sub, valued) != EX_OK) { return EX_USAGE; }
    }
    for (int i = 2; i < argc; i++) {
        const int has = (i + 1 < argc);
        if (strcmp(argv[i], "--handle") == 0 && has)               { handle = argv[++i]; }
        else if (strcmp(argv[i], "--key") == 0 && has)             { a->key_path = argv[++i]; }
        else if (strcmp(argv[i], "--passphrase-file") == 0 && has) { a->pass_path = argv[++i]; }
        else if (strcmp(argv[i], "--passphrase-prompt") == 0)      { a->pass_prompt = 1; }
        else if (strcmp(argv[i], "--server-id") == 0 && has)       { server_id = argv[++i]; }
        else if (strcmp(argv[i], "--server-pub") == 0 && has)      { a->server_pub = argv[++i]; }
        else if (strcmp(argv[i], "--unix") == 0 && has)            { a->unix_path = argv[++i]; }
        else if (strcmp(argv[i], "--state") == 0 && has)           { a->state = argv[++i]; }
        else if (strcmp(argv[i], "--port") == 0 && has)            { port_s = argv[++i]; }
        else if (strcmp(argv[i], "--proxy-v2") == 0)               { a->proxy_v2 = 1; }
        else if (strcmp(argv[i], "--ws") == 0)                     { a->ws = 1; }
        else if (strcmp(argv[i], "--key-leaked") == 0 && strcmp(sub, "rotate") == 0) { a->key_leaked = 1; }
        else { return unexpected(prog, sub, argv[i]); }
    }
    uint64_t port = 0;
    if (handle == NULL || a->key_path == NULL || (a->pass_path == NULL) == (a->pass_prompt == 0) ||
        server_id == NULL ||
        a->server_pub == NULL || (a->unix_path == NULL) == (port_s == NULL) ||
        demo_parse_id(handle, &a->hid, &a->hid_len) != 0 ||
        demo_parse_id(server_id, &a->sid, &a->sid_len) != 0 ||
        (port_s != NULL && demo_parse_u64(port_s, 1u, 65535u, &port) != 0)) {
        return need(prog, sub,
                    "--handle H --key H.ek (--passphrase-file PATH | --passphrase-prompt) "
                    "--server-id ID --server-pub server.pub (--unix PATH | --port N) "
                    "[--state S] [--proxy-v2] [--ws]");
    }
    a->port = (uint16_t)port;
    /* F352: --state and --proxy-v2 are things a WebSocket connection carries,
     * and --port without --ws is the raw listener. Both were dropped there
     * without a word: `login --port N --state S` exited 0 with a code bound
     * to the EMPTY state, and the site's exchange for S then failed with
     * nothing pointing here. An option that cannot take effect is refused. */
    if (a->unix_path == NULL && !a->ws && (a->state != NULL || a->proxy_v2)) {
        fprintf(stderr, "%s %s: --state and --proxy-v2 need a WebSocket connection: "
                        "with --port, add --ws\n", prog, sub);
        return EX_USAGE;
    }
    /* The daemon's own rule for `state` (ws.c take_state, spec 7.1), asked
     * here so the refusal names it: over 64 bytes or with a space the answer
     * was only "WebSocket upgrade failed", and `a&b` was sent as it stood
     * and bound as `a`. */
    if (a->state != NULL) {
        const size_t sl = strlen(a->state);
        int ok = (sl >= 1u && sl <= WS_STATE_MAX);
        for (size_t i = 0; ok && i < sl; i++) {
            const unsigned char ch = (unsigned char)a->state[i];
            /* F550: and '%', '+' and '#', which the daemon has refused in
             * the URL since V4-287 (F478); this check had not followed. */
            if (ch < 0x21u || ch > 0x7eu || ch == '&' || ch == '%' || ch == '+' || ch == '#') { ok = 0; }
        }
        if (!ok) {
            fprintf(stderr, "%s %s: --state is 1 to %u printable ASCII characters, "
                            "with no space and none of '&', '%%', '+', '#'\n", prog, sub, (unsigned)WS_STATE_MAX);
            return EX_USAGE;
        }
    }
    return EX_OK;
}

/* Decides which key file is live, completing an interrupted rename if that is
 * what happened, and returns the opened keypair.
 *
 * The probe is a REAL handshake against the daemon, not a local check: whether
 * a key is current is a fact the server holds, and "decrypts" says nothing
 * about it. That makes this the slow path -- but it only runs at all when a
 * .ek.next exists, which is the aftermath of an interrupted rotation.
 *
 * Only .ek authenticating lets the caller discard .ek.next. See
 * client_key_plan for why the spec's own wording cannot be used. */
/* THIS DEVICE's public file, beside its own key: "<key minus .ek>.pub". */
static int client_pub_path(const char *key_path, char *out, size_t cap)
{
    const size_t kl = strlen(key_path);
    const int has_ek = (kl > 3u && strcmp(key_path + kl - 3u, ".ek") == 0);
    const int n = snprintf(out, cap, "%.*s.pub", (int)(has_ek ? kl - 3u : kl), key_path);
    return (n < 0 || (size_t)n >= cap) ? -1 : 0;
}

/* A recovery that promotes .ek.next republishes the .pub as well (F227).
 * rotate publishes it only after the ACK, so an interrupted rotation leaves
 * the .pub naming the OLD key, and the promotion used to leave it so: the
 * next administrator to enrol from it would install a key this device no
 * longer holds. Written beside the key and renamed, as rotate does, and
 * BEFORE the key is promoted (F466).
 *
 * Returns 0 when the .pub names `pk`, -1 when it could not be replaced. The
 * caller then does NOT promote (F583): promoted, .ek.next was gone, and with
 * it the only thing that makes a later run publish the .pub again. It used
 * to return nothing, and a full disk left the new key under a .pub naming
 * the old one for good -- F401's state, by a failure instead of a crash. */
static int client_republish_pub(const char *prog, const char *sub, const client_args_t *a,
                                const char *next_path, const uint8_t *pk)
{
    char pub_path[PATH_MAX], pub_tmp[PATH_MAX];
    const int pn = snprintf(pub_tmp, sizeof pub_tmp, "%s.newpub.%ld", next_path, (long)getpid());
    if (client_pub_path(a->key_path, pub_path, sizeof pub_path) != 0 ||
        pn < 0 || (size_t)pn >= sizeof pub_tmp) {
        fprintf(stderr, "%s %s: the device's .pub could not be updated (path-too-long); "
                        "it still names the OLD key\n", prog, sub);
        return -1;
    }
    (void)unlink(pub_tmp);
    if (demo_keys_write_public(pub_tmp, a->hid, a->hid_len, pk) != DEMO_KEYS_OK ||
        rename(pub_tmp, pub_path) != 0) {
        (void)unlink(pub_tmp);
        fprintf(stderr, "%s %s: %s could not be updated; it still names the OLD key\n", prog, sub, pub_path);
        return -1;
    }
    (void)keyfile_fsync_parent_dir(pub_path);
    return 0;
}

/* V4-217, F293: one run at a time beside a key. The lock is an flock on the
 * key's DIRECTORY -- the key file itself is replaced by a rename, and a lock
 * file would be one more thing left beside a secret. It is held by a rotation
 * from before it reads the key until it exits, and by any run that finds a
 * .ek.next, while it decides what that file is. A second run waits, and says
 * that it is waiting; the kernel drops the lock when its holder dies. Returns
 * the descriptor to close, or -1. */
static int client_key_lock(const char *prog, const char *sub, const char *key_path)
{
    char dir[PATH_MAX];
    const char *slash = strrchr(key_path, '/');
    const size_t dl = (slash == NULL) ? 0u : (size_t)(slash - key_path);
    if (dl >= sizeof dir) {
        errno = ENAMETOOLONG;
        return -1;
    }
    if (slash == NULL) {
        memcpy(dir, ".", 2u);
    } else if (dl == 0u) {
        memcpy(dir, "/", 2u);
    } else {
        memcpy(dir, key_path, dl);
        dir[dl] = '\0';
    }
    const int fd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) {
        return -1;
    }
    if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
        if (errno != EWOULDBLOCK) {
            const int e = errno;       /* the caller reads it (F551) */
            (void)close(fd);
            errno = e;
            return -1;
        }
        fprintf(stderr, "%s %s: another run is using the keys in %s; waiting for it to finish\n",
                prog, sub, dir);
        int r;
        do {
            r = flock(fd, LOCK_EX);
        } while (r != 0 && errno == EINTR);
        if (r != 0) {
            const int e = errno;
            (void)close(fd);
            errno = e;
            return -1;
        }
        /* The wait is over, and is said to be (V4-327): the line above
         * leaves a person watching with no sign that anything followed. */
        fprintf(stderr, "%s %s: the other run has finished; going on\n", prog, sub);
    }
    return fd;
}

/* *stale_next is set only when the daemon was ASKED and .ek authenticated
 * with a .ek.next present: the one proof that lets the caller delete it. */
/* V4-371 (F823): put the key the daemon accepted at `key_path`. By renaming
 * .ek.next over it, when that file still holds the bytes this run opened
 * (F817); and when it does not, by writing those bytes over `key_path`. At
 * that point the daemon has taken the key, the file at `key_path` holds a
 * dead one, and V4-370 stopped there: the stranger's file was no longer
 * made the live key, but the live key was freed with the process and the
 * device was locked out all the same. What replaced .ek.next is not this
 * run's to judge or remove. V4-372 (F833): nor to leave under that name,
 * where a later rotate offers it to the daemon if it opens as a key for
 * this device; it is moved aside, and a copy of the accepted key that has
 * only stopped being private is removed. KEYFILE_OK when `key_path` holds
 * the accepted key either way. */
static keyfile_status_t client_promote_opened(const char *prog, const char *sub, const char *next_path,
                                              const char *key_path,
                                              const uint8_t digest[KEYFILE_DIGEST_BYTES],
                                              const uint8_t *sealed, size_t sealed_len)
{
    const keyfile_status_t ps = keyfile_promote_expect(next_path, key_path, digest);
    if (ps == KEYFILE_OK) {
        return ps;
    }
    /* V4-373 (F838): on ANY refusal, not only "changed". The caller is here
     * because the daemon accepted the key in `sealed`, so writing it to
     * `key_path` is right whatever became of .ek.next. V4-372 wrote it only
     * for a file seen to have changed, and one that could not be opened
     * (a replacement of mode 000) left the accepted key nowhere. */
    if (sealed == NULL || keyfile_replace_sealed(key_path, sealed, sealed_len) != KEYFILE_OK) {
        return ps;
    }
    int exposed = 0;
    const keyfile_status_t is = keyfile_staged_is(next_path, digest, &exposed);
    if (is == KEYFILE_OK) {
        /* The same bytes: what changed is who can read them (F832), or
         * nothing that this run can see. */
        const int gone = unlink(next_path) == 0;
        fprintf(stderr, "%s %s: %s %s. The key the daemon accepted, which it holds, was written to %s%s\n",
                prog, sub, next_path,
                exposed ? "stopped being this user's alone while the daemon was asked"
                        : "could not be renamed, though it holds the key the daemon accepted",
                key_path,
                gone ? ", and that copy is removed" : "; that copy could not be removed: remove it by hand");
        return KEYFILE_OK;
    }
    char aside[PATH_MAX];
    const keyfile_status_t ds = keyfile_displace(next_path, aside, sizeof aside);
    if (is == KEYFILE_ERR_CHANGED) {
        fprintf(stderr, "%s %s: %s changed while the daemon was asked: it no longer holds the key the daemon "
                        "accepted. The accepted key, which this run had opened, was written to %s. ",
                prog, sub, next_path, key_path);
    } else {
        /* F838: not read, so nothing is said of what it holds. */
        fprintf(stderr, "%s %s: %s could not be read back (%s) after the daemon was asked, so what it holds "
                        "now is not known. The accepted key, which this run had opened, was written to %s. ",
                prog, sub, next_path, keyfile_status_name(is), key_path);
    }
    if (ds == KEYFILE_OK && aside[0] != '\0') {
        fprintf(stderr, "What was at %s is now %s\n", next_path, aside);
    } else if (ds == KEYFILE_OK) {
        fprintf(stderr, "Nothing is at %s now\n", next_path);
    } else {
        fprintf(stderr, "What is at %s could not be moved aside: move it away, or a later rotate will offer "
                        "it to the daemon if it opens as a key for this device, and stop at it if not\n",
                next_path);
    }
    return KEYFILE_OK;
}

/* V4-372 (F830): on an exit that KEEPS .ek.next for the next run, make sure
 * it is the key this run staged and sent. Only the promote compared it; the
 * exits that never reach the promote said "is KEPT" of whatever had the
 * name, and a file swapped in while the daemon was asked left the device
 * locked out as before V4-370: the daemon may hold the staged key, and no
 * file did. What has the name is moved aside and the staged key written
 * back; nothing is said when the file is as it was. 1 when the name then
 * holds the staged key, 0 when it does not or that is not known. */
static int client_restage_opened(const char *prog, const char *sub, const char *next_path,
                                  const char *key_path,
                                  const uint8_t digest[KEYFILE_DIGEST_BYTES],
                                  const uint8_t *sealed, size_t sealed_len)
{
    int exposed = 0;
    const keyfile_status_t is = keyfile_staged_is(next_path, digest, &exposed);
    if (is == KEYFILE_OK && !exposed) {
        return 1;
    }
    if (is == KEYFILE_OK) {
        const int ok = sealed != NULL && keyfile_replace_sealed(next_path, sealed, sealed_len) == KEYFILE_OK;
        fprintf(stderr, "%s %s: %s holds the staged key but had stopped being this user's alone; %s\n",
                prog, sub, next_path,
                ok ? "it is written again, owner-only" : "it could not be written again: correct its owner and mode");
        return ok ? 1 : 2;
    }
    /* V4-373 (F839, F843): changed, or not readable -- either way the
     * staged key is written, to a file of its own first, and what has the
     * name is moved aside only once that is done. V4-372 left a file it
     * could not read where it was ("not known"), and one of mode 000 put
     * there kept the name while the staged key went with the process. */
    char aside[PATH_MAX];
    aside[0] = '\0';
    const keyfile_status_t rs = sealed == NULL ? KEYFILE_ERR_ARG
                                               : keyfile_restage_sealed(next_path, sealed, sealed_len, aside,
                                                                        sizeof aside);
    if (rs == KEYFILE_OK && aside[0] == '\0') {
        fprintf(stderr, "%s %s: %s was gone: the staged key is written back\n", prog, sub, next_path);
    } else if (rs == KEYFILE_OK && is == KEYFILE_ERR_CHANGED) {
        fprintf(stderr, "%s %s: %s was no longer the key this run staged: what was there is now %s, and "
                        "the staged key is written back\n", prog, sub, next_path, aside);
    } else if (rs == KEYFILE_OK) {
        fprintf(stderr, "%s %s: %s could not be read back (%s): what was there is now %s, and the staged "
                        "key is written back\n", prog, sub, next_path, keyfile_status_name(is), aside);
    } else if (is == KEYFILE_ERR_CHANGED) {
        fprintf(stderr, "%s %s: %s is NOT the key this run staged, and that key could not be put back (%s). "
                        "If the daemon took it, no file holds it: when a login with %s stops working, an "
                        "administrator must re-enrol this device\n",
                prog, sub, next_path, keyfile_status_name(rs), key_path);
    } else {
        fprintf(stderr, "%s %s: %s could not be read back (%s), and the staged key could not be written "
                        "again (%s): whether the file still holds that key is NOT known. If the daemon "
                        "took the key and the file does not hold it, an administrator must re-enrol this "
                        "device\n",
                prog, sub, next_path, keyfile_status_name(is), keyfile_status_name(rs));
    }
    return rs == KEYFILE_OK;
}

static int client_resolve_key_locked(const char *prog, const char *sub, const client_args_t *a,
                              const char *pass, size_t pass_len, const uint8_t *server_pk,
                              const char *next_path, int next_seen, mldsa_keypair_t *kp_out,
                              int *stale_next)
{
    /* V4-282, F468: only a .ek.next the caller saw -- and so holds the
     * directory's lock for -- is decided about. One that appeared after the
     * caller looked is a rotation in progress, and this run, unlocked, uses
     * .ek and leaves it alone. */
    const int next_present = next_seen && path_exists(next_path);
    g_resolve_kept_next = 0;
    g_resolve_completed = 0;

    /* The ordinary case: no interrupted rotation, so open .ek and go. */
    if (!next_present) {
        errno = 0;
        const keyfile_status_t ks = keyfile_open(a->key_path, a->hid, a->hid_len,
                                                 pass, pass_len, kp_out, NULL);
        const int ks_err = errno;
        if (ks != KEYFILE_OK) {
            /* F451: a --key that cannot be used is a file the operator named,
             * 3, as --passphrase-file already was and as authd_admin's --key
             * is (spec 13, errata 51 and 82). Only an internal failure is 1. */
            const char *fault = cli_fault_for_keyfile(ks, ks_err);
            if (fault != NULL) {
                fprintf(stderr, "%s %s: failed: %s: %s [fault=%s]\n", prog, sub,
                        a->key_path, keyfile_status_name(ks), fault);
            } else {
                (void)failed(prog, sub, a->key_path, keyfile_status_name(ks));
            }
            return client_key_exit(ks);
        }
        return EX_OK;
    }

    fprintf(stderr, "%s %s: %s exists -- a rotation was interrupted; asking the daemon "
                    "which key is live\n", prog, sub, next_path);

    int ek_ok = 0, next_ok = 0;
    mldsa_keypair_t ek_kp, next_kp;
    memset(&ek_kp, 0, sizeof ek_kp);
    memset(&next_kp, 0, sizeof next_kp);
    client_session_t probe;

    /* F225: WHY each file did not authenticate is kept. "The daemon refused
     * this key" is the only reason that makes an identity dead; a file that
     * would not open, or a daemon that was never asked, is something else. */
    keyfile_status_t ks_ek = KEYFILE_OK, ks_next = KEYFILE_OK;
    uint8_t next_digest[KEYFILE_DIGEST_BYTES];   /* F817: what was opened is what is promoted */
    memset(next_digest, 0, sizeof next_digest);
    uint8_t *next_sealed = NULL;                 /* F823: and is kept, to be written if the file changes */
    size_t next_sealed_len = 0;
    int unasked = 0;             /* a probe failed before the daemon saw the key */
    char unasked_why[sizeof g_open_why];
    unasked_why[0] = '\0';

    ks_ek = keyfile_open(a->key_path, a->hid, a->hid_len, pass, pass_len, &ek_kp, NULL);
    if (ks_ek == KEYFILE_OK) {
        if (client_open_session(prog, sub, 1, &ek_kp, a->hid, a->hid_len, a->sid, a->sid_len,
                                server_pk, a->unix_path, a->port, a->state, a->proxy_v2, a->ws, &probe) == EX_OK) {
            ek_ok = 1;
            client_say_bye(&probe);
        } else if (!g_open_judged) {
            unasked = 1;
            memcpy(unasked_why, g_open_why, sizeof unasked_why);
        }
    }
    if (!ek_ok) {
        ks_next = keyfile_open_kept(next_path, a->hid, a->hid_len, pass, pass_len, &next_kp, NULL, next_digest,
                                    &next_sealed, &next_sealed_len);
    }
    /* F705 (V4-347): not when the first probe never reached the point of
     * showing the daemon a key. A daemon that could not be reached was
     * waited for twice, forty seconds for one that twenty had shown to be
     * away, to arrive at the same "cannot ask the daemon". */
    if (!ek_ok && ks_next == KEYFILE_OK && !unasked) {
        if (client_open_session(prog, sub, 1, &next_kp, a->hid, a->hid_len, a->sid, a->sid_len,
                                server_pk, a->unix_path, a->port, a->state, a->proxy_v2, a->ws, &probe) == EX_OK) {
            next_ok = 1;
            client_say_bye(&probe);
        } else if (!g_open_judged) {
            unasked = 1;
            memcpy(unasked_why, g_open_why, sizeof unasked_why);
        }
    }

    const key_plan_t plan = client_key_plan(ek_ok, next_present, next_ok);
    int rc = EX_FAIL;
    switch (plan) {
    case KEY_PLAN_USE_EK:
        /* .ek is live, so the server has not committed .ek.next. Not "never
         * will" (F787): a ROTATE that left an earlier run and is still on its
         * way can commit it after this look. So nobody discards it on this:
         * login deletes nothing, and rotate offers the same key again. */
        fprintf(stderr, "%s %s: %s is still the live key; %s has not been committed\n",
                prog, sub, a->key_path, next_path);
        memcpy(kp_out, &ek_kp, sizeof ek_kp);
        memset(&ek_kp, 0, sizeof ek_kp);
        *stale_next = 1;
        rc = EX_OK;
        break;
    case KEY_PLAN_PROMOTE_NEXT:
        /* The server committed and the rename was interrupted. Finish it --
         * the .pub first and the key second, the order erratum 119 gave
         * rotate (V4-282, F466): stopped between the two, .ek.next is still
         * there and the next run promotes it again. In the other order a
         * run stopped between them left the new .ek under a .pub naming the
         * old key, with no .ek.next to say so. next_ok is the proof, as the
         * ACK is for rotate. */
        if (client_republish_pub(prog, sub, a, next_path, next_kp.public_key) != 0) {
            /* F583: the .pub still names the old key, so the rename is not
             * made: .ek.next stays, and the next run comes back here and
             * tries both again. This login goes ahead with the live key. */
            const int held = client_restage_opened(prog, sub, next_path, a->key_path, next_digest, next_sealed,
                                                   next_sealed_len);   /* F830 */
            if (held == 1) {
                fprintf(stderr, "%s %s: the interrupted rotation is NOT completed: %s is kept, and the next "
                                "run will try again. It holds the live key\n", prog, sub, next_path);
            } else if (held == 2) {
                fprintf(stderr, "%s %s: the interrupted rotation is NOT completed: %s holds the live key, "
                                "but its owner or mode is unsafe -- fix it before the next run\n",
                        prog, sub, next_path);
            } else {
                /* V4-374 (F848): "It holds the live key" was said here of a
                 * file the line before had said was not known to. */
                fprintf(stderr, "%s %s: the interrupted rotation is NOT completed, and %s is NOT known to hold "
                                "the live key (see above). The key this run opened is the live one; no file "
                                "is known to hold it\n", prog, sub, next_path);
            }
            g_resolve_kept_next = (held == 1) ? 1 : 2;   /* V4-375 (F853): rotate says which */
            memcpy(kp_out, &next_kp, sizeof next_kp);
            memset(&next_kp, 0, sizeof next_kp);
            rc = EX_OK;
            break;
        }
        {
            const keyfile_status_t ps = client_promote_opened(prog, sub, next_path, a->key_path, next_digest,
                                                              next_sealed, next_sealed_len);
            if (ps == KEYFILE_ERR_CHANGED) {
                /* F817: replaced while the daemon was asked. The key the
                 * daemon took is the one that was there; this is not it.
                 * F823: and the accepted one could not be written either.
                 * V4-373 (F838): so it is put back at .ek.next, if it can be. */
                const int held = client_restage_opened(prog, sub, next_path, a->key_path, next_digest,
                                                       next_sealed, next_sealed_len);
                (void)failed(prog, sub, next_path, keyfile_status_name(ps));
                if (held == 1) {
                    /* V4-374 (F847): after a restage that worked, the line
                     * below said "it is not the key the daemon accepted" of
                     * the only file that held it. */
                    fprintf(stderr, "%s %s: %s changed while the daemon was asked about it, and the key the "
                                    "daemon accepted could not be written to %s. %s is KEPT and holds that "
                                    "key again -- do not remove it: the next run completes the rotation. "
                                    "The .pub already names the accepted key\n",
                            prog, sub, next_path, a->key_path, next_path);
                    break;
                }
                if (held == 2) {
                    fprintf(stderr, "%s %s: %s changed while the daemon was asked about it, and the key the "
                                    "daemon accepted could not be written to %s. %s holds that key, but its "
                                    "owner or mode is unsafe -- fix it before the next run. The .pub already "
                                    "names the accepted key\n",
                            prog, sub, next_path, a->key_path, next_path);
                    break;
                }
                fprintf(stderr, "%s %s: %s changed while the daemon was asked about it: it is not the key "
                                "the daemon accepted, and that key could not be written to %s. No key file "
                                "was renamed; the .pub already names the accepted key\n",
                        prog, sub, next_path, a->key_path);
                break;
            }
            if (ps != KEYFILE_OK) {
                const int held = client_restage_opened(prog, sub, next_path, a->key_path, next_digest,
                                                       next_sealed, next_sealed_len);   /* F830 */
                (void)failed(prog, sub, a->key_path, "cannot-complete-rename");
                if (held != 1) {   /* V4-374 (F848) */
                    fprintf(stderr, "%s %s: %s %s\n",
                            prog, sub, next_path,
                            held == 2 ? "holds the key the daemon accepted, but its owner or mode is unsafe -- fix it before the next run"
                                      : "is NOT known to hold the key the daemon accepted (see above)");
                }
                break;
            }
        }
        fprintf(stderr, "%s %s: completed the interrupted rotation; %s now holds the live key\n",
                prog, sub, a->key_path);
        {
            errno = 0;
            const int mark = leak_mark_read(next_path, next_digest);
            if (mark == 1) {
                fprintf(stderr, "%s %s: that rotation was run with --key-leaked: the daemon was asked to end "
                                "this device's tokens and its unexchanged login codes, and this user's unused "
                                "recovery codes and enrollment tickets (a daemon older than V4-384 ends fewer "
                                "of these). Mint new recovery codes\n", prog, sub);
                leak_mark_clear(prog, next_path);
            } else if (mark == 2) {
                fprintf(stderr, "%s %s: --key-leaked was asked for only when that rotation's key was offered "
                                "a second time, and the daemon may have taken the first offer, made without "
                                "it: tokens and recovery codes from the old key may still be valid. To be "
                                "sure, rotate again with --key-leaked\n", prog, sub);
                leak_mark_clear(prog, next_path);
            } else if (mark < 0) {
                fprintf(stderr, "%s %s: %s.leaked could not be verified (%s); it is NOT known whether that "
                                "rotation ran with --key-leaked, and the file was left in place. If the old "
                                "key may have leaked, rotate again with --key-leaked\n",
                        prog, sub, next_path, strerror(errno));
            } else {
                fprintf(stderr, "%s %s: nothing records that rotation as one run with --key-leaked (a version "
                                "of this program older than V4-384 records nothing): if it was, it ended this "
                                "device's tokens and this user's unused recovery codes, so mint new ones; if "
                                "it was not, they are still valid\n", prog, sub);
                leak_mark_clear(prog, next_path);
            }
        }
        g_resolve_completed = 1;
        memcpy(kp_out, &next_kp, sizeof next_kp);
        memset(&next_kp, 0, sizeof next_kp);
        rc = EX_OK;
        break;
    case KEY_PLAN_REFUSE:
    default:
        /* Neither worked. Deleting either one now would be guessing with the
         * only copies of the identity, so nothing is touched -- and the
         * report says which of three different things happened (F225). */
        if (ks_ek != KEYFILE_OK) {
            fprintf(stderr, "%s %s: %s: %s\n", prog, sub, a->key_path, keyfile_status_name(ks_ek));
        }
        if (ks_next != KEYFILE_OK) {
            fprintf(stderr, "%s %s: %s: %s\n", prog, sub, next_path, keyfile_status_name(ks_next));
        }
        if (ks_ek != KEYFILE_OK && ks_next != KEYFILE_OK) {
            fprintf(stderr, "%s %s: neither key file could be opened, so the daemon was not asked. "
                            "NOTHING has been deleted.\n", prog, sub);
            /* F543: 1 means the daemon was asked (erratum 141). It was not:
             * these are files that could not be used, 3, unless opening
             * one failed inside this program. */
            rc = (client_key_exit(ks_ek) == EX_FAIL || client_key_exit(ks_next) == EX_FAIL) ? EX_FAIL : EX_CONFIG;
        } else if (unasked) {
            fprintf(stderr, "%s %s: cannot ask the daemon which key is live: %s. "
                            "NOTHING has been deleted; run this again when the daemon answers.\n",
                    prog, sub, unasked_why);
        } else if (ks_ek != KEYFILE_OK || ks_next != KEYFILE_OK) {
            fprintf(stderr, "%s %s: %s does not authenticate and %s could not be opened. "
                            "NOTHING has been deleted; if that file cannot be recovered, "
                            "an administrator must re-enrol this device.\n",
                    prog, sub, (ks_ek == KEYFILE_OK) ? a->key_path : next_path,
                    (ks_ek == KEYFILE_OK) ? next_path : a->key_path);
        } else {
            /* F706 (V4-347): the daemon refuses a key by closing the
             * connection, and so does a daemon that is stopping or a proxy
             * that resets. From here the two cannot be told apart, so the
             * advice begins with the cheap one. */
            fprintf(stderr, "%s %s: neither %s nor %s authenticates: the connection was closed after each "
                            "key was offered, which is how the daemon refuses one, and also what a daemon "
                            "being restarted does. NOTHING has been deleted; run this again, and if it says "
                            "the same, an administrator must re-enrol this device.\n",
                    prog, sub, a->key_path, next_path);
        }
        break;
    }
    mldsa_keypair_free(&ek_kp);
    mldsa_keypair_free(&next_kp);
    free(next_sealed);
    return rc;
}

/* have_lock: the caller (rotate) already holds the directory's lock. A login
 * takes it only when there is a .ek.next to decide about -- the ordinary
 * login writes nothing and waits for nobody. */
static int client_resolve_key(const char *prog, const char *sub, const client_args_t *a,
                              const char *pass, size_t pass_len, const uint8_t *server_pk,
                              int have_lock, char *next_path, size_t next_cap,
                              mldsa_keypair_t *kp_out, int *stale_next)
{
    memset(kp_out, 0, sizeof *kp_out);
    *stale_next = 0;
    /* F293: a name that did not fit used to be used as it came out. At
     * PATH_MAX - 1 bytes it came out equal to the key's own path, and the
     * "leftover .ek.next" rotate then deleted was the live key. */
    const int nn = snprintf(next_path, next_cap, "%s.next", a->key_path);
    if (nn < 0 || (size_t)nn + sizeof(".leaked") - 1u >= next_cap) {
        (void)failed(prog, sub, a->key_path, "path-too-long");
        return EX_CONFIG;   /* F558: a --key whose names do not fit is a path that cannot be used */
    }
    int lock_fd = -1;
    const int next_seen = have_lock || path_exists(next_path);
    if (!have_lock && next_seen) {
        lock_fd = client_key_lock(prog, sub, a->key_path);
        if (lock_fd < 0) {
            /* F543: the directory of a --key that cannot be locked is a
             * path the operator named, 3 (spec 13, erratum 141). F551:
             * unless what stopped the lock is not the path. */
            const int lock_err = errno;
            (void)failed(prog, sub, a->key_path, "cannot-lock-key-directory");
            return client_lock_exit(lock_err);
        }
    }
    const int rc = client_resolve_key_locked(prog, sub, a, pass, pass_len, server_pk,
                                             next_path, next_seen, kp_out, stale_next);
    if (lock_fd >= 0) {
        (void)close(lock_fd);
    }
    return rc;
}

static int cmd_client_login(int argc, char **argv, const char *prog)
{
    client_args_t a;
    int rc = parse_client_args(argc, argv, prog, "login", &a);
    if (rc != EX_OK) { return rc; }

    /* The pinned server key, loaded BEFORE anything is sent. Spec 4: a client
     * MUST reject a ServerHello that is not signed by the pinned key -- that
     * is what makes this deployment phishing-resistant, the same property
     * WebAuthn gets from origin binding. A login without a pin would
     * authenticate this device to whatever answered the socket. */
    static uint8_t server_pk[MLDSA_PUBLIC_KEY_BYTES];
    const demo_keys_status_t ps = demo_keys_load_public(a.server_pub, a.sid, a.sid_len, server_pk);
    if (ps != DEMO_KEYS_OK) {
        (void)failed(prog, "login", a.server_pub, demo_keys_status_name(ps));
        return client_pub_exit(ps);   /* F551 */
    }
    uint8_t *pass = NULL;
    size_t pass_len = 0;
    rc = get_pass(prog, "login", a.pass_path, a.pass_prompt, a.key_path, 0, &pass, &pass_len);
    if (rc != EX_OK) { return rc; }

    /* Every invocation of this tool is a "startup", so the interrupted-rename
     * recovery runs here too -- and in practice this is the command that
     * discovers one, not rotate. */
    char next_path[PATH_MAX];
    mldsa_keypair_t kp;
    int stale_next = 0;          /* login deletes nothing */
    rc = client_resolve_key(prog, "login", &a, (const char *)pass, pass_len, server_pk,
                            0, next_path, sizeof next_path, &kp, &stale_next);
    authd_secret_free(pass, pass_len);
    if (rc != EX_OK) { return rc; }

    client_session_t cs;
    rc = client_open_session(prog, "login", 0, &kp, a.hid, a.hid_len, a.sid, a.sid_len,
                             server_pk, a.unix_path, a.port, a.state, a.proxy_v2, a.ws, &cs);
    mldsa_keypair_free(&kp);
    if (rc != EX_OK) { return rc; }

    /* Base64url, spec 13: this is pasted into the site's form by a human, and
     * 43 unpadded URL-safe characters survive that trip where hex would be 64
     * and standard base64 would carry '+', '/' and '='. */
    char b64[sodium_base64_ENCODED_LEN(AUTHMSG_CODE_BYTES,
                                       sodium_base64_VARIANT_URLSAFE_NO_PADDING)];
    (void)sodium_bin2base64(b64, sizeof b64, cs.code.code, sizeof cs.code.code,
                            sodium_base64_VARIANT_URLSAFE_NO_PADDING);
    /* V4-194, F272: the code is the whole result, it is single-use, and the
     * daemon has issued it. A write that failed (stdout closed, a full disk,
     * a reader that went away) used to be followed by exit 0. */
    const int wrote = printf("%s\n", b64) > 0 && fflush(stdout) == 0;
    sodium_memzero(b64, sizeof b64);
    if (!wrote) {
        client_say_bye(&cs);
        fprintf(stderr, "%s login: the login succeeded but the login code could not be written to "
                        "standard output; it is lost -- log in again\n", prog);
        return EX_FAIL;
    }
    if ((cs.code.flags & AUTHMSG_FLAG_ROTATION_DUE) != 0u) {
        fprintf(stderr, "%s login: this key is due for rotation -- run `%s rotate`\n", prog, prog);
    }
    fprintf(stderr, "%s login: code valid for %llu more seconds; single use\n", prog,
            (unsigned long long)cc_seconds_left(cs.code.code_expires, (int64_t)time(NULL)));
    client_say_bye(&cs);
    return EX_OK;
}

static int client_rotate_run(int argc, char **argv, const char *prog, int *lock_fd);

/* F645 (V4-338): a staged key that was never sent is removed, and when it
 * cannot be, that is SAID. Three of the four places that remove one did so
 * without looking (F573 fixed the fourth): the file stayed, and every later
 * login reported an interrupted rotation and tried both keys, with nothing
 * to say why. A file that is already gone is not a failure. */
static void rotate_say_kept(const char *prog, const char *next_path)
{
    if (errno == ENOENT) {
        return;
    }
    fprintf(stderr, "%s rotate: %s could not be removed: it is KEPT, though the daemon never had it. "
                    "Remove it by hand\n", prog, next_path);
}

/* V4-374 (F849): the staged key of a rotate that never sent it is removed --
 * if it is still what has the name. The three exits that do this unlinked
 * by name, and a file put there while the daemon was asked was deleted
 * without a word, where every other exit moves such a file aside: what has
 * the name and is not this run's is not this run's to delete (keyfile.h).
 * 1: the staged key was there and is removed. 0: it is there and unlink
 * failed (errno is unlink's; the caller says so). 2: what is there was not
 * it, and that has been said. 3 (V4-375, F856): nothing is there. */
static int rotate_drop_unsent(const char *prog, const char *next_path,
                              const uint8_t digest[KEYFILE_DIGEST_BYTES])
{
    struct stat st;
    if (lstat(next_path, &st) != 0 && errno == ENOENT) {
        return 3;
    }
    int exposed = 0;
    const keyfile_status_t is = keyfile_staged_is(next_path, digest, &exposed);
    if (is == KEYFILE_OK) {
        return unlink(next_path) == 0 ? 1 : (errno == ENOENT ? 3 : 0);
    }
    char aside[PATH_MAX];
    const keyfile_status_t ds = keyfile_displace(next_path, aside, sizeof aside);
    if (ds == KEYFILE_OK && aside[0] == '\0') {
        return 3;
    }
    if (ds == KEYFILE_OK) {
        fprintf(stderr, "%s rotate: %s %s: it is not removed, and is now %s. The key this run staged was "
                        "never sent\n", prog, next_path,
                is == KEYFILE_ERR_CHANGED ? "is no longer the key this run staged"
                                          : "could not be read back, so it is not known to be the key this run staged",
                aside);
    } else {
        fprintf(stderr, "%s rotate: %s is not known to be the key this run staged, and could not be moved "
                        "aside (%s): move it away by hand. The key this run staged was never sent\n",
                prog, next_path, keyfile_status_name(ds));
    }
    return 2;
}

/* V4-374 (F848): what an exit that keeps .ek.next says of it. The restage's
 * answer was thrown away, and "is KEPT" followed "could not be put back". */
static const char *kept_so(int held)
{
    if (held == 1) {
        return "is KEPT so the next run can resolve it";
    }
    if (held == 2) {
        return "holds the staged key, but its owner or mode is unsafe -- fix it before the next run";
    }
    return "is NOT known to hold the staged key (see above)";
}

/* The lock taken inside is dropped on every way out, by the one caller. */
static int cmd_client_rotate(int argc, char **argv, const char *prog)
{
    int lock_fd = -1;
    const int rc = client_rotate_run(argc, argv, prog, &lock_fd);
    if (lock_fd >= 0) {
        (void)close(lock_fd);
    }
    return rc;
}

static int client_rotate_run(int argc, char **argv, const char *prog, int *lock_fd)
{
    client_args_t a;
    int rc = parse_client_args(argc, argv, prog, "rotate", &a);
    if (rc != EX_OK) { return rc; }

    static uint8_t server_pk[MLDSA_PUBLIC_KEY_BYTES];
    const demo_keys_status_t ps = demo_keys_load_public(a.server_pub, a.sid, a.sid_len, server_pk);
    if (ps != DEMO_KEYS_OK) {
        (void)failed(prog, "rotate", a.server_pub, demo_keys_status_name(ps));
        return client_pub_exit(ps);   /* F551 */
    }
    uint8_t *pass = NULL;
    size_t pass_len = 0;
    rc = get_pass(prog, "rotate", a.pass_path, a.pass_prompt, a.key_path, 0, &pass, &pass_len);
    if (rc != EX_OK) { return rc; }

    /* F293: from here to the exit this run is the only one beside this key. */
    *lock_fd = client_key_lock(prog, "rotate", a.key_path);
    if (*lock_fd < 0) {
        const int lock_err = errno;   /* F559: read before anything else can set it */
        authd_secret_free(pass, pass_len);
        (void)failed(prog, "rotate", a.key_path, "cannot-lock-key-directory");   /* F543 */
        return client_lock_exit(lock_err);
    }

    char next_path[PATH_MAX];
    mldsa_keypair_t old_kp;
    int stale_next = 0;
    rc = client_resolve_key(prog, "rotate", &a, (const char *)pass, pass_len, server_pk,
                            1, next_path, sizeof next_path, &old_kp, &stale_next);
    if (rc != EX_OK) {
        authd_secret_free(pass, pass_len);
        return rc;
    }
    /* F591: .ek.next holds the live key and could not be promoted (F583).
     * A rotation needs that name for the key it makes. It used to go on,
     * seal a new key, and fail at the name with `already-exists` -- on the
     * one file that must not be removed -- having said "Logging in". It
     * stops here and says what is in the way. */
    if (g_resolve_kept_next) {
        authd_secret_free(pass, pass_len);
        mldsa_keypair_free(&old_kp);
        if (g_resolve_kept_next == 2) {
            /* V4-375 (F853): the line below followed "is NOT known to hold
             * the live key" with "holds the LIVE key ... Do NOT remove it". */
            fprintf(stderr, "%s rotate: not rotating: the earlier rotation could not be completed, because "
                            "the device's .pub could not be updated, and %s is NOT known to hold the live "
                            "key (the lines above say why). If a login now fails, an administrator must "
                            "re-enrol this device\n", prog, next_path);
            return EX_FAIL;
        }
        fprintf(stderr, "%s rotate: not rotating: %s holds the LIVE key and could not be put in place, "
                        "because the device's .pub could not be updated (the lines above say how). Do NOT "
                        "remove it. Mend that, log in once (which completes the earlier rotation), then "
                        "rotate\n",
                prog, next_path);
        return EX_FAIL;
    }

    /* V4-364 (F787): a leftover .ek.next beside a live .ek is NOT deleted.
     * It was, on "the server never committed it", and that is only "has not
     * yet": the ROTATE of the run that staged it may still be on its way --
     * that run gave up after twenty seconds, the daemon's session lives for
     * its idle timeout, and a stalled connection delivers what it holds
     * when it clears. Deleted here, and committed a moment later, it was
     * the only copy of the live key. So this rotation offers THAT key
     * again and makes none: whichever ROTATE the daemon takes, it ends on a
     * key this directory holds, and it refuses the other (the old key is no
     * longer the active one). And because the staged key may become live
     * without this run's doing, this run removes it on NO failure: only an
     * ACK moves it, into place.
     * (F293 stands: stale_next is the daemon's answer about a file this run
     * opened under the lock, not the file being there.) */
    int reoffer = stale_next;
    /* F790 (V4-365): unless it is the live key itself -- a byte copy of
     * .ek put back by a restore or a sync folder. The daemon refuses a
     * rotation to the key it already has, every time, so offering it again
     * stuck every later rotate; and nothing is lost by removing it, since
     * .ek holds that very key. Compared on the public halves. */
    if (reoffer) {
        mldsa_keypair_t same_kp;
        memset(&same_kp, 0, sizeof same_kp);
        uint8_t same_digest[KEYFILE_DIGEST_BYTES];
        if (keyfile_open_digest(next_path, a.hid, a.hid_len, (const char *)pass, pass_len, &same_kp, NULL,
                                same_digest) == KEYFILE_OK) {
            const int same = memcmp(same_kp.public_key, old_kp.public_key, sizeof same_kp.public_key) == 0;
            mldsa_keypair_free(&same_kp);
            if (same) {
                const int dropped = rotate_drop_unsent(prog, next_path, same_digest);
                if (dropped == 0) {
                    authd_secret_free(pass, pass_len);
                    mldsa_keypair_free(&old_kp);
                    fprintf(stderr, "%s rotate: %s is a copy of the live key in %s, and it could not be removed; "
                                    "remove it by hand and rotate\n", prog, next_path, a.key_path);
                    return EX_FAIL;
                }
                leak_mark_tidy(prog, next_path);
                if (dropped == 1 || dropped == 3) {
                    fprintf(stderr, "%s rotate: %s was a copy of the live key in %s, not a key a rotation staged; "
                                    "it is removed and a new key is made\n", prog, next_path, a.key_path);
                }
                reoffer = 0;
            }
        }
    }

    /* Seal the new key BEFORE sending anything (spec 10.2). If everything
     * after this dies, the next invocation's probe decides which key is live
     * and completes or discards the rename -- there is no state in which the
     * only copy of a live key is gone, short of a .ek.next replaced while the
     * daemon is asked AND the opened bytes then not being writable where
     * they belong: .ek after an ACK (F823), .ek.next on the exits that keep
     * it (F830). Two more are recorded and open: a process killed inside
     * that write, and a swap in the instant between the comparison and the
     * rename. The new key is sealed under the SAME
     * passphrase: the probe has only one, and changing a passphrase during a
     * rotation is a different operation (`authd_client rewrap`). */
    uint8_t new_pk[MLDSA_PUBLIC_KEY_BYTES];
    /* THIS DEVICE's public half, beside its own key -- derived from --key, not
     * from --server-pub, which names someone else's file in someone else's
     * directory. It is published only after the daemon accepts, so a failed
     * rotation never leaves a .pub claiming to be current. */
    char pub_path[PATH_MAX], pub_tmp[PATH_MAX];
    if (client_pub_path(a.key_path, pub_path, sizeof pub_path) != 0) {
        authd_secret_free(pass, pass_len);
        mldsa_keypair_free(&old_kp);
        (void)failed(prog, "rotate", a.key_path, "path-too-long");
        return EX_CONFIG;   /* F558: a --key whose names do not fit is a path that cannot be used */
    }
    /* snprintf's return is CHECKED, not discarded: gcc refuses the discard at
     * both optimisation levels (-Werror=format-truncation), and it is right to
     * -- a truncated temp path would collide with something else. */
    {
        const int pn = snprintf(pub_tmp, sizeof pub_tmp, "%s.newpub.%ld",
                                next_path, (long)getpid());
        if (pn < 0 || (size_t)pn >= sizeof pub_tmp) {
            authd_secret_free(pass, pass_len);
            mldsa_keypair_free(&old_kp);
            (void)failed(prog, "rotate", next_path, "path-too-long");
        return EX_CONFIG;   /* F558: a --key whose names do not fit is a path that cannot be used */
        }
    }
    /* F298: a rotation that was KILLED after its seal left this file, and the
     * public-key writer refuses an existing one. A later run with the same
     * pid -- every run, in a container -- then failed here each time and
     * left a fresh .ek.next for the run after it to probe and delete. The
     * key directory's lock is held, so whatever has this name is nobody's. */
    (void)unlink(pub_tmp);
    if (!reoffer) {
        rc = client_seal_new_identity(prog, "rotate", next_path, pub_tmp, a.hid, a.hid_len,
                                      (const char *)pass, pass_len, new_pk);
        if (rc != EX_OK) {
            leak_mark_tidy(prog, next_path);
            authd_secret_free(pass, pass_len);
            mldsa_keypair_free(&old_kp);
            return rc;
        }
    }

    mldsa_keypair_t new_kp;
    memset(&new_kp, 0, sizeof new_kp);
    uint8_t next_digest[KEYFILE_DIGEST_BYTES];   /* F817: what is sent is what is promoted */
    uint8_t *next_sealed = NULL;                 /* F823 */
    size_t next_sealed_len = 0;
    const keyfile_status_t ks = keyfile_open_kept(next_path, a.hid, a.hid_len,
                                                  (const char *)pass, pass_len, &new_kp, NULL, next_digest,
                                                  &next_sealed, &next_sealed_len);
    authd_secret_free(pass, pass_len);
    if (ks != KEYFILE_OK) {
        mldsa_keypair_free(&old_kp);
        (void)unlink(pub_tmp);   /* F118: every exit after the seal, not only `out:` */
        const int rf = failed(prog, "rotate", next_path, keyfile_status_name(ks));
        if (reoffer) {
            /* F787: an earlier rotation's key that this passphrase does not
             * open. It cannot be offered again and it is not this run's to
             * remove: its ROTATE may yet arrive. */
            fprintf(stderr, "%s rotate: not rotating: %s was staged by an earlier rotation and cannot be "
                            "opened, so it cannot be offered again. It is KEPT: that rotation's request may "
                            "still reach the daemon, for as long as the daemon's idle timeout (ten minutes "
                            "at most). If the passphrase was changed since, a login with the one in use then "
                            "may complete that rotation. Otherwise, after ten minutes, if a login still works "
                            "with %s, remove %s by hand and rotate\n", prog, next_path, a.key_path, next_path);
        } else {
            /* F467: nothing was sent. By name, still (F849): the file did
             * not open, so there is no digest of it to compare with. */
            if (unlink(next_path) != 0) {
                rotate_say_kept(prog, next_path);
            }
        }
        return rf;
    }
    if (!reoffer && memcmp(new_kp.public_key, new_pk, sizeof new_pk) != 0) {
        /* V4-372 (F837): the file read back is not the one just sealed: a
         * valid key for this handle and passphrase was put there in
         * between. Sent, the .pub an ACK publishes would name a key the
         * daemon was never given. Nothing has been sent. */
        char aside[PATH_MAX];
        const keyfile_status_t ds = keyfile_displace(next_path, aside, sizeof aside);
        mldsa_keypair_free(&old_kp);
        mldsa_keypair_free(&new_kp);
        free(next_sealed);
        (void)unlink(pub_tmp);
        (void)failed(prog, "rotate", next_path, "changed-since-sealed");
        fprintf(stderr, "%s rotate: not rotating: %s is not the key this run sealed a moment ago. Nothing was "
                        "sent. %s%s\n", prog, next_path,
                ds != KEYFILE_OK ? "It could not be moved aside: move it away and rotate"
                                 : aside[0] != '\0' ? "What was there is now "
                                                    : "Nothing is there now: rotate again",   /* F844 */
                (ds == KEYFILE_OK && aside[0] != '\0') ? aside : "");
        leak_mark_tidy(prog, next_path);
        return EX_FAIL;
    }
    /* Persist --key-leaked beside the staged key before anything is sent, so a
     * plain rotate retry after a lost reply keeps AUTHMSG_FLAG_ROTATE_DROP_TOKENS. */
    errno = 0;
    const int leak_mark = reoffer ? leak_mark_read(next_path, next_digest) : 0;
    const int leak_err = errno;
    if (reoffer && leak_mark < 0 && !a.key_leaked) {
        mldsa_keypair_free(&old_kp);
        mldsa_keypair_free(&new_kp);
        free(next_sealed);
        (void)unlink(pub_tmp);
        fprintf(stderr, "%s rotate: not rotating: %s.leaked could not be verified (%s). Refusing a plain "
                        "re-offer that might drop --key-leaked; inspect or remove %s.leaked, or run rotate "
                        "--key-leaked explicitly\n", prog, next_path, strerror(leak_err), next_path);
        return EX_FAIL;
    }
    const int leak = a.key_leaked || leak_mark > 0;
    if (!reoffer) {
        leak_mark_clear(prog, next_path);   /* remove any marker from an earlier staged key */
    }
    if (a.key_leaked && leak_mark <= 0 && leak_mark_write(next_path, next_digest, reoffer) != 0) {
        fprintf(stderr, "%s rotate: warning: --key-leaked could not be recorded beside %s (%s): if this "
                        "rotation gets no reply, run rotate --key-leaked again, not a plain rotate\n",
                prog, next_path, strerror(errno));
    }
    if (reoffer && leak_mark > 0 && !a.key_leaked) {
        fprintf(stderr, "%s rotate: the rotation that staged %s was run with --key-leaked, so this one "
                        "asks the daemon for the same\n", prog, next_path);
    }
    if (reoffer) {
        /* The staged key's public half, for the .pub an ACK publishes. */
        fprintf(stderr, "%s rotate: offering the key an earlier rotation staged in %s again; no new key "
                        "is made\n", prog, next_path);
        memcpy(new_pk, new_kp.public_key, sizeof new_pk);
        if (demo_keys_write_public(pub_tmp, a.hid, a.hid_len, new_pk) != DEMO_KEYS_OK) {
            mldsa_keypair_free(&old_kp);
            mldsa_keypair_free(&new_kp);
            free(next_sealed);
            (void)unlink(pub_tmp);
            (void)failed(prog, "rotate", pub_tmp, "cannot-write-public-key");
            fprintf(stderr, "%s rotate: %s is KEPT\n", prog, next_path);
            return EX_FAIL;
        }
    }

    /* CC_KEEP_FOR_ROTATE: the old key signs ROTATE after the session exists,
     * so the core keeps referring to it until cc_rotate_build and no longer. */
    client_session_t cs;
    rc = client_open_session_ex(prog, "rotate", 0, &old_kp, a.hid, a.hid_len, a.sid, a.sid_len,
                                server_pk, a.unix_path, a.port, a.state, a.proxy_v2, a.ws,
                                CC_KEEP_FOR_ROTATE, &cs);
    if (rc != EX_OK) {
        mldsa_keypair_free(&old_kp);
        mldsa_keypair_free(&new_kp);
        (void)unlink(pub_tmp);   /* F118 */
        int dropped = 0;
        /* F438: a session that failed before ClientAuth was sent -- no
         * daemon, no upgrade, a ServerHello that did not verify -- never
         * showed the daemon this device's key, let alone a ROTATE, so the
         * .ek.next this run just wrote cannot be live: it is removed on that
         * proof. Kept, every later login reported an interrupted rotation and
         * probed with both keys. V4-282, F467: so is one refused AFTER
         * ClientAuth. ROTATE is built only on a live session, so none was
         * sent either way (erratum 126); the file was kept, before, only
         * because a test scanned it. */
        if (reoffer) {
            /* F787: not this run's key to remove. This is the very case: the
             * session is refused BECAUSE the earlier ROTATE has landed. */
            /* V4-373 (F841): and it is compared like every other kept one. */
            const int held = client_restage_opened(prog, "rotate", next_path, a.key_path, next_digest, next_sealed, next_sealed_len);
            fprintf(stderr, "%s rotate: no session was opened; %s, staged by an earlier rotation, %s\n",
                    prog, next_path, kept_so(held));
        } else if ((dropped = rotate_drop_unsent(prog, next_path, next_digest)) != 1) {
            if (dropped == 0) {
                rotate_say_kept(prog, next_path);   /* F645 */
            } else if (dropped == 3) {
                /* V4-375 (F856): this exit said nothing at all of the key. */
                fprintf(stderr, "%s rotate: no session was opened, so the new key was never sent; nothing "
                                "is at %s now\n", prog, next_path);
            }
        } else {
            /* F553: when the session failed before the daemon judged the
             * key, WHY is already known, and "the daemon was not reached" was
             * said of a daemon that had answered and then gone quiet, and of a
             * ServerHello the pin refused. */
            fprintf(stderr, "%s rotate: %s, so the new key was never sent; it is not kept\n", prog,
                    g_open_judged ? "the daemon refused the session"
                    : g_open_unanswered ? "the daemon could not record the login"
                    : (g_open_why[0] != '\0') ? g_open_why
                    : "the session did not open");
        }
        free(next_sealed);   /* after the comparison above (F841) */
        leak_mark_tidy(prog, next_path);
        return rc;
    }

    static uint8_t tx[FRAME_BUF_BYTES];
    static uint8_t rx[FRAME_BUF_BYTES];
    size_t n = 0, m = 0;
    rc = EX_FAIL;

    const cc_status_t bs = cc_rotate_build(cs.cc, &new_kp,
                                           leak ? (uint8_t)AUTHMSG_FLAG_ROTATE_DROP_TOKENS : (uint8_t)0u,
                                           tx, sizeof tx, &n);
    mldsa_keypair_free(&old_kp);   /* both signatures are made */
    mldsa_keypair_free(&new_kp);
    if (bs != CC_OK) {
        /* F467: ROTATE was not built, so it was not sent: the staged key goes. */
        (void)failed(prog, "rotate", next_path, bs == CC_ERR_SESSION ? "cannot-send-rotate" : "cannot-build-rotate");
        if (reoffer) {
            const int held = client_restage_opened(prog, "rotate", next_path, a.key_path, next_digest, next_sealed, next_sealed_len);   /* F841 */
            fprintf(stderr, "%s rotate: %s, staged by an earlier rotation, %s\n", prog, next_path,
                    held == 1 ? "is KEPT" : kept_so(held));
        } else if (rotate_drop_unsent(prog, next_path, next_digest) == 0) {
            rotate_say_kept(prog, next_path);
        }
        goto out;
    }
    if (cs_send(&cs, tx, n - FRAME_HEADER_BYTES) != FRAME_OK) {
        (void)failed(prog, "rotate", next_path, "cannot-send-rotate");
        /* F564: a write that failed did not hand the whole record to the
         * daemon, and the daemon cannot act on part of one (it does not
         * authenticate). So the staged key is discarded, as spec 10.2 says
         * of a ROTATE never handed to the transport and as the browser does.
         * It was kept, without a word, and the next login then probed with
         * both keys. */
        const int unsent = reoffer ? -1 : rotate_drop_unsent(prog, next_path, next_digest);
        if (reoffer) {
            const int held = client_restage_opened(prog, "rotate", next_path, a.key_path, next_digest, next_sealed, next_sealed_len);   /* F841 */
            fprintf(stderr, "%s rotate: ROTATE could not be sent; %s, staged by an earlier rotation, %s\n",
                    prog, next_path, kept_so(held));
        } else if (unsent == 1) {
            fprintf(stderr, "%s rotate: ROTATE could not be sent, so the new key was never sent; "
                            "it is not kept\n", prog);
        } else if (unsent == 2 || unsent == 3) {
            /* V4-374 (F849): what had the name is accounted for above. */
            fprintf(stderr, "%s rotate: ROTATE could not be sent, so the new key was never sent\n", prog);
        } else {
            /* F573: the silence F564 was raised for, on the path that fixes it. */
            fprintf(stderr, "%s rotate: ROTATE could not be sent, and %s could not be removed: it is "
                            "KEPT, though the daemon never had it. Remove it by hand\n", prog, next_path);
        }
        goto out;
    }
    if (cs_recv_for_core(&cs, rx, &m) != 0) {
        /* No answer is NOT proof that nothing happened -- the daemon may have
         * committed and died before sealing the ACK. .ek.next stays. */
        const int held = client_restage_opened(prog, "rotate", next_path, a.key_path, next_digest, next_sealed, next_sealed_len);   /* F830 no-reply */
        fprintf(stderr, "%s rotate: no reply; %s %s\n", prog, next_path, kept_so(held));
        goto out;
    }
    {
        uint8_t code = 0;
        const cc_status_t rs = cc_rotate_on_reply(cs.cc, rx, m, &code);
        if (rs == CC_ERR_SESSION || rs == CC_ERR_FRAME) {
            const int held = client_restage_opened(prog, "rotate", next_path, a.key_path, next_digest, next_sealed, next_sealed_len);
            fprintf(stderr, "%s rotate: the reply did not authenticate; %s %s\n",
                    prog, next_path, held == 1 ? "is KEPT" : kept_so(held));
            goto out;
        }
        if (rs == CC_ERR_REFUSED || rs == CC_ERR_MESSAGE) {
            if (rs == CC_ERR_REFUSED) {
                fprintf(stderr, "%s rotate: the daemon refused the rotation (error 0x%02x)\n",
                        prog, code);
            } else {
                fprintf(stderr, "%s rotate: unexpected reply\n", prog);
            }
            /* A refusal is not proof either -- the codes are coarse by design
             * (spec 6.5) and a daemon that committed then crashed answers
             * nothing at all. Keep the file; the probe decides next time. */
            const int held = client_restage_opened(prog, "rotate", next_path, a.key_path, next_digest, next_sealed, next_sealed_len);
            fprintf(stderr, "%s rotate: %s %s\n", prog, next_path, kept_so(held));
            if (reoffer) {
                /* F790: the daemon had the session and would not take this
                 * key. If its first ROTATE has not landed by now, it is a key
                 * the daemon will never take (one it once had, say), and
                 * every rotate would end here. Say what ends it. */
                fprintf(stderr, "%s rotate: the daemon refused the key an earlier rotation staged. If the next "
                                "login does not complete that rotation, and rotate says this again more than ten "
                                "minutes after the rotation that got no reply, the daemon will not take that key: "
                                "remove %s by hand and rotate\n", prog, next_path);
            }
            goto out;
        }
        /* The core accepts only an ACK naming THIS handle and the key actually
         * sealed, compared in constant time (Req 3). */
        if (rs != CC_OK) {
            const int held = client_restage_opened(prog, "rotate", next_path, a.key_path, next_digest, next_sealed, next_sealed_len);
            fprintf(stderr, "%s rotate: the ACK names a different handle or key -- "
                            "NOT promoting %s%s\n", prog, next_path,
                    held == 1 ? "" : (held == 2 ? ", and its owner or mode is unsafe (see above)"
                                                : ", which is NOT known to hold the staged key (see above)"));
            goto out;
        }
        /* Replace the device's own .pub so it does not go on naming a key the
         * server no longer accepts. Public data, so a plain rename: the
         * custody rules keyfile_promote enforces are about secrets.
         *
         * F401: BEFORE the key is promoted. The ACK is verified, so the new
         * key is the live one whatever happens next. In the other order a
         * process killed between the two renames left .ek new and .pub old
         * with no .ek.next, and no later run compares them: the .pub, which
         * is what an administrator enrols from, named a dead key for good.
         * In this order the same death leaves .ek.next, and the recovery
         * that promotes it republishes the .pub too (F227). */
        if (rename(pub_tmp, pub_path) != 0) {
            /* F583: and so the key is not promoted either. The daemon has
             * the new key; it is in .ek.next, which the next login finds
             * live and promotes, publishing the .pub first. Promoted here,
             * nothing would ever have published it, and this exited 0. */
            const int held = client_restage_opened(prog, "rotate", next_path, a.key_path, next_digest, next_sealed, next_sealed_len);
            if (held != 1) {
                /* V4-374 (F848) */
                fprintf(stderr, "%s rotate: the key rotated at the daemon but %s could not be updated; it "
                                "still names the OLD key, and %s %s\n", prog, pub_path, next_path,
                        held == 2 ? "holds the new key, but its owner or mode is unsafe -- fix it before the next run"
                                  : "is NOT known to hold the new key (see above)");
                goto out;
            }
            fprintf(stderr, "%s rotate: the key rotated at the daemon but %s could not be updated; it "
                            "still names the OLD key. %s is KEPT and holds the new key: the next login "
                            "completes the rotation\n", prog, pub_path, next_path);
            goto out;
        }
        (void)keyfile_fsync_parent_dir(pub_path);
        const keyfile_status_t ps = client_promote_opened(prog, "rotate", next_path, a.key_path, next_digest,
                                                          next_sealed, next_sealed_len);
        if (ps == KEYFILE_ERR_CHANGED) {
            /* F817: the daemon took the key this run opened and sent; the
             * file at .ek.next is no longer that key. Renaming it over .ek
             * by name, as before, made a stranger's file the live key.
             * F823: and the accepted key could not be written either.
             * V4-373 (F838): so it is put back at .ek.next, if it can be. */
            const int held = client_restage_opened(prog, "rotate", next_path, a.key_path, next_digest, next_sealed, next_sealed_len);
            (void)failed(prog, "rotate", next_path, keyfile_status_name(ps));
            if (held == 1) {
                /* V4-374 (F847): as F645 says it at the exit below. */
                fprintf(stderr, "%s rotate: the key ROTATED at the daemon, and %s names the new key, but %s "
                                "changed while the daemon was asked and the new key could not be written to "
                                "%s, which still holds the old one. %s is KEPT and holds the new key again "
                                "-- do not remove it: the next login completes the rotation\n",
                        prog, pub_path, next_path, a.key_path, next_path);
                goto out;
            }
            if (held == 2) {
                fprintf(stderr, "%s rotate: the key ROTATED at the daemon, and %s names the new key, but %s "
                                "changed while the daemon was asked and the new key could not be written to "
                                "%s, which still holds the old one. %s holds the new key, but its owner or "
                                "mode is unsafe -- fix it before the next login\n",
                        prog, pub_path, next_path, a.key_path, next_path);
                goto out;
            }
            fprintf(stderr, "%s rotate: the key ROTATED at the daemon, and %s names the new key, but %s "
                            "changed while the daemon was asked: it is not the key the daemon accepted, and "
                            "that key could not be written to %s, which still holds the old one. The old "
                            "key no longer authenticates\n",
                    prog, pub_path, next_path, a.key_path);
            goto out;
        }
        if (ps != KEYFILE_OK) {
            const int held = client_restage_opened(prog, "rotate", next_path, a.key_path, next_digest, next_sealed, next_sealed_len);
            (void)failed(prog, "rotate", a.key_path, "cannot-replace-key");
            if (held != 1) {
                /* V4-373 (F838): "is KEPT and holds the new key" was said
                 * here of a file the line before had just said was not
                 * known to hold it. */
                fprintf(stderr, "%s rotate: the key ROTATED at the daemon, and %s names the new key. %s still "
                                "holds the old one, which no longer authenticates, and %s %s\n",
                        prog, pub_path, a.key_path, next_path,
                        held == 2 ? "holds the new key, but its owner or mode is unsafe -- fix it before the next login"
                                  : "is NOT known to hold the new key (see above)");
                goto out;
            }
            /* F645 (V4-338): what that leaves, as F583 says it one step
             * earlier. The line above alone read as a rotation that had not
             * happened; it has, and the only copy of the live key is the
             * file a tidy person would now delete. */
            fprintf(stderr, "%s rotate: the key ROTATED at the daemon, and %s names the new key. %s still "
                            "holds the old one, which no longer authenticates. %s is KEPT and holds the new "
                            "key -- do not remove it: the next login completes the rotation\n",
                    prog, pub_path, a.key_path, next_path);
            goto out;
        }
        printf("%s\n", a.key_path);
        fprintf(stderr, "%s rotate: %s now holds the new key; the old one no longer "
                        "authenticates\n", prog, a.key_path);
        leak_mark_clear(prog, next_path);
        if (leak) {
            fprintf(stderr, "%s rotate: --key-leaked: the daemon was asked to end this device's tokens and "
                            "its unexchanged login codes, and this user's unused recovery codes and "
                            "enrollment tickets (a daemon older than V4-384 ends fewer of these). Log in "
                            "again, and mint new recovery codes\n", prog);
        } else if (reoffer) {
            fprintf(stderr, "%s rotate: this rotation offered again the key an earlier rotation staged, and "
                            "ended no tokens or recovery codes; the earlier one did not take effect, so "
                            "neither did it. Tokens and recovery codes obtained with the old key are still "
                            "valid. If the old key may be in someone else's hands, rotate again with "
                            "--key-leaked, or have the device revoked\n", prog);
        } else if (g_resolve_completed) {
            fprintf(stderr, "%s rotate: this rotation ended no tokens or recovery codes. An earlier "
                            "rotation was finished first: what that one ended is said above. If the old "
                            "key may be in someone else's hands, rotate again with --key-leaked, or have "
                            "the device revoked\n", prog);
        } else {
            /* F868: said every time, because the rotation that needs it is
             * the one whose operator does not know to ask. */
            fprintf(stderr, "%s rotate: tokens and recovery codes obtained with the old key are still "
                            "valid. If the old key may be in someone else's hands, rotate again with "
                            "--key-leaked, or have the device revoked\n", prog);
        }
        rc = EX_OK;
    }
out:
    free(next_sealed);
    (void)unlink(pub_tmp);
    leak_mark_tidy(prog, next_path);
    client_say_bye(&cs);
    return rc;
}

static int rewrap_key_failed(const char *prog, const char *path, keyfile_status_t ks, int err)
{
    const char *fault = cli_fault_for_keyfile(ks, err);
    if (fault != NULL) {
        fprintf(stderr, "%s rewrap: failed: %s: %s [fault=%s]\n",
                prog, path, keyfile_status_name(ks), fault);
    } else {
        (void)failed(prog, "rewrap", path, keyfile_status_name(ks));
    }
    return EX_CONFIG;
}

/* Reads the MLDSAEK1 header before opening so a version-2 server envelope
 * (carrying a store root key) is refused outright and directed to
 * authd_admin rewrap. */
static int peek_envelope_version(const char *ek_path, const char *prog, uint8_t *ver_out)
{
    *ver_out = 0u;
    errno = 0;
    const int efd = open(ek_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (efd < 0) {
        return rewrap_key_failed(prog, ek_path, KEYFILE_ERR_IO, errno);
    }
    struct stat est;
    if (fstat(efd, &est) != 0 || !S_ISREG(est.st_mode)) {
        const int saved = errno;
        (void)close(efd);
        return rewrap_key_failed(prog, ek_path, KEYFILE_ERR_IO, saved);
    }
    if (est.st_uid != geteuid() || (est.st_mode & 077u) != 0u) {
        (void)close(efd);
        return rewrap_key_failed(prog, ek_path, KEYFILE_ERR_PERMISSIONS, 0);
    }
    const size_t max_total = KEYFILE_HEADER_LEN + demo_keys_sk2_image_len(64) +
                             KEYFILE_ROOT_BYTES + crypto_aead_xchacha20poly1305_ietf_ABYTES;
    if (est.st_size <= (off_t)KEYFILE_HEADER_LEN || (size_t)est.st_size > max_total) {
        (void)close(efd);
        return rewrap_key_failed(prog, ek_path, KEYFILE_ERR_FORMAT, 0);
    }
    uint8_t hdr[KEYFILE_HEADER_LEN];
    size_t got_total = 0u;
    while (got_total < sizeof hdr) {
        const ssize_t nr = read(efd, hdr + got_total, sizeof hdr - got_total);
        if (nr < 0 && errno == EINTR) { continue; }
        if (nr <= 0) {
            const int saved = errno;
            (void)close(efd);
            return rewrap_key_failed(prog, ek_path,
                                     nr < 0 ? KEYFILE_ERR_IO : KEYFILE_ERR_FORMAT, saved);
        }
        got_total += (size_t)nr;
    }
    (void)close(efd);
    if (memcmp(hdr, KEYFILE_MAGIC, KEYFILE_MAGIC_LEN) != 0) {
        return rewrap_key_failed(prog, ek_path, KEYFILE_ERR_FORMAT, 0);
    }
    *ver_out = hdr[KEYFILE_MAGIC_LEN];
    if (*ver_out == KEYFILE_VERSION_ROOT) {
        fprintf(stderr, "%s rewrap: %s: version 2 server key envelope (carries a store root key); "
                        "use authd_admin rewrap\n", prog, ek_path);
        return EX_CONFIG;
    }
    if (*ver_out != KEYFILE_VERSION) {
        fprintf(stderr, "%s rewrap: %s: unsupported envelope version 0x%02x; "
                        "use authd_admin rewrap for version 2 server envelopes\n",
                prog, ek_path, (unsigned)*ver_out);
        return EX_CONFIG;
    }
    return EX_OK;
}

/* F900: change a device key's passphrase under keygen's rules (policy, CRLF
 * refusal, prompt/file input, device KDF parameters). Refuses version-2 server
 * envelopes so a store root key can never be silently stripped. */
static int cmd_client_rewrap(int argc, char **argv, const char *prog)
{
    const char *handle = NULL, *in_path = NULL, *out_path = NULL;
    const char *old_pass_path = NULL, *new_pass_path = NULL;
    int old_prompt = 0, new_prompt = 0;
    {
        static const char *const valued[] = {
            "--handle", "--in", "--out", "--old-passphrase-file", "--new-passphrase-file", NULL
        };
        if (client_refuse_repeat(argc, argv, prog, "rewrap", valued) != EX_OK) { return EX_USAGE; }
    }
    for (int i = 2; i < argc; i++) {
        const int has = (i + 1 < argc);
        if (strcmp(argv[i], "--handle") == 0 && has)                      { handle = argv[++i]; }
        else if (strcmp(argv[i], "--in") == 0 && has)                     { in_path = argv[++i]; }
        else if (strcmp(argv[i], "--out") == 0 && has)                    { out_path = argv[++i]; }
        else if (strcmp(argv[i], "--old-passphrase-file") == 0 && has)    { old_pass_path = argv[++i]; }
        else if (strcmp(argv[i], "--old-passphrase-prompt") == 0)         { old_prompt = 1; }
        else if (strcmp(argv[i], "--new-passphrase-file") == 0 && has)    { new_pass_path = argv[++i]; }
        else if (strcmp(argv[i], "--new-passphrase-prompt") == 0)         { new_prompt = 1; }
        else { return unexpected(prog, "rewrap", argv[i]); }
    }
    const uint8_t *hid = NULL;
    size_t hid_len = 0u;
    if (handle == NULL || in_path == NULL || out_path == NULL ||
        (old_pass_path == NULL) == (old_prompt == 0) ||
        (new_pass_path == NULL) == (new_prompt == 0) ||
        demo_parse_id(handle, &hid, &hid_len) != 0) {
        return need(prog, "rewrap",
                    "--handle H --in OLD.ek --out NEW.ek "
                    "(--old-passphrase-file A | --old-passphrase-prompt) "
                    "(--new-passphrase-file B | --new-passphrase-prompt)");
    }

    if (strcmp(in_path, out_path) == 0) {
        return failed(prog, "rewrap", out_path, keyfile_status_name(KEYFILE_ERR_EXISTS));
    }

    uint8_t ver = 0u;
    int rc = peek_envelope_version(in_path, prog, &ver);
    if (rc != EX_OK) {
        return rc;
    }

    uint8_t *old_pass = NULL, *new_pass = NULL;
    size_t old_pass_len = 0u, new_pass_len = 0u;
    mldsa_keypair_t kp;
    memset(&kp, 0, sizeof kp);
    uint8_t *sealed = NULL;
    size_t sealed_len = 0u;
    uint8_t *img = NULL;
    size_t img_len = 0u;
    uint8_t digest[KEYFILE_DIGEST_BYTES];
    static uint8_t ek[8192];

    rc = get_pass(prog, "rewrap", old_pass_path, old_prompt, in_path, 0, &old_pass, &old_pass_len);
    if (rc != EX_OK) {
        goto done;
    }
    rc = get_pass(prog, "rewrap", new_pass_path, new_prompt, NULL, 1, &new_pass, &new_pass_len);
    if (rc != EX_OK) {
        goto done;
    }
    {
        pp_report_t rep;
        const pp_verdict_t pp_v = pp_check(new_pass, new_pass_len, &rep);
        if (pp_v != PP_OK) {
            char why[160];
            (void)pp_explain(pp_v, &rep, why, sizeof why);
            fprintf(stderr, "%s rewrap: failed: passphrase-policy: %s\n", prog, why);
            rc = EX_FAIL;
            goto done;
        }
    }

    errno = 0;
    const keyfile_status_t ko = keyfile_open_kept(in_path, hid, hid_len,
                                                  (const char *)old_pass, old_pass_len,
                                                  &kp, NULL, digest, &sealed, &sealed_len);
    const int ko_err = errno;
    if (ko != KEYFILE_OK) {
        (void)rewrap_key_failed(prog, in_path, ko, ko_err);
        rc = client_key_exit(ko);
        goto done;
    }
    /* Re-verify the exact opened envelope bytes are v1 (guards against a swap
     * between peek_envelope_version and keyfile_open_kept). */
    if (sealed_len <= KEYFILE_MAGIC_LEN || memcmp(sealed, KEYFILE_MAGIC, KEYFILE_MAGIC_LEN) != 0 ||
        sealed[KEYFILE_MAGIC_LEN] != KEYFILE_VERSION) {
        fprintf(stderr, "%s rewrap: %s: version 2 or unsupported envelope; use authd_admin rewrap\n",
                prog, in_path);
        rc = EX_CONFIG;
        goto done;
    }

    img_len = demo_keys_sk2_image_len(hid_len);
    const size_t ek_len = keyfile_sealed_len(img_len);
    if (img_len == 0u || ek_len == 0u || ek_len > sizeof ek) {
        rc = failed(prog, "rewrap", out_path, "image-build-failed");
        goto done;
    }
    img = secure_mem_alloc(img_len);
    if (img == NULL) {
        rc = failed(prog, "rewrap", out_path, "allocation-failed");
        goto done;
    }
    if (demo_keys_build_sk2_image(img, img_len, hid, hid_len, &kp) != DEMO_KEYS_OK) {
        rc = failed(prog, "rewrap", out_path, "image-build-failed");
        goto done;
    }
    const keyfile_status_t ks = keyfile_seal_buf(ek, ek_len, img, img_len,
                                                 (const char *)new_pass, new_pass_len,
                                                 KDF_OPS_OPERATOR, KDF_MEM_256MIB);
    if (ks != KEYFILE_OK) {
        rc = failed(prog, "rewrap", out_path, keyfile_status_name(ks));
        goto done;
    }
    const keyfile_status_t ws = keyfile_write_sealed(out_path, ek, ek_len);
    if (ws != KEYFILE_OK) {
        rc = failed(prog, "rewrap", out_path, keyfile_status_name(ws));
        goto done;
    }
    printf("%s\n", out_path);
    fprintf(stderr, "%s rewrap: wrote %s (MLDSAEK1 version 1, mode 0600); %s was not modified\n",
            prog, out_path, in_path);
    rc = EX_OK;
done:
    if (img != NULL) {
        secure_mem_free(img, img_len);
    }
    sodium_memzero(ek, sizeof ek);
    sodium_memzero(digest, sizeof digest);
    free(sealed);
    mldsa_keypair_free(&kp);
    authd_secret_free(old_pass, old_pass_len);
    authd_secret_free(new_pass, new_pass_len);
    return rc;
}

static void client_usage(const char *prog)
{
    fprintf(stderr,
            "usage:\n"
            "  %s keygen --dir DIR (--passphrase-file PATH | --passphrase-prompt)\n"
            "  %s login  --handle H --key H.ek (--passphrase-file PATH | --passphrase-prompt)\n"
            "            --server-id ID --server-pub server.pub (--unix PATH | --port N)\n"
            "            [--state S] [--proxy-v2] [--ws]\n"
            "  %s rotate --handle H --key H.ek (--passphrase-file PATH | --passphrase-prompt)\n"
            "            --server-id ID --server-pub server.pub (--unix PATH | --port N)\n"
            "            [--state S] [--proxy-v2] [--ws] [--key-leaked]\n"
            "  %s rewrap --handle H --in OLD.ek --out NEW.ek\n"
            "            (--old-passphrase-file A | --old-passphrase-prompt)\n"
            "            (--new-passphrase-file B | --new-passphrase-prompt)\n"
            "\n"
            "keygen prints the new device handle on stdout; login prints the login code as\n"
            "base64url, for pasting into the site's form. rotate replaces this device's key\n"
            "and keeps its identity: the new key is sealed to <key>.next BEFORE anything is\n"
            "sent, and renamed over <key> only when the daemon acknowledges. If a rotation\n"
            "is interrupted, the next login or rotate asks the daemon which key is live and\n"
            "finishes the job; nothing is ever deleted on a guess.\n"
            "rewrap writes a new version 1 device envelope under a new passphrase using\n"
            "keygen's passphrase rules and device KDF parameters without modifying --in;\n"
            "it refuses version 2 server envelopes (use authd_admin rewrap for those).\n"
            "A rotation retires the old key and nothing else: tokens and recovery codes that\n"
            "were obtained with it stay valid. rotate --key-leaked asks the daemon to end\n"
            "this device's tokens and unexchanged login codes and this user's unused recovery\n"
            "codes and enrollment tickets as well; use it when a copy of the old key may be\n"
            "in someone else's hands. The request is recorded in <key>.next.leaked until the\n"
            "rotation is finished, so a retry after a lost reply asks for the same.\n"
            "--unix reaches the proxy-facing socket, which speaks WebSocket; --port is the\n"
            "raw loopback listener an operator reaches through an SSH tunnel. Add --proxy-v2\n"
            "when the daemon's proxy_protocol is v2 -- normally a TLS proxy supplies that\n"
            "preamble, and without it the daemon fails the connection closed (spec 7.2).\n"
            "--ws speaks WebSocket over --port as well, which is the shape a browser takes\n"
            "through a TLS proxy. --state binds the login code to an external session value\n"
            "and is for operators and testing only (never pass a --state supplied by an\n"
            "untrusted page; a pasted code can be phished).\n"
            "A passphrase comes from a FILE (mode 0600, owned by you) or is typed at the\n"
            "terminal with --passphrase-prompt; never argv or the environment, which other\n"
            "processes on this machine can read. keygen and rewrap hold a new passphrase to\n"
            "the policy the browser uses (at least 12 characters, not a common password, not\n"
            "predictable) and ask for it twice when prompted; the common-word dictionary\n"
            "covers English/ASCII words only (runs and QWERTY/AZERTY/QWERTZ/JCUKEN keyboard\n"
            "walks are checked across layouts and scripts).\n"
            "Exit: 0 ok, 1 operation failed, 2 usage, 3 configuration.\n",
            prog, prog, prog, prog);
}

static int client_dispatch(int argc, char **argv, const char *prog);

int authd_cli_client(int argc, char **argv)
{
    const char *prog = (argc > 0 && argv[0] != NULL) ? argv[0] : "authd_client";
    return cli_finish_stdout(prog, client_dispatch(argc, argv, prog));
}

static int client_dispatch(int argc, char **argv, const char *prog)
{
    if (argc < 2) {
        client_usage(prog);
        return EX_USAGE;
    }
    if (strcmp(argv[1], "keygen") == 0) { return cmd_client_keygen(argc, argv, prog); }
    if (strcmp(argv[1], "login") == 0)  { return cmd_client_login(argc, argv, prog); }
    if (strcmp(argv[1], "rotate") == 0) { return cmd_client_rotate(argc, argv, prog); }
    if (strcmp(argv[1], "rewrap") == 0) { return cmd_client_rewrap(argc, argv, prog); }
    fprintf(stderr, "%s: unknown subcommand '%s'\n", prog, argv[1]);
    client_usage(prog);
    return EX_USAGE;
}
