/*
 * V4-10a: the WebSocket carrier (spec mldsa-authd §7.1, RFC 6455).
 *
 * Two properties are worth more than the rest and shape this file:
 *
 *   1. A login over WebSocket and a login over the raw tunnel are the SAME
 *      handshake. §7.1 claims "one reassembler serves both"; the test proves
 *      it by running the same client code over both transports against the
 *      same daemon and comparing what comes out.
 *   2. The `state` on the URL is bound into the login code (Req 5). That is
 *      the login-CSRF defence, and V4-8b could only build the mechanism --
 *      the raw listener has no URL. This is where it becomes real.
 *
 * The upgrade parser is the first attacker-facing TEXT parser in the tree, so
 * its refusals are enumerated rather than sampled.
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>

#include "authd_harness.h"
#include "sha1.h"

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

/* ------------------------------------------------------- the codec alone */

static void test_codec(void)
{
    char acc[WS_ACCEPT_B64_LEN + 1u];

    /* RFC 6455 §1.3's worked example. A vendored SHA-1 with no KAT is a
     * vendored SHA-1 nobody has checked. */
    CHECK(ws_accept_key("dGhlIHNhbXBsZSBub25jZQ==", 24u, acc) == 0 &&
          strcmp(acc, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=") == 0,
          "ws: the RFC 6455 accept KAT reproduces s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");

    /* FIPS 180-1's published SHA-1 vectors, since the hash is ours now. */
    { uint8_t d[SHA1_DIGEST_BYTES];
      static const uint8_t want_abc[SHA1_DIGEST_BYTES] = {
          0xa9,0x99,0x3e,0x36,0x47,0x06,0x81,0x6a,0xba,0x3e,
          0x25,0x71,0x78,0x50,0xc2,0x6c,0x9c,0xd0,0xd8,0x9d };
      sha1((const uint8_t *)"abc", 3u, d);
      CHECK(memcmp(d, want_abc, sizeof d) == 0, "sha1: FIPS 180-1 vector \"abc\"");

      static const uint8_t want_448[SHA1_DIGEST_BYTES] = {
          0x84,0x98,0x3e,0x44,0x1c,0x3b,0xd2,0x6e,0xba,0xae,
          0x4a,0xa1,0xf9,0x51,0x29,0xe5,0xe5,0x46,0x70,0xf1 };
      const char *m = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
      sha1((const uint8_t *)m, strlen(m), d);
      CHECK(memcmp(d, want_448, sizeof d) == 0, "sha1: FIPS 180-1 448-bit vector");

      static const uint8_t want_e[SHA1_DIGEST_BYTES] = {
          0xda,0x39,0xa3,0xee,0x5e,0x6b,0x4b,0x0d,0x32,0x55,
          0xbf,0xef,0x95,0x60,0x18,0x90,0xaf,0xd8,0x07,0x09 };
      sha1((const uint8_t *)"", 0u, d);
      CHECK(memcmp(d, want_e, sizeof d) == 0, "sha1: the empty message"); }

    CHECK(ws_accept_key("short", 5u, acc) != 0, "ws: a key that is not 24 characters is refused");
    CHECK(ws_accept_key("!!!!!!!!!!!!!!!!!!!!!!!=", 24u, acc) != 0,
          "ws: a key that is not valid base64 is refused");

    /* Server frame headers, from literal arithmetic. */
    { uint8_t h[WS_SRV_HDR_MAX];
      CHECK(ws_server_header(h, 5u, WS_OP_BINARY) == 2u && h[0] == 0x82u && h[1] == 5u,
            "ws: a small server header is two bytes, FIN|binary");
      CHECK(ws_server_header(h, 200u, WS_OP_BINARY) == 4u && h[1] == 126u &&
            h[2] == 0u && h[3] == 200u, "ws: 126 selects a 16-bit length");
      CHECK(ws_server_header(h, 70000u, WS_OP_BINARY) == 10u && h[1] == 127u,
            "ws: 127 selects a 64-bit length");
      CHECK((h[1] & 0x80u) == 0u, "ws: a SERVER frame is never masked (RFC 6455 5.1)"); }
}

/* --------------------------------------------------- the upgrade parser */

static ws_status_t upgrade_of(const char *req, ws_t *out)
{
    ws_init(out);
    return ws_upgrade(out, (const uint8_t *)req, strlen(req));
}

static void test_upgrade(void)
{
    ws_t w;
    CHECK(upgrade_of(
        "GET /authd/v1?state=abc HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\n"
        "Connection: keep-alive, Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
        "Sec-WebSocket-Version: 13\r\n\r\n", &w) == WS_OK &&
        w.stage == WS_STAGE_OPEN && w.state_len == 3u && memcmp(w.state, "abc", 3) == 0,
        "upgrade: a well-formed request is accepted and `state` is taken from the query");
    CHECK(strstr((const char *)w.reply, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=") != NULL &&
          strncmp((const char *)w.reply, "HTTP/1.1 101 ", 13) == 0,
          "upgrade: the reply is a 101 carrying the accept value");

    /* `Connection: keep-alive, Upgrade` above is the reason the token match is
     * a list walk rather than an equality: browsers and proxies send both. */
    CHECK(upgrade_of("GET /a HTTP/1.1\r\nUPGRADE: WebSocket\r\nCONNECTION: UPGRADE\r\n"
                     "SEC-WEBSOCKET-KEY: dGhlIHNhbXBsZSBub25jZQ==\r\nSEC-WEBSOCKET-VERSION: 13\r\n\r\n",
                     &w) == WS_OK,
          "upgrade: header names match case-insensitively");

    struct { const char *name, *req; } bad[] = {
      { "upgrade: POST is refused",
        "POST /a HTTP/1.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n" },
      { "upgrade: HTTP/1.0 is refused",
        "GET /a HTTP/1.0\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n" },
      { "upgrade: a version other than 13 is refused",
        "GET /a HTTP/1.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 8\r\n\r\n" },
      { "upgrade: a missing Sec-WebSocket-Key is refused",
        "GET /a HTTP/1.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n\r\n" },
      { "upgrade: a missing Upgrade header is refused",
        "GET /a HTTP/1.1\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n" },
      { "upgrade: a missing Connection header is refused",
        "GET /a HTTP/1.1\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n" },
      { "upgrade: a key that is not 16 bytes of base64 is refused",
        "GET /a HTTP/1.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: c2hvcnQ=\r\nSec-WebSocket-Version: 13\r\n\r\n" },
      { "upgrade: a state longer than 64 bytes is refused (7.1)",
        "GET /a?state=012345678901234567890123456789012345678901234567890123456789012345 HTTP/1.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n" },
      { "upgrade: a second state is refused, whatever it holds (F390)",
        "GET /a?state=ab&state=cd HTTP/1.1" "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n" },
      { "upgrade: an empty state followed by another is refused, not skipped (F390)",
        "GET /a?state=&state=EVIL HTTP/1.1" "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n" },
      { "upgrade: a second state that is too long is refused though the first was taken (F390)",
        "GET /a?state=ok&x=1&state=012345678901234567890123456789012345678901234567890123456789012345 HTTP/1.1" "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n" },
      { "upgrade: a state with a non-printable byte is refused",
        "GET /a?state=ab\x01" "cd HTTP/1.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n" },
    };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        CHECK(upgrade_of(bad[i].req, &w) == WS_ERR_PROTOCOL, bad[i].name);
    }

    CHECK(upgrade_of("GET /authd/v1 HTTP/1.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                     "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
                     &w) == WS_OK && w.state_len == 0u,
          "upgrade: no query means the EMPTY state, not a refusal");
    CHECK(upgrade_of("GET /authd/v1?a=1&state=&b=2 HTTP/1.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                     "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
                     &w) == WS_OK && w.state_len == 0u,
          "upgrade: one empty state among other parameters is the empty state (F390)");
    CHECK(upgrade_of("GET /authd/v1?xstate=no&state=yes&states=no HTTP/1.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                     "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
                     &w) == WS_OK && w.state_len == 3u && memcmp(w.state, "yes", 3) == 0,
          "upgrade: a parameter whose name only contains `state` is not it (F390)");
}

/* ------------------------------------------------------- the frame codec */

static uint8_t g_sunk[8192];
static size_t  g_sunk_len;
static int sink(void *ctx, const uint8_t *p, size_t n)
{
    (void)ctx;
    if (g_sunk_len + n > sizeof g_sunk) { return -1; }
    memcpy(g_sunk + g_sunk_len, p, n);
    g_sunk_len += n;
    return 0;
}

static size_t client_frame(uint8_t *out, uint8_t op, int fin, const uint8_t *pay, size_t n,
                           const uint8_t m[4])
{
    size_t o = 0;
    out[o++] = (uint8_t)((fin ? 0x80u : 0u) | op);
    if (n < 126u) { out[o++] = (uint8_t)(0x80u | n); }
    else { out[o++] = (uint8_t)(0x80u | 126u); out[o++] = (uint8_t)(n >> 8); out[o++] = (uint8_t)n; }
    memcpy(out + o, m, 4u); o += 4u;
    for (size_t i = 0; i < n; i++) { out[o + i] = (uint8_t)(pay[i] ^ m[i & 3u]); }
    return o + n;
}

static void test_frames(void)
{
    const uint8_t m[4] = { 0xde, 0xad, 0xbe, 0xef };
    uint8_t f[4096];
    ws_t w;

    ws_init(&w); w.stage = WS_STAGE_OPEN; g_sunk_len = 0;
    size_t fl = client_frame(f, WS_OP_BINARY, 1, (const uint8_t *)"payload!", 8u, m);
    CHECK(ws_consume(&w, f, fl, sink, NULL) != WS_ERR_PROTOCOL &&
          g_sunk_len == 8u && memcmp(g_sunk, "payload!", 8) == 0,
          "frames: a masked binary frame is unmasked into the sink");

    /* §7.1: "message boundaries on input are irrelevant". */
    ws_init(&w); w.stage = WS_STAGE_OPEN; g_sunk_len = 0;
    fl = client_frame(f, WS_OP_BINARY, 1, (const uint8_t *)"payload!", 8u, m);
    { int bad = 0;
      for (size_t k = 0; k < fl; k++) {
          if (ws_consume(&w, f + k, 1u, sink, NULL) == WS_ERR_PROTOCOL) { bad = 1; }
      }
      CHECK(!bad && g_sunk_len == 8u && memcmp(g_sunk, "payload!", 8) == 0,
            "frames: the same frame delivered one byte at a time is identical"); }

    ws_init(&w); w.stage = WS_STAGE_OPEN; g_sunk_len = 0;
    { uint8_t a[64], b[64];
      const size_t al = client_frame(a, WS_OP_BINARY, 0, (const uint8_t *)"abc", 3u, m);
      const size_t bl = client_frame(b, WS_OP_CONT, 1, (const uint8_t *)"def", 3u, m);
      (void)ws_consume(&w, a, al, sink, NULL);
      (void)ws_consume(&w, b, bl, sink, NULL);
      CHECK(g_sunk_len == 6u && memcmp(g_sunk, "abcdef", 6) == 0,
            "frames: a fragmented message reassembles in order"); }

    ws_init(&w); w.stage = WS_STAGE_OPEN;
    { uint8_t u[8] = { 0x82u, 0x03u, 'a', 'b', 'c' };
      CHECK(ws_consume(&w, u, 5u, sink, NULL) == WS_ERR_PROTOCOL,
            "frames: an UNMASKED client frame fails the connection (RFC 6455 5.1)"); }

    ws_init(&w); w.stage = WS_STAGE_OPEN;
    fl = client_frame(f, 0x1u, 1, (const uint8_t *)"hi", 2u, m);
    CHECK(ws_consume(&w, f, fl, sink, NULL) == WS_ERR_PROTOCOL,
          "frames: a TEXT frame is refused -- this carries binary only");

    ws_init(&w); w.stage = WS_STAGE_OPEN;
    fl = client_frame(f, WS_OP_BINARY, 1, (const uint8_t *)"hi", 2u, m); f[0] = (uint8_t)(f[0] | 0x40u);
    CHECK(ws_consume(&w, f, fl, sink, NULL) == WS_ERR_PROTOCOL,
          "frames: a frame with an RSV bit set is refused (no extensions)");

    ws_init(&w); w.stage = WS_STAGE_OPEN;
    fl = client_frame(f, WS_OP_CONT, 1, (const uint8_t *)"hi", 2u, m);
    CHECK(ws_consume(&w, f, fl, sink, NULL) == WS_ERR_PROTOCOL,
          "frames: a continuation with no message open is refused");

    /* A Ping is answered, and its payload never reaches the protocol stream. */
    ws_init(&w); w.stage = WS_STAGE_OPEN; g_sunk_len = 0;
    fl = client_frame(f, WS_OP_PING, 1, (const uint8_t *)"hi", 2u, m);
    (void)ws_consume(&w, f, fl, sink, NULL);
    CHECK(w.reply_len == 4u && w.reply[0] == (0x80u | WS_OP_PONG) && w.reply[1] == 2u &&
          memcmp(w.reply + 2, "hi", 2) == 0,
          "frames: a Ping is answered with a Pong carrying the same payload");
    CHECK(g_sunk_len == 0u, "frames: a CONTROL payload never reaches the protocol stream");

    ws_init(&w); w.stage = WS_STAGE_OPEN;
    { uint8_t cp[2] = { 0x03u, 0xe8u };
      fl = client_frame(f, WS_OP_CLOSE, 1, cp, 2u, m);
      (void)ws_consume(&w, f, fl, sink, NULL);
      CHECK(w.stage == WS_STAGE_CLOSED && w.reply[0] == (0x80u | WS_OP_CLOSE),
            "frames: a Close is echoed and closes the stage"); }

    /* V4-184, F262: control replies queue behind one another. A second
     * control frame that arrived while the first reply was unsent was dropped
     * whole: of two Pings in one read only the first was answered, and a
     * Close behind a Ping got no echo at all. */
    ws_init(&w); w.stage = WS_STAGE_OPEN; g_sunk_len = 0;
    { uint8_t two[2 * (WS_HDR_MAX + 2u)];
      size_t l1 = client_frame(two, WS_OP_PING, 1, (const uint8_t *)"A1", 2u, m);
      size_t l2 = client_frame(two + l1, WS_OP_PING, 1, (const uint8_t *)"B2", 2u, m);
      (void)ws_consume(&w, two, l1 + l2, sink, NULL);
      CHECK(w.reply_len == 8u && w.reply_sent == 0u &&
            w.reply[0] == (0x80u | WS_OP_PONG) && memcmp(w.reply + 2, "A1", 2) == 0 &&
            w.reply[4] == (0x80u | WS_OP_PONG) && memcmp(w.reply + 6, "B2", 2) == 0,
            "frames: two Pings in one read are answered with two Pongs, in order (F262)"); }
    ws_init(&w); w.stage = WS_STAGE_OPEN;
    { uint8_t two[2 * (WS_HDR_MAX + 2u)]; uint8_t cp[2] = { 0x03u, 0xe8u };
      size_t l1 = client_frame(two, WS_OP_PING, 1, (const uint8_t *)"A1", 2u, m);
      size_t l2 = client_frame(two + l1, WS_OP_CLOSE, 1, cp, 2u, m);
      (void)ws_consume(&w, two, l1 + l2, sink, NULL);
      CHECK(w.stage == WS_STAGE_CLOSED && w.reply_len == 8u &&
            w.reply[0] == (0x80u | WS_OP_PONG) &&
            w.reply[4] == (0x80u | WS_OP_CLOSE) && w.reply[5] == 2u && w.reply[6] == 0x03u && w.reply[7] == 0xe8u,
            "frames: a Close behind a Ping is echoed after the Pong (F262)"); }
    /* The buffer is bounded: Pings of the largest size, sent faster than
     * their Pongs are written, are answered while there is room and then
     * dropped -- but room for a Close echo is always kept. */
    ws_init(&w); w.stage = WS_STAGE_OPEN;
    { uint8_t big[WS_CTRL_MAX]; uint8_t fr[WS_HDR_MAX + WS_CTRL_MAX]; uint8_t cp[2] = { 0x03u, 0xe9u };
      memset(big, 'P', sizeof big);
      int ok_all = 1;
      for (int k = 0; k < 6; k++) {
          size_t l = client_frame(fr, WS_OP_PING, 1, big, sizeof big, m);
          ok_all = ok_all && ws_consume(&w, fr, l, sink, NULL) != WS_ERR_PROTOCOL;
      }
      /* Two maximum Pongs are 254 bytes of 274. A 14-byte Ping's Pong (16)
       * leaves exactly the 4 a Close echo needs; a 1-byte Ping's Pong (3)
       * would then fit the buffer but not leave them, and is dropped. */
      size_t l = client_frame(fr, WS_OP_PING, 1, big, 14u, m);
      ok_all = ok_all && ws_consume(&w, fr, l, sink, NULL) != WS_ERR_PROTOCOL;
      l = client_frame(fr, WS_OP_PING, 1, big, 1u, m);
      ok_all = ok_all && ws_consume(&w, fr, l, sink, NULL) != WS_ERR_PROTOCOL;
      const size_t before = w.reply_len;
      l = client_frame(fr, WS_OP_CLOSE, 1, cp, 2u, m);
      (void)ws_consume(&w, fr, l, sink, NULL);
      CHECK(ok_all && before == 2u * (2u + WS_CTRL_MAX) + 16u && before == sizeof w.reply - WS_CLOSE_ECHO_MAX,
            "frames: unsent Pongs fill the buffer up to the room a Close echo needs, and no further (F262)");
      CHECK(w.stage == WS_STAGE_CLOSED && w.reply_len == before + 4u &&
            w.reply[before] == (0x80u | WS_OP_CLOSE) && w.reply[before + 3u] == 0xe9u,
            "frames: with the buffer that full the Close is still echoed (F262)"); }
    /* A reply partly written keeps its unsent tail in front of the next one. */
    ws_init(&w); w.stage = WS_STAGE_OPEN;
    fl = client_frame(f, WS_OP_PING, 1, (const uint8_t *)"hi", 2u, m);
    (void)ws_consume(&w, f, fl, sink, NULL);
    w.reply_sent = 3u;                       /* one byte of the Pong left */
    fl = client_frame(f, WS_OP_PING, 1, (const uint8_t *)"yo", 2u, m);
    (void)ws_consume(&w, f, fl, sink, NULL);
    CHECK(w.reply_len - w.reply_sent == 5u && w.reply[w.reply_sent] == 'i' &&
          w.reply[w.reply_sent + 1u] == (0x80u | WS_OP_PONG) && memcmp(w.reply + w.reply_sent + 3u, "yo", 2) == 0,
          "frames: a Pong queued behind a half-written one follows its last byte (F262)");

    /* The sink's bound is the caller's, and refusing it is terminal. */
    ws_init(&w); w.stage = WS_STAGE_OPEN; g_sunk_len = sizeof g_sunk - 2u;
    fl = client_frame(f, WS_OP_BINARY, 1, (const uint8_t *)"payload!", 8u, m);
    CHECK(ws_consume(&w, f, fl, sink, NULL) == WS_ERR_PROTOCOL,
          "frames: a sink refusal fails the connection (AUTHD_FRAME_MAX, upstream)");
    g_sunk_len = 0;
}

/* ------------------------------------------- the upgrade across two reads */

/* The request arriving in more than one read is what a real network does the
 * moment it crosses a segment boundary. It poisoned the connection until
 * V4-10a, because conn_io_next_frame() -- which the event loop calls after
 * EVERY read -- interpreted the buffered "GET " as a 1195725856-byte frame
 * length. Every hand-written test wrote the request in one write() and passed;
 * fuzz_ws found it on its first run. */
static void test_split_upgrade(void)
{
    static const char req[] =
        "GET /authd/v1?state=xy HTTP/1.1\r\nHost: authd\r\nUpgrade: websocket\r\n"
        "Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
        "Sec-WebSocket-Version: 13\r\n\r\n";
    const size_t n = sizeof req - 1u;

    /* V4-294, F497: EVERY offset, as the message says and F50's register row
     * claims. It was one in seven, and none fell inside the final CRLFCRLF,
     * where a split is most likely to break the end-of-headers search. */
    /* V4-358 (F763): nothing pushed is nothing done, in the upgrade as
     * anywhere. It reached memcpy with a null pointer, which UBSan refuses. */
    { static conn_io_t io0;
      conn_io_reset(&io0);
      conn_io_set_mode(&io0, CONN_IO_MODE_WS);
      CHECK(conn_io_push(&io0, NULL, 0u) == CONN_IO_OK && conn_io_pending(&io0) == 0u,
            "upgrade: a push of no bytes while the request is awaited is accepted and does nothing (F763)"); }
    for (size_t split = 1u; split < n; split++) {
        static conn_io_t io;
        conn_io_reset(&io);
        conn_io_set_mode(&io, CONN_IO_MODE_WS);

        int poisoned = 0;
        if (conn_io_push(&io, (const uint8_t *)req, split) != CONN_IO_OK) { poisoned = 1; }
        /* what the event loop does after every read */
        const uint8_t *p = NULL; size_t len = 0;
        (void)conn_io_next_frame(&io, &p, &len);
        if (!poisoned && conn_io_push(&io, (const uint8_t *)req + split, n - split) != CONN_IO_OK) {
            poisoned = 1;
        }
        (void)conn_io_next_frame(&io, &p, &len);

        if (poisoned || io.ws.stage != WS_STAGE_OPEN) {
            char msg[128];
            /* The FAILURE text must carry the same phrase as the success
             * text: the mutation runner greps FAIL: lines for the spec's
             * expectation, so a message that only describes the offset is a
             * mutation that survives for want of a substring (v49d's G12/G14,
             * again). */
            snprintf(msg, sizeof msg,
                     "upgrade: the request completes however it is split across reads "
                     "(failed at offset %zu)", split);
            CHECK(0, msg);
            conn_io_reset(&io);
            return;
        }
        conn_io_reset(&io);
    }
    CHECK(1, "upgrade: the request completes however it is split across reads (every offset)");

    /* The other half of the same story: a peer that pipelines its first frame
     * behind the request, or a proxy that coalesces the two into one write,
     * delivers far more than WS_UPGRADE_MAX in one push while the REQUEST is
     * ~160 bytes. Capping the stream rather than the header block refused it. */
    { static conn_io_t io;
      static uint8_t buf[8192];
      memcpy(buf, req, n);
      size_t off = n;
      /* one binary message carrying a 4-byte-length frame of 6000 bytes */
      static uint8_t inner[6004];
      inner[0] = 0u; inner[1] = 0u; inner[2] = 0x17u; inner[3] = 0x70u;   /* 6000 */
      const uint8_t m[4] = { 0x11u, 0x22u, 0x33u, 0x44u };
      buf[off++] = 0x82u; buf[off++] = (uint8_t)(0x80u | 126u);
      buf[off++] = (uint8_t)((6004u) >> 8); buf[off++] = (uint8_t)(6004u & 0xffu);
      memcpy(buf + off, m, 4u); off += 4u;
      for (size_t i = 0; i < 6004u; i++) { buf[off + i] = (uint8_t)(inner[i] ^ m[i & 3u]); }
      off += 6004u;

      conn_io_reset(&io);
      conn_io_set_mode(&io, CONN_IO_MODE_WS);
      const conn_io_status_t st = conn_io_push(&io, buf, off);
      CHECK(st == CONN_IO_OK && io.ws.stage == WS_STAGE_OPEN,
            "upgrade: an upgrade pipelined with its first frame is accepted in one push");
      const uint8_t *p = NULL; size_t fl = 0;
      CHECK(conn_io_next_frame(&io, &p, &fl) == 1 && fl == 6000u,
            "upgrade: ...and the pipelined frame is delivered intact");
      conn_io_reset(&io); }
}


/* =======================================================================
 * V4-10b: the PROXY v2 preamble, the client address and the rate limiter
 * ======================================================================= */

/* Builds a PROXY v2 preamble into `out`. `cmd_fam` is the two bytes at offsets
 * 12 and 13, so a test can state a version, a command and a family that the
 * happy path never would. Returns the total length. */
static size_t mk_proxy(uint8_t *out, uint8_t ver_cmd, uint8_t fam_proto,
                       const uint8_t *block, size_t block_len,
                       const uint8_t *tlv, size_t tlv_len)
{
    static const uint8_t sig[12] = {
        0x0du, 0x0au, 0x0du, 0x0au, 0x00u, 0x0du, 0x0au, 0x51u, 0x55u, 0x49u, 0x54u, 0x0au };
    memcpy(out, sig, sizeof sig);
    out[12] = ver_cmd;
    out[13] = fam_proto;
    const size_t body = block_len + tlv_len;
    out[14] = (uint8_t)(body >> 8);
    out[15] = (uint8_t)(body & 0xffu);
    if (block_len > 0u) { memcpy(out + 16, block, block_len); }
    if (tlv_len > 0u)   { memcpy(out + 16 + block_len, tlv, tlv_len); }
    return 16u + body;
}

/* V4-245, F351: what a WebSocket connection writes, in order.
 *
 * Two buffers feed the socket: `ws.reply` (the 101, Pongs, the Close echo)
 * and `out` (the reply to a request). F343 let `out` go ahead of the Close
 * echo whenever nothing of `ws.reply` had been sent -- but a 101 not yet
 * sent, or the unsent rest of a Pong, sits in that same buffer AHEAD of the
 * echo. The reply then went out before the 101, or into the middle of a
 * Pong. Only the Close echo waits for the reply; everything queued before it
 * goes first. */
static size_t order_drain(conn_io_t *io, size_t step, uint8_t *to, size_t cap)
{
    size_t n = 0;
    for (int guard = 0; guard < 4096; guard++) {
        size_t have = conn_io_pending(io);
        if (have == 0u) { break; }
        if (have > step) { have = step; }
        if (n + have > cap) { break; }
        memcpy(to + n, conn_io_pending_ptr(io), have);
        conn_io_sent(io, have);
        n += have;
    }
    return n;
}

/* Serves the one request the pushed bytes hold, as the event loop does. */
static int order_serve(conn_io_t *io)
{
    const uint8_t *p = NULL;
    size_t len = 0;
    if (conn_io_next_frame(io, &p, &len) != 1 || len != 5u) { return 0; }
    uint8_t copy[5];
    memcpy(copy, p, sizeof copy);
    conn_io_consume_frame(io);
    return conn_io_queue(io, copy, sizeof copy) == CONN_IO_OK;
}

static void test_reply_order(void)
{
    static const char UP[] =
        "GET /authd/v1 HTTP/1.1\r\nHost: authd\r\nUpgrade: websocket\r\n"
        "Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
        "Sec-WebSocket-Version: 13\r\n\r\n";
    static const uint8_t PING[]  = { 0x89u, 0x81u, 0, 0, 0, 0, 'P' };
    static const uint8_t DATA[]  = { 0x82u, 0x89u, 0, 0, 0, 0, 0, 0, 0, 5, 'A', 'A', 'A', 'A', 'A' };
    static const uint8_t CLOSE[] = { 0x88u, 0x82u, 0, 0, 0, 0, 0x03u, 0xe8u };
    static const uint8_t PONG[]  = { 0x8au, 0x01u, 'P' };
    static const uint8_t REPLY[] = { 0x82u, 0x09u, 0, 0, 0, 5, 'A', 'A', 'A', 'A', 'A' };
    static const uint8_t ECHO[]  = { 0x88u, 0x02u, 0x03u, 0xe8u };
    static conn_io_t io;
    uint8_t in[512], wire[1024], want[64];
    size_t il, wl, hl;

    /* The upgrade, a request and a Close in one read. */
    for (size_t step = 1u; step <= 64u; step += 7u) {
        conn_io_reset(&io);
        conn_io_set_mode(&io, CONN_IO_MODE_WS);
        il = 0;
        memcpy(in + il, UP, sizeof UP - 1u); il += sizeof UP - 1u;
        memcpy(in + il, DATA, sizeof DATA);  il += sizeof DATA;
        memcpy(in + il, CLOSE, sizeof CLOSE); il += sizeof CLOSE;
        const int fed = conn_io_push(&io, in, il) == CONN_IO_OK && order_serve(&io);
        wl = order_drain(&io, step, wire, sizeof wire);
        hl = 0;
        for (size_t i = 0; i + 4u <= wl && hl == 0u; i++) {
            if (memcmp(wire + i, "\r\n\r\n", 4) == 0) { hl = i + 4u; }
        }
        memcpy(want, REPLY, sizeof REPLY);
        memcpy(want + sizeof REPLY, ECHO, sizeof ECHO);
        CHECK(fed && wl > 12u && memcmp(wire, "HTTP/1.1 101", 12) == 0,
              "order: an upgrade, a request and a Close in one read: the 101 is the first thing written (F351)");
        CHECK(fed && hl != 0u && wl - hl == sizeof REPLY + sizeof ECHO &&
                  memcmp(wire + hl, want, sizeof REPLY + sizeof ECHO) == 0,
              "order: and behind the 101 come the reply and then the Close echo, nothing else (F351)");
    }

    /* The same with a Ping ahead of the request: the Pong was queued before
     * the Close, so it is not held back with it. */
    conn_io_reset(&io);
    conn_io_set_mode(&io, CONN_IO_MODE_WS);
    il = 0;
    memcpy(in + il, UP, sizeof UP - 1u); il += sizeof UP - 1u;
    memcpy(in + il, PING, sizeof PING);  il += sizeof PING;
    memcpy(in + il, DATA, sizeof DATA);  il += sizeof DATA;
    memcpy(in + il, CLOSE, sizeof CLOSE); il += sizeof CLOSE;
    {
        const int fed = conn_io_push(&io, in, il) == CONN_IO_OK && order_serve(&io);
        wl = order_drain(&io, 5u, wire, sizeof wire);
        hl = 0;
        for (size_t i = 0; i + 4u <= wl && hl == 0u; i++) {
            if (memcmp(wire + i, "\r\n\r\n", 4) == 0) { hl = i + 4u; }
        }
        memcpy(want, PONG, sizeof PONG);
        memcpy(want + sizeof PONG, REPLY, sizeof REPLY);
        memcpy(want + sizeof PONG + sizeof REPLY, ECHO, sizeof ECHO);
        CHECK(fed && hl != 0u && memcmp(wire, "HTTP/1.1 101", 12) == 0 &&
                  wl - hl == sizeof PONG + sizeof REPLY + sizeof ECHO &&
                  memcmp(wire + hl, want, sizeof PONG + sizeof REPLY + sizeof ECHO) == 0,
              "order: with a Ping ahead of the request the wire is 101, Pong, reply, Close echo (F351)");
    }

    /* A Pong partly written when a request and a Close arrive: the rest of
     * the Pong first. The reply used to be written into the middle of it. */
    conn_io_reset(&io);
    conn_io_set_mode(&io, CONN_IO_MODE_WS);
    {
        int fed = conn_io_push(&io, (const uint8_t *)UP, sizeof UP - 1u) == CONN_IO_OK;
        (void)order_drain(&io, 64u, wire, sizeof wire);
        fed = fed && conn_io_push(&io, PING, sizeof PING) == CONN_IO_OK && conn_io_pending(&io) == sizeof PONG;
        wl = 0;
        if (fed) {
            memcpy(wire, conn_io_pending_ptr(&io), 2u);
            conn_io_sent(&io, 2u);
            wl = 2u;
        }
        il = 0;
        memcpy(in + il, DATA, sizeof DATA);  il += sizeof DATA;
        memcpy(in + il, CLOSE, sizeof CLOSE); il += sizeof CLOSE;
        fed = fed && conn_io_push(&io, in, il) == CONN_IO_OK && order_serve(&io);
        wl += order_drain(&io, 1u, wire + wl, sizeof wire - wl);
        memcpy(want, PONG, sizeof PONG);
        memcpy(want + sizeof PONG, REPLY, sizeof REPLY);
        memcpy(want + sizeof PONG + sizeof REPLY, ECHO, sizeof ECHO);
        CHECK(fed && wl == sizeof PONG + sizeof REPLY + sizeof ECHO &&
                  memcmp(wire, want, sizeof PONG + sizeof REPLY + sizeof ECHO) == 0,
              "order: a Pong partly written is finished before the reply to a request that came with a Close (F351)");
    }

    /* A Close echo already being written is finished: nothing is ever put
     * inside a frame. (The loop serves a request before it writes, so this
     * order of calls is the harness's, not the daemon's.) */
    conn_io_reset(&io);
    conn_io_set_mode(&io, CONN_IO_MODE_WS);
    {
        int fed = conn_io_push(&io, (const uint8_t *)UP, sizeof UP - 1u) == CONN_IO_OK;
        (void)order_drain(&io, 64u, wire, sizeof wire);
        il = 0;
        memcpy(in + il, DATA, sizeof DATA);  il += sizeof DATA;
        memcpy(in + il, CLOSE, sizeof CLOSE); il += sizeof CLOSE;
        fed = fed && conn_io_push(&io, in, il) == CONN_IO_OK && conn_io_pending(&io) == sizeof ECHO;
        wl = 0;
        if (fed) {
            memcpy(wire, conn_io_pending_ptr(&io), 1u);
            conn_io_sent(&io, 1u);
            wl = 1u;
        }
        fed = fed && order_serve(&io);
        wl += order_drain(&io, 3u, wire + wl, sizeof wire - wl);
        memcpy(want, ECHO, sizeof ECHO);
        memcpy(want + sizeof ECHO, REPLY, sizeof REPLY);
        CHECK(fed && wl == sizeof ECHO + sizeof REPLY && memcmp(wire, want, sizeof ECHO + sizeof REPLY) == 0,
              "order: a Close echo already begun is written whole before anything else");
    }

    /* A refusal replaces everything queued, the mark of a queued Close with
     * it: the 429 is not a Close echo and waits for nothing. */
    conn_io_reset(&io);
    conn_io_set_mode(&io, CONN_IO_MODE_WS);
    il = 0;
    memcpy(in + il, UP, sizeof UP - 1u); il += sizeof UP - 1u;
    memcpy(in + il, CLOSE, sizeof CLOSE); il += sizeof CLOSE;
    {
        const int fed = conn_io_push(&io, in, il) == CONN_IO_OK && io.ws.close_queued == 1u;
        /* Read before the drain: a buffer written out whole clears the
         * mark by itself. */
        const int refused = conn_io_ws_refuse(&io, 429u) == CONN_IO_OK && io.ws.close_queued == 0u;
        wl = order_drain(&io, 9u, wire, sizeof wire);
        CHECK(fed && refused && wl > 12u && memcmp(wire, "HTTP/1.1 429", 12) == 0 &&
                  memcmp(wire + wl - 4u, "\r\n\r\n", 4) == 0,
              "order: a refusal after an upgrade and a Close in one read is the 429 alone, with no Close marked");
    }
}

static const uint8_t V4BLOCK[12] = {
    203u, 0u, 113u, 7u,        /* source */
    10u, 0u, 0u, 1u,           /* destination */
    0x9cu, 0x40u, 0x00u, 0x50u /* ports */
};
static const uint8_t V6BLOCK[36] = {
    0x20,0x01,0x0d,0xb8,0,0,0,0, 0,0,0,0,0,0,0,0x01,      /* source 2001:db8::1 */
    0x20,0x01,0x0d,0xb8,0,0,0,0, 0,0,0,0,0,0,0,0x02,      /* destination */
    0x9cu, 0x40u, 0x00u, 0x50u
};

static void test_proxy_parse(void)
{
    proxy_v2_t p;
    uint8_t buf[512];
    size_t used = 0, n;

    /* A well-formed IPv4 PROXY header, in one go. */
    proxy_v2_init(&p);
    n = mk_proxy(buf, 0x21u, 0x11u, V4BLOCK, sizeof V4BLOCK, NULL, 0u);
    CHECK(proxy_v2_consume(&p, buf, n, &used) == PROXY_V2_OK && used == n &&
          p.addr.family == 4u && memcmp(p.addr.addr, V4BLOCK, 4) == 0,
          "proxy: an IPv4 PROXY header yields the source address");

    { char s[AUTHD_ADDR_STR_MAX];
      authd_addr_str(&p.addr, s, sizeof s);
      CHECK(strcmp(s, "203.0.113.7") == 0, "proxy: the address renders as 203.0.113.7"); }

    /* IPv6, and the /64 key -- the reason a full-address key would be useless. */
    proxy_v2_init(&p);
    n = mk_proxy(buf, 0x21u, 0x21u, V6BLOCK, sizeof V6BLOCK, NULL, 0u);
    CHECK(proxy_v2_consume(&p, buf, n, &used) == PROXY_V2_OK && p.addr.family == 6u &&
          memcmp(p.addr.addr, V6BLOCK, 16) == 0,
          "proxy: an IPv6 PROXY header yields the source address");
    { uint8_t k[16];
      CHECK(authd_addr_key(&p.addr, k) == 8u && memcmp(k, V6BLOCK, 8) == 0,
            "proxy: an IPv6 address is rate-limited on its /64, not its full 128 bits"); }
    { authd_addr_t v4 = { 4u, { 1u, 2u, 3u, 4u } };
      uint8_t k[16];
      CHECK(authd_addr_key(&v4, k) == 4u && memcmp(k, "\x01\x02\x03\x04", 4) == 0,
            "proxy: an IPv4 address is rate-limited on all four of its bytes"); }

    /* F202 (V4-114): a proxy on a dual-stack socket may report an IPv4 client
     * as ::ffff:a.b.c.d in an AF_INET6 block. Its first eight bytes are zero
     * for EVERY IPv4 client, so keyed as an IPv6 /64 they would all share one
     * bucket. The parser hands such an address on as the IPv4 address it is. */
    { static const uint8_t M1[36] = {
          0,0,0,0,0,0,0,0, 0,0,0xff,0xff, 203u,0u,113u,7u,       /* ::ffff:203.0.113.7 */
          0,0,0,0,0,0,0,0, 0,0,0xff,0xff, 10u,0u,0u,1u,
          0x9cu, 0x40u, 0x00u, 0x50u };
      uint8_t m2[36];
      memcpy(m2, M1, sizeof m2);
      m2[12] = 198u; m2[13] = 51u; m2[14] = 100u; m2[15] = 9u;   /* ::ffff:198.51.100.9 */
      proxy_v2_t q;
      uint8_t k1[16], k2[16];
      proxy_v2_init(&p);
      n = mk_proxy(buf, 0x21u, 0x21u, M1, sizeof M1, NULL, 0u);
      const proxy_v2_status_t s1 = proxy_v2_consume(&p, buf, n, &used);
      proxy_v2_init(&q);
      n = mk_proxy(buf, 0x21u, 0x21u, m2, sizeof m2, NULL, 0u);
      const proxy_v2_status_t s2 = proxy_v2_consume(&q, buf, n, &used);
      const size_t l1 = authd_addr_key(&p.addr, k1), l2 = authd_addr_key(&q.addr, k2);
      CHECK(s1 == PROXY_V2_OK && s2 == PROXY_V2_OK && l1 == l2 && l1 != 0u &&
            memcmp(k1, k2, l1) != 0,
            "proxy: two IPv4 clients reported as IPv4-mapped IPv6 do not share a rate-limit bucket (F202)");
      CHECK(p.addr.family == 4u && memcmp(p.addr.addr, "\xcb\x00\x71\x07", 4) == 0 &&
            l1 == 4u && memcmp(k1, V4BLOCK, 4) == 0,
            "proxy: ::ffff:203.0.113.7 is the IPv4 client 203.0.113.7, with the key its plain form has (F202)");
      { char s[AUTHD_ADDR_STR_MAX];
        authd_addr_str(&p.addr, s, sizeof s);
        CHECK(strcmp(s, "203.0.113.7") == 0,
              "proxy: an IPv4-mapped source renders as 203.0.113.7 (F202)"); }
      /* The neighbours of the mapped prefix stay IPv6: ::fffe:... and a
       * non-zero high half are not IPv4 clients. */
      uint8_t nb[36];
      memcpy(nb, M1, sizeof nb); nb[11] = 0xfeu;
      proxy_v2_init(&q);
      n = mk_proxy(buf, 0x21u, 0x21u, nb, sizeof nb, NULL, 0u);
      CHECK(proxy_v2_consume(&q, buf, n, &used) == PROXY_V2_OK && q.addr.family == 6u,
            "proxy: ::fffe:... is not IPv4-mapped and stays IPv6 (F202)");
      memcpy(nb, M1, sizeof nb); nb[0] = 0x20u;
      proxy_v2_init(&q);
      n = mk_proxy(buf, 0x21u, 0x21u, nb, sizeof nb, NULL, 0u);
      CHECK(proxy_v2_consume(&q, buf, n, &used) == PROXY_V2_OK && q.addr.family == 6u &&
            authd_addr_key(&q.addr, k2) == 8u,
            "proxy: an address that only ends like a mapped one stays IPv6, keyed on its /64 (F202)"); }

    /* TLVs are skipped by length and never walked. */
    proxy_v2_init(&p);
    { uint8_t tlv[40];
      memset(tlv, 0xabu, sizeof tlv);
      n = mk_proxy(buf, 0x21u, 0x11u, V4BLOCK, sizeof V4BLOCK, tlv, sizeof tlv);
      CHECK(proxy_v2_consume(&p, buf, n, &used) == PROXY_V2_OK && used == n &&
            p.addr.family == 4u,
            "proxy: TLVs after the address block are skipped, not interpreted"); }

    /* LOCAL is a health check: well-formed, and NO client address. */
    proxy_v2_init(&p);
    n = mk_proxy(buf, 0x20u, 0x00u, NULL, 0u, NULL, 0u);
    CHECK(proxy_v2_consume(&p, buf, n, &used) == PROXY_V2_NO_ADDR && p.addr.family == 0u,
          "proxy: a LOCAL command is well-formed and carries NO client address");

    /* AF_UNIX likewise -- structurally fine, nothing to rate-limit. */
    proxy_v2_init(&p);
    { uint8_t blk[216];
      memset(blk, 0x41u, sizeof blk);
      n = mk_proxy(buf, 0x21u, 0x31u, blk, sizeof blk, NULL, 0u);
      CHECK(proxy_v2_consume(&p, buf, n, &used) == PROXY_V2_NO_ADDR && p.addr.family == 0u,
            "proxy: an AF_UNIX PROXY header carries no client address"); }

    /* Every refusal. */
    proxy_v2_init(&p);
    n = mk_proxy(buf, 0x21u, 0x11u, V4BLOCK, sizeof V4BLOCK, NULL, 0u);
    buf[3] ^= 0xffu;
    CHECK(proxy_v2_consume(&p, buf, n, &used) == PROXY_V2_ERR,
          "proxy: a header whose signature is wrong in ONE byte is refused");

    proxy_v2_init(&p);
    n = mk_proxy(buf, 0x31u, 0x11u, V4BLOCK, sizeof V4BLOCK, NULL, 0u);
    CHECK(proxy_v2_consume(&p, buf, n, &used) == PROXY_V2_ERR,
          "proxy: version 3 is refused");

    proxy_v2_init(&p);
    n = mk_proxy(buf, 0x22u, 0x11u, V4BLOCK, sizeof V4BLOCK, NULL, 0u);
    CHECK(proxy_v2_consume(&p, buf, n, &used) == PROXY_V2_ERR,
          "proxy: a command other than LOCAL or PROXY is refused");

    /* A family whose address block does not fit the body the header declared:
     * truncation wearing a valid length. */
    proxy_v2_init(&p);
    n = mk_proxy(buf, 0x21u, 0x11u, V4BLOCK, sizeof V4BLOCK, NULL, 0u);
    buf[15] = 0x08u;                     /* claims 8 bytes for a 12-byte family */
    CHECK(proxy_v2_consume(&p, buf, n, &used) == PROXY_V2_ERR,
          "proxy: an IPv4 header declaring a body too short for its address block is refused");

    /* A declared body over the ceiling: a 16-bit length must not decide how
     * long a connection may occupy a slot saying nothing. */
    proxy_v2_init(&p);
    n = mk_proxy(buf, 0x21u, 0x11u, V4BLOCK, sizeof V4BLOCK, NULL, 0u);
    buf[14] = 0xffu; buf[15] = 0xffu;
    CHECK(proxy_v2_consume(&p, buf, n, &used) == PROXY_V2_ERR,
          "proxy: a declared body length over PROXY_V2_LEN_MAX is refused");

    /* A truncated header is NEED_MORE, never a verdict. */
    proxy_v2_init(&p);
    n = mk_proxy(buf, 0x21u, 0x11u, V4BLOCK, sizeof V4BLOCK, NULL, 0u);
    CHECK(proxy_v2_consume(&p, buf, n - 1u, &used) == PROXY_V2_NEED_MORE &&
          p.addr.family == 0u,
          "proxy: a truncated preamble is NEED_MORE and establishes nothing");

    /* Split at EVERY offset: the property a real network forces and the one
     * that cost V4-10a its highest finding on the HTTP side. */
    { uint8_t tlv[24];
      memset(tlv, 0x5au, sizeof tlv);
      const size_t total = mk_proxy(buf, 0x21u, 0x11u, V4BLOCK, sizeof V4BLOCK, tlv, sizeof tlv);
      int bad_at = -1;
      for (size_t split = 1u; split < total && bad_at < 0; split++) {
          proxy_v2_t q;
          proxy_v2_init(&q);
          size_t u1 = 0, u2 = 0;
          const proxy_v2_status_t s1 = proxy_v2_consume(&q, buf, split, &u1);
          if (s1 != PROXY_V2_NEED_MORE && s1 != PROXY_V2_OK) { bad_at = (int)split; break; }
          const proxy_v2_status_t s2 = proxy_v2_consume(&q, buf + u1, total - u1, &u2);
          const proxy_v2_status_t fin = (s1 == PROXY_V2_OK) ? s1 : s2;
          if (fin != PROXY_V2_OK || q.addr.family != 4u ||
              memcmp(q.addr.addr, V4BLOCK, 4) != 0) {
              bad_at = (int)split;
          }
      }
      if (bad_at >= 0) {
          char msg[160];
          snprintf(msg, sizeof msg,
                   "proxy: the preamble completes however it is split across reads "
                   "(failed at offset %d)", bad_at);
          CHECK(0, msg);
      } else {
          CHECK(1, "proxy: the preamble completes however it is split across reads (every offset)");
      } }
}

/* The preamble, the upgrade and the first frame down one conn_io, including
 * the event loop's habit of calling conn_io_next_frame after every read. The
 * signature begins "\r\n\r\n" = 218,893,066 as a length, so this is the F50
 * trap wearing a different hat. */
static void test_proxy_pipeline(void)
{
    static const char req[] =
        "GET /authd/v1?state=pq HTTP/1.1\r\nHost: authd\r\nUpgrade: websocket\r\n"
        "Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
        "Sec-WebSocket-Version: 13\r\n\r\n";
    static uint8_t wire[1024];
    size_t total = mk_proxy(wire, 0x21u, 0x11u, V4BLOCK, sizeof V4BLOCK, NULL, 0u);
    memcpy(wire + total, req, sizeof req - 1u);
    total += sizeof req - 1u;
    /* one masked binary message carrying a 4-byte-length frame of 3 bytes */
    { const uint8_t m[4] = { 0xa1u, 0xb2u, 0xc3u, 0xd4u };
      const uint8_t inner[7] = { 0u, 0u, 0u, 3u, 'a', 'b', 'c' };
      wire[total++] = 0x82u;
      wire[total++] = (uint8_t)(0x80u | 7u);
      memcpy(wire + total, m, 4u); total += 4u;
      for (size_t i = 0; i < 7u; i++) { wire[total + i] = (uint8_t)(inner[i] ^ m[i & 3u]); }
      total += 7u; }

    int bad_at = -1;
    for (size_t split = 1u; split < total && bad_at < 0; split++) {
        static conn_io_t io;
        conn_io_reset(&io);
        conn_io_set_mode(&io, CONN_IO_MODE_WS);
        conn_io_set_proxy(&io, 1);

        const uint8_t *p = NULL; size_t fl = 0;
        int ok = (conn_io_push(&io, wire, split) == CONN_IO_OK);
        (void)conn_io_next_frame(&io, &p, &fl);      /* what the loop does after every read */
        if (ok) { ok = (conn_io_push(&io, wire + split, total - split) == CONN_IO_OK); }
        if (ok) {
            ok = conn_io_proxy_settled(&io) &&
                 conn_io_client_addr(&io)->family == 4u &&
                 memcmp(conn_io_client_addr(&io)->addr, V4BLOCK, 4) == 0 &&
                 io.ws.stage == WS_STAGE_OPEN &&
                 conn_io_next_frame(&io, &p, &fl) == 1 && fl == 3u &&
                 memcmp(p, "abc", 3) == 0;
        }
        if (!ok) { bad_at = (int)split; }
        conn_io_reset(&io);
    }
    if (bad_at >= 0) {
        char msg[176];
        snprintf(msg, sizeof msg,
                 "proxy: preamble, upgrade and first frame survive any split and the "
                 "address arrives intact (failed at offset %d)", bad_at);
        CHECK(0, msg);
    } else {
        CHECK(1, "proxy: preamble, upgrade and first frame survive any split and the "
                 "address arrives intact (every offset)");
    }

    /* A connection with no preamble at all: the GET is read as a PROXY header,
     * fails its signature, and the connection is poisoned. Req 12, fail closed. */
    { static conn_io_t io;
      conn_io_reset(&io);
      conn_io_set_mode(&io, CONN_IO_MODE_WS);
      conn_io_set_proxy(&io, 1);
      CHECK(conn_io_push(&io, (const uint8_t *)req, sizeof req - 1u) == CONN_IO_ERR_PROTOCOL,
            "proxy: a connection that sends no preamble is refused before any HTTP is parsed");
      conn_io_reset(&io); }

    /* The refusal response, rendered. */
    { static conn_io_t io;
      conn_io_reset(&io);
      conn_io_set_mode(&io, CONN_IO_MODE_WS);
      conn_io_set_proxy(&io, 1);
      CHECK(conn_io_ws_refuse(&io, 429u) == CONN_IO_OK &&
            conn_io_pending(&io) > 0u &&
            memcmp(conn_io_pending_ptr(&io), "HTTP/1.1 429 Too Many Requests\r\n", 32) == 0,
            "proxy: a rate-limited connection is answered with HTTP 429");
      conn_io_reset(&io);
      conn_io_set_mode(&io, CONN_IO_MODE_WS);
      CHECK(conn_io_ws_refuse(&io, 503u) == CONN_IO_OK &&
            memcmp(conn_io_pending_ptr(&io), "HTTP/1.1 503 Service Unavailable\r\n", 34) == 0,
            "proxy: a limiter with no room to track an address answers 503, not 429");
      conn_io_reset(&io); }
}

/* ------------------------------------------------- end to end, in process */

static void enroll_direct(h_daemon_t *d, const uint8_t *handle, size_t hl, mldsa_keypair_t *kp)
{
    CHECK(mldsa_keypair_generate(kp) == 0, "fixture: device key");
    (void)store_add_user(d->store, U1, sizeof U1, STORE_ROLE_USER);
    CHECK(store_enroll_device(d->store, handle, hl, U1, sizeof U1,
                              kp->public_key, "site", "test", NULL, 0) == STORE_OK,
          "fixture: enroll");
}

static void test_login_over_ws(void)
{
    h_daemon_t d;
    CHECK(h_start(&d, g_dir, "ws.sqlite3", 1) == 0, "e2e: daemon starts with both listeners");

    mldsa_keypair_t kp;
    enroll_direct(&d, HANDLE1, sizeof HANDLE1, &kp);

    /* The same client code, the same daemon, two transports. */
    h_client_t raw, wsc;
    uint8_t code_raw[32], code_ws[32];
    CHECK(h_login(&d, &raw, HANDLE1, sizeof HANDLE1, &kp) == 0,
          "e2e: a login over the RAW tunnel listener succeeds");
    CHECK(h_get_login_code(&d, &raw, code_raw) == 0, "e2e: the raw login yields a code");
    h_client_close(&raw);

    CHECK(h_login_on(&d, &wsc, HANDLE1, sizeof HANDLE1, &kp, "st8") == 0,
          "e2e: a login over the WEBSOCKET listener succeeds -- the same handshake");
    CHECK(h_get_login_code(&d, &wsc, code_ws) == 0, "e2e: the WebSocket login yields a code");
    CHECK(memcmp(code_raw, code_ws, 32) != 0, "e2e: the two codes are different (they are random)");

    /* Req 5: the code is bound to SHA-256(state). The raw listener binds the
     * empty string; the WebSocket one binds what the URL carried. */
    char uh[160], req[512], resp[8192], hex[80];
    h_hex(uh, sizeof uh, U1, sizeof U1);
    const int site = h_dial_unix(d.site_path);
    CHECK(site >= 0, "e2e: connect to site.sock");

    h_hex(hex, sizeof hex, code_ws, 32u);
    { char sh[16]; h_hex(sh, sizeof sh, (const uint8_t *)"st8", 3u);
      snprintf(req, sizeof req, "EXCHANGE code=%s state=%s", hex, "6162");   /* "ab", the wrong one */
      CHECK(h_local_cmd(&d, site, req, resp, sizeof resp) == 0 &&
            strncmp(resp, "ERR code=state-mismatch", 23) == 0,
            "e2e: the code is REFUSED against a different state (Req 5, login-CSRF)");
      snprintf(req, sizeof req, "EXCHANGE code=%s state=%s", hex, sh);
      CHECK(h_local_cmd(&d, site, req, resp, sizeof resp) == 0 && strncmp(resp, "OK token=", 9) == 0,
            "e2e: the code is ACCEPTED against the state the URL carried"); }

    /* ...and the raw listener still binds the empty state, unchanged. */
    h_hex(hex, sizeof hex, code_raw, 32u);
    snprintf(req, sizeof req, "EXCHANGE code=%s state=", hex);
    CHECK(h_local_cmd(&d, site, req, resp, sizeof resp) == 0 && strncmp(resp, "OK token=", 9) == 0,
          "e2e: the RAW listener still binds the empty state (V4-8b, unchanged)");

    (void)close(site);
    h_client_close(&wsc);
    mldsa_keypair_free(&kp);
    h_stop(&d);
}

/* ------------------------------------------------------- the limiter alone */

/* V4-321, V4-322: one flood against a table of `n` entries, for the search in
 * test_ratelimit. `sl` addresses each keep a connection open. Then the global
 * budget is spent on new addresses for `bu` hold-times, k tokens to an
 * address: shape 0 takes k from the burst down to 1, a hold-time each; 1 the
 * other way up; 2 a random k an address; 3 as 0, after a second in which
 * nothing is spent and the global bucket fills. Returns how many addresses
 * were refused for the table; with `first_only` it returns at the first, since
 * every refusal at a full table scans all of it and a control needs only one.
 * If more than `gl + 2` admissions succeed in a single millisecond (impossible
 * with a working global bucket whose burst is `gl`), returns `UINT64_MAX`
 * immediately so broken-limiter mutants do not spin (V4-392). */
static uint64_t limiter_flood(uint32_t pm, uint32_t bu, uint32_t gl, uint32_t sl, int shape,
                              ratelimit_entry_t *table, size_t n, uint32_t *x, int first_only)
{
    static ratelimit_t f;
    ratelimit_init(&f, table, n, pm, bu, gl, 4096u, 0u);
    const uint64_t hold = ratelimit_hold_ms(pm);
    uint64_t t = 0;
    uint32_t next = 1u, taken = 0u, kcur = 1u;
    authd_addr_t c = { 4u, { 11u, 0u, 0u, 0u } };
    for (uint32_t s = 0; s < sl; s++) {                    /* the slots: one open connection each */
        c.addr[2] = (uint8_t)(s >> 8); c.addr[3] = (uint8_t)s;
        while (ratelimit_admit(&f, &c, t) == RATELIMIT_DENY_GLOBAL) { t++; }
    }
    if (shape == 3) { t += 1000u; }                        /* the global bucket fills: its burst is spent first */
    c.addr[0] = 10u;
    for (uint32_t ph = 0; ph < bu; ph++) {
        const uint32_t k = (shape == 1) ? ph + 1u : bu - ph;
        for (const uint64_t end = t + hold; t < end; t++) {
            uint32_t ms_admits = 0u;
            for (;;) {
                if (taken == 0u) {
                    *x ^= *x << 13; *x ^= *x >> 17; *x ^= *x << 5;
                    kcur = (shape == 2) ? 1u + *x % bu : k;
                }
                c.addr[1] = (uint8_t)(next >> 16); c.addr[2] = (uint8_t)(next >> 8); c.addr[3] = (uint8_t)next;
                const ratelimit_verdict_t v = ratelimit_admit(&f, &c, t);
                if (first_only && f.denied_table != 0u) { return f.denied_table; }
                if (v != RATELIMIT_ALLOW) { if (v != RATELIMIT_DENY_GLOBAL) { next++; taken = 0u; } break; }
                ratelimit_release(&f, &c);
                if (++ms_admits > gl + 2u) { return UINT64_MAX; }
                if (++taken >= kcur) { taken = 0u; next++; }
            }
        }
    }
    for (int i = 0; i < 3; i++, t++) {                     /* and what the global bucket still holds */
        uint32_t ms_admits = 0u;
        for (;;) {
            next++;
            c.addr[0] = 12u; c.addr[1] = (uint8_t)(next >> 16); c.addr[2] = (uint8_t)(next >> 8); c.addr[3] = (uint8_t)next;
            if (ratelimit_admit(&f, &c, t) != RATELIMIT_ALLOW) { break; }
            ratelimit_release(&f, &c);
            if (++ms_admits > gl + 2u) { return UINT64_MAX; }
        }
    }
    return f.denied_table;
}

static void test_ratelimit(void)
{
    static ratelimit_t r;
    static ratelimit_entry_t rt[RATELIMIT_ENTRIES];
    const authd_addr_t a = { 4u, { 203u, 0u, 113u, 7u } };
    const authd_addr_t b = { 4u, { 203u, 0u, 113u, 8u } };
    const authd_addr_t none = { 0u, { 0 } };

    /* Req 12 again, at the limiter: no address is not a bucket, it is a refusal. */
    ratelimit_init(&r, rt, RATELIMIT_ENTRIES, 5u, 2u, 1000u, 8u, 1000u);
    CHECK(ratelimit_admit(&r, &none, 1000u) == RATELIMIT_DENY_NO_ADDR,
          "limiter: a connection with no client address is refused, not pooled");

    /* The burst, then the exact refill boundary. 5 a minute is one token every
     * 12000 ms, so 11999 must still be empty -- a limiter without a lower
     * bound is a limiter that might just be slow. */
    CHECK(ratelimit_admit(&r, &a, 1000u) == RATELIMIT_ALLOW &&
          ratelimit_admit(&r, &a, 1000u) == RATELIMIT_ALLOW,
          "limiter: the burst is spendable at once");
    CHECK(ratelimit_admit(&r, &a, 1000u) == RATELIMIT_DENY_ADDR,
          "limiter: one more than the burst is refused");
    CHECK(ratelimit_admit(&r, &a, 1000u + 11999u) == RATELIMIT_DENY_ADDR,
          "limiter: at 11999 ms the bucket has NOT yet refilled (5 a minute)");
    CHECK(ratelimit_admit(&r, &a, 1000u + 12000u) == RATELIMIT_ALLOW,
          "limiter: at 12000 ms exactly one token has returned");
    CHECK(ratelimit_admit(&r, &b, 1000u) == RATELIMIT_ALLOW,
          "limiter: a different address has its own bucket");
    CHECK(r.denied_addr == 2u, "limiter: every per-address refusal is counted");

    /* F310: a rate that is not a whole number of milli-tokens a millisecond,
     * asked ten times every millisecond for a minute. The bucket starts with
     * its burst of 10 and earns `rate` in the minute, whoever asks how often;
     * the refusals in between must mint nothing. */
    { static const uint32_t rates[] = { 5u, 61u, 100u, 600u, 1000u, 7777u };
      int exact = 1;
      for (size_t k = 0; k < sizeof rates / sizeof rates[0]; k++) {
          ratelimit_init(&r, rt, RATELIMIT_ENTRIES, rates[k], 10u, 10000u, 8u, 0u);
          uint64_t admitted = 0;
          for (uint64_t ms = 0; ms < 60000u; ms++) {
              for (int j = 0; j < 10; j++) {
                  if (ratelimit_admit(&r, &a, ms) == RATELIMIT_ALLOW) {
                      admitted++;
                      ratelimit_release(&r, &a);
                  }
              }
          }
          /* Never more than the burst and the rate. Less by what the last,
           * unfinished step would have brought: a step is at most 60 ms, so
           * at most rate/1000 tokens (7.8 at the largest rate here), and one
           * more for the token the 60000th millisecond completes. */
          const uint64_t want_hi = 10u + rates[k], want_lo = want_hi - (rates[k] / 1000u + 2u);
          if (admitted < want_lo || admitted > want_hi) {
              printf("  rate %u a minute: admitted %llu in the minute, expected %llu to %llu\n",
                     (unsigned)rates[k], (unsigned long long)admitted,
                     (unsigned long long)want_lo, (unsigned long long)want_hi);
              exact = 0;
          }
      }
      CHECK(exact, "limiter: an address asking ten times a millisecond is admitted its burst and its rate, "
                   "at rates that do and do not divide the minute (F310)"); }
    /* ...and the boundary at such a rate: 100 a minute is one token every 600 ms. */
    ratelimit_init(&r, rt, RATELIMIT_ENTRIES, 100u, 1u, 10000u, 8u, 0u);
    CHECK(ratelimit_admit(&r, &a, 0u) == RATELIMIT_ALLOW, "limiter: 100 a minute, the burst of one");
    ratelimit_release(&r, &a);
    { int early = 0;
      for (uint64_t ms = 0; ms < 600u; ms++) {
          if (ratelimit_admit(&r, &a, ms) == RATELIMIT_ALLOW) { early = 1; ratelimit_release(&r, &a); }
      }
      CHECK(!early, "limiter: at 100 a minute nothing returns before 600 ms, asked every millisecond (F310)");
      CHECK(ratelimit_admit(&r, &a, 600u) == RATELIMIT_ALLOW,
            "limiter: and at 600 ms exactly one token has returned (F310)"); }

    /* The global bucket, which is what bounds the damage when the addresses
     * are many and genuine -- or when the proxy is lying about them. */
    ratelimit_init(&r, rt, RATELIMIT_ENTRIES, 1000u, 1000u, 2u, 100u, 0u);
    { authd_addr_t c = { 4u, { 198u, 51u, 100u, 0u } };
      c.addr[3] = 1u; CHECK(ratelimit_admit(&r, &c, 0u) == RATELIMIT_ALLOW, "limiter: global 1");
      c.addr[3] = 2u; CHECK(ratelimit_admit(&r, &c, 0u) == RATELIMIT_ALLOW, "limiter: global 2");
      c.addr[3] = 3u;
      CHECK(ratelimit_admit(&r, &c, 0u) == RATELIMIT_DENY_GLOBAL,
            "limiter: the global bucket refuses a THIRD fresh address in the same instant");
      CHECK(ratelimit_admit(&r, &c, 499u) == RATELIMIT_DENY_GLOBAL,
            "limiter: at 499 ms the global bucket has not refilled (2 a second)");
      CHECK(ratelimit_admit(&r, &c, 500u) == RATELIMIT_ALLOW,
            "limiter: at 500 ms exactly one global token has returned"); }

    /* Concurrency, and the release that must balance it. */
    ratelimit_init(&r, rt, RATELIMIT_ENTRIES, 1000u, 1000u, 10000u, 2u, 0u);
    CHECK(ratelimit_admit(&r, &a, 0u) == RATELIMIT_ALLOW &&
          ratelimit_admit(&r, &a, 0u) == RATELIMIT_ALLOW &&
          ratelimit_conns(&r, &a) == 2u,
          "limiter: concurrent connections from one address are counted");
    CHECK(ratelimit_admit(&r, &a, 0u) == RATELIMIT_DENY_CONNS,
          "limiter: one more than max_conns_per_addr is refused");
    ratelimit_release(&r, &a);
    CHECK(ratelimit_conns(&r, &a) == 1u,
          "limiter: releasing a connection gives its slot back");
    CHECK(ratelimit_admit(&r, &a, 0u) == RATELIMIT_ALLOW,
          "limiter: ...and the address can connect again");
    /* A refused connection must not have been charged: if DENY_CONNS also
     * spent a token, an address at its connection cap would be rate-limited
     * for something it never got to do. */
    { const uint64_t before = r.admitted;
      ratelimit_init(&r, rt, RATELIMIT_ENTRIES, 1000u, 1000u, 10000u, 1u, 0u);
      (void)ratelimit_admit(&r, &a, 0u);
      const uint64_t g = r.global_tokens_milli;
      CHECK(ratelimit_admit(&r, &a, 0u) == RATELIMIT_DENY_CONNS &&
            r.global_tokens_milli == g && ratelimit_conns(&r, &a) == 1u,
            "limiter: a refusal changes nothing -- no token, no connection count");
      (void)before; }

    /* The table refuses rather than evicting: forgetting the address that is
     * attacking you is the one behaviour a limiter must never have. */
    ratelimit_init(&r, rt, RATELIMIT_ENTRIES, 1000u, 1000u, 10000u, 4u, 0u);
    { size_t admitted = 0;
      authd_addr_t c = { 4u, { 10u, 0u, 0u, 0u } };
      for (size_t i = 0; i < RATELIMIT_ENTRIES + 8u; i++) {
          c.addr[1] = (uint8_t)(i >> 16); c.addr[2] = (uint8_t)(i >> 8); c.addr[3] = (uint8_t)i;
          if (ratelimit_admit(&r, &c, 0u) == RATELIMIT_ALLOW) { admitted++; }
      }
      CHECK(admitted == RATELIMIT_ENTRIES && r.denied_table == 8u,
            "limiter: a full table refuses new addresses instead of evicting live ones");
      /* Release one and its entry becomes reclaimable, so the limiter recovers
       * on its own rather than needing a restart. */
      c.addr[1] = 0u; c.addr[2] = 0u; c.addr[3] = 0u;
      ratelimit_release(&r, &c);
      authd_addr_t fresh = { 4u, { 172u, 16u, 9u, 9u } };
      /* A minute later that entry has refilled to the brim and holds no
       * connection, so it says nothing a fresh address does not -- which is
       * the whole expiry condition. Reclaiming it forgets nothing. */
      CHECK(ratelimit_admit(&r, &fresh, 60000u) == RATELIMIT_ALLOW,
            "limiter: an idle, refilled entry is reclaimed so the table recovers"); }

    /* F338 (V4-308): the table is sized from the configuration. The sizes
     * from literals: what a configuration can hold at once is
     * global x 60 / per_min, with a quarter's headroom, and an entry for
     * every slot besides (F544: the open connections and the refilling
     * buckets are held together); never less than 1024, nor more than the
     * ceiling. The first seven are with no slots, so the rate's share shows. */
    CHECK(ratelimit_entries_for(5u, 1u, 50u, 0u) == 1024u && ratelimit_entries_for(5u, 1u, 50u, 256u) == 1024u,
          "limiter size: the defaults (600 held, 750 with headroom, 256 slots) keep the 1024-entry table (F338)");
    CHECK(ratelimit_entries_for(2u, 1u, 50u, 0u) == 1875u,
          "limiter size: rate_per_min = 2 holds 1500 addresses and gets 1875 entries (F338)");
    CHECK(ratelimit_entries_for(5u, 1u, 100u, 0u) == 1500u,
          "limiter size: rate_global_per_sec = 100 holds 1200 and gets 1500 entries (F338)");
    CHECK(ratelimit_entries_for(5u, 1u, 50u, 4096u) == 4846u && ratelimit_entries_for(2u, 1u, 50u, 256u) == 2131u,
          "limiter size: the slots are added to the rate's share, not compared with it: 4096 + 750, 256 + 1875 (F544)");
    CHECK(ratelimit_entries_for(5u, 1u, 50u, 1024u) == 1774u,
          "limiter size: 1024 slots held by 1024 addresses leave the rate's 750 entries free (F544)");
    /* F548: past rate_per_min = 15 the global bucket's one-second burst is
     * more than the quarter. 30 a minute at 100 a second: 200 held, 250 with
     * the quarter, 300 with the burst. 15 is where the two meet. */
    CHECK(ratelimit_entries_wanted(30u, 1u, 100u, 1024u) == 1324u && ratelimit_entries_wanted(30u, 1u, 1000u, 256u) == 3256u &&
          ratelimit_entries_wanted(15u, 1u, 1000u, 0u) == 5000u && ratelimit_entries_wanted(16u, 1u, 1000u, 0u) == 4750u,
          "limiter size: the global bucket's burst is counted when it is more than the quarter (F548)");
    /* F556 (V4-318): the hold is the refill's, in its whole steps. 7 a
     * minute is 7 milli-tokens every 60 ms: 143 steps, 8580 ms, not 8571.4. */
    CHECK(ratelimit_hold_ms(5u) == 12000u && ratelimit_hold_ms(2u) == 30000u && ratelimit_hold_ms(30u) == 2000u &&
          ratelimit_hold_ms(16u) == 3750u && ratelimit_hold_ms(1u) == 60000u,
          "limiter hold: a rate that divides the minute holds an entry 60000 / rate ms (the canary)");
    CHECK(ratelimit_hold_ms(7u) == 8580u && ratelimit_hold_ms(17u) == 3540u && ratelimit_hold_ms(9973u) == 60u,
          "limiter hold: a rate that does not divide holds it until the refill's next whole step (F556)");
    CHECK(ratelimit_entries_for(7u, 1u, 50u, 0u) == 1024u && ratelimit_entries_wanted(7u, 1u, 1000u, 0u) == 10725u &&
          ratelimit_entries_wanted(17u, 1u, 1000u, 0u) == 4540u,
          "limiter size: a rate that does not divide is sized from that hold (8580 held, 10725 wanted; 4540 at 17) (F556)");
    CHECK(ratelimit_entries_wanted(1u, 1u, 10000u, 256u) == 750256u &&
          ratelimit_entries_for(1u, 1u, 10000u, 256u) == 16384u,
          "limiter size: 750256 wanted is capped at the 16384-entry ceiling, and the uncapped figure says so (F338)");
    CHECK(ratelimit_entries_for(0u, 1u, 0u, 0u) == 1024u,
          "limiter size: zero rates are clamped, not divided by (F338)");
    /* ...and the table the limiter is GIVEN is the one it fills: 1875
     * entries admit 1875 distinct addresses where 1024 admitted 1024. */
    { static ratelimit_entry_t big[1875];
      ratelimit_init(&r, big, 1875u, 1000u, 1000u, 10000u, 4u, 0u);
      size_t admitted = 0;
      authd_addr_t c = { 4u, { 10u, 0u, 0u, 0u } };
      for (size_t i = 0; i < 1875u + 8u; i++) {
          c.addr[1] = (uint8_t)(i >> 16); c.addr[2] = (uint8_t)(i >> 8); c.addr[3] = (uint8_t)i;
          if (ratelimit_admit(&r, &c, 0u) == RATELIMIT_ALLOW) { admitted++; }
      }
      CHECK(admitted == 1875u && r.denied_table == 8u,
            "limiter size: a 1875-entry table admits 1875 distinct addresses and refuses the next 8 (F338)");
      c.addr[1] = 0u; c.addr[2] = 0u; c.addr[3] = 5u;
      CHECK(ratelimit_conns(&r, &c) == 1u,
            "limiter size: an address in the larger table is still found"); }
    /* V4-325 (F596): the WHOLE table is searched for room, wherever the one
     * free entry is. The check above is what campaign v166's TS7 (the search
     * stops after 1024 entries) was killed by, and that kill was luck: where
     * an address starts its search depends on the limiter's hash key, which
     * is random, and about three runs in a hundred every address found room
     * within 1024 entries. On 2026-11-19 a nightly was one of the three.
     * Here 1874 addresses hold their entries and one is free. Each of 64
     * new addresses is tried against that same table, restored each time.
     * Searching all of it, each finds the entry. Searching 1024 of 1875,
     * each misses it nearly half the time, and all 64 finding it is one
     * chance in 10^17. */
    { static ratelimit_entry_t one[1875], snap[1875];
      static ratelimit_t r0;
      ratelimit_init(&r, one, 1875u, 1000u, 1000u, 10000u, 4u, 0u);
      authd_addr_t c = { 4u, { 10u, 1u, 0u, 0u } };
      size_t held = 0, found = 0;
      for (size_t i = 0; i < 1874u; i++) {
          c.addr[2] = (uint8_t)(i >> 8); c.addr[3] = (uint8_t)i;
          if (ratelimit_admit(&r, &c, 0u) == RATELIMIT_ALLOW) { held++; }
      }
      memcpy(snap, one, sizeof snap);
      r0 = r;
      for (size_t i = 0; i < 64u; i++) {
          memcpy(one, snap, sizeof one);
          r = r0;
          c.addr[1] = 2u; c.addr[2] = 0u; c.addr[3] = (uint8_t)i;
          if (ratelimit_admit(&r, &c, 0u) == RATELIMIT_ALLOW) { found++; }
      }
      CHECK(held == 1874u && found == 64u,
            "limiter size: with one entry free among 1875, every new address finds it, wherever its search starts (F596)"); }
    /* F544 (V4-315): the size is enough for what it is for. 1024 sessions
     * stay open from 1024 addresses, and then new addresses arrive at the
     * global rate for 15 s: 750, the most whose buckets can be refilling at
     * once. Sized as the larger of the two (1024), the table was full at the
     * first of them. Time is 20 ms a connection, the global rate exactly. */
    { static ratelimit_entry_t both[2048];
      const size_t nb = ratelimit_entries_for(5u, 1u, 50u, 1024u);
      size_t admitted = 0;
      uint64_t t_ms = 0;
      authd_addr_t c = { 4u, { 10u, 9u, 0u, 0u } };
      if (nb <= 2048u) {
          ratelimit_init(&r, both, nb, 5u, 5u, 50u, 4u, 0u);
          for (size_t i = 0; i < 1024u + 750u; i++, t_ms += 20u) {
              c.addr[2] = (uint8_t)(i >> 8); c.addr[3] = (uint8_t)i;
              if (ratelimit_admit(&r, &c, t_ms) == RATELIMIT_ALLOW) { admitted++; }
              /* the first 1024 stay connected; the rest hang up at once */
              if (i >= 1024u) { ratelimit_release(&r, &c); }
          }
      }
      CHECK(nb <= 2048u && admitted == 1774u && r.denied_table == 0u,
            "limiter size: with every slot held, the addresses the rate admits still find room in the table (F544)"); }
    /* F548 (V4-317): and for the burst. At 30 a minute and 1000 a second
     * the global bucket lets 1000 new addresses in at once and one a
     * millisecond after that; an entry is held 2 s, so at 2 s the first
     * 1000 and the 2000 since are all in the table. The quarter alone gave
     * 2500 entries, and the table was full with tokens to spare. */
    { static ratelimit_entry_t burst[3072];
      const size_t nb = ratelimit_entries_for(30u, 1u, 1000u, 0u);
      size_t admitted = 0;
      authd_addr_t c = { 4u, { 10u, 7u, 0u, 0u } };
      if (nb <= 3072u) {
          ratelimit_init(&r, burst, nb, 30u, 5u, 1000u, 4u, 0u);
          for (size_t i = 0; i < 3000u; i++) {
              const uint64_t t_ms = (i < 1000u) ? 0u : (uint64_t)(i - 999u);
              c.addr[2] = (uint8_t)(i >> 8); c.addr[3] = (uint8_t)i;
              if (ratelimit_admit(&r, &c, t_ms) == RATELIMIT_ALLOW) { admitted++; ratelimit_release(&r, &c); }
          }
      }
      CHECK(nb == 3000u && admitted == 3000u && r.denied_table == 0u,
            "limiter size: the addresses the global bucket's burst admits find room too (F548)"); }
    /* F556: the same flood at 17 a minute, where an entry is held 3540 ms
     * and not 60000 / 17. Sized from the quotient the table was 4530 and ten
     * addresses were refused for it at 3.53 s. */
    { static ratelimit_entry_t odd[4608];
      const size_t nb = ratelimit_entries_for(17u, 1u, 1000u, 0u);
      size_t admitted = 0;
      authd_addr_t c = { 4u, { 10u, 6u, 0u, 0u } };
      if (nb <= 4608u) {
          ratelimit_init(&r, odd, nb, 17u, 5u, 1000u, 4u, 0u);
          for (size_t i = 0; i < 1000u + 4000u; i++) {
              const uint64_t t_ms = (i < 1000u) ? 0u : (uint64_t)(i - 999u);
              c.addr[2] = (uint8_t)(i >> 8); c.addr[3] = (uint8_t)i;
              if (ratelimit_admit(&r, &c, t_ms) == RATELIMIT_ALLOW) { admitted++; ratelimit_release(&r, &c); }
          }
      }
      CHECK(nb == 4540u && admitted == 5000u && r.denied_table == 0u,
            "limiter size: at a rate that does not divide the minute the flood still finds room (F556)"); }
    /* F563 (V4-320): the burst. An entry is held until its bucket is full
     * again, so an address that spent k tokens holds it k hold-times. The
     * figures: at the shipped 5 a minute, burst 10 and 50 a second, 600 are
     * held by one token each, and 1758 when every k from 1 to 10 is spent. */
    CHECK(ratelimit_entries_wanted(5u, 10u, 50u, 0u) == 2198u && ratelimit_entries_for(5u, 10u, 50u, 256u) == 2454u &&
          ratelimit_entries_wanted(15u, 2u, 1000u, 0u) == 7500u && ratelimit_entries_wanted(5u, 2u, 50u, 0u) == 1125u,
          "limiter size: an address that spends k tokens holds its entry k times as long, and the burst is summed (F563)");
    /* ... and the flood that needs it, at the shipped rates. For ten
     * hold-times of 12 s, the whole global budget is spent k tokens to an
     * address, k from 10 down to 1, so that every entry is still held when
     * the last is made. Sized for one token an address the table was 1024
     * and was full at 102 s. */
    { static ratelimit_entry_t harm[2560];
      const size_t nb = ratelimit_entries_for(5u, 10u, 50u, 0u);
      size_t asked = 0, allowed = 0, addrs = 0;
      uint64_t t_ms = 0;
      authd_addr_t c = { 4u, { 10u, 5u, 0u, 0u } };
      if (nb <= 2560u) {
          ratelimit_init(&r, harm, nb, 5u, 10u, 50u, 4u, 0u);
          for (uint32_t k = 10u; k >= 1u; k--) {
              const uint64_t period_end = (uint64_t)(11u - k) * 12000u;
              while (t_ms + (uint64_t)k * 20u <= period_end) {
                  t_ms += (uint64_t)k * 20u;             /* k tokens of the global 50 a second */
                  c.addr[2] = (uint8_t)(addrs >> 8); c.addr[3] = (uint8_t)addrs;
                  addrs++;
                  for (uint32_t i = 0; i < k; i++) {
                      asked++;
                      if (ratelimit_admit(&r, &c, t_ms) == RATELIMIT_ALLOW) { allowed++; ratelimit_release(&r, &c); }
                  }
              }
          }
      }
      CHECK(nb == 2198u && addrs > 1700u && allowed == asked && r.denied_table == 0u,
            "limiter size: the shipped rates, spent a burst to an address, still find room in the table (F563)"); }
    /* F570 (V4-321): the sum is rounded up once. Rounded a term at a time
     * it could not be less than the burst: 10000 at a burst of 10000,
     * whatever the rates, and a warning of a ceiling nothing could reach. */
    CHECK(ratelimit_entries_wanted(600u, 10000u, 50u, 256u) == 1024u && ratelimit_entries_for(60u, 1000u, 10u, 256u) == 1024u &&
          ratelimit_entries_wanted(5u, 10000u, 50u, 256u) == 7604u,
          "limiter size: a burst far past what the rates can spend adds almost nothing to the table (F570)");
    /* V4-321: the bound, searched and not only derived. Four corrections to
     * this size (F544, F548, F556, F563) were each found by building the
     * limiter and flooding it in a shape the derivation had not thought of.
     * This runs the shapes found so far (limiter_flood) over a grid of rates,
     * bursts and held slots, sizing each table as the daemon would: none may
     * ever be full.
     *
     * V4-322, F581: and the control. A search that cannot fail says nothing,
     * and review 73 measured that this one could not see a table a tenth too
     * small. So each configuration sized above the 1024 floor is flooded
     * again with HALF its table, and those must fill: if they did not, the
     * floods would not be reaching the sizes they are meant to test. */
    { static const uint32_t SP[] = { 2u, 5u, 7u, 17u, 30u, 60u, 97u }, SB[] = { 1u, 2u, 3u, 10u, 20u },
                            SG[] = { 10u, 50u, 200u }, SS[] = { 0u, 256u };
      static ratelimit_entry_t st[RATELIMIT_ENTRIES_MAX];
      unsigned runs = 0, full = 0, controls = 0, controls_full = 0;
      uint32_t x = 12345u;
      for (size_t a = 0; a < 7u; a++) { for (size_t b = 0; b < 5u; b++) { for (size_t g = 0; g < 3u; g++) { for (size_t d = 0; d < 2u; d++) {
          const uint32_t pm = SP[a], bu = SB[b], gl = SG[g], sl = SS[d];
          if (ratelimit_entries_wanted(pm, bu, gl, sl) > (uint64_t)RATELIMIT_ENTRIES_MAX ||
              ratelimit_hold_ms(pm) * bu > 150000u) { continue; }
          const size_t n = ratelimit_entries_for(pm, bu, gl, sl);
          for (int shape = 0; shape < 4; shape++) {
              runs++;
              const uint64_t f_ret = limiter_flood(pm, bu, gl, sl, shape, st, n, &x, 1);
              if (f_ret == UINT64_MAX) {
                  full++;
                  printf("  global bucket overrun: per_min=%u burst=%u global=%u slots=%u shape=%d table=%zu\n", pm, bu, gl, sl, shape, n);
              } else if (f_ret != 0u) {
                  full++;
                  printf("  table full: per_min=%u burst=%u global=%u slots=%u shape=%d table=%zu\n", pm, bu, gl, sl, shape, n);
              }
          }
          if (n > (size_t)RATELIMIT_ENTRIES) {                 /* the formula, not the floor, sized it */
              controls++;
              const uint64_t c_ret = limiter_flood(pm, bu, gl, sl, 0, st, n / 2u, &x, 1);
              if (c_ret != 0u && c_ret != UINT64_MAX) { controls_full++; }
          }
      } } } }
      CHECK(runs == 744u && full == 0u,
            "limiter size: over a grid of rates, bursts and held slots, no flood shape found so far fills the table (F563, F570)");
      /* Two checks, so that each says what it found (review 74). A change to
       * the formula that drops a configuration to the 1024 floor shows as a
       * count, not as "a halved table was not filled". */
      CHECK(controls == 56u,
            "limiter size: 56 of the grid's configurations are sized by the formula, above the 1024 floor");
      CHECK(controls > 0u && controls_full == controls,
            "limiter size: and every one of those tables, halved, is filled by the same flood (the control, F581)"); }
    /* No table is a refusal, not a crash. */
    ratelimit_init(&r, NULL, 0u, 5u, 2u, 1000u, 8u, 0u);
    CHECK(ratelimit_admit(&r, &a, 0u) == RATELIMIT_DENY_TABLE && r.denied_table == 1u &&
          ratelimit_conns(&r, &a) == 0u && ratelimit_tokens_milli(&r, &a) == 0u,
          "limiter size: a limiter given no table refuses every address as table-full");
    ratelimit_release(&r, &a); ratelimit_refund(&r, &a, 0u);   /* and these are no-ops, not faults */

    /* V4-13d, F81: the refund an authenticated login earns. Exact values in
     * milli-tokens, because "it went up" would pass a refund of two. */
    ratelimit_init(&r, rt, RATELIMIT_ENTRIES, 1u, 3u, 10000u, 8u, 0u);      /* 1 a minute: no refill inside a second */
    CHECK(ratelimit_admit(&r, &a, 0u) == RATELIMIT_ALLOW && ratelimit_admit(&r, &a, 0u) == RATELIMIT_ALLOW &&
          ratelimit_tokens_milli(&r, &a) == 1000u,
          "refund: two admissions leave 1 of a burst of 3 (the canary)");
    { const uint64_t g = r.global_tokens_milli;
      ratelimit_refund(&r, &a, 0u);
      CHECK(ratelimit_tokens_milli(&r, &a) == 2000u,
            "refund: gives back exactly one token");
      CHECK(r.global_tokens_milli == g,
            "refund: the global bucket is not refunded (it bounds the daemon's signing work)");
      CHECK(r.refunded == 1u, "refund: counted");
      CHECK(ratelimit_conns(&r, &a) == 2u, "refund: the connection count is not touched"); }
    ratelimit_refund(&r, &a, 0u);
    ratelimit_refund(&r, &a, 0u);
    CHECK(ratelimit_tokens_milli(&r, &a) == 3000u,
          "refund: never above the burst");
    /* refilled to now FIRST, then credited: 30 s at 1 a minute is half a token */
    ratelimit_init(&r, rt, RATELIMIT_ENTRIES, 1u, 3u, 10000u, 8u, 0u);
    (void)ratelimit_admit(&r, &a, 0u); (void)ratelimit_admit(&r, &a, 0u); (void)ratelimit_admit(&r, &a, 0u);
    ratelimit_refund(&r, &a, 30000u);
    CHECK(ratelimit_tokens_milli(&r, &a) == 1500u,
          "refund: the bucket is refilled to now before the token is credited");
    /* an address the table does not hold is not created by a refund */
    ratelimit_refund(&r, &b, 0u);
    CHECK(ratelimit_tokens_milli(&r, &b) == 0u && ratelimit_conns(&r, &b) == 0u,
          "refund: an unknown address is a no-op, not a new entry");
    ratelimit_refund(&r, &none, 0u);
    CHECK(r.refunded == 1u, "refund: no address, no refund");

    /* B-01 / F910: secondary IPv6 /48 aggregate cap and bucket. Rotating /64s
     * inside one /48 share 4x per_min, 4x burst, and 4x max_conns; another
     * /48 and IPv4 remain independent. */
    {
        ratelimit_init(&r, rt, RATELIMIT_ENTRIES, 5u, 2u, 10000u, 2u, 1000u);
        authd_addr_t v6 = { 6u, { 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01, 0x00, 0x00 } };
        int ok8 = 1;
        for (uint8_t s = 0; s < 8u; s++) {
            v6.addr[7] = s;
            if (ratelimit_admit(&r, &v6, 1000u) != RATELIMIT_ALLOW) { ok8 = 0; }
        }
        CHECK(ok8, "p48: 8 distinct /64s inside one /48 fit in 4x max_conns (2 * 4 = 8)");
        v6.addr[7] = 8u;
        CHECK(ratelimit_admit(&r, &v6, 1000u) == RATELIMIT_DENY_CONNS,
              "p48: the 9th /64 in the same /48 is refused DENY_CONNS");
        /* Release all 8 and confirm the /48 token bucket (burst 2 * 4 = 8) binds. */
        for (uint8_t s = 0; s < 8u; s++) {
            v6.addr[7] = s;
            ratelimit_release(&r, &v6);
        }
        CHECK(ratelimit_admit(&r, &v6, 1000u) == RATELIMIT_DENY_ADDR,
              "p48: after releasing connections, the 9th /64 hits the /48 token bucket");
        /* Refunding one /64 also credits the /48 aggregate bucket. */
        v6.addr[7] = 0u;
        ratelimit_refund(&r, &v6, 1000u);
        v6.addr[7] = 8u;
        CHECK(ratelimit_admit(&r, &v6, 1000u) == RATELIMIT_ALLOW,
              "p48: refunding a /64 restores one /48 aggregate token");
        /* Another /48 and an IPv4 address are unaffected. */
        authd_addr_t other48 = { 6u, { 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x02, 0x00, 0x00 } };
        CHECK(ratelimit_admit(&r, &other48, 1000u) == RATELIMIT_ALLOW &&
              ratelimit_admit(&r, &a, 1000u) == RATELIMIT_ALLOW,
              "p48: a different /48 and an IPv4 address are still admitted");
    }

    /* B-02 / F911: per-handle refund cap (32 per 10000 ms) preserves CGNAT
     * refunds for other handles on the same address. */
    {
        static const uint8_t H1[] = "dev-one";
        static const uint8_t H2[] = "dev-two";
        ratelimit_init(&r, rt, RATELIMIT_ENTRIES, 1u, 10u, 10000u, 8u, 1000u);
        CHECK(ratelimit_admit(&r, &a, 1000u) == RATELIMIT_ALLOW, "hrefund: canary admit");
        for (uint32_t i = 0; i < RATELIMIT_HANDLE_REFUND_MAX; i++) {
            ratelimit_refund_for(&r, &a, H1, sizeof H1 - 1u, 1000u);
        }
        CHECK(r.refunded == RATELIMIT_HANDLE_REFUND_MAX && r.refund_capped == 0u,
              "hrefund: 32 refunds for one handle succeed in a 10 s window");
        ratelimit_refund_for(&r, &a, H1, sizeof H1 - 1u, 1000u);
        CHECK(r.refunded == RATELIMIT_HANDLE_REFUND_MAX && r.refund_capped == 1u,
              "hrefund: the 33rd refund for that handle within 10 s is capped");
        ratelimit_refund_for(&r, &a, H2, sizeof H2 - 1u, 1000u);
        CHECK(r.refunded == RATELIMIT_HANDLE_REFUND_MAX + 1u && r.refund_capped == 1u,
              "hrefund: a different handle on the same address is still refunded (CGNAT)");
        ratelimit_refund_for(&r, &a, H1, sizeof H1 - 1u, 1000u + RATELIMIT_HANDLE_REFUND_WINDOW_MS);
        CHECK(r.refunded == RATELIMIT_HANDLE_REFUND_MAX + 2u,
              "hrefund: after 10 s the capped handle can refund again");
        ratelimit_refund_for(&r, &a, NULL, 0u, 1000u + RATELIMIT_HANDLE_REFUND_WINDOW_MS);
        CHECK(r.refunded == RATELIMIT_HANDLE_REFUND_MAX + 2u,
              "hrefund: NULL/empty handle is ignored");
    }

    /* B-08: backward-shift sweep returns expired idle entries to key_len==0. */
    {
        ratelimit_init(&r, rt, RATELIMIT_ENTRIES, 5u, 10u, 10000u, 4u, 0u);
        authd_addr_t c = { 4u, { 10u, 8u, 0u, 0u } };
        size_t added = 0u;
        for (size_t i = 0; i < RATELIMIT_ENTRIES; i++) {
            c.addr[2] = (uint8_t)(i >> 8);
            c.addr[3] = (uint8_t)i;
            if (ratelimit_admit(&r, &c, 0u) == RATELIMIT_ALLOW) {
                added++;
                ratelimit_release(&r, &c);
            }
        }
        CHECK(added == RATELIMIT_ENTRIES, "sweep: filled all 1024 entries at t=0");
        authd_addr_t fresh = { 4u, { 192u, 0u, 2u, 1u } };
        CHECK(ratelimit_admit(&r, &fresh, 60000u) == RATELIMIT_ALLOW,
              "sweep: admitting a new address after expiry triggers cleanup");
        size_t empty = 0u;
        for (size_t i = 0; i < RATELIMIT_ENTRIES; i++) {
            if (rt[i].key_len == 0u) { empty++; }
        }
        CHECK(empty >= RATELIMIT_ENTRIES - 1u,
              "sweep: expired idle entries were returned to key_len == 0 (O(1) lookup restored)");
    }

    /* Regression: 100%-full table with mixed live (conns > 0) and expired
     * entries plus first_rec overwrites must keep every live entry reachable
     * across ratelimit_sweep() (V4-385 Checker Defect 1). */
    {
        ratelimit_init(&r, rt, RATELIMIT_ENTRIES, 5u, 10u, 10000u, 4u, 0u);
        authd_addr_t c = { 4u, { 10u, 12u, 0u, 0u } };
        for (size_t i = 0; i < RATELIMIT_ENTRIES; i++) {
            c.addr[2] = (uint8_t)(i >> 8);
            c.addr[3] = (uint8_t)i;
            (void)ratelimit_admit(&r, &c, 0u);
            if ((i & 1u) != 0u) {
                ratelimit_release(&r, &c);   /* odd entries expire at t=60000 */
            }
        }
        /* Trigger first_rec overwrites on the full table at t=60000. */
        authd_addr_t rep = { 4u, { 198u, 18u, 0u, 0u } };
        for (size_t j = 0; j < 64u; j++) {
            rep.addr[3] = (uint8_t)j;
            (void)ratelimit_admit(&r, &rep, 60000u);
        }
        ratelimit_sweep(&r, 60000u);
        size_t lost_live = 0u, lost_rep = 0u;
        for (size_t i = 0; i < RATELIMIT_ENTRIES; i += 2u) {
            c.addr[2] = (uint8_t)(i >> 8);
            c.addr[3] = (uint8_t)i;
            if (ratelimit_conns(&r, &c) != 1u) { lost_live++; }
        }
        for (size_t j = 0; j < 64u; j++) {
            rep.addr[3] = (uint8_t)j;
            if (ratelimit_conns(&r, &rep) != 1u) { lost_rep++; }
        }
        CHECK(lost_live == 0u && lost_rep == 0u,
              "sweep: on a 100%-full table with first_rec overwrites, every live entry remains reachable after sweep");
    }
}

/* --------------------------------------- the limiter, through the real loop */

/* Dials the WebSocket listener, sends `pre` then an upgrade request, and
 * returns whatever the daemon answers. Deliberately lower-level than
 * h_ws_connect: the interesting cases are the ones that never reach a 101. */
static int ws_raw_try_tail(h_daemon_t *d, const uint8_t *pre, size_t pre_len,
                           const uint8_t *tail, size_t tail_len, char *out, size_t cap);
static int ws_raw_try(h_daemon_t *d, const uint8_t *pre, size_t pre_len, char *out, size_t cap)
{
    return ws_raw_try_tail(d, pre, pre_len, NULL, 0u, out, cap);
}

/* ...with `tail` in the same write after the upgrade request: what a real
 * proxy delivers when the client's first frame follows its upgrade at once
 * (V4-270, F424). */
static int ws_raw_try_tail(h_daemon_t *d, const uint8_t *pre, size_t pre_len,
                           const uint8_t *tail, size_t tail_len, char *out, size_t cap)
{
    static const char req[] =
        "GET /authd/v1 HTTP/1.1\r\nHost: authd\r\nUpgrade: websocket\r\n"
        "Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
        "Sec-WebSocket-Version: 13\r\n\r\n";
    const size_t before = evloop_active(&d->ev);
    const int fd = h_dial_unix(d->ws_path);
    if (fd < 0) { return -1; }
    /* ONE write, deliberately: coalescing the preamble and the request is what
     * a real proxy does, and it is the ordering in which ws_upgrade has
     * already built a 101 by the time the address is judged. Sending them
     * separately would let a refusal LOOK silent because the request had not
     * arrived yet -- the check would then pass on a daemon that answers
     * 101-then-EOF whenever the two land together. */
    static uint8_t one[1024 + WS_SRV_HDR_MAX + 8u + AUTHD_FRAME_MAX];
    size_t on = 0;
    if (pre_len > 0u) { memcpy(one, pre, pre_len); on = pre_len; }
    memcpy(one + on, req, sizeof req - 1u);
    on += sizeof req - 1u;
    if (tail_len > 0u && on + tail_len <= sizeof one) { memcpy(one + on, tail, tail_len); on += tail_len; }
    if (write(fd, one, on) != (ssize_t)on) { (void)close(fd); return -1; }
    size_t n = 0;
    for (int i = 0; i < 4000 && n + 1u < cap; i++) {
        h_tick(d);
        const ssize_t k = recv(fd, out + n, 1u, MSG_DONTWAIT);
        if (k > 0) { n += (size_t)k; }
        else if (k == 0) { break; }
        if (n >= 4u && memcmp(out + n - 4u, "\r\n\r\n", 4) == 0) { break; }
    }
    out[n] = '\0';
    (void)close(fd);
    /* Until the daemon has reaped the slot (V4-37: this was a fixed 50 ticks,
     * which a loaded machine can outrun, leaving a slot the next probe meets).
     * A slot never reaped is a failure of its own, not something to carry on
     * past. */
    CHECK(H_PUMP_UNTIL(d, evloop_active(&d->ev) <= before), "ws: the daemon reaps a raw probe's slot once it closes");
    return (int)n;
}

/* Occurrences of `needle` in a NUL-terminated `hay` (NULL is none). */
static size_t count_of(const char *hay, const char *needle)
{
    size_t n = 0;
    for (const char *q = hay; q != NULL && (q = strstr(q, needle)) != NULL; q++) { n++; }
    return n;
}

static void test_proxy_through_loop(void)
{
    static h_daemon_t d;
    CHECK(h_start_ex(&d, g_dir, "px.sqlite3", 1, 1) == 0,
          "proxy-loop: the daemon starts with a PROXY v2 WebSocket listener");
    mldsa_keypair_t kp;
    enroll_direct(&d, HANDLE1, sizeof HANDLE1, &kp);

    uint8_t pre[64];
    const size_t pre_len = mk_proxy(pre, 0x21u, 0x11u, V4BLOCK, sizeof V4BLOCK, NULL, 0u);
    const authd_addr_t A = { 4u, { 203u, 0u, 113u, 7u } };

    /* A real login through the proxy path, and the connection counted against
     * the address while it is open. The canary matters: without it "0 after
     * close" would pass on a daemon that never counted anything. */
    { h_client_t c;
      CHECK(h_login_on(&d, &c, HANDLE1, sizeof HANDLE1, &kp, "st9") == 0,
            "proxy-loop: a login completes through the PROXY v2 listener");
      CHECK(ratelimit_conns(&d.rl, &A) == 1u,
            "proxy-loop: the connection is counted against its client address while open");
      uint8_t code[32];
      CHECK(h_get_login_code(&d, &c, code) == 0, "proxy-loop: it yields a login code");
      h_client_close(&c);
      const int ok = H_PUMP_UNTIL(&d, ratelimit_conns(&d.rl, &A) == 0u);
      CHECK(ok, "proxy-loop: closing the connection gives its count back"); }

    /* Req 12 through the loop: a LOCAL preamble is well-formed and carries no
     * client, so the connection is closed with nothing said. */
    { char resp[512];
      uint8_t loc[32];
      const size_t ln = mk_proxy(loc, 0x20u, 0x00u, NULL, 0u, NULL, 0u);
      const uint64_t before = d.app.refused_no_address;
      const int n = ws_raw_try(&d, loc, ln, resp, sizeof resp);
      CHECK(n == 0 && d.app.refused_no_address == before + 1u,
            "proxy-loop: a preamble with no client address is closed, and nothing is said"); }

    /* V4-359 (F766): an upgrade that is refused, in the same write as its
     * preamble, is charged to its address like any other connection. With a
     * burst of one, the next connection from that address is refused by the
     * limiter. It used to be closed before the limiter had heard of it. */
    { ratelimit_init(&d.rl, d.rl_table, RATELIMIT_ENTRIES, 1u, 1u, 10000u, 8u, d.app.now_ms);
      char resp[512];
      static const char bad[] =
          "GET /authd/v1 HTTP/1.1\r\nHost: authd\r\nUpgrade: websocket\r\n"
          "Connection: Upgrade\r\nSec-WebSocket-Key: short\r\n"
          "Sec-WebSocket-Version: 13\r\n\r\n";
      static uint8_t one[256 + sizeof bad];
      size_t on = 0;
      memcpy(one, pre, pre_len); on = pre_len;
      memcpy(one + on, bad, sizeof bad - 1u); on += sizeof bad - 1u;
      const uint64_t proto0 = d.ev.closed_protocol;
      const int fd = h_dial_unix(d.ws_path);
      const int wrote = fd >= 0 && write(fd, one, on) == (ssize_t)on;
      (void)H_PUMP_UNTIL(&d, d.ev.closed_protocol > proto0);
      { char sink[512];
        for (int i = 0; fd >= 0 && i < 200; i++) {
            h_tick(&d);
            if (recv(fd, sink, sizeof sink, MSG_DONTWAIT) == 0) { break; }
        } }
      if (fd >= 0) { (void)close(fd); }
      (void)H_PUMP_UNTIL(&d, evloop_active(&d.ev) == 0u);
      CHECK(wrote && d.ev.closed_protocol == proto0 + 1u,
            "proxy-loop: an upgrade that cannot be one, sent with its preamble in one write, is closed as a protocol failure (not vacuous)");
      const int n3 = ws_raw_try(&d, pre, pre_len, resp, sizeof resp);
      CHECK(n3 > 0 && strncmp(resp, "HTTP/1.1 429", 12) == 0,
            "proxy-loop: and it was charged to its address: the next connection from there is refused by the limiter (F766)");
      /* V4-361 (F774): the same bad upgrade from the address now spent is
       * the limiter's refusal: it is answered 429 and counted as one, and
       * is not a protocol failure. */
      { const uint64_t proto1 = d.ev.closed_protocol, addr1 = d.ev.closed_refused_addr;
        const int fd2 = h_dial_unix(d.ws_path);
        const int wrote2 = fd2 >= 0 && write(fd2, one, on) == (ssize_t)on;
        char r2[512];
        size_t g2 = 0;
        for (int i = 0; fd2 >= 0 && i < 2000; i++) {
            h_tick(&d);
            const ssize_t k = recv(fd2, r2 + g2, sizeof r2 - 1u - g2, MSG_DONTWAIT);
            if (k > 0) { g2 += (size_t)k; }
            if (k == 0 || g2 >= sizeof r2 - 1u) { break; }
        }
        r2[g2] = '\0';
        if (fd2 >= 0) { (void)close(fd2); }
        (void)H_PUMP_UNTIL(&d, evloop_active(&d.ev) == 0u);
        CHECK(wrote2 && g2 >= 12u && strncmp(r2, "HTTP/1.1 429", 12) == 0
              && d.ev.closed_refused_addr == addr1 + 1u && d.ev.closed_protocol == proto1,
              "proxy-loop: a bad upgrade from an address the limiter refuses is answered 429 and counted as its refusal, not as a protocol failure (F774)"); }
      /* V4-361 (F772): a connection with NO preamble is a protocol failure
       * and nothing else. V4-359 asked the limiter about it, which logged
       * it as a preamble that names no client: the runbook's other case. */
      { static const char plain[] =
            "GET /authd/v1 HTTP/1.1\r\nHost: authd\r\nUpgrade: websocket\r\n"
            "Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n";
        const uint64_t proto2 = d.ev.closed_protocol, noaddr2 = d.app.refused_no_address;
        const int fd3 = h_dial_unix(d.ws_path);
        const int wrote3 = fd3 >= 0 && write(fd3, plain, sizeof plain - 1u) == (ssize_t)(sizeof plain - 1u);
        (void)H_PUMP_UNTIL(&d, d.ev.closed_protocol > proto2);
        if (fd3 >= 0) { (void)close(fd3); }
        (void)H_PUMP_UNTIL(&d, evloop_active(&d.ev) == 0u);
        CHECK(wrote3 && d.ev.closed_protocol == proto2 + 1u && d.app.refused_no_address == noaddr2,
              "proxy-loop: a connection that sends no preamble is closed as a protocol failure and is not reported as a preamble with no client address (F772)"); }
      /* V4-362 (F781): and a preamble that WAS read and names no client,
       * with the same bad upgrade behind it in one write, is the refusal
       * it is when the two come apart: reported as no client address, not
       * as a protocol failure. Only "no preamble" was pinned, so "refused"
       * could be widened to every preamble but an address's unnoticed. */
      { uint8_t lb[32 + sizeof bad];
        size_t ln2 = mk_proxy(lb, 0x20u, 0x00u, NULL, 0u, NULL, 0u);
        memcpy(lb + ln2, bad, sizeof bad - 1u); ln2 += sizeof bad - 1u;
        const uint64_t proto3 = d.ev.closed_protocol, noaddr3 = d.app.refused_no_address,
                       addr3 = d.ev.closed_refused_addr;
        const int fd4 = h_dial_unix(d.ws_path);
        const int wrote4 = fd4 >= 0 && write(fd4, lb, ln2) == (ssize_t)ln2;
        (void)H_PUMP_UNTIL(&d, d.ev.closed_protocol > proto3 || d.ev.closed_refused_addr > addr3);
        if (fd4 >= 0) { (void)close(fd4); }
        (void)H_PUMP_UNTIL(&d, evloop_active(&d.ev) == 0u);
        CHECK(wrote4 && d.app.refused_no_address == noaddr3 + 1u && d.ev.closed_refused_addr == addr3 + 1u
              && d.ev.closed_protocol == proto3,
              "proxy-loop: a preamble with no client address and a bad upgrade in one write is refused for the address it lacks, not closed as a protocol failure (F781)"); } }

    /* The limiter refuses BEFORE the ServerHello signature. The pending ledger
     * is the pin: handshake_responder_create_server_hello is what inserts into
     * it, so an empty ledger after a refusal is proof no signature was spent --
     * which is the cost 7.3 assigns to "the rate limiter's problem". */
    { ratelimit_init(&d.rl, d.rl_table, RATELIMIT_ENTRIES, 1u, 1u, 10000u, 8u, d.app.now_ms);
      char resp[512];
      /* V4-270 (F424): each probe carries a real ClientHello, masked as a
       * browser sends it, in the SAME write as its upgrade. Without one the
       * ledger was empty whatever the limiter did: nothing had asked for a
       * signature. The canary shows this frame does cost one when served. */
      static uint8_t tail[WS_SRV_HDR_MAX + 8u + AUTHD_FRAME_MAX];
      size_t tail_len = 0;
      { handshake_ctx_t hs;
        memset(&hs, 0, sizeof hs);
        keystore_t pins;
        keystore_init(&pins);
        uint8_t ch[AUTHD_FRAME_MAX], inner[4u + AUTHD_FRAME_MAX], mask[4] = { 1, 2, 3, 4 };
        size_t chn = 0;
        if (keystore_add(&pins, H_SERVER_ID, sizeof H_SERVER_ID, d.server_kp.public_key) == KEYSTORE_OK &&
            handshake_initiator_init(&hs, HANDLE1, sizeof HANDLE1, &kp, &pins, H_SERVER_ID, sizeof H_SERVER_ID) == HANDSHAKE_OK &&
            handshake_initiator_create_client_hello(&hs, ch, sizeof ch, &chn) == HANDSHAKE_OK) {
            h_put_be32(inner, (uint32_t)chn);
            memcpy(inner + 4, ch, chn);
            tail_len = ws_client_frame(tail, sizeof tail, inner, 4u + chn, mask);
        }
        handshake_ctx_wipe(&hs); }
      CHECK(tail_len > 0u, "proxy-loop: a masked ClientHello frame is built for the probes");
      { const int fd = h_dial_unix(d.ws_path);
        static uint8_t one[1024 + sizeof tail];
        static const char req[] =
            "GET /authd/v1 HTTP/1.1\r\nHost: authd\r\nUpgrade: websocket\r\n"
            "Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n";
        size_t on = 0;
        memcpy(one, pre, pre_len); on = pre_len;
        memcpy(one + on, req, sizeof req - 1u); on += sizeof req - 1u;
        memcpy(one + on, tail, tail_len); on += tail_len;
        const int wrote = fd >= 0 && write(fd, one, on) == (ssize_t)on;
        CHECK(wrote && H_PUMP_UNTIL(&d, handshake_pending_active_count(&d.pending) == 1u),
              "proxy-loop: the first connection from an address is upgraded and its ClientHello is answered: one signature (the canary)");
        /* Read what the daemon sends (the 101 and the ServerHello) before
         * closing: closing first left it writing to a socket with no reader,
         * which is SIGPIPE in a process that has not ignored it. */
        { static uint8_t sink[16384];
          int idle = 0;
          for (int i = 0; fd >= 0 && i < 4000 && idle < 50; i++) {
              h_tick(&d);
              const ssize_t k = recv(fd, sink, sizeof sink, MSG_DONTWAIT);
              idle = (k > 0) ? 0 : idle + 1;
              if (k == 0) { break; }
          } }
        if (fd >= 0) { (void)close(fd); }
        (void)H_PUMP_UNTIL(&d, evloop_active(&d.ev) == 0u); }
      const size_t spent = handshake_pending_active_count(&d.pending);
      const int n2 = ws_raw_try_tail(&d, pre, pre_len, tail, tail_len, resp, sizeof resp);
      CHECK(n2 > 0 && strncmp(resp, "HTTP/1.1 429", 12) == 0,
            "proxy-loop: the next one is answered 429 at the upgrade, not at the handshake");
      CHECK(handshake_pending_active_count(&d.pending) == spent,
            "proxy-loop: a refused connection cost no ServerHello signature, though a ClientHello came with it (7.3, F424)"); }

    /* V4-13d, F81, through the loop. A burst of 2 at 1 a minute: without the
     * refund the third login from one address is refused. With it, five in a
     * row get their codes -- the carrier-NAT case -- while handshakes that do
     * not authenticate still drain the address and are refused at the burst. */
    { ratelimit_init(&d.rl, d.rl_table, RATELIMIT_ENTRIES, 1u, 2u, 10000u, 8u, d.app.now_ms);
      int all = 1;
      for (int i = 0; i < 5; i++) {
          h_client_t c;
          uint8_t code[32];
          if (h_login_on(&d, &c, HANDLE1, sizeof HANDLE1, &kp, "st9") != 0 ||
              h_get_login_code(&d, &c, code) != 0) { all = 0; }
          h_client_close(&c);
          if (!H_PUMP_UNTIL(&d, ratelimit_conns(&d.rl, &A) == 0u)) { all = 0; }
      }
      CHECK(all, "refund: five logins in a row from one address, burst 2, all get codes");
      CHECK(d.rl.refunded == 5u && ratelimit_tokens_milli(&d.rl, &A) == 2000u,
            "refund: each authenticated login gave its token back, and the bucket is full");

      /* The prober's side: an unenrolled handle gets the decoy flow, a real
       * ServerHello and no code, and pays. Two probes empty the bucket.
       *
       * A decoy's ClientAuth fails, and since V4-93 every ClientAuth failure
       * closes the connection without a word. What matters is that the
       * daemon has PROCESSED the ClientAuth -- only then is "no refund" a
       * statement about the failure path rather than about a connection
       * closed too early -- so the pump runs until the daemon has logged the
       * failure, by count. */
      static const uint8_t STRANGER[] = { 'd','1','5','7' };
      mldsa_keypair_t skp;
      CHECK(mldsa_keypair_generate(&skp) == 0, "refund: a stranger's key");
      char *lb = NULL;
      size_t ll = 0;
      FILE *lf = open_memstream(&lb, &ll);
      CHECK(lf != NULL, "refund: capture the log");
      authd_log_init(lf, AUTHD_LOG_INFO);
      const uint64_t logins = d.app.logins_issued;
      int probes = 0;
      for (int i = 0; i < 2 && lf != NULL; i++) {
          h_client_t c;
          if (h_login_on(&d, &c, STRANGER, sizeof STRANGER, &skp, "st9") == 0 &&
              H_PUMP_UNTIL(&d, (fflush(lf), count_of(lb, "event=client-auth-failed") == (size_t)i + 1u))) {
              probes++;
          }
          h_client_close(&c);
          (void)H_PUMP_UNTIL(&d, ratelimit_conns(&d.rl, &A) == 0u);
      }
      authd_log_init(stderr, AUTHD_LOG_ERROR);
      if (lf != NULL) { fclose(lf); }
      free(lb);
      CHECK(probes == 2 && d.app.logins_issued == logins,
            "refund: two decoy handshakes were processed to a failed ClientAuth and issued no code");
      CHECK(d.rl.refunded == 5u && ratelimit_tokens_milli(&d.rl, &A) == 0u,
            "refund: ...earned no refund, and emptied the bucket");
      char resp[512];
      const int n = ws_raw_try(&d, pre, pre_len, resp, sizeof resp);
      CHECK(n > 0 && strncmp(resp, "HTTP/1.1 429", 12) == 0,
            "refund: after the probes, the address is refused (429) -- for everyone behind it");
      mldsa_keypair_free(&skp); }

    mldsa_keypair_free(&kp);
    h_stop(&d);
}

/* Req 11: the proxy-facing listener serves only the uid that is the proxy. */
static void test_proxy_uid_allowlist(void)
{
    static h_daemon_t d;
    CHECK(h_start_ex(&d, g_dir, "uid.sqlite3", 0, 0) == 0,
          "proxy-uid: the daemon starts");

    char path[384];
    snprintf(path, sizeof path, "%s/deny.sock", g_dir);
    int fd = -1;
    CHECK(listener_open_unix(path, 8, LISTENER_MODE_GROUP, &fd) == LISTENER_OK,
          "proxy-uid: a second WebSocket listener opens");
    const uid_t nobody[1] = { (uid_t)(getuid() + 1u) };
    CHECK(evloop_add_ws_listener(&d.ev, fd, nobody, 1u, 0) == 0,
          "proxy-uid: ...with an allowlist this process is NOT in");

    const uint64_t before_peer = d.ev.closed_peer;
    const uint64_t before_acc = d.ev.accepted;
    int c = h_dial_unix(path);
    CHECK(c >= 0, "proxy-uid: the connection is made at the socket layer");
    (void)H_PUMP_UNTIL(&d, d.ev.closed_peer > before_peer);
    CHECK(d.ev.closed_peer == before_peer + 1u && d.ev.accepted == before_acc,
          "proxy-uid: a peer outside the allowlist is refused at accept, occupying no slot");
    if (c >= 0) { (void)close(c); }

    /* The canary: the SAME code path serves a uid that IS allowed, so the
     * refusal above is the allowlist and not a broken listener. */
    { int fd2 = -1;
      char p2[384];
      snprintf(p2, sizeof p2, "%s/allow.sock", g_dir);
      CHECK(listener_open_unix(p2, 8, LISTENER_MODE_GROUP, &fd2) == LISTENER_OK,
            "proxy-uid: a third listener opens");
      const uid_t me[1] = { getuid() };
      CHECK(evloop_add_ws_listener(&d.ev, fd2, me, 1u, 0) == 0,
            "proxy-uid: ...with an allowlist this process IS in");
      const uint64_t acc = d.ev.accepted;
      int c2 = h_dial_unix(p2);
      CHECK(c2 >= 0, "proxy-uid: the allowed connection is made");
      (void)H_PUMP_UNTIL(&d, d.ev.accepted > acc);
      CHECK(d.ev.accepted == acc + 1u,
            "proxy-uid: a peer inside the allowlist IS served (the canary)");
      if (c2 >= 0) { (void)close(c2); }
      listener_close(&fd2, p2); }

    listener_close(&fd, path);
    h_stop(&d);
}

/* Spec 8 gives the local sockets exactly two modes, and listener_open_unix
 * refuses any other (audit F111: its header named the wrong refusal). A mode
 * outside the two must be refused with LISTENER_ERR_ARG before anything is
 * created; the two it allows must come out exactly as asked. */
static void test_listener_modes(void)
{
    static const mode_t refused[] = { 0666, 0644, 0700, 0 };
    int all_refused = 1;
    for (size_t i = 0; i < sizeof refused / sizeof refused[0]; i++) {
        char path[384];
        snprintf(path, sizeof path, "%s/mode-%03o.sock", g_dir, (unsigned)refused[i]);
        int fd = -1;
        struct stat st;
        const listener_status_t r = listener_open_unix(path, 8, refused[i], &fd);
        if (r != LISTENER_ERR_ARG || fd != -1 || stat(path, &st) == 0) {
            printf("  modes: %03o was not refused cleanly (status %d, fd %d)\n", (unsigned)refused[i], (int)r, fd);
            all_refused = 0;
        }
        if (fd >= 0) { listener_close(&fd, path); }
    }
    CHECK(all_refused,
          "modes: a socket mode other than spec 8's two is refused with LISTENER_ERR_ARG, and nothing is created");

    static const mode_t allowed[] = { LISTENER_MODE_GROUP, LISTENER_MODE_PRIVATE };
    int all_exact = 1;
    for (size_t i = 0; i < sizeof allowed / sizeof allowed[0]; i++) {
        char path[384];
        snprintf(path, sizeof path, "%s/mode-ok-%03o.sock", g_dir, (unsigned)allowed[i]);
        int fd = -1;
        struct stat st;
        if (listener_open_unix(path, 8, allowed[i], &fd) != LISTENER_OK || fd < 0 ||
            stat(path, &st) != 0 || (st.st_mode & 07777) != allowed[i]) {
            printf("  modes: %03o did not open as exactly that mode\n", (unsigned)allowed[i]);
            all_exact = 0;
        }
        if (fd >= 0) { listener_close(&fd, path); }
    }
    CHECK(all_exact, "modes: 0660 and 0600 each open, as exactly that mode (the canary)");
}

/* ------------------------------------------- the listener's socket path */

/* V4-49: listener_open_unix's path rules, and listener_accept_ex's bound.
 * V4-44's coverage showed the path-length refusal had never run, nor the
 * allowlist bound, and no test named the not-a-socket refusal. A path one byte
 * too long must be refused rather than truncated (a truncated sun_path binds
 * some OTHER path); anything at the path that is not a socket -- a file an
 * operator owns, a symlink an attacker planted -- is refused and left alone;
 * a stale socket from a crash is replaced, so a crash cannot wedge the
 * service (the canary). */
static int lp_count(const char *path)
{
    struct stat st;
    return lstat(path, &st) == 0;
}

static void test_listener_paths(void)
{
    struct sockaddr_un probe;
    const size_t cap = sizeof probe.sun_path;
    char dir[272];                 /* g_dir is 256: room for "/lp" (gcc -Wformat-truncation, F19) */
    snprintf(dir, sizeof dir, "%s/lp", g_dir);
    CHECK(mkdir(dir, 0700) == 0 && strlen(dir) + 2u < cap, "paths: a short scratch directory");

    /* the length rule: cap-1 characters fit (with the NUL), cap do not */
    char fits[512], over[512];
    { size_t l = strlen(dir);
      memcpy(fits, dir, l); fits[l++] = '/';
      while (l < cap - 1u) { fits[l++] = 'a'; }
      fits[l] = '\0';
      memcpy(over, fits, l); over[l] = 'b'; over[l + 1u] = '\0'; }
    int fd = -1;
    CHECK(strlen(fits) == cap - 1u && listener_open_unix(fits, 4, LISTENER_MODE_PRIVATE, &fd) == LISTENER_OK && fd >= 0,
          "paths: a socket path of sun_path's capacity less one opens -- the canary");
    if (fd >= 0) { listener_close(&fd, fits); }
    fd = -1;
    const listener_status_t lr = listener_open_unix(over, 4, LISTENER_MODE_PRIVATE, &fd);
    { char trunc[512]; memcpy(trunc, over, cap - 1u); trunc[cap - 1u] = '\0';
      CHECK(strlen(over) == cap && lr == LISTENER_ERR_PATH && fd == -1 && !lp_count(over) && !lp_count(trunc),
            "paths: a socket path one byte over sun_path's capacity is refused, and no socket is created at it or at its truncation"); }

    /* something that is not a socket at the path is refused, and untouched */
    char file[320], lnk[320], live[320];
    snprintf(file, sizeof file, "%s/file.sock", dir);
    snprintf(lnk, sizeof lnk, "%s/link.sock", dir);
    snprintf(live, sizeof live, "%s/live.sock", dir);
    { FILE *f = fopen(file, "w"); if (f) { fputs("operator data", f); fclose(f); } }
    fd = -1;
    { const listener_status_t r = listener_open_unix(file, 4, LISTENER_MODE_PRIVATE, &fd);
      char got[32] = {0}; FILE *f = fopen(file, "r"); if (f) { (void)!fread(got, 1, sizeof got - 1u, f); fclose(f); }
      CHECK(r == LISTENER_ERR_PATH && fd == -1 && strcmp(got, "operator data") == 0,
            "paths: a regular file at the socket path is refused, and left exactly as it was"); }
    int lfd = -1;
    CHECK(listener_open_unix(live, 4, LISTENER_MODE_PRIVATE, &lfd) == LISTENER_OK && symlink(live, lnk) == 0,
          "paths: a live socket, and a symlink to it");
    fd = -1;
    { const listener_status_t r = listener_open_unix(lnk, 4, LISTENER_MODE_PRIVATE, &fd);
      struct stat ls, ts;
      CHECK(r == LISTENER_ERR_PATH && fd == -1 && lstat(lnk, &ls) == 0 && S_ISLNK(ls.st_mode) &&
            stat(live, &ts) == 0 && S_ISSOCK(ts.st_mode),
            "paths: a symlink at the socket path is refused, not followed or removed, and its target is untouched"); }
    (void)unlink(lnk);

    /* V4-362 (F777): a loopback port that is taken is in use too, and says
     * so; it said `bind`, like every other failure of bind, and the start
     * that met it removed a store the port's holder might be serving. */
    { int a1 = -1, a2 = -1;
      uint16_t got = 0;
      const listener_status_t r1 = listener_open_loopback(0, 4, &a1, &got);
      const listener_status_t r2 = (r1 == LISTENER_OK && got != 0u) ? listener_open_loopback(got, 4, &a2, NULL) : LISTENER_ERR_ARG;
      CHECK(r1 == LISTENER_OK && r2 == LISTENER_ERR_IN_USE && a2 == -1,
            "paths: a loopback port that something is listening on is refused as in-use (F777)");
      if (a1 >= 0) { (void)close(a1); }
      if (a2 >= 0) { (void)close(a2); } }

    /* F204: a socket something is LISTENING on is another daemon's, not a
     * leftover. It is refused, and it stays that listener's: the same file,
     * and a connection made to the path afterwards arrives at lfd. */
    { struct stat before, after;
      const int had = stat(live, &before);
      fd = -1;
      const listener_status_t r = listener_open_unix(live, 4, LISTENER_MODE_PRIVATE, &fd);
      CHECK(r == LISTENER_ERR_IN_USE && fd == -1 && strcmp(listener_status_name(r), "in-use") == 0,
            "paths: a socket that is being listened on is refused as in-use (F204)");
      if (fd >= 0) { (void)close(fd); fd = -1; }  /* the old code's new listener: do not let it answer below */
      int reached = 0;
      { int drained = -1;                          /* whatever the refusal's own look left queued */
        while (listener_accept_ex(lfd, NULL, 0u, &drained, NULL) == LISTENER_OK) { (void)close(drained); drained = -1; }
        struct sockaddr_un a;
        memset(&a, 0, sizeof a);
        a.sun_family = AF_UNIX;
        memcpy(a.sun_path, live, strlen(live));
        const int c = socket(AF_UNIX, SOCK_STREAM, 0);
        if (c >= 0 && connect(c, (const struct sockaddr *)&a, sizeof a) == 0) {
            int got = -1;
            reached = listener_accept_ex(lfd, NULL, 0u, &got, NULL) == LISTENER_OK;
            if (got >= 0) { (void)close(got); }
        }
        if (c >= 0) { (void)close(c); } }
      CHECK(had == 0 && stat(live, &after) == 0 && before.st_ino == after.st_ino && reached,
            "paths: and it is left in place, still reaching the listener that holds it (F204)"); }

    /* a stale socket (its listener gone) is replaced -- the canary */
    listener_close(&lfd, NULL);                    /* the fd only: the socket file stays */
    fd = -1;
    CHECK(lp_count(live) && listener_open_unix(live, 4, LISTENER_MODE_PRIVATE, &fd) == LISTENER_OK && fd >= 0,
          "paths: a stale socket left by a crash is replaced, so it cannot wedge the service -- the canary");

    /* V4-363 (F784): `in-use` is for an address that is taken and for
     * nothing else. A path that cannot be bound because its directory
     * cannot be written is `bind`: nothing holds it, and a start that fails
     * so removes the store it created. (Root can write any directory.) */
    if (geteuid() != 0) {
        char rodir[320], ropath[340];
        snprintf(rodir, sizeof rodir, "%s/ro", dir);
        snprintf(ropath, sizeof ropath, "%s/x.sock", rodir);
        int rfd = -1;
        const int made = mkdir(rodir, 0555);
        const listener_status_t rr = listener_open_unix(ropath, 4, LISTENER_MODE_PRIVATE, &rfd);
        CHECK(made == 0 && rr == LISTENER_ERR_BIND && rfd == -1 && strcmp(listener_status_name(rr), "bind") == 0,
              "paths: a path whose directory cannot be written is refused as bind, not as in-use (F784)");
        if (rfd >= 0) { (void)close(rfd); }
        (void)chmod(rodir, 0755);
        (void)rmdir(rodir);
    }

    /* listener_accept_ex's allowlist bound */
    { uid_t allow[LISTENER_MAX_ALLOW + 1u];
      for (size_t i = 0; i < LISTENER_MAX_ALLOW + 1u; i++) { allow[i] = getuid(); }
      int c = -1;
      CHECK(listener_accept_ex(fd, allow, LISTENER_MAX_ALLOW + 1u, &c, NULL) == LISTENER_ERR_ARG && c == -1,
            "paths: an allowlist longer than LISTENER_MAX_ALLOW is refused as a bad argument");
      c = -1;
      CHECK(listener_accept_ex(fd, allow, LISTENER_MAX_ALLOW, &c, NULL) == LISTENER_AGAIN && c == -1,
            "paths: an allowlist of exactly LISTENER_MAX_ALLOW is accepted (nothing pending yet) -- the canary"); }
    /* F130: closing with no listener held removes nothing at the path -- the
     * daemon's start-up cleanup calls listener_close for listeners that never
     * opened. A held one is still unlinked: the canary. */
    { int none = -1;
      listener_close(&none, file);                /* file.sock: "operator data", from above */
      char got[32] = {0}; FILE *f = fopen(file, "r"); if (f) { (void)!fread(got, 1, sizeof got - 1u, f); fclose(f); }
      CHECK(strcmp(got, "operator data") == 0,
            "paths: listener_close with no listener held leaves the file at the path alone (F130)"); }
    if (fd >= 0) {
        listener_close(&fd, live);
        struct stat st;
        CHECK(fd == -1 && lstat(live, &st) != 0 && errno == ENOENT,
              "paths: listener_close on a held listener closes it and unlinks its socket -- the canary");
    }
    (void)unlink(file); (void)unlink(fits); (void)rmdir(dir);
}

/* -------------------------------------- the CLI client's frame reader */

/* V4-43 (audit F122 item 2): ws_client_read_message parses what a SERVER
 * sends the CLI. V4-40's coverage run found none of its refusals had ever
 * run, the bound of a frame against the caller's buffer included -- the one
 * check between a hostile server and a write past `out`. The daemon's side
 * of the framing is fuzzed (fuzz_ws); this side is driven here, frame by
 * frame, from a byte array. */
typedef struct { const uint8_t *p; size_t n, off; } cr_src_t;
static int cr_read(void *ctx, uint8_t *buf, size_t want)
{
    cr_src_t *s = (cr_src_t *)ctx;
    if (s->off == s->n) { return 1; }              /* clean EOF at a boundary */
    if (s->n - s->off < want) { s->off = s->n; return -1; }
    memcpy(buf, s->p + s->off, want);
    s->off += want;
    return 0;
}

/* One server frame: FIN|op (plus `extra` header bits), unmasked unless
 * `mask_bit`, with the shortest length encoding unless `force64`. */
static size_t cr_frame(uint8_t *out, uint8_t b0, int mask_bit, int force64, const uint8_t *pl, size_t n)
{
    size_t h = 0;
    out[h++] = b0;
    const uint8_t m = mask_bit ? 0x80u : 0x00u;
    if (force64 || n > 0xffffu) {
        out[h++] = (uint8_t)(m | 127u);
        for (int i = 7; i >= 0; i--) { out[h++] = (uint8_t)((uint64_t)n >> (8 * i)); }
    } else if (n > 125u) {
        out[h++] = (uint8_t)(m | 126u); out[h++] = (uint8_t)(n >> 8); out[h++] = (uint8_t)n;
    } else {
        out[h++] = (uint8_t)(m | n);
    }
    if (n > 0u) { memcpy(out + h, pl, n); }
    return h + n;
}

static ws_client_status_t cr_run(const uint8_t *wire, size_t wn, uint8_t *out, size_t cap, size_t *len)
{
    cr_src_t s = { wire, wn, 0u };
    return ws_client_read_message(cr_read, &s, out, cap, len);
}

/* F334: the client's check of the server's 101, as a whole response. */
static int c101(const char *resp, const char *expect)
{
    return ws_client_check_101((const uint8_t *)resp, strlen(resp), expect);
}

static void test_client_check_101(void)
{
    static const char E[] = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";
    CHECK(c101("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
               "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n", E) == 0,
          "client 101: a correct response is accepted -- the canary");
    CHECK(c101("HTTP/1.1 101 Switching Protocols\r\nconnection: keep-alive, upgrade\r\nUPGRADE: WebSocket\r\n"
               "sec-websocket-accept:   s3pPLMBiTxaQ9kYGzzhZRbK+xOo=  \r\n\r\n", E) == 0,
          "client 101: header names in any case, in any order, with blanks around the value, are accepted");
    CHECK(c101("HTTP/1.1 1010 x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
               "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n", E) != 0,
          "client 101: a status that only begins with 101 is refused");
    CHECK(c101("HTTP/1.1 101 x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
               "X-Junk: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n", E) != 0,
          "client 101: the accept value in some other header is refused");
    CHECK(c101("HTTP/1.1 101 x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
               "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=EXTRA\r\n\r\n", E) != 0,
          "client 101: an accept value with bytes after it is refused");
    CHECK(c101("HTTP/1.1 101 x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
               "Sec-WebSocket-Accept: wrong\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n", E) != 0,
          "client 101: two accept headers are refused");
    CHECK(c101("HTTP/1.1 101 x\r\nConnection: Upgrade\r\n"
               "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n", E) != 0,
          "client 101: a response with no Upgrade: websocket is refused");
    CHECK(c101("HTTP/1.1 101 x\r\nUpgrade: websocket\r\n"
               "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n", E) != 0,
          "client 101: a response with no Connection: Upgrade is refused");
    CHECK(c101("HTTP/1.1 101 x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
               "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n", E) != 0,
          "client 101: a header block that does not end is refused");
}

static void test_client_reader(void)
{
    static uint8_t wire[80000], out[72000], big[70000];
    uint8_t pl[300];
    for (size_t i = 0; i < sizeof pl; i++) { pl[i] = (uint8_t)(i * 7u + 1u); }
    for (size_t i = 0; i < sizeof big; i++) { big[i] = (uint8_t)(i * 13u + 5u); }
    const uint8_t BIN = (uint8_t)(0x80u | WS_OP_BINARY);
    size_t n, len;

    /* The canaries: each length encoding delivers its payload whole. */
    n = cr_frame(wire, BIN, 0, 0, pl, 5);
    CHECK(cr_run(wire, n, out, sizeof out, &len) == WS_CLIENT_OK && len == 5u && memcmp(out, pl, 5) == 0,
          "client reader: a 7-bit-length binary frame is delivered whole");
    n = cr_frame(wire, BIN, 0, 0, pl, 300);
    CHECK(cr_run(wire, n, out, sizeof out, &len) == WS_CLIENT_OK && len == 300u && memcmp(out, pl, 300) == 0,
          "client reader: a 16-bit-length binary frame is delivered whole");
    n = cr_frame(wire, BIN, 0, 0, big, sizeof big);
    CHECK(cr_run(wire, n, out, sizeof out, &len) == WS_CLIENT_OK && len == sizeof big && memcmp(out, big, sizeof big) == 0,
          "client reader: a 64-bit-length binary frame is delivered whole");

    /* The bound against the caller's buffer. Guard bytes past `cap` must be
     * untouched: without the bound, the payload is read straight past it. */
    { uint8_t g[40]; memset(g, 0xa5, sizeof g);
      n = cr_frame(wire, BIN, 0, 0, pl, 17);
      const ws_client_status_t st = cr_run(wire, n, g, 16u, &len);
      int intact = 1; for (size_t i = 16; i < sizeof g; i++) { if (g[i] != 0xa5u) { intact = 0; } }
      CHECK(st == WS_CLIENT_PROTOCOL && intact,
            "client reader: a frame one byte longer than the buffer is refused, and nothing is written past it");
      n = cr_frame(wire, BIN, 0, 0, pl, 16);
      CHECK(cr_run(wire, n, g, 16u, &len) == WS_CLIENT_OK && len == 16u && g[16] == 0xa5u,
            "client reader: a frame exactly the buffer's size is delivered -- the canary"); }

    /* RFC 6455 §5.1-§5.2 refusals. */
    { int all = 1;
      const uint8_t rsv[] = { 0x10u, 0x20u, 0x40u };
      for (size_t i = 0; i < sizeof rsv; i++) {
          n = cr_frame(wire, (uint8_t)(BIN | rsv[i]), 0, 0, pl, 5);
          if (cr_run(wire, n, out, sizeof out, &len) != WS_CLIENT_PROTOCOL) { all = 0; }
      }
      CHECK(all, "client reader: a frame with any RSV bit set is refused (no extension was negotiated)"); }
    n = cr_frame(wire, BIN, 1, 0, pl, 5);
    CHECK(cr_run(wire, n, out, sizeof out, &len) == WS_CLIENT_PROTOCOL,
          "client reader: a masked frame from the server is refused (RFC 6455 5.1)");
    /* On a binary frame the buffer's bound would refuse such a length anyway;
     * on a Close, only the top-bit rule stands between it and CLOSED. */
    { n = cr_frame(wire, BIN, 0, 1, pl, 5);
      wire[2] |= 0x80u;                              /* the 64-bit length's top bit */
      const ws_client_status_t b = cr_run(wire, n, out, sizeof out, &len);
      n = cr_frame(wire, (uint8_t)(0x80u | WS_OP_CLOSE), 0, 1, NULL, 0);
      wire[2] |= 0x80u;
      CHECK(b == WS_CLIENT_PROTOCOL && cr_run(wire, n, out, sizeof out, &len) == WS_CLIENT_PROTOCOL,
            "client reader: a 64-bit length with its top bit set is refused, on a Close as on a binary frame"); }
    n = cr_frame(wire, (uint8_t)(0x80u | 0x1u), 0, 0, pl, 5);
    CHECK(cr_run(wire, n, out, sizeof out, &len) == WS_CLIENT_PROTOCOL,
          "client reader: a text frame is refused");
    n = cr_frame(wire, (uint8_t)WS_OP_BINARY, 0, 0, pl, 5);
    CHECK(cr_run(wire, n, out, sizeof out, &len) == WS_CLIENT_PROTOCOL,
          "client reader: a binary frame without FIN (a fragment) is refused");
    n = cr_frame(wire, (uint8_t)(0x80u | WS_OP_CONT), 0, 0, pl, 5);
    CHECK(cr_run(wire, n, out, sizeof out, &len) == WS_CLIENT_PROTOCOL,
          "client reader: a continuation frame is refused");

    /* Control frames: a ping or pong is drained and skipped, so the message
     * after it is the one delivered; one over 125 bytes is refused. */
    { size_t w = cr_frame(wire, (uint8_t)(0x80u | WS_OP_PING), 0, 0, NULL, 0);
      w += cr_frame(wire + w, (uint8_t)(0x80u | WS_OP_PONG), 0, 0, pl + 100, 4);
      w += cr_frame(wire + w, BIN, 0, 0, pl, 9);
      CHECK(cr_run(wire, w, out, sizeof out, &len) == WS_CLIENT_OK && len == 9u && memcmp(out, pl, 9) == 0,
            "client reader: a ping and a pong are skipped, and the binary frame after them is delivered"); }
    n = cr_frame(wire, (uint8_t)(0x80u | WS_OP_PING), 0, 0, pl, 126);
    CHECK(cr_run(wire, n, out, sizeof out, &len) == WS_CLIENT_PROTOCOL,
          "client reader: a control frame over 125 bytes is refused");
    n = cr_frame(wire, (uint8_t)(0x80u | WS_OP_CLOSE), 0, 0, NULL, 0);
    CHECK(cr_run(wire, n, out, sizeof out, &len) == WS_CLIENT_CLOSED,
          "client reader: a Close frame reports CLOSED");

    /* F335: the shortest length encoding, and control frames whole and
     * small -- what ws_consume has always asked of a client. */
    { n = cr_frame(wire, BIN, 0, 1, pl, 5);                      /* 64-bit form for 5 bytes */
      const ws_client_status_t a64 = cr_run(wire, n, out, sizeof out, &len);
      n = cr_frame(wire, BIN, 0, 1, pl, 300);                    /* 64-bit form for 300 bytes */
      const ws_client_status_t b64 = cr_run(wire, n, out, sizeof out, &len);
      CHECK(a64 == WS_CLIENT_PROTOCOL && b64 == WS_CLIENT_PROTOCOL,
            "client reader: a 64-bit length for a payload 16 bits would hold is refused (RFC 6455 5.2)"); }
    { wire[0] = BIN; wire[1] = 126u; wire[2] = 0u; wire[3] = 5u; memcpy(wire + 4, pl, 5);
      CHECK(cr_run(wire, 9u, out, sizeof out, &len) == WS_CLIENT_PROTOCOL,
            "client reader: a 16-bit length for a payload 7 bits would hold is refused (RFC 6455 5.2)");
      wire[2] = 0u; wire[3] = 126u; memcpy(wire + 4, pl, 126);
      CHECK(cr_run(wire, 130u, out, sizeof out, &len) == WS_CLIENT_OK && len == 126u,
            "client reader: the smallest 16-bit length, 126, is delivered -- the canary"); }
    { size_t w = cr_frame(wire, (uint8_t)WS_OP_PING, 0, 0, NULL, 0);           /* a ping without FIN */
      w += cr_frame(wire + w, BIN, 0, 0, pl, 9);
      CHECK(cr_run(wire, w, out, sizeof out, &len) == WS_CLIENT_PROTOCOL,
            "client reader: a fragmented control frame is refused, not skipped (RFC 6455 5.5)");
      n = cr_frame(wire, (uint8_t)WS_OP_CLOSE, 0, 0, NULL, 0);                 /* a Close without FIN */
      CHECK(cr_run(wire, n, out, sizeof out, &len) == WS_CLIENT_PROTOCOL,
            "client reader: a Close without FIN is refused");
      n = cr_frame(wire, (uint8_t)(0x80u | WS_OP_CLOSE), 0, 0, pl, 126);
      CHECK(cr_run(wire, n, out, sizeof out, &len) == WS_CLIENT_PROTOCOL,
            "client reader: a Close over 125 bytes is refused");
      n = cr_frame(wire, (uint8_t)(0x80u | WS_OP_CLOSE), 0, 0, pl, 125);
      CHECK(cr_run(wire, n, out, sizeof out, &len) == WS_CLIENT_CLOSED,
            "client reader: a Close of 125 bytes reports CLOSED -- the canary"); }

    /* EOF: clean at a boundary, an I/O error inside a frame. */
    CHECK(cr_run(wire, 0u, out, sizeof out, &len) == WS_CLIENT_CLOSED,
          "client reader: end of stream at a frame boundary reports CLOSED");
    n = cr_frame(wire, BIN, 0, 0, pl, 300);
    CHECK(cr_run(wire, 3u, out, sizeof out, &len) == WS_CLIENT_IO &&
          cr_run(wire, n - 1u, out, sizeof out, &len) == WS_CLIENT_IO,
          "client reader: a stream that ends inside a header or a payload reports IO");
}

/* V4-287 (F478, F479): one URL, one request -- what the fifty-third review
 * found. Every row was accepted before; the controls still are. */
#define V287_TAIL "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
static void test_one_request_v287(void)
{
    static const struct { const char *name, *req; } bad[] = {
        { "upgrade: a bare `state` before a second one is two states, refused (F478)",
          "GET /a?state&state=X HTTP/1.1" V287_TAIL },
        { "upgrade: a bare `state` after one is two states, refused (F478)",
          "GET /a?state=X&state HTTP/1.1" V287_TAIL },
        { "upgrade: a percent-encoded `state` name is refused, not read as another parameter (F478)",
          "GET /a?%73tate=A&state=B HTTP/1.1" V287_TAIL },
        { "upgrade: ...and after the real one too (F478)",
          "GET /a?state=A&%73tate=B HTTP/1.1" V287_TAIL },
        { "upgrade: a `+` in the query is refused (F478)",
          "GET /a?state=A+B HTTP/1.1" V287_TAIL },
        { "upgrade: a fragment in the target is refused, not kept in the state (F478)",
          "GET /a?state=A#frag HTTP/1.1" V287_TAIL },
        { "upgrade: a bare-LF line is refused: one framing of the request (F479)",
          "GET /a?state=A HTTP/1.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
          "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\n\nGARBAGE\r\n\r\n" },
        { "upgrade: a bare-LF request line is refused (F479)",
          "GET /a?state=A HTTP/1.1\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
          "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n" },
        { "upgrade: two Sec-WebSocket-Key headers are refused (RFC 6455 11.3.1, F479)",
          "GET /a HTTP/1.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n"
          "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n" },
        { "upgrade: Upgrade: h2c then Upgrade: websocket is refused, not read as the last (F479)",
          "GET /a HTTP/1.1\r\nUpgrade: h2c\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
          "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n" },
        { "upgrade: two Connection headers are refused (F479)",
          "GET /a HTTP/1.1\r\nUpgrade: websocket\r\nConnection: close\r\nConnection: Upgrade\r\n"
          "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n" },
        { "upgrade: two Sec-WebSocket-Version headers are refused (F479)",
          "GET /a HTTP/1.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
          "Sec-WebSocket-Version: 8\r\nSec-WebSocket-Version: 13\r\n\r\n" },
    };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        ws_t w;
        CHECK(upgrade_of(bad[i].req, &w) == WS_ERR_PROTOCOL, bad[i].name);
    }
    ws_t w;
    CHECK(upgrade_of("GET /authd/v1?state=00ff HTTP/1.1" V287_TAIL, &w) == WS_OK &&
          w.state_len == 4u && memcmp(w.state, "00ff", 4) == 0,
          "upgrade: a hex state, CRLF throughout, each header once, is accepted (the control)");
    CHECK(upgrade_of("GET /authd/v1?state HTTP/1.1" V287_TAIL, &w) == WS_OK && w.state_len == 0u,
          "upgrade: one bare `state` is the empty state, as URLSearchParams reads it (F478)");
}

/* B-07 / F913: high-rate network WARN events throttle to 1 line per second
 * while every refusal is still counted. */
static void test_v385_warn_throttle(void)
{
    static h_daemon_t d;
    CHECK(h_start_ex(&d, g_dir, "v385_warn.sqlite3", 0, 1) == 0,
          "v385 warn: daemon starts with proxy_v2");
    mldsa_keypair_t kp;
    CHECK(mldsa_keypair_generate(&kp) == 0, "v385 warn: key");
    enroll_direct(&d, HANDLE1, sizeof HANDLE1, &kp);
    ratelimit_init(&d.rl, d.rl_table, RATELIMIT_ENTRIES, 1u, 1u, 10000u, 8u, d.app.now_ms);

    char *lb = NULL;
    size_t ll = 0;
    FILE *lf = open_memstream(&lb, &ll);
    CHECK(lf != NULL, "v385 warn: capture log");
    authd_log_init(lf, AUTHD_LOG_WARN);

    authd_slot_t s;
    memset(&s, 0, sizeof s);
    s.kind = SLOT_KIND_PROTO;
    s.index = 0u;
    conn_io_reset(&s.io);
    conn_io_set_mode(&s.io, CONN_IO_MODE_WS);
    s.io.proxy.addr.family = 0u;

    /* refused-no-client-address */
    d.app.now_ms = 1000u;
    for (int i = 0; i < 4; i++) { (void)authd_conn_on_addr(&d.app, &s); }
    d.app.now_ms = 2000u;
    (void)authd_conn_on_addr(&d.app, &s);
    fflush(lf);
    CHECK(d.app.refused_no_address == 5u && count_of(lb, "event=refused-no-client-address") == 2u,
          "v385 warn: refused-no-client-address throttles to 1/s while counting all 5 (B-07)");

    /* refused-rate-limited */
    s.io.proxy.addr.family = 4u;
    s.io.proxy.addr.addr[0] = 203u; s.io.proxy.addr.addr[1] = 0u;
    s.io.proxy.addr.addr[2] = 113u; s.io.proxy.addr.addr[3] = 9u;
    d.app.now_ms = 3000u;
    CHECK(authd_conn_on_addr(&d.app, &s) == EV_ACTION_CONTINUE, "v385 warn: first rate admit");
    s.addr_admitted = 0;
    for (int i = 0; i < 4; i++) { (void)authd_conn_on_addr(&d.app, &s); }
    d.app.now_ms = 4000u;
    (void)authd_conn_on_addr(&d.app, &s);
    fflush(lf);
    CHECK(d.app.refused_rate == 5u && count_of(lb, "event=refused-rate-limited") == 2u,
          "v385 warn: refused-rate-limited throttles to 1/s while counting all 5 (B-07)");

    /* server-hello-failed detail=ledger-full */
    for (size_t i = 0; i < d.nslots; i++) {
        uint8_t hsid[WIRE_HANDSHAKE_ID_LEN];
        uint8_t dig[HANDSHAKE_TRANSCRIPT_HASH_BYTES];
        memset(hsid, (int)(i + 1u), sizeof hsid);
        memset(dig, 0xaa, sizeof dig);
        (void)handshake_pending_insert(&d.pending, hsid, dig);
    }
    keystore_t ks;
    keystore_init(&ks);
    CHECK(keystore_add(&ks, H_SERVER_ID, sizeof H_SERVER_ID, d.server_kp.public_key) == KEYSTORE_OK,
          "v385 warn: pin server key");
    uint8_t ch[AUTHD_FRAME_MAX];
    size_t ch_len = 0;
    handshake_ctx_t cli;
    memset(&cli, 0, sizeof cli);
    d.app.now_ms = 5000u;
    const uint64_t hf0 = d.app.handshakes_failed;
    if (handshake_initiator_init(&cli, HANDLE1, sizeof HANDLE1, &kp, &ks,
                                 H_SERVER_ID, sizeof H_SERVER_ID) == HANDSHAKE_OK &&
        handshake_initiator_create_client_hello(&cli, ch, sizeof ch, &ch_len) == HANDSHAKE_OK) {
        for (int i = 0; i < 3; i++) {
            authd_conn_bind(&d.app, &s);
            (void)authd_conn_on_frame(&d.app, &s, ch, ch_len);
            authd_conn_on_close(&d.app, &s);
        }
        d.app.now_ms = 6000u;
        authd_conn_bind(&d.app, &s);
        (void)authd_conn_on_frame(&d.app, &s, ch, ch_len);
        authd_conn_on_close(&d.app, &s);
    }
    handshake_ctx_wipe(&cli);
    keystore_wipe(&ks);
    fflush(lf);
    CHECK(d.app.handshakes_failed == hf0 + 4u &&
          count_of(lb, "event=server-hello-failed") == 2u &&
          count_of(lb, "detail=ledger-full") == 2u,
          "v385 warn: server-hello-failed ledger-full throttles to 1/s while counting all 4 (B-07)");

    /* AUTHD-F5: DENY_ADDR flood must not suppress DENY_TABLE (503) WARN log. */
    {
        ratelimit_t small_rl;
        ratelimit_entry_t small_tab[1];
        ratelimit_init(&small_rl, small_tab, 1u, 1u, 1u, 10000u, 8u, 7000u);
        ratelimit_t *orig_rl = d.app.rl;
        d.app.rl = &small_rl;
        authd_slot_t s_a, s_b;
        memset(&s_a, 0, sizeof s_a);
        memset(&s_b, 0, sizeof s_b);
        s_a.kind = s_b.kind = SLOT_KIND_PROTO;
        s_a.index = 0u; s_b.index = 1u;
        conn_io_reset(&s_a.io); conn_io_set_mode(&s_a.io, CONN_IO_MODE_WS);
        conn_io_reset(&s_b.io); conn_io_set_mode(&s_b.io, CONN_IO_MODE_WS);
        s_a.io.proxy.addr.family = 4u;
        s_a.io.proxy.addr.addr[0] = 203u; s_a.io.proxy.addr.addr[3] = 41u;
        s_b.io.proxy.addr.family = 4u;
        s_b.io.proxy.addr.addr[0] = 203u; s_b.io.proxy.addr.addr[3] = 42u;
        d.app.now_ms = 7000u;
        CHECK(authd_conn_on_addr(&d.app, &s_a) == EV_ACTION_CONTINUE, "v389 warn: fill 1-entry table");
        s_a.addr_admitted = 0;
        const uint64_t tbl0 = count_of(lb, "limiter-table-full");
        (void)authd_conn_on_addr(&d.app, &s_a); /* DENY_ADDR consumes log_rate_ms at 7000 */
        (void)authd_conn_on_addr(&d.app, &s_b); /* DENY_TABLE must still log at 7000 */
        (void)authd_conn_on_addr(&d.app, &s_b); /* second DENY_TABLE throttled within 1s */
        fflush(lf);
        CHECK(count_of(lb, "limiter-table-full") == tbl0 + 1u,
              "v389 warn: DENY_ADDR flood does not mask DENY_TABLE 503 WARN and 503 throttles at 1/s");
        d.app.rl = orig_rl;
    }

    authd_log_init(stderr, AUTHD_LOG_ERROR);
    if (lf != NULL) { fclose(lf); }
    free(lb);
    mldsa_keypair_free(&kp);
    h_stop(&d);
}

/* V4-389 (AUTHD-F1, AUTHD-F2, AUTHD-F3): O(n) sweep at RATELIMIT_ENTRIES_MAX,
 * zero side-effect inserts on DENY_GLOBAL, and 4-way set-associative refund cap. */
static void test_v389_ratelimit_hardening(void)
{
    static ratelimit_t r;
    static ratelimit_entry_t big[RATELIMIT_ENTRIES_MAX];
    /* (a) 16,384 all-expired entries sweep cleanly without O(n^2) stall. */
    ratelimit_init(&r, big, RATELIMIT_ENTRIES_MAX, 1000u, 1u, 10000u, 8u, 1000u);
    for (size_t i = 0; i < RATELIMIT_ENTRIES_MAX; i++) {
        authd_addr_t a;
        memset(&a, 0, sizeof a);
        a.family = 4u;
        a.addr[0] = 10u;
        a.addr[1] = (uint8_t)((i >> 8) & 0xffu);
        a.addr[2] = (uint8_t)(i & 0xffu);
        a.addr[3] = 1u;
        if (ratelimit_admit(&r, &a, 1000u) == RATELIMIT_ALLOW) {
            ratelimit_release(&r, &a);
        }
    }
    ratelimit_sweep(&r, 1000u + ratelimit_hold_ms(1000u) + 1000u);
    size_t used_after = 0u;
    for (size_t i = 0; i < RATELIMIT_ENTRIES_MAX; i++) {
        if (big[i].key_len != 0u) { used_after++; }
    }
    CHECK(used_after == 0u,
          "v389 sweep: 16384 all-expired entries sweep cleanly to 0 occupied");

    /* (b) DENY_GLOBAL leaves zero new entries in r->e and r->p48. */
    static ratelimit_entry_t tiny[16];
    ratelimit_init(&r, tiny, 16u, 5u, 10u, 1u, 8u, 100u);
    authd_addr_t v6a, v6b;
    memset(&v6a, 0, sizeof v6a);
    memset(&v6b, 0, sizeof v6b);
    v6a.family = 6u; v6a.addr[0] = 0x20u; v6a.addr[1] = 0x01u; v6a.addr[5] = 1u;
    v6b.family = 6u; v6b.addr[0] = 0x20u; v6b.addr[1] = 0x01u; v6b.addr[5] = 2u;
    CHECK(ratelimit_admit(&r, &v6a, 100u) == RATELIMIT_ALLOW &&
          ratelimit_admit(&r, &v6b, 100u) == RATELIMIT_DENY_GLOBAL,
          "v389 admit: second IPv6 /48 denied by global bucket (canary)");
    CHECK(ratelimit_tokens_milli(&r, &v6b) == 0u,
          "v389 admit: DENY_GLOBAL inserts no new address entry");
    size_t p48_used = 0u;
    for (size_t i = 0; i < RATELIMIT_P48_ENTRIES; i++) {
        if (r.p48[i].used) { p48_used++; }
    }
    CHECK(p48_used == 1u,
          "v389 admit: DENY_GLOBAL inserts no new IPv6 /48 entry");

    /* (c) 4-way set-associative refund cap keeps abusive handle capped at 32
     * while 300 distinct handles still receive refunds. */
    ratelimit_init(&r, tiny, 16u, 1u, 40u, 10000u, 8u, 5000u);
    authd_addr_t nat;
    memset(&nat, 0, sizeof nat);
    nat.family = 4u; nat.addr[0] = 198u; nat.addr[1] = 51u; nat.addr[2] = 100u; nat.addr[3] = 7u;
    CHECK(ratelimit_admit(&r, &nat, 5000u) == RATELIMIT_ALLOW, "v389 hrefund: admit nat");
    ratelimit_release(&r, &nat);
    for (int i = 0; i < 300; i++) {
        uint8_t h[8];
        snprintf((char *)h, sizeof h, "u%06d", i);
        ratelimit_refund_for(&r, &nat, h, strlen((char *)h), 5000u);
    }
    CHECK(r.refunded == 300u && r.refund_capped == 0u && ratelimit_tokens_milli(&r, &nat) == 40000u,
          "v389 hrefund: 300 distinct handles are refunded without global 256-slot starvation");
    /* Exhaust one abusive handle's 32 refunds. */
    for (int i = 0; i < 35; i++) {
        ratelimit_refund_for(&r, &nat, (const uint8_t *)"abusive", 7u, 5000u);
    }
    CHECK(r.refunded == 332u && r.refund_capped == 3u,
          "v389 hrefund: single abusive handle caps at 32 refunds per window");
    /* Flooding 1500 other handles (1 refund each) must not evict the capped abusive handle. */
    for (int i = 0; i < 1500; i++) {
        uint8_t h[12];
        snprintf((char *)h, sizeof h, "flood%06d", i);
        ratelimit_refund_for(&r, &nat, h, strlen((char *)h), 5000u);
    }
    ratelimit_refund_for(&r, &nat, (const uint8_t *)"abusive", 7u, 5000u);
    CHECK(r.refund_capped == 4u,
          "v389 hrefund: capped abusive handle stays capped after colliding handles evict lowest-count ways");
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
    snprintf(g_dir, sizeof g_dir, "/tmp/authd-ws-XXXXXX");
    if (mkdtemp(g_dir) == NULL) { printf("FAIL: mkdtemp\n"); return 1; }

    test_codec();
    test_upgrade();
    test_frames();
    test_split_upgrade();
    test_reply_order();
    test_proxy_parse();
    test_proxy_pipeline();
    test_login_over_ws();
    test_ratelimit();
    test_v385_warn_throttle();
    test_v389_ratelimit_hardening();
    test_proxy_through_loop();
    test_proxy_uid_allowlist();
    test_listener_modes();
    test_listener_paths();
    test_client_reader();
    test_client_check_101();
    test_one_request_v287();

    { char cmd[512]; snprintf(cmd, sizeof cmd, "rm -rf '%s'", g_dir);
      if (system(cmd) != 0) { /* best-effort cleanup */ } }
    printf("%s: test_authd_ws (%d checks)\n", g_fail ? "FAIL" : "PASS", g_checks);
    return g_fail ? 1 : 0;
}
