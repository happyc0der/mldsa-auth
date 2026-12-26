/*
 * One mutual-authentication handshake and one protected message each way,
 * between an initiator ("alice") and a responder ("server"), in one process.
 *
 * In a real program the three handshake messages and the records cross a
 * connection of yours; everything else is as it is here. Read with
 * docs/library.md. Prints "CONSUMER-OK ..." and exits 0, or says what
 * failed and exits 1.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <sodium.h>

#include "handshake.h"
#include "session.h"

#define CHECK(cond, what)                                   \
    do {                                                    \
        if (!(cond)) {                                      \
            fprintf(stderr, "consumer: FAILED: %s\n", what); \
            exit(1);                                        \
        }                                                   \
    } while (0)

/* Too big for a stack you did not size: a keystore is ~64 KiB and a pending
 * store ~17 KiB. Static here; heap or a long-lived object in a server. */
static keystore_t g_alice_pins, g_server_pins;
static handshake_pending_store_t g_pending;

int main(void) {
    static const uint8_t alice_id[] = {'a', 'l', 'i', 'c', 'e'};
    static const uint8_t server_id[] = {'s', 'e', 'r', 'v', 'e', 'r'};

    /* Once, before anything else. (The library also does this the first
     * time it needs secret memory, so forgetting it is not a crash.) */
    CHECK(sodium_init() >= 0, "sodium_init");

    /* Long-term identity keys. The secret half lives in guarded memory. */
    mldsa_keypair_t alice_key, server_key;
    CHECK(mldsa_keypair_generate(&alice_key) == 0, "alice's identity key");
    CHECK(mldsa_keypair_generate(&server_key) == 0, "the server's identity key");

    /* Each side pins the other's PUBLIC key under the other's name. How the
     * public keys reach each other the first time is yours to decide, and it
     * is the whole of the trust: the handshake proves possession of the
     * pinned key and nothing else. */
    keystore_init(&g_alice_pins);
    keystore_init(&g_server_pins);
    CHECK(keystore_add(&g_alice_pins, server_id, sizeof(server_id), server_key.public_key) == KEYSTORE_OK,
          "alice pins the server");
    CHECK(keystore_add(&g_server_pins, alice_id, sizeof(alice_id), alice_key.public_key) == KEYSTORE_OK,
          "the server pins alice");

    /* The responder's ledger of handshakes in flight: one per process (or
     * per event loop), initialized once, never copied or moved. */
    CHECK(handshake_pending_store_init(&g_pending, HANDSHAKE_PENDING_MAX, HANDSHAKE_PENDING_TTL_MS_DEFAULT,
                                       NULL, NULL) == PENDING_OK,
          "the pending store");

    handshake_ctx_t alice = {0}, server = {0};
    CHECK(handshake_initiator_init(&alice, alice_id, sizeof(alice_id), &alice_key, &g_alice_pins, server_id,
                                   sizeof(server_id)) == HANDSHAKE_OK,
          "initiator init");
    CHECK(handshake_responder_init(&server, server_id, sizeof(server_id), &server_key, &g_server_pins,
                                   &g_pending) == HANDSHAKE_OK,
          "responder init");

    /* Message 1, alice -> server. */
    static uint8_t ch[CLIENT_HELLO_MAX_ENCODED_LEN], sh[SERVER_HELLO_MAX_ENCODED_LEN],
        ca[CLIENT_AUTH_MAX_ENCODED_LEN];
    size_t ch_len = 0, sh_len = 0, ca_len = 0;
    CHECK(handshake_initiator_create_client_hello(&alice, ch, sizeof(ch), &ch_len) == HANDSHAKE_OK, "ClientHello");
    CHECK(handshake_responder_accept_client_hello(&server, ch, ch_len) == HANDSHAKE_OK, "accept ClientHello");

    /* Message 2, server -> alice: the server's signature. */
    CHECK(handshake_responder_create_server_hello(&server, sh, sizeof(sh), &sh_len) == HANDSHAKE_OK, "ServerHello");
    CHECK(handshake_initiator_verify_server_hello(&alice, sh, sh_len) == HANDSHAKE_OK, "verify ServerHello");

    /* Message 3, alice -> server: alice's signature. */
    CHECK(handshake_initiator_create_client_auth(&alice, ca, sizeof(ca), &ca_len) == HANDSHAKE_OK, "ClientAuth");
    CHECK(handshake_initiator_finish(&alice) == HANDSHAKE_OK, "initiator finish");
    CHECK(handshake_responder_verify_client_auth(&server, ca, ca_len) == HANDSHAKE_OK, "verify ClientAuth");
    CHECK(handshake_responder_finish(&server) == HANDSHAKE_OK, "responder finish");

    /* Who was that? Ask before the session consumes the context. */
    uint8_t who[WIRE_ID_MAX_LEN];
    size_t who_len = 0;
    CHECK(handshake_get_peer_id(&server, who, &who_len) == HANDSHAKE_OK, "the peer's identity");
    CHECK(who_len == sizeof(alice_id) && memcmp(who, alice_id, who_len) == 0, "the peer is alice");
    CHECK(handshake_is_peer_confirmed(&server), "the server has proof of alice");

    /* Sessions: a zeroed session_t, then init, which wipes the context. */
    session_t alice_s, server_s;
    memset(&alice_s, 0, sizeof(alice_s));
    memset(&server_s, 0, sizeof(server_s));
    CHECK(session_init_from_handshake(&server_s, &server, NULL, NULL, NULL) == SESSION_OK, "server session");
    CHECK(session_init_from_handshake(&alice_s, &alice, NULL, NULL, NULL) == SESSION_OK, "alice session");

    /* The server speaks first (it may be an empty record): alice has no
     * proof that the server accepted her until she opens one. */
    static uint8_t rec[SESSION_MAX_RECORD_BYTES];
    static uint8_t pt[SESSION_OPEN_CAP_FOR(SESSION_MAX_RECORD_BYTES)];
    size_t rec_len = 0, pt_len = 0;
    static const uint8_t hello[] = "welcome, alice";
    CHECK(!session_is_peer_confirmed(&alice_s), "alice is not confirmed before the first record");
    CHECK(session_seal(&server_s, hello, sizeof(hello), rec, sizeof(rec), &rec_len) == SESSION_OK, "server seals");
    CHECK(session_open(&alice_s, rec, rec_len, pt, sizeof(pt), &pt_len) == SESSION_OK, "alice opens");
    CHECK(pt_len == sizeof(hello) && memcmp(pt, hello, pt_len) == 0, "alice reads what the server wrote");
    CHECK(session_is_peer_confirmed(&alice_s), "alice is confirmed after it");

    static const uint8_t reply[] = "thank you";
    CHECK(session_seal(&alice_s, reply, sizeof(reply), rec, sizeof(rec), &rec_len) == SESSION_OK, "alice seals");
    CHECK(session_open(&server_s, rec, rec_len, pt, sizeof(pt), &pt_len) == SESSION_OK, "server opens");
    CHECK(pt_len == sizeof(reply) && memcmp(pt, reply, pt_len) == 0, "the server reads what alice wrote");

    /* A record changed on the way is refused, and the session is over. */
    CHECK(session_seal(&alice_s, reply, sizeof(reply), rec, sizeof(rec), &rec_len) == SESSION_OK, "alice seals again");
    rec[rec_len - 1] ^= 0x01;
    CHECK(session_open(&server_s, rec, rec_len, pt, sizeof(pt), &pt_len) == SESSION_ERR_AUTH, "a changed record is refused");
    CHECK(session_get_state(&server_s) == SESSION_STATE_FAILED, "and ends the session");

    /* Everything that was initialized is wiped, whatever state it is in. */
    session_wipe(&alice_s);
    session_wipe(&server_s);
    handshake_ctx_wipe(&alice);
    handshake_ctx_wipe(&server);
    handshake_pending_store_wipe(&g_pending);
    keystore_wipe(&g_alice_pins);
    keystore_wipe(&g_server_pins);
    mldsa_keypair_free(&alice_key);
    mldsa_keypair_free(&server_key);

    printf("CONSUMER-OK c: handshake, peer identity, and records both ways\n");
    return 0;
}
