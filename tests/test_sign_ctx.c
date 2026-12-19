/*
 * V4-380 (F892): a program's own signatures under an identity key.
 *
 * mldsa_sign_ctx() and mldsa_verify_ctx() sign with an ML-DSA context
 * string, so that a signature a program makes for a purpose of its own can
 * never be one the handshake accepts. Three things are shown here:
 *
 *   1. the contract of the two functions (SC1 to SC9);
 *   2. that the context is FIPS 204's and not a construction of this
 *      project's: one signature made by another implementation, read from
 *      tests/golden/mldsa65_ctx_vector.txt, verifies here, and stops
 *      verifying when one byte of the context changes (SC10 to SC12);
 *   3. the case the functions exist for (SC13, SC14). A responder pins
 *      alice. Somebody who does not hold alice's key says hello as alice
 *      and takes the 32 bytes the handshake would have alice sign to a
 *      service of alice's that signs challenges with her identity key.
 *      Built on mldsa_sign(), that service lets the stranger in as alice;
 *      that is the control, and it is checked, so that this test cannot
 *      pass because the attack was written wrongly. Built on
 *      mldsa_sign_ctx(), the same steps end in a refused signature.
 *
 * Linked against mldsa_core and nothing else. The golden file's path is the
 * one argument.
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <sodium.h>

#include "handshake.h"
#include "keystore.h"
#include "mldsa_wrap.h"
#include "transcript.h"

static int g_failures = 0;

#define CHECK(cond, name)                    \
    do {                                      \
        if (cond) {                           \
            printf("PASS: %s\n", name);       \
        } else {                               \
            printf("FAIL: %s\n", name);       \
            g_failures++;                      \
        }                                      \
    } while (0)

static int all_zero(const uint8_t *p, size_t n)
{
    uint8_t acc = 0;
    for (size_t i = 0; i < n; i++) {
        acc |= p[i];
    }
    return acc == 0;
}

static const uint8_t CTX_DOOR[] = "example.org/door-unlock/v1";
static const uint8_t CTX_OTHER[] = "example.org/door-unlock/v2";
#define CTX_DOOR_LEN (sizeof CTX_DOOR - 1u)
#define CTX_OTHER_LEN (sizeof CTX_OTHER - 1u)

/* ---- 1. the contract --------------------------------------------------- */

static void test_contract(void)
{
    static const uint8_t msg[] = "an order to unlock door 7";
    const size_t msg_len = sizeof msg - 1u;

    mldsa_keypair_t kp;
    if (mldsa_keypair_generate(&kp) != 0) {
        printf("FAIL: v380 sign-ctx: no key pair could be made\n");
        g_failures++;
        return;
    }

    uint8_t sig[MLDSA_SIGNATURE_MAX_BYTES];
    size_t sig_len = 0;
    const int made = mldsa_sign_ctx(sig, &sig_len, msg, msg_len, CTX_DOOR, CTX_DOOR_LEN, &kp);
    CHECK(made == 0 && sig_len == MLDSA_SIGNATURE_MAX_BYTES &&
              mldsa_verify_ctx(msg, msg_len, sig, sig_len, CTX_DOOR, CTX_DOOR_LEN, kp.public_key) == 0,
          "v380 SC1: a signature made under a context verifies under that context");

    /* The property everything else rests on, in both directions. */
    CHECK(made == 0 && mldsa_verify(msg, msg_len, sig, sig_len, kp.public_key) != 0,
          "v380 SC2: a signature made under a context is not one mldsa_verify (the handshake's check) accepts");

    uint8_t bare[MLDSA_SIGNATURE_MAX_BYTES];
    size_t bare_len = 0;
    const int bare_made = mldsa_sign(bare, &bare_len, msg, msg_len, &kp);
    CHECK(bare_made == 0 && mldsa_verify(msg, msg_len, bare, bare_len, kp.public_key) == 0 &&
              mldsa_verify_ctx(msg, msg_len, bare, bare_len, CTX_DOOR, CTX_DOOR_LEN, kp.public_key) != 0,
          "v380 SC3: a signature made by mldsa_sign (the handshake's) is not one mldsa_verify_ctx accepts");

    CHECK(made == 0 &&
              mldsa_verify_ctx(msg, msg_len, sig, sig_len, CTX_OTHER, CTX_OTHER_LEN, kp.public_key) != 0 &&
              mldsa_verify_ctx(msg, msg_len, sig, sig_len, CTX_DOOR, CTX_DOOR_LEN - 1u, kp.public_key) != 0,
          "v380 SC4: a signature made under one context does not verify under another, nor under a prefix of its own");

    uint8_t msg2[sizeof msg];
    memcpy(msg2, msg, sizeof msg);
    msg2[0] ^= 0x01u;
    uint8_t sig2[MLDSA_SIGNATURE_MAX_BYTES];
    memcpy(sig2, sig, sizeof sig);
    sig2[100] ^= 0x01u;
    CHECK(made == 0 &&
              mldsa_verify_ctx(msg2, msg_len, sig, sig_len, CTX_DOOR, CTX_DOOR_LEN, kp.public_key) != 0 &&
              mldsa_verify_ctx(msg, msg_len, sig2, sig_len, CTX_DOOR, CTX_DOOR_LEN, kp.public_key) != 0 &&
              mldsa_verify_ctx(msg, msg_len, sig, sig_len - 1u, CTX_DOOR, CTX_DOOR_LEN, kp.public_key) != 0,
          "v380 SC5: one changed bit of the message or the signature, or a signature one byte short, is rejected");

    /* No context at all is the handshake's context: refused, on both sides,
     * and nothing is left in the output. */
    uint8_t out[MLDSA_SIGNATURE_MAX_BYTES];
    size_t out_len = 77;
    memset(out, 0xA5, sizeof out);
    const int empty_rc = mldsa_sign_ctx(out, &out_len, msg, msg_len, CTX_DOOR, 0, &kp);
    CHECK(empty_rc != 0 && out_len == 0 && all_zero(out, sizeof out),
          "v380 SC6: mldsa_sign_ctx refuses an empty context and leaves no signature");

    out_len = 77;
    memset(out, 0xA5, sizeof out);
    const int null_rc = mldsa_sign_ctx(out, &out_len, msg, msg_len, NULL, CTX_DOOR_LEN, &kp);
    CHECK(null_rc != 0 && out_len == 0 && all_zero(out, sizeof out),
          "v380 SC7: mldsa_sign_ctx refuses a NULL context and leaves no signature");

    /* The empty context on the verifying side would make mldsa_verify_ctx
     * a second name for the handshake's check: `bare` IS valid under it. */
    CHECK(bare_made == 0 && mldsa_verify_ctx(msg, msg_len, bare, bare_len, CTX_DOOR, 0, kp.public_key) != 0 &&
              mldsa_verify_ctx(msg, msg_len, bare, bare_len, NULL, 0, kp.public_key) != 0,
          "v380 SC8: mldsa_verify_ctx rejects under an empty context, a handshake signature included");

    uint8_t long_ctx[MLDSA_CTX_MAX_BYTES + 1u];
    memset(long_ctx, 'c', sizeof long_ctx);
    uint8_t max_sig[MLDSA_SIGNATURE_MAX_BYTES];
    size_t max_len = 0;
    const int max_rc = mldsa_sign_ctx(max_sig, &max_len, msg, msg_len, long_ctx, MLDSA_CTX_MAX_BYTES, &kp);
    out_len = 77;
    memset(out, 0xA5, sizeof out);
    const int over_rc = mldsa_sign_ctx(out, &out_len, msg, msg_len, long_ctx, sizeof long_ctx, &kp);
    CHECK(max_rc == 0 &&
              mldsa_verify_ctx(msg, msg_len, max_sig, max_len, long_ctx, MLDSA_CTX_MAX_BYTES, kp.public_key) == 0 &&
              over_rc != 0 && out_len == 0 && all_zero(out, sizeof out) &&
              mldsa_verify_ctx(msg, msg_len, max_sig, max_len, long_ctx, sizeof long_ctx, kp.public_key) != 0,
          "v380 SC9: a context of 255 bytes signs and verifies, and one of 256 is refused by both functions");

    mldsa_keypair_free(&kp);
}

/* ---- 2. another implementation's signature ----------------------------- */

static int hex_nibble(int c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    return -1;
}

/* Reads the line `<key> <hex>` from the golden file. 0 on success. */
static int golden_field(const char *path, const char *key, uint8_t *out, size_t cap, size_t *len)
{
    static char line[2u * MLDSA_SIGNATURE_MAX_BYTES + 64u];
    FILE *f = fopen(path, "r");
    if (f == NULL) {
        return -1;
    }
    int rc = -1;
    const size_t klen = strlen(key);
    while (fgets(line, (int)sizeof line, f) != NULL) {
        if (strncmp(line, key, klen) != 0 || line[klen] != ' ') {
            continue;
        }
        const char *h = line + klen + 1u;
        size_t n = 0;
        while (hex_nibble((unsigned char)h[2u * n]) >= 0 && hex_nibble((unsigned char)h[2u * n + 1u]) >= 0) {
            if (n == cap) {
                (void)fclose(f);
                return -1;
            }
            out[n] = (uint8_t)((hex_nibble((unsigned char)h[2u * n]) << 4) | hex_nibble((unsigned char)h[2u * n + 1u]));
            n++;
        }
        if (h[2u * n] == '\n' || h[2u * n] == '\0') {
            *len = n;
            rc = 0;
        }
        break;
    }
    (void)fclose(f);
    return rc;
}

static void test_other_implementation(const char *golden)
{
    static uint8_t pk[MLDSA_PUBLIC_KEY_BYTES];
    static uint8_t sig[MLDSA_SIGNATURE_MAX_BYTES];
    uint8_t msg[256];
    uint8_t ctx[MLDSA_CTX_MAX_BYTES];
    size_t pk_len = 0, sig_len = 0, msg_len = 0, ctx_len = 0;

    if (golden_field(golden, "pk", pk, sizeof pk, &pk_len) != 0 || pk_len != sizeof pk ||
        golden_field(golden, "sig", sig, sizeof sig, &sig_len) != 0 || sig_len != sizeof sig ||
        golden_field(golden, "msg", msg, sizeof msg, &msg_len) != 0 || msg_len == 0 ||
        golden_field(golden, "ctx", ctx, sizeof ctx, &ctx_len) != 0 || ctx_len < 2u) {
        printf("FAIL: v380 sign-ctx: the golden vector could not be read from %s\n", golden);
        g_failures++;
        return;
    }

    CHECK(mldsa_verify_ctx(msg, msg_len, sig, sig_len, ctx, ctx_len, pk) == 0,
          "v380 SC10: a context signature made by another ML-DSA-65 implementation verifies here");

    uint8_t ctx2[MLDSA_CTX_MAX_BYTES];
    memcpy(ctx2, ctx, ctx_len);
    ctx2[ctx_len - 1u] ^= 0x01u;
    CHECK(mldsa_verify_ctx(msg, msg_len, sig, sig_len, ctx2, ctx_len, pk) != 0 &&
              mldsa_verify_ctx(msg, msg_len, sig, sig_len, ctx, ctx_len - 1u, pk) != 0,
          "v380 SC11: the other implementation's signature is rejected under a context one bit or one byte different");

    CHECK(mldsa_verify(msg, msg_len, sig, sig_len, pk) != 0,
          "v380 SC12: the other implementation's context signature is not one mldsa_verify accepts");
}

/* ---- 3. the challenge service ------------------------------------------ */

static const uint8_t ID_A[] = { 'a', 'l', 'i', 'c', 'e' };
static const uint8_t ID_B[] = { 'b', 'o', 'b' };
static const uint8_t CTX_CHALLENGE[] = "example.org/challenge-login/v1";

static mldsa_keypair_t g_alice;

/* alice's other protocol: "prove you hold the key: sign my 32 bytes". */
static int challenge_service_bare(const uint8_t challenge[32], uint8_t *sig, size_t *sig_len)
{
    return mldsa_sign(sig, sig_len, challenge, 32, &g_alice);
}

static int challenge_service_ctx(const uint8_t challenge[32], uint8_t *sig, size_t *sig_len)
{
    return mldsa_sign_ctx(sig, sig_len, challenge, 32, CTX_CHALLENGE, sizeof CTX_CHALLENGE - 1u, &g_alice);
}

typedef int (*challenge_fn)(const uint8_t challenge[32], uint8_t *sig, size_t *sig_len);

/* The stranger's whole attack, with no use of alice's secret key except
 * through `service`. Returns the responder's state at the end, or -1 when a
 * step that has nothing to do with the signature went wrong; *verify_out is
 * what the responder said to the ClientAuth. */
static int stranger_as_alice(challenge_fn service, const mldsa_keypair_t *bob_kp, const keystore_t *ks,
                             handshake_status_t *verify_out)
{
    static handshake_pending_store_t store;
    handshake_ctx_t bob;
    memset(&bob, 0, sizeof bob);
    *verify_out = HANDSHAKE_ERR_INTERNAL;
    if (handshake_pending_store_init(&store, 16, 30000, NULL, NULL) != PENDING_OK ||
        handshake_responder_init(&bob, ID_B, sizeof ID_B, bob_kp, ks, &store) != HANDSHAKE_OK) {
        return -1;
    }

    int state = -1;
    kex_keypair_t eph;
    mlkem_keypair_t kem;
    memset(&eph, 0, sizeof eph);
    memset(&kem, 0, sizeof kem);
    static uint8_t chb[CLIENT_HELLO_MAX_ENCODED_LEN], shb[SERVER_HELLO_MAX_ENCODED_LEN],
        cab[CLIENT_AUTH_MAX_ENCODED_LEN];
    size_t chl = 0, shl = 0, cal = 0;
    static client_hello_t ch;
    static client_auth_t ca;
    memset(&ch, 0, sizeof ch);
    memset(&ca, 0, sizeof ca);

    if (kex_keypair_generate(&eph) != 0 || mlkem_keypair_generate(&kem) != 0) {
        goto done;
    }
    /* A ClientHello that says "alice", with the stranger's own ephemerals. */
    memcpy(ch.id, ID_A, sizeof ID_A);
    ch.id_len = sizeof ID_A;
    memcpy(ch.ephemeral_pub, eph.public_key, sizeof ch.ephemeral_pub);
    memcpy(ch.mlkem_ek, kem.public_key, WIRE_MLKEM_EK_LEN);
    randombytes_buf(ch.session_id, sizeof ch.session_id);
    randombytes_buf(ch.nonce, sizeof ch.nonce);
    if (encode_client_hello(&ch, chb, sizeof chb, &chl) != 0 ||
        handshake_responder_accept_client_hello(&bob, chb, chl) != HANDSHAKE_OK ||
        handshake_responder_create_server_hello(&bob, shb, sizeof shb, &shl) != HANDSHAKE_OK) {
        goto done;
    }

    /* The 32 bytes ClientAuth signs are computed from public messages ... */
    uint8_t digest[32];
    if (transcript_hash_client_auth(chb, chl, shb, shl, digest) != 0 ||
        transcript_handshake_id(chb, chl, shb, shl, ca.handshake_id) != 0) {
        goto done;
    }
    /* ... and handed to alice's service as its "challenge". */
    size_t sl = 0;
    if (service(digest, ca.sig, &sl) != 0 || sl != MLDSA_SIGNATURE_MAX_BYTES) {
        goto done;
    }
    ca.sig_len = (uint16_t)sl;
    if (encode_client_auth(&ca, cab, sizeof cab, &cal) != 0) {
        goto done;
    }

    *verify_out = handshake_responder_verify_client_auth(&bob, cab, cal);
    if (*verify_out == HANDSHAKE_OK) {
        (void)handshake_responder_finish(&bob);
    }
    state = (int)handshake_get_state(&bob);
done:
    kex_keypair_free(&eph);
    mlkem_keypair_free(&kem);
    handshake_ctx_wipe(&bob);
    handshake_pending_store_wipe(&store);
    return state;
}

static void test_challenge_service(void)
{
    static keystore_t ks;
    mldsa_keypair_t bob_kp;
    if (mldsa_keypair_generate(&g_alice) != 0 || mldsa_keypair_generate(&bob_kp) != 0) {
        printf("FAIL: v380 sign-ctx: no key pair could be made\n");
        g_failures++;
        return;
    }
    keystore_init(&ks);
    if (keystore_add(&ks, ID_A, sizeof ID_A, g_alice.public_key) != KEYSTORE_OK ||
        keystore_add(&ks, ID_B, sizeof ID_B, bob_kp.public_key) != KEYSTORE_OK) {
        printf("FAIL: v380 sign-ctx: the key store could not be filled\n");
        g_failures++;
        mldsa_keypair_free(&g_alice);
        mldsa_keypair_free(&bob_kp);
        return;
    }

    handshake_status_t v = HANDSHAKE_ERR_INTERNAL;
    int state = stranger_as_alice(challenge_service_bare, &bob_kp, &ks, &v);
    CHECK(v == HANDSHAKE_OK && state == (int)HANDSHAKE_STATE_ESTABLISHED,
          "v380 SC13: control: a challenge service built on mldsa_sign lets a stranger finish the handshake as its owner");

    v = HANDSHAKE_ERR_INTERNAL;
    state = stranger_as_alice(challenge_service_ctx, &bob_kp, &ks, &v);
    CHECK(v == HANDSHAKE_ERR_SIGNATURE && state != -1 && state != (int)HANDSHAKE_STATE_ESTABLISHED,
          "v380 SC14: with the challenge service built on mldsa_sign_ctx the same stranger is refused at the signature");

    keystore_wipe(&ks);
    mldsa_keypair_free(&g_alice);
    mldsa_keypair_free(&bob_kp);
}

int main(int argc, char **argv)
{
    /* Unbuffered: a PASS or FAIL line already printed survives a crash later
     * (see tests/test_vectors.c). */
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc != 2) {
        fprintf(stderr, "usage: test_sign_ctx <tests/golden/mldsa65_ctx_vector.txt>\n");
        return 2;
    }
    if (sodium_init() < 0) {
        fprintf(stderr, "FATAL: sodium_init() failed\n");
        return EXIT_FAILURE;
    }

    test_contract();
    test_other_implementation(argv[1]);
    test_challenge_service();

    /* V4-384 (NEW-1): overlapping sig_out and msg/ctx rejected without clobbering input. */
    {
        mldsa_keypair_t kp;
        memset(&kp, 0, sizeof kp);
        CHECK(mldsa_keypair_generate(&kp) == 0, "v384 overlap: keygen");
        uint8_t buf[MLDSA_SIGNATURE_MAX_BYTES];
        memset(buf, 0x42, sizeof buf);
        memcpy(buf, "authentic payload", 17u);
        const uint8_t ctx[] = "example.org/overlap/v1";
        size_t sl = 99u;
        CHECK(mldsa_sign_ctx(buf, &sl, buf, 17u, ctx, sizeof ctx - 1u, &kp) != 0 &&
              sl == 0u && memcmp(buf, "authentic payload", 17u) == 0,
              "v384 overlap: mldsa_sign_ctx rejects msg overlapping sig_out without zeroing msg");
        memcpy(buf, ctx, sizeof ctx - 1u);
        sl = 99u;
        const uint8_t msg[] = "payload";
        CHECK(mldsa_sign_ctx(buf, &sl, msg, sizeof msg - 1u, buf, sizeof ctx - 1u, &kp) != 0 &&
              sl == 0u && memcmp(buf, ctx, sizeof ctx - 1u) == 0,
              "v384 overlap: mldsa_sign_ctx rejects ctx overlapping sig_out without zeroing ctx");
        mldsa_keypair_free(&kp);
    }

    if (g_failures > 0) {
        printf("\n%d check(s) FAILED\n", g_failures);
        return EXIT_FAILURE;
    }
    printf("\nAll checks passed\n");
    return EXIT_SUCCESS;
}
