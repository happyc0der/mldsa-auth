/*
 * The library inside a shared object (V4-379): the shape of a Python
 * extension module or a plugin. One exported function runs a sign/verify and
 * a key exchange and says whether they worked.
 */
#include <string.h>

#include <sodium.h>

#include "kex.h"
#include "mldsa_wrap.h"
#include "mlkem_wrap.h"

#if defined(__GNUC__)
__attribute__((visibility("default")))
#endif
int consumer_shared_selftest(void) {
    if (sodium_init() < 0) {
        return 1;
    }
    static const uint8_t msg[] = "signed inside a shared object";
    static const uint8_t ctx[] = "example.org/mldsa-consumer/v1";
    static uint8_t sig[MLDSA_SIGNATURE_MAX_BYTES];
    size_t sig_len = 0;
    mldsa_keypair_t kp;
    if (mldsa_keypair_generate(&kp) != 0) {
        return 2;
    }
    int rc = 0;
    if (mldsa_sign_ctx(sig, &sig_len, msg, sizeof(msg), ctx, sizeof(ctx) - 1u, &kp) != 0) {
        rc = 3;
    } else if (mldsa_verify_ctx(msg, sizeof(msg), sig, sig_len, ctx, sizeof(ctx) - 1u, kp.public_key) != 0) {
        rc = 4;
    } else {
        sig[0] ^= 0x01;
        if (mldsa_verify_ctx(msg, sizeof(msg), sig, sig_len, ctx, sizeof(ctx) - 1u, kp.public_key) == 0) {
            rc = 5; /* a changed signature verified */
        }
    }
    mldsa_keypair_free(&kp);
    if (rc != 0) {
        return rc;
    }

    mlkem_keypair_t kem;
    static uint8_t ct[MLKEM_CIPHERTEXT_BYTES];
    uint8_t ss_a[MLKEM_SHARED_SECRET_BYTES], ss_b[MLKEM_SHARED_SECRET_BYTES];
    if (mlkem_keypair_generate(&kem) != 0) {
        return 6;
    }
    if (mlkem_encaps(ct, ss_a, kem.public_key) != 0 || mlkem_decaps(ss_b, ct, &kem) != 0) {
        rc = 7;
    } else if (sodium_memcmp(ss_a, ss_b, sizeof(ss_a)) != 0) {
        rc = 8;
    }
    sodium_memzero(ss_a, sizeof(ss_a));
    sodium_memzero(ss_b, sizeof(ss_b));
    mlkem_keypair_free(&kem);
    return rc;
}
