#include "mldsa_wrap.h"

#include "secure_mem.h"

#include <oqs/oqs.h>
#include <string.h>

#define MLDSA_ALG_NAME "ML-DSA-65"

/* V4-288, F480: a liboqs bump that changes ML-DSA-65's sizes must fail here,
 * at compile time, as mlkem_wrap.c's does -- not at run time in a handshake. */
_Static_assert(OQS_SIG_ml_dsa_65_length_public_key == MLDSA_PUBLIC_KEY_BYTES, "ML-DSA-65 pk size");
_Static_assert(OQS_SIG_ml_dsa_65_length_secret_key == MLDSA_SECRET_KEY_BYTES, "ML-DSA-65 sk size");
_Static_assert(OQS_SIG_ml_dsa_65_length_signature == MLDSA_SIGNATURE_MAX_BYTES, "ML-DSA-65 sig size");

static int ranges_overlap(const uint8_t *a, size_t a_len, const uint8_t *b, size_t b_len);

int mldsa_keypair_generate(mldsa_keypair_t *kp) {
    if (kp == NULL) {
        return -1;
    }
    memset(kp->public_key, 0, sizeof(kp->public_key));
    kp->secret_key = NULL;

    OQS_SIG *sig = OQS_SIG_new(MLDSA_ALG_NAME);
    if (sig == NULL) {
        return -1;
    }
    if (sig->length_public_key != MLDSA_PUBLIC_KEY_BYTES ||
        sig->length_secret_key != MLDSA_SECRET_KEY_BYTES) {
        /* liboqs's own reported sizes disagree with what this wrapper was
         * written against -- refuse rather than risk a buffer mismatch. */
        OQS_SIG_free(sig);
        return -1;
    }

    uint8_t *secret_key = secure_mem_alloc(MLDSA_SECRET_KEY_BYTES);
    if (secret_key == NULL) {
        OQS_SIG_free(sig);
        return -1;
    }

    OQS_STATUS rc = OQS_SIG_keypair(sig, kp->public_key, secret_key);
    OQS_SIG_free(sig);

    if (rc != OQS_SUCCESS) {
        secure_mem_free(secret_key, MLDSA_SECRET_KEY_BYTES);
        memset(kp->public_key, 0, sizeof(kp->public_key));
        return -1;
    }

    kp->secret_key = secret_key;
    return 0;
}

int mldsa_keypair_load(mldsa_keypair_t *kp,
                       const uint8_t *pk, size_t pk_len,
                       const uint8_t *sk, size_t sk_len) {
    if (kp == NULL || pk == NULL || sk == NULL) {
        return -1;
    }
    if (pk_len != MLDSA_PUBLIC_KEY_BYTES || sk_len != MLDSA_SECRET_KEY_BYTES) {
        return -1;
    }
    if (ranges_overlap((const uint8_t *)kp, sizeof(*kp), pk, pk_len) ||
        ranges_overlap((const uint8_t *)kp, sizeof(*kp), sk, sk_len) ||
        ranges_overlap(pk, pk_len, sk, sk_len)) {
        return -1;
    }

    memset(kp->public_key, 0, sizeof(kp->public_key));
    kp->secret_key = NULL;

    uint8_t *secret_key = secure_mem_alloc(MLDSA_SECRET_KEY_BYTES);
    if (secret_key == NULL) {
        return -1;
    }
    memcpy(kp->public_key, pk, MLDSA_PUBLIC_KEY_BYTES);
    memcpy(secret_key, sk, MLDSA_SECRET_KEY_BYTES);
    kp->secret_key = secret_key;
    return 0;
}

void mldsa_keypair_free(mldsa_keypair_t *kp) {
    if (kp == NULL) {
        return;
    }
    if (kp->secret_key != NULL) {
        secure_mem_free(kp->secret_key, MLDSA_SECRET_KEY_BYTES);
        kp->secret_key = NULL;
    }
    memset(kp->public_key, 0, sizeof(kp->public_key));
}

int mldsa_sign(uint8_t *sig_out, size_t *sig_len,
               const uint8_t *msg, size_t msg_len,
               const mldsa_keypair_t *kp) {
    if (sig_out == NULL || sig_len == NULL || kp == NULL || kp->secret_key == NULL) {
        return -1;
    }
    if (msg == NULL && msg_len != 0) {
        return -1;
    }

    OQS_SIG *sig = OQS_SIG_new(MLDSA_ALG_NAME);
    if (sig == NULL) {
        return -1;
    }
    if (sig->length_signature != MLDSA_SIGNATURE_MAX_BYTES) {
        OQS_SIG_free(sig);
        return -1;
    }

    size_t out_len = 0;
    OQS_STATUS rc = OQS_SIG_sign(sig, sig_out, &out_len, msg, msg_len, kp->secret_key);
    OQS_SIG_free(sig);

    if (rc != OQS_SUCCESS) {
        return -1;
    }
    *sig_len = out_len;
    return 0;
}

int mldsa_verify(const uint8_t *msg, size_t msg_len,
                  const uint8_t *sig_bytes, size_t sig_len,
                  const uint8_t public_key[MLDSA_PUBLIC_KEY_BYTES]) {
    if (sig_bytes == NULL || public_key == NULL) {
        return -1;
    }
    if (msg == NULL && msg_len != 0) {
        return -1;
    }

    OQS_SIG *sig = OQS_SIG_new(MLDSA_ALG_NAME);
    if (sig == NULL) {
        return -1;
    }

    /* F480: the instance's own sizes are the ones verify reads the key and
     * bounds the signature with, so they are checked here too, as keygen and
     * sign check theirs. */
    if (sig->length_public_key != MLDSA_PUBLIC_KEY_BYTES || sig->length_signature != MLDSA_SIGNATURE_MAX_BYTES) {
        OQS_SIG_free(sig);
        return -1;
    }
    OQS_STATUS rc = OQS_SIG_verify(sig, msg, msg_len, sig_bytes, sig_len, public_key);
    OQS_SIG_free(sig);

    return (rc == OQS_SUCCESS) ? 0 : -1;
}

/* V4-380, F892: a program's own signatures. The context string is what keeps
 * them apart from the handshake's, so the three cases in which there would
 * be none -- no pointer, no bytes, more bytes than FIPS 204 allows -- are
 * refused here, before liboqs is asked. liboqs reads an absent context as
 * the empty one, which is the handshake's. */
static int ctx_usable(const uint8_t *ctx, size_t ctx_len) {
    return ctx != NULL && ctx_len >= 1u && ctx_len <= MLDSA_CTX_MAX_BYTES;
}

static int ranges_overlap(const uint8_t *a, size_t a_len, const uint8_t *b, size_t b_len) {
    if (a == NULL || b == NULL || a_len == 0u || b_len == 0u) {
        return 0;
    }
    const uintptr_t a0 = (uintptr_t)a;
    const uintptr_t b0 = (uintptr_t)b;
    return (a0 <= b0) ? ((b0 - a0) < a_len) : ((a0 - b0) < b_len);
}

int mldsa_sign_ctx(uint8_t *sig_out, size_t *sig_len,
                   const uint8_t *msg, size_t msg_len,
                   const uint8_t *ctx, size_t ctx_len,
                   const mldsa_keypair_t *kp) {
    if (sig_len != NULL) {
        *sig_len = 0;
    }
    /* Reject overlapping output/input buffers BEFORE zeroing sig_out so
     * caller-owned msg/ctx bytes are never wiped and signed as all zeros. */
    if (sig_out != NULL &&
        (ranges_overlap(sig_out, MLDSA_SIGNATURE_MAX_BYTES, msg, msg_len) ||
         ranges_overlap(sig_out, MLDSA_SIGNATURE_MAX_BYTES, ctx, ctx_len))) {
        return -1;
    }
    if (sig_out != NULL) {
        memset(sig_out, 0, MLDSA_SIGNATURE_MAX_BYTES);
    }
    if (sig_out == NULL || sig_len == NULL || kp == NULL || kp->secret_key == NULL) {
        return -1;
    }
    if (msg == NULL && msg_len != 0) {
        return -1;
    }
    if (!ctx_usable(ctx, ctx_len)) {         /* no context: that is the handshake's signature */
        return -1;
    }

    OQS_SIG *sig = OQS_SIG_new(MLDSA_ALG_NAME);
    if (sig == NULL) {
        return -1;
    }
    /* sig_with_ctx_support: a liboqs whose ML-DSA-65 took no context would
     * answer an error for a non-empty one; it is asked first so that the
     * refusal does not rest on that. */
    if (sig->length_signature != MLDSA_SIGNATURE_MAX_BYTES || !sig->sig_with_ctx_support) {
        OQS_SIG_free(sig);
        return -1;
    }

    size_t out_len = 0;
    OQS_STATUS rc = OQS_SIG_sign_with_ctx_str(sig, sig_out, &out_len, msg, msg_len,
                                              ctx, ctx_len, kp->secret_key);
    OQS_SIG_free(sig);

    if (rc != OQS_SUCCESS || out_len != MLDSA_SIGNATURE_MAX_BYTES) {
        memset(sig_out, 0, MLDSA_SIGNATURE_MAX_BYTES);
        return -1;
    }
    *sig_len = out_len;
    return 0;
}

int mldsa_verify_ctx(const uint8_t *msg, size_t msg_len,
                     const uint8_t *sig_bytes, size_t sig_len,
                     const uint8_t *ctx, size_t ctx_len,
                     const uint8_t public_key[MLDSA_PUBLIC_KEY_BYTES]) {
    if (sig_bytes == NULL || public_key == NULL) {
        return -1;
    }
    if (msg == NULL && msg_len != 0) {
        return -1;
    }
    if (!ctx_usable(ctx, ctx_len)) {         /* no context: that is the handshake's check */
        return -1;
    }

    OQS_SIG *sig = OQS_SIG_new(MLDSA_ALG_NAME);
    if (sig == NULL) {
        return -1;
    }
    if (sig->length_public_key != MLDSA_PUBLIC_KEY_BYTES || sig->length_signature != MLDSA_SIGNATURE_MAX_BYTES ||
        !sig->sig_with_ctx_support) {
        OQS_SIG_free(sig);
        return -1;
    }
    OQS_STATUS rc = OQS_SIG_verify_with_ctx_str(sig, msg, msg_len, sig_bytes, sig_len,
                                                ctx, ctx_len, public_key);
    OQS_SIG_free(sig);

    return (rc == OQS_SUCCESS) ? 0 : -1;
}
