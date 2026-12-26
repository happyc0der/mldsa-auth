#ifndef MLDSA_AUTH_CRYPTO_MLDSA_WRAP_H
#define MLDSA_AUTH_CRYPTO_MLDSA_WRAP_H

#include <stddef.h>
#include <stdint.h>

/* V4-379: these are C functions. Without this a C++ program that includes
 * the header compiles and then fails at the link, looking for names C++
 * has decorated. */
#ifdef __cplusplus
extern "C" {
#endif

/*
 * ML-DSA-65 (FIPS 204) signing/verification, wrapping liboqs's OQS_SIG.
 * No custom cryptographic primitives (Security Requirement 4.1) -- this
 * is a thin wrapper; all actual signing/verification happens inside
 * liboqs.
 *
 * The sizes below are liboqs's own published constants for ML-DSA-65
 * (OQS_SIG_ml_dsa_65_length_public_key / _length_secret_key /
 * _length_signature, confirmed in liboqs's src/sig/ml_dsa/sig_ml_dsa.h),
 * matching Security Requirement 4.6 exactly (1952 / -- / 3309 bytes).
 * mldsa_keypair_generate() cross-checks them against liboqs's own
 * reported lengths at runtime rather than trusting the macros blindly.
 *
 * ML-DSA-65 signatures are fixed-length (not variable up to a maximum):
 * every valid signature is exactly MLDSA_SIGNATURE_MAX_BYTES long.
 */

#define MLDSA_PUBLIC_KEY_BYTES 1952u
#define MLDSA_SECRET_KEY_BYTES 4032u
#define MLDSA_SIGNATURE_MAX_BYTES 3309u

/* V4-401 (F892): bare mldsa_sign/mldsa_verify leave FIPS 204's context string
 * empty and are reserved for the handshake protocol. External consumers get a
 * compile-time deprecation warning steering them to mldsa_sign_ctx() /
 * mldsa_verify_ctx(); internal targets define MLDSA_INTERNAL_BARE_SIGN. */
#if !defined(MLDSA_INTERNAL_BARE_SIGN) && (defined(__GNUC__) || defined(__clang__))
#define MLDSA_BARE_SIGN_DEPRECATED \
    __attribute__((deprecated("empty-context handshake primitive; use mldsa_sign_ctx() for application signatures (F892)")))
#else
#define MLDSA_BARE_SIGN_DEPRECATED
#endif

typedef struct {
    uint8_t public_key[MLDSA_PUBLIC_KEY_BYTES];
    uint8_t *secret_key; /* secure_mem_alloc'd, MLDSA_SECRET_KEY_BYTES bytes;
                          * NULL if this keypair holds no key (freed, or
                          * generation failed). */
} mldsa_keypair_t;

/* Generates a fresh ML-DSA-65 keypair into *kp. On failure, *kp is left
 * with a zeroed public_key and a NULL secret_key -- there is nothing for
 * the caller to free. Returns 0 on success, nonzero on failure. */
int mldsa_keypair_generate(mldsa_keypair_t *kp);

/* Loads an ML-DSA-65 keypair from raw byte buffers into *kp (V4-401, F893).
 * Rejects NULL kp/pk/sk, wrong lengths (must equal MLDSA_PUBLIC_KEY_BYTES and
 * MLDSA_SECRET_KEY_BYTES), or any overlap among kp, pk, and sk without
 * modifying caller buffers. On success, kp->secret_key is allocated via
 * secure_mem_alloc() and must be released with mldsa_keypair_free().
 * Returns 0 on success, -1 on failure. */
int mldsa_keypair_load(mldsa_keypair_t *kp,
                       const uint8_t *pk, size_t pk_len,
                       const uint8_t *sk, size_t sk_len);

/* Wipes and frees kp->secret_key (via secure_mem_free) and zeroes
 * kp->public_key. No-op if kp is NULL or already freed. */
void mldsa_keypair_free(mldsa_keypair_t *kp);

/* Signs `msg` (msg_len bytes, may be NULL only if msg_len == 0) with
 * kp->secret_key. Writes the signature into sig_out (caller-allocated,
 * at least MLDSA_SIGNATURE_MAX_BYTES bytes) and sets *sig_len to the
 * actual signature length. Returns 0 on success, nonzero on failure
 * (including a NULL/freed kp->secret_key).
 *
 * THIS IS THE HANDSHAKE'S SIGNATURE, AND A PROGRAM OF YOUR OWN SHOULD NOT
 * CALL IT WITH AN IDENTITY KEY (V4-379, F892). It signs with ML-DSA's
 * context string left empty, and the handshake's two signatures are made
 * this way over a 32-byte SHA-256 digest. A program that signs 32 bytes
 * somebody else chose with the same key ("sign this challenge") makes, for
 * whoever chose them, a signature the handshake accepts: that person is then
 * authenticated as the key's owner. For signatures of your own under an
 * identity key use mldsa_sign_ctx() below, which cannot make one. */
MLDSA_BARE_SIGN_DEPRECATED
int mldsa_sign(uint8_t *sig_out, size_t *sig_len,
               const uint8_t *msg, size_t msg_len,
               const mldsa_keypair_t *kp);

/* Verifies `sig` (sig_len bytes) over `msg` (msg_len bytes, may be NULL
 * only if msg_len == 0) against public_key. Returns 0 if and only if the
 * signature is valid; returns nonzero for an invalid signature OR any
 * other error -- callers must treat every nonzero return as "reject",
 * with no distinction between "invalid" and "couldn't check". */
MLDSA_BARE_SIGN_DEPRECATED
int mldsa_verify(const uint8_t *msg, size_t msg_len,
                  const uint8_t *sig, size_t sig_len,
                  const uint8_t public_key[MLDSA_PUBLIC_KEY_BYTES]);

/* A PROGRAM'S OWN SIGNATURES UNDER AN IDENTITY KEY (V4-380, F892).
 *
 * These two sign and verify with a context string: 1 to
 * MLDSA_CTX_MAX_BYTES bytes that name what the signature is for, say
 * "example.org/door-unlock/v1". FIPS 204 puts the context in front of the
 * message inside the signature scheme itself (what is signed is
 * 0x00 || len(ctx) || ctx || msg), so:
 *
 *   - a signature made here never verifies as a handshake signature, and a
 *     handshake signature never verifies here, whatever the message bytes
 *     are and whoever chose them: the handshake's context is the empty one,
 *     and the empty one is refused by both functions;
 *   - a signature made under one context never verifies under another. Give
 *     each use in each protocol its own context and a signature cannot be
 *     carried from one to the other.
 *
 * The context is not secret and is not sent in the signature: the verifier
 * has to know which one to ask for, and that is the point. It is bytes, not
 * a C string; a terminating NUL is not needed and not added.
 *
 * mldsa_sign_ctx: as mldsa_sign. `sig_out` must not overlap `msg` or `ctx`
 * (overlapping buffers are rejected without modifying `sig_out`, `msg`, or
 * `ctx`). On any other failure it returns nonzero, and sig_out (all
 * MLDSA_SIGNATURE_MAX_BYTES of it) and *sig_len are zero where they were given.
 * A NULL ctx, ctx_len == 0 and ctx_len >
 * MLDSA_CTX_MAX_BYTES are failures.
 *
 * mldsa_verify_ctx: as mldsa_verify -- 0 if and only if `sig` is a valid
 * signature of `msg` under `ctx` by the holder of public_key; every other
 * return means "reject". The same three context cases are rejected. */
#define MLDSA_CTX_MAX_BYTES 255u

int mldsa_sign_ctx(uint8_t *sig_out, size_t *sig_len,
                   const uint8_t *msg, size_t msg_len,
                   const uint8_t *ctx, size_t ctx_len,
                   const mldsa_keypair_t *kp);

int mldsa_verify_ctx(const uint8_t *msg, size_t msg_len,
                     const uint8_t *sig, size_t sig_len,
                     const uint8_t *ctx, size_t ctx_len,
                     const uint8_t public_key[MLDSA_PUBLIC_KEY_BYTES]);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* MLDSA_AUTH_CRYPTO_MLDSA_WRAP_H */
