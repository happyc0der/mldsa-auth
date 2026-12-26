/*
 * Dudect constant-time timing probes (V4-402; audit F17, spec-v2 Req 4.9).
 *
 * Complements tests/constant_time_sites.sh (which pins WHICH function each
 * comparison calls) and bench_decoy (which times §7.3's decoy handshake flow
 * end-to-end) by running Dudect's 5-cut Welch's t-test (Reparaz, Balasch,
 * Verbauwhede 2017) directly across core constant-time primitives and state
 * paths:
 *
 *   1. sodium_memcmp 32 B          (mismatch byte 0 vs byte 31)
 *   2. sodium_memcmp 1952 B        (mismatch byte 0 vs byte 1951)
 *   3. sodium_is_zero 256 B        (session_open padding bucket: clean vs byte 0 vs last byte)
 *   4. aead_decrypt bad-tag reject (tampered tag byte 0 vs byte 15, fixed 256 B ciphertext)
 *   5. mlkem_decaps + kex_derive_session_key_v2 (valid ct vs 1-bit tampered ct)
 *   6. handshake_pending_get_digest (full 256-entry ledger: slot 0 vs slot 255 vs absent)
 *   7. kex_shared_secret           (fixed vs random valid X25519 private keys)
 *   8. mldsa_sign                  (fixed sk_0 vs sk_1; FIPS 204 rejection sampling adds high variance)
 *   9. positive_control            (early-exit volatile byte compare at byte 0 vs byte 31; MUST trip |t| > 4.5)
 *
 * Cuts are pooled percentiles 100%, 99%, 90%, 75%, 50%, threshold |t| > 4.5
 * (same statistic as bench_decoy.c). Statistical evidence on finite samples
 * on one CPU/compiler is NOT a formal proof of constant time across all
 * microarchitectures. The positive control verifies the harness detects a
 * real timing leak and does NOT cause a nonzero exit code.
 */
#include "bench_common.h"

#include "aead.h"
#include "handshake.h"
#include "kex.h"
#include "mldsa_wrap.h"
#include "mlkem_wrap.h"

#include <sodium.h>

#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile int g_sink = 0;

typedef struct {
    double *v;
    size_t n;
} sample_t;

static int cmp_double(const void *a, const void *b)
{
    const double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}

static double welch_t(const sample_t *a, const sample_t *b, double cut, size_t *na_out, size_t *nb_out)
{
    double ma = 0.0, mb = 0.0, m2a = 0.0, m2b = 0.0;
    size_t na = 0, nb = 0;
    for (size_t i = 0; i < a->n; i++) {
        const double x = a->v[i];
        if (x <= cut) {
            na++;
            const double delta = x - ma;
            ma += delta / (double)na;
            m2a += delta * (x - ma);
        }
    }
    for (size_t i = 0; i < b->n; i++) {
        const double x = b->v[i];
        if (x <= cut) {
            nb++;
            const double delta = x - mb;
            mb += delta / (double)nb;
            m2b += delta * (x - mb);
        }
    }
    *na_out = na;
    *nb_out = nb;
    if (na < 2 || nb < 2) {
        return 0.0;
    }
    const double va = m2a / (double)(na - 1);
    const double vb = m2b / (double)(nb - 1);
    const double v = va / (double)na + vb / (double)nb;
    if (!isfinite(v) || v < 0.0) {
        return NAN;
    }
    const double se = (v > 0.0) ? sqrt(v) : 0.0;
    return (se > 0.0) ? (ma - mb) / se : 0.0;
}

static uint8_t *make_order(size_t classes, size_t per_class)
{
    const size_t total = classes * per_class;
    uint8_t *order = (uint8_t *)malloc(total);
    BENCH_REQUIRE(order != NULL, "order buffer");
    for (size_t i = 0; i < total; i++) {
        order[i] = (uint8_t)(i / per_class);
    }
    for (size_t i = total - 1u; i > 0; i--) {
        const size_t j = randombytes_uniform((uint32_t)(i + 1u));
        const uint8_t tmp = order[i];
        order[i] = order[j];
        order[j] = tmp;
    }
    return order;
}

static double compare_pair(const char *probe, const char *pair, size_t batch,
                           const sample_t *a, const sample_t *b, int is_control)
{
    static const double pcts[] = { 1.0, 0.99, 0.90, 0.75, 0.50 };
    const size_t n_pool = a->n + b->n;
    double *pooled = (double *)malloc(n_pool * sizeof(double));
    BENCH_REQUIRE(pooled != NULL, "pooled buffer");
    memcpy(pooled, a->v, a->n * sizeof(double));
    memcpy(pooled + a->n, b->v, b->n * sizeof(double));
    qsort(pooled, n_pool, sizeof(double), cmp_double);

    double t_vals[5];
    double cuts[5];
    size_t na_vals[5];
    size_t nb_vals[5];
    double worst = 0.0;
    int saw_nonfinite = 0;
    for (size_t k = 0; k < 5u; k++) {
        const size_t idx = (pcts[k] >= 1.0) ? n_pool - 1u : (size_t)(pcts[k] * (double)(n_pool - 1u));
        cuts[k] = pooled[idx];
        t_vals[k] = welch_t(a, b, cuts[k], &na_vals[k], &nb_vals[k]);
        if (!isfinite(t_vals[k])) {
            saw_nonfinite = 1;
        } else if (fabs(t_vals[k]) > fabs(worst)) {
            worst = t_vals[k];
        }
    }
    const double max_abs = saw_nonfinite ? NAN : fabs(worst);
    const char *verdict = saw_nonfinite ? "NON_FINITE"
                        : bench_smoke_mode ? "smoke"
                        : is_control ? (max_abs > 4.5 ? "tripped_as_expected" : "NOT_TRIPPED")
                        : (max_abs > 4.5 ? "ABOVE_4.5" : "below_4.5");

    if (bench_csv_mode) {
        for (size_t k = 0; k < 5u; k++) {
            printf("\"%s\",\"%s\",%zu,%zu,%.0f,%.1f,%.3f,%zu,%zu,%.3f,\"%s\"\n",
                   probe, pair, batch, a->n, pcts[k] * 100.0, cuts[k],
                   t_vals[k], na_vals[k], nb_vals[k], max_abs, verdict);
        }
    } else {
        printf("\n  [%s] %s  (batch=%zu, n=%zu/class)\n", probe, pair, batch, a->n);
        for (size_t k = 0; k < 5u; k++) {
            printf("    cut %3.0f%% (%.1f ns): t = %+7.2f  (n %zu / %zu)\n",
                   pcts[k] * 100.0, cuts[k], t_vals[k], na_vals[k], nb_vals[k]);
        }
        printf("    max |t| = %.2f -- %s\n", max_abs,
               saw_nonfinite ? "NON-FINITE t detected (variance/numeric failure)" :
               bench_smoke_mode ? "smoke mode: too few samples to read" :
               is_control ? (max_abs > 4.5 ? "PASS (calibration control tripped > 4.5)"
                                           : "WARN (calibration control did NOT trip > 4.5)") :
               (max_abs > 4.5 ? "ABOVE dudect 4.5 threshold"
                              : "below dudect 4.5: no difference shown at this N"));
    }

    free(pooled);
    return max_abs;
}

static sample_t *alloc_samples(size_t classes, size_t per_class)
{
    sample_t *s = (sample_t *)calloc(classes, sizeof(sample_t));
    BENCH_REQUIRE(s != NULL, "sample array");
    for (size_t c = 0; c < classes; c++) {
        s[c].v = (double *)malloc(per_class * sizeof(double));
        s[c].n = 0;
        BENCH_REQUIRE(s[c].v != NULL, "sample buffer");
    }
    return s;
}

static void free_samples(sample_t *s, size_t classes)
{
    for (size_t c = 0; c < classes; c++) {
        free(s[c].v);
    }
    free(s);
}

static uint64_t g_fixed_clock_ms = 1000u;
static uint64_t fixed_clock(void *ctx)
{
    (void)ctx;
    return g_fixed_clock_ms;
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((noinline))
#endif
static int early_exit_cmp(const uint8_t *a, const uint8_t *b, size_t n)
{
    const volatile uint8_t *va = (const volatile uint8_t *)a;
    const volatile uint8_t *vb = (const volatile uint8_t *)b;
    for (size_t i = 0; i < n; i++) {
        const uint8_t x = va[i];
        const uint8_t y = vb[i];
        if (x != y) {
            return (int)x - (int)y;
        }
    }
    return 0;
}

int main(int argc, char **argv)
{
    size_t per_class = 4000u;
    int saw_samples = 0;
    int saw_smoke = 0;
    int saw_csv = 0;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--smoke") == 0) {
            saw_smoke = 1;
        } else if (strcmp(argv[i], "--csv") == 0) {
            saw_csv = 1;
        } else if (strcmp(argv[i], "--samples") == 0 && i + 1 < argc) {
            char *end = NULL;
            const unsigned long v = strtoul(argv[++i], &end, 10);
            BENCH_REQUIRE(end != argv[i] && *end == '\0' && v >= 2ul && v <= 1000000ul,
                          "--samples expects integer 2..1000000 (got \"%s\")", argv[i]);
            per_class = (size_t)v;
            saw_samples = 1;
        } else {
            bench_fail("usage: %s [--smoke] [--csv] [--samples N]", argv[0]);
        }
    }

    char *init_argv[3];
    int init_argc = 1;
    init_argv[0] = argv[0];
    if (saw_smoke) { init_argv[init_argc++] = (char *)"--smoke"; }
    if (saw_csv)   { init_argv[init_argc++] = (char *)"--csv"; }
    bench_init(init_argc, init_argv, "ct_timing");

    if (bench_smoke_mode && !saw_samples) {
        per_class = 16u;
    } else if (!saw_samples) {
        const char *env_n = getenv("MLDSA_CT_SAMPLES");
        if (env_n != NULL) {
            char *end = NULL;
            const unsigned long v = strtoul(env_n, &end, 10);
            BENCH_REQUIRE(end != env_n && *end == '\0' && v >= 2ul && v <= 1000000ul,
                          "MLDSA_CT_SAMPLES expects integer 2..1000000 (got \"%s\")", env_n);
            per_class = (size_t)v;
        }
    }
    const size_t sign_per_class = bench_smoke_mode ? 8u : (per_class > 2000u ? 2000u : per_class);
    bench_env_line("samples", "%zu per class (mldsa_sign capped at %zu)", per_class, sign_per_class);
    bench_env_line("threshold", "|t| > 4.5 across 100%%, 99%%, 90%%, 75%%, 50%% pooled cuts");

    if (bench_csv_mode) {
        printf("probe,pair,batch,samples_per_class,pct,cut_ns,t,na,nb,max_abs_t,verdict\n");
    } else {
        bench_section("Dudect 5-cut Welch's t-test probes (|t| > 4.5 = evidence of timing difference)");
    }

    /* ---- 1. sodium_memcmp 32 B (mismatch byte 0 vs byte 31) ---- */
    {
        const size_t batch = bench_smoke_mode ? 8u : 64u;
        uint8_t a[32], b0[32], b31[32];
        randombytes_buf(a, sizeof a);
        memcpy(b0, a, sizeof a);
        memcpy(b31, a, sizeof a);
        b0[0] ^= 0x01u;
        b31[31] ^= 0x01u;
        sample_t *s = alloc_samples(2u, per_class);
        uint8_t *order = make_order(2u, per_class);
        const size_t total = 2u * per_class;
        for (size_t i = 0; i < total; i++) {
            const size_t c = order[i];
            const uint8_t *rhs = (c == 0u) ? b0 : b31;
            const uint64_t t0 = bench_now_ns();
            int acc = 0;
            for (size_t b = 0; b < batch; b++) { acc ^= sodium_memcmp(a, rhs, sizeof a); }
            const uint64_t t1 = bench_now_ns();
            g_sink ^= acc;
            s[c].v[s[c].n++] = (double)(t1 - t0);
        }
        (void)compare_pair("sodium_memcmp_32", "byte0_vs_byte31", batch, &s[0], &s[1], 0);
        free(order);
        free_samples(s, 2u);
    }

    /* ---- 2. sodium_memcmp 1952 B (mismatch byte 0 vs byte 1951) ---- */
    {
        const size_t batch = bench_smoke_mode ? 2u : 8u;
        uint8_t a[MLDSA_PUBLIC_KEY_BYTES], b0[MLDSA_PUBLIC_KEY_BYTES], blasts[MLDSA_PUBLIC_KEY_BYTES];
        randombytes_buf(a, sizeof a);
        memcpy(b0, a, sizeof a);
        memcpy(blasts, a, sizeof a);
        b0[0] ^= 0x01u;
        blasts[sizeof blasts - 1u] ^= 0x01u;
        sample_t *s = alloc_samples(2u, per_class);
        uint8_t *order = make_order(2u, per_class);
        const size_t total = 2u * per_class;
        for (size_t i = 0; i < total; i++) {
            const size_t c = order[i];
            const uint8_t *rhs = (c == 0u) ? b0 : blasts;
            const uint64_t t0 = bench_now_ns();
            int acc = 0;
            for (size_t b = 0; b < batch; b++) { acc ^= sodium_memcmp(a, rhs, sizeof a); }
            const uint64_t t1 = bench_now_ns();
            g_sink ^= acc;
            s[c].v[s[c].n++] = (double)(t1 - t0);
        }
        (void)compare_pair("sodium_memcmp_1952", "byte0_vs_byte1951", batch, &s[0], &s[1], 0);
        free(order);
        free_samples(s, 2u);
    }

    /* ---- 3. sodium_is_zero 256 B (session_open padding bucket) ---- */
    {
        const size_t batch = bench_smoke_mode ? 4u : 32u;
        uint8_t clean[256], p0[256], plast[256];
        memset(clean, 0, sizeof clean);
        memset(p0, 0, sizeof p0);
        memset(plast, 0, sizeof plast);
        p0[0] = 0x01u;
        plast[sizeof plast - 1u] = 0x01u;
        sample_t *s = alloc_samples(3u, per_class);
        uint8_t *order = make_order(3u, per_class);
        const size_t total = 3u * per_class;
        for (size_t i = 0; i < total; i++) {
            const size_t c = order[i];
            const uint8_t *buf = (c == 0u) ? clean : (c == 1u) ? p0 : plast;
            const uint64_t t0 = bench_now_ns();
            int acc = 0;
            for (size_t b = 0; b < batch; b++) { acc ^= sodium_is_zero(buf, sizeof clean); }
            const uint64_t t1 = bench_now_ns();
            g_sink ^= acc;
            s[c].v[s[c].n++] = (double)(t1 - t0);
        }
        (void)compare_pair("sodium_is_zero_pad_256", "clean_vs_byte0", batch, &s[0], &s[1], 0);
        (void)compare_pair("sodium_is_zero_pad_256", "byte0_vs_last", batch, &s[1], &s[2], 0);
        free(order);
        free_samples(s, 3u);
    }

    /* ---- 4. aead_decrypt bad-tag reject (tag byte 0 vs byte 15) ---- */
    {
        const size_t batch = bench_smoke_mode ? 1u : 8u;
        uint8_t key[AEAD_KEY_BYTES], nonce[AEAD_NONCE_BYTES], ad[47];
        uint8_t pt[256], ct0[256 + AEAD_TAG_BYTES], ct15[256 + AEAD_TAG_BYTES], out[256];
        size_t ct_len = 0, out_len = 0;
        randombytes_buf(key, sizeof key);
        randombytes_buf(nonce, sizeof nonce);
        randombytes_buf(ad, sizeof ad);
        randombytes_buf(pt, sizeof pt);
        BENCH_REQUIRE(aead_encrypt(ct0, &ct_len, pt, sizeof pt, ad, sizeof ad, nonce, key) == 0 &&
                      ct_len == sizeof pt + AEAD_TAG_BYTES, "aead_encrypt setup");
        memcpy(ct15, ct0, ct_len);
        ct0[sizeof pt] ^= 0x01u;
        ct15[ct_len - 1u] ^= 0x01u;

        sample_t *s = alloc_samples(2u, per_class);
        uint8_t *order = make_order(2u, per_class);
        const size_t total = 2u * per_class;
        for (size_t i = 0; i < total; i++) {
            const size_t c = order[i];
            const uint8_t *ct = (c == 0u) ? ct0 : ct15;
            const uint64_t t0 = bench_now_ns();
            int acc = 0;
            int bad_accept = 0;
            for (size_t b = 0; b < batch; b++) {
                const int rc = aead_decrypt(out, &out_len, ct, ct_len, ad, sizeof ad, nonce, key);
                if (rc == 0) { bad_accept = 1; }
                acc ^= rc;
            }
            const uint64_t t1 = bench_now_ns();
            BENCH_REQUIRE(!bad_accept, "tampered AEAD tag unexpectedly accepted");
            g_sink ^= acc;
            s[c].v[s[c].n++] = (double)(t1 - t0);
        }
        (void)compare_pair("aead_decrypt_bad_tag", "tag0_vs_tag15", batch, &s[0], &s[1], 0);
        free(order);
        free_samples(s, 2u);
        sodium_memzero(key, sizeof key);
    }

    /* ---- 5. mlkem_decaps implicit rejection + kex_derive_session_key_v2 ---- */
    {
        mlkem_keypair_t kem_kp;
        uint8_t ct_ok[MLKEM_CIPHERTEXT_BYTES], ct_bad[MLKEM_CIPHERTEXT_BYTES];
        uint8_t ss_enc[MLKEM_SHARED_SECRET_BYTES], ss_x[KEX_SHARED_SECRET_BYTES];
        uint8_t ss_k[MLKEM_SHARED_SECRET_BYTES], sk[KEX_SESSION_KEY_BYTES];
        uint8_t sid[KEX_SESSION_ID_LEN], th[KEX_TRANSCRIPT_HASH_BYTES];
        static const uint8_t A_ID[] = "alice";
        static const uint8_t B_ID[] = "bob";

        BENCH_REQUIRE(mlkem_keypair_generate(&kem_kp) == 0, "mlkem_keypair_generate");
        BENCH_REQUIRE(mlkem_encaps(ct_ok, ss_enc, kem_kp.public_key) == 0, "mlkem_encaps");
        memcpy(ct_bad, ct_ok, sizeof ct_ok);
        ct_bad[0] ^= 0x01u;
        randombytes_buf(ss_x, sizeof ss_x);
        randombytes_buf(sid, sizeof sid);
        randombytes_buf(th, sizeof th);

        sample_t *s = alloc_samples(2u, per_class);
        uint8_t *order = make_order(2u, per_class);
        const size_t total = 2u * per_class;
        for (size_t i = 0; i < total; i++) {
            const size_t c = order[i];
            const uint8_t *ct = (c == 0u) ? ct_ok : ct_bad;
            const uint64_t t0 = bench_now_ns();
            const int r1 = mlkem_decaps(ss_k, ct, &kem_kp);
            const int r2 = kex_derive_session_key_v2(sk, ss_x, ss_k, sid, sizeof sid,
                                                     A_ID, sizeof A_ID - 1u, B_ID, sizeof B_ID - 1u,
                                                     th, KEX_DIR_C2S);
            const uint64_t t1 = bench_now_ns();
            BENCH_REQUIRE(r1 == 0 && r2 == 0, "mlkem_decaps / kex_derive_session_key_v2 failed");
            g_sink ^= (int)sk[0];
            s[c].v[s[c].n++] = (double)(t1 - t0);
        }
        (void)compare_pair("mlkem_decaps_plus_kdf_v2", "valid_vs_tampered_ct", 1u, &s[0], &s[1], 0);
        free(order);
        free_samples(s, 2u);
        mlkem_keypair_free(&kem_kp);
        sodium_memzero(ss_enc, sizeof ss_enc);
        sodium_memzero(ss_k, sizeof ss_k);
        sodium_memzero(sk, sizeof sk);
    }

    /* ---- 6. handshake_pending_get_digest (full 256-entry ledger) ---- */
    {
        handshake_pending_store_t store;
        BENCH_REQUIRE(handshake_pending_store_init(&store, HANDSHAKE_PENDING_MAX, 30000u, fixed_clock, NULL) == PENDING_OK,
                      "handshake_pending_store_init");
        uint8_t id0[WIRE_HANDSHAKE_ID_LEN], id255[WIRE_HANDSHAKE_ID_LEN], id_abs[WIRE_HANDSHAKE_ID_LEN];
        uint8_t th[HANDSHAKE_TRANSCRIPT_HASH_BYTES], out[HANDSHAKE_TRANSCRIPT_HASH_BYTES];
        for (size_t idx = 0; idx < HANDSHAKE_PENDING_MAX; idx++) {
            uint8_t id[WIRE_HANDSHAKE_ID_LEN];
            memset(id, 0, sizeof id);
            id[0] = (uint8_t)(idx & 0xffu);
            id[1] = (uint8_t)((idx >> 8) & 0xffu);
            id[2] = 0xa5u;
            memset(th, (int)(idx & 0xffu), sizeof th);
            if (idx == 0u) { memcpy(id0, id, sizeof id); }
            if (idx == HANDSHAKE_PENDING_MAX - 1u) { memcpy(id255, id, sizeof id); }
            BENCH_REQUIRE(handshake_pending_insert(&store, id, th) == PENDING_OK, "pending_insert %zu", idx);
        }
        memset(id_abs, 0x5au, sizeof id_abs);

        sample_t *s = alloc_samples(3u, per_class);
        uint8_t *order = make_order(3u, per_class);
        const size_t total = 3u * per_class;
        for (size_t i = 0; i < total; i++) {
            const size_t c = order[i];
            const uint8_t *id = (c == 0u) ? id0 : (c == 1u) ? id255 : id_abs;
            const uint64_t t0 = bench_now_ns();
            const pending_status_t st = handshake_pending_get_digest(&store, id, out);
            const uint64_t t1 = bench_now_ns();
            BENCH_REQUIRE((c == 2u) ? (st == PENDING_ERR_NOT_FOUND) : (st == PENDING_OK),
                          "pending_get_digest class %zu status %d", c, (int)st);
            g_sink ^= (int)out[0];
            s[c].v[s[c].n++] = (double)(t1 - t0);
        }
        /* slot0_vs_slot255 isolates find_slot(); slot0_vs_absent includes
         * the post-scan early return after find_slot(). */
        if (!bench_csv_mode) {
            printf("\n  NOTE: slot0_vs_slot255 isolates find_slot(); slot0_vs_absent includes the post-scan early return.\n");
        } else {
            printf("# NOTE: slot0_vs_slot255 isolates find_slot(); slot0_vs_absent includes post-scan early return\n");
        }
        (void)compare_pair("pending_get_digest_256", "slot0_vs_slot255", 1u, &s[0], &s[1], 0);
        (void)compare_pair("pending_get_digest_256", "slot0_vs_absent", 1u, &s[0], &s[2], 0);
        free(order);
        free_samples(s, 3u);
        handshake_pending_store_wipe(&store);
    }

    /* ---- 7. kex_shared_secret (two distinct fixed X25519 private keys) ----
     * Comparing 1 hot guarded page against cycling 256 guarded pages measures
     * DTLB/cache residency rather than Curve25519 scalar multiplication; both
     * keys live in one guarded page each so only the secret scalar differs. */
    {
        kex_keypair_t peer, kp0, kp1;
        BENCH_REQUIRE(kex_keypair_generate(&peer) == 0 &&
                      kex_keypair_generate(&kp0) == 0 &&
                      kex_keypair_generate(&kp1) == 0, "kex setup");

        uint8_t ss[KEX_SHARED_SECRET_BYTES];
        sample_t *s = alloc_samples(2u, per_class);
        uint8_t *order = make_order(2u, per_class);
        const size_t total = 2u * per_class;
        for (size_t i = 0; i < total; i++) {
            const size_t c = order[i];
            const kex_keypair_t *kp = (c == 0u) ? &kp0 : &kp1;
            const uint64_t t0 = bench_now_ns();
            const int rc = kex_shared_secret(ss, kp, peer.public_key);
            const uint64_t t1 = bench_now_ns();
            BENCH_REQUIRE(rc == 0, "kex_shared_secret");
            g_sink ^= (int)ss[0];
            s[c].v[s[c].n++] = (double)(t1 - t0);
        }
        (void)compare_pair("kex_shared_secret_x25519", "sk0_vs_sk1", 1u, &s[0], &s[1], 0);
        free(order);
        free_samples(s, 2u);
        kex_keypair_free(&kp0);
        kex_keypair_free(&kp1);
        kex_keypair_free(&peer);
        sodium_memzero(ss, sizeof ss);
    }

    /* ---- 8. mldsa_sign (fixed sk_0 vs sk_1; high rejection-sampling variance) ---- */
    {
        if (!bench_csv_mode) {
            printf("\n  NOTE: mldsa_sign runs FIPS 204 rejection sampling, which adds high per-signature variance.\n");
        } else {
            printf("# NOTE: mldsa_sign runs FIPS 204 rejection sampling (high variance expected)\n");
        }
        mldsa_keypair_t kp0, kp1;
        BENCH_REQUIRE(mldsa_keypair_generate(&kp0) == 0 && mldsa_keypair_generate(&kp1) == 0, "mldsa setup");
        uint8_t msg[32], sig[MLDSA_SIGNATURE_MAX_BYTES];
        size_t sig_len = 0;
        randombytes_buf(msg, sizeof msg);

        sample_t *s = alloc_samples(2u, sign_per_class);
        uint8_t *order = make_order(2u, sign_per_class);
        const size_t total = 2u * sign_per_class;
        for (size_t i = 0; i < total; i++) {
            const size_t c = order[i];
            const mldsa_keypair_t *kp = (c == 0u) ? &kp0 : &kp1;
            const uint64_t t0 = bench_now_ns();
            const int rc = mldsa_sign(sig, &sig_len, msg, sizeof msg, kp);
            const uint64_t t1 = bench_now_ns();
            BENCH_REQUIRE(rc == 0 && sig_len == MLDSA_SIGNATURE_MAX_BYTES, "mldsa_sign");
            g_sink ^= (int)sig[0];
            s[c].v[s[c].n++] = (double)(t1 - t0);
        }
        (void)compare_pair("mldsa_sign_fips204", "sk0_vs_sk1", 1u, &s[0], &s[1], 0);
        free(order);
        free_samples(s, 2u);
        mldsa_keypair_free(&kp0);
        mldsa_keypair_free(&kp1);
    }

    /* ---- 9. Positive calibration control (early-exit byte compare, byte 0 vs byte 31) ---- */
    {
        const size_t batch = bench_smoke_mode ? 8u : 64u;
        uint8_t a[32], b0[32], b31[32];
        randombytes_buf(a, sizeof a);
        memcpy(b0, a, sizeof a);
        memcpy(b31, a, sizeof a);
        b0[0] ^= 0x01u;
        b31[31] ^= 0x01u;
        sample_t *s = alloc_samples(2u, per_class);
        uint8_t *order = make_order(2u, per_class);
        const size_t total = 2u * per_class;
        for (size_t i = 0; i < total; i++) {
            const size_t c = order[i];
            const uint8_t *rhs = (c == 0u) ? b0 : b31;
            const uint64_t t0 = bench_now_ns();
            int acc = 0;
            for (size_t b = 0; b < batch; b++) { acc ^= early_exit_cmp(a, rhs, sizeof a); }
            const uint64_t t1 = bench_now_ns();
            g_sink ^= acc;
            s[c].v[s[c].n++] = (double)(t1 - t0);
        }
        (void)compare_pair("positive_control_early_exit", "byte0_vs_byte31", batch, &s[0], &s[1], 1);
        free(order);
        free_samples(s, 2u);
    }

    bench_finish("ct_timing");
    return 0;
}
