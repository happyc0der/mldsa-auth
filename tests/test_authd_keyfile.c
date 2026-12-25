/* V4-6: the MLDSAEK1 key envelope (apps/authd/keyfile.c).
 *
 * Independent checks, in the project's fail-loud style: a round trip through
 * seal/open recovers the identity; a wrong passphrase is rejected; every
 * mutable header byte and the ciphertext are tamper-evident (the header is the
 * AEAD's associated data); parameter bounds are enforced; the output is never
 * clobbered and never written in place; and -- the point of reusing the shared
 * validator -- a decrypted image with a wrong id or a corrupted digest is
 * refused exactly as the file loader would refuse it. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/resource.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>

#include <sodium.h>
#include "keyfile.h"
#include "demo_keys.h"
#include "mldsa_wrap.h"
#include "secure_mem.h"

void keyfile_fault_arm_dirsync(int err);   /* test-only, from keyfile.c under MLDSA_KEYFILE_FAULT_HOOK */

static int g_fail = 0;
#define CHECK(cond, msg) do { if (cond) { printf("PASS: %s\n", msg); } \
    else { printf("FAIL: %s\n", msg); g_fail = 1; } } while (0)

static const uint8_t ID_A[] = {'a','l','i','c','e'};
#define IDLEN 5u
static const char PASS[] = "correct horse battery staple";
/* keep tests fast: minimum accepted KDF work, not the per-role production values */
#define OPS 1u
#define MEM (8u * 1024u * 1024u)

static char g_dir[256];
/* The return IS checked. gcc at -O2 -D_FORTIFY_SOURCE=2 cannot prove
 * "%s/%s" fits when g_dir is as large as the destination, and promotes it to
 * -Werror=format-truncation; clang does not, and CI builds gcc at -O0, so no
 * gate saw it until a Release+gcc sweep did (audit finding F19). A truncated
 * fixture path is a test bug, so it aborts rather than proceeding on a
 * silently shortened name. */
static void path(char *out, size_t cap, const char *name) {
    const int n = snprintf(out, cap, "%s/%s", g_dir, name);
    if (n < 0 || (size_t)n >= cap) { fprintf(stderr, "fixture path truncated\n"); abort(); }
}

/* Build a fresh, valid MLDSASK2 image in secure memory. */
static uint8_t *fresh_image(size_t *len_out) {
    mldsa_keypair_t kp;
    if (mldsa_keypair_generate(&kp) != 0) { return NULL; }
    const size_t len = demo_keys_sk2_image_len(IDLEN);
    uint8_t *img = secure_mem_alloc(len);
    if (img == NULL || demo_keys_build_sk2_image(img, len, ID_A, IDLEN, &kp) != DEMO_KEYS_OK) {
        mldsa_keypair_free(&kp); return NULL;
    }
    mldsa_keypair_free(&kp);
    *len_out = len; return img;
}

static long fsize(const char *p) { struct stat st; return stat(p, &st) == 0 ? (long)st.st_size : -1; }
static int fmode(const char *p) { struct stat st; return stat(p, &st) == 0 ? (int)(st.st_mode & 0777) : -1; }

int main(void) {
    /* Unbuffered, so every PASS/FAIL line already reported survives even if a
     * later check crashes the process. Under ctest stdout is a pipe and fully
     * buffered, and Linux ASan exits without flushing it: v52's P4 lost its
     * named failure that way on the nightly while macOS kept it. */
    setvbuf(stdout, NULL, _IONBF, 0);
    if (sodium_init() < 0) { puts("sodium_init failed"); return 2; }
    /* mkdtemp, not a pid-keyed name (audit F114): a run that crashes leaves its
     * directory behind, and a later run that drew the same pid stopped at once. */
    snprintf(g_dir, sizeof(g_dir), "/tmp/authd_kf_XXXXXX");
    if (mkdtemp(g_dir) == NULL) { perror("mkdtemp"); return 2; }

    size_t ilen = 0; uint8_t *img = fresh_image(&ilen);
    if (img == NULL) { puts("fixture failed"); return 2; }

    char ek[256]; path(ek, sizeof(ek), "alice.ek");

    /* round trip */
    CHECK(keyfile_seal(ek, img, ilen, PASS, strlen(PASS), OPS, MEM) == KEYFILE_OK,
          "seal writes an MLDSAEK1 file");
    CHECK(fmode(ek) == 0600, "the sealed file is mode 0600");
    CHECK(fsize(ek) == (long)(KEYFILE_HEADER_LEN + ilen + crypto_aead_xchacha20poly1305_ietf_ABYTES),
          "file size = header + image + AEAD tag");
    { uint8_t magic[8]; FILE *f = fopen(ek, "rb"); size_t n = f ? fread(magic, 1, 8, f) : 0; if (f) fclose(f);
      CHECK(n == 8 && memcmp(magic, KEYFILE_MAGIC, 8) == 0, "file begins with the MLDSAEK1 magic"); }

    mldsa_keypair_t kp;
    uint8_t kek[crypto_aead_xchacha20poly1305_ietf_KEYBYTES];
    uint8_t kek2[crypto_aead_xchacha20poly1305_ietf_KEYBYTES];
    memset(kek, 0xAA, sizeof(kek));
    CHECK(keyfile_open(ek, ID_A, IDLEN, PASS, strlen(PASS), &kp, kek) == KEYFILE_OK,
          "open recovers the identity with the right passphrase");
    /* V4-7: the KEK out-param. It must be filled on success (not left at the
     * 0xAA pre-fill, and not all-zero), and it must be DETERMINISTIC for the
     * same passphrase+salt -- the store's audit key is derived from it. */
    { int all_aa = 1, all_00 = 1;
      for (size_t i = 0; i < sizeof(kek); i++) { if (kek[i] != 0xAA) all_aa = 0; if (kek[i] != 0) all_00 = 0; }
      CHECK(!all_aa && !all_00, "open fills the KEK out-param on success"); }
    /* the recovered key really works */
    { uint8_t sig[MLDSA_SIGNATURE_MAX_BYTES]; size_t sl = 0; const uint8_t m[3] = {1,2,3};
      CHECK(kp.secret_key != NULL && mldsa_sign(sig, &sl, m, 3, &kp) == 0 &&
            mldsa_verify(m, 3, sig, sl, kp.public_key) == 0, "the recovered keypair signs and verifies");
      mldsa_keypair_free(&kp); }

    memset(kek2, 0xAA, sizeof(kek2));
    CHECK(keyfile_open(ek, ID_A, IDLEN, PASS, strlen(PASS), &kp, kek2) == KEYFILE_OK &&
          memcmp(kek, kek2, sizeof(kek)) == 0,
          "the KEK is re-derived identically from the same passphrase and salt");
    mldsa_keypair_free(&kp);

    /* wrong passphrase */
    memset(kek2, 0xAA, sizeof(kek2));
    CHECK(keyfile_open(ek, ID_A, IDLEN, "wrong pass", 10, &kp, kek2) == KEYFILE_ERR_DECRYPT,
          "a wrong passphrase is rejected (DECRYPT), no keypair");
    CHECK(kp.secret_key == NULL, "no secret key is returned on a failed open");
    { int zeroed = 1; for (size_t i = 0; i < sizeof(kek2); i++) { if (kek2[i] != 0) zeroed = 0; }
      CHECK(zeroed, "a failed open zeroes the KEK out-param"); }

    /* wrong expected id -> the shared validator rejects the decrypted image */
    { const uint8_t bob[] = {'b','o','b'};
      CHECK(keyfile_open(ek, bob, 3, PASS, strlen(PASS), &kp, NULL) == KEYFILE_ERR_ID_MISMATCH,
            "the right passphrase but a wrong expected id -> ID_MISMATCH, not IMAGE (validator rejects, F443)");
      CHECK(kp.secret_key == NULL, "no key returned on an id mismatch"); }

    /* never clobbers, never in place */
    CHECK(keyfile_seal(ek, img, ilen, PASS, strlen(PASS), OPS, MEM) == KEYFILE_ERR_EXISTS,
          "sealing over an existing file -> EXISTS, not overwritten");

    /* parameter bounds -- exercised with opslimit, whose over-ceiling value
       (11) is a handful of iterations even if a bound is removed, so a mutation
       kills cleanly instead of triggering a multi-gigabyte Argon2 allocation. */
    { char ek2[256]; path(ek2, sizeof(ek2), "toobig.ek");
      CHECK(keyfile_seal(ek2, img, ilen, PASS, strlen(PASS), KEYFILE_OPSLIMIT_MAX + 1u, MEM) == KEYFILE_ERR_PARAMS,
            "seal opslimit over the ceiling -> PARAMS");
      CHECK(keyfile_seal(ek2, img, ilen, PASS, strlen(PASS), OPS, KEYFILE_MEMLIMIT_MAX + 1u) == KEYFILE_ERR_PARAMS,
            "seal memlimit over the ceiling -> PARAMS");
      CHECK(fsize(ek2) == -1, "no file is written when parameters are rejected");
      /* open-side bound: craft a header whose opslimit exceeds the ceiling.
         params_ok fires before derive_key, so this is PARAMS, not a slow KDF. */
      long total = fsize(ek);
      uint8_t *b = malloc((size_t)total); FILE *f = fopen(ek, "rb"); size_t rn = fread(b,1,(size_t)total,f); fclose(f); (void)rn;
      b[10] = 0; b[11] = 0; b[12] = 0; b[13] = (uint8_t)(KEYFILE_OPSLIMIT_MAX + 1u); /* opslimit BE32 @ off 10 */
      char bad[256]; path(bad, sizeof(bad), "badops.ek"); (void)unlink(bad);
      FILE *g = fopen(bad, "wb"); fwrite(b,1,(size_t)total,g); fclose(g); chmod(bad, 0600); free(b);
      CHECK(keyfile_open(bad, ID_A, IDLEN, PASS, strlen(PASS), &kp, NULL) == KEYFILE_ERR_PARAMS,
            "open rejects a header opslimit over the ceiling -> PARAMS (before the KDF)");
      (void)unlink(bad); }

    /* tamper-evidence: flip each header field and the ciphertext; every flip
       must fail to open (the header is the AEAD's associated data). */
    { long total = fsize(ek);
      /* opslimit (off 10) and memlimit (off 14) are deliberately NOT flipped:
         they set the Argon2 work factor, so under a mutation that dropped the
         bound, reaching the KDF with a corrupted work factor would burn
         minutes/gigabytes. They are covered by the PARAMS checks and by being
         AEAD associated data. */
      const size_t spots[] = {8,9,22,38,39,63, (size_t)total - 1u}; /* version,kdf,salt,aead,nonce,ctlen,ct */
      const char *names[] = {"version","kdf_alg","salt","aead_alg","nonce","ct_len","ciphertext"};
      int all = 1;
      for (size_t i = 0; i < sizeof(spots)/sizeof(spots[0]); i++) {
          uint8_t *b = malloc((size_t)total); FILE *f = fopen(ek, "rb"); size_t n = fread(b,1,(size_t)total,f); fclose(f);
          (void)n; b[spots[i]] ^= 0x01u;
          char t[256]; path(t, sizeof(t), "tampered.ek");
          (void)unlink(t); FILE *g = fopen(t, "wb"); fwrite(b,1,(size_t)total,g); fclose(g); chmod(t, 0600);
          keyfile_status_t s = keyfile_open(t, ID_A, IDLEN, PASS, strlen(PASS), &kp, NULL);
          if (s == KEYFILE_OK) { printf("  (tamper at %s opened!)\n", names[i]); all = 0; if (kp.secret_key) mldsa_keypair_free(&kp); }
          free(b); (void)unlink(t);
      }
      CHECK(all, "flipping any header field or the ciphertext makes open fail"); }

    /* symlink is refused (O_NOFOLLOW) */
    { char lnk[256]; path(lnk, sizeof(lnk), "link.ek");
      if (symlink(ek, lnk) == 0) {
          CHECK(keyfile_open(lnk, ID_A, IDLEN, PASS, strlen(PASS), &kp, NULL) == KEYFILE_ERR_IO,
                "a symlinked envelope is refused (O_NOFOLLOW)");
          (void)unlink(lnk);
      } }

    /* F337: the probe --check-config uses, on the same file. */
    { char lnk[256], gone[256], shrt[256];
      path(lnk, sizeof(lnk), "probe-link.ek"); path(gone, sizeof(gone), "probe-absent.ek");
      path(shrt, sizeof(shrt), "probe-short.ek");
      CHECK(keyfile_probe(ek) == KEYFILE_OK, "probe: a good envelope passes -- the canary");
      CHECK(symlink(ek, lnk) == 0 && keyfile_probe(lnk) == KEYFILE_ERR_IO, "probe: a symlinked envelope is refused, as open refuses it");
      (void)unlink(lnk);
      CHECK(keyfile_probe(gone) == KEYFILE_ERR_IO, "probe: a missing file is refused");
      const mode_t bad[] = {0640, 0620, 0610, 0604, 0602, 0601};
      int all = 1;
      for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
          if (chmod(ek, bad[i]) != 0 || keyfile_probe(ek) != KEYFILE_ERR_PERMISSIONS) { all = 0; }
      }
      (void)chmod(ek, 0600);
      CHECK(all, "probe: a key file with any one group or other bit set is refused as unsafe-permissions");
      FILE *sf = fopen(shrt, "wb");
      int wrote = 0;
      if (sf != NULL) { wrote = (fwrite("MLDSAEK1", 1, 8, sf) == 8); (void)fclose(sf); (void)chmod(shrt, 0600); }
      CHECK(wrote && keyfile_probe(shrt) == KEYFILE_ERR_FORMAT, "probe: a file too short to be an envelope is refused as malformed");
      (void)unlink(shrt); }

    /* ---- V4-42 (audit F122, spec 12): custody ---------------------------
     * keyfile_open refuses a key file anyone but its owner can read or write,
     * and keyfile_promote refuses to rename such a file into place. V4-40's
     * coverage run found neither refusal had ever run. Every group and other
     * bit is tried on its own, so a check that kept only some of them fails;
     * the owner-only modes are the canary that it does not refuse everything. */
    { const mode_t bad[] = {0640, 0620, 0610, 0604, 0602, 0601};
      int all = 1;
      for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
          memset(&kp, 0, sizeof(kp));
          const keyfile_status_t s = (chmod(ek, bad[i]) == 0)
              ? keyfile_open(ek, ID_A, IDLEN, PASS, strlen(PASS), &kp, NULL) : KEYFILE_ERR_IO;
          if (s != KEYFILE_ERR_PERMISSIONS || kp.secret_key != NULL) {
              printf("  (mode %04o: %s)\n", (unsigned)bad[i], keyfile_status_name(s));
              all = 0;
              if (kp.secret_key) mldsa_keypair_free(&kp);
          }
      }
      CHECK(all, "custody: a key file with any one group or other bit set is refused as unsafe-permissions, and yields no key");
      const mode_t good[] = {0600, 0400};
      int ok = 1;
      for (size_t i = 0; i < sizeof(good) / sizeof(good[0]); i++) {
          memset(&kp, 0, sizeof(kp));
          if (chmod(ek, good[i]) != 0 ||
              keyfile_open(ek, ID_A, IDLEN, PASS, strlen(PASS), &kp, NULL) != KEYFILE_OK) { ok = 0; }
          if (kp.secret_key) mldsa_keypair_free(&kp);
      }
      CHECK(ok, "custody: owner-only key files (0600, 0400) still open -- the canary");
      (void)chmod(ek, 0600);

      /* promote: a 0640 candidate is refused, and neither file moves */
      char nx[256], cur[256];
      path(nx, sizeof(nx), "promote.ek.next"); path(cur, sizeof(cur), "promote.ek");
      (void)unlink(nx); (void)unlink(cur);
      FILE *a = fopen(nx, "wb"); FILE *b = fopen(cur, "wb");
      if (a) { fputs("candidate", a); fclose(a); }
      if (b) { fputs("current", b); fclose(b); }
      (void)chmod(nx, 0640); (void)chmod(cur, 0600);
      char got[16] = {0};
      FILE *c = NULL;
      const keyfile_status_t ps = keyfile_promote(nx, cur);
      c = fopen(cur, "rb"); if (c) { (void)!fread(got, 1, sizeof(got) - 1u, c); fclose(c); }
      CHECK(ps == KEYFILE_ERR_PERMISSIONS && strcmp(got, "current") == 0 && fsize(nx) == 9,
            "custody: promote refuses a group-readable candidate, and leaves both files as they were");
      (void)chmod(nx, 0600);
      memset(got, 0, sizeof(got));
      const keyfile_status_t ps2 = keyfile_promote(nx, cur);
      c = fopen(cur, "rb"); if (c) { (void)!fread(got, 1, sizeof(got) - 1u, c); fclose(c); }
      CHECK(ps2 == KEYFILE_OK && strcmp(got, "candidate") == 0 && fsize(nx) == -1,
            "custody: promote renames an owner-only candidate over the current file -- the canary");
      (void)unlink(nx); (void)unlink(cur); }

    /* ---- V4-370 (F817): promote what was opened, or nothing -------------
     * A rotation opens .ek.next, waits for the daemon, then promotes it. A
     * file put at that name meanwhile used to be renamed over .ek by name.
     * keyfile_promote_expect compares the file's bytes with the digest of
     * the ones keyfile_open_digest opened. And a .ek.next that is a hard
     * link to .ek, which rename(2) leaves in place, loses its extra name. */
    { char nx[256], cur[256], tmpn[256];
      path(nx, sizeof(nx), "f817.ek.next"); path(cur, sizeof(cur), "f817.ek"); path(tmpn, sizeof(tmpn), "f817.tmp");
      (void)unlink(nx); (void)unlink(cur); (void)unlink(tmpn);
      uint8_t buf[16384]; size_t bl = 0;
      { FILE *f = fopen(ek, "rb"); if (f) { bl = fread(buf, 1, sizeof(buf), f); fclose(f); } }
      #define F817_PUT(p_, d_, l_) do { FILE *w_ = fopen((p_), "wb"); if (w_) { (void)fwrite((d_), 1, (l_), w_); fclose(w_); } (void)chmod((p_), 0600); } while (0)
      F817_PUT(nx, buf, bl);
      F817_PUT(cur, "current", 7u);
      uint8_t dg[KEYFILE_DIGEST_BYTES];
      memset(&kp, 0, sizeof(kp));
      const keyfile_status_t os = keyfile_open_digest(nx, ID_A, IDLEN, PASS, strlen(PASS), &kp, NULL, dg);
      if (kp.secret_key) mldsa_keypair_free(&kp);
      uint8_t zero[KEYFILE_DIGEST_BYTES] = {0};
      CHECK(bl > 0u && os == KEYFILE_OK && memcmp(dg, zero, sizeof dg) != 0,
            "promote-expect: opening .ek.next gives the digest of its bytes");
      /* swapped for another owner-only file, as a sync folder would */
      F817_PUT(tmpn, "a stranger's file", 17u);
      (void)rename(tmpn, nx);
      char got[32] = {0};
      const keyfile_status_t p1 = keyfile_promote_expect(nx, cur, dg);
      { FILE *c = fopen(cur, "rb"); if (c) { (void)!fread(got, 1, sizeof(got) - 1u, c); fclose(c); } }
      CHECK(p1 == KEYFILE_ERR_CHANGED && strcmp(got, "current") == 0 && fsize(nx) == 17,
            "promote-expect: a .ek.next replaced after it was opened is refused as changed-since-opened, and neither file moves (F817)");
      /* the same bytes again: promoted -- the canary */
      F817_PUT(tmpn, buf, bl);
      (void)rename(tmpn, nx);
      const keyfile_status_t p2 = keyfile_promote_expect(nx, cur, dg);
      CHECK(p2 == KEYFILE_OK && fsize(cur) == (long)bl && fsize(nx) == -1,
            "promote-expect: the file that was opened is promoted over the current one -- the canary (F817)");
      /* a hard link: rename(2) would do nothing and succeed */
      CHECK(link(cur, nx) == 0, "promote-expect: .ek.next made a hard link to .ek");
      const keyfile_status_t p3 = keyfile_promote_expect(nx, cur, dg);
      CHECK(p3 == KEYFILE_OK && fsize(nx) == -1 && fsize(cur) == (long)bl,
            "promote-expect: a .ek.next that is a hard link to .ek loses that name, and .ek is kept (F817)");
      /* ---- V4-371 (F821): gone, or no longer private, is changed too ----
       * The file was opened under the custody checks a moment ago. V4-370
       * answered io-error and permissions here, and the client then said
       * .ek.next "is KEPT and holds the new key". */
      const keyfile_status_t p4 = keyfile_promote_expect(nx, cur, dg);
      CHECK(p4 == KEYFILE_ERR_CHANGED && fsize(cur) == (long)bl,
            "promote-expect: a .ek.next that is gone is changed-since-opened, not an I/O error (F821)");
      F817_PUT(nx, buf, bl);
      (void)chmod(nx, 0644);
      const keyfile_status_t p5 = keyfile_promote_expect(nx, cur, dg);
      CHECK(p5 == KEYFILE_ERR_CHANGED && fsize(cur) == (long)bl && fsize(nx) == (long)bl,
            "promote-expect: a .ek.next that others can now read is changed-since-opened, and neither file moves (F821)");
      /* F826: longer than any key file. (Refused unread; only the time
       * shows that, so this checks the answer and nothing more.) */
      { FILE *w = fopen(nx, "wb"); if (w) { static const uint8_t z[4096]; for (int i = 0; i < 64; i++) { (void)fwrite(z, 1, sizeof z, w); } fclose(w); } (void)chmod(nx, 0600); }
      CHECK(keyfile_promote_expect(nx, cur, dg) == KEYFILE_ERR_CHANGED && fsize(cur) == (long)bl,
            "promote-expect: a .ek.next longer than any key file is changed-since-opened (F826)");

      /* ---- V4-371 (F823): the bytes that were opened, kept and written ---
       * When .ek.next changed after the daemon took the key, the only copy
       * of the live key is what this process read. keyfile_open_kept hands
       * those bytes back and keyfile_replace_sealed writes them over .ek. */
      F817_PUT(nx, buf, bl);
      uint8_t dg2[KEYFILE_DIGEST_BYTES]; uint8_t *sl = NULL; size_t sn = 0;
      memset(&kp, 0, sizeof(kp));
      const keyfile_status_t ok2 = keyfile_open_kept(nx, ID_A, IDLEN, PASS, strlen(PASS), &kp, NULL, dg2, &sl, &sn);
      if (kp.secret_key) mldsa_keypair_free(&kp);
      CHECK(ok2 == KEYFILE_OK && sl != NULL && sn == bl && memcmp(sl, buf, bl) == 0 && memcmp(dg2, dg, sizeof dg) == 0,
            "open-kept: the sealed bytes handed back are the file's, with the same digest (F823)");
      uint8_t *nsl = (uint8_t *)1; size_t nsn = 1;
      memset(&kp, 0, sizeof(kp));
      CHECK(keyfile_open_kept(nx, ID_A, IDLEN, "wrong passphrase", 16u, &kp, NULL, dg2, &nsl, &nsn) == KEYFILE_ERR_DECRYPT &&
                nsl == NULL && nsn == 0u,
            "open-kept: a file that does not open hands back no bytes (F823)");
      F817_PUT(cur, "current", 7u);
      (void)chmod(cur, 0644);
      const keyfile_status_t r1 = sl ? keyfile_replace_sealed(cur, sl, sn) : KEYFILE_ERR_ARG;
      { struct stat cs; memset(&cs, 0, sizeof cs);
        memset(&kp, 0, sizeof(kp));
        const keyfile_status_t ro = keyfile_open(cur, ID_A, IDLEN, PASS, strlen(PASS), &kp, NULL);
        if (kp.secret_key) mldsa_keypair_free(&kp);
        CHECK(r1 == KEYFILE_OK && lstat(cur, &cs) == 0 && S_ISREG(cs.st_mode) && (cs.st_mode & 0777) == 0600 &&
                  fsize(cur) == (long)bl && ro == KEYFILE_OK && fsize(nx) == (long)bl,
              "replace-sealed: the kept bytes are written over the current file, owner-only, and it opens (F823)"); }
      CHECK(keyfile_replace_sealed(cur, (const uint8_t *)"a stranger's file", 17u) != KEYFILE_OK && fsize(cur) == (long)bl,
            "replace-sealed: bytes that are not an envelope are refused, and the file stays (F823)");
      free(sl);

      /* ---- V4-371 (F825): .ek a symbolic link to .ek.next ----------------
       * The two-names test must not follow links: with stat(2) this is "the
       * same file", .ek.next is unlinked, and the only copy of the key goes
       * with it. */
      (void)unlink(cur);
      CHECK(symlink(nx, cur) == 0, "promote-expect: .ek made a symbolic link to .ek.next");
      const keyfile_status_t p6 = keyfile_promote_expect(nx, cur, dg);
      { struct stat cs; memset(&cs, 0, sizeof cs);
        CHECK(p6 == KEYFILE_OK && lstat(cur, &cs) == 0 && S_ISREG(cs.st_mode) && fsize(cur) == (long)bl && fsize(nx) == -1,
              "promote-expect: a .ek that is a symbolic link to .ek.next is replaced by the key, not taken for it (F825)"); }

      /* ---- V4-372 (F834): what V4-371 said and did not test --------------
       * A .ek.next that became something other than a regular file is
       * changed; and with no digest the old answers stand. */
      (void)mkdir(nx, 0700);
      const keyfile_status_t q1 = keyfile_promote_expect(nx, cur, dg);
      const keyfile_status_t q1n = keyfile_promote_expect(nx, cur, NULL);
      (void)rmdir(nx);
      const keyfile_status_t q0n = keyfile_promote_expect(nx, cur, NULL);   /* nothing there */
      (void)!symlink(cur, nx);
      const keyfile_status_t q2 = keyfile_promote_expect(nx, cur, dg);
      (void)unlink(nx);
      CHECK(q1 == KEYFILE_ERR_CHANGED && q2 == KEYFILE_ERR_CHANGED && fsize(cur) == (long)bl,
            "promote-expect: a .ek.next that became a directory or a symbolic link is changed-since-opened (F834)");
      CHECK(q1n == KEYFILE_ERR_IO && q0n == KEYFILE_ERR_IO && fsize(cur) == (long)bl,
            "promote: with no digest, a candidate that is missing or not a regular file is an I/O error, as before (F834)");
      F817_PUT(nx, buf, bl);
      { uint8_t *asl = (uint8_t *)1; size_t asn = 1;
        memset(&kp, 0, sizeof(kp));
        const keyfile_status_t a1 = keyfile_open_kept(nx, ID_A, IDLEN, PASS, strlen(PASS), &kp, NULL, NULL, &asl, &asn);
        if (kp.secret_key) mldsa_keypair_free(&kp);
        CHECK(a1 == KEYFILE_ERR_ARG && asl == NULL && asn == 0u,
              "open-kept: sealed bytes are not handed back without their digest (F834)");
        if (a1 == KEYFILE_OK) { free(asl); } }

      /* ---- V4-372 (F830): is .ek.next still the staged key? --------------
       * The exits of a rotation that keep .ek.next never compared it. */
      { int ex = 7;
        CHECK(keyfile_staged_is(nx, dg, &ex) == KEYFILE_OK && ex == 0,
              "staged-is: the file that was opened, still private, is the staged key -- the canary (F830)");
        (void)chmod(nx, 0644); ex = 7;
        CHECK(keyfile_staged_is(nx, dg, &ex) == KEYFILE_OK && ex == 1,
              "staged-is: the same bytes, readable by others, are the staged key and exposed (F830)");
        (void)chmod(nx, 0600);

        /* F832: a file that cannot be LOOKED at has not been seen to change.
         * No descriptor is left for the open. */
        struct rlimit old_rl, rl; int held[512]; int nh = 0;
        memset(&old_rl, 0, sizeof old_rl);
        const int have_rl = getrlimit(RLIMIT_NOFILE, &old_rl) == 0;
        rl = old_rl; if (rl.rlim_cur > 256u) { rl.rlim_cur = 256u; }
        if (have_rl) { (void)setrlimit(RLIMIT_NOFILE, &rl); }
        while (nh < 512) { const int d = open("/dev/null", O_RDONLY); if (d < 0) { break; } held[nh++] = d; }
        const int starved = nh < 512;
        ex = 7;
        const keyfile_status_t e1 = keyfile_promote_expect(nx, cur, dg);
        const keyfile_status_t e2 = keyfile_staged_is(nx, dg, &ex);
        while (nh > 0) { (void)close(held[--nh]); }
        if (have_rl) { (void)setrlimit(RLIMIT_NOFILE, &old_rl); }
        CHECK(starved && e1 == KEYFILE_ERR_IO && e2 == KEYFILE_ERR_IO && fsize(nx) == (long)bl && fsize(cur) == (long)bl,
              "promote-expect, staged-is: a .ek.next that cannot be opened for want of a descriptor is an I/O error, not changed-since-opened (F832)");

        F817_PUT(nx, "a stranger's file", 17u); ex = 7;
        const keyfile_status_t c1 = keyfile_staged_is(nx, dg, &ex);
        char as[320], as2[320];
        const keyfile_status_t d1 = keyfile_displace(nx, as, sizeof as);
        CHECK(c1 == KEYFILE_ERR_CHANGED && keyfile_staged_is(nx, dg, &ex) == KEYFILE_ERR_CHANGED,
              "staged-is: other bytes, and no file, are changed-since-opened (F830)");
        CHECK(d1 == KEYFILE_OK && strstr(as, ".ek.next.displaced.") != NULL && fsize(as) == 17 && fsize(nx) == -1,
              "displace: what has the name is moved to <name>.displaced.<pid> (F830)");
        F817_PUT(nx, "another", 7u);
        const keyfile_status_t d2 = keyfile_displace(nx, as2, sizeof as2);
        /* V4-373 (F840): V4-372 answered already-exists here, and the
         * staged key was then not put back. */
        CHECK(d2 == KEYFILE_OK && strcmp(as, as2) != 0 && strstr(as2, ".ek.next.displaced.") != NULL &&
                  fsize(as) == 17 && fsize(as2) == 7 && fsize(nx) == -1,
              "displace: never over a file already moved aside: the second gets a name of its own (F830, F840)");
        (void)unlink(as2);
        (void)unlink(nx);
        CHECK(keyfile_displace(nx, as2, sizeof as2) == KEYFILE_OK && as2[0] == '\0' && fsize(as) == 17,
              "displace: nothing at the name is not an error, and nothing moves (F830)");

        /* ---- V4-373 (F840): what is not a regular file, and no name left */
        { struct stat ds; memset(&ds, 0, sizeof ds);
          (void)mkdir(nx, 0700);
          const keyfile_status_t d3 = keyfile_displace(nx, as2, sizeof as2);
          CHECK(d3 == KEYFILE_OK && strcmp(as, as2) != 0 && lstat(as2, &ds) == 0 && S_ISDIR(ds.st_mode) &&
                    lstat(nx, &ds) != 0 && fsize(as) == 17,
                "displace: a directory at the name is moved aside as well, to a free name (F840)");
          (void)rmdir(as2); }
        { char nm[400]; int made = 0;
          for (int i = 1; i < KEYFILE_ASIDE_NAMES; i++) {
              snprintf(nm, sizeof nm, "%s.%d", as, i);
              const int d = open(nm, O_WRONLY | O_CREAT | O_EXCL, 0600);
              if (d >= 0) { (void)close(d); made++; } }
          F817_PUT(nx, "one too many", 12u);
          const keyfile_status_t d4 = keyfile_displace(nx, as2, sizeof as2);
          int empty = 1;
          for (int i = 1; i < KEYFILE_ASIDE_NAMES; i++) {
              snprintf(nm, sizeof nm, "%s.%d", as, i);
              if (fsize(nm) != 0) { empty = 0; }
              (void)unlink(nm); }
          CHECK(made == KEYFILE_ASIDE_NAMES - 1 && d4 == KEYFILE_ERR_EXISTS && as2[0] == '\0' && empty &&
                    fsize(nx) == 12 && fsize(as) == 17,
                "displace: with every name taken nothing moves, and nothing is replaced (F840)");
          (void)unlink(nx); }
        (void)unlink(as);

        /* ---- V4-373 (F842): staged-is, of what is not a regular file ---- */
        { (void)mkdir(nx, 0700); ex = 7;
          const keyfile_status_t s1 = keyfile_staged_is(nx, dg, &ex);
          (void)rmdir(nx);
          F817_PUT(cur, buf, bl);                       /* the same bytes, behind a link */
          (void)!symlink(cur, nx);
          const keyfile_status_t s2 = keyfile_staged_is(nx, dg, &ex);
          (void)unlink(nx);
          CHECK(s1 == KEYFILE_ERR_CHANGED && s2 == KEYFILE_ERR_CHANGED && ex == 0,
                "staged-is: a directory, and a symbolic link to the same bytes, are changed-since-opened (F842)"); }

        /* ---- V4-373 (F839, F843): the staged key put back at the name --- */
        /* The id is read on its own line, as below: this is the writer's
         * temporary name inside the mkdtemp directory, not a scratch
         * directory (tests/scratch_dirs.sh, F114). */
        { char rs[400]; struct stat ns; memset(&ns, 0, sizeof ns);
          const long restage_pid = (long)getpid();
          snprintf(rs, sizeof rs, "%s.restage.%ld", nx, restage_pid);
          F817_PUT(nx, "a stranger's file", 17u);
          const keyfile_status_t r1 = keyfile_restage_sealed(nx, buf, bl, as, sizeof as);
          CHECK(r1 == KEYFILE_OK && fsize(nx) == (long)bl && lstat(nx, &ns) == 0 && (ns.st_mode & 0777) == 0600 &&
                    keyfile_staged_is(nx, dg, &ex) == KEYFILE_OK && ex == 0 && fsize(as) == 17 && fsize(rs) == -1,
                "restage: the staged bytes are put at the name, owner-only, and what was there is kept aside (F839)");
          (void)unlink(as);
          (void)chmod(nx, 0600);
          F817_PUT(nx, "unreadable", 10u); (void)chmod(nx, 0000);
          const keyfile_status_t u0 = keyfile_staged_is(nx, dg, &ex);
          const keyfile_status_t r2 = keyfile_restage_sealed(nx, buf, bl, as, sizeof as);
          memset(&ns, 0, sizeof ns);
          CHECK((u0 == KEYFILE_ERR_IO || geteuid() == 0) && r2 == KEYFILE_OK && fsize(nx) == (long)bl &&
                    lstat(as, &ns) == 0 && ns.st_size == 10 && (ns.st_mode & 0777) == 0000,
                "restage: a file that cannot be read is an I/O error to staged-is, and is moved aside for the staged bytes all the same (F839)");
          (void)chmod(as, 0600); (void)unlink(as);
          (void)unlink(nx);
          const keyfile_status_t r3 = keyfile_restage_sealed(nx, buf, bl, as, sizeof as);
          CHECK(r3 == KEYFILE_OK && as[0] == '\0' && fsize(nx) == (long)bl,
                "restage: with nothing at the name the staged bytes are written, and nothing is moved (F839)");
          (void)unlink(nx); (void)mkdir(nx, 0700);
          const keyfile_status_t r4 = keyfile_restage_sealed(nx, buf, bl, as, sizeof as);
          memset(&ns, 0, sizeof ns);
          CHECK(r4 == KEYFILE_OK && fsize(nx) == (long)bl && lstat(as, &ns) == 0 && S_ISDIR(ns.st_mode),
                "restage: a directory at the name is moved aside for the staged bytes (F839)");
          (void)rmdir(as);
          F817_PUT(nx, "a stranger's file", 17u);
          const keyfile_status_t r5 = keyfile_restage_sealed(nx, (const uint8_t *)"not an envelope!", 16u, as, sizeof as);
          CHECK(r5 != KEYFILE_OK && as[0] == '\0' && fsize(nx) == 17 && fsize(rs) == -1,
                "restage: bytes that are not an envelope are refused, and nothing is moved (F839)");
          /* ---- V4-374 (F850, F851): the three paths no test reached ----- */
          char rt[460], rd[460], ab[460], nm[480]; struct stat ts; memset(&ts, 0, sizeof ts);
          snprintf(rt, sizeof rt, "%s.tmp.%ld", rs, restage_pid);
          snprintf(rd, sizeof rd, "%s.displaced.%ld", rs, restage_pid);
          snprintf(ab, sizeof ab, "%s.displaced.%ld", nx, restage_pid);
          (void)mkdir(rt, 0700);            /* the writer's temporary name cannot be made */
          const keyfile_status_t r6 = keyfile_restage_sealed(nx, buf, bl, as, sizeof as);
          CHECK(r6 != KEYFILE_OK && as[0] == '\0' && fsize(nx) == 17 && fsize(ab) == -1 && fsize(rs) == -1 &&
                    lstat(rt, &ts) == 0 && S_ISDIR(ts.st_mode),
                "restage: when the staged bytes cannot be written nothing is moved, and the name keeps what it had (F843, F850)");
          (void)rmdir(rt);
          F817_PUT(rs, "an earlier run's bytes", 22u);
          const keyfile_status_t r7 = keyfile_restage_sealed(nx, buf, bl, as, sizeof as);
          CHECK(r7 == KEYFILE_OK && fsize(nx) == (long)bl && fsize(as) == 17 && fsize(rd) == 22 && fsize(rs) == -1,
                "restage: a file an earlier run left under the writer's name is moved aside, not removed (F851)");
          (void)unlink(as); (void)unlink(rd);
          /* V4-375 (F858): ... and with a hundred of those kept already, the
           * stale file goes and the staged bytes are written all the same. */
          { int kept = 0;
            F817_PUT(rd, "kept", 4u);
            for (int i = 1; i < KEYFILE_ASIDE_NAMES; i++) {
                snprintf(nm, sizeof nm, "%s.%d", rd, i);
                const int d = open(nm, O_WRONLY | O_CREAT | O_EXCL, 0600);
                if (d >= 0) { (void)close(d); kept++; } }
            F817_PUT(nx, "a stranger's file", 17u);
            F817_PUT(rs, "an earlier run's bytes", 22u);
            const keyfile_status_t r9 = keyfile_restage_sealed(nx, buf, bl, as, sizeof as);
            for (int i = 1; i < KEYFILE_ASIDE_NAMES; i++) {
                snprintf(nm, sizeof nm, "%s.%d", rd, i);
                (void)unlink(nm); }
            CHECK(kept == KEYFILE_ASIDE_NAMES - 1 && r9 == KEYFILE_OK && fsize(nx) == (long)bl && fsize(as) == 17 &&
                      fsize(rd) == 4 && fsize(rs) == -1,
                  "restage: with a hundred stale files kept already, one more does not stop the staged bytes being written (F858)");
            (void)unlink(as);
            /* V4-376 (F864): ... and when those bytes cannot be written,
             * the stale file is still there: it goes only by being written
             * over. */
            for (int i = 1; i < KEYFILE_ASIDE_NAMES; i++) {
                snprintf(nm, sizeof nm, "%s.%d", rd, i);
                const int d = open(nm, O_WRONLY | O_CREAT | O_EXCL, 0600);
                if (d >= 0) { (void)close(d); } }
            F817_PUT(nx, "a stranger's file", 17u);
            F817_PUT(rs, "an earlier run's bytes", 22u);
            (void)mkdir(rt, 0700);
            const keyfile_status_t r10 = keyfile_restage_sealed(nx, buf, bl, as, sizeof as);
            (void)rmdir(rt);
            for (int i = 1; i < KEYFILE_ASIDE_NAMES; i++) {
                snprintf(nm, sizeof nm, "%s.%d", rd, i);
                (void)unlink(nm); }
            CHECK(r10 != KEYFILE_OK && fsize(rs) == 22 && fsize(nx) == 17 && as[0] == '\0' && fsize(rd) == 4,
                  "restage: a stale file with no name left for it is still there when the staged bytes cannot be written (F864)");
            (void)unlink(rs); (void)unlink(rd);
            F817_PUT(nx, buf, bl); }
          int made = 0;
          F817_PUT(ab, "taken", 5u);
          for (int i = 1; i < KEYFILE_ASIDE_NAMES; i++) {
              snprintf(nm, sizeof nm, "%s.%d", ab, i);
              const int d = open(nm, O_WRONLY | O_CREAT | O_EXCL, 0600);
              if (d >= 0) { (void)close(d); made++; } }
          F817_PUT(nx, "one too many", 12u);
          const keyfile_status_t r8 = keyfile_restage_sealed(nx, buf, bl, as, sizeof as);
          for (int i = 1; i < KEYFILE_ASIDE_NAMES; i++) {
              snprintf(nm, sizeof nm, "%s.%d", ab, i);
              (void)unlink(nm); }
          CHECK(made == KEYFILE_ASIDE_NAMES - 1 && r8 == KEYFILE_ERR_EXISTS && as[0] == '\0' && fsize(nx) == 12 &&
                    fsize(ab) == 5 && fsize(rs) == -1,
                "restage: with every name taken the name keeps what it had, and the written copy is not left behind (F850)");
          (void)unlink(ab); }
        }
      #undef F817_PUT
      (void)unlink(nx); (void)unlink(cur); (void)unlink(tmpn); }

    /* ---- V4-13a: the buffer API, and parity with the file API ------------ */
    { const size_t want = KEYFILE_HEADER_LEN + ilen + crypto_aead_xchacha20poly1305_ietf_ABYTES;
      CHECK(keyfile_sealed_len(ilen) == want && keyfile_sealed_len(0) == 0u &&
            keyfile_sealed_len(demo_keys_sk2_image_len(64) + 1u) == 0u,
            "buffer: sealed_len is header + image + tag, and 0 outside the image range");

      uint8_t *sb = malloc(want);
      CHECK(keyfile_seal_buf(sb, want - 1u, img, ilen, PASS, strlen(PASS), OPS, MEM) == KEYFILE_ERR_ARG,
            "buffer: seal into a buffer one byte short -> ARG");
      memset(sb, 0xAA, want);
      CHECK(keyfile_seal_buf(sb, want, img, ilen, PASS, strlen(PASS), KEYFILE_OPSLIMIT_MAX + 1u, MEM) ==
                KEYFILE_ERR_PARAMS && memcmp(sb, KEYFILE_MAGIC, KEYFILE_MAGIC_LEN) != 0,
            "buffer: seal opslimit over the ceiling -> PARAMS, and no envelope is produced");
      CHECK(keyfile_seal_buf(sb, want, img, ilen, PASS, strlen(PASS), OPS, MEM) == KEYFILE_OK &&
                memcmp(sb, KEYFILE_MAGIC, KEYFILE_MAGIC_LEN) == 0,
            "buffer: seal_buf produces an MLDSAEK1 envelope");

      /* buffer -> buffer */
      uint8_t k1[crypto_aead_xchacha20poly1305_ietf_KEYBYTES];
      uint8_t k2[crypto_aead_xchacha20poly1305_ietf_KEYBYTES];
      mldsa_keypair_t a, b;
      CHECK(keyfile_open_buf(sb, want, ID_A, IDLEN, PASS, strlen(PASS), &a, k1) == KEYFILE_OK &&
                a.secret_key != NULL,
            "buffer: open_buf recovers the identity");
      /* buffer -> file -> file API: write_sealed publishes exactly these bytes */
      char eb[256]; path(eb, sizeof(eb), "frombuf.ek");
      CHECK(keyfile_write_sealed(eb, sb, want) == KEYFILE_OK && fmode(eb) == 0600 && fsize(eb) == (long)want,
            "buffer: write_sealed publishes the envelope, mode 0600, byte count unchanged");
      CHECK(keyfile_open(eb, ID_A, IDLEN, PASS, strlen(PASS), &b, k2) == KEYFILE_OK &&
                memcmp(a.public_key, b.public_key, MLDSA_PUBLIC_KEY_BYTES) == 0 &&
                memcmp(k1, k2, sizeof(k1)) == 0,
            "parity: the file API opens what the buffer API sealed -- same key, same KEK");
      mldsa_keypair_free(&b);
      /* file -> buffer: the bytes keyfile_seal wrote open in memory */
      /* fsize() is -1 for a missing file, and gcc -O2 sees (size_t)-1 reach
       * malloc and refuses it (-Werror=alloc-size-larger-than) -- the Linux
       * gcc Release job caught this; a missing fixture aborts instead. */
      { const long fl = fsize(ek);
        if (fl <= 0) { puts("fixture: the sealed file is missing"); return 2; }
        uint8_t *fb = malloc((size_t)fl);
        FILE *f = fopen(ek, "rb"); size_t rn = f ? fread(fb, 1, (size_t)fl, f) : 0; if (f) fclose(f);
        uint8_t k3[crypto_aead_xchacha20poly1305_ietf_KEYBYTES];
        CHECK(rn == (size_t)fl && keyfile_open_buf(fb, rn, ID_A, IDLEN, PASS, strlen(PASS), &b, k3) == KEYFILE_OK &&
                  keyfile_open(ek, ID_A, IDLEN, PASS, strlen(PASS), &kp, k2) == KEYFILE_OK &&
                  memcmp(b.public_key, kp.public_key, MLDSA_PUBLIC_KEY_BYTES) == 0 &&
                  memcmp(k3, k2, sizeof(k3)) == 0,
              "parity: the buffer API opens what the file API sealed -- same key, same KEK");
        mldsa_keypair_free(&b); mldsa_keypair_free(&kp); free(fb); }
      mldsa_keypair_free(&a);

      /* open_buf failures leave nothing behind */
      memset(k1, 0xAA, sizeof(k1));
      CHECK(keyfile_open_buf(sb, want, ID_A, IDLEN, "wrong pass", 10, &a, k1) == KEYFILE_ERR_DECRYPT &&
                a.secret_key == NULL && sodium_is_zero(k1, sizeof(k1)),
            "buffer: a wrong passphrase -> DECRYPT, no key, KEK zeroed");
      CHECK(keyfile_open_buf(sb, want - 1u, ID_A, IDLEN, PASS, strlen(PASS), &a, NULL) == KEYFILE_ERR_FORMAT,
            "buffer: a truncated envelope -> FORMAT (ct_len disagrees with the length)");
      { uint8_t *t = malloc(want); memcpy(t, sb, want);
        t[10] = 0; t[11] = 0; t[12] = 0; t[13] = (uint8_t)(KEYFILE_OPSLIMIT_MAX + 1u);
        CHECK(keyfile_open_buf(t, want, ID_A, IDLEN, PASS, strlen(PASS), &a, NULL) == KEYFILE_ERR_PARAMS,
              "buffer: a header opslimit over the ceiling -> PARAMS (before the KDF)");

        /* write_sealed: only a well-formed envelope reaches the disk */
        char wb[256]; path(wb, sizeof(wb), "refused.ek");
        CHECK(keyfile_write_sealed(wb, t, want) == KEYFILE_ERR_PARAMS && fsize(wb) == -1,
              "write_sealed refuses an envelope with out-of-range KDF parameters, writes nothing");
        memcpy(t, img, ilen < want ? ilen : want); /* an MLDSASK2 plaintext image is not an envelope */
        CHECK(keyfile_write_sealed(wb, t, ilen) == KEYFILE_ERR_FORMAT && fsize(wb) == -1,
              "write_sealed refuses a plaintext MLDSASK2 image (FORMAT), writes nothing");
        free(t); }
      /* never overwrites: a second write of DIFFERENT valid bytes leaves the first */
      { uint8_t *s2 = malloc(want);
        CHECK(keyfile_seal_buf(s2, want, img, ilen, PASS, strlen(PASS), OPS, MEM) == KEYFILE_OK &&
                  memcmp(s2, sb, want) != 0 && keyfile_write_sealed(eb, s2, want) == KEYFILE_ERR_EXISTS,
              "write_sealed over an existing file -> EXISTS");
        uint8_t *on = malloc(want); FILE *f = fopen(eb, "rb"); size_t rn = f ? fread(on, 1, want, f) : 0;
        if (f) fclose(f);
        CHECK(rn == want && memcmp(on, sb, want) == 0, "write_sealed: the existing file is byte-for-byte untouched");
        free(on); free(s2); }
      /* V4-179, F253: a temporary file left by an earlier run that had THIS
       * process id (a crash between creating it and unlinking it; in a
       * container the id is the same on every run). The write stopped at it
       * and answered EXISTS, "the key file is already there", with no key
       * file there. No live process but this one can own that name. */
      /* The id is read on its own line: tests/scratch_dirs.sh refuses a pid
       * formatted into a name, which is right for a scratch directory (F114).
       * This is not one. It is the WRITER's temporary name, inside this
       * test's mkdtemp directory, and the writer's name is what must be
       * planted. */
      const long writer_pid = (long)getpid();
      { char sk[256], st[300];
        path(sk, sizeof(sk), "stale.ek");
        snprintf(st, sizeof(st), "%s.tmp.%ld", sk, writer_pid);
        FILE *f = fopen(st, "wb");
        const int planted = f != NULL && fwrite("left behind", 1, 11, f) == 11;
        if (f) fclose(f);
        CHECK(planted && fsize(st) == 11 && fsize(sk) == -1,
              "stale temp: one is there and the key file is not (the control)");
        const keyfile_status_t wr = keyfile_write_sealed(sk, sb, want);
        CHECK(wr == KEYFILE_OK, "stale temp: the write succeeds past a temporary file of this process id (F253)");
        uint8_t *on = malloc(want); f = fopen(sk, "rb"); size_t rn = f ? fread(on, 1, want, f) : 0;
        if (f) fclose(f);
        CHECK(rn == want && fsize(sk) == (long)want && memcmp(on, sb, want) == 0,
              "stale temp: the key file holds the envelope, not what was left behind (F253)");
        CHECK(fsize(st) == -1, "stale temp: and the temporary file is gone");
        CHECK(keyfile_write_sealed(sk, sb, want) == KEYFILE_ERR_EXISTS && fsize(st) == -1,
              "stale temp: a key file that IS there still answers EXISTS (the canary)");
        free(on); }
      /* The same for the .pub, whose writer has the same shape: it answered
       * an I/O error for as long as the leftover stayed. */
      { char pp[256], pt[300];
        path(pp, sizeof(pp), "stale.pub");
        snprintf(pt, sizeof(pt), "%s.tmp.%ld", pp, writer_pid);
        FILE *f = fopen(pt, "wb");
        const int planted = f != NULL && fwrite("left behind", 1, 11, f) == 11;
        if (f) fclose(f);
        CHECK(planted && fsize(pt) == 11 && fsize(pp) == -1,
              "stale temp: one is there for a .pub and the .pub is not (the control)");
        const demo_keys_status_t pw = demo_keys_write_public(pp, ID_A, IDLEN, kp.public_key);
        CHECK(pw == DEMO_KEYS_OK && fsize(pp) == (long)demo_keys_public_image_len(IDLEN) && fsize(pt) == -1,
              "stale temp: the .pub is written past a temporary file of this process id (F253)");
        CHECK(demo_keys_write_public(pp, ID_A, IDLEN, kp.public_key) == DEMO_KEYS_ERR_EXISTS,
              "stale temp: a .pub that IS there still answers EXISTS (the canary)"); }
      free(sb); }

    /* ---- V4-108 (audit F190, spec erratum 79): version 2 -------------------
     * A version-2 envelope seals a 32-byte store root key after the image. The
     * store's keys come from it, so it must survive a passphrase change: open
     * returns it through the out-param, and resealing with it under another
     * passphrase returns the same bytes. A version-1 file has none, and its
     * KEK stands in, which is what carries an existing store across. */
    { char r1[256], r2[256], r3[256], r4[256], r5[256];
      path(r1, sizeof(r1), "root1.ek"); path(r2, sizeof(r2), "root2.ek"); path(r3, sizeof(r3), "root3.ek");
      path(r4, sizeof(r4), "root4.ek"); path(r5, sizeof(r5), "root5.ek");
      static const char PASS2[] = "a second passphrase, after a change";
      static const char PASS3[] = "and a third";
      const size_t tag = crypto_aead_xchacha20poly1305_ietf_ABYTES;
      const size_t want2 = KEYFILE_HEADER_LEN + ilen + KEYFILE_ROOT_BYTES + tag;
      uint8_t root[KEYFILE_ROOT_BYTES], got[KEYFILE_ROOT_BYTES], got2[KEYFILE_ROOT_BYTES], v1kek[KEYFILE_ROOT_BYTES];
      mldsa_keypair_t a;
      randombytes_buf(root, sizeof(root));

      CHECK(keyfile_seal_root(r1, img, ilen, root, PASS, strlen(PASS), OPS, MEM) == KEYFILE_OK &&
                fmode(r1) == 0600 && fsize(r1) == (long)want2,
            "v2: seal_root writes header + image + 32-byte root + tag, mode 0600");
      uint8_t *b1 = malloc(want2);
      { FILE *f = fopen(r1, "rb"); size_t rn = f ? fread(b1, 1, want2, f) : 0; if (f) fclose(f);
        if (rn != want2) { puts("fixture: the version-2 file is missing or short"); return 2; } }
      { uint8_t v1b[9] = {0}; FILE *f = fopen(ek, "rb"); size_t rn = f ? fread(v1b, 1, 9, f) : 0; if (f) fclose(f);
        CHECK(b1[8] == 0x02u && rn == 9 && v1b[8] == 0x01u,
              "v2: seal_root writes version byte 2; keyfile_seal still writes version byte 1"); }
      { int found = 0;
        for (size_t i = 0; i + sizeof(root) <= want2; i++) { if (memcmp(b1 + i, root, sizeof(root)) == 0) { found = 1; } }
        CHECK(!found, "v2: the root key does not appear in the sealed file"); }

      memset(got, 0xAA, sizeof(got));
      CHECK(keyfile_open(r1, ID_A, IDLEN, PASS, strlen(PASS), &a, got) == KEYFILE_OK && a.secret_key != NULL &&
                memcmp(got, root, sizeof(root)) == 0,
            "v2: open recovers the identity and returns the sealed root key");
      { uint8_t sig[MLDSA_SIGNATURE_MAX_BYTES]; size_t sl = 0; const uint8_t m[3] = {4,5,6};
        CHECK(mldsa_sign(sig, &sl, m, 3, &a) == 0 && mldsa_verify(m, 3, sig, sl, a.public_key) == 0,
              "v2: the recovered keypair signs and verifies");
        mldsa_keypair_free(&a); }
      memset(got2, 0xAA, sizeof(got2));
      CHECK(keyfile_open_buf(b1, want2, ID_A, IDLEN, PASS, strlen(PASS), &a, got2) == KEYFILE_OK &&
                memcmp(got2, root, sizeof(root)) == 0,
            "v2: open_buf returns the same root key");
      mldsa_keypair_free(&a);

      /* no root supplied: a fresh random one, stable for the file, its own per file */
      memset(got, 0xAA, sizeof(got)); memset(got2, 0xAA, sizeof(got2));
      { uint8_t g3[KEYFILE_ROOT_BYTES]; mldsa_keypair_t b, c;
        const int ok = keyfile_seal_root(r2, img, ilen, NULL, PASS, strlen(PASS), OPS, MEM) == KEYFILE_OK &&
                       keyfile_seal_root(r3, img, ilen, NULL, PASS, strlen(PASS), OPS, MEM) == KEYFILE_OK &&
                       keyfile_open(r2, ID_A, IDLEN, PASS, strlen(PASS), &a, got) == KEYFILE_OK &&
                       keyfile_open(r2, ID_A, IDLEN, PASS, strlen(PASS), &b, got2) == KEYFILE_OK &&
                       keyfile_open(r3, ID_A, IDLEN, PASS, strlen(PASS), &c, g3) == KEYFILE_OK;
        if (!ok) { puts("fixture: sealing or opening a fresh-root file failed"); return 2; }
        uint8_t aa[KEYFILE_ROOT_BYTES]; memset(aa, 0xAA, sizeof(aa));
        CHECK(memcmp(got, aa, sizeof(aa)) != 0 && !sodium_is_zero(got, sizeof(got)) &&
                  memcmp(got, got2, sizeof(got)) == 0,
              "v2: with no root supplied a random one is sealed, and every open returns it");
        CHECK(memcmp(got, g3, sizeof(got)) != 0 && memcmp(got, root, sizeof(got)) != 0,
              "v2: two files sealed without a root hold different roots");
        mldsa_keypair_free(&a); mldsa_keypair_free(&b); mldsa_keypair_free(&c); }

      /* the passphrase change, as rewrap does it: v1 -> v2 -> v2 */
      memset(v1kek, 0xAA, sizeof(v1kek)); memset(got, 0xAA, sizeof(got)); memset(got2, 0xAA, sizeof(got2));
      if (keyfile_open(ek, ID_A, IDLEN, PASS, strlen(PASS), &a, v1kek) != KEYFILE_OK) {
          puts("fixture: the version-1 file does not open"); return 2; }
      mldsa_keypair_free(&a);
      CHECK(memcmp(v1kek, kek, sizeof(kek)) == 0,
            "v1: open still returns the file's KEK as the store root key");
      CHECK(keyfile_seal_root(r4, img, ilen, v1kek, PASS2, strlen(PASS2), OPS, MEM) == KEYFILE_OK &&
                keyfile_open(r4, ID_A, IDLEN, PASS2, strlen(PASS2), &a, got) == KEYFILE_OK &&
                memcmp(got, v1kek, sizeof(got)) == 0,
            "rewrap v1 -> v2: the new file, under a new passphrase, returns the old file's KEK as its root");
      if (a.secret_key) mldsa_keypair_free(&a);
      CHECK(keyfile_seal_root(r5, img, ilen, got, PASS3, strlen(PASS3), OPS, MEM) == KEYFILE_OK &&
                keyfile_open(r5, ID_A, IDLEN, PASS3, strlen(PASS3), &a, got2) == KEYFILE_OK &&
                memcmp(got2, v1kek, sizeof(got2)) == 0,
            "rewrap v2 -> v2: a second passphrase change still returns the same root");
      if (a.secret_key) mldsa_keypair_free(&a);
      memset(got, 0xAA, sizeof(got));
      CHECK(keyfile_open(r4, ID_A, IDLEN, PASS, strlen(PASS), &a, got) == KEYFILE_ERR_DECRYPT &&
                a.secret_key == NULL && sodium_is_zero(got, sizeof(got)),
            "v2: the old passphrase does not open the rewrapped file, and the out-param is zeroed");

      /* the version byte is authenticated, and decides where the image ends */
      { uint8_t *t = malloc(want2); memcpy(t, b1, want2); t[8] = 0x01u;
        memset(got, 0xAA, sizeof(got));
        CHECK(keyfile_open_buf(t, want2, ID_A, IDLEN, PASS, strlen(PASS), &a, got) == KEYFILE_ERR_DECRYPT &&
                  a.secret_key == NULL && sodium_is_zero(got, sizeof(got)),
              "v2: relabelled as version 1 -> DECRYPT, no key, no root");
        free(t);
        const long l1 = fsize(ek);
        if (l1 <= 0) { puts("fixture: the version-1 file is missing"); return 2; }
        uint8_t *u = malloc((size_t)l1);
        FILE *f = fopen(ek, "rb"); size_t rn = f ? fread(u, 1, (size_t)l1, f) : 0; if (f) fclose(f);
        u[8] = 0x02u;
        memset(got, 0xAA, sizeof(got));
        CHECK(rn == (size_t)l1 &&
                  keyfile_open_buf(u, rn, ID_A, IDLEN, PASS, strlen(PASS), &a, got) == KEYFILE_ERR_DECRYPT &&
                  a.secret_key == NULL && sodium_is_zero(got, sizeof(got)),
              "v1: relabelled as version 2 -> DECRYPT, no key, no root");
        u[8] = 0x03u;
        CHECK(keyfile_open_buf(u, rn, ID_A, IDLEN, PASS, strlen(PASS), &a, NULL) == KEYFILE_ERR_FORMAT,
              "version 3 -> FORMAT");
        free(u); }

      /* header bounds: a version-2 envelope must have room for the root key
       * and at least one image byte, and may be 32 bytes longer than version 1 */
      { keyfile_header_t h;
        const size_t short_ct = tag + KEYFILE_ROOT_BYTES;            /* a root and nothing else */
        const size_t max1 = KEYFILE_HEADER_LEN + demo_keys_sk2_image_len(64) + tag;
        uint8_t *t = calloc(1, max1 + KEYFILE_ROOT_BYTES + 1u);
        memcpy(t, b1, KEYFILE_HEADER_LEN);
        t[63] = 0; t[64] = 0; t[65] = 0; t[66] = (uint8_t)short_ct;
        const keyfile_status_t s0 = keyfile_parse_header(t, KEYFILE_HEADER_LEN + short_ct, &h);
        t[66] = (uint8_t)(short_ct + 1u);
        const keyfile_status_t s1 = keyfile_parse_header(t, KEYFILE_HEADER_LEN + short_ct + 1u, &h);
        CHECK(s0 == KEYFILE_ERR_FORMAT && s1 == KEYFILE_OK && h.img_len == 1u && h.root_len == KEYFILE_ROOT_BYTES &&
                  h.version == 0x02u,
              "v2 header: no room for an image beside the root -> FORMAT, and one image byte parses");
        /* the upper bound, per version */
        const size_t ct_hi2 = demo_keys_sk2_image_len(64) + KEYFILE_ROOT_BYTES + tag;
        t[63] = (uint8_t)(ct_hi2 >> 24); t[64] = (uint8_t)(ct_hi2 >> 16); t[65] = (uint8_t)(ct_hi2 >> 8); t[66] = (uint8_t)ct_hi2;
        const keyfile_status_t hi2 = keyfile_parse_header(t, KEYFILE_HEADER_LEN + ct_hi2, &h);
        const size_t hi2_img = h.img_len;
        t[8] = 0x01u;
        const keyfile_status_t hi1 = keyfile_parse_header(t, KEYFILE_HEADER_LEN + ct_hi2, &h);
        t[8] = 0x02u;
        t[63] = (uint8_t)((ct_hi2 + 1u) >> 24); t[64] = (uint8_t)((ct_hi2 + 1u) >> 16);
        t[65] = (uint8_t)((ct_hi2 + 1u) >> 8); t[66] = (uint8_t)(ct_hi2 + 1u);
        const keyfile_status_t over2 = keyfile_parse_header(t, KEYFILE_HEADER_LEN + ct_hi2 + 1u, &h);
        CHECK(hi2 == KEYFILE_OK && hi2_img == demo_keys_sk2_image_len(64) && hi1 == KEYFILE_ERR_FORMAT &&
                  over2 == KEYFILE_ERR_FORMAT,
              "header: the largest version-2 envelope parses, the same length as version 1 or one byte more is FORMAT");
        const long l1 = fsize(ek);
        if (l1 <= 0) { puts("fixture: the version-1 file is missing"); return 2; }
        uint8_t *w = malloc((size_t)l1);
        FILE *f = fopen(ek, "rb"); const size_t rn = f ? fread(w, 1, (size_t)l1, f) : 0; if (f) fclose(f);
        CHECK(rn == (size_t)l1 && keyfile_parse_header(w, rn, &h) == KEYFILE_OK &&
                  h.version == 0x01u && h.root_len == 0u && h.img_len == ilen,
              "v1 header: parses with no root, and the image length is the whole plaintext");
        free(w); free(t); }

      /* argument and parameter refusals write nothing; never clobbers */
      { char rx[256]; path(rx, sizeof(rx), "rootx.ek");
        CHECK(keyfile_seal_root(rx, NULL, ilen, root, PASS, strlen(PASS), OPS, MEM) == KEYFILE_ERR_ARG &&
                  keyfile_seal_root(rx, img, 0u, root, PASS, strlen(PASS), OPS, MEM) == KEYFILE_ERR_ARG &&
                  keyfile_seal_root(rx, img, demo_keys_sk2_image_len(64) + 1u, root, PASS, strlen(PASS), OPS, MEM) ==
                      KEYFILE_ERR_ARG &&
                  keyfile_seal_root(rx, img, ilen, root, NULL, 0u, OPS, MEM) == KEYFILE_ERR_ARG && fsize(rx) == -1,
              "v2: seal_root refuses a missing image, an out-of-range length or a missing passphrase (ARG), writes nothing");
        CHECK(keyfile_seal_root(rx, img, ilen, root, PASS, strlen(PASS), KEYFILE_OPSLIMIT_MAX + 1u, MEM) ==
                  KEYFILE_ERR_PARAMS && fsize(rx) == -1,
              "v2: seal_root opslimit over the ceiling -> PARAMS, writes nothing");
        CHECK(keyfile_seal_root(r1, img, ilen, root, PASS, strlen(PASS), OPS, MEM) == KEYFILE_ERR_EXISTS &&
                  fsize(r1) == (long)want2,
              "v2: seal_root over an existing file -> EXISTS, not overwritten"); }

      /* a wrong expected id on a version-2 file: IMAGE, and no root handed out */
      { const uint8_t bob[] = {'b','o','b'};
        memset(got, 0xAA, sizeof(got));
        CHECK(keyfile_open(r1, bob, 3, PASS, strlen(PASS), &a, got) == KEYFILE_ERR_ID_MISMATCH && a.secret_key == NULL &&
                  sodium_is_zero(got, sizeof(got)),
              "v2: a wrong expected id -> ID_MISMATCH, no key, the root out-param zeroed (F443)"); }
      sodium_memzero(root, sizeof(root)); sodium_memzero(got, sizeof(got)); sodium_memzero(got2, sizeof(got2));
      sodium_memzero(v1kek, sizeof(v1kek));
      free(b1); }

    /* ---- V4-13a: MLDSAPK1 in memory ---------------------------------------- */
    { mldsa_keypair_t pk_kp;
      const uint8_t bob[] = {'b','o','b'};
      const uint8_t bobby[] = {'b','o','b','b','y'};
      if (mldsa_keypair_generate(&pk_kp) != 0) { puts("fixture failed"); return 2; }
      const size_t pl = demo_keys_public_image_len(3);
      uint8_t pi[16 + 64 + MLDSA_PUBLIC_KEY_BYTES];
      uint8_t got[MLDSA_PUBLIC_KEY_BYTES];
      CHECK(pl == 8u + 1u + 3u + MLDSA_PUBLIC_KEY_BYTES && demo_keys_public_image_len(0) == 0u &&
                demo_keys_public_image_len(65) == 0u,
            "pub: image length is magic + id_len + id + key, 0 outside 1..64");
      CHECK(demo_keys_build_public_image(pi, pl - 1u, bob, 3, pk_kp.public_key) == DEMO_KEYS_ERR_ARG,
            "pub: build into a buffer one byte short -> ARG");
      { const uint8_t dotted[] = {'.','x'};
        CHECK(demo_keys_build_public_image(pi, sizeof(pi), dotted, 2, pk_kp.public_key) == DEMO_KEYS_ERR_ARG,
              "pub: build refuses an id that is not filename-safe, as write_public does"); }
      CHECK(demo_keys_build_public_image(pi, sizeof(pi), bob, 3, pk_kp.public_key) == DEMO_KEYS_OK &&
                demo_keys_parse_public(pi, pl, bob, 3, got) == DEMO_KEYS_OK &&
                memcmp(got, pk_kp.public_key, MLDSA_PUBLIC_KEY_BYTES) == 0,
            "pub: build then parse returns the same public key");
      memset(got, 0xA5, sizeof(got));
      CHECK(demo_keys_parse_public(pi, pl, bobby, 5, got) == DEMO_KEYS_ERR_ID_MISMATCH &&
                sodium_is_zero(got, sizeof(got)),
            "pub: 'bob' does not match an expected 'bobby' (length compared), key zeroed");
      CHECK(demo_keys_parse_public(pi, pl, (const uint8_t *)"bot", 3, got) == DEMO_KEYS_ERR_ID_MISMATCH,
            "pub: a same-length different id -> ID_MISMATCH");
      pi[pl] = 0;
      CHECK(demo_keys_parse_public(pi, pl + 1u, bob, 3, got) == DEMO_KEYS_ERR_FORMAT,
            "pub: one trailing byte -> FORMAT, never ignored");
      CHECK(demo_keys_parse_public(pi, pl - 1u, bob, 3, got) == DEMO_KEYS_ERR_FORMAT,
            "pub: one byte short -> FORMAT");
      pi[0] ^= 0x01u;
      CHECK(demo_keys_parse_public(pi, pl, bob, 3, got) == DEMO_KEYS_ERR_FORMAT, "pub: wrong magic -> FORMAT");
      pi[0] ^= 0x01u;
      /* parity with the file loader on the same bytes */
      { char pp[256]; path(pp, sizeof(pp), "bob.pub");
        uint8_t fk[MLDSA_PUBLIC_KEY_BYTES];
        CHECK(demo_keys_write_public(pp, bob, 3, pk_kp.public_key) == DEMO_KEYS_OK &&
                  fsize(pp) == (long)pl && demo_keys_load_public(pp, bob, 3, fk) == DEMO_KEYS_OK &&
                  memcmp(fk, pk_kp.public_key, MLDSA_PUBLIC_KEY_BYTES) == 0 &&
                  demo_keys_load_public(pp, bobby, 5, fk) == DEMO_KEYS_ERR_ID_MISMATCH,
              "pub parity: write_public's file loads to the same key, and refuses 'bobby'");
        uint8_t fb[16 + 64 + MLDSA_PUBLIC_KEY_BYTES]; FILE *f = fopen(pp, "rb");
        size_t rn = f ? fread(fb, 1, sizeof(fb), f) : 0; if (f) fclose(f);
        CHECK(rn == pl && memcmp(fb, pi, pl) == 0, "pub parity: write_public writes exactly the built image"); }
      mldsa_keypair_free(&pk_kp); }

    /* V4-384 (PB-04/PB-05): keyfile_fsync_parent_dir rejects NULL and overlong paths. */
    { errno = 0;
      CHECK(keyfile_fsync_parent_dir(NULL) == -1 && errno == EINVAL,
            "v384 keyfile: keyfile_fsync_parent_dir(NULL) fails with EINVAL");
      char huge[PATH_MAX + 80];
      memset(huge, 'a', sizeof huge - 1u);
      huge[sizeof huge - 1u] = '\0';
      errno = 0;
      CHECK(keyfile_fsync_parent_dir(huge) == -1 && errno == ENAMETOOLONG,
            "v384 keyfile: keyfile_fsync_parent_dir rejects paths exceeding PATH_MAX + 64"); }

    /* V4-397 (F585): directory-sync failure handling in publish_how and keyfile_promote. */
    { char ds_new[256], ds_over[256], ds_src[256], ds_dst[256], ds_ok[256];
      path(ds_new, sizeof(ds_new), "ds_new.ek");
      path(ds_over, sizeof(ds_over), "ds_over.ek");
      path(ds_src, sizeof(ds_src), "ds_src.ek");
      path(ds_dst, sizeof(ds_dst), "ds_dst.ek");
      path(ds_ok, sizeof(ds_ok), "ds_ok.ek");
      (void)unlink(ds_new); (void)unlink(ds_over); (void)unlink(ds_src); (void)unlink(ds_dst); (void)unlink(ds_ok);

      keyfile_fault_arm_dirsync(EIO);
      CHECK(keyfile_seal(ds_new, img, ilen, PASS, strlen(PASS), OPS, MEM) == KEYFILE_ERR_IO &&
            access(ds_new, F_OK) != 0,
            "v397 dirsync: publish (!over) fails IO and unlinks newly linked file on EIO (F585)");

      keyfile_fault_arm_dirsync(ENOTSUP);
      CHECK(keyfile_seal(ds_ok, img, ilen, PASS, strlen(PASS), OPS, MEM) == KEYFILE_OK &&
            access(ds_ok, F_OK) == 0,
            "v397 dirsync: publish (!over) succeeds and keeps file on ENOTSUP (F585)");

      /* Prepare target files and sealed bytes for over==1 replace and promote. */
      uint8_t sealed[KEYFILE_HEADER_LEN + 8192];
      uint8_t readback[KEYFILE_HEADER_LEN + 8192];
      const size_t slen = keyfile_sealed_len(ilen);
      const int sealed_ok = (slen <= sizeof(sealed) &&
          keyfile_seal_buf(sealed, sizeof(sealed), img, ilen, PASS, strlen(PASS), OPS, MEM) == KEYFILE_OK &&
          keyfile_write_sealed(ds_over, sealed, slen) == KEYFILE_OK &&
          keyfile_write_sealed(ds_src, sealed, slen) == KEYFILE_OK &&
          keyfile_write_sealed(ds_dst, sealed, slen) == KEYFILE_OK);
      keyfile_fault_arm_dirsync(EIO);
      int over_match = 0;
      const keyfile_status_t over_st = keyfile_replace_sealed(ds_over, sealed, slen);
      { FILE *rf = fopen(ds_over, "rb");
        if (rf != NULL) {
            const size_t rn = fread(readback, 1u, sizeof(readback), rf);
            over_match = (rn == slen && memcmp(readback, sealed, slen) == 0);
            (void)fclose(rf);
        } }
      CHECK(sealed_ok && over_st == KEYFILE_ERR_IO && over_match,
            "v397 dirsync: keyfile_replace_sealed (over=1) fails IO and preserves target on EIO (F585)");

      keyfile_fault_arm_dirsync(EIO);
      int dst_match = 0;
      const keyfile_status_t prom_st = keyfile_promote(ds_src, ds_dst);
      { FILE *rf = fopen(ds_dst, "rb");
        if (rf != NULL) {
            const size_t rn = fread(readback, 1u, sizeof(readback), rf);
            dst_match = (rn == slen && memcmp(readback, sealed, slen) == 0);
            (void)fclose(rf);
        } }
      CHECK(sealed_ok && prom_st == KEYFILE_ERR_IO && dst_match,
            "v397 dirsync: keyfile_promote fails IO and preserves target on EIO (F585)");
      keyfile_fault_arm_dirsync(0); }

    secure_mem_free(img, ilen);
    { char cmd[300]; snprintf(cmd, sizeof(cmd), "rm -rf %s", g_dir);
      /* see the note in test_authd_conn.c: (void) does not silence gcc here */
      if (system(cmd) != 0) { /* best-effort cleanup */ } }
    printf(g_fail ? "\nFAILED\n" : "\nAll checks passed\n");
    return g_fail;
}
