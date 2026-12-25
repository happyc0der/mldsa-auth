/*
 * V4-13c: the passphrase policy (apps/authd/passphrase.c).
 *
 * One named check per rule, with the passphrase chosen so that ONLY that rule
 * can decide it: a length case is otherwise strong, a common case is long
 * enough, a predictable case is in no list. The estimator's numbers are
 * asserted where the rule depends on them, so a change to a constant shows up
 * as a named failure rather than as a policy that quietly moved.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "passphrase.h"

static int g_fail = 0;
#define CHECK(cond, msg) do { if (cond) { printf("PASS: %s\n", msg); } \
    else { printf("FAIL: %s\n", msg); g_fail = 1; } } while (0)

static pp_verdict_t v(const char *s, pp_report_t *r) { return pp_check((const uint8_t *)s, strlen(s), r); }

/* The whole of a small text file, NUL-terminated, or NULL. */
static char *slurp(const char *path)
{
    FILE *f = fopen(path, "rb");
    if (f == NULL) { return NULL; }
    static char buf[65536];
    const size_t n = fread(buf, 1u, sizeof buf - 1u, f);
    fclose(f);
    buf[n] = '\0';
    return buf;
}

static int explains(pp_verdict_t vd, uint32_t cps, uint32_t bits, uint32_t rs, const char *want)
{
    const pp_report_t rep = { cps, bits, rs };
    char out[200];
    const size_t n = pp_explain(vd, &rep, out, sizeof out);
    if (strcmp(out, want) != 0 || n != strlen(want)) {
        printf("  pp_explain gave \"%s\", wanted \"%s\"\n", out, want);
        return 0;
    }
    return 1;
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    pp_report_t r;

    /* ---- the pinned list ---- */
    { int sorted = 1, lower = 1;
      for (size_t i = 0; i < pp_common_count; i++) {
          if (i > 0 && strcmp(pp_common[i - 1], pp_common[i]) >= 0) { sorted = 0; }
          for (const char *c = pp_common[i]; *c; c++) { if (*c >= 'A' && *c <= 'Z') { lower = 0; } }
      }
      CHECK(pp_common_count == 9913u && sorted && lower,
            "list: 9913 entries, strictly sorted bytewise and lower-case, as generated"); }

    /* ---- accepted ---- */
    CHECK(v("correct horse battery staple", &r) == PP_OK && r.code_points == 28u && r.est_bits >= PP_MIN_BITS,
          "ok: a four-word passphrase");
    CHECK(v("Tr0ub4dor&3xy", &r) == PP_OK, "ok: 13 characters from all four ASCII classes");
    CHECK(v("qmxvhbtrnzlw", &r) == PP_PREDICTABLE && r.est_bits == 56u && (r.reasons & PP_R_ONE_CLASS) != 0u,
          "predictable: twelve random lower-case letters estimate 56 bits, under V4-85's 60 (F150)");
    CHECK(v("qmxvhbtrnzlwk", &r) == PP_OK && (r.reasons & PP_R_ONE_CLASS) != 0u,
          "ok: thirteen of them clear 60 bits");

    /* ---- length, in code points ---- */
    CHECK(v("Tr0ub4dor&3", &r) == PP_TOO_SHORT && r.code_points == 11u,
          "too-short: 11 characters, however varied");
    CHECK(v("\xc3\x85\xc3\x84\xc3\x96\xc3\xa5\xc3\xa4\xc3\xb6\xc3\x86\xc3\x98\xc3\xa6\xc3\xb8\xc3\x9f", &r) ==
              PP_TOO_SHORT && r.code_points == 11u,
          "too-short: 11 non-ASCII characters are 22 bytes -- characters are counted, not bytes");
    CHECK(v("\xc3\x85\xc3\x84\xc3\x96\xc3\xa5\xc3\xa4\xc3\xb6\xc3\x86\xc3\x98\xc3\xa6\xc3\xb8\xc3\x9f\xc3\x89", &r) ==
              PP_OK && r.code_points == 12u,
          "ok: 12 non-ASCII characters");
    { static char big[PP_MAX_BYTES + 2u];
      memset(big, 'k', sizeof big - 1u);
      CHECK(pp_check((const uint8_t *)big, PP_MAX_BYTES + 1u, &r) == PP_TOO_LONG,
            "too-long: one byte over PP_MAX_BYTES"); }
    CHECK(pp_check(NULL, 0, &r) == PP_TOO_SHORT && pp_check(NULL, 5, &r) == PP_NOT_UTF8,
          "edges: an empty passphrase is too short; NULL with a length is refused, not read");

    /* ---- UTF-8, strictly ---- */
    { static const struct { const char *s; size_t n; const char *what; } bad[] = {
          { "abcdefghijk\xc0\x80", 13, "overlong NUL" },
          { "abcdefghijk\xed\xa0\x80", 14, "a surrogate" },
          { "abcdefghijk\xf4\x90\x80\x80", 15, "above U+10FFFF" },
          { "abcdefghijkl\xe2\x82", 14, "a truncated sequence" },
          { "abcdefghijkl\x80", 13, "a stray continuation byte" },
      };
      int all = 1;
      for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
          if (pp_check((const uint8_t *)bad[i].s, bad[i].n, &r) != PP_NOT_UTF8) { printf("  (%s accepted)\n", bad[i].what); all = 0; }
      }
      CHECK(all, "not-utf8: overlong, surrogate, above U+10FFFF, truncated, stray continuation"); }

    /* ---- the common list ---- */
    CHECK(v("qwertyqwerty", &r) == PP_COMMON, "common: a 12-character entry of the list itself");
    CHECK(v("password1234", &r) == PP_COMMON, "common: a listed word with digits appended");
    CHECK(v("!!Password1234!!", &r) == PP_COMMON, "common: case and surrounding symbols do not hide it");
    CHECK(v("1234monkey5678", &r) == PP_COMMON, "common: digits on both sides do not hide it");
    CHECK(v("monkey9ab1234", &r) != PP_COMMON, "common: a listed word INSIDE other text is not a match");
    /* V4-85, F150 (a strict policy, the owner's choice): substitutions are
     * undone, and words from the list count as words. */
    CHECK(v("P@ssw0rd2024!", &r) == PP_COMMON, "common: p@ssw0rd is password, with a year after it");
    CHECK(v("m0nk3y1234567", &r) == PP_COMMON, "common: m0nk3y is monkey");
    CHECK(v("letmeinplease", &r) == PP_PREDICTABLE && (r.reasons & PP_R_WORDS) != 0u && r.est_bits < 30u,
          "predictable: two listed words run together count as two words, not thirteen letters");
    CHECK(v("iloveyouforever", &r) == PP_PREDICTABLE && (r.reasons & PP_R_WORDS) != 0u,
          "predictable: iloveyou + forever");
    CHECK(v("sunshine monkey dragon", &r) == PP_PREDICTABLE && (r.reasons & PP_R_WORDS) != 0u,
          "predictable: three listed words with spaces, about 41 bits");
    CHECK(v("summer2024summer", &r) == PP_PREDICTABLE, "predictable: a word, a year, the word again");
    CHECK(v("correcthorsebattery", &r) == PP_PREDICTABLE, "predictable: three words run together, under 60 bits");
    CHECK(v("tidal-harbor-quilted-lantern", &r) == PP_OK && r.est_bits >= PP_MIN_BITS,
          "ok: four uncommon words with separators");
    /* V4-254, F368: entries of the list that hold a digit of their own. The
     * core was cut at the first trailing digit, so the entry's digits went
     * with the suffix, and the word estimate undid "substitutions" in a word
     * that has none: each of these passed, at 62 to 74 bits. */
    CHECK(v("blink182!?&+", &r) == PP_COMMON, "common: an entry that ends in digits, with symbols after it (blink182!?&+) (F368)");
    CHECK(v("++agent007!?", &r) == PP_COMMON, "common: the same with symbols on both sides (++agent007!?) (F368)");
    CHECK(v("blink182trustno1", &r) == PP_PREDICTABLE && (r.reasons & PP_R_WORDS) != 0u && r.est_bits < 30u,
          "predictable: two entries that hold digits, run together, are two words (blink182trustno1) (F368)");
    CHECK(v("BLINK182TrustNo1", &r) == PP_PREDICTABLE && (r.reasons & PP_R_WORDS) != 0u && r.est_bits < 30u,
          "predictable: and in any case of letters (BLINK182TrustNo1) (F368)");
    CHECK(v("agent007-2024-xy", &r) == PP_PREDICTABLE && (r.reasons & PP_R_WORDS) != 0u,
          "predictable: an entry that holds digits counts as one word inside other text (agent007-2024-xy) (F368)");
    CHECK(v("password2024!", &r) == PP_COMMON && v("tr0ub4dor&3-Xq9v", &r) == PP_OK,
          "common: a word with a year and a symbol is still found, and digits in an unlisted passphrase cost nothing (the controls)");

    /* ---- predictable ---- */
    /* V4-380 (F901): a run is a run in any alphabet. The rule read the three
     * ASCII classes only, so an alphabet outside ASCII in its own order was
     * twelve unrelated characters out of a hundred, ~79 bits. What the policy
     * still cannot see outside ASCII -- a word, a keyboard row -- is F901's
     * open part, and the last check here is its measure. */
    CHECK(v("\xd0\xb0\xd0\xb1\xd0\xb2\xd0\xb3\xd0\xb4\xd0\xb5\xd0\xb6\xd0\xb7\xd0\xb8\xd0\xb9\xd0\xba\xd0\xbb", &r) ==
              PP_PREDICTABLE && r.code_points == 12u && (r.reasons & PP_R_SEQUENCE) != 0u && r.est_bits < 30u,
          "predictable: the first twelve letters of the Cyrillic alphabet, in order, are a run (F901)");
    CHECK(v("\xcf\x89\xcf\x88\xcf\x87\xcf\x86\xcf\x85\xcf\x84\xcf\x83\xcf\x82\xcf\x81\xcf\x80\xce\xbf\xce\xbe", &r) ==
              PP_PREDICTABLE && (r.reasons & PP_R_SEQUENCE) != 0u && r.est_bits < 30u,
          "predictable: the Greek alphabet backwards from omega is a run as well (F901)");
    CHECK(v("\xd1\x89\xd1\x84\xd0\xb6\xd1\x8f\xd1\x8b\xd0\xb1\xd1\x86\xd0\xba\xd1\x8d\xd0\xbc\xd1\x8e\xd0\xb3", &r) ==
              PP_OK && r.code_points == 12u && (r.reasons & PP_R_SEQUENCE) == 0u,
          "ok: twelve Cyrillic letters in no order are not a run (the control for the two above)");
    CHECK(v("\xd0\xb9\xd1\x86\xd1\x83\xd0\xba\xd0\xb5\xd0\xbd\xd0\xb3\xd1\x88\xd1\x89\xd0\xb7\xd1\x85\xd1\x8a", &r) ==
              PP_PREDICTABLE && (r.reasons & PP_R_KEYBOARD) != 0u,
          "predictable: the top row of a Russian keyboard is a keyboard walk (F901)");
    CHECK(v("\xd0\x99\xd1\x86\xd0\xa3\xd0\xba\xd0\x95\xd0\xbd\xd0\x93\xd1\x88\xd0\xa9\xd0\xb7\xd0\xa5\xd1\x8a", &r) ==
              PP_PREDICTABLE && (r.reasons & PP_R_KEYBOARD) != 0u,
          "predictable: mixed-case Russian top row is a keyboard walk (F901)");
    CHECK(v("\xd0\x99\xd0\xa6\xd0\xa3\xd0\x9a\xd0\x95\xd0\x9d\xd0\x93\xd0\xa8\xd0\xa9\xd0\x97\xd0\xa5\xd0\xaa", &r) ==
              PP_PREDICTABLE && (r.reasons & PP_R_KEYBOARD) != 0u,
          "predictable: uppercase Russian top row is a keyboard walk (F901)");
    CHECK(v("azertyuiopqs", &r) == PP_PREDICTABLE && (r.reasons & PP_R_KEYBOARD) != 0u,
          "predictable: French AZERTY top row is a keyboard walk (F901)");
    CHECK(v("qwertzuiop\xc3\xbc\xc3\xb6", &r) == PP_PREDICTABLE && (r.reasons & PP_R_KEYBOARD) != 0u,
          "predictable: German QWERTZ top row is a keyboard walk (F901)");
    CHECK(v("op\xc3\xbcl\xc3\xb6\xc3\xa4yxcvbn", &r) == PP_PREDICTABLE && (r.reasons & PP_R_KEYBOARD) != 0u,
          "predictable: German QWERTZ umlaut and bottom row walk is caught (F901)");
    CHECK(v("OP\xc3\x9cL\xc3\x96\xc3\x84YXCVBN", &r) == PP_PREDICTABLE && (r.reasons & PP_R_KEYBOARD) != 0u,
          "predictable: German QWERTZ uppercase umlauts are folded for keyboard walks (F901)");
    CHECK(v("zzzzzzzzzzzz", &r) == PP_PREDICTABLE && (r.reasons & PP_R_REPEATS) != 0u && r.est_bits < PP_MIN_BITS,
          "predictable: one character repeated (also one repeated unit -- either rule refuses it)");
    /* Only the repeat discount can decide this one: four runs, no single
     * repeated unit, no sequence, no keyboard walk. 4 x (4.7 + 3 x 1) = 30.8
     * bits with the discount; 16 x 4.7 = 75 without it. (v55 PP7 survived the
     * case above, which a second rule also refuses.) */
    CHECK(v("ggggmmmmssssxxxx", &r) == PP_PREDICTABLE && (r.reasons & PP_R_REPEATS) != 0u &&
              (r.reasons & PP_R_REPEATED_UNIT) == 0u && r.est_bits == 30u,
          "predictable: runs of a repeated character count almost nothing (30 bits, not 75)");
    CHECK(v("mnopqrstuvwx", &r) == PP_PREDICTABLE && (r.reasons & PP_R_SEQUENCE) != 0u,
          "predictable: an alphabetic run");
    CHECK(v("98765432109876543", &r) == PP_PREDICTABLE && (r.reasons & PP_R_SEQUENCE) != 0u,
          "predictable: a descending digit run");
    CHECK(v("yuiopasdfghj", &r) == PP_PREDICTABLE && (r.reasons & PP_R_KEYBOARD) != 0u,
          "predictable: a walk along the keyboard rows");
    CHECK(v("kx7kx7kx7kx7", &r) == PP_PREDICTABLE && (r.reasons & PP_R_REPEATED_UNIT) != 0u && r.est_bits == 17u,
          "predictable: one 3-character unit repeated counts as the unit plus 2 bits (17)");
    CHECK(v("839201748392", &r) == PP_PREDICTABLE && (r.reasons & PP_R_ONE_CLASS) != 0u && r.est_bits == 39u,
          "predictable: 12 random digits are 39 bits, under the 60-bit floor");

    CHECK(strcmp(pp_verdict_name(PP_COMMON), "common") == 0 && strcmp(pp_verdict_name(PP_PREDICTABLE), "predictable") == 0 &&
          strcmp(pp_verdict_name(PP_CONTROL), "control-character") == 0,
          "names: verdicts have the names a page shows");

    /* V4-384 (F903): control characters (0x00..0x1F, 0x7F) are refused. */
    CHECK(pp_check((const uint8_t *)"\x01\x03\x05\x07\x09\x0b\x0d\x0f\x11\x13\x15\x17", 12u, &r) == PP_CONTROL &&
          pp_check((const uint8_t *)"abcdefghijk\n", 12u, &r) == PP_CONTROL &&
          pp_check((const uint8_t *)"password\x00xyz", 12u, &r) == PP_CONTROL &&
          pp_check((const uint8_t *)"abcdefghijk\x7f", 12u, &r) == PP_CONTROL &&
          explains(PP_CONTROL, 12u, 0u, 0u, "contains a control character"),
          "v384 control: control bytes (0x00..0x1F, 0x7F) are refused with PP_CONTROL (F903)");

    /* ---- pp_explain (V4-13d): the enrollment page's words, for the CLI ---- */
    CHECK(explains(PP_OK, 16u, 74u, 0u, "acceptable (~74 bits estimated)") &&
          explains(PP_NOT_UTF8, 0u, 0u, 0u, "not valid text") &&
          explains(PP_TOO_LONG, 0u, 0u, 0u, "too long") &&
          explains(PP_TOO_SHORT, 9u, 0u, 0u, "too short (9 of 12 characters)") &&
          explains(PP_COMMON, 12u, 0u, 0u, "a common password"),
          "explain: each verdict in the page's words");
    CHECK(explains(PP_PREDICTABLE, 16u, 30u, PP_R_REPEATS | PP_R_ONE_CLASS,
                   "too predictable (~30 bits: repeated characters, only one kind of character)") &&
          explains(PP_PREDICTABLE, 12u, 17u,
                   PP_R_REPEATS | PP_R_SEQUENCE | PP_R_KEYBOARD | PP_R_REPEATED_UNIT | PP_R_ONE_CLASS,
                   "too predictable (~17 bits: repeated characters, a run like abc or 321, a keyboard walk, "
                   "one piece repeated, only one kind of character)") &&
          explains(PP_PREDICTABLE, 12u, 44u, 0u, "too predictable (~44 bits)"),
          "explain: predictable lists every reason, in the page's order, and none when there are none");
    { char tiny[8];
      memset(tiny, 'x', sizeof tiny);
      const pp_report_t z = { 9u, 0u, 0u };
      CHECK(pp_explain(PP_TOO_SHORT, &z, tiny, sizeof tiny) == 0u && tiny[0] == '\0',
            "explain: a buffer too small gives 0 and an empty string, never a cut sentence"); }
    { char out[200];
      pp_report_t rr;
      const pp_verdict_t vd = v("ggggmmmmssssxxxx", &rr);
      (void)pp_explain(vd, &rr, out, sizeof out);
      CHECK(strstr(out, "gggg") == NULL && strncmp(out, "too predictable (~30 bits: repeated characters", 46) == 0,
            "explain: a real refusal names its reasons and contains no passphrase byte"); }

    /* The SAME words as the browser: every phrase above must appear in
     * web/pages/enroll.mjs, so the two cannot drift apart unseen. */
    if (argc > 1) {
        const char *js = slurp(argv[1]);
        static const char *const phrases[] = {
            "repeated characters", "a run like abc or 321", "a keyboard walk", "one piece repeated",
            "only one kind of character", "not valid text", "too long", "a common password",
            "of 12 characters)", "too predictable (~", "acceptable (~", " bits estimated)",
            "contains a control character",
        };
        int all = js != NULL;
        for (size_t i = 0; all && i < sizeof phrases / sizeof phrases[0]; i++) {
            if (strstr(js, phrases[i]) == NULL) { printf("  missing from %s: %s\n", argv[1], phrases[i]); all = 0; }
        }
        CHECK(all, "explain: every phrase is the enrollment page's own (web/pages/enroll.mjs)");
    } else {
        printf("FAIL: explain: no path to web/pages/enroll.mjs was given\n");
        g_fail = 1;
    }

    printf(g_fail ? "\nFAILED\n" : "\nAll checks passed\n");
    return g_fail;
}
