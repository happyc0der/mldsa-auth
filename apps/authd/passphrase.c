#include "passphrase.h"

#include <stdio.h>
#include <string.h>

#include <sodium.h>

/* Character classes, one bit each; the pool of a passphrase is the sum of the
 * sizes of the classes it uses. */
#define C_LOWER  0x01u
#define C_UPPER  0x02u
#define C_DIGIT  0x04u
#define C_SYMBOL 0x08u   /* printable ASCII that is not a letter or digit, space included */
#define C_OTHER  0x10u   /* anything outside ASCII */

/* floor(1000 * log2(pool)) for every combination of the classes above, sizes
 * 26, 26, 10, 33, 100 -- precomputed rather than calling log2(), so the
 * policy needs no libm on any platform (a missing -lm was a V3 Linux defect)
 * and computes the same integer everywhere, wasm included. */
static const uint32_t POOL_MILLIBITS[32] = {
    0, 4700, 4700, 5700, 3321, 5169, 5169, 5954, 5044, 5882, 5882, 6409, 5426, 6108, 6108, 6569,
    6643, 6977, 6977, 7247, 6781, 7087, 7087, 7339, 7055, 7312, 7312, 7531, 7159, 7400, 7400, 7607,
};

/* A character that continues a run, a repeat or a keyboard walk adds almost
 * nothing an attacker's model would not predict. */
#define PREDICTED_MILLIBITS 1000u
/* A string that is one unit repeated costs the unit plus a little for the
 * count. */
#define REPEAT_COUNT_MILLIBITS 2000u

/* V4-85 (F150): a word from the common list is one choice among
 * pp_common_count, floor(1000 * log2(9913)) millibits, whatever its length;
 * a separator between words costs one bit. Words are 3..PP_WORD_MAX long. */
#define WORD_MILLIBITS 13275u
#define SEP_MILLIBITS  1000u
#define PP_WORD_MAX    16u

static const char *const KEYBOARD_ROWS[] = {
    "qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890", "!@#$%^&*()",
};

/* Multi-layout keyboard rows (F901) as NUL-terminated Unicode code points:
 * Russian ЙЦУКЕН, French AZERTY, and German QWERTZ (with umlauts). */
static const uint32_t ROW_JCUKEN_1[] = {
    0x0439u, 0x0446u, 0x0443u, 0x043Au, 0x0435u, 0x043Du,
    0x0433u, 0x0448u, 0x0449u, 0x0437u, 0x0445u, 0x044Au, 0u
};
static const uint32_t ROW_JCUKEN_2[] = {
    0x0444u, 0x044Bu, 0x0432u, 0x0430u, 0x043Fu, 0x0440u,
    0x043Eu, 0x043Bu, 0x0434u, 0x0436u, 0x044Du, 0u
};
static const uint32_t ROW_JCUKEN_3[] = {
    0x044Fu, 0x0447u, 0x0441u, 0x043Cu, 0x0438u, 0x0442u,
    0x044Cu, 0x0431u, 0x044Eu, 0u
};
static const uint32_t *const KEYBOARD_ROWS_CYRILLIC[] = {
    ROW_JCUKEN_1, ROW_JCUKEN_2, ROW_JCUKEN_3,
};

static const uint32_t ROW_AZERTY_1[] = {
    'a', 'z', 'e', 'r', 't', 'y', 'u', 'i', 'o', 'p', 0u
};
static const uint32_t ROW_AZERTY_2[] = {
    'q', 's', 'd', 'f', 'g', 'h', 'j', 'k', 'l', 'm', 0u
};
static const uint32_t ROW_AZERTY_3[] = {
    'w', 'x', 'c', 'v', 'b', 'n', 0u
};
static const uint32_t ROW_QWERTZ_1[] = {
    'q', 'w', 'e', 'r', 't', 'z', 'u', 'i', 'o', 'p', 0x00FCu, 0u
};
static const uint32_t ROW_QWERTZ_2[] = {
    'a', 's', 'd', 'f', 'g', 'h', 'j', 'k', 'l', 0x00F6u, 0x00E4u, 0u
};
static const uint32_t ROW_QWERTZ_3[] = {
    'y', 'x', 'c', 'v', 'b', 'n', 'm', 0u
};
static const uint32_t *const KEYBOARD_ROWS_ALT_LATIN[] = {
    ROW_AZERTY_1, ROW_AZERTY_2, ROW_AZERTY_3,
    ROW_QWERTZ_1, ROW_QWERTZ_2, ROW_QWERTZ_3,
};

size_t pp_explain(pp_verdict_t v, const pp_report_t *report, char *out, size_t cap)
{
    if (out == NULL || cap == 0u) {
        return 0u;
    }
    static const struct { uint32_t bit; const char *text; } why[] = {
        { PP_R_REPEATS,       "repeated characters" },
        { PP_R_SEQUENCE,      "a run like abc or 321" },
        { PP_R_KEYBOARD,      "a keyboard walk" },
        { PP_R_REPEATED_UNIT, "one piece repeated" },
        { PP_R_ONE_CLASS,     "only one kind of character" },
        { PP_R_WORDS,         "common words" },
    };
    const uint32_t cps = (report != NULL) ? report->code_points : 0u;
    const uint32_t bits = (report != NULL) ? report->est_bits : 0u;
    const uint32_t rs = (report != NULL) ? report->reasons : 0u;
    int n = -1;
    switch (v) {
    case PP_OK:        n = snprintf(out, cap, "acceptable (~%u bits estimated)", (unsigned)bits); break;
    case PP_NOT_UTF8:  n = snprintf(out, cap, "not valid text"); break;
    case PP_TOO_LONG:  n = snprintf(out, cap, "too long"); break;
    case PP_TOO_SHORT: n = snprintf(out, cap, "too short (%u of %u characters)",
                                    (unsigned)cps, (unsigned)PP_MIN_CODE_POINTS); break;
    case PP_COMMON:    n = snprintf(out, cap, "a common password"); break;
    case PP_CONTROL:   n = snprintf(out, cap, "contains a control character"); break;
    case PP_PREDICTABLE: {
        n = snprintf(out, cap, "too predictable (~%u bits", (unsigned)bits);
        const char *sep = ": ";
        for (size_t i = 0; i < sizeof why / sizeof why[0] && n >= 0 && (size_t)n < cap; i++) {
            if ((rs & why[i].bit) != 0u) {
                const int k = snprintf(out + n, cap - (size_t)n, "%s%s", sep, why[i].text);
                n = (k < 0) ? -1 : n + k;
                sep = ", ";
            }
        }
        if (n >= 0 && (size_t)n < cap) {
            const int k = snprintf(out + n, cap - (size_t)n, ")");
            n = (k < 0) ? -1 : n + k;
        }
        break;
    }
    }
    if (n < 0 || (size_t)n >= cap) {
        out[0] = '\0';
        return 0u;
    }
    return (size_t)n;
}

const char *pp_verdict_name(pp_verdict_t v)
{
    switch (v) {
    case PP_OK:          return "ok";
    case PP_NOT_UTF8:    return "not-utf8";
    case PP_TOO_LONG:    return "too-long";
    case PP_TOO_SHORT:   return "too-short";
    case PP_COMMON:      return "common";
    case PP_PREDICTABLE: return "predictable";
    case PP_CONTROL:     return "control-character";
    }
    return "unknown";
}

/* Strict UTF-8: no overlong forms, no surrogates, nothing above U+10FFFF.
 * Returns the number of code points, or -1. */
static long utf8_decode(const uint8_t *s, size_t len, uint32_t *cp, size_t cap)
{
    size_t i = 0, n = 0;
    while (i < len) {
        const uint8_t b = s[i];
        uint32_t c;
        size_t need;
        if (b < 0x80u)      { c = b;          need = 0; }
        else if (b >= 0xC2u && b <= 0xDFu) { c = b & 0x1Fu; need = 1; }
        else if (b >= 0xE0u && b <= 0xEFu) { c = b & 0x0Fu; need = 2; }
        else if (b >= 0xF0u && b <= 0xF4u) { c = b & 0x07u; need = 3; }
        else { return -1; }
        if (need > len - i - 1u) { return -1; }
        for (size_t k = 1; k <= need; k++) {
            if ((s[i + k] & 0xC0u) != 0x80u) { return -1; }
            c = (c << 6) | (s[i + k] & 0x3Fu);
        }
        if ((need == 2 && (c < 0x800u || (c >= 0xD800u && c <= 0xDFFFu))) ||
            (need == 3 && (c < 0x10000u || c > 0x10FFFFu))) {
            return -1;
        }
        if (n == cap) { return -1; }
        cp[n++] = c;
        i += need + 1u;
    }
    return (long)n;
}

static uint32_t class_of(uint32_t c)
{
    if (c >= 'a' && c <= 'z') { return C_LOWER; }
    if (c >= 'A' && c <= 'Z') { return C_UPPER; }
    if (c >= '0' && c <= '9') { return C_DIGIT; }
    if (c >= 0x20u && c <= 0x7Eu) { return C_SYMBOL; }
    return C_OTHER;
}

static uint32_t fold(uint32_t c) { return (c >= 'A' && c <= 'Z') ? c + 32u : c; }

static int is_common(const char *w)
{
    size_t lo = 0, hi = pp_common_count;
    while (lo < hi) {
        const size_t mid = lo + (hi - lo) / 2u;
        const int r = strcmp(w, pp_common[mid]);
        if (r == 0) { return 1; }
        if (r < 0) { hi = mid; } else { lo = mid + 1u; }
    }
    return 0;
}

/* Undoes the common letter substitutions (V4-85, F150), on a folded ASCII
 * character: 0 o, 3 e, 4 a, 5 s, 7 t, @ a, $ s, and 1 as `one` ('i' or 'l',
 * both tried). Anything else is returned as it is. */
static uint32_t unleet(uint32_t c, uint32_t one)
{
    switch (c) {
    case '0': return 'o';
    case '1': return one;
    case '3': return 'e';
    case '4': return 'a';
    case '5': return 's';
    case '7': return 't';
    case '@': return 'a';
    case '$': return 's';
    default:  return c;
    }
}

static int common_match_one(const uint32_t *cp, size_t n);

/* The passphrase as typed, then with the substitutions undone (1 read as i,
 * then as l), each checked the way common_match_one does. */
static int common_match(const uint32_t *cp, size_t n)
{
    if (common_match_one(cp, n)) { return 1; }
    uint32_t t[PP_MAX_BYTES];
    int hit = 0;
    /* The core first -- leading and trailing digits and symbols stripped from
     * the passphrase AS TYPED, so a year after a word stays a year
     * ("P@ssw0rd2024!" -> "p@ssw0rd" -> "password") -- then the whole. */
    size_t a = 0, b = n;
    while (a < b && (class_of(cp[a]) & (C_DIGIT | C_SYMBOL)) != 0u) { a++; }
    while (b > a && (class_of(cp[b - 1u]) & (C_DIGIT | C_SYMBOL)) != 0u) { b--; }
    for (int v = 0; v < 2 && !hit; v++) {
        const uint32_t one = v ? 'l' : 'i';
        const size_t spans[2][2] = { { a, b }, { 0u, n } };
        for (int k = 0; k < 2 && !hit; k++) {
            const size_t s0 = spans[k][0], s1 = spans[k][1];
            if (s1 - s0 < 4u) { continue; }
            int changed = 0;
            for (size_t i = s0; i < s1; i++) {
                t[i - s0] = (cp[i] < 0x80u) ? unleet(fold(cp[i]), one) : cp[i];
                changed |= (t[i - s0] != fold(cp[i]));
            }
            hit = changed && common_match_one(t, s1 - s0);
        }
    }
    sodium_memzero(t, sizeof t);
    return hit;
}

/* The passphrase, and its core with leading and trailing digits and ASCII
 * symbols stripped ("Password1234!" -> "password"), against the list. Only
 * ASCII can match: the list is ASCII. */
static int common_match_one(const uint32_t *cp, size_t n)
{
    char w[PP_MAX_BYTES + 1u];
    size_t a = 0, b = n;
    int ascii = 1;
    for (size_t i = 0; i < n; i++) {
        if (cp[i] < 0x20u || cp[i] > 0x7Eu) { ascii = 0; break; }
        w[i] = (char)fold(cp[i]);
    }
    w[ascii ? n : 0] = '\0';
    int hit = ascii && is_common(w);
    if (ascii && !hit) {
        /* F368: first with the symbols alone stripped. 2,802 of the list's
         * entries hold a digit (blink182, agent007, trustno1), and stripping
         * digits with the symbols took the entry's own digits away with the
         * suffix: "blink182!?&+" was looked up as "blink" and passed. */
        size_t sa = 0, sb = n;
        while (sa < sb && (class_of(cp[sa]) & C_SYMBOL) != 0u) { sa++; }
        while (sb > sa && (class_of(cp[sb - 1u]) & C_SYMBOL) != 0u) { sb--; }
        if (sb - sa >= 4u && !(sa == 0 && sb == n)) {
            const char keep = w[sb];
            w[sb] = '\0';
            hit = is_common(w + sa);
            w[sb] = keep;
        }
    }
    if (ascii && !hit) {
        while (a < b && (class_of(cp[a]) & (C_DIGIT | C_SYMBOL)) != 0u) { a++; }
        while (b > a && (class_of(cp[b - 1u]) & (C_DIGIT | C_SYMBOL)) != 0u) { b--; }
        if (b - a >= 4u && !(a == 0 && b == n)) {
            w[b] = '\0';
            hit = is_common(w + a);
        }
    }
    sodium_memzero(w, sizeof w);   /* a folded copy of the passphrase */
    return hit;
}

/* Case-folding for multi-layout keyboard walk matching (ASCII, Cyrillic, and
 * German umlauts). Leaves common-word lookup folding unchanged. */
static uint32_t fold_walk(uint32_t c)
{
    if (c >= 'A' && c <= 'Z') { return c + 32u; }
    if (c >= 0x0410u && c <= 0x042Fu) { return c + 0x20u; }
    if (c == 0x0401u) { return 0x0451u; }
    if (c == 0x00C4u || c == 0x00D6u || c == 0x00DCu) { return c + 0x20u; }
    return c;
}

static int cp_row_walk(const uint32_t *row, uint32_t a, uint32_t b, uint32_t c)
{
    for (size_t i = 0; row[i] != 0u && row[i + 1u] != 0u && row[i + 2u] != 0u; i++) {
        if (row[i] == a && row[i + 1u] == b && row[i + 2u] == c) {
            return 1;
        }
        if (row[i] == c && row[i + 1u] == b && row[i + 2u] == a) {
            return 1;
        }
    }
    return 0;
}

/* 1 when a, b, c (folded) are consecutive along one keyboard row, in either
 * direction. */
static int keyboard_walk(uint32_t a, uint32_t b, uint32_t c)
{
    a = fold_walk(a); b = fold_walk(b); c = fold_walk(c);
    if (a == 0u || b == 0u || c == 0u) {
        return 0;
    }
    for (size_t r = 0; r < sizeof KEYBOARD_ROWS / sizeof KEYBOARD_ROWS[0]; r++) {
        const char *row = KEYBOARD_ROWS[r];
        const char *pa = (a < 0x80u) ? strchr(row, (int)a) : NULL;
        const char *pb = (b < 0x80u) ? strchr(row, (int)b) : NULL;
        const char *pc = (c < 0x80u) ? strchr(row, (int)c) : NULL;
        if (pa != NULL && pb != NULL && pc != NULL &&
            ((pb == pa + 1 && pc == pb + 1) || (pb == pa - 1 && pc == pb - 1))) {
            return 1;
        }
    }
    for (size_t r = 0; r < sizeof KEYBOARD_ROWS_CYRILLIC / sizeof KEYBOARD_ROWS_CYRILLIC[0]; r++) {
        if (cp_row_walk(KEYBOARD_ROWS_CYRILLIC[r], a, b, c)) {
            return 1;
        }
    }
    for (size_t r = 0; r < sizeof KEYBOARD_ROWS_ALT_LATIN / sizeof KEYBOARD_ROWS_ALT_LATIN[0]; r++) {
        if (cp_row_walk(KEYBOARD_ROWS_ALT_LATIN[r], a, b, c)) {
            return 1;
        }
    }
    return 0;
}

/* The estimate over cp[0..n), in milli-bits, accumulating reasons. */
static uint32_t estimate(const uint32_t *cp, size_t n, uint32_t *reasons)
{
    uint32_t classes = 0;
    for (size_t i = 0; i < n; i++) { classes |= class_of(cp[i]); }
    const uint32_t per = POOL_MILLIBITS[classes & 31u];
    uint32_t total = 0;
    for (size_t i = 0; i < n; i++) {
        if (i >= 1 && cp[i] == cp[i - 1]) {
            total += PREDICTED_MILLIBITS;
            *reasons |= PP_R_REPEATS;
        } else if (i >= 2 && (cp[i] - cp[i - 1]) == (cp[i - 1] - cp[i - 2]) &&
                   (cp[i] - cp[i - 1] == 1u || cp[i - 1] - cp[i] == 1u) &&
                   (class_of(cp[i]) & (C_LOWER | C_UPPER | C_DIGIT | C_OTHER)) != 0u) {
            /* V4-380 (F901): C_OTHER as well. An alphabet outside ASCII in its
             * own order is a run like any other, and was credited as twelve
             * unrelated characters of a hundred: the Cyrillic alphabet's first
             * twelve letters passed at ~79 bits where abcdefghijkl has 19. */
            total += PREDICTED_MILLIBITS;
            *reasons |= PP_R_SEQUENCE;
        } else if (i >= 2 && keyboard_walk(cp[i - 2], cp[i - 1], cp[i])) {
            total += PREDICTED_MILLIBITS;
            *reasons |= PP_R_KEYBOARD;
        } else {
            total += per;
        }
    }
    return total;
}

/* The estimate read as words (V4-85, F150): the cheapest split of the folded,
 * substitution-undone passphrase into list words (WORD_MILLIBITS each),
 * separators (SEP_MILLIBITS) and other characters (`per` each). `one` is how
 * a 1 is read. Sets *used_words when the cheapest split contains a word. */
static uint32_t word_estimate(const uint32_t *cp, size_t n, uint32_t per, uint32_t one, int *used_words)
{
    /* On the stack and wiped (F176): the costs mark where the separators and
     * the listed words fall, so they are derived from the passphrase like
     * `t`. They were static, never wiped, and outlived the call. */
    uint32_t dp[PP_MAX_BYTES + 1u];
    uint8_t  wd[PP_MAX_BYTES + 1u];     /* the best split to here holds a word */
    char t[PP_MAX_BYTES + 1u];
    /* F368: and as typed. An entry that holds a digit of its own stops being
     * that entry once the substitutions are undone (blink182 -> blinki82),
     * so it was never found here and counted as eight characters. */
    char typed[PP_MAX_BYTES + 1u];
    for (size_t i = 0; i < n; i++) {
        t[i] = (cp[i] >= 0x20u && cp[i] < 0x7Fu) ? (char)unleet(fold(cp[i]), one) : '\x01';   /* never in the list */
        typed[i] = (cp[i] >= 0x20u && cp[i] < 0x7Fu) ? (char)fold(cp[i]) : '\x01';
    }
    dp[0] = 0u;
    wd[0] = 0u;
    for (size_t i = 1; i <= n; i++) {
        const char c = t[i - 1u];
        const int sep = (c == ' ' || c == '-' || c == '_' || c == '.' || c == ',');
        dp[i] = dp[i - 1u] + (sep ? SEP_MILLIBITS : per);
        wd[i] = wd[i - 1u];
        for (size_t len = 3u; len <= PP_WORD_MAX && len <= i; len++) {
            const size_t j = i - len;
            if (dp[j] + WORD_MILLIBITS >= dp[i]) { continue; }
            char w[PP_WORD_MAX + 1u];
            memcpy(w, t + j, len);
            w[len] = '\0';
            int hit = is_common(w);
            if (!hit && memcmp(w, typed + j, len) != 0) {
                memcpy(w, typed + j, len);
                hit = is_common(w);
            }
            sodium_memzero(w, sizeof w);
            if (hit) {
                dp[i] = dp[j] + WORD_MILLIBITS;
                wd[i] = 1u;
            }
        }
    }
    *used_words = wd[n];
    const uint32_t total = dp[n];
    sodium_memzero(t, sizeof t);
    sodium_memzero(typed, sizeof typed);
    sodium_memzero(dp, sizeof dp);
    sodium_memzero(wd, sizeof wd);
    return total;
}

pp_verdict_t pp_check(const uint8_t *pass, size_t len, pp_report_t *report)
{
    pp_report_t r;
    memset(&r, 0, sizeof r);
    pp_verdict_t v = PP_OK;
    uint32_t cp[PP_MAX_BYTES];

    if (len > PP_MAX_BYTES) {
        v = PP_TOO_LONG;
        goto out;
    }
    if (pass == NULL && len != 0u) {
        v = PP_NOT_UTF8;
        goto out;
    }
    const long n = (len == 0u) ? 0 : utf8_decode(pass, len, cp, PP_MAX_BYTES);
    if (n < 0) {
        v = PP_NOT_UTF8;
        goto out;
    }
    r.code_points = (uint32_t)n;
    if ((size_t)n < PP_MIN_CODE_POINTS) {
        v = PP_TOO_SHORT;
        goto out;
    }
    /* Refuse ASCII control characters (0x00..0x1F, 0x7F) in new passphrases:
     * they cannot be entered reliably at a terminal prompt and previously
     * scored as C_OTHER (6.643 bits/char) or truncated C-string lookups. */
    for (long i = 0; i < n; i++) {
        if (cp[i] < 0x20u || cp[i] == 0x7Fu) {
            v = PP_CONTROL;
            goto out;
        }
    }
    if (common_match(cp, (size_t)n)) {
        v = PP_COMMON;
        goto out;
    }

    uint32_t classes = 0;
    for (long i = 0; i < n; i++) { classes |= class_of(cp[i]); }
    if ((classes & (classes - 1u)) == 0u) {
        r.reasons |= PP_R_ONE_CLASS;
    }
    uint32_t millibits = estimate(cp, (size_t)n, &r.reasons);
    /* One unit repeated: the unit, plus a little for the count. The smallest
     * unit is found first, so "abababababab" is "ab" repeated. */
    for (long u = 1; u <= n / 2; u++) {
        if (n % u != 0) { continue; }
        long k = u;
        while (k < n && cp[k] == cp[k % u]) { k++; }
        if (k == n) {
            uint32_t unit_reasons = 0;
            const uint32_t unit = estimate(cp, (size_t)u, &unit_reasons) + REPEAT_COUNT_MILLIBITS;
            if (unit < millibits) {
                millibits = unit;
            }
            r.reasons |= PP_R_REPEATED_UNIT;
            break;
        }
    }
    /* Read as words (V4-85, F150): a passphrase built from the list's words
     * is as strong as the number of words, not of letters. */
    {
        const uint32_t per = POOL_MILLIBITS[classes & 31u];
        for (int v = 0; v < 2; v++) {
            int used = 0;
            const uint32_t w = word_estimate(cp, (size_t)n, per, v ? 'l' : 'i', &used);
            if (used) {
                r.reasons |= PP_R_WORDS;
            }
            if (w < millibits) {
                millibits = w;
            }
        }
    }
    r.est_bits = millibits / 1000u;
    if (r.est_bits < PP_MIN_BITS) {
        v = PP_PREDICTABLE;
    }
out:
    sodium_memzero(cp, sizeof cp);   /* the passphrase's code points do not outlive the call */
    if (report != NULL) {
        *report = r;
    }
    return v;
}
