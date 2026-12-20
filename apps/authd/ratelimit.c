#include "ratelimit.h"

#include <string.h>

#include <sodium.h>

const char *ratelimit_verdict_name(ratelimit_verdict_t v)
{
    switch (v) {
    case RATELIMIT_ALLOW:        return "allow";
    case RATELIMIT_DENY_CONNS:   return "too-many-connections";
    case RATELIMIT_DENY_ADDR:    return "rate-limited";
    case RATELIMIT_DENY_GLOBAL:  return "global-rate-limited";
    case RATELIMIT_DENY_TABLE:   return "limiter-table-full";
    case RATELIMIT_DENY_NO_ADDR: return "no-client-address";
    default:                     return "unknown";
    }
}

static uint32_t clamp_u32(uint32_t v, uint32_t lo, uint32_t hi)
{
    if (v < lo) { return lo; }
    if (v > hi) { return hi; }
    return v;
}

static uint32_t mul_clamp_u32(uint32_t base, uint32_t mult, uint32_t hi)
{
    const uint64_t prod = (uint64_t)base * (uint64_t)mult;
    return (prod > (uint64_t)hi) ? hi : (prod < 1u ? 1u : (uint32_t)prod);
}

static uint64_t gcd_u64(uint64_t a, uint64_t b);

/* How long an address that connected once holds its entry: until its bucket
 * is full again, as refill() fills it (F556). The bucket gains per_min
 * milli-tokens every 60 ms, reduced to lowest terms, in WHOLE steps, so the
 * token is back after ceil(1000 / step_tok) steps of step_ms: 60000 / per_min
 * ms when that divides, and up to one step longer when it does not -- 3540 ms
 * at 17 a minute, not 3529; 60 ms at 9973 a minute, not 6. */
uint64_t ratelimit_hold_ms(uint32_t per_min)
{
    uint64_t a = (uint64_t)clamp_u32(per_min, 1u, RATELIMIT_PER_MIN_MAX), b = 60u;
    const uint64_t pm = a;
    while (b != 0u) {
        const uint64_t t = a % b;
        a = b;
        b = t;
    }
    const uint64_t step_tok = pm / a, step_ms = 60u / a;
    return ((1000u + step_tok - 1u) / step_tok) * step_ms;
}

/* F563 (V4-320): an entry is held until its bucket is FULL again, so an
 * address that spent k tokens holds it k hold-times, and k can be as much as
 * the burst. The size counted one token an address. What can be live at one
 * moment is, for each k from 1 to the burst, the addresses that spent k
 * tokens in the k-th hold-time back: each such window has global x hold
 * tokens to spend, k to an address. The sum is the bound; with a burst of 1
 * it is the old figure, and at the shipped 10 it is 2.93 times it. */
static uint64_t held_at_once(uint64_t gl, uint64_t hold_ms, uint32_t burst)
{
    const uint64_t b = (uint64_t)clamp_u32(burst, 1u, RATELIMIT_BURST_MAX);
    /* F570 (V4-321): summed in thousandths of an entry and rounded up ONCE.
     * Rounding each term up added one entry for every k past global x hold,
     * where the term is below one: a burst of 10000 gave a table of at least
     * 10000 whatever the rates, and --check-config warned of a ceiling the
     * configuration could not reach. */
    uint64_t sum_milli = 0;
    for (uint64_t k = 1u; k <= b; k++) {
        sum_milli += (gl * hold_ms + k - 1u) / k;
    }
    return (sum_milli + 999u) / 1000u;
}

uint64_t ratelimit_entries_wanted(uint32_t per_min, uint32_t burst, uint32_t global_per_sec, uint32_t max_slots)
{
    const uint64_t gl = (uint64_t)clamp_u32(global_per_sec, 1u, RATELIMIT_GLOBAL_MAX);
    const uint64_t held = held_at_once(gl, ratelimit_hold_ms(per_min), burst);
    uint64_t want = held + (held + 3u) / 4u;               /* a quarter's headroom */
    /* F548 (V4-317): the global bucket also holds one second's burst, so
     * `gl` more addresses can be admitted on top of the steady `held`. The
     * quarter covers that only while a quarter of `held` is at least `gl`
     * (per_min <= 15 at a burst of 1, about 43 at the shipped 10); past it
     * the burst is the larger and is what the table is given. */
    if (want < held + gl) {
        want = held + gl;
    }
    /* F544 (V4-315): AND an entry for every slot, not the larger of the two.
     * An address with a connection open keeps its entry for as long as the
     * connection lasts, whatever its bucket holds, so the open connections
     * and the refilling buckets are in the table together. */
    want += (uint64_t)max_slots;
    if (want < (uint64_t)RATELIMIT_ENTRIES) {
        want = (uint64_t)RATELIMIT_ENTRIES;
    }
    return want;
}

size_t ratelimit_entries_for(uint32_t per_min, uint32_t burst, uint32_t global_per_sec, uint32_t max_slots)
{
    const uint64_t want = ratelimit_entries_wanted(per_min, burst, global_per_sec, max_slots);
    return (want > (uint64_t)RATELIMIT_ENTRIES_MAX) ? (size_t)RATELIMIT_ENTRIES_MAX : (size_t)want;
}

void ratelimit_init(ratelimit_t *r, ratelimit_entry_t *table, size_t n_entries,
                    uint32_t per_min, uint32_t burst,
                    uint32_t global_per_sec, uint32_t max_conns, uint64_t now_ms)
{
    if (r == NULL) {
        return;
    }
    memset(r, 0, sizeof *r);
    if (table != NULL && n_entries > 0u) {
        memset(table, 0, n_entries * sizeof *table);
        r->e = table;
        r->n_entries = n_entries;
    }
    crypto_shorthash_keygen(r->hash_key);
    r->per_min        = clamp_u32(per_min, 1u, RATELIMIT_PER_MIN_MAX);
    r->burst          = clamp_u32(burst, 1u, RATELIMIT_BURST_MAX);
    r->global_per_sec = clamp_u32(global_per_sec, 1u, RATELIMIT_GLOBAL_MAX);
    r->max_conns      = clamp_u32(max_conns, 1u, RATELIMIT_MAX_CONNS_MAX);
    {
        const uint64_t g = gcd_u64((uint64_t)r->per_min, 60u);
        r->addr_step_tok = (uint64_t)r->per_min / g;
        r->addr_step_ms  = 60u / g;
    }
    r->p48_per_min    = mul_clamp_u32(r->per_min, RATELIMIT_P48_MULT, RATELIMIT_PER_MIN_MAX);
    r->p48_burst      = mul_clamp_u32(r->burst, RATELIMIT_P48_MULT, RATELIMIT_BURST_MAX);
    r->p48_max_conns  = mul_clamp_u32(r->max_conns, RATELIMIT_P48_MULT, RATELIMIT_MAX_CONNS_MAX);
    {
        const uint64_t g = gcd_u64((uint64_t)r->p48_per_min, 60u);
        r->p48_step_tok = (uint64_t)r->p48_per_min / g;
        r->p48_step_ms  = 60u / g;
    }
    /* Full at start-up: the first caller after a restart is not the attacker
     * the limiter exists for, and refusing them would make every deploy look
     * like an outage. */
    r->global_tokens_milli = (uint64_t)r->global_per_sec * 1000u;
    r->global_last_ms = now_ms;
    r->last_sweep_ms = now_ms;
}

/* ------------------------------------------------------------- the buckets */

/* Adds whatever `elapsed` milliseconds have earned, capped.
 *
 * Integer arithmetic throughout, in THOUSANDTHS of a token, because a limiter
 * whose refill depends on floating point is a limiter whose boundary cannot be
 * asserted exactly.
 *
 * The rate is per_ms_num milli-tokens every per_ms_den milliseconds. Reduced
 * by their common divisor that is `step_tok` milli-tokens every `step_ms`
 * milliseconds, both whole, and the bucket is credited in whole steps only:
 * what is added and how far `*last_ms` moves are then exactly the same
 * amount of time, at every rate, and the part of a step that has not yet
 * elapsed stays behind `*last_ms` for the next call.
 *
 * F310: it used to add floor(elapsed * num / den) and advance the clock by
 * floor(add * den / num). At a rate that is not a whole number of
 * milli-tokens a millisecond (100 a minute is 5 every 3 ms) one elapsed
 * millisecond added 1 and advanced the clock by 0, so every further call in
 * that millisecond added 1 again: an address asking ten times a millisecond
 * was admitted 729 times in a minute at a limit of 100. The shipped 5 a
 * minute, and every rate that divides 60000, was exact. */
static uint64_t gcd_u64(uint64_t a, uint64_t b)
{
    while (b != 0u) {
        const uint64_t t = a % b;
        a = b;
        b = t;
    }
    return a;
}

static void refill_steps(uint64_t *tokens_milli, uint64_t *last_ms, uint64_t now_ms,
                         uint64_t step_tok, uint64_t step_ms, uint64_t cap_milli)
{
    if (now_ms <= *last_ms || step_tok == 0u || step_ms == 0u) {
        return;                       /* a clock that did not advance owes nothing */
    }
    const uint64_t steps = (now_ms - *last_ms) / step_ms;
    if (steps == 0u) {
        return;                       /* keep last_ms: the part of a step is not lost */
    }
    const uint64_t need = (cap_milli > *tokens_milli)
                              ? (cap_milli - *tokens_milli + step_tok - 1u) / step_tok
                              : 0u;
    if (steps >= need) {
        *tokens_milli = cap_milli;
        *last_ms = now_ms;
        return;
    }
    *tokens_milli += steps * step_tok;
    if (*tokens_milli > cap_milli) {
        *tokens_milli = cap_milli;
    }
    *last_ms += steps * step_ms;
}

static void refill(uint64_t *tokens_milli, uint64_t *last_ms, uint64_t now_ms,
                   uint64_t per_ms_num, uint64_t per_ms_den, uint64_t cap_milli)
{
    if (now_ms <= *last_ms || per_ms_num == 0u || per_ms_den == 0u) {
        return;                       /* a clock that did not advance owes nothing */
    }
    const uint64_t g = gcd_u64(per_ms_num, per_ms_den);
    refill_steps(tokens_milli, last_ms, now_ms, per_ms_num / g, per_ms_den / g, cap_milli);
}

/* per_min tokens a minute is (per_min * 1000) milli-tokens per 60000 ms, i.e.
 * per_min per 60 ms -- the form that keeps the division exact for the rates an
 * operator actually sets. Uses precomputed step_tok/step_ms (B-08). */
static void refill_addr(const ratelimit_t *r, ratelimit_entry_t *e, uint64_t now_ms)
{
    refill_steps(&e->tokens_milli, &e->last_ms, now_ms,
                 r->addr_step_tok, r->addr_step_ms, (uint64_t)r->burst * 1000u);
}

static void refill_p48(const ratelimit_t *r, ratelimit_p48_entry_t *e, uint64_t now_ms)
{
    refill_steps(&e->tokens_milli, &e->last_ms, now_ms,
                 r->p48_step_tok, r->p48_step_ms, (uint64_t)r->p48_burst * 1000u);
}

static void refill_global(ratelimit_t *r, uint64_t now_ms)
{
    /* global_per_sec tokens a second is global_per_sec milli-tokens per ms. */
    refill(&r->global_tokens_milli, &r->global_last_ms, now_ms,
           (uint64_t)r->global_per_sec, 1u, (uint64_t)r->global_per_sec * 1000u);
}

/* -------------------------------------------------------------- the table */

static size_t bucket_of_n(const ratelimit_t *r, const uint8_t *key, size_t key_len, size_t mod)
{
    uint8_t h[crypto_shorthash_BYTES];
    crypto_shorthash(h, key, key_len, r->hash_key);
    uint64_t v = 0;
    for (size_t i = 0; i < sizeof h; i++) {
        v = (v << 8) | (uint64_t)h[i];
    }
    return (size_t)(v % (uint64_t)mod);   /* callers have checked mod != 0 */
}

static size_t bucket_of(const ratelimit_t *r, const uint8_t *key, size_t key_len)
{
    return bucket_of_n(r, key, key_len, r->n_entries);
}

static int same_key(const ratelimit_entry_t *e, const uint8_t *key, size_t key_len)
{
    return e->key_len == key_len && memcmp(e->key, key, key_len) == 0;
}

/* An entry carries no information once its bucket has refilled to the brim and
 * nothing is connected: it is then indistinguishable from an address that has
 * never been seen, so reclaiming it forgets nothing. This is the whole sweep --
 * there is no expiry timer, because "full and idle" IS the expiry condition. */
static int reclaimable(const ratelimit_t *r, const ratelimit_entry_t *e, uint64_t now_ms)
{
    if (e->key_len == 0u) {
        return 1;
    }
    if (e->conns != 0u) {
        return 0;
    }
    ratelimit_entry_t tmp = *e;
    refill_addr(r, &tmp, now_ms);
    return tmp.tokens_milli >= (uint64_t)r->burst * 1000u;
}

static int reclaimable_p48(const ratelimit_t *r, const ratelimit_p48_entry_t *e, uint64_t now_ms)
{
    if (!e->used) {
        return 1;
    }
    if (e->conns != 0u) {
        return 0;
    }
    ratelimit_p48_entry_t tmp = *e;
    refill_p48(r, &tmp, now_ms);
    return tmp.tokens_milli >= (uint64_t)r->p48_burst * 1000u;
}

/* In-place two-pass swap-rehash (AUTHD-F1, B-08): <= live SipHash calls,
 * 0 hashes when nothing expired, O(1) stack.
 * Pass 1 clears every reclaimable entry and marks survivors pending. If no
 * entry was cleared, survivors are unmarked and pass 2 is skipped.
 * Pass 2 places each pending entry at its earliest free/pending probe slot,
 * swapping displaced pending entries so linear-probing invariants hold even
 * after arbitrary prior first_rec overwrites. */
void ratelimit_sweep(ratelimit_t *r, uint64_t now_ms)
{
    if (r == NULL) {
        return;
    }
    if (r->e != NULL && r->n_entries > 0u) {
        const size_t n = r->n_entries;
        size_t cleared = 0u;
        size_t live = 0u;
        for (size_t i = 0; i < n; i++) {
            r->e[i].sweep_pending = 0u;
            if (r->e[i].key_len == 0u) {
                continue;
            }
            if (reclaimable(r, &r->e[i], now_ms)) {
                memset(&r->e[i], 0, sizeof r->e[i]);
                cleared++;
            } else {
                r->e[i].sweep_pending = 1u;
                live++;
            }
        }
        if (cleared == 0u || live == 0u) {
            if (cleared == 0u) {
                for (size_t i = 0; i < n; i++) {
                    r->e[i].sweep_pending = 0u;
                }
            }
        } else {
            for (size_t i = 0; i < n; i++) {
                while (r->e[i].key_len != 0u && r->e[i].sweep_pending) {
                    ratelimit_entry_t cur = r->e[i];
                    memset(&r->e[i], 0, sizeof r->e[i]);
                    cur.sweep_pending = 0u;
                    for (;;) {
                        const size_t b = bucket_of(r, cur.key, cur.key_len);
                        int done = 0;
                        for (size_t step = 0; step < n; step++) {
                            const size_t j = (b + step) % n;
                            if (r->e[j].key_len == 0u) {
                                r->e[j] = cur;
                                done = 1;
                                break;
                            }
                            if (r->e[j].sweep_pending) {
                                ratelimit_entry_t next = r->e[j];
                                r->e[j] = cur;
                                cur = next;
                                cur.sweep_pending = 0u;
                                break;
                            }
                        }
                        if (done) {
                            break;
                        }
                    }
                }
            }
        }
    }
    {
        const size_t n = (size_t)RATELIMIT_P48_ENTRIES;
        size_t cleared = 0u;
        size_t live = 0u;
        for (size_t i = 0; i < n; i++) {
            if (r->p48[i].used == 0u) {
                continue;
            }
            if (reclaimable_p48(r, &r->p48[i], now_ms)) {
                memset(&r->p48[i], 0, sizeof r->p48[i]);
                cleared++;
            } else {
                r->p48[i].used = 2u; /* pending re-placement */
                live++;
            }
        }
        if (cleared == 0u || live == 0u) {
            if (cleared == 0u) {
                for (size_t i = 0; i < n; i++) {
                    if (r->p48[i].used == 2u) {
                        r->p48[i].used = 1u;
                    }
                }
            }
        } else {
            for (size_t i = 0; i < n; i++) {
                while (r->p48[i].used == 2u) {
                    ratelimit_p48_entry_t cur = r->p48[i];
                    memset(&r->p48[i], 0, sizeof r->p48[i]);
                    cur.used = 1u;
                    for (;;) {
                        const size_t b = bucket_of_n(r, cur.key, 6u, n);
                        int done = 0;
                        for (size_t step = 0; step < n; step++) {
                            const size_t j = (b + step) % n;
                            if (r->p48[j].used == 0u) {
                                r->p48[j] = cur;
                                done = 1;
                                break;
                            }
                            if (r->p48[j].used == 2u) {
                                ratelimit_p48_entry_t next = r->p48[j];
                                r->p48[j] = cur;
                                cur = next;
                                cur.used = 1u;
                                break;
                            }
                        }
                        if (done) {
                            break;
                        }
                    }
                }
            }
        }
    }
    r->last_sweep_ms = now_ms;
}

static size_t find_p48_idx(const ratelimit_t *r, const uint8_t key[6])
{
    const size_t n = (size_t)RATELIMIT_P48_ENTRIES;
    const size_t b = bucket_of_n(r, key, 6u, n);
    for (size_t step = 0; step < n; step++) {
        const size_t i = (b + step) % n;
        if (!r->p48[i].used) {
            return n;
        }
        if (memcmp(r->p48[i].key, key, 6u) == 0) {
            return i;
        }
    }
    return n;
}

static int probe_p48(const ratelimit_t *r, const uint8_t key[6], uint64_t now_ms,
                     int *is_new, size_t *out_idx)
{
    const size_t n = (size_t)RATELIMIT_P48_ENTRIES;
    const size_t b = bucket_of_n(r, key, 6u, n);
    size_t first_rec = n;
    size_t first_free = n;
    for (size_t step = 0; step < n; step++) {
        const size_t i = (b + step) % n;
        const ratelimit_p48_entry_t *e = &r->p48[i];
        if (!e->used) {
            first_free = i;
            break;
        }
        if (memcmp(e->key, key, 6u) == 0) {
            *is_new = 0;
            *out_idx = i;
            return 1;
        }
        if (first_rec == n && reclaimable_p48(r, e, now_ms)) {
            first_rec = i;
        }
    }
    const size_t target = (first_rec != n) ? first_rec : first_free;
    if (target == n) {
        return 0;
    }
    *is_new = 1;
    *out_idx = target;
    return 1;
}

/* Finds `key`, or r->n_entries (which is also the answer with no table). Probing stops at the first genuinely free
 * entry, which is where an insert would have put it. An INDEX rather than a
 * pointer so the const and the mutating callers share one implementation
 * instead of one of them casting the qualifier away. */
static size_t find_idx(const ratelimit_t *r, const uint8_t *key, size_t key_len)
{
    if (r->n_entries == 0u) {
        return 0u;                    /* == r->n_entries: not found */
    }
    const size_t b = bucket_of(r, key, key_len);
    for (size_t n = 0; n < r->n_entries; n++) {
        const size_t i = (b + n) % r->n_entries;
        const ratelimit_entry_t *e = &r->e[i];
        if (e->key_len == 0u) {
            return r->n_entries;
        }
        if (same_key(e, key, key_len)) {
            return i;
        }
    }
    return r->n_entries;
}

/* Probes for `key` or selects an insert/reclaim slot without inserting yet
 * (AUTHD-F2, B-08). Long probe chains trigger a throttled O(n) sweep once
 * the search finishes, returning expired entries to key_len == 0. */
static int probe_entry(ratelimit_t *r, const uint8_t *key, size_t key_len,
                       uint64_t now_ms, int *is_new, size_t *out_idx)
{
    if (r->n_entries == 0u) {
        return 0;
    }
    const size_t b = bucket_of(r, key, key_len);
    size_t first_rec = r->n_entries;
    size_t first_free = r->n_entries;
    size_t walked = 0u;
    for (size_t n = 0; n < r->n_entries; n++) {
        const size_t i = (b + n) % r->n_entries;
        const ratelimit_entry_t *c = &r->e[i];
        if (c->key_len == 0u) {
            first_free = i;
            break;
        }
        walked++;
        if (same_key(c, key, key_len)) {
            *is_new = 0;
            *out_idx = i;
            return 1;
        }
        if (first_rec == r->n_entries && reclaimable(r, c, now_ms)) {
            first_rec = i;
        }
    }
    size_t target = (first_rec != r->n_entries) ? first_rec : first_free;
    const int sweep_due = (r->last_sweep_ms == 0u)
                              ? (now_ms > 0u)
                              : (now_ms < r->last_sweep_ms || now_ms - r->last_sweep_ms >= 1000u);
    if (walked >= 32u && sweep_due) {
        ratelimit_sweep(r, now_ms);
        target = r->n_entries;
        for (size_t n = 0; n < r->n_entries; n++) {
            const size_t i = (b + n) % r->n_entries;
            if (r->e[i].key_len == 0u) {
                target = i;
                break;
            }
        }
    }
    if (target == r->n_entries) {
        return 0;
    }
    *is_new = 1;
    *out_idx = target;
    return 1;
}

/* --------------------------------------------------------------- the gate */

ratelimit_verdict_t ratelimit_admit(ratelimit_t *r, const authd_addr_t *addr, uint64_t now_ms)
{
    if (r == NULL) {
        return RATELIMIT_DENY_NO_ADDR;
    }
    uint8_t key[16];
    const size_t key_len = authd_addr_key(addr, key);
    if (key_len == 0u) {
        /* Req 12: a connection whose client address is missing or unverifiable
         * is not served. The limiter says so rather than silently keying on a
         * constant, which would pool every addressless connection into one
         * bucket and call that rate limiting. */
        return RATELIMIT_DENY_NO_ADDR;
    }

    int e_new = 0;
    size_t e_idx = 0u;
    if (!probe_entry(r, key, key_len, now_ms, &e_new, &e_idx)) {
        r->denied_table++;
        return RATELIMIT_DENY_TABLE;
    }

    /* 1. concurrency, first because it is about a resource already held and
     *    because a connection refused for it has not attempted a handshake and
     *    should not be charged a token for one. */
    if (!e_new) {
        ratelimit_entry_t *e = &r->e[e_idx];
        if (e->conns >= r->max_conns) {
            r->denied_conns++;
            return RATELIMIT_DENY_CONNS;
        }
        /* 2. this address's bucket */
        refill_addr(r, e, now_ms);
        if (e->tokens_milli < 1000u) {
            r->denied_addr++;
            return RATELIMIT_DENY_ADDR;
        }
    }
    /* 2b. secondary IPv6 /48 aggregate cap and bucket (B-01 / F910) */
    int use_p48 = 0;
    int p_new = 0;
    size_t p_idx = 0u;
    if (addr->family == 6u && key_len == 8u) {
        use_p48 = 1;
        if (!probe_p48(r, key, now_ms, &p_new, &p_idx)) {
            r->denied_table++;
            return RATELIMIT_DENY_TABLE;
        }
        if (!p_new) {
            ratelimit_p48_entry_t *e48 = &r->p48[p_idx];
            if (e48->conns >= r->p48_max_conns) {
                r->denied_conns++;
                return RATELIMIT_DENY_CONNS;
            }
            refill_p48(r, e48, now_ms);
            if (e48->tokens_milli < 1000u) {
                r->denied_addr++;
                return RATELIMIT_DENY_ADDR;
            }
        }
    }
    /* 3. the whole-daemon bucket, which is what bounds the damage when the
     *    proxy is lying about addresses or when many addresses are genuine. */
    refill_global(r, now_ms);
    if (r->global_tokens_milli < 1000u) {
        r->denied_global++;
        return RATELIMIT_DENY_GLOBAL;
    }

    /* Single commit point: new entries are only inserted on RATELIMIT_ALLOW. */
    ratelimit_entry_t *e = &r->e[e_idx];
    if (e_new) {
        memset(e, 0, sizeof *e);
        memcpy(e->key, key, key_len);
        e->key_len = key_len;
        e->tokens_milli = (uint64_t)r->burst * 1000u;   /* a new address starts full */
        e->last_ms = now_ms;
    }
    e->tokens_milli -= 1000u;
    r->global_tokens_milli -= 1000u;
    e->conns++;
    if (use_p48) {
        ratelimit_p48_entry_t *e48 = &r->p48[p_idx];
        if (p_new) {
            memset(e48, 0, sizeof *e48);
            memcpy(e48->key, key, 6u);
            e48->used = 1u;
            e48->tokens_milli = (uint64_t)r->p48_burst * 1000u;
            e48->last_ms = now_ms;
        }
        e48->tokens_milli -= 1000u;
        e48->conns++;
    }
    r->admitted++;
    return RATELIMIT_ALLOW;
}

void ratelimit_release(ratelimit_t *r, const authd_addr_t *addr)
{
    if (r == NULL) {
        return;
    }
    uint8_t key[16];
    const size_t key_len = authd_addr_key(addr, key);
    if (key_len == 0u) {
        return;
    }
    const size_t at = find_idx(r, key, key_len);
    if (at != r->n_entries && r->e[at].conns > 0u) {
        r->e[at].conns--;
    }
    if (addr->family == 6u && key_len == 8u) {
        const size_t p_at = find_p48_idx(r, key);
        if (p_at != (size_t)RATELIMIT_P48_ENTRIES && r->p48[p_at].conns > 0u) {
            r->p48[p_at].conns--;
        }
    }
}

void ratelimit_refund(ratelimit_t *r, const authd_addr_t *addr, uint64_t now_ms)
{
    if (r == NULL) {
        return;
    }
    uint8_t key[16];
    const size_t key_len = authd_addr_key(addr, key);
    if (key_len == 0u) {
        return;
    }
    const size_t at = find_idx(r, key, key_len);
    if (at == r->n_entries) {
        return;
    }
    ratelimit_entry_t *e = &r->e[at];
    refill_addr(r, e, now_ms);
    const uint64_t cap = (uint64_t)r->burst * 1000u;
    e->tokens_milli = (e->tokens_milli + 1000u > cap) ? cap : e->tokens_milli + 1000u;
    if (addr->family == 6u && key_len == 8u) {
        const size_t p_at = find_p48_idx(r, key);
        if (p_at != (size_t)RATELIMIT_P48_ENTRIES) {
            ratelimit_p48_entry_t *e48 = &r->p48[p_at];
            refill_p48(r, e48, now_ms);
            const uint64_t cap48 = (uint64_t)r->p48_burst * 1000u;
            e48->tokens_milli = (e48->tokens_milli + 1000u > cap48) ? cap48 : e48->tokens_milli + 1000u;
        }
    }
    r->refunded++;
}

void ratelimit_refund_for(ratelimit_t *r, const authd_addr_t *addr,
                          const uint8_t *handle, size_t handle_len, uint64_t now_ms)
{
    if (r == NULL || handle == NULL || handle_len == 0u) {
        return;
    }
    uint8_t key[16];
    const size_t key_len = authd_addr_key(addr, key);
    if (key_len == 0u || find_idx(r, key, key_len) == r->n_entries) {
        return;
    }
    uint8_t tag[crypto_shorthash_BYTES];
    crypto_shorthash(tag, handle, handle_len, r->hash_key);
    uint64_t set_hash = 0u;
    for (size_t i = 0; i < sizeof tag; i++) {
        set_hash = (set_hash << 8) | (uint64_t)tag[i];
    }
    const size_t base = (size_t)(set_hash % (uint64_t)RATELIMIT_HANDLE_REFUND_SETS) *
                        (size_t)RATELIMIT_HANDLE_REFUND_WAYS;
    size_t match = (size_t)RATELIMIT_HANDLE_REFUND_WAYS;
    size_t free_way = (size_t)RATELIMIT_HANDLE_REFUND_WAYS;
    size_t min_way = 0u;
    for (size_t w = 0; w < (size_t)RATELIMIT_HANDLE_REFUND_WAYS; w++) {
        ratelimit_handle_refund_t *hr = &r->handle_refunds[base + w];
        if (!hr->used) {
            if (free_way == (size_t)RATELIMIT_HANDLE_REFUND_WAYS) {
                free_way = w;
            }
            continue;
        }
        if (memcmp(hr->tag, tag, sizeof hr->tag) == 0) {
            match = w;
            break;
        }
        const int expired = (now_ms < hr->window_start_ms ||
                             now_ms - hr->window_start_ms >= (uint64_t)RATELIMIT_HANDLE_REFUND_WINDOW_MS);
        if (expired && free_way == (size_t)RATELIMIT_HANDLE_REFUND_WAYS) {
            free_way = w;
        }
        ratelimit_handle_refund_t *mw = &r->handle_refunds[base + min_way];
        if (!mw->used || hr->count < mw->count ||
            (hr->count == mw->count && hr->window_start_ms < mw->window_start_ms)) {
            min_way = w;
        }
    }
    ratelimit_handle_refund_t *slot = NULL;
    if (match != (size_t)RATELIMIT_HANDLE_REFUND_WAYS) {
        slot = &r->handle_refunds[base + match];
        const int expired = (now_ms < slot->window_start_ms ||
                             now_ms - slot->window_start_ms >= (uint64_t)RATELIMIT_HANDLE_REFUND_WINDOW_MS);
        if (expired) {
            slot->window_start_ms = now_ms;
            slot->count = 0u;
        }
    } else if (free_way != (size_t)RATELIMIT_HANDLE_REFUND_WAYS) {
        slot = &r->handle_refunds[base + free_way];
        memcpy(slot->tag, tag, sizeof slot->tag);
        slot->window_start_ms = now_ms;
        slot->count = 0u;
        slot->used = 1u;
    } else {
        /* Evict the lowest-count (tie-break oldest) way so high-count abusive
         * handles stay capped while low-count handles behind CGNAT keep F81. */
        slot = &r->handle_refunds[base + min_way];
        memcpy(slot->tag, tag, sizeof slot->tag);
        slot->window_start_ms = now_ms;
        slot->count = 0u;
        slot->used = 1u;
    }
    if (slot->count >= RATELIMIT_HANDLE_REFUND_MAX) {
        r->refund_capped++;
        return;
    }
    slot->count++;
    ratelimit_refund(r, addr, now_ms);
}

uint64_t ratelimit_tokens_milli(const ratelimit_t *r, const authd_addr_t *addr)
{
    if (r == NULL) {
        return 0u;
    }
    uint8_t key[16];
    const size_t key_len = authd_addr_key(addr, key);
    if (key_len == 0u) {
        return 0u;
    }
    const size_t at = find_idx(r, key, key_len);
    return (at != r->n_entries) ? r->e[at].tokens_milli : 0u;
}

uint32_t ratelimit_conns(const ratelimit_t *r, const authd_addr_t *addr)
{
    if (r == NULL) {
        return 0u;
    }
    uint8_t key[16];
    const size_t key_len = authd_addr_key(addr, key);
    if (key_len == 0u) {
        return 0u;
    }
    const size_t at = find_idx(r, key, key_len);
    return (at != r->n_entries) ? r->e[at].conns : 0u;
}
