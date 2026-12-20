#ifndef MLDSA_AUTHD_RATELIMIT_H
#define MLDSA_AUTHD_RATELIMIT_H

#include <stddef.h>
#include <stdint.h>

#include "proxy_v2.h"

/*
 * Transport rate limiting (V4-10b), debt-ledger item A4.
 *
 * WHY IT IS NEEDED, precisely. §7.3's uniform responder flow pins a decoy
 * public key for every identity that is not active and signs a real
 * ServerHello anyway, so that an unknown handle is indistinguishable from a
 * known one. The spec states the consequence in one sentence: "This costs one
 * signature per probe, which is the rate limiter's problem." Until this file
 * existed, nobody owned that problem -- one connection, one ML-DSA-65
 * signature, no ceiling.
 *
 * WHERE IT FIRES. As soon as the client's address is known, which is when the
 * PROXY v2 preamble completes -- strictly before the HTTP upgrade, and
 * therefore long before handshake_responder_create_server_hello(). A limiter
 * that acted on the ClientHello would already have paid for the thing it
 * exists to stop.
 *
 * ONE HANDSHAKE PER CONNECTION (V4-8b), so one token per connection is exactly
 * one token per probe. Admission is a single call that either takes a token AND
 * counts the connection, or does neither: a half-applied decision is not
 * representable.
 *
 * THE TABLE is fixed-capacity and allocates nothing, modelled on the library's
 * handshake_pending_store_t: bounded, swept on insert, and it REFUSES rather
 * than evicting a live entry -- eviction under pressure is how a limiter is
 * made to forget the address that is attacking it. Indexing is SipHash-2-4
 * (crypto_shorthash) under a key drawn once per process, so an attacker cannot
 * compute which addresses collide and steer them into one bucket.
 *
 * TIME IS AN ARGUMENT, never a syscall, for the reason the event loop makes it
 * one: a test can then prove a bucket is still empty one millisecond before its
 * refill and full one millisecond after.
 */

/* Entries. The table is the CALLER's storage, sized at start from the
 * configuration (F338, V4-308). An address holds its entry until its bucket
 * is FULL again: 60000 / per_min ms for one token spent, and k times that
 * for k (F563). New addresses are admitted at up to global_per_sec, so with
 * one token an address about global_per_sec x 60 / per_min entries are held
 * at once (600 at the defaults, 1,500 at per_min = 2), and with the burst
 * spent, up to 2.9 times that at the shipped burst of 10 (1,758). A fixed
 * 1,024 was past that, and every address not already in the table was
 * answered `limiter-table-full` -- and tightening per_min made it easier.
 * Likewise max_slots above 1,024 could not be filled by distinct addresses.
 * An address with a connection open holds its entry too, for as long as the
 * connection lasts, so the table has room for both together (F544).
 *
 * RATELIMIT_ENTRIES is the least a table holds (the defaults use 2,454);
 * RATELIMIT_ENTRIES_MAX the most, because a refusal at a full table scans
 * all of it. ratelimit_entries_wanted() is the uncapped figure, so the
 * daemon can say when the cap is what binds. */
#define RATELIMIT_ENTRIES      1024u
#define RATELIMIT_ENTRIES_MAX 16384u
/* Secondary IPv6 /48 aggregate bucket table (B-01 / F910): rotating /64s
 * inside a single /48 share this table at RATELIMIT_P48_MULT times the
 * per-address budget, so one /48 cannot bypass per-address limits. Sized at
 * 2048 entries (covers the default F563 + max_slots bound of 1059 with ~2x
 * headroom; authd_admin --check-config warns when a configured /48 demand
 * exceeds this ceiling). */
#define RATELIMIT_P48_ENTRIES  2048u
#define RATELIMIT_P48_MULT        4u
/* Per-handle refund cap (B-02 / F911): limits how many times one enrolled
 * device can reclaim its per-address token per window, stopping one key from
 * filling the replay ledger via unbounded F81 refunds. Organized as 256 sets
 * x 4 ways (1024 slots); when a set is full of unexpired handles, the
 * lowest-count way is evicted so abusive high-count handles stay capped while
 * other handles behind CGNAT continue receiving refunds. */
#define RATELIMIT_HANDLE_REFUND_SETS        256u
#define RATELIMIT_HANDLE_REFUND_WAYS          4u
#define RATELIMIT_HANDLE_REFUND_SLOTS      (RATELIMIT_HANDLE_REFUND_SETS * RATELIMIT_HANDLE_REFUND_WAYS)
#define RATELIMIT_HANDLE_REFUND_MAX          32u
#define RATELIMIT_HANDLE_REFUND_WINDOW_MS 10000u

/* Bounds for the operator-set values. The spec fixes no numbers (§17 lists
 * them as operator policy), so these are policy with a documented default, the
 * rotation_due_age_s precedent -- not invented protocol constants. */
#define RATELIMIT_PER_MIN_DEFAULT      5u
#define RATELIMIT_BURST_DEFAULT       10u
#define RATELIMIT_GLOBAL_PER_SEC_DEF  50u
#define RATELIMIT_MAX_CONNS_DEFAULT    8u
#define RATELIMIT_PER_MIN_MAX      10000u
#define RATELIMIT_BURST_MAX        10000u
#define RATELIMIT_GLOBAL_MAX       10000u
#define RATELIMIT_MAX_CONNS_MAX     4096u

typedef enum {
    RATELIMIT_ALLOW = 0,
    RATELIMIT_DENY_CONNS,    /* too many concurrent connections from this address */
    RATELIMIT_DENY_ADDR,     /* this address's token bucket is empty */
    RATELIMIT_DENY_GLOBAL,   /* the whole-daemon bucket is empty */
    RATELIMIT_DENY_TABLE,    /* no room to track another address */
    RATELIMIT_DENY_NO_ADDR   /* Req 12: no address, no service */
} ratelimit_verdict_t;

const char *ratelimit_verdict_name(ratelimit_verdict_t v);

typedef struct {
    uint8_t  key[16];
    size_t   key_len;        /* 0 = the entry is free */
    uint64_t tokens_milli;   /* 1000 milli-tokens = one admission */
    uint64_t last_ms;
    uint32_t conns;          /* connections currently open from this address */
    uint8_t  sweep_pending;  /* internal scratch flag used only inside ratelimit_sweep() */
} ratelimit_entry_t;

typedef struct {
    uint8_t  key[6];
    uint8_t  used;           /* 0 = free */
    uint64_t tokens_milli;
    uint64_t last_ms;
    uint32_t conns;
} ratelimit_p48_entry_t;

typedef struct {
    uint8_t  tag[8];         /* SipHash-2-4 tag of handle under hash_key */
    uint64_t window_start_ms;
    uint32_t count;
    uint8_t  used;
} ratelimit_handle_refund_t;

typedef struct {
    uint8_t  hash_key[16];   /* crypto_shorthash_KEYBYTES */
    uint32_t per_min;
    uint32_t burst;
    uint32_t global_per_sec;
    uint32_t max_conns;
    /* Precomputed refill step parameters (B-08): avoids gcd_u64() per entry. */
    uint64_t addr_step_tok;
    uint64_t addr_step_ms;
    uint32_t p48_per_min;
    uint32_t p48_burst;
    uint32_t p48_max_conns;
    uint64_t p48_step_tok;
    uint64_t p48_step_ms;

    uint64_t global_tokens_milli;
    uint64_t global_last_ms;
    uint64_t last_sweep_ms;

    ratelimit_entry_t *e;    /* the caller's table (F338) */
    size_t   n_entries;      /* 0 = no table: every address is DENY_TABLE */

    ratelimit_p48_entry_t     p48[RATELIMIT_P48_ENTRIES];
    ratelimit_handle_refund_t handle_refunds[RATELIMIT_HANDLE_REFUND_SLOTS];

    /* counters for tests (not logged in authd_main.c) */
    uint64_t admitted;
    uint64_t denied_conns;
    uint64_t denied_addr;
    uint64_t denied_global;
    uint64_t denied_table;
    uint64_t refunded;
    uint64_t refund_capped;
} ratelimit_t;

/* Zeroes the table, draws a fresh SipHash key and starts every bucket FULL, so
 * a daemon that has just started does not refuse its first callers. Values
 * outside the documented bounds are clamped rather than rejected: the config
 * parser is the gate, and a limiter that failed to initialise would be worse
 * than one that is slightly stricter than asked.
 *
 * `table` is `n_entries` entries of the caller's storage, which must outlive
 * `r`; it is zeroed here. A NULL or empty table is not an error to crash on:
 * the limiter then refuses every address with DENY_TABLE. */
void ratelimit_init(ratelimit_t *r, ratelimit_entry_t *table, size_t n_entries,
                    uint32_t per_min, uint32_t burst,
                    uint32_t global_per_sec, uint32_t max_conns, uint64_t now_ms);

/* The entries a configuration can hold at once: max_slots, for the
 * addresses with a connection open, plus those whose bucket is refilling.
 * `held` is the sum, for k from 1 to `burst`, of global_per_sec x hold /
 * (1000 x k), rounded up once (F563, F570): an entry is held until its
 * bucket is full again, k hold-times for an address that spent k tokens, so
 * for each k that many addresses can be live at once. It is given a
 * quarter's headroom or the global bucket's one-second burst (held +
 * global_per_sec), whichever is more (F548). The sum with max_slots, since
 * both are held together (F544); never less than RATELIMIT_ENTRIES.
 * Uncapped (F338). */
uint64_t ratelimit_entries_wanted(uint32_t per_min, uint32_t burst, uint32_t global_per_sec, uint32_t max_slots);
/* The hold: how long an entry is held for ONE token spent, in ms -- the time
 * the bucket takes to refill it, in the whole steps refill() uses (F556). */
uint64_t ratelimit_hold_ms(uint32_t per_min);
/* ratelimit_entries_wanted, capped at RATELIMIT_ENTRIES_MAX: the size to
 * give the table. */
size_t ratelimit_entries_for(uint32_t per_min, uint32_t burst, uint32_t global_per_sec, uint32_t max_slots);

/* Admits one connection from `addr`, or says why not.
 *
 * On RATELIMIT_ALLOW a token has been taken from both buckets AND the
 * address's connection count has been incremented -- the caller owes exactly
 * one ratelimit_release(). On every DENY no new table entry is committed and
 * no token or connection count is changed (existing entries may have their
 * token balance brought up to now_ms, and long probe chains may trigger an
 * O(n) sweep of already-expired idle entries). */
ratelimit_verdict_t ratelimit_admit(ratelimit_t *r, const authd_addr_t *addr, uint64_t now_ms);

/* Gives back the connection counted by a previous ALLOW. Tokens are NOT
 * returned: they paid for a handshake that happened. */
void ratelimit_release(ratelimit_t *r, const authd_addr_t *addr);

/* Gives back the ONE per-address token a connection paid for, because it
 * authenticated an enrolled, active key (V4-13d, audit finding F81).
 *
 * The bucket exists to price the decoy flow (spec §7.3): every probe costs a
 * signature, and the limiter makes an address pay for it. A login that
 * authenticates is not a probe, but it drew from the same bucket -- so behind
 * a carrier-grade NAT, where thousands of people share one IPv4 address, the
 * people logging in were spending each other's budget. With the refund, only
 * handshakes that do NOT authenticate drain an address: failures, decoys,
 * abandoned connections.
 *
 * What it does not fix, stated rather than hidden: an attacker behind the
 * same address can still drain it with probes and lock the neighbours out.
 * Nothing that runs before ClientAuth can tell them apart.
 *
 * The caller refunds at most once per connection (there is one handshake per
 * connection) and only after a login code has been issued. The bucket is
 * refilled to `now_ms` first, then credited, and never exceeds the burst. The
 * GLOBAL bucket is not refunded: it bounds the daemon's total signing work,
 * and an authenticated handshake did that work. An address the table no
 * longer holds is a no-op; one with an open connection cannot be reclaimed. */
void ratelimit_refund(ratelimit_t *r, const authd_addr_t *addr, uint64_t now_ms);

/* Like ratelimit_refund, but caps refunds per `handle` to
 * RATELIMIT_HANDLE_REFUND_MAX within RATELIMIT_HANDLE_REFUND_WINDOW_MS
 * (B-02 / F911). A NULL or empty handle is not refunded. */
void ratelimit_refund_for(ratelimit_t *r, const authd_addr_t *addr,
                          const uint8_t *handle, size_t handle_len, uint64_t now_ms);

/* Reclaims expired idle entries back to free slots using an in-place
 * two-pass swap-rehash (<= live SipHash calls, 0 when nothing expired, O(1)
 * stack) so open-addressing probe chains stay intact (AUTHD-F1, B-08). */
void ratelimit_sweep(ratelimit_t *r, uint64_t now_ms);

/* Connections currently counted for `addr`. For tests and for the log. */
uint32_t ratelimit_conns(const ratelimit_t *r, const authd_addr_t *addr);

/* The address's tokens in milli-tokens, as of its last update (no refill), or
 * 0 for an address the table does not hold. For tests. */
uint64_t ratelimit_tokens_milli(const ratelimit_t *r, const authd_addr_t *addr);

#endif /* MLDSA_AUTHD_RATELIMIT_H */
