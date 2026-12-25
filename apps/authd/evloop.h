#ifndef MLDSA_AUTHD_EVLOOP_H
#define MLDSA_AUTHD_EVLOOP_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#include "authd_config.h"  /* AUTHD_SLOTS_MAX, AUTHD_LOCAL_SLOTS_MAX */
#include "conn_io.h"
#include "listener.h"

/*
 * The daemon's single-threaded poll() event loop and its fixed slot pool
 * (V4-8a).
 *
 * One thread, one loop, no locking anywhere -- which is how spec-v2 §6.3.6's
 * "confine a handshake context to one event loop" is satisfied by
 * construction rather than by discipline.
 *
 * Slots are a caller-provided array, allocated once at startup and never
 * grown. After evloop_init() the loop performs NO allocation at all: a
 * connection is a slot index, and running out of slots is a clean refusal
 * rather than memory pressure. Each slot carries ~24 KB of I/O buffers, so
 * the operator's max_slots is a memory budget they can compute.
 *
 * TIME IS AN ARGUMENT, not a syscall: evloop_run_once() takes `now_ms`. That
 * is what makes deadline behaviour testable exactly -- a test can prove a
 * connection is still alive one millisecond before its deadline and gone one
 * millisecond after, which a wall-clock test could only do flakily.
 *
 * One iteration can outlast its argument, though: `now_ms` is read before
 * poll(), and poll() may then sleep for the whole of `poll_timeout_ms`. A
 * caller whose timeout is not zero registers a clock with evloop_set_clock(),
 * and the loop asks it once, when poll() returns (F224). The loop still makes
 * no time syscall of its own, and a test that registers none keeps the clock
 * it passed.
 */

typedef enum {
    SLOT_FREE = 0,
    SLOT_ACTIVE,      /* reading frames / writing replies */
    SLOT_DRAINING     /* flush what is queued, then close */
} slot_state_t;

/* Which pool a slot belongs to, and therefore how its bytes are framed. */
typedef enum {
    SLOT_KIND_PROTO = 0,   /* framed: the handshake/record listeners */
    SLOT_KIND_LOCAL        /* line-oriented: the local API sockets (spec 8) */
} slot_kind_t;

typedef struct {
    int          fd;            /* -1 when free */
    slot_kind_t  kind;
    listener_peer_t peer;       /* LOCAL only: uid/pid, for the log (spec 8) */
    int          is_admin;      /* LOCAL only: which dispatch table applies */
    /* PROXY-v2 slots: whether the client address has been decided yet, and
     * whether admission counted a connection that must be given back.
     *
     * The ADDRESS itself is deliberately not here: it lives in conn_io, which
     * parsed it and which conn_io_reset already wipes on slot reuse. One copy
     * of a fact is one thing that can be stale; these two are pure slot
     * lifecycle, which is this struct's job. */
    int          addr_settled;
    int          addr_admitted;
    int          from_tcp;      /* PROTO only: accepted from a non-WS (loopback TCP) listener (B-04) */
    /* PROTO slots: the handshake has completed. Until it has, the handshake
     * deadline set at accept stands, and serving a frame does not re-arm it:
     * the idle deadline belongs to a live session only. */
    int          established;
    /* PROTO slots: at least one frame has been dispatched to on_frame, so the
     * shorter pre-ClientHello deadline no longer applies and the slot is no
     * longer eligible for silent pre-ClientHello eviction (F910). */
    int          frame_seen;
    /* LOCAL slots: request is in flight across loop turns (F549); slot is
     * skipped by poll() and deadline sweeps until cleared. */
    int          held;
    slot_state_t state;
    conn_io_t    io;
    uint64_t     deadline_ms;   /* absolute; 0 = none */
    uint64_t     hs_deadline_ms;/* absolute full handshake deadline; 0 = none (F910) */
    uint64_t     reply_not_before_ms; /* absolute earliest time to send reply; 0 = none (F156) */
    uint64_t     opened_ms;
    uint64_t     gen;           /* monotonic slot generation; prevents stale revents after reuse (F910) */
    size_t       index;
    void        *user;          /* V4-8b hangs the connection state machine here */
} authd_slot_t;

typedef enum {
    EV_ACTION_CONTINUE = 0,   /* keep the connection open */
    EV_ACTION_CLOSE           /* finish sending anything queued, then close */
} ev_action_t;

/* Called for each complete frame. The callback may queue exactly one reply
 * with conn_io_queue(&slot->io, ...). It must not block. */
typedef ev_action_t (*evloop_on_frame_fn)(void *user, authd_slot_t *slot,
                                          const uint8_t *payload, size_t len);

/* Called for each complete LF-terminated request line on a LOCAL slot. Same
 * contract as on_frame: queue at most one reply, never block. */
typedef ev_action_t (*evloop_on_line_fn)(void *user, authd_slot_t *slot,
                                         const uint8_t *line, size_t len);

/* Called once per PROXY-v2 slot, the moment the preamble settles and the
 * client address is therefore decided -- before the HTTP upgrade is answered
 * and long before any signature. Returning EV_ACTION_CLOSE refuses the
 * connection; anything the callback queued (an HTTP 429) is flushed first.
 *
 * The loop reports the event and takes no view: whether a missing address or a
 * spent token means refusal is policy, and policy lives with the log line that
 * explains it. */
typedef ev_action_t (*evloop_on_addr_fn)(void *user, authd_slot_t *slot);

/* Called once per iteration, when poll() has returned: the time NOW, on the
 * same clock as evloop_run_once()'s `now_ms`. Everything the iteration then
 * does -- a deadline set at accept, a frame served, the deadline sweep -- uses
 * the answer. */
typedef uint64_t (*evloop_clock_fn)(void *ctx);

/* Called when a slot is released, so V4-8b can wipe its handshake state. */
typedef void (*evloop_on_close_fn)(void *user, authd_slot_t *slot);

/* Optional incremental work hook (F549): when has_work returns non-zero, the
 * loop polls with timeout 0 and calls step() once per turn so other slots
 * keep being served while an incremental operation advances. */
typedef int  (*evloop_has_idle_work_fn)(void *user);
typedef void (*evloop_on_idle_step_fn)(void *user, uint64_t now_ms);

/* Four: the loopback/tunnel listener, the proxy-facing Unix socket, and the
 * two local-API sockets (site + admin). V4-8a sized this at 2 when only the
 * protocol listeners existed; the local API needs two more, and exceeding it
 * is a silent no-service rather than an error, so the number is stated here
 * next to what occupies it. */
#define AUTHD_MAX_LISTENERS 4u
/* F205: how long a listener whose accept() failed is left unpolled. */
#define EVLOOP_ACCEPT_RETRY_MS 100u
/* F746 (V4-355): a listener says `listener-peer-rejected` at most this
 * often. Every refused connection was a WARN line: a user in a socket's
 * group and not on its list wrote three thousand in a tenth of a second.
 * Each is still counted (closed_peer).
 *
 * F750 (V4-356): at most this often FOR ONE UID. The limit was the
 * listener's alone, so the same user's stream of refusals took the one
 * line a second and another uid refused on that socket -- the stranger an
 * operator would want to hear of -- was never named. Each listener
 * remembers the last EVLOOP_PEER_REJECT_UIDS uids it named; one it does not
 * remember is named at once, in the place of the one named longest ago,
 * unless every place was used within the interval: that many lines a
 * second for a listener is the bound. The count is in `stopped refused=`. */
#define EVLOOP_PEER_REJECT_LOG_MS 1000u
#define EVLOOP_PEER_REJECT_UIDS   8u
/* B-07 / F913: accept-refused-no-slot is emitted at most once per interval. */
#define EVLOOP_REFUSE_LOG_MS      1000u
/* F306: connections taken from ONE listener in one turn of the loop, accepted
 * or refused. The loop used to accept until the queue was empty; a peer that
 * refilled it as fast as it was emptied (refusals at a full pool cost it
 * nothing) kept the loop there, serving no slot, firing no deadline and
 * feeding no watchdog. The listener stays readable, so what is left is taken
 * on the next turn. It equals the smallest listen backlog the daemon uses
 * (the administrative socket's 16), so one turn can empty that queue. */
#define EVLOOP_ACCEPT_BURST 16u

/* Upper bound on slots the loop polls in one iteration. The two pools share
 * ONE poll set, so this is their SUM -- not the protocol pool's maximum.
 *
 * V4-9a wrote 4096 here: AUTHD_SLOTS_MAX, restated as a literal. That was
 * audit finding F62. The set is filled protocol-pool-first, so a daemon at
 * max_slots = 4096 with every protocol slot busy filled the array before it
 * reached the local pool, and the site could not EXCHANGE precisely when
 * logins were busiest -- the exact failure the separate pools exist to
 * prevent, reintroduced by the array that polls them. Latent only because the
 * default max_slots is 256; V4-12 raises capacity, so it stops being latent.
 *
 * DERIVED from the two maxima rather than restated, so a change to either
 * cannot leave this behind. The poll arrays are static and sized from it, so
 * the loop still allocates nothing at maximum capacity. */
#define AUTHD_SLOTS_POLL_MAX (AUTHD_SLOTS_MAX + AUTHD_LOCAL_SLOTS_MAX)   /* 4160 */

typedef struct {
    authd_slot_t *slots;         /* PROTO pool */
    size_t        n_slots;
    size_t        slot_cap;         /* remote slots in use at most; n_slots unless lowered (F207) */
    size_t        in_use;
    size_t        tcp_in_use;       /* PROTO slots currently held by non-WS TCP listeners (B-04) */

    /* The local API gets its OWN pool. Sharing one would let a burst of
     * handshakes occupy every slot and lock the site out of EXCHANGE -- the
     * site would be unable to complete a login precisely when logins are
     * busiest. Separate pools make that impossible rather than unlikely. */
    authd_slot_t *local_slots;
    size_t        n_local_slots;
    size_t        local_in_use;

    int         listen_fd[AUTHD_MAX_LISTENERS];
    slot_kind_t listen_kind[AUTHD_MAX_LISTENERS];
    int         listen_is_admin[AUTHD_MAX_LISTENERS];
    /* PROTO listeners only: whether the slot speaks WebSocket. It is a
     * conn_io MODE, not a slot kind -- the WS payload carries the same frame
     * stream, so everything downstream of conn_io is identical (spec §7.1). */
    int         listen_ws[AUTHD_MAX_LISTENERS];
    /* PROTO+WS listeners only: whether peers prepend a PROXY v2 preamble. */
    int         listen_proxy[AUTHD_MAX_LISTENERS];
    uid_t       listen_allow[AUTHD_MAX_LISTENERS][LISTENER_MAX_ALLOW];
    size_t      listen_n_allow[AUTHD_MAX_LISTENERS];
    size_t n_listeners;

    uint32_t handshake_timeout_ms;   /* deadline applied to a fresh connection */
    uint32_t pre_hello_timeout_ms;   /* shorter deadline until first frame; 0 = disabled (F910) */
    uint32_t pre_hello_evict_grace_ms; /* oldest silent pre-ClientHello eviction grace; 0 = disabled (F910) */
    uint32_t idle_timeout_ms;        /* deadline re-armed after each frame */

    int stopping;                    /* set by evloop_stop(): drain, accept no more */

    evloop_on_frame_fn on_frame;
    evloop_on_line_fn  on_line;
    evloop_on_addr_fn  on_addr;
    evloop_on_close_fn on_close;
    evloop_has_idle_work_fn has_idle_work;
    evloop_on_idle_step_fn  on_idle_step;
    void *user;

    evloop_clock_fn clock;           /* NULL: `now_ms` stands for the whole iteration */
    void *clock_ctx;
    uint64_t late_ms;                /* evloop_note_time(): a handler outlasted the iteration (F619) */

    /* counters for tests (selected totals logged on shutdown in authd_main.c) */
    uint64_t accepted;
    uint64_t refused_no_slot;
    uint64_t evicted_pre_hello;      /* silent pre-ClientHello slots evicted when pool full (F910) */
    uint64_t next_slot_gen;          /* monotonic generation counter for slot reuse (F910) */
    uint64_t closed_deadline;
    uint64_t closed_protocol;
    uint64_t closed_peer;
    uint64_t local_accepted;
    uint64_t closed_refused_addr;    /* refused by on_addr (Req 12 / the limiter) */
    uint64_t accept_failed;          /* accept() failed outright (F205) */

    /* F205: per listener, whether accept() is in a run of failures (so the
     * run is logged once) and when it is next polled. */
    int      accept_failing[AUTHD_MAX_LISTENERS];
    /* F746, F750: whom each listener last named as refused, and when.
     * `uid` is the kernel's, or (uint64_t)-1 where it gave none. */
    struct {
        int      used;
        uint64_t uid;
        uint64_t said_ms;
    } peer_reject[AUTHD_MAX_LISTENERS][EVLOOP_PEER_REJECT_UIDS];
    uint64_t accept_retry_ms[AUTHD_MAX_LISTENERS];
    /* B-07 / F913: interval throttle for accept-refused-no-slot and evicted-pre-hello. */
    int      refused_no_slot_logged;
    uint64_t refused_no_slot_log_ms;
    int      evicted_pre_hello_logged;
    uint64_t evicted_pre_hello_log_ms;
    /* F307: the listener a connection was last accepted on. The next turn
     * starts with the one after it, so a listener whose queue is never empty
     * cannot take every freed slot ahead of the others. */
    size_t   last_accept_li;
} evloop_t;

/* `slots` must have room for `n_slots` and outlive the loop. */
int evloop_init(evloop_t *ev, authd_slot_t *slots, size_t n_slots,
                uint32_t handshake_timeout_ms, uint32_t idle_timeout_ms,
                evloop_on_frame_fn on_frame, evloop_on_close_fn on_close, void *user);

/* Registers a framed listener (no peer check). At most AUTHD_MAX_LISTENERS. */
int evloop_add_listener(evloop_t *ev, int fd, uid_t require_uid);

/* As evloop_add_listener, but the accepted connections speak WebSocket: the
 * proxy-facing listener (spec §7.1). Frames, the on_frame callback and the
 * connection state machine are unchanged -- only the framing on the wire
 * differs, and conn_io hides it.
 *
 * `allow` is the uid allowlist the proxy must appear in (Req 11): empty
 * disables the check, which is what V4-10a shipped and what a development
 * socket wants. `proxy_v2` makes the daemon require a PROXY v2 preamble before
 * the upgrade (spec §7.2), which is what supplies the client address. */
int evloop_add_ws_listener(evloop_t *ev, int fd, const uid_t *allow, size_t n_allow,
                           int proxy_v2);

/* Attaches the address callback. Optional; without it a PROXY-v2 listener
 * still parses the preamble and simply admits everything. */
int evloop_set_on_addr(evloop_t *ev, evloop_on_addr_fn on_addr);

/* Registers the clock the loop asks after poll() returns (F224). Without one
 * a connection accepted late in a long poll() had its deadline counted from
 * before the poll began: up to a whole poll timeout was missing from its
 * handshake time, and a handshake timeout shorter than the poll timeout
 * refused logins by their arrival time alone. */
int evloop_set_clock(evloop_t *ev, evloop_clock_fn clock, void *ctx);

/* Tells the loop that a handler took long enough for the iteration's time to
 * be wrong (F619, V4-330): BACKUP, which copies the whole store inside one,
 * and the recovery commands, which run a slow hash. The deadlines the loop
 * keeps were counted from before it, so after a backup longer than the idle
 * timeout the connection that asked for it was already past its deadline,
 * and was closed on the next turn with its reply perhaps half written.
 * `now_ms` is on the same clock as evloop_run_once()'s; an earlier time than
 * one already noted is ignored, and what is noted lasts for the iteration it
 * was noted in. At the end of that iteration EVERY armed deadline is moved
 * on by the time the handler ran past the iteration's own (F623): the daemon
 * neither read nor wrote meanwhile, and that is no connection's doing.
 *
 * What this does NOT do (F629): a handshake that has its ServerHello is also
 * held in the pending ledger, whose lifetime is counted on the daemon's
 * clock, not the loop's deadlines. One that waited through a block longer
 * than handshake_timeout_ms keeps its connection and is then refused as
 * expired. And a deadline counts time the daemon was serving only (F630):
 * handlers that block one after another hold every deadline off for as long
 * as they go on. */
void evloop_note_time(evloop_t *ev, uint64_t now_ms);

/* Registers a LINE-oriented local-API listener: its connections come from the
 * local pool, are dispatched to on_line, and are accepted only from a uid in
 * `allow`. `is_admin` selects the dispatch table -- admin commands are absent
 * from the site table rather than refused by a flag (Req 11). */
int evloop_add_local_listener(evloop_t *ev, int fd, const uid_t *allow, size_t n_allow, int is_admin);

/* Attaches the local pool and the line callback. Both are required before a
 * local listener is added. */
/* Holds the remote pool to its first `cap` slots: beyond that a connection
 * is refused with accept-refused-no-slot as if the table were that size.
 * For a daemon with fewer descriptors than slots (F207). 1..n_slots. */
int evloop_set_slot_cap(evloop_t *ev, size_t cap);

/* Configures the shorter initial deadline applied to a PROTO slot before its
 * first frame is dispatched (F910). 0 disables (default). */
void evloop_set_pre_hello_timeout(evloop_t *ev, uint32_t ms);

/* Registers optional incremental work callbacks (F549). */
void evloop_set_idle_step(evloop_t *ev, evloop_has_idle_work_fn has_work,
                          evloop_on_idle_step_fn step);

/* Configures oldest-silent-slot eviction when the PROTO pool is full (F910).
 * Only ACTIVE PROTO slots with !established && !frame_seen and age >= grace_ms
 * are eligible. 0 disables (default). */
void evloop_set_pre_hello_evict(evloop_t *ev, uint32_t grace_ms);

int evloop_set_local(evloop_t *ev, authd_slot_t *local_slots, size_t n_local_slots,
                     evloop_on_line_fn on_line);

size_t evloop_local_active(const evloop_t *ev);

/* One iteration: poll, accept, read, dispatch frames, write, expire deadlines.
 * `poll_timeout_ms` is passed to poll() (-1 blocks). Returns the number of
 * slots that saw activity, or -1 on a fatal error. */
int evloop_run_once(evloop_t *ev, int poll_timeout_ms, uint64_t now_ms);

/* Begin a graceful drain: stop accepting, let queued writes flush, close
 * connections as they finish. evloop_drained() says when that is done. */
void evloop_stop(evloop_t *ev);

/* 1 once a drain has finished: evloop_stop() was called and no connection is
 * left in EITHER pool. The local pool counts (V4-137, F219): the daemon's
 * stop used to wait for the protocol pool alone, so a reply queued for the
 * site or for an operator was dropped when the loop ended. */
int evloop_drained(const evloop_t *ev);

size_t evloop_active(const evloop_t *ev);
/* Number of active or draining slots across both pools with unsent bytes queued
 * (logged on draining so shutdown tests can verify SIGTERM caught a reply). */
size_t evloop_pending_replies(const evloop_t *ev);
/* F746, F750: is this refusal of `uid` (UINT64_MAX: the kernel named none)
 * on listener `li` to be written? Records that it was, when it answers 1.
 * The loop's own; declared for the test, which cannot be eight users. */
int evloop_peer_reject_may_say(evloop_t *ev, size_t li, uint64_t uid, uint64_t now_ms);

/* F728 (V4-351): how long the caller may wait in evloop_run_once() before
 * something is due: `cap_ms`, or the time to the nearest armed deadline if
 * that is sooner, and 0 if one has passed. The daemon waited its whole
 * second whatever was due, so a connection past its deadline kept its slot
 * until the loop next woke, up to a second more than was configured. */
int evloop_wait_ms(const evloop_t *ev, uint64_t now_ms, int cap_ms);

/* Closes every slot (and calls on_close for each). Listeners are NOT closed
 * here -- the caller owns them. */
void evloop_close_all(evloop_t *ev);

/* Immediately releases one slot: wipes its buffers, closes its fd. */
void evloop_close_slot(evloop_t *ev, authd_slot_t *s);

#endif /* MLDSA_AUTHD_EVLOOP_H */
