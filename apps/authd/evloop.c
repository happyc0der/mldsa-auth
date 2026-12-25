#include "evloop.h"

#include <errno.h>
#include <poll.h>
#include <string.h>
#include <unistd.h>

#include <sodium.h>

#include "authd_log.h"
#include "listener.h"

/* One read per readable slot per iteration. Bounded so a fast peer cannot
 * monopolise the loop: fairness across slots matters more than throughput on
 * any one of them. */
#define READ_CHUNK 4096u

int evloop_init(evloop_t *ev, authd_slot_t *slots, size_t n_slots,
                uint32_t handshake_timeout_ms, uint32_t idle_timeout_ms,
                evloop_on_frame_fn on_frame, evloop_on_close_fn on_close, void *user)
{
    /* The pool's own maximum is enforced HERE, at registration, which is what
     * makes the poll array's bound unreachable by contract rather than by
     * coincidence (F62). The daemon cannot exceed it -- authd_config.c parses
     * max_slots against AUTHD_SLOTS_MAX -- but a test or a future tool can. */
    if (ev == NULL || slots == NULL || n_slots == 0u || n_slots > AUTHD_SLOTS_MAX ||
        on_frame == NULL) {
        return -1;
    }
    memset(ev, 0, sizeof *ev);
    ev->slots = slots;
    ev->n_slots = n_slots;
    ev->slot_cap = n_slots;
    ev->handshake_timeout_ms = handshake_timeout_ms;
    ev->idle_timeout_ms = idle_timeout_ms;
    ev->on_frame = on_frame;
    ev->on_close = on_close;
    ev->user = user;
    for (size_t i = 0; i < n_slots; i++) {
        memset(&slots[i], 0, sizeof slots[i]);
        slots[i].fd = -1;
        slots[i].state = SLOT_FREE;
        slots[i].index = i;
        conn_io_reset(&slots[i].io);
    }
    for (size_t i = 0; i < AUTHD_MAX_LISTENERS; i++) {
        ev->listen_fd[i] = -1;
        ev->listen_kind[i] = SLOT_KIND_PROTO;
        ev->listen_is_admin[i] = 0;
        ev->listen_ws[i] = 0;
        ev->listen_proxy[i] = 0;
        ev->listen_n_allow[i] = 0u;
    }
    return 0;
}

int evloop_set_on_addr(evloop_t *ev, evloop_on_addr_fn on_addr)
{
    if (ev == NULL || on_addr == NULL) {
        return -1;
    }
    ev->on_addr = on_addr;
    return 0;
}

void evloop_note_time(evloop_t *ev, uint64_t now_ms)
{
    if (ev != NULL && now_ms > ev->late_ms) {
        ev->late_ms = now_ms;
    }
}

int evloop_set_clock(evloop_t *ev, evloop_clock_fn clock, void *ctx)
{
    if (ev == NULL || clock == NULL) {
        return -1;
    }
    ev->clock = clock;
    ev->clock_ctx = ctx;
    return 0;
}

int evloop_set_slot_cap(evloop_t *ev, size_t cap)
{
    if (ev == NULL || cap == 0u || cap > ev->n_slots) {
        return -1;
    }
    ev->slot_cap = cap;
    return 0;
}

void evloop_set_pre_hello_timeout(evloop_t *ev, uint32_t ms)
{
    if (ev != NULL) {
        ev->pre_hello_timeout_ms = ms;
    }
}

void evloop_set_pre_hello_evict(evloop_t *ev, uint32_t grace_ms)
{
    if (ev != NULL) {
        ev->pre_hello_evict_grace_ms = grace_ms;
    }
}

void evloop_set_idle_step(evloop_t *ev, evloop_has_idle_work_fn has_work,
                          evloop_on_idle_step_fn step)
{
    if (ev != NULL) {
        ev->has_idle_work = has_work;
        ev->on_idle_step = step;
    }
}

int evloop_set_local(evloop_t *ev, authd_slot_t *local_slots, size_t n_local_slots,
                     evloop_on_line_fn on_line)
{
    if (ev == NULL || local_slots == NULL || n_local_slots == 0u ||
        n_local_slots > AUTHD_LOCAL_SLOTS_MAX || on_line == NULL) {
        return -1;
    }
    ev->local_slots = local_slots;
    ev->n_local_slots = n_local_slots;
    ev->on_line = on_line;
    for (size_t i = 0; i < n_local_slots; i++) {
        memset(&local_slots[i], 0, sizeof local_slots[i]);
        local_slots[i].fd = -1;
        local_slots[i].state = SLOT_FREE;
        local_slots[i].kind = SLOT_KIND_LOCAL;
        local_slots[i].index = i;
        conn_io_reset(&local_slots[i].io);
        conn_io_set_mode(&local_slots[i].io, CONN_IO_MODE_LINE);
    }
    return 0;
}

size_t evloop_local_active(const evloop_t *ev)
{
    return (ev == NULL) ? 0u : ev->local_in_use;
}

int evloop_add_local_listener(evloop_t *ev, int fd, const uid_t *allow, size_t n_allow, int is_admin)
{
    if (ev == NULL || fd < 0 || ev->n_listeners >= AUTHD_MAX_LISTENERS ||
        ev->local_slots == NULL || ev->on_line == NULL ||
        n_allow > LISTENER_MAX_ALLOW || (n_allow > 0u && allow == NULL)) {
        return -1;
    }
    const size_t i = ev->n_listeners;
    ev->listen_fd[i] = fd;
    ev->listen_kind[i] = SLOT_KIND_LOCAL;
    ev->listen_is_admin[i] = is_admin ? 1 : 0;
    ev->listen_ws[i] = 0;
    ev->listen_n_allow[i] = n_allow;
    for (size_t j = 0; j < n_allow; j++) {
        ev->listen_allow[i][j] = allow[j];
    }
    ev->n_listeners++;
    return 0;
}

static int add_proto_listener(evloop_t *ev, int fd, const uid_t *allow, size_t n_allow,
                              int is_ws, int proxy_v2)
{
    if (ev == NULL || fd < 0 || ev->n_listeners >= AUTHD_MAX_LISTENERS ||
        n_allow > LISTENER_MAX_ALLOW || (n_allow > 0u && allow == NULL)) {
        return -1;
    }
    const size_t i = ev->n_listeners;
    ev->listen_fd[i] = fd;
    ev->listen_kind[i] = SLOT_KIND_PROTO;
    ev->listen_is_admin[i] = 0;
    ev->listen_ws[i] = is_ws ? 1 : 0;
    ev->listen_proxy[i] = (is_ws && proxy_v2) ? 1 : 0;
    ev->listen_n_allow[i] = n_allow;
    for (size_t j = 0; j < n_allow; j++) {
        ev->listen_allow[i][j] = allow[j];
    }
    ev->n_listeners++;
    return 0;
}

int evloop_add_listener(evloop_t *ev, int fd, uid_t require_uid)
{
    if (require_uid == (uid_t)-1) {
        return add_proto_listener(ev, fd, NULL, 0u, 0, 0);
    }
    const uid_t one[1] = { require_uid };
    return add_proto_listener(ev, fd, one, 1u, 0, 0);
}

int evloop_add_ws_listener(evloop_t *ev, int fd, const uid_t *allow, size_t n_allow,
                           int proxy_v2)
{
    return add_proto_listener(ev, fd, allow, n_allow, 1, proxy_v2);
}

size_t evloop_active(const evloop_t *ev)
{
    return (ev == NULL) ? 0u : ev->in_use;
}

size_t evloop_pending_replies(const evloop_t *ev)
{
    if (ev == NULL) {
        return 0u;
    }
    size_t n = 0u;
    for (int pool = 0; pool < 2; pool++) {
        const authd_slot_t *arr = (pool == 0) ? ev->slots : ev->local_slots;
        const size_t cap = (pool == 0) ? ev->n_slots : ev->n_local_slots;
        if (arr == NULL) {
            continue;
        }
        for (size_t i = 0; i < cap; i++) {
            const authd_slot_t *s = &arr[i];
            if (s->state != SLOT_FREE && conn_io_pending(&s->io) > 0u) {
                n++;
            }
        }
    }
    return n;
}

int evloop_drained(const evloop_t *ev)
{
    if (ev == NULL || !ev->stopping) {
        return 0;
    }
    /* Both pools (V4-137, F219). A handler queues its reply and the loop
     * writes it on its next turn, so a stop that looked at the protocol pool
     * alone ended the loop with a site or admin reply still unsent. A local
     * connection cannot hold the stop for ever: one with nothing queued is
     * closed on the next turn, and one whose peer will not read goes at its
     * deadline like any other. */
    return ev->in_use == 0u && ev->local_in_use == 0u;
}

void evloop_close_slot(evloop_t *ev, authd_slot_t *s)
{
    if (ev == NULL || s == NULL || s->state == SLOT_FREE) {
        return;
    }
    if (ev->on_close != NULL) {
        ev->on_close(ev->user, s);
    }
    if (s->fd >= 0) {
        (void)close(s->fd);
        s->fd = -1;
    }
    /* Wipe before the slot is handed to the next connection: the buffers held
     * handshake messages and decrypted records. */
    const int local = (s->kind == SLOT_KIND_LOCAL);
    conn_io_reset(&s->io);
    if (local) {
        conn_io_set_mode(&s->io, CONN_IO_MODE_LINE);   /* the mode is the pool's, not the connection's */
    }
    /* A PROTO slot's mode is the LISTENER's and is re-applied on the next
     * accept, so nothing is restored here -- conn_io_reset above has already
     * zeroed the WebSocket state, which is what must not survive a slot. */
    s->state = SLOT_FREE;
    if (++ev->next_slot_gen == 0u) { ev->next_slot_gen = 1u; }
    s->gen = ev->next_slot_gen;
    s->deadline_ms = 0;
    s->hs_deadline_ms = 0;
    s->reply_not_before_ms = 0;
    s->opened_ms = 0;
    s->user = NULL;
    s->is_admin = 0;
    s->addr_settled = 0;
    s->addr_admitted = 0;
    const int was_tcp = s->from_tcp;
    s->from_tcp = 0;
    s->established = 0;
    s->frame_seen = 0;
    s->held = 0;
    s->peer.uid = (uid_t)-1;
    s->peer.pid = 0;
    if (local) {
        if (ev->local_in_use > 0u) { ev->local_in_use--; }
    } else {
        if (was_tcp && ev->tcp_in_use > 0u) { ev->tcp_in_use--; }
        if (ev->in_use > 0u) { ev->in_use--; }
    }
}

void evloop_close_all(evloop_t *ev)
{
    if (ev == NULL) {
        return;
    }
    for (size_t i = 0; i < ev->n_slots; i++) {
        if (ev->slots[i].state != SLOT_FREE) {
            evloop_close_slot(ev, &ev->slots[i]);
        }
    }
    for (size_t i = 0; i < ev->n_local_slots; i++) {
        if (ev->local_slots[i].state != SLOT_FREE) {
            evloop_close_slot(ev, &ev->local_slots[i]);
        }
    }
}

void evloop_stop(evloop_t *ev)
{
    if (ev == NULL) {
        return;
    }
    ev->stopping = 1;
    /* Connections with nothing queued go now; the rest flush first. */
    for (size_t i = 0; i < ev->n_slots; i++) {
        if (ev->slots[i].state == SLOT_ACTIVE) {
            ev->slots[i].state = SLOT_DRAINING;
        }
    }
    for (size_t i = 0; i < ev->n_local_slots; i++) {
        if (ev->local_slots[i].state == SLOT_ACTIVE) {
            ev->local_slots[i].state = SLOT_DRAINING;
        }
    }
}

static authd_slot_t *take_slot(evloop_t *ev, slot_kind_t kind)
{
    authd_slot_t *pool = (kind == SLOT_KIND_LOCAL) ? ev->local_slots : ev->slots;
    const size_t n = (kind == SLOT_KIND_LOCAL) ? ev->n_local_slots : ev->slot_cap;
    for (size_t i = 0; i < n; i++) {
        if (pool[i].state == SLOT_FREE) {
            return &pool[i];
        }
    }
    return NULL;
}

/* The slot a new connection on listener `li` may have, or NULL.
 *
 * F421: one local slot is kept for the ADMINISTRATIVE listener. The site and
 * the administrative socket share the local pool, and a site holding every
 * slot -- a PING on each inside the idle timeout frees none -- kept an
 * administrator from being served at all; root's only remedy was to stop the
 * site. So a site connection may not take the LAST free local slot while an
 * administrative listener is registered. An administrator may take any.
 * A one-slot pool has nothing to reserve and is left as it was. */
static authd_slot_t *take_slot_for(evloop_t *ev, size_t li)
{
    const slot_kind_t kind = ev->listen_kind[li];
    authd_slot_t *s = take_slot(ev, kind);
    if (s == NULL) {
        return NULL;
    }
    /* B-04 / F309: when a WebSocket (proxy-facing) listener is registered,
     * cap concurrent loopback TCP slots at max(1, min(16, slot_cap / 4)) so
     * local unprivileged processes cannot starve proxied browser logins. */
    if (kind == SLOT_KIND_PROTO && !ev->listen_ws[li]) {
        int has_ws = 0;
        for (size_t i = 0; i < ev->n_listeners; i++) {
            if (ev->listen_kind[i] == SLOT_KIND_PROTO && ev->listen_ws[i] && ev->listen_fd[i] >= 0) {
                has_ws = 1;
                break;
            }
        }
        if (has_ws) {
            size_t tcp_cap = ev->slot_cap / 4u;
            if (tcp_cap > 16u) { tcp_cap = 16u; }
            if (tcp_cap == 0u) { tcp_cap = 1u; }
            if (ev->tcp_in_use >= tcp_cap) {
                return NULL;
            }
        }
        return s;
    }
    if (kind != SLOT_KIND_LOCAL || ev->listen_is_admin[li] || ev->n_local_slots < 2u) {
        return s;
    }
    int has_admin = 0;
    for (size_t i = 0; i < ev->n_listeners; i++) {
        if (ev->listen_kind[i] == SLOT_KIND_LOCAL && ev->listen_is_admin[i] && ev->listen_fd[i] >= 0) {
            has_admin = 1;
        }
    }
    if (!has_admin) {
        return s;
    }
    size_t free_slots = 0;
    for (size_t i = 0; i < ev->n_local_slots; i++) {
        if (ev->local_slots[i].state == SLOT_FREE) {
            free_slots++;
        }
    }
    return (free_slots >= 2u) ? s : NULL;
}

/* F746, F750: may this refusal be written? At most once an interval for one
 * uid on one listener; see EVLOOP_PEER_REJECT_UIDS. */
int evloop_peer_reject_may_say(evloop_t *ev, size_t li, uint64_t uid, uint64_t now_ms)
{
    if (ev == NULL || li >= (size_t)AUTHD_MAX_LISTENERS) {
        return 1;                      /* F759: nothing to remember it in; said */
    }
    size_t oldest = 0;
    for (size_t i = 0; i < (size_t)EVLOOP_PEER_REJECT_UIDS; i++) {
        if (ev->peer_reject[li][i].used && ev->peer_reject[li][i].uid == uid) {
            if (now_ms - ev->peer_reject[li][i].said_ms < (uint64_t)EVLOOP_PEER_REJECT_LOG_MS) {
                return 0;
            }
            ev->peer_reject[li][i].said_ms = now_ms;
            return 1;
        }
        if (!ev->peer_reject[li][i].used) {
            oldest = i;
            break;
        }
        if (ev->peer_reject[li][i].said_ms < ev->peer_reject[li][oldest].said_ms) {
            oldest = i;
        }
    }
    if (ev->peer_reject[li][oldest].used &&
        now_ms - ev->peer_reject[li][oldest].said_ms < (uint64_t)EVLOOP_PEER_REJECT_LOG_MS) {
        return 0;                      /* every place was used within the interval */
    }
    ev->peer_reject[li][oldest].used = 1;
    ev->peer_reject[li][oldest].uid = uid;
    ev->peer_reject[li][oldest].said_ms = now_ms;
    return 1;
}

static int listener_tcp_capped(const evloop_t *ev, size_t li)
{
    if (ev->listen_kind[li] != SLOT_KIND_PROTO || ev->listen_ws[li]) {
        return 0;
    }
    int has_ws = 0;
    for (size_t i = 0; i < ev->n_listeners; i++) {
        if (ev->listen_kind[i] == SLOT_KIND_PROTO && ev->listen_ws[i] && ev->listen_fd[i] >= 0) {
            has_ws = 1;
            break;
        }
    }
    if (!has_ws) {
        return 0;
    }
    size_t tcp_cap = ev->slot_cap / 4u;
    if (tcp_cap > 16u) { tcp_cap = 16u; }
    if (tcp_cap == 0u) { tcp_cap = 1u; }
    return ev->tcp_in_use >= tcp_cap;
}

/* F910: find the oldest active, unestablished PROTO slot that has not yet
 * delivered any frame and has aged at least pre_hello_evict_grace_ms.
 * Prefers slots with no pending outbound write; ties break by lowest index. */
static authd_slot_t *find_pre_hello_victim(evloop_t *ev, uint64_t now_ms)
{
    if (ev->pre_hello_evict_grace_ms == 0u) {
        return NULL;
    }
    const uint64_t grace = (uint64_t)ev->pre_hello_evict_grace_ms;
    authd_slot_t *victim_idle = NULL;
    authd_slot_t *victim_any = NULL;
    for (size_t i = 0; i < ev->slot_cap; i++) {
        authd_slot_t *cand = &ev->slots[i];
        if (cand->kind != SLOT_KIND_PROTO || cand->state != SLOT_ACTIVE ||
            cand->established || cand->frame_seen) {
            continue;
        }
        if (now_ms < cand->opened_ms || now_ms - cand->opened_ms < grace) {
            continue;
        }
        if (victim_any == NULL || cand->opened_ms < victim_any->opened_ms) {
            victim_any = cand;
        }
        if (conn_io_pending(&cand->io) == 0u) {
            if (victim_idle == NULL || cand->opened_ms < victim_idle->opened_ms) {
                victim_idle = cand;
            }
        }
    }
    return (victim_idle != NULL) ? victim_idle : victim_any;
}

static void accept_ready(evloop_t *ev, size_t li, uint64_t now_ms)
{
    for (unsigned taken = 0; taken < EVLOOP_ACCEPT_BURST; taken++) {   /* F306 */
        if (ev->stopping) {
            return;
        }
        const slot_kind_t kind = ev->listen_kind[li];
        /* V4-205, F282: a LOCAL peer is not accepted while the local pool is
         * full; it stays in the listener's queue and is taken when a slot is
         * released. It used to be accepted and closed at once, which is right
         * for a stranger on the protocol listener and wrong for the site: the
         * daemon is single-threaded, a recovery KDF holds it for 0.1 s, and
         * every site request that arrived beyond the pool in that time was
         * answered with a closed connection -- a 503 to somebody's browser. */
        if (kind == SLOT_KIND_LOCAL && take_slot_for(ev, li) == NULL) {
            return;
        }
        int cfd = -1;
        listener_peer_t peer;
        const listener_status_t st = listener_accept_ex(ev->listen_fd[li],
                                                        ev->listen_n_allow[li] ? ev->listen_allow[li] : NULL,
                                                        ev->listen_n_allow[li], &cfd, &peer);
        if (st == LISTENER_AGAIN) {
            return;
        }
        /* accept() itself succeeded, so a run of its failures is over and
         * the next one is said again -- whatever becomes of this peer. F341:
         * one the uid rule turns away, below, used to leave the run going. */
        if (st == LISTENER_OK || st == LISTENER_ERR_PEER) {
            ev->accept_failing[li] = 0;
        }
        if (st == LISTENER_ERR_PEER) {
            ev->closed_peer++;
            /* F450: which uid, and on which listener -- a bare event told
             * an operator nothing about which allowlist was wrong. */
            const char *which = (ev->listen_kind[li] != SLOT_KIND_LOCAL) ? "proxy"
                                : ev->listen_is_admin[li] ? "admin" : "site";
            if (evloop_peer_reject_may_say(ev, li, (peer.uid != (uid_t)-1) ? (uint64_t)peer.uid : UINT64_MAX,
                                           now_ms)) {   /* F746, F750 */
                authd_log_peer(AUTHD_LOG_WARN, "listener-peer-rejected",
                               peer.uid != (uid_t)-1, (unsigned long)peer.uid, which);
            }
            continue;
        }
        if (st != LISTENER_OK) {
            /* F205: accept() itself failed -- out of descriptors, in every
             * case seen. Said once per run of failures, counted every time,
             * and the listener is left out of the poll set for a moment: it
             * stays readable, so polling it at once would spin. */
            ev->accept_failed++;
            if (!ev->accept_failing[li]) {
                ev->accept_failing[li] = 1;
                authd_log_event(AUTHD_LOG_WARN, "accept-failed");
            }
            ev->accept_retry_ms[li] = now_ms + (uint64_t)EVLOOP_ACCEPT_RETRY_MS;
            return;
        }
        authd_slot_t *s = take_slot_for(ev, li);
        if (s == NULL && kind == SLOT_KIND_PROTO && !listener_tcp_capped(ev, li) &&
            take_slot(ev, SLOT_KIND_PROTO) == NULL) {
            authd_slot_t *victim = find_pre_hello_victim(ev, now_ms);
            if (victim != NULL) {
                const size_t vidx = victim->index;
                evloop_close_slot(ev, victim);
                ev->evicted_pre_hello++;
                if (!ev->evicted_pre_hello_logged || now_ms < ev->evicted_pre_hello_log_ms ||
                    now_ms - ev->evicted_pre_hello_log_ms >= (uint64_t)EVLOOP_REFUSE_LOG_MS) {
                    ev->evicted_pre_hello_logged = 1;
                    ev->evicted_pre_hello_log_ms = now_ms;
                    authd_log_slot(AUTHD_LOG_WARN, "evicted-pre-hello", vidx);
                }
                s = take_slot_for(ev, li);
            }
        }
        if (s == NULL) {
            /* The PROTOCOL pool is full (a local peer was not accepted at
             * all: F282, above). Refusing is the correct behaviour for a
             * stranger at capacity: closing at once is cheaper for us than
             * for the peer, and nothing is allocated. */
            (void)close(cfd);
            ev->refused_no_slot++;
            if (!ev->refused_no_slot_logged || now_ms < ev->refused_no_slot_log_ms ||
                now_ms - ev->refused_no_slot_log_ms >= (uint64_t)EVLOOP_REFUSE_LOG_MS) {
                ev->refused_no_slot_logged = 1;
                ev->refused_no_slot_log_ms = now_ms;
                authd_log_event(AUTHD_LOG_WARN, "accept-refused-no-slot");
            }
            continue;
        }
        conn_io_reset(&s->io);
        conn_io_set_mode(&s->io, (kind == SLOT_KIND_LOCAL) ? CONN_IO_MODE_LINE
                                 : (ev->listen_ws[li] ? CONN_IO_MODE_WS : CONN_IO_MODE_FRAME));
        conn_io_set_proxy(&s->io, ev->listen_proxy[li]);
        s->fd = cfd;
        if (++ev->next_slot_gen == 0u) { ev->next_slot_gen = 1u; }
        s->gen = ev->next_slot_gen;
        ev->last_accept_li = li;   /* F307 */
        s->addr_settled = 0;
        s->addr_admitted = 0;
        s->from_tcp = (kind == SLOT_KIND_PROTO && !ev->listen_ws[li]) ? 1 : 0;
        s->frame_seen = 0;
        s->held = 0;
        s->hs_deadline_ms = 0u;
        s->reply_not_before_ms = 0u;
        s->kind = kind;
        s->state = SLOT_ACTIVE;
        s->opened_ms = now_ms;
        s->user = NULL;
        if (kind == SLOT_KIND_LOCAL) {
            s->peer = peer;
            s->is_admin = ev->listen_is_admin[li];
            /* The local API is not a handshake: it gets the idle deadline from
             * the first moment, so a site process that connects and says
             * nothing cannot hold a slot indefinitely. */
            s->deadline_ms = (ev->idle_timeout_ms > 0u) ? now_ms + (uint64_t)ev->idle_timeout_ms : 0u;
            ev->local_in_use++;
            ev->local_accepted++;
            authd_log_slot(AUTHD_LOG_INFO, "local-accepted", s->index);
        } else {
            if (ev->handshake_timeout_ms > 0u) {
                s->hs_deadline_ms = now_ms + (uint64_t)ev->handshake_timeout_ms;
                if (ev->pre_hello_timeout_ms > 0u) {
                    const uint32_t ph = (ev->pre_hello_timeout_ms < ev->handshake_timeout_ms)
                                            ? ev->pre_hello_timeout_ms
                                            : ev->handshake_timeout_ms;
                    s->deadline_ms = now_ms + (uint64_t)ph;
                } else {
                    s->deadline_ms = s->hs_deadline_ms;
                }
            } else {
                s->deadline_ms = 0u;
                s->hs_deadline_ms = 0u;
            }
            if (s->from_tcp) { ev->tcp_in_use++; }
            ev->in_use++;
            ev->accepted++;
            authd_log_slot(AUTHD_LOG_INFO, "accepted", s->index);
            if (s->from_tcp) {
                static const authd_addr_t loopback = { 4u, { 127u, 0u, 0u, 1u } };
                conn_io_set_peer_addr(&s->io, &loopback);
                s->addr_settled = 1;
                if (ev->on_addr != NULL && ev->on_addr(ev->user, s) == EV_ACTION_CLOSE) {
                    ev->closed_refused_addr++;
                    evloop_close_slot(ev, s);
                    continue;
                }
            }
        }
    }
}

/* Reads once, feeds the reassembler, dispatches every complete frame.
 * Returns 0 to keep the slot, -1 to close it. */
/* Serves every complete frame (or line) already in the slot's input buffer,
 * until one leaves a reply queued. Called after a read, and -- V4-54, F127 --
 * after a reply finishes going out: a peer that sent two frames in one write
 * has the second here already and, waiting for its reply, will send nothing
 * more, so waiting for another read left it unserved until its deadline. */
static void serve_buffered(evloop_t *ev, authd_slot_t *s, uint64_t now_ms)
{
    for (;;) {
        const uint8_t *payload = NULL;
        size_t len = 0;
        const int have = (s->kind == SLOT_KIND_LOCAL)
                             ? conn_io_next_line(&s->io, &payload, &len)
                             : conn_io_next_frame(&s->io, &payload, &len);
        if (!have) {
            break;
        }
        if (s->kind == SLOT_KIND_PROTO && !s->frame_seen) {
            s->frame_seen = 1;
            if (!s->established && s->hs_deadline_ms != 0u) {
                s->deadline_ms = s->hs_deadline_ms;
                s->hs_deadline_ms = 0u;
            }
        }
        const ev_action_t act = (s->kind == SLOT_KIND_LOCAL)
                                    ? ev->on_line(ev->user, s, payload, len)
                                    : ev->on_frame(ev->user, s, payload, len);
        if (s->kind == SLOT_KIND_LOCAL) {
            conn_io_consume_line(&s->io);
        } else {
            conn_io_consume_frame(&s->io);
        }
        /* A frame was served: re-arm the idle deadline -- but on a PROTO slot
         * only once the handshake has completed. Before that the handshake
         * deadline set at accept stands: re-arming it on every frame let a
         * peer that sends a ClientHello, then frames that never complete the
         * handshake, hold the slot past handshake_timeout_ms, by up to
         * idle_timeout_ms per frame. */
        if (s->kind == SLOT_KIND_LOCAL || s->established) {
            s->deadline_ms = (ev->idle_timeout_ms > 0u) ? now_ms + (uint64_t)ev->idle_timeout_ms : 0u;
            if (s->reply_not_before_ms != 0u && s->deadline_ms != 0u &&
                s->deadline_ms <= s->reply_not_before_ms) {
                s->deadline_ms = s->reply_not_before_ms + 1000u;
            }
            s->hs_deadline_ms = 0u;
        }
        if (act == EV_ACTION_CLOSE) {
            s->state = SLOT_DRAINING;
            break;
        }
        /* Half-duplex: if a reply is queued, stop consuming input until it has
         * gone out. Otherwise a peer that pipelines could make us queue over an
         * unsent reply (conn_io_queue would return BUSY) or buffer unboundedly.
         * F760: once the peer's Close has been read its echo is pending
         * until the end, and is not a reply to wait for: it waits for them. */
        if (s->held) {
            break;
        }
        if (conn_io_ws_ended(&s->io) ? conn_io_out_unsent(&s->io) > 0u : conn_io_pending(&s->io) > 0u) {
            break;
        }
    }
    /* F342: dropping a served frame reads the header behind it, and one that
     * can never be a frame poisons the connection there. Said and counted
     * here, as it is when the bytes arrive in a read of their own; a reply
     * already queued is flushed first. It used to wait, silently, for one
     * more byte from the peer or for the deadline. */
    if (s->state == SLOT_ACTIVE && s->io.failed) {
        ev->closed_protocol++;
        authd_log_slot_detail(AUTHD_LOG_WARN, "closed-protocol", s->index,
                              conn_io_status_name(CONN_IO_ERR_PROTOCOL));
        s->state = SLOT_DRAINING;
    }
}

/* V4-184, F261: the peer's Close ends the connection. Its echo (and any
 * reply still queued) is flushed and the slot closed, as RFC 6455 7.1.1
 * asks of the server. The slot used to stay ACTIVE, reading and
 * discarding, until the peer hung up or a deadline fired -- and held its
 * address's connection count for as long.
 *
 * F760 (V4-358): but not while a request that arrived AHEAD of the Close
 * is still unserved. Two requests and a Close in one read: the first was
 * served, its reply queued, and the slot set to drain with the second
 * still in the buffer, never to be answered -- where the same bytes in two
 * reads answered both. Such a slot stays ACTIVE until the reply has gone
 * and the rest has been served; the echo is written after the last reply. */
static void ws_ended_settle(authd_slot_t *s)
{
    if (s->state != SLOT_ACTIVE || !conn_io_ws_ended(&s->io)) {
        return;
    }
    /* F768: an unsent reply is reason enough. Whether a request is buffered
     * behind it made no difference that anything could see (with none, the
     * slot drained one write later), so the question is not asked. */
    if (conn_io_out_unsent(&s->io) > 0u) {
        return;                          /* what is buffered is served when the reply has gone */
    }
    s->state = SLOT_DRAINING;
}

static int slot_readable(evloop_t *ev, authd_slot_t *s, uint64_t now_ms)
{
    uint8_t buf[READ_CHUNK];
    /* V4-54 (F127): never more than the input buffer has room for. A peer that
     * pipelines can have one frame's tail and the next frame's head in a
     * single read, and a whole chunk pushed into a nearly full buffer was
     * refused as an overflow: two back-to-back maximum frames closed the
     * connection. No room at all cannot happen while the loop polls for input
     * (a full buffer holds a complete frame, served before input is polled
     * again), and is refused as before if it ever does. */
    const size_t room = conn_io_in_room(&s->io);
    if (room == 0u) {
        ev->closed_protocol++;
        authd_log_slot_detail(AUTHD_LOG_WARN, "closed-protocol", s->index,
                              conn_io_status_name(CONN_IO_ERR_OVERFLOW));
        return -1;
    }
    ssize_t n;
    do {
        n = read(s->fd, buf, (room < sizeof buf) ? room : sizeof buf);
    } while (n < 0 && errno == EINTR);

    if (n == 0) {
        return -1;                       /* peer closed */
    }
    if (n < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            return 0;
        }
        return -1;
    }

    const conn_io_status_t cs = conn_io_push(&s->io, buf, (size_t)n);
    sodium_memzero(buf, sizeof buf);
    if (cs != CONN_IO_OK) {
        /* F766 (V4-359): the address first, if this read settled it. A
         * proxy's preamble and the client's request are two writes that the
         * first read finds together, a new connection having waited a turn
         * to be accepted; when the request behind the preamble was refused
         * (a bad upgrade, which any client can send), the connection was
         * closed here, before the limiter had been told of it and before a
         * line had named its address: refusals that cost their sender
         * nothing and that the journal could not attribute.
         *
         * F772 (V4-361): only a preamble that was READ. One that was
         * refused has settled too, and V4-359 asked about it: a peer that
         * sent no preamble at all was logged as a preamble with no client
         * address, the two lines the runbook tells apart.
         *
         * F774: and the limiter's answer is acted on, as it is below. A
         * refusal it queued (the 429) is written and counted as its
         * refusal; V4-359 dropped it and counted a protocol failure. */
        if (!s->addr_settled && conn_io_proxy_settled(&s->io) && !conn_io_proxy_refused(&s->io)) {
            s->addr_settled = 1;
            if (ev->on_addr != NULL && ev->on_addr(ev->user, s) == EV_ACTION_CLOSE) {
                ev->closed_refused_addr++;
                s->state = SLOT_DRAINING;   /* flush the refusal, then close */
                return 0;
            }
        }
        ev->closed_protocol++;
        authd_log_slot_detail(AUTHD_LOG_WARN, "closed-protocol", s->index, conn_io_status_name(cs));
        return -1;
    }

    /* The client address is decided the instant the PROXY preamble settles --
     * before the upgrade is answered, and therefore before
     * handshake_responder_create_server_hello() spends a signature on a probe.
     * §7.3 assigns that cost to the rate limiter by name; a limiter that acted
     * on the ClientHello would already have paid it. */
    if (!s->addr_settled && conn_io_proxy_settled(&s->io)) {
        s->addr_settled = 1;
        if (ev->on_addr != NULL && ev->on_addr(ev->user, s) == EV_ACTION_CLOSE) {
            ev->closed_refused_addr++;
            s->state = SLOT_DRAINING;   /* flush the refusal, then close */
            return 0;
        }
    }

    serve_buffered(ev, s, now_ms);
    ws_ended_settle(s);                  /* F261, F760 */
    return 0;
}

/* Returns 0 to keep the slot, -1 to close it. */
static int slot_writable(evloop_t *ev, authd_slot_t *s)
{
    const size_t pending = conn_io_pending(&s->io);
    if (pending == 0u) {
        return (s->state == SLOT_DRAINING) ? -1 : 0;
    }
    ssize_t n;
    do {
        n = write(s->fd, conn_io_pending_ptr(&s->io), pending);
    } while (n < 0 && errno == EINTR);

    if (n < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            return 0;                    /* partial send resumes next iteration */
        }
        return -1;
    }
    conn_io_sent(&s->io, (size_t)n);
    if (conn_io_pending(&s->io) == 0u && s->state == SLOT_DRAINING) {
        return -1;                       /* everything flushed; close */
    }
    (void)ev;
    return 0;
}

int evloop_wait_ms(const evloop_t *ev, uint64_t now_ms, int cap_ms)
{
    if (ev == NULL || cap_ms <= 0) {
        return (cap_ms < 0) ? 0 : cap_ms;
    }
    if (ev->has_idle_work != NULL && ev->has_idle_work(ev->user)) {
        return 0;
    }
    uint64_t wait = (uint64_t)cap_ms;
    for (int pool = 0; pool < 2; pool++) {
        const authd_slot_t *arr = (pool == 0) ? ev->slots : ev->local_slots;
        const size_t n = (pool == 0) ? ev->n_slots : ev->n_local_slots;
        if (arr == NULL) {
            continue;
        }
        for (size_t i = 0; i < n; i++) {
            const authd_slot_t *s = &arr[i];
            if (s->state == SLOT_FREE) {
                continue;
            }
            if (s->reply_not_before_ms != 0u) {
                const uint64_t rleft = (s->reply_not_before_ms > now_ms) ? s->reply_not_before_ms - now_ms : 0u;
                if (rleft < wait) {
                    wait = rleft;
                }
            }
            if (s->deadline_ms == 0u || s->held) {
                continue;
            }
            const uint64_t left = (s->deadline_ms > now_ms) ? s->deadline_ms - now_ms : 0u;
            if (left < wait) {
                wait = left;
            }
        }
    }
    /* B-10: wake when a paused listener's accept_retry_ms backoff ends. */
    if (!ev->stopping) {
        for (size_t i = 0; i < ev->n_listeners; i++) {
            if (ev->listen_fd[i] >= 0 && ev->accept_retry_ms[i] != 0u) {
                const uint64_t left = (ev->accept_retry_ms[i] > now_ms) ? ev->accept_retry_ms[i] - now_ms : 0u;
                if (left < wait) {
                    wait = left;
                }
            }
        }
    }
    return (int)wait;
}

int evloop_run_once(evloop_t *ev, int poll_timeout_ms, uint64_t now_ms)
{
    if (ev == NULL) {
        return -1;
    }
    ev->late_ms = 0u;                /* F619: a handler's note is for its own iteration */
    /* Poll set, rebuilt each iteration from the slot table (the only source of
     * truth). Both arrays are static and sized from the compile-time maximum,
     * so a full pool costs no stack and no allocation. */
    static struct pollfd all[AUTHD_MAX_LISTENERS + AUTHD_SLOTS_POLL_MAX];
    size_t npfd = 0;
    size_t listener_count = 0;

    if (!ev->stopping) {
        for (size_t i = 0; i < ev->n_listeners; i++) {
            if (ev->listen_fd[i] >= 0) {
                all[npfd].fd = ev->listen_fd[i];
                /* A listener whose accept() just failed keeps its place in
                 * the set (the indices below are listener indices) and asks
                 * for nothing until its retry time. */
                /* Nor does a local listener while the local pool is full
                 * (F282): it stays readable, and polling it would spin. */
                const int local_full = ev->listen_kind[i] == SLOT_KIND_LOCAL &&
                                       take_slot_for(ev, i) == NULL;   /* F421: per listener */
                all[npfd].events = (now_ms < ev->accept_retry_ms[i] || local_full) ? 0 : POLLIN;
                if ((all[npfd].events == POLLIN || (local_full && now_ms >= ev->accept_retry_ms[i])) &&
                    ev->accept_retry_ms[i] != 0u) {
                    ev->accept_retry_ms[i] = 0u;
                }
                all[npfd].revents = 0;
                npfd++;
                listener_count++;
            }
        }
    }

    /* Both pools are polled in ONE set. slot_ref[] remembers which pool each
     * pollfd came from, so a bug here cannot silently stop serving one of
     * them -- the mixed-kind test exists for exactly this. */
    static authd_slot_t *slot_ref[AUTHD_SLOTS_POLL_MAX];
    static uint64_t slot_gen_ref[AUTHD_SLOTS_POLL_MAX];
    size_t nspfd = 0;

    for (int pool = 0; pool < 2; pool++) {
        authd_slot_t *arr = (pool == 0) ? ev->slots : ev->local_slots;
        const size_t n = (pool == 0) ? ev->n_slots : ev->n_local_slots;
        /* Each pool is bounded by ITS OWN maximum, so a full protocol pool can
         * never consume the local pool's share of the set (F62). With the
         * array now sized from the sum and both maxima enforced at
         * registration, this is belt to those braces -- and it is the half a
         * test can actually observe. */
        const size_t pool_max = (pool == 0) ? AUTHD_SLOTS_MAX : AUTHD_LOCAL_SLOTS_MAX;
        size_t taken = 0;
        if (arr == NULL) {
            continue;
        }
        for (size_t i = 0; i < n && taken < pool_max; i++) {
            authd_slot_t *s = &arr[i];
            if (s->state == SLOT_FREE || s->fd < 0) {
                continue;
            }
            /* F549: held local slot is driven by on_idle_step(). */
            if (s->held) {
                continue;
            }
            /* F156: skip paced slots completely so POSIX POLLHUP on a
             * disconnected peer cannot busy-spin poll() with events == 0. */
            if (s->reply_not_before_ms != 0u) {
                if (now_ms < s->reply_not_before_ms) {
                    continue;
                }
                s->reply_not_before_ms = 0u;
            }
            if (s->state == SLOT_DRAINING && conn_io_pending(&s->io) == 0u) {
                evloop_close_slot(ev, s);   /* nothing left to flush */
                continue;
            }
            short events = 0;
            if (conn_io_pending(&s->io) > 0u) {
                events |= POLLOUT;          /* half-duplex: finish the reply first */
            } else if (s->state == SLOT_ACTIVE) {
                events |= POLLIN;
            }
            all[npfd + nspfd].fd = s->fd;
            all[npfd + nspfd].events = events;
            all[npfd + nspfd].revents = 0;
            slot_gen_ref[nspfd] = s->gen;
            slot_ref[nspfd] = s;
            nspfd++;
            taken++;
        }
    }

    const size_t total = npfd + nspfd;
    const int idle_work = (ev->has_idle_work != NULL && ev->has_idle_work(ev->user));
    const int eff_timeout = idle_work ? 0 : poll_timeout_ms;
    int rc = 0;
    if (total > 0u) {
        rc = poll(all, (nfds_t)total, eff_timeout);
        if (rc < 0 && errno == EINTR) {
            /* F399: a signal ends this turn. poll() was called again with the
             * WHOLE timeout, so a SIGTERM 300 ms into a one-second wait was
             * acted on a second later, a watchdog ping due at the end of the
             * interrupted wait went out a period late, and signals arriving
             * faster than the timeout kept an idle loop in here. The caller
             * reads its flags and works out the next wait; nothing was read
             * from `all`, so there is nothing to serve. */
            return 0;
        }
        if (rc < 0) {
            return -1;
        }
    }
    /* F224: poll() may have slept for the whole timeout, and `now_ms` was
     * read before it. Everything below happens NOW. */
    if (ev->clock != NULL) {
        now_ms = ev->clock(ev->clock_ctx);
    }

    int activity = 0;

    /* F728 (V4-351): slots whose deadline has passed and that have nothing
     * to say this turn are given back BEFORE anything is accepted. The sweep
     * at the end of this function closes exactly these; it ran after the
     * accept, so with every slot held by connections past their deadline
     * the arrival that woke the loop was refused for want of a slot, and
     * the slots were freed a moment later for the one after it. A slot with
     * something to read or write this turn is left to be served and judged
     * by that sweep as before: nothing here changes which connections are
     * closed, only when in the turn. */
    for (size_t i = 0; i < nspfd; i++) {
        authd_slot_t *s = slot_ref[i];
        if (s->state != SLOT_FREE && s->deadline_ms != 0u && now_ms >= s->deadline_ms &&
            all[npfd + i].revents == 0) {
            ev->closed_deadline++;
            authd_log_slot(AUTHD_LOG_INFO, "closed-deadline", s->index);
            evloop_close_slot(ev, s);
            activity++;
        }
    }

    /* F307: in turn, starting after the listener that accepted last. They
     * were always served in registration order, site before admin, and both
     * draw on the local pool: with the pool full and the site's queue never
     * empty, every freed slot went to the site and authd_admin waited in its
     * queue for as long as the site was busy. */
    for (size_t k = 0; k < listener_count; k++) {
        const size_t i = (ev->last_accept_li + 1u + k) % listener_count;
        if ((all[i].revents & POLLIN) != 0) {
            accept_ready(ev, i, now_ms);
            activity++;
        }
    }

    for (size_t i = 0; i < nspfd; i++) {
        authd_slot_t *s = slot_ref[i];
        if (s->state == SLOT_FREE || s->gen != slot_gen_ref[i]) {
            continue;
        }
        const short re = all[npfd + i].revents;
        if (re == 0) {
            continue;
        }
        activity++;
        int closed = 0;

        /* A hang-up with a reply still pending is a write attempt too (V4-56,
         * F129). macOS reports a peer that has gone as POLLHUP alone -- no
         * POLLOUT, no POLLERR -- and the branch below closes on POLLHUP only
         * when nothing is pending, so such a slot was kept and poll() returned
         * at once on every turn until its deadline. The write settles it: a
         * peer that has gone answers EPIPE and the slot closes; one that only
         * half-closed still gets its reply. */
        if ((re & POLLOUT) != 0 || ((re & POLLHUP) != 0 && conn_io_pending(&s->io) > 0u)) {
            if (slot_writable(ev, s) < 0) {
                evloop_close_slot(ev, s);
                closed = 1;
            } else if (s->state == SLOT_ACTIVE &&
                       (conn_io_ws_ended(&s->io) ? conn_io_out_unsent(&s->io) == 0u
                                                 : conn_io_pending(&s->io) == 0u)) {
                serve_buffered(ev, s, now_ms);   /* the reply has gone (F127) */
                ws_ended_settle(s);              /* F760: and that was the last of them */
            }
        }
        if (!closed && (re & POLLIN) != 0) {
            if (slot_readable(ev, s, now_ms) < 0) {
                evloop_close_slot(ev, s);
                closed = 1;
            }
        }
        if (!closed && (re & (POLLERR | POLLNVAL)) != 0) {
            evloop_close_slot(ev, s);
            closed = 1;
        }
        /* F308: not while there was input to read this turn. A hang-up
         * arrives together with whatever the peer sent first, and one turn
         * reads one chunk: a request longer than that, from a peer that
         * wrote it and closed, was dropped with its tail unread, where a
         * shorter one was served. The read that finds nothing left returns
         * end-of-file and closes the slot then. */
        if (!closed && (re & POLLHUP) != 0 && (re & POLLIN) == 0 && conn_io_pending(&s->io) == 0u) {
            evloop_close_slot(ev, s);
        }
    }

    /* F549: advance one incremental idle step (e.g. online backup) after
     * serving ready sockets so other requests interleave cleanly. */
    if (ev->has_idle_work != NULL && ev->has_idle_work(ev->user) &&
        ev->on_idle_step != NULL) {
        ev->on_idle_step(ev->user, now_ms);
        activity++;
    }

    /* F619, F623 (V4-332): time a handler blocked for is charged to NO
     * connection. A handler that outlasted the iteration said until when
     * (evloop_note_time); the daemon read nothing and wrote nothing in
     * between, so every armed deadline moves on by that much. V4-330 moved
     * only the deadlines re-armed after the handler: a connection served
     * earlier in the same iteration, its reply still queued, was closed on
     * the next turn all the same, and so was a handshake in flight. */
    const uint64_t deaf_ms = (ev->late_ms > now_ms) ? ev->late_ms - now_ms : 0u;
    /* deadlines last, so a frame served this iteration has already re-armed */
    for (int pool = 0; pool < 2; pool++) {
        authd_slot_t *arr = (pool == 0) ? ev->slots : ev->local_slots;
        const size_t n = (pool == 0) ? ev->n_slots : ev->n_local_slots;
        if (arr == NULL) {
            continue;
        }
        for (size_t i = 0; i < n; i++) {
            authd_slot_t *s = &arr[i];
            if (s->state == SLOT_FREE || s->deadline_ms == 0u) {
                continue;
            }
            if (s->held) {
                continue;
            }
            /* Checked BEFORE it is moved (F630, V4-333): a deadline that had
             * passed when this iteration began was passed while the daemon
             * was serving, and a handler that then blocked for longer than
             * it was overdue used to carry it back into the future. */
            if (now_ms >= s->deadline_ms) {
                ev->closed_deadline++;
                authd_log_slot(AUTHD_LOG_INFO, "closed-deadline", s->index);
                evloop_close_slot(ev, s);
                activity++;
                continue;
            }
            s->deadline_ms += deaf_ms;
            if (s->hs_deadline_ms != 0u) {
                s->hs_deadline_ms += deaf_ms;
            }
        }
    }

    return activity;
}
