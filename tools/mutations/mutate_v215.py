#!/usr/bin/env python3
"""V4-385 mutations: rate-limit, event loop, clock, warn-throttle, and F910 config warning.

Usage: mutate_v215.py <repo> <ID>

  Rate limiter (apps/authd/ratelimit.c):
    RL1   IPv6 /48 secondary aggregate cap and bucket are skipped (B-01, F910).
    RL2   per-handle refund cap (32 per 10 s) is skipped (B-02, F911).
    RL3   idle-entry backward-shift sweep trigger is skipped (B-08).

  Event loop and clock (apps/authd/evloop.c, authd_clock.h):
    EV1   loopback TCP connection cap when a WS listener is present is skipped (B-04, F309).
    EV2   accept-refused-no-slot 1/s WARN throttle is bypassed (B-07, F913).
    EV3   paused listener accept_retry_ms is omitted from evloop_wait_ms (B-10).
    CK1   backward monotonic clock guard is skipped (B-09).

  Network warning throttles (apps/authd/authd_conn.c):
    WN1   refused-no-client-address 1/s WARN throttle is bypassed (B-07, F913).
    WN2   refused-rate-limited 1/s WARN throttle is bypassed (B-07, F913).
    WN3   server-hello-failed ledger-full 1/s WARN throttle is bypassed (B-07, F913).

  Configuration warning (apps/authd/authd_cli.c):
    AC1   rate_global_per_sec * handshake_timeout_ms > max_slots warning is skipped (B-01, F910).
"""
import sys, pathlib

RL = "apps/authd/ratelimit.c"
EV = "apps/authd/evloop.c"
CK = "apps/authd/authd_clock.h"
CN = "apps/authd/authd_conn.c"
AC = "apps/authd/authd_cli.c"

M = {
    "RL1": [(RL, "    if (addr->family == 6u && key_len == 8u) {\n        e48 = find_or_add_p48(r, key, now_ms);\n",
             "    if (0 && addr->family == 6u && key_len == 8u) { /* MUTATION RL1 */\n        e48 = find_or_add_p48(r, key, now_ms);\n")],
    "RL2": [(RL, "    if (slot->count >= RATELIMIT_HANDLE_REFUND_MAX) {\n",
             "    if (0 && slot->count >= RATELIMIT_HANDLE_REFUND_MAX) { /* MUTATION RL2 */\n")],
    "RL3": [(RL, "    if (walked >= 32u && sweep_due) {\n",
             "    if (0 && walked >= 32u && sweep_due) { /* MUTATION RL3 */\n")],
    "EV1": [(EV, "            if (ev->tcp_in_use >= tcp_cap) {\n",
             "            if (0 && ev->tcp_in_use >= tcp_cap) { /* MUTATION EV1 */\n")],
    "EV2": [(EV, "            if (!ev->refused_no_slot_logged || now_ms < ev->refused_no_slot_log_ms ||\n",
             "            if (1 || !ev->refused_no_slot_logged || now_ms < ev->refused_no_slot_log_ms || /* MUTATION EV2 */\n")],
    "EV3": [(EV, "            if (ev->listen_fd[i] >= 0 && ev->accept_retry_ms[i] != 0u) {\n",
             "            if (0 && ev->listen_fd[i] >= 0 && ev->accept_retry_ms[i] != 0u) { /* MUTATION EV3 */\n")],
    "CK1": [(CK, "    if (now_ms < *last_ms) {\n",
             "    if (0 && now_ms < *last_ms) { /* MUTATION CK1 */\n")],
    "WN1": [(CN, "        if (warn_may_say(&app->log_no_addr_seen, &app->log_no_addr_ms, app->now_ms)) {\n",
             "        if (1 || warn_may_say(&app->log_no_addr_seen, &app->log_no_addr_ms, app->now_ms)) { /* MUTATION WN1 */\n")],
    "WN2": [(CN, "        if (warn_may_say(&app->log_rate_seen, &app->log_rate_ms, app->now_ms)) {\n",
             "        if (1 || warn_may_say(&app->log_rate_seen, &app->log_rate_ms, app->now_ms)) { /* MUTATION WN2 */\n")],
    "WN3": [(CN, "            warn_may_say(&app->log_ledger_seen, &app->log_ledger_ms, app->now_ms)) {\n",
             "            1 || warn_may_say(&app->log_ledger_seen, &app->log_ledger_ms, app->now_ms)) { /* MUTATION WN3 */\n")],
    "AC1": [(AC, "        if (peak_slots > (uint64_t)cfg->max_slots) {\n",
             "        if (0 && peak_slots > (uint64_t)cfg->max_slots) { /* MUTATION AC1 */\n")],
}


def main():
    repo, mid = pathlib.Path(sys.argv[1]), sys.argv[2]
    if mid not in M:
        sys.exit("unknown mutation id: " + mid)
    texts = {}
    for path, old, new in M[mid]:
        t = texts.get(path, (repo / path).read_text())
        n = t.count(old)
        if n != 1:
            sys.exit(f"{mid}: expected exactly 1 occurrence in {path}, found {n}")
        texts[path] = t.replace(old, new, 1)
    for path, t in texts.items():
        (repo / path).write_text(t)
    print(f"{mid}: applied")


if __name__ == "__main__":
    main()
