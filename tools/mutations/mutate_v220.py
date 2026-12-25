#!/usr/bin/env python3
"""V4-399 mutations: pre-ClientHello timeout and silent-slot eviction (F910),
decoupled replay ledger sizing and post-verify per-handle login rate limit
(F911).

Usage: mutate_v220.py <repo> <ID>

    PH1   skip pre_hello_timeout_ms arming on accept (F910).
    PH2   do not promote deadline_ms to hs_deadline_ms on first frame (F910).
    PH3   skip grace_ms age guard in pre-ClientHello eviction (F910).
    PH4   evict active slot even when frame_seen == 1 (F910).
    HL1   skip post-verify per-handle login rate limit check (F911).
    HL2   emit AUTHMSG_ERR_REJECTED instead of AUTHMSG_ERR_RATE_LIMITED (F911).
    HL3   drop AUTHMSG_ERR_RATE_LIMITED from CC_ERR_UNANSWERED handling (F911).
    RL3   ignore explicit replay_ledger_slots in authd_config_effective_ledger_cap (F911).
"""
import sys, pathlib

EV = "apps/authd/evloop.c"
CN = "apps/authd/authd_conn.c"
CC = "apps/authd/client_core.c"
CF = "apps/authd/authd_config.c"

M = {
    "PH1": [(EV,
             "                if (ev->pre_hello_timeout_ms > 0u) {\n",
             "                if (0 && ev->pre_hello_timeout_ms > 0u) { /* MUTATION PH1 */\n")],
    "PH2": [(EV,
             "            if (!s->established && s->hs_deadline_ms != 0u) {\n"
             "                s->deadline_ms = s->hs_deadline_ms;\n",
             "            if (0 && !s->established && s->hs_deadline_ms != 0u) { /* MUTATION PH2 */\n"
             "                s->deadline_ms = s->hs_deadline_ms;\n")],
    "PH3": [(EV,
             "        if (now_ms < cand->opened_ms || now_ms - cand->opened_ms < grace) {\n",
             "        if (0 && (now_ms < cand->opened_ms || now_ms - cand->opened_ms < grace)) { /* MUTATION PH3 */\n")],
    "PH4": [(EV,
             "        if (cand->kind != SLOT_KIND_PROTO || cand->state != SLOT_ACTIVE ||\n"
             "            cand->established || cand->frame_seen) {\n",
             "        if (cand->kind != SLOT_KIND_PROTO || cand->state != SLOT_ACTIVE ||\n"
             "            cand->established) { /* MUTATION PH4 */\n")],
    "HL1": [(CN,
             "    if (!login_rate_allow(app, c->handle, c->handle_len)) {\n",
             "    if (0 && !login_rate_allow(app, c->handle, c->handle_len)) { /* MUTATION HL1 */\n")],
    "HL2": [(CN,
             "        return close_with_error(slot, c, AUTHMSG_ERR_RATE_LIMITED);\n",
             "        return close_with_error(slot, c, AUTHMSG_ERR_REJECTED); /* MUTATION HL2 */\n")],
    "HL3": [(CC,
             "                              err == AUTHMSG_ERR_RATE_LIMITED);\n",
             "                              0 && err == AUTHMSG_ERR_RATE_LIMITED); /* MUTATION HL3 */\n")],
    "RL3": [(CF,
             "    if (cfg->replay_ledger_slots != 0u) {\n"
             "        const size_t explicit_cap = (size_t)cfg->replay_ledger_slots;\n",
             "    if (0 && cfg->replay_ledger_slots != 0u) { /* MUTATION RL3 */\n"
             "        const size_t explicit_cap = (size_t)cfg->replay_ledger_slots;\n")],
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
