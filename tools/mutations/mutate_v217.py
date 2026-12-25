#!/usr/bin/env python3
"""V4-396 mutations: loopback TCP rate limiting (F309), configurable pin_floor_us (F288),
deterministic draining pending_replies (F609), and per-handle daily rotation cap (F644).

Usage: mutate_v217.py <repo> <ID>

    LT1   skip loopback TCP on_addr call in evloop.c (F309).
    PF1   skip extended app->pin_floor_ns wait loop in authd_conn.c (F288).
    PF2   accept pin_floor_us < 10 in authd_config.c (F288).
    PR1   make evloop_pending_replies return 0 in evloop.c (F609).
    RC1   disable max_rotations_per_day enforcement in authd_conn.c (F644).
    RC2   remove bounded cap for AUTHMSG_FLAG_ROTATE_DROP_TOKENS in authd_conn.c (F644).
"""
import sys, pathlib

EV = "apps/authd/evloop.c"
CN = "apps/authd/authd_conn.c"
CF = "apps/authd/authd_config.c"

M = {
    "LT1": [(EV, "                if (ev->on_addr != NULL && ev->on_addr(ev->user, s) == EV_ACTION_CLOSE) {\n",
             "                if (0 && ev->on_addr != NULL && ev->on_addr(ev->user, s) == EV_ACTION_CLOSE) { /* MUTATION LT1 */\n")],
    "PF1": [(CN, "        if (app->pin_floor_ns > (uint64_t)AUTHD_PIN_FLOOR_NS) {\n",
             "        if (0 && app->pin_floor_ns > (uint64_t)AUTHD_PIN_FLOOR_NS) { /* MUTATION PF1 */\n")],
    "PF2": [(CF, "            r = parse_u32(v, vn, AUTHD_PIN_FLOOR_US_MIN, AUTHD_PIN_FLOOR_US_MAX, &cfg.pin_floor_us);\n",
             "            r = parse_u32(v, vn, 0u, AUTHD_PIN_FLOOR_US_MAX, &cfg.pin_floor_us); /* MUTATION PF2 */\n")],
    "PR1": [(EV, "    return n;\n}\n\nint evloop_drained",
             "    return (n & 0u); /* MUTATION PR1 */\n}\n\nint evloop_drained")],
    "RC1": [(CN, "    if (app->max_rotations_per_day > 0u) {\n",
             "    if (0 && app->max_rotations_per_day > 0u) { /* MUTATION RC1 */\n")],
    "RC2": [(CN, "        if (drop_tokens) {\n            cap += 4u;\n        }\n",
             "        if (drop_tokens) { /* MUTATION RC2 */\n            cap = UINT64_MAX;\n        }\n")],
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
