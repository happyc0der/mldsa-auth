#!/usr/bin/env python3
"""V4-401 mutations: dual-word live sentinel in handshake_ctx_t (F148),
mldsa_keypair_load validation (F893), and canonical CLI [fault=...] codes
plus ServerHello-EOF hint (F451).

Usage: mutate_v222.py <repo> <ID>

    LR1   drop ctx_is_live check in handshake_initiator_init (F148).
    LR2   drop ctx_is_live check in responder_init_impl (F148).
    KL1   drop length check in mldsa_keypair_load (F893).
    KL2   drop pk/sk overlap check in mldsa_keypair_load (F893).
    FC1   drop closed-before-server-hello hint in client_cli.c (F451).
    FC2   drop [fault=cannot-connect] in authd_cli.c (F451).
"""
import sys, pathlib

HS = "src/protocol/handshake.c"
MW = "src/crypto/mldsa_wrap.c"
CL = "apps/authd/client_cli.c"
AC = "apps/authd/authd_cli.c"

M = {
    "LR1": [(HS,
             "                                            const uint8_t *peer_id, size_t peer_id_len) {\n"
             "    if (ctx == NULL) {\n"
             "        return HANDSHAKE_ERR_INVALID_ARG;\n"
             "    }\n"
             "    if (ctx_is_live(ctx)) {\n",
             "                                            const uint8_t *peer_id, size_t peer_id_len) {\n"
             "    if (ctx == NULL) {\n"
             "        return HANDSHAKE_ERR_INVALID_ARG;\n"
             "    }\n"
             "    if (0 && ctx_is_live(ctx)) { /* MUTATION LR1 */\n")],
    "LR2": [(HS,
             "                                              handshake_pending_store_t *pending) {\n"
             "    if (ctx == NULL) {\n"
             "        return HANDSHAKE_ERR_INVALID_ARG;\n"
             "    }\n"
             "    if (ctx_is_live(ctx)) {\n",
             "                                              handshake_pending_store_t *pending) {\n"
             "    if (ctx == NULL) {\n"
             "        return HANDSHAKE_ERR_INVALID_ARG;\n"
             "    }\n"
             "    if (0 && ctx_is_live(ctx)) { /* MUTATION LR2 */\n")],
    "KL1": [(MW,
             "    if (pk_len != MLDSA_PUBLIC_KEY_BYTES || sk_len != MLDSA_SECRET_KEY_BYTES) {\n",
             "    if (0 && (pk_len != MLDSA_PUBLIC_KEY_BYTES || sk_len != MLDSA_SECRET_KEY_BYTES)) { /* MUTATION KL1 */\n")],
    "KL2": [(MW,
             "        ranges_overlap(pk, pk_len, sk, sk_len)) {\n",
             "        0) { /* MUTATION KL2: drop pk/sk overlap check */\n")],
    "FC1": [(CL,
             "        if (sh_eof) {\n",
             "        if (0 && sh_eof) { /* MUTATION FC1 */\n")],
    "FC2": [(AC,
             "    if (st != LOCALCLI_OK) {\n        if (st == LOCALCLI_ERR_CONNECT) {\n",
             "    if (st != LOCALCLI_OK) {\n        if (0 && st == LOCALCLI_ERR_CONNECT) { /* MUTATION FC2 */\n")],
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
