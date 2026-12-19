#!/usr/bin/env python3
"""V4-384 mutations: leaked-key containment, rotation marker, overlap, ledger-full,
enroll-device typo guard, control-byte passphrase refusal, and rotation seal.

Usage: mutate_v214.py <repo> <ID>

  Leaked-key ticket invalidation and session close (store.c, authd_conn.c):
    LK1   token-dropping ROTATE omits invalidating the user's enroll tickets (F917).
    RC1   token-dropping ROTATE does not close concurrent sessions on the handle.

  Buffer overlap and ledger-full before sign (mldsa_wrap.c, session.c, handshake.c):
    OV1   mldsa_sign_ctx skips the sig_out/msg overlap check.
    OV2   mldsa_sign_ctx skips the sig_out/ctx overlap check.
    OV3   session_open skips the rec/pt_out overlap check.
    LF1   create_server_hello skips the ledger-full check before keygen/sign.

  Admin CLI, passphrase policy, and WASM rotation seal:
    TY1   enroll-device skips the count=0 typo guard when --create is absent (DEC3-05).
    PC1   passphrase policy accepts ASCII control characters (F903).
    CW1   ccw_seal_rotation_identity skips verifying the passphrase unlocks cur_ek (F902).

  Hardened .ek.next.leaked rotation marker (apps/authd/client_cli.c):
    LM1   re-offer ignores leak_mark > 0 from .ek.next.leaked.
    LM2   plain re-offer proceeds despite an unverifiable marker (leak_mark < 0).
    LM3   --key-leaked rotate skips writing .ek.next.leaked.
    LM4   login completing a late re-offer omits the mark == 2 warning (DEC3-11).
    LM5   leak_mark_read omits O_NOFOLLOW when opening .ek.next.leaked.
    LM6   leak_mark_read skips rejecting group/world-accessible marker modes (077).
"""
import sys, pathlib

ST = "apps/authd/store/store.c"
CN = "apps/authd/authd_conn.c"
MW = "src/crypto/mldsa_wrap.c"
SS = "src/protocol/session.c"
HS = "src/protocol/handshake.c"
AC = "apps/authd/authd_cli.c"
PP = "apps/authd/passphrase.c"
CW = "apps/authd/client_wasm.c"
CC = "apps/authd/client_cli.c"

M = {
    "LK1": [(ST, "        r = spend_outstanding_locked(s, uid, uid_len, handle, handle_len, 0, 1, now);\n",
             "        r = spend_outstanding_locked(s, uid, uid_len, handle, handle_len, 0, 0 /* MUTATION LK1 */, now);\n")],
    "RC1": [(CN, "        (void)authd_app_close_handle_except(app, c->handle, c->handle_len, slot);\n",
             "        (void)slot; /* MUTATION RC1 */\n")],
    "OV1": [(MW, "        (ranges_overlap(sig_out, MLDSA_SIGNATURE_MAX_BYTES, msg, msg_len) ||\n",
             "        (0 /* MUTATION OV1 */ ||\n")],
    "OV2": [(MW, "         ranges_overlap(sig_out, MLDSA_SIGNATURE_MAX_BYTES, ctx, ctx_len))) {\n",
             "         0 /* MUTATION OV2 */)) {\n")],
    "OV3": [(SS, "    if (ranges_overlap(rec, rec_len, pt_out, writable)) {\n",
             "    if (0 && ranges_overlap(rec, rec_len, pt_out, writable)) { /* MUTATION OV3 */\n")],
    "LF1": [(HS, "        if (!have_free) {\n",
             "        if (0 && !have_free) { /* MUTATION LF1 */\n")],
    "TY1": [(AC, '        } else if (strcmp(lresp, "OK count=0\\nEND\\n") == 0) {\n',
             '        } else if (0 && strcmp(lresp, "OK count=0\\nEND\\n") == 0) { /* MUTATION TY1 */\n')],
    "PC1": [(PP, "            v = PP_CONTROL;\n",
             "            /* MUTATION PC1 */\n")],
    "CW1": [(CW, "    if (ks != KEYFILE_OK) {\n",
             "    if (0 && ks != KEYFILE_OK) { /* MUTATION CW1 */\n")],
    "LM1": [(CC, "    const int leak = a.key_leaked || leak_mark > 0;\n",
             "    const int leak = a.key_leaked; /* MUTATION LM1 */\n")],
    "LM2": [(CC, "    if (reoffer && leak_mark < 0 && !a.key_leaked) {\n",
             "    if (0 && reoffer && leak_mark < 0 && !a.key_leaked) { /* MUTATION LM2 */\n")],
    "LM3": [(CC, "    if (a.key_leaked && leak_mark <= 0 && leak_mark_write(next_path, next_digest, reoffer) != 0) {\n",
             "    if (0 && a.key_leaked && leak_mark <= 0 && leak_mark_write(next_path, next_digest, reoffer) != 0) { /* MUTATION LM3 */\n")],
    "LM4": [(CC, "            } else if (mark == 2) {\n",
             "            } else if (0 && mark == 2) { /* MUTATION LM4 */\n")],
    "LM5": [(CC, "    const int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);\n",
             "    const int fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK /* MUTATION LM5 */);\n")],
    "LM6": [(CC, "    if (st.st_uid != geteuid() || (st.st_mode & 077) != 0) {\n",
             "    if (st.st_uid != geteuid() /* MUTATION LM6 */) {\n")],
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
