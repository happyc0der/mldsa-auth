#!/usr/bin/env python3
"""V4-394 mutations: site-socket operator isolation (F419), admin recovery unlock (F436/F814), keygen fingerprint (F897).

Usage: mutate_v216.py <repo> <ID>

  Local API (apps/authd/localapi.c):
    RT1   h_revoke_tokens skips the operator check on site.sock (F419).
    LD1   h_list_devices skips the operator check on site.sock (F419).
    RLK1  h_recovery_issue never clears recovery lockout on admin.sock (F436).
    RLK2  h_recovery_issue clears recovery lockout on site.sock too (F814).

  CLI (apps/authd/client_cli.c):
    KFP1  cmd_client_keygen omits the fingerprint from stderr (F897).
"""
import sys, pathlib

LA = "apps/authd/localapi.c"
CC = "apps/authd/client_cli.c"

M = {
    "RT1": [(LA,
             "    /* F419: an operator's tokens are ended from admin.sock only, matching\n"
             "     * REVOKE-DEVICE (F171/F172), RECOVERY-ISSUE and RECOVERY-USE. */\n"
             "    if (!slot->is_admin) {",
             "    /* F419: an operator's tokens are ended from admin.sock only, matching\n"
             "     * REVOKE-DEVICE (F171/F172), RECOVERY-ISSUE and RECOVERY-USE. */\n"
             "    if (0 && !slot->is_admin) { /* MUTATION RT1 */")],
    "LD1": [(LA,
             "    /* F419: an operator's devices are listed from admin.sock only. */\n"
             "    if (!slot->is_admin) {",
             "    /* F419: an operator's devices are listed from admin.sock only. */\n"
             "    if (0 && !slot->is_admin) { /* MUTATION LD1 */")],
    "RLK1": [(LA,
              "    const int clear_lockout = slot->is_admin ? 1 : 0;",
              "    const int clear_lockout = 0; /* MUTATION RLK1 */")],
    "RLK2": [(LA,
              "    const int clear_lockout = slot->is_admin ? 1 : 0;",
              "    const int clear_lockout = 1; /* MUTATION RLK2 */")],
    "KFP1": [(CC,
              '    fprintf(stderr, "%s keygen: wrote %s (MLDSAEK1, mode 0600) and %s (fp=%s)\\n", prog, ek, pub, fp_hex);',
              '    fprintf(stderr, "%s keygen: wrote %s (MLDSAEK1, mode 0600) and %s\\n", prog, ek, pub); (void)fp_hex; /* MUTATION KFP1 */')],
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
