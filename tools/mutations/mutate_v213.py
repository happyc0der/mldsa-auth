#!/usr/bin/env python3
"""V4-380 mutations: what five more reviews found (F894 to F914).

Usage: mutate_v213.py <repo> <ID>

  A program's own signatures (src/crypto/mldsa_wrap.c):
    SX1   mldsa_sign_ctx signs under no context: the handshake's signature.
    SX2   mldsa_verify_ctx checks under no context.
    SX3   mldsa_sign_ctx does not refuse an unusable context.
    SX4   mldsa_verify_ctx does not refuse one.

  What the daemon sends in a list, and where it writes a backup
  (apps/authd/localapi.c, localapi.h):
    LW1   a device's status is sent as the store gave it.
    LW2   a user's status, the same.
    LW3   an audit event, the same.
    LW4   BACKUP does not look at the name it is given.
    LW5   a status with nothing in it is sent as nothing.
    LW6   an '=' in a word is sent as it is.
    LW7   a name ending -shm is not one of the three.

  authd_admin (apps/authd/authd_cli.c, authd_config.c):
    RI1   recovery-issue sends --count as it was typed.
    RI2   recovery-issue takes any count up to 99.
    RI3   recovery-issue speaks of the codes after a refusal as well.
    FP1   --expect-fp is not compared.
    FP2   --expect-fp is compared as typed: capitals never match.
    FP3   the fingerprint is taken over one byte less than the key.
    FP4   --expect-fp of any length is taken.
    BK1   backup does not look at the name it is given.
    AU1   an admin_uids without 0 draws no warning.
    AU2   uids in admin_uids that cannot connect draw none.
    CF1   a configuration file its group can write draws no warning.
    CF2   the loader does not say that it read a file.
    CF3   the owner of the configuration file is not looked at.
    CF4   root is told of a file that is the service user's.
    AU3   the service's own uid in admin_uids is named with the rest.
    RW1   rewrap says nothing about a carriage return.

  The prompt and the policy (apps/authd/cli_prompt.c, passphrase.c):
    PS1   SIGUSR1 and SIGUSR2 are not caught during the prompt.
    PS2   SIGALRM and SIGPIPE are not.
    PS3   one of the four that was ignored before the prompt is caught.
    PR1   a run is looked for among ASCII letters and digits only.

Not here, and why. The 255-byte bound on a context: liboqs refuses a longer
one itself, so removing ours changes nothing a test can see.
sig_with_ctx_support: every liboqs this builds against has it. (The two
warnings that depend on who asks had no mutant when this was first written,
because a test could ask only as whoever ran it; authd_cli_config_warnings_as
takes the asker, and CF3, CF4 and AU3 are theirs.)
"""
import sys, pathlib
MW = "src/crypto/mldsa_wrap.c"
LA = "apps/authd/localapi.c"
LH = "apps/authd/localapi.h"
AC = "apps/authd/authd_cli.c"
CF = "apps/authd/authd_config.c"
PR = "apps/authd/cli_prompt.c"
PP = "apps/authd/passphrase.c"

M = {
    "SX1": [(MW, '                                              ctx, ctx_len, kp->secret_key);\n',
             '                                              NULL, 0 /* MUTATION SX1 */, kp->secret_key);\n')],
    "SX2": [(MW, '                                                ctx, ctx_len, public_key);\n',
             '                                                NULL, 0 /* MUTATION SX2 */, public_key);\n')],
    "SX3": [(MW, "    if (!ctx_usable(ctx, ctx_len)) {         /* no context: that is the handshake's signature */\n",
             '    if (0) { /* MUTATION SX3 */\n')],
    "SX4": [(MW, "    if (!ctx_usable(ctx, ctx_len)) {         /* no context: that is the handshake's check */\n",
             '    if (0) { /* MUTATION SX4 */\n')],

    "LW1": [(LA, "    list_word(status, st_word, sizeof st_word);       /* F895: a device's */\n",
             '    (void)snprintf(st_word, sizeof st_word, "%s", (status != NULL) ? status : "?"); /* MUTATION LW1 */\n')],
    "LW2": [(LA, "    list_word(status, st_word, sizeof st_word);       /* F895: a user's */\n",
             '    (void)snprintf(st_word, sizeof st_word, "%s", (status != NULL) ? status : "?"); /* MUTATION LW2 */\n')],
    "LW3": [(LA, '    list_word(event, ev_word, sizeof ev_word);        /* F895 */\n',
             '    (void)snprintf(ev_word, sizeof ev_word, "%s", (event != NULL) ? event : "?"); /* MUTATION LW3 */\n')],
    "LW4": [(LA, '    if (authd_backup_name_is_sidecar((const char *)path)) {\n',
             '    if (0) { /* MUTATION LW4 */\n')],
    "LW5": [(LA, '    if (n == 0u && cap > 1u) {\n        out[n++] = \'?\';\n',
             '    if (0) { /* MUTATION LW5 */\n        out[n++] = \'?\';\n')],
    "LW6": [(LA, "        out[n++] = (ch > 0x20u && ch <= 0x7eu && ch != '=') ? (char)ch : '.';\n",
             "        out[n++] = (ch > 0x20u && ch <= 0x7eu /* MUTATION LW6 */) ? (char)ch : '.';\n")],
    "LW7": [(LH, '    static const char *const ends[] = { "-journal", "-wal", "-shm" };\n',
             '    static const char *const ends[] = { "-journal", "-wal" /* MUTATION LW7 */ };\n')],

    "RI1": [(AC, '                argv[i + 1] = count_canon;\n',
             '                /* MUTATION RI1: the text as typed */\n')],
    "RI2": [(AC, '                if (demo_parse_u64(argv[i + 1], 1u, RECOVERY_CODES_MAX, &v) != 0) {\n',
             '                if (demo_parse_u64(argv[i + 1], 1u, 99u /* MUTATION RI2 */, &v) != 0) {\n')],
    "RI3": [(AC, '        if (rc == EX_OK) {\n            fprintf(stderr, "%s recovery-issue: these are shown once and kept nowhere. Whoever holds one can "\n',
             '        if (1) { /* MUTATION RI3 */\n            fprintf(stderr, "%s recovery-issue: these are shown once and kept nowhere. Whoever holds one can "\n')],
    "FP1": [(AC, '            if (strcmp(want, fp_hex) != 0) {\n',
             '            if (0) { /* MUTATION FP1 */\n')],
    "FP2": [(AC, "                want[i] = (ch >= 'A' && ch <= 'F') ? (char)(ch - 'A' + 'a') : ch;\n",
             '                want[i] = ch; /* MUTATION FP2 */\n')],
    "FP3": [(AC, '        (void)crypto_hash_sha256(fp, pk, sizeof pk);\n',
             '        (void)crypto_hash_sha256(fp, pk, sizeof pk - 1u); /* MUTATION FP3 */\n')],
    "FP4": [(AC, '        if (n != 2u * crypto_hash_sha256_BYTES) {\n',
             '        if (n == 0u) { /* MUTATION FP4 */\n')],
    "BK1": [(AC, '    if (authd_backup_name_is_sidecar(path)) {\n',
             '    if (0) { /* MUTATION BK1 */\n')],
    # Not `if (0)`: lists_root would then be set and never read, which
    # -Werror refuses, and a mutant that does not compile is not a kill.
    "AU1": [(AC, '            if (!lists_root) {\n',
             '            if (0 && !lists_root) { /* MUTATION AU1 */\n')],
    "AU2": [(AC, '                    if (cfg->admin_uids[i] != 0 && cfg->admin_uids[i] != me) {\n',
             '                    if (0) { /* MUTATION AU2 */\n'),
            (AC, '            } else if (others > 1u) {\n',
             '            } else if (0) { /* MUTATION AU2 */\n')],
    "CF1": [(AC, '        if ((cfg->file_mode & 022u) != 0u) {\n',
             '        if ((cfg->file_mode & 002u /* MUTATION CF1 */) != 0u) {\n')],
    "CF2": [(CF, '        out->file_seen = 1;\n',
             '        out->file_seen = 0; /* MUTATION CF2 */\n')],
    "CF3": [(AC, '        if (me != 0 && cfg->file_uid != 0 && cfg->file_uid != me) {\n',
             '        if (0) { /* MUTATION CF3 */\n')],
    "CF4": [(AC, '        if (me != 0 && cfg->file_uid != 0 && cfg->file_uid != me) {\n',
             '        if (cfg->file_uid != 0 && cfg->file_uid != me) { /* MUTATION CF4 */\n')],
    "AU3": [(AC, '                    if (cfg->admin_uids[i] != 0 && cfg->admin_uids[i] != me) {\n',
             '                    if (cfg->admin_uids[i] != 0) { /* MUTATION AU3 */\n')],
    "RW1": [(AC, "    if (lb > 0u && pb[lb - 1u] == '\\r') {\n",
             '    if (0) { /* MUTATION RW1 */\n')],

    "PS1": [(PR, '                              SIGUSR1, SIGUSR2, SIGALRM, SIGPIPE,\n',
             '                              /* MUTATION PS1 */ SIGALRM, SIGPIPE,\n')],
    "PS2": [(PR, '                              SIGUSR1, SIGUSR2, SIGALRM, SIGPIPE,\n',
             '                              SIGUSR1, SIGUSR2, /* MUTATION PS2 */\n')],
    # Not `if (0)`, for AU1's reason: is_added() would have no caller.
    "PS3": [(PR, '        if (is_added(k_sigs[i]) && old[i].sa_handler == SIG_IGN) {\n',
             '        if (0 && is_added(k_sigs[i])) { /* MUTATION PS3 */\n')],
    "PR1": [(PP, '                   (class_of(cp[i]) & (C_LOWER | C_UPPER | C_DIGIT | C_OTHER)) != 0u) {\n',
             '                   (class_of(cp[i]) & (C_LOWER | C_UPPER | C_DIGIT /* MUTATION PR1 */)) != 0u) {\n')],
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
