#!/usr/bin/env python3
"""V4-377 mutations: what the hundred-and-sixteenth review found (F868 to F876).

Usage: mutate_v211.py <repo> <ID>

    SL1   a rotation that drops tokens leaves the user's recovery codes
          (before V4-377).
    SL2   authd_client rotate --key-leaked does not set the flag.
    SL3   a plain rotation does not say what it leaves valid.
    SL4   login takes --key-leaked and ignores it.
    SL5   authd_admin enroll-device sends ENROLL-OPERATOR.
    SL6   localcli_call waits four times the deadline it was given
          (V4-376's bound passed this).
"""
import sys, pathlib
ST = "apps/authd/store/store.c"
CL = "apps/authd/client_cli.c"
AC = "apps/authd/authd_cli.c"
LC = "apps/authd/localcli.c"

M = {
    "SL1": [(ST, '                "UPDATE recovery_codes SET used_at=?2, used_from=\'rotated-key\'"\n                " WHERE used_at IS NULL AND user_id=(SELECT user_id FROM devices WHERE handle=?1);",',
             '                "UPDATE recovery_codes SET used_at=?2, used_from=\'rotated-key\'"\n                " WHERE 0 AND used_at IS NULL AND user_id=(SELECT user_id FROM devices WHERE handle=?1);", /* MUTATION SL1 */')],
    "SL2": [(CL, '                                           a.key_leaked ? (uint8_t)AUTHMSG_FLAG_ROTATE_DROP_TOKENS : (uint8_t)0u,\n',
             '                                           (uint8_t)0u, /* MUTATION SL2 */\n')],
    "SL3": [(CL, '            fprintf(stderr, "%s rotate: tokens and recovery codes obtained with the old key are still "\n',
             '            if (0) fprintf(stderr, "%s rotate: tokens and recovery codes obtained with the old key are still " /* MUTATION SL3 */\n')],
    "SL4": [(CL, '        else if (strcmp(argv[i], "--key-leaked") == 0 && strcmp(sub, "rotate") == 0) { a->key_leaked = 1; }\n',
             '        else if (strcmp(argv[i], "--key-leaked") == 0) { a->key_leaked = 1; } /* MUTATION SL4 */\n')],
    "SL5": [(AC, '    return cmd_enroll(argc, argv, prog, "enroll-device", "ENROLL");\n',
             '    return cmd_enroll(argc, argv, prog, "enroll-device", "ENROLL-OPERATOR"); /* MUTATION SL5 */\n')],
    "SL6": [(LC, '    const uint64_t deadline = net_deadline_in(timeout_ms);\n    net_conn_t conn;\n',
             '    const uint64_t deadline = net_deadline_in(timeout_ms * 4u); /* MUTATION SL6 */\n    net_conn_t conn;\n')],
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
