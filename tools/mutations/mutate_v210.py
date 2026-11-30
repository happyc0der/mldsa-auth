#!/usr/bin/env python3
"""V4-376 mutations: what the hundred-and-fifteenth review found (F860 to F867).

Usage: mutate_v210.py <repo> <ID>

    SK1   localcli_call waits twenty times the deadline it was given
          (V4-375's widened bound passed this).
    SK2   a stale .restage file with no name left is unlinked before the
          staged bytes are written (V4-375).
    SK3   a rotate that opened no session says "nothing is at" .ek.next
          when a stranger's file was just moved aside from it.
"""
import sys, pathlib
KF = "apps/authd/keyfile.c"
CL = "apps/authd/client_cli.c"
LC = "apps/authd/localcli.c"

M = {
    "SK1": [(LC, '    const uint64_t deadline = net_deadline_in(timeout_ms);\n    net_conn_t conn;\n',
             '    const uint64_t deadline = net_deadline_in(timeout_ms * 20u); /* MUTATION SK1 */\n    net_conn_t conn;\n')],
    "SK2": [(KF, '        r = publish_how(fresh, buf, len, 1);\n',
             '        (void)unlink(fresh); /* MUTATION SK2 */\n        r = publish(fresh, buf, len);\n')],
    "SK3": [(CL, '            } else if (dropped == 3) {\n',
             '            } else if (dropped == 3 || dropped == 2) { /* MUTATION SK3 */\n')],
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
