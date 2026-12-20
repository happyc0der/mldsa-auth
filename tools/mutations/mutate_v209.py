#!/usr/bin/env python3
"""V4-375 mutations: what the hundred-and-fourteenth review found (F853 to F858).

Usage: mutate_v209.py <repo> <ID>

    SJ1   the login inside a rotate reports ".ek.next is kept" whether or
          not the key could be put back (V4-374), so rotate's last line
          says it holds the LIVE key.
    SJ2   a rotate whose ROTATE could not be written unlinks .ek.next by
          name (V4-373).
    SJ3   an unsent rotate removes a file it could not read.
    SJ4   an unsent rotate that cannot move a stranger's file aside says
          nothing of it.
    SJ5   a rotate that opened no session and found its staged key gone
          says nothing of the key (V4-374).
    SJ6   a stale .restage file with every aside name taken stops the
          restage (V4-374).
    SJ7   an unsent rotate that could not remove its key says it did.
          Since V4-384 routed live-key copy removal through rotate_drop_unsent(),
          the F796 step catches this first.
    SJ8   a rotate that opened no session unlinks .ek.next by name
          (V4-373). v208's SI9, which did this for all three exits, is
          now caught first by the unsent-ROTATE steps.
"""
import sys, pathlib
KF = "apps/authd/keyfile.c"
CL = "apps/authd/client_cli.c"

M = {
    "SJ1": [(CL, '            g_resolve_kept_next = (held == 1) ? 1 : 2;   /* V4-375 (F853): rotate says which */\n',
             '            g_resolve_kept_next = 1; /* MUTATION SJ1 */\n')],
    "SJ2": [(CL, '        const int unsent = reoffer ? -1 : rotate_drop_unsent(prog, next_path, next_digest);\n',
             '        const int unsent = reoffer ? -1 : (unlink(next_path) == 0 ? 1 : 0); /* MUTATION SJ2 */\n')],
    "SJ3": [(CL, '    if (is == KEYFILE_OK) {\n        return unlink(next_path) == 0 ? 1 : (errno == ENOENT ? 3 : 0);\n',
             '    if (is != KEYFILE_ERR_CHANGED) { /* MUTATION SJ3 */\n        return unlink(next_path) == 0 ? 1 : (errno == ENOENT ? 3 : 0);\n')],
    "SJ4": [(CL, '    } else {\n        fprintf(stderr, "%s rotate: %s is not known to be the key this run staged, and could not be moved "\n',
             '    } else if (0) { /* MUTATION SJ4 */\n        fprintf(stderr, "%s rotate: %s is not known to be the key this run staged, and could not be moved "\n')],
    "SJ5": [(CL, '            } else if (dropped == 3) {\n',
             '            } else if (0 && dropped == 3) { /* MUTATION SJ5 */\n')],
    "SJ6": [(KF, '    if (r == KEYFILE_ERR_EXISTS) {\n        /* V4-375 (F858)',
             '    if (0 && r == KEYFILE_ERR_EXISTS) { /* MUTATION SJ6 */\n        /* V4-375 (F858)')],
    "SJ8": [(CL, '        } else if ((dropped = rotate_drop_unsent(prog, next_path, next_digest)) != 1) {\n',
             '        } else if ((dropped = (unlink(next_path) == 0 ? 1 : 0)) != 1) { /* MUTATION SJ8 */\n')],
    "SJ7": [(CL, '        return unlink(next_path) == 0 ? 1 : (errno == ENOENT ? 3 : 0);\n    }\n    char aside[PATH_MAX];\n',
             '        return unlink(next_path) == 0 ? 1 : (errno == ENOENT ? 3 : 1); /* MUTATION SJ7 */\n    }\n    char aside[PATH_MAX];\n')],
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
