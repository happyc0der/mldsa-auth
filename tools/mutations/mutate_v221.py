#!/usr/bin/env python3
"""V4-400 mutations: incremental online backup (F549), cached lookup_active
statement (F151), and non-blocking RECOVERY-USE reply floor (F156).

Usage: mutate_v221.py <repo> <ID>

    IB1   drop PRAGMA journal_mode=DELETE; in store_backup_step (F549).
    IB2   drop concurrent BACKUP busy check in h_backup (F549).
    IB3   skip unlink on abort/failure in backup_job_cleanup (F549).
    IB4   drop parent-dir fsync check in store_backup_step (F549).
    SC1   skip sqlite3_reset on cached stmt_lookup_active (F151).
    RF1   do not skip paced slot before reply_not_before_ms in poll() (F156).
    RF2   disable recovery_fail_floor_ms pacing in localapi_on_line (F156).
    RF3   drop recovery_kdf_calls > kdf_before guard on pacing (F156).
"""
import sys, pathlib

ST = "apps/authd/store/store.c"
EV = "apps/authd/evloop.c"
LA = "apps/authd/localapi.c"

M = {
    "IB1": [(ST,
             '    if (exec_simple(job->dst, "PRAGMA journal_mode=DELETE;") != STORE_OK) {\n',
             '    if (0 && exec_simple(job->dst, "PRAGMA journal_mode=DELETE;") != STORE_OK) { /* MUTATION IB1 */\n')],
    "IB2": [(LA,
             '        if (app->backup_job != NULL) {\n            return send_err(slot, "busy");\n        }\n',
             '        if (0 && app->backup_job != NULL) { /* MUTATION IB2 */\n            return send_err(slot, "busy");\n        }\n')],
    "IB3": [(ST,
             "    if (unlink_dest && job->ours && job->dest_path != NULL &&\n",
             "    if (0 && unlink_dest && job->ours && job->dest_path != NULL && /* MUTATION IB3 */\n")],
    "IB4": [(ST,
             "    if (backup_fsync_parent_dir(job->dest_path) != 0) {\n",
             "    if (0 && backup_fsync_parent_dir(job->dest_path) != 0) { /* MUTATION IB4 */\n")],
    "SC1": [(ST,
             "        if (sqlite3_reset(st) != SQLITE_OK || sqlite3_clear_bindings(st) != SQLITE_OK) {\n",
             "        if (0 && (sqlite3_reset(st) != SQLITE_OK || sqlite3_clear_bindings(st) != SQLITE_OK)) { /* MUTATION SC1 */\n"),
            (ST,
             "        (void)sqlite3_reset(st);\n        (void)sqlite3_clear_bindings(st);\n",
             "        /* MUTATION SC1: omit post-step reset */\n")],
    "RF1": [(EV,
             "                if (now_ms < s->reply_not_before_ms) {\n",
             "                if (0 && now_ms < s->reply_not_before_ms) { /* MUTATION RF1 */\n")],
    "RF2": [(LA,
             "            if (table[i].fn == h_recovery_use && app->recovery_fail_floor_ms > 0u &&\n",
             "            if (0 && table[i].fn == h_recovery_use && app->recovery_fail_floor_ms > 0u && /* MUTATION RF2 */\n")],
    "RF3": [(LA,
             "                app->recovery_kdf_calls > kdf_before && slot->state == SLOT_ACTIVE) {\n",
             "                (app->recovery_kdf_calls >= kdf_before) && slot->state == SLOT_ACTIVE) { /* MUTATION RF3 */\n")],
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
