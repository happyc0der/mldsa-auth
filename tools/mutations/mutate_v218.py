#!/usr/bin/env python3
"""V4-397 mutations: keyfile/backup directory sync (F585, F636), keyset
pagination (F872), and socket:reason audit detail (F908).

Usage: mutate_v218.py <repo> <ID>

    DS1   drop directory-sync error check in publish_how (F585).
    DS2   unlink target path on dirsync failure even when over == 1 (F585).
    DS3   drop directory-sync check after rename in keyfile_promote_expect (F585).
    BD1   drop backup_fsync_parent_dir check in store_backup (F636).
    PG1   use seq >= ?2 instead of seq > ?2 in store_audit_after (F872).
    PG2   ignore active_only filter in store_list_devices_after (F872).
    PG3   allow leading-zero cursor in parse_cursor_seq (F872).
    AD1   hardcode "local-api" instead of socket name in h_revoke_device (F908).
    AD2   allow '=' in sanitized audit reason in format_audit_detail (F908).
"""
import sys, pathlib

KF = "apps/authd/keyfile.c"
ST = "apps/authd/store/store.c"
LA = "apps/authd/localapi.c"

M = {
    "DS1": [(KF,
             "    if (r == KEYFILE_OK && keyfile_fsync_parent_dir(path) != 0) {\n",
             "    if (0 && r == KEYFILE_OK && keyfile_fsync_parent_dir(path) != 0) { /* MUTATION DS1 */\n")],
    "DS2": [(KF,
             "        if (!over) {\n            (void)unlink(path);\n        }\n",
             "        if (1 || !over) { /* MUTATION DS2 */\n            (void)unlink(path);\n        }\n")],
    "DS3": [(KF,
             "    if (rename(from, to) != 0) {\n        return KEYFILE_ERR_IO;\n    }\n"
             "    if (keyfile_fsync_parent_dir(to) != 0) {\n        return KEYFILE_ERR_IO;\n    }\n",
             "    if (rename(from, to) != 0) {\n        return KEYFILE_ERR_IO;\n    }\n"
             "    if (0 && keyfile_fsync_parent_dir(to) != 0) { /* MUTATION DS3 */\n        return KEYFILE_ERR_IO;\n    }\n")],
    "BD1": [(ST,
             "    if (r == STORE_OK && backup_fsync_parent_dir(dest_path) != 0) {\n",
             "    if (0 && r == STORE_OK && backup_fsync_parent_dir(dest_path) != 0) { /* MUTATION BD1 */\n")],
    "PG1": [(ST,
             '            " WHERE seq > ?2 ORDER BY seq ASC LIMIT ?1;", -1, &st, NULL) != SQLITE_OK) {\n',
             '            " WHERE seq >= ?2 ORDER BY seq ASC LIMIT ?1;", -1, &st, NULL) != SQLITE_OK) { /* MUTATION PG1 */\n')],
    "PG2": [(ST,
             '    } else if (active_only) {\n'
             '        sql = "SELECT d.handle, d.label, d.status, d.enrolled_at, d.last_seen,"\n'
             '              "       (SELECT dk.pk_fp FROM device_keys dk"\n'
             '              "         WHERE dk.handle = d.handle AND dk.status=\'active\' LIMIT 1)"\n'
             '              "  FROM devices d WHERE d.user_id = ?1 AND d.status = \'active\'"\n',
             '    } else if (active_only) { /* MUTATION PG2 */\n'
             '        sql = "SELECT d.handle, d.label, d.status, d.enrolled_at, d.last_seen,"\n'
             '              "       (SELECT dk.pk_fp FROM device_keys dk"\n'
             '              "         WHERE dk.handle = d.handle AND dk.status=\'active\' LIMIT 1)"\n'
             '              "  FROM devices d WHERE d.user_id = ?1"\n')],
    "PG3": [(LA,
             "    if (kv->val_len > 1u && kv->val[0] == '0') {\n        return -1;\n    }\n",
             "    if (0 && kv->val_len > 1u && kv->val[0] == '0') { /* MUTATION PG3 */\n        return -1;\n    }\n")],
    "AD1": [(LA,
             '    const char *by = slot->is_admin ? "admin.sock" : "site.sock";   /* V4-397 (F908) */\n'
             '    const store_status_t s = store_revoke_device_said(',
             '    const char *by = "local-api"; /* MUTATION AD1 */\n'
             '    const store_status_t s = store_revoke_device_said(')],
    "AD2": [(ST,
             "        for (size_t i = 0; i < reason_len && n < STORE_AUDIT_DETAIL_MAX; i++) {\n"
             "            const unsigned char ch = reason[i];\n"
             "            out[n++] = (ch > 0x20u && ch <= 0x7eu && ch != '=') ? (char)ch : '.';\n",
             "        for (size_t i = 0; i < reason_len && n < STORE_AUDIT_DETAIL_MAX; i++) {\n"
             "            const unsigned char ch = reason[i];\n"
             "            out[n++] = (ch > 0x20u && ch <= 0x7eu) ? (char)ch : '.'; /* MUTATION AD2 */\n")],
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
