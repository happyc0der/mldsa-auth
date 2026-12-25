#!/usr/bin/env python3
"""V4-398 mutations: authd_client rewrap (F900) and multi-layout keyboard
walk detection (F901).

Usage: mutate_v219.py <repo> <ID>

    RW1   skip v2 KEYFILE_VERSION_ROOT refusal in cmd_client_rewrap (F900).
    RW2   skip passphrase policy check in cmd_client_rewrap (F900).
    RW3   pass fresh=0 for --new-passphrase-file in cmd_client_rewrap (F900, F465).
    RW4   allow clobbering existing --out via keyfile_replace_sealed (F900).
    RW5   seal with wrong KDF opslimit instead of KDF_OPS_OPERATOR (F900).
    KW1   disable Russian JCUKEN keyboard row matching (F901).
    KW2   disable French AZERTY / German QWERTZ row matching (F901).
    KW3   skip Cyrillic uppercase folding in fold_walk (F901).

F453 (examples/site-node/server.mjs, web/pages/{account,recover}.{html,mjs})
is JavaScript, which no C mutation campaign compiles; following mutate_v169.py,
it is verified via tests/web_pages.mjs, tests/site_sessions.mjs, and
tests/browser_e2e.mjs, with controls noted in docs/decisions.md under V4-398.
"""
import sys, pathlib

CC = "apps/authd/client_cli.c"
PP = "apps/authd/passphrase.c"

M = {
    "RW1": [
        (CC,
         "    if (*ver_out == KEYFILE_VERSION_ROOT) {\n",
         "    if (0 && *ver_out == KEYFILE_VERSION_ROOT) { /* MUTATION RW1 */\n"),
        (CC,
         "    if (*ver_out != KEYFILE_VERSION) {\n",
         "    if (0 && *ver_out != KEYFILE_VERSION) { /* MUTATION RW1 */\n"),
        (CC,
         "    if (sealed_len <= KEYFILE_MAGIC_LEN || memcmp(sealed, KEYFILE_MAGIC, KEYFILE_MAGIC_LEN) != 0 ||\n"
         "        sealed[KEYFILE_MAGIC_LEN] != KEYFILE_VERSION) {\n",
         "    if (0 && (sealed_len <= KEYFILE_MAGIC_LEN || memcmp(sealed, KEYFILE_MAGIC, KEYFILE_MAGIC_LEN) != 0 ||\n"
         "        sealed[KEYFILE_MAGIC_LEN] != KEYFILE_VERSION)) { /* MUTATION RW1 */\n"),
    ],
    "RW2": [(CC,
             "        const pp_verdict_t pp_v = pp_check(new_pass, new_pass_len, &rep);\n"
             "        if (pp_v != PP_OK) {\n",
             "        const pp_verdict_t pp_v = pp_check(new_pass, new_pass_len, &rep);\n"
             "        if (0 && pp_v != PP_OK) { /* MUTATION RW2 */\n")],
    "RW3": [(CC,
             "    rc = get_pass(prog, \"rewrap\", new_pass_path, new_prompt, NULL, 1, &new_pass, &new_pass_len);\n",
             "    rc = get_pass(prog, \"rewrap\", new_pass_path, new_prompt, NULL, 0 /* MUTATION RW3 */, &new_pass, &new_pass_len);\n")],
    "RW4": [(CC,
             "    const keyfile_status_t ws = keyfile_write_sealed(out_path, ek, ek_len);\n",
             "    const keyfile_status_t ws = keyfile_replace_sealed(out_path, ek, ek_len); /* MUTATION RW4 */\n")],
    "RW5": [(CC,
             "                                                 KDF_OPS_OPERATOR, KDF_MEM_256MIB);\n",
             "                                                 KDF_OPS_OPERATOR + 1u /* MUTATION RW5 */, KDF_MEM_256MIB);\n")],
    "KW1": [(PP,
             "    for (size_t r = 0; r < sizeof KEYBOARD_ROWS_CYRILLIC / sizeof KEYBOARD_ROWS_CYRILLIC[0]; r++) {\n",
             "    for (size_t r = 0; 0 && r < sizeof KEYBOARD_ROWS_CYRILLIC / sizeof KEYBOARD_ROWS_CYRILLIC[0]; r++) { /* MUTATION KW1 */\n")],
    "KW2": [(PP,
             "    for (size_t r = 0; r < sizeof KEYBOARD_ROWS_ALT_LATIN / sizeof KEYBOARD_ROWS_ALT_LATIN[0]; r++) {\n",
             "    for (size_t r = 0; 0 && r < sizeof KEYBOARD_ROWS_ALT_LATIN / sizeof KEYBOARD_ROWS_ALT_LATIN[0]; r++) { /* MUTATION KW2 */\n")],
    "KW3": [(PP,
             "    if (c >= 0x0410u && c <= 0x042Fu) { return c + 0x20u; }\n",
             "    if (0 && c >= 0x0410u && c <= 0x042Fu) { return c + 0x20u; } /* MUTATION KW3 */\n")],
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
