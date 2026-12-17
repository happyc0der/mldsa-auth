#!/usr/bin/env python3
"""V4-379 mutations: the library in a program of someone else's (F883 to F893).

Usage: mutate_v212.py <repo> <ID>

    LC1   a COPY of a pending store is usable (before V4-379: it pointed into
          the store it was copied from).
    LC2   wiping a copy of a store zeroes through the copy's pointer.
    LC3   handshake_get_peer_id answers in any state: an identity that was
          claimed and not yet proved.
    LC4   handshake_get_peer_id returns the LOCAL identity.
    LC5   handshake_get_peer_id leaves the caller's buffer as it was on a
          refusal.
    LC6   decode_client_hello with a NULL `consumed` leaves *out alone.
    LC7   decode_server_hello, the same.
    LC8   decode_client_auth, the same.
    LC9   mlkem_encaps with a NULL ss leaves ct alone.
    LC10  mlkem_encaps with a NULL ct leaves ss alone.
    LC11  secure_mem_alloc does not call sodium_init (before V4-379).
    LC12  handshake.h is not extern "C" (before V4-379).
    LC13  kex.h is not extern "C": a header the example program includes
          and does not call into, so only the all-headers C++ file can
          notice. (kex.h and handshake.h both define a struct below the
          guard, so removing it moves a type's line and the C objects of a
          tree built with debug information differ: the runner requires a
          mutant to be in the binaries.)

Not here, and why. `s->self = s` removed from the store's init makes every
store unusable; test_handshake's fixture then stops with "FATAL fixture
failure", which is not a named check. The CMake changes (the options, the
alias, the libsodium flags) are not reachable from a CTest in this tree:
tests/consumer_subproject.sh builds a second project against this one and
carries their controls, in CI.
"""
import sys, pathlib
HS = "src/protocol/handshake.c"
HH = "src/protocol/handshake.h"
KH = "src/crypto/kex.h"
TR = "src/protocol/transcript.c"
KM = "src/crypto/mlkem_wrap.c"
SM = "src/util/secure_mem.c"

# The three decoders begin alike; each anchor carries its own signature line
# so that it is found exactly once.
NULL_ARM = ('    if (buf == NULL || out == NULL || consumed == NULL) {\n'
            '        /* V4-379: "on any failure, *out is zeroed" includes this one. */\n')
ZERO_OUT = '        if (out != NULL) {\n            memset(out, 0, sizeof(*out));\n        }\n'
LEFT = '        /* MUTATION: *out is left as it was */\n'
CH = 'int decode_client_hello(const uint8_t *buf, size_t len, client_hello_t *out, size_t *consumed) {\n'
SH = 'int decode_server_hello(const uint8_t *buf, size_t len, server_hello_t *out, size_t *consumed) {\n'
CA = 'int decode_client_auth(const uint8_t *buf, size_t len, client_auth_t *out, size_t *consumed) {\n'

M = {
    "LC1": [(HS, '    return s != NULL && s->self == (const void *)s &&\n',
             '    return s != NULL && /* MUTATION LC1 */\n')],
    "LC2": [(HS, '    if (s->self != (const void *)s) {\n        sodium_memzero(s, sizeof(*s));\n        return;\n    }\n',
             '    /* MUTATION LC2: a copy is wiped like any other store */\n')],
    "LC3": [(HS, '    if (ctx->state != HANDSHAKE_STATE_ESTABLISHED || !ctx->keys_committed ||\n        !id_len_valid(ctx->peer_id_len)) {\n        return HANDSHAKE_ERR_UNEXPECTED_STATE;\n    }\n    memcpy(id_out, ctx->peer_id, ctx->peer_id_len);\n',
             '    if (!id_len_valid(ctx->peer_id_len)) { /* MUTATION LC3: any state */\n        return HANDSHAKE_ERR_UNEXPECTED_STATE;\n    }\n    memcpy(id_out, ctx->peer_id, ctx->peer_id_len);\n')],
    "LC4": [(HS, '    memcpy(id_out, ctx->peer_id, ctx->peer_id_len);\n    *id_len_out = ctx->peer_id_len;\n',
             '    memcpy(id_out, ctx->local_id, ctx->local_id_len); /* MUTATION LC4 */\n    *id_len_out = ctx->local_id_len;\n')],
    "LC5": [(HS, '    if (id_out != NULL) {\n        memset(id_out, 0, WIRE_ID_MAX_LEN);\n    }\n',
             '    /* MUTATION LC5: the buffer is not zeroed first */\n')],
    "LC6": [(TR, CH + NULL_ARM + ZERO_OUT, CH + NULL_ARM + LEFT)],
    "LC7": [(TR, SH + NULL_ARM + ZERO_OUT, SH + NULL_ARM + LEFT)],
    "LC8": [(TR, CA + NULL_ARM + ZERO_OUT, CA + NULL_ARM + LEFT)],
    "LC9": [(KM, '        if (ct != NULL) {\n            memset(ct, 0, MLKEM_CIPHERTEXT_BYTES);\n        }\n        if (ss != NULL) {\n',
             '        /* MUTATION LC9: ct is left as it was */\n        if (ss != NULL) {\n')],
    "LC10": [(KM, '        if (ss != NULL) {\n            sodium_memzero(ss, MLKEM_SHARED_SECRET_BYTES);\n        }\n        return -1;\n    }\n    if (ek == NULL) {\n',
              '        /* MUTATION LC10: ss is left as it was */\n        return -1;\n    }\n    if (ek == NULL) {\n')],
    "LC11": [(SM, '    if (sodium_init() < 0) {\n        return NULL;\n    }\n    return sodium_malloc(len);\n',
              '    return sodium_malloc(len); /* MUTATION LC11: no sodium_init */\n')],
    "LC12": [(HH, '#ifdef __cplusplus\nextern "C" {\n#endif\n', '/* MUTATION LC12: no extern "C" */\n'),
             (HH, '#ifdef __cplusplus\n} /* extern "C" */\n#endif\n', '')],
    "LC13": [(KH, '#ifdef __cplusplus\nextern "C" {\n#endif\n', '/* MUTATION LC13: no extern "C" */\n'),
             (KH, '#ifdef __cplusplus\n} /* extern "C" */\n#endif\n', '')],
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
