/*
 * V4-379: the library in a program that never calls sodium_init().
 *
 * Every other program in this tree calls it first. A program of someone
 * else's that did not used to die in abort() at its first key generation,
 * most of the time: libsodium's guarded allocator is not defined before
 * sodium_init(). secure_mem_alloc() now calls it.
 *
 * Each case runs in a child, because the failure being guarded against is an
 * abort and a test that has aborted prints no FAIL line. This file must not
 * call sodium_init(), nor anything of libsodium's, anywhere.
 */
#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE 1
#endif
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE 1
#endif

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef MAP_ANON
#define MAP_ANON MAP_ANONYMOUS
#endif

#include "handshake.h"
#include "secure_mem.h"
#include "session.h"

#include "child_exit.h"

static int g_failures = 0;

static keystore_t g_pins_a, g_pins_b;
static handshake_pending_store_t g_store;

/* A whole run of the protocol, as a program that links the library would
 * make it: about a dozen blocks of secret memory. 0 if every step worked. */
static int whole_run(void) {
    static const uint8_t a_id[] = {'a'}, b_id[] = {'b'};
    static uint8_t ch[CLIENT_HELLO_MAX_ENCODED_LEN], sh[SERVER_HELLO_MAX_ENCODED_LEN],
        ca[CLIENT_AUTH_MAX_ENCODED_LEN];
    static uint8_t rec[SESSION_MAX_RECORD_BYTES], pt[SESSION_OPEN_CAP_FOR(SESSION_MAX_RECORD_BYTES)];
    size_t ch_len = 0, sh_len = 0, ca_len = 0, rec_len = 0, pt_len = 0;
    mldsa_keypair_t ka, kb;
    handshake_ctx_t a = {0}, b = {0};
    session_t sa, sb;
    memset(&sa, 0, sizeof(sa));
    memset(&sb, 0, sizeof(sb));

    if (mldsa_keypair_generate(&ka) != 0) return 10;
    if (mldsa_keypair_generate(&kb) != 0) return 11;
    keystore_init(&g_pins_a);
    keystore_init(&g_pins_b);
    if (keystore_add(&g_pins_a, b_id, sizeof(b_id), kb.public_key) != KEYSTORE_OK) return 12;
    if (keystore_add(&g_pins_b, a_id, sizeof(a_id), ka.public_key) != KEYSTORE_OK) return 13;
    if (handshake_pending_store_init(&g_store, 4, HANDSHAKE_PENDING_TTL_MS_DEFAULT, NULL, NULL) != PENDING_OK) return 14;
    if (handshake_initiator_init(&a, a_id, sizeof(a_id), &ka, &g_pins_a, b_id, sizeof(b_id)) != HANDSHAKE_OK) return 15;
    if (handshake_responder_init(&b, b_id, sizeof(b_id), &kb, &g_pins_b, &g_store) != HANDSHAKE_OK) return 16;
    if (handshake_initiator_create_client_hello(&a, ch, sizeof(ch), &ch_len) != HANDSHAKE_OK) return 17;
    if (handshake_responder_accept_client_hello(&b, ch, ch_len) != HANDSHAKE_OK) return 18;
    if (handshake_responder_create_server_hello(&b, sh, sizeof(sh), &sh_len) != HANDSHAKE_OK) return 19;
    if (handshake_initiator_verify_server_hello(&a, sh, sh_len) != HANDSHAKE_OK) return 20;
    if (handshake_initiator_create_client_auth(&a, ca, sizeof(ca), &ca_len) != HANDSHAKE_OK) return 21;
    if (handshake_initiator_finish(&a) != HANDSHAKE_OK) return 22;
    if (handshake_responder_verify_client_auth(&b, ca, ca_len) != HANDSHAKE_OK) return 23;
    if (handshake_responder_finish(&b) != HANDSHAKE_OK) return 24;
    if (session_init_from_handshake(&sb, &b, NULL, NULL, NULL) != SESSION_OK) return 25;
    if (session_init_from_handshake(&sa, &a, NULL, NULL, NULL) != SESSION_OK) return 26;
    if (session_seal(&sb, (const uint8_t *)"hi", 2, rec, sizeof(rec), &rec_len) != SESSION_OK) return 27;
    if (session_open(&sa, rec, rec_len, pt, sizeof(pt), &pt_len) != SESSION_OK || pt_len != 2 ||
        memcmp(pt, "hi", 2) != 0) {
        return 28;
    }
    session_wipe(&sa);
    session_wipe(&sb);
    handshake_ctx_wipe(&a);
    handshake_ctx_wipe(&b);
    handshake_pending_store_wipe(&g_store);
    mldsa_keypair_free(&ka);
    mldsa_keypair_free(&kb);
    return 0;
}

/* Secret memory alone, many times. Interleave 16 live allocations with
 * PROT_NONE spacers of (256 KiB + os_page) before freeing any of them so an
 * uninitialized libsodium page_size (DEFAULT_PAGE_SIZE = 64 KiB) cannot stay
 * accidentally 64 KiB-aligned across every iteration under ASLR (V4-395). */
static int allocations(void) {
    long ps = sysconf(_SC_PAGESIZE);
    const size_t os_page = (ps > 0) ? (size_t)ps : 4096u;
    const size_t spacer_len = (4u * 65536u) + os_page;
    void *spacers[16];
    uint8_t *blocks[16];
    int rc = 0;

    memset(spacers, 0, sizeof(spacers));
    memset(blocks, 0, sizeof(blocks));
    for (int i = 0; i < 16; i++) {
        void *sp = mmap(NULL, spacer_len, PROT_NONE, MAP_PRIVATE | MAP_ANON, -1, 0);
        if (sp == MAP_FAILED) {
            rc = 39;
            goto cleanup;
        }
        spacers[i] = sp;
        uint8_t *p = secure_mem_alloc(64);
        if (p == NULL) {
            rc = 40;
            goto cleanup;
        }
        blocks[i] = p;
        memset(p, 0x5a, 64);
    }

cleanup:
    for (int i = 15; i >= 0; i--) {
        if (blocks[i] != NULL) {
            secure_mem_free(blocks[i], 64);
        }
        if (spacers[i] != NULL) {
            (void)munmap(spacers[i], spacer_len);
        }
    }
    if (rc != 0) {
        return rc;
    }
    for (int i = 0; i < 16; i++) {
        uint8_t *p = secure_mem_alloc(64);
        if (p == NULL) {
            return 40;
        }
        memset(p, 0x5a, 64);
        secure_mem_free(p, 64);
    }
    return 0;
}

static void in_child(int (*fn)(void), const char *name) {
    fflush(stdout);
    const pid_t pid = fork();
    if (pid < 0) {
        printf("FAIL: %s (fork failed)\n", name);
        g_failures++;
        return;
    }
    if (pid == 0) {
        child_exit(fn());
    }
    int status = 0;
    if (waitpid(pid, &status, 0) != pid) {
        printf("FAIL: %s (waitpid failed)\n", name);
        g_failures++;
        return;
    }
    if (WIFEXITED(status) && WEXITSTATUS(status) == 0) {
        printf("PASS: %s\n", name);
    } else if (WIFSIGNALED(status)) {
        printf("FAIL: %s (the program was ended by signal %d)\n", name, WTERMSIG(status));
        g_failures++;
    } else {
        printf("FAIL: %s (step %d failed)\n", name, WIFEXITED(status) ? WEXITSTATUS(status) : -1);
        g_failures++;
    }
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    for (int i = 0; i < 4; i++) {
        in_child(allocations, "NO-INIT: secret memory can be had in a program that never called sodium_init");
    }
    for (int i = 0; i < 4; i++) {
        in_child(whole_run, "NO-INIT: a whole handshake and a record, in a program that never called sodium_init");
    }
    if (g_failures > 0) {
        printf("\n%d check(s) FAILED\n", g_failures);
        return EXIT_FAILURE;
    }
    printf("\nAll checks passed\n");
    return EXIT_SUCCESS;
}
