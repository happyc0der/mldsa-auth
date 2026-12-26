// V4-379 (F886): every one of the library's ten headers, included by name
// from C++, and one function declared in each of them CALLED, so that a
// header that stops declaring itself extern "C" fails the link here whichever
// header it is. examples/consumer/handshake.cpp is what a program looks like;
// it includes two headers and calls into four. This file is the coverage.
//
// Built and run by tests/consumer_cxx.sh, as C++17 with -Wall -Wextra -Werror.
#include <cstdint>
#include <cstdio>
#include <cstring>

#include <sodium.h>

#include "mldsa/mldsa.h"
#include "aead.h"
#include "handshake.h"
#include "kex.h"
#include "keystore.h"
#include "mldsa_wrap.h"
#include "mlkem_wrap.h"
#include "secure_mem.h"
#include "session.h"
#include "transcript.h"
#include "wire_int.h"

static int failures = 0;
static void check(bool ok, const char *what) {
    if (!ok) {
        std::printf("CXX-HEADERS: failed: %s\n", what);
        failures++;
    }
}

// 64 KiB and 18 KiB: not on the stack.
static keystore_t g_keystore;
static handshake_pending_store_t g_store;

int main() {
    if (sodium_init() < 0) {
        return 2;
    }

    // wire_int.h
    std::uint8_t two[2] = {0, 0};
    std::uint16_t back = 0;
    wire_int_write_u16(two, 0x1234u);
    check(wire_int_read_u16(two, sizeof two, &back) == 0 && back == 0x1234u, "wire_int.h: a u16 written and read back");

    // secure_mem.h
    void *block = secure_mem_alloc(32);
    check(block != nullptr, "secure_mem.h: 32 bytes of secret memory");
    if (block != nullptr) {
        secure_mem_wipe(block, 32);
        secure_mem_free(block, 32);
    }

    // aead.h
    const std::uint8_t key[AEAD_KEY_BYTES] = {1};
    const std::uint8_t nonce[AEAD_NONCE_BYTES] = {2};
    const std::uint8_t msg[5] = {'h', 'e', 'l', 'l', 'o'};
    std::uint8_t ct[sizeof msg + AEAD_TAG_BYTES];
    std::uint8_t pt[sizeof msg];
    std::size_t ct_len = 0, pt_len = 0;
    check(aead_encrypt(ct, &ct_len, msg, sizeof msg, nullptr, 0, nonce, key) == 0 && ct_len == sizeof ct,
          "aead.h: five bytes sealed");
    check(aead_decrypt(pt, &pt_len, ct, ct_len, nullptr, 0, nonce, key) == 0 && pt_len == sizeof msg &&
              std::memcmp(pt, msg, sizeof msg) == 0,
          "aead.h: and opened again");

    // kex.h
    kex_keypair_t ka{}, kb{};
    std::uint8_t sa[KEX_SHARED_SECRET_BYTES], sb[KEX_SHARED_SECRET_BYTES];
    check(kex_keypair_generate(&ka) == 0 && kex_keypair_generate(&kb) == 0, "kex.h: two X25519 key pairs");
    check(kex_shared_secret(sa, &ka, kb.public_key) == 0 && kex_shared_secret(sb, &kb, ka.public_key) == 0 &&
              sodium_memcmp(sa, sb, sizeof sa) == 0,
          "kex.h: both sides compute one shared secret");
    kex_keypair_free(&ka);
    kex_keypair_free(&kb);
    sodium_memzero(sa, sizeof sa);
    sodium_memzero(sb, sizeof sb);

    // mlkem_wrap.h
    mlkem_keypair_t kem{};
    std::uint8_t kct[MLKEM_CIPHERTEXT_BYTES];
    std::uint8_t ss1[MLKEM_SHARED_SECRET_BYTES], ss2[MLKEM_SHARED_SECRET_BYTES];
    check(mlkem_keypair_generate(&kem) == 0, "mlkem_wrap.h: an ML-KEM-768 key pair");
    check(mlkem_encaps(kct, ss1, kem.public_key) == 0 && mlkem_decaps(ss2, kct, &kem) == 0 &&
              sodium_memcmp(ss1, ss2, sizeof ss1) == 0,
          "mlkem_wrap.h: encapsulation and decapsulation agree");
    mlkem_keypair_free(&kem);
    sodium_memzero(ss1, sizeof ss1);
    sodium_memzero(ss2, sizeof ss2);

    // mldsa_wrap.h (domain-separated application signatures; bare mldsa_sign/verify are deprecated for external callers)
    static const std::uint8_t sig_ctx[] = "example.org/cxx-headers/v1";
    mldsa_keypair_t id{};
    static std::uint8_t sig[MLDSA_SIGNATURE_MAX_BYTES];
    std::size_t sig_len = 0;
    check(mldsa_keypair_generate(&id) == 0, "mldsa_wrap.h: an ML-DSA-65 key pair");
    check(mldsa_sign_ctx(sig, &sig_len, msg, sizeof msg, sig_ctx, sizeof sig_ctx - 1u, &id) == 0 &&
              mldsa_verify_ctx(msg, sizeof msg, sig, sig_len, sig_ctx, sizeof sig_ctx - 1u, id.public_key) == 0,
          "mldsa_wrap.h: a context-separated signature made and verified");

    // transcript.h
    check(transcript_server_hello_unsigned_len(1) > 0, "transcript.h: the unsigned ServerHello has a length");

    // keystore.h
    keystore_init(&g_keystore);
    check(keystore_count(&g_keystore) == 0, "keystore.h: a new keystore is empty");
    keystore_wipe(&g_keystore);

    // handshake.h
    check(handshake_pending_store_init(&g_store, 4, 1000, nullptr, nullptr) == PENDING_OK &&
              handshake_pending_active_count(&g_store) == 0,
          "handshake.h: a new pending store is empty");
    handshake_pending_store_wipe(&g_store);

    // mldsa/mldsa.h umbrella forwarding check (V4-401, F893)
    check(mldsa_version_string() != nullptr && std::strcmp(mldsa_version_string(), MLDSA_AUTH_VERSION_STRING) == 0,
          "mldsa/mldsa.h: version forwarding header works");
    check(secure_mem_page_bytes() >= 4096u, "mldsa/mldsa.h: secure_mem_page_bytes forwarded");

    // session.h
    session_t s{};
    check(!session_is_peer_confirmed(&s), "session.h: a zeroed session has no confirmed peer");
    session_wipe(&s);

    mldsa_keypair_free(&id);
    if (failures != 0) {
        return 1;
    }
    std::printf("CONSUMER-OK c++-headers: a function declared in each of the ten headers was called from C++\n");
    return 0;
}
