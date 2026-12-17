// The same run as handshake.c, from C++17 (V4-379).
//
// What is different in C++, and why each line is here:
//   * the headers are C; they declare themselves extern "C";
//   * `session_t s = {0};` does not compile in C++ (the first member is an
//     enum) -- write `session_t s{};`;
//   * a handshake_pending_store_t must not be copied or moved, so it is held
//     by a class that forbids both, and big objects go on the heap;
//   * every context, session and key is wiped by a destructor, so an early
//     return or an exception cannot leave one behind.
#include <cstdio>
#include <cstring>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

#include <sodium.h>

#include "handshake.h"
#include "session.h"

namespace {

void require(bool ok, const char *what) {
    if (!ok) {
        throw std::runtime_error(what);
    }
}

struct IdentityKey {
    mldsa_keypair_t kp{};
    IdentityKey() { require(mldsa_keypair_generate(&kp) == 0, "identity key"); }
    ~IdentityKey() { mldsa_keypair_free(&kp); }
    IdentityKey(const IdentityKey &) = delete;
    IdentityKey &operator=(const IdentityKey &) = delete;
};

// ~64 KiB: on the heap, and wiped when it goes.
struct Pins {
    std::unique_ptr<keystore_t> ks{new keystore_t};
    Pins() { keystore_init(ks.get()); }
    ~Pins() { keystore_wipe(ks.get()); }
    void pin(const std::string &id, const uint8_t *pk) {
        require(keystore_add(ks.get(), reinterpret_cast<const uint8_t *>(id.data()), id.size(), pk) == KEYSTORE_OK,
                "pin");
    }
};

// Never copied, never moved: the store is initialized where it will live.
class PendingStore {
  public:
    PendingStore() {
        require(handshake_pending_store_init(&store_, HANDSHAKE_PENDING_MAX, HANDSHAKE_PENDING_TTL_MS_DEFAULT, nullptr,
                                             nullptr) == PENDING_OK,
                "pending store");
    }
    ~PendingStore() { handshake_pending_store_wipe(&store_); }
    PendingStore(const PendingStore &) = delete;
    PendingStore &operator=(const PendingStore &) = delete;
    PendingStore(PendingStore &&) = delete;
    PendingStore &operator=(PendingStore &&) = delete;
    handshake_pending_store_t *get() { return &store_; }

  private:
    handshake_pending_store_t store_;
};

struct Handshake {
    handshake_ctx_t ctx;
    Handshake() { std::memset(&ctx, 0, sizeof(ctx)); } // so that the wipe below is always safe
    ~Handshake() { handshake_ctx_wipe(&ctx); }
    Handshake(const Handshake &) = delete;
    Handshake &operator=(const Handshake &) = delete;
};

struct Session {
    session_t s{};
    ~Session() { session_wipe(&s); }
    Session() = default;
    Session(const Session &) = delete;
    Session &operator=(const Session &) = delete;

    std::vector<uint8_t> seal(const std::string &text) {
        std::vector<uint8_t> rec(session_sealed_len(&s, text.size()));
        size_t n = 0;
        require(session_seal(&s, reinterpret_cast<const uint8_t *>(text.data()), text.size(), rec.data(), rec.size(),
                             &n) == SESSION_OK,
                "seal");
        rec.resize(n);
        return rec;
    }
    std::string open(const std::vector<uint8_t> &rec) {
        // Sized from the RECORD, never from the content you expect (session.h).
        std::vector<uint8_t> pt(SESSION_OPEN_CAP_FOR(SESSION_MAX_RECORD_BYTES));
        size_t n = 0;
        require(session_open(&s, rec.data(), rec.size(), pt.data(), pt.size(), &n) == SESSION_OK, "open");
        return std::string(reinterpret_cast<const char *>(pt.data()), n);
    }
};

void run() {
    require(sodium_init() >= 0, "sodium_init");

    const std::string alice_id = "alice", server_id = "server";
    IdentityKey alice_key, server_key;
    Pins alice_pins, server_pins;
    alice_pins.pin(server_id, server_key.kp.public_key);
    server_pins.pin(alice_id, alice_key.kp.public_key);
    PendingStore pending;

    Handshake alice, server;
    auto bytes = [](const std::string &s) { return reinterpret_cast<const uint8_t *>(s.data()); };
    require(handshake_initiator_init(&alice.ctx, bytes(alice_id), alice_id.size(), &alice_key.kp, alice_pins.ks.get(),
                                     bytes(server_id), server_id.size()) == HANDSHAKE_OK,
            "initiator init");
    require(handshake_responder_init(&server.ctx, bytes(server_id), server_id.size(), &server_key.kp,
                                     server_pins.ks.get(), pending.get()) == HANDSHAKE_OK,
            "responder init");

    std::vector<uint8_t> ch(CLIENT_HELLO_MAX_ENCODED_LEN), sh(SERVER_HELLO_MAX_ENCODED_LEN),
        ca(CLIENT_AUTH_MAX_ENCODED_LEN);
    size_t ch_len = 0, sh_len = 0, ca_len = 0;
    require(handshake_initiator_create_client_hello(&alice.ctx, ch.data(), ch.size(), &ch_len) == HANDSHAKE_OK,
            "ClientHello");
    require(handshake_responder_accept_client_hello(&server.ctx, ch.data(), ch_len) == HANDSHAKE_OK,
            "accept ClientHello");
    require(handshake_responder_create_server_hello(&server.ctx, sh.data(), sh.size(), &sh_len) == HANDSHAKE_OK,
            "ServerHello");
    require(handshake_initiator_verify_server_hello(&alice.ctx, sh.data(), sh_len) == HANDSHAKE_OK,
            "verify ServerHello");
    require(handshake_initiator_create_client_auth(&alice.ctx, ca.data(), ca.size(), &ca_len) == HANDSHAKE_OK,
            "ClientAuth");
    require(handshake_initiator_finish(&alice.ctx) == HANDSHAKE_OK, "initiator finish");
    require(handshake_responder_verify_client_auth(&server.ctx, ca.data(), ca_len) == HANDSHAKE_OK,
            "verify ClientAuth");
    require(handshake_responder_finish(&server.ctx) == HANDSHAKE_OK, "responder finish");

    uint8_t who[WIRE_ID_MAX_LEN];
    size_t who_len = 0;
    require(handshake_get_peer_id(&server.ctx, who, &who_len) == HANDSHAKE_OK, "peer identity");
    require(std::string(reinterpret_cast<const char *>(who), who_len) == alice_id, "the peer is alice");

    Session alice_s, server_s;
    require(session_init_from_handshake(&server_s.s, &server.ctx, nullptr, nullptr, nullptr) == SESSION_OK,
            "server session");
    require(session_init_from_handshake(&alice_s.s, &alice.ctx, nullptr, nullptr, nullptr) == SESSION_OK,
            "alice session");

    require(!session_is_peer_confirmed(&alice_s.s), "alice is unconfirmed before the first record");
    require(alice_s.open(server_s.seal("welcome, alice")) == "welcome, alice", "server to alice");
    require(session_is_peer_confirmed(&alice_s.s), "alice is confirmed after it");
    require(server_s.open(alice_s.seal("thank you")) == "thank you", "alice to server");

    // A copy of a pending store is refused, not followed into freed memory.
    auto copy = std::make_unique<handshake_pending_store_t>(*pending.get());
    Handshake refused;
    require(handshake_responder_init(&refused.ctx, bytes(server_id), server_id.size(), &server_key.kp,
                                     server_pins.ks.get(), copy.get()) == HANDSHAKE_ERR_INVALID_ARG,
            "a copied store is refused");
    handshake_pending_store_wipe(copy.get());
}

} // namespace

int main() {
    try {
        run();
    } catch (const std::exception &e) {
        std::fprintf(stderr, "consumer: FAILED: %s\n", e.what());
        return 1;
    }
    std::printf("CONSUMER-OK c++: handshake, peer identity, and records both ways\n");
    return 0;
}
