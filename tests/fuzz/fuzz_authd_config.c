/* V4-8a: the daemon's configuration parser (apps/authd/authd_config.c).
 *
 * The config file is attacker-adjacent in the way that matters: it is a file
 * on disk that an operator edits, parsed by new code before the daemon drops
 * into its event loop, and every value in it becomes a bound the daemon then
 * trusts (buffer sizes, slot counts, timeouts, a pad bucket handed to
 * session_init). A parser that accepts an out-of-range value moves a security
 * decision from review time to run time.
 *
 * THE ORACLE IS NOT A RE-IMPLEMENTATION. For a line-based parser, writing a
 * second line-based parser and diffing them produces two copies of the same
 * misunderstanding -- the "independent model" would not be independent. So the
 * oracle here is the parser's own CONTRACT, checked against its output:
 *
 *   on OK   -- every documented bound in authd_config.h holds for the struct
 *              that came back: strings NUL-terminated inside their capacity
 *              and printable, server_id length in 1..64, max_slots and both
 *              timeouts inside their ranges, pad_bucket one of the six the
 *              record layer accepts, and at least one listener configured.
 *   on FAIL -- the struct is exactly the defaults (the documented "left in the
 *              defaults state" contract), so no half-applied config escapes.
 *   always  -- parsing is deterministic and reads nothing outside the input.
 *
 * That catches the defects that matter (a bound not enforced, a string left
 * unterminated, a partial config surviving an error) without pretending to an
 * independence the shape of the problem does not allow. Non-vacuity is proven
 * the usual way: breaking a bound check in authd_config.c makes this fire.
 */
#include <stdint.h>
#include <string.h>

#include "fuzz_common.h"
#include "authd_config.h"
#include "session.h"

const char *const fuzz_target_name = "authd_config";
/* F372: above AUTHD_CONFIG_MAX_BYTES (65536), not below it. At 4096 the
 * harness returned before parsing anything longer -- deploy/authd.conf.example
 * is 6175 bytes and was never parsed here -- and the TOO_LARGE answer could
 * not be reached at all. */
const size_t fuzz_target_max_len = 66560;

int fuzz_target_command(int argc, char **argv) {
    (void)argc; (void)argv;
    return -1;
}

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    (void)argc; (void)argv;
    fuzz_common_init();
    return 0;
}

static int printable_cstr(const char *s, size_t cap) {
    size_t i = 0;
    for (; i < cap; i++) {
        if (s[i] == '\0') { break; }
        if ((unsigned char)s[i] < 0x20u || (unsigned char)s[i] > 0x7eu) { return 0; }
    }
    return i < cap;            /* a NUL was found inside the buffer */
}

static int bucket_ok(uint32_t b) {
    return b == 1u || b == 16u || b == 64u || b == 256u || b == 1024u || b == 4096u;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size > fuzz_target_max_len) { return 0; }
    const uint8_t *in = fuzz_ptr(data, size);

    authd_config_t cfg;
    size_t line = 0;
    const authd_config_status_t st = authd_config_parse(in, size, &cfg, &line);

    /* F372: the size limit is exactly AUTHD_CONFIG_MAX_BYTES, in both directions */
    FUZZ_ASSERT((st == AUTHD_CFG_ERR_TOO_LARGE) == (size > AUTHD_CONFIG_MAX_BYTES),
                "TOO_LARGE is not exactly a config over AUTHD_CONFIG_MAX_BYTES");

    /* determinism: the same bytes must give the same answer and the same struct */
    {
        authd_config_t cfg2;
        size_t line2 = 0;
        const authd_config_status_t st2 = authd_config_parse(in, size, &cfg2, &line2);
        FUZZ_ASSERT(st2 == st && line2 == line && memcmp(&cfg, &cfg2, sizeof cfg) == 0,
                    "authd_config_parse is not deterministic");
    }

    if (st == AUTHD_CFG_OK) {
        /* every documented bound, re-checked against the result */
        FUZZ_ASSERT(printable_cstr(cfg.store_path, sizeof cfg.store_path),
                    "store_path is not a printable NUL-terminated string");
        FUZZ_ASSERT(printable_cstr(cfg.key_path, sizeof cfg.key_path),
                    "key_path is not a printable NUL-terminated string");
        FUZZ_ASSERT(printable_cstr(cfg.listen_unix, sizeof cfg.listen_unix),
                    "listen_unix is not a printable NUL-terminated string");
        FUZZ_ASSERT(cfg.store_path[0] != '\0' && cfg.key_path[0] != '\0',
                    "a required path came back empty on OK");
        FUZZ_ASSERT(cfg.server_id_len >= 1u && cfg.server_id_len <= AUTHD_ID_MAX,
                    "server_id_len out of range on OK");
        for (size_t i = 0; i < cfg.server_id_len; i++) {
            FUZZ_ASSERT(cfg.server_id[i] >= 0x20u && cfg.server_id[i] <= 0x7eu,
                        "server_id contains a non-printable byte on OK");
        }
        FUZZ_ASSERT(cfg.max_slots >= AUTHD_SLOTS_MIN && cfg.max_slots <= AUTHD_SLOTS_MAX,
                    "max_slots out of range on OK");
        FUZZ_ASSERT(cfg.handshake_timeout_ms >= AUTHD_TIMEOUT_MS_MIN &&
                        cfg.handshake_timeout_ms <= AUTHD_TIMEOUT_MS_MAX,
                    "handshake_timeout_ms out of range on OK");
        FUZZ_ASSERT(cfg.pre_hello_timeout_ms == 0u ||
                        (cfg.pre_hello_timeout_ms >= AUTHD_TIMEOUT_MS_MIN &&
                         cfg.pre_hello_timeout_ms <= cfg.handshake_timeout_ms),
                    "pre_hello_timeout_ms out of range on OK");
        FUZZ_ASSERT(cfg.pre_hello_evict_grace_ms == 0u ||
                        (cfg.pre_hello_evict_grace_ms >= AUTHD_TIMEOUT_MS_MIN &&
                         cfg.pre_hello_evict_grace_ms <= AUTHD_TIMEOUT_MS_MAX),
                    "pre_hello_evict_grace_ms out of range on OK");
        {
            const uint32_t min_ledger = (cfg.max_slots < AUTHD_REPLAY_LEDGER_MAX)
                                            ? cfg.max_slots
                                            : AUTHD_REPLAY_LEDGER_MAX;
            FUZZ_ASSERT(cfg.replay_ledger_slots == 0u ||
                            (cfg.replay_ledger_slots >= min_ledger &&
                             cfg.replay_ledger_slots <= AUTHD_REPLAY_LEDGER_MAX),
                        "replay_ledger_slots out of range on OK");
        }
        FUZZ_ASSERT(cfg.max_logins_per_handle_per_min <= AUTHD_MAX_LOGINS_PER_HANDLE_MAX,
                    "max_logins_per_handle_per_min out of range on OK");
        FUZZ_ASSERT(cfg.recovery_fail_floor_ms == 0u ||
                        (cfg.recovery_fail_floor_ms >= AUTHD_RECOVERY_FAIL_FLOOR_MS_MIN &&
                         cfg.recovery_fail_floor_ms <= AUTHD_RECOVERY_FAIL_FLOOR_MS_MAX),
                    "recovery_fail_floor_ms out of range on OK");
        FUZZ_ASSERT(cfg.idle_timeout_ms >= AUTHD_TIMEOUT_MS_MIN &&
                        cfg.idle_timeout_ms <= AUTHD_TIMEOUT_MS_MAX,
                    "idle_timeout_ms out of range on OK");
        FUZZ_ASSERT(bucket_ok(cfg.pad_bucket), "pad_bucket is not one of the six on OK");
        FUZZ_ASSERT(cfg.listen_port != 0u || cfg.listen_unix[0] != '\0',
                    "OK with no listener configured");
        /* V4-10b. The limiter's values are what stand between the decoy flow
         * and an unbounded signature cost (spec §7.3), so a parse that
         * accepted a zero would disable the defence rather than misconfigure
         * it -- and `proxy_protocol` or `proxy_uids` without the listener they
         * configure is a key that does nothing, which the parser refuses
         * rather than silently honours. */
        FUZZ_ASSERT(cfg.rate_per_min >= 1u && cfg.rate_per_min <= RATELIMIT_PER_MIN_MAX,
                    "rate_per_min out of range on OK");
        FUZZ_ASSERT(cfg.rate_burst >= 1u && cfg.rate_burst <= RATELIMIT_BURST_MAX,
                    "rate_burst out of range on OK");
        FUZZ_ASSERT(cfg.rate_global_per_sec >= 1u &&
                        cfg.rate_global_per_sec <= RATELIMIT_GLOBAL_MAX,
                    "rate_global_per_sec out of range on OK");
        FUZZ_ASSERT(cfg.max_conns_per_addr >= 1u &&
                        cfg.max_conns_per_addr <= RATELIMIT_MAX_CONNS_MAX,
                    "max_conns_per_addr out of range on OK");
        FUZZ_ASSERT(cfg.n_proxy_uids <= AUTHD_MAX_UIDS, "too many proxy_uids on OK");
        /* V4-13d. A mode outside its enum would reach authd_log_set_privacy,
         * which refuses it -- at start-up, after the operator was told the
         * file is valid. */
        FUZZ_ASSERT(cfg.log_identities == AUTHD_LOG_IDS_FULL ||
                        cfg.log_identities == AUTHD_LOG_IDS_HASHED ||
                        cfg.log_identities == AUTHD_LOG_IDS_OFF,
                    "log_identities outside its three words on OK");
        FUZZ_ASSERT(cfg.log_client_ip == AUTHD_LOG_IP_FULL ||
                        cfg.log_client_ip == AUTHD_LOG_IP_PREFIX ||
                        cfg.log_client_ip == AUTHD_LOG_IP_OFF,
                    "log_client_ip outside its three words on OK");
        FUZZ_ASSERT((cfg.proxy_protocol_v2 == 0 && cfg.n_proxy_uids == 0u) ||
                        cfg.listen_unix[0] != '\0',
                    "OK with proxy settings but no proxy listener");
        /* V4-14c, F92: an empty allowlist checks no credentials at all, so
         * neither of these may be accepted without one. */
        FUZZ_ASSERT(cfg.site_socket[0] == '\0' || cfg.n_site_uids > 0u,
                    "OK with a site socket but no site_uids");
        FUZZ_ASSERT(!cfg.proxy_protocol_v2 || cfg.n_proxy_uids > 0u,
                    "OK believing PROXY v2 preambles from no named proxy uid");
        /* V4-296, F500: the rest of what the parser enforces, which this
         * oracle did not check -- a mutant parser that widened both ranges
         * and dropped the site/admin clash passed every input. */
        FUZZ_ASSERT(printable_cstr(cfg.key_passphrase_file, sizeof cfg.key_passphrase_file) &&
                        printable_cstr(cfg.site_socket, sizeof cfg.site_socket) &&
                        printable_cstr(cfg.admin_socket, sizeof cfg.admin_socket),
                    "a passphrase-file or socket path is not a printable NUL-terminated string on OK");
        FUZZ_ASSERT(cfg.max_local_slots >= AUTHD_LOCAL_SLOTS_MIN && cfg.max_local_slots <= AUTHD_LOCAL_SLOTS_MAX,
                    "max_local_slots out of range on OK");
        FUZZ_ASSERT(cfg.rotation_due_age_s <= AUTHD_ROTATION_AGE_MAX, "rotation_due_age_s out of range on OK");
        FUZZ_ASSERT(cfg.n_site_uids <= AUTHD_MAX_UIDS && cfg.n_admin_uids >= 1u && cfg.n_admin_uids <= AUTHD_MAX_UIDS,
                    "a uid list is empty where it may not be, or too long, on OK");
        FUZZ_ASSERT((cfg.listen_unix[0] == '\0' || (strcmp(cfg.listen_unix, cfg.site_socket) != 0 &&
                                                     strcmp(cfg.listen_unix, cfg.admin_socket) != 0)) &&
                        (cfg.site_socket[0] == '\0' || strcmp(cfg.site_socket, cfg.admin_socket) != 0),
                    "OK with two sockets on one path (F236)");
    } else {
        /* a failed parse must leave nothing half-applied */
        authd_config_t def;
        authd_config_defaults(&def);
        FUZZ_ASSERT(memcmp(&cfg, &def, sizeof cfg) == 0,
                    "a failed parse left a partially applied config");
    }
    return 0;
}

static void emit_str(fuzz_emit_fn emit, void *ctx, const char *name, const char *s) {
    emit(ctx, name, (const uint8_t *)s, strlen(s));
}

/* F372: a valid config padded with comment lines to exactly `total` bytes. */
static size_t padded_config(uint8_t *out, size_t total) {
    static const char head[] =
        "store_path = /s\nkey_path = /k\nkey_passphrase_file = /p\nserver_id = s\nlisten_port = 1\n";
    size_t n = sizeof head - 1u;
    memcpy(out, head, n);
    while (n < total) {
        const size_t line = (total - n) > 64u ? 64u : (total - n);   /* '#', filler, '\n' */
        if (line > 1u) { out[n++] = (uint8_t)'#'; }
        for (size_t i = 2; i < line; i++) { out[n++] = (uint8_t)'x'; }
        out[n++] = (uint8_t)'\n';
    }
    return n;
}

void fuzz_target_seeds(fuzz_emit_fn emit, void *ctx) {
    emit(ctx, "empty", fuzz_empty, 0);
    {
        static uint8_t big[AUTHD_CONFIG_MAX_BYTES + 1u];
        emit(ctx, "example-sized", big, padded_config(big, 6175u));
        emit(ctx, "max-bytes", big, padded_config(big, AUTHD_CONFIG_MAX_BYTES));
        emit(ctx, "one-over-max-bytes", big, padded_config(big, AUTHD_CONFIG_MAX_BYTES + 1u));
    }
    emit_str(emit, ctx, "minimal-valid",
             "store_path = /var/lib/mldsa-authd/store.sqlite3\n"
             "key_path = /var/lib/mldsa-authd/server.ek\n"
             "key_passphrase_file = /run/credentials/mldsa-authd/pass\n"
             "server_id = authd-server\n"
             "listen_port = 8443\n");
    emit_str(emit, ctx, "full-valid",
             "# a comment\n"
             "store_path = /s\n"
             "key_path = /k\n"
             "key_passphrase_file = /p\n"
             "server_id = s1\n"
             "listen_unix = /run/mldsa-authd/ws.sock\n"
             "listen_port = 1\n"
             "max_slots = 4096\n"
             "handshake_timeout_ms = 100\n"
             "idle_timeout_ms = 600000\n"
             "pad_bucket = 4096\n");
    /* V4-296, F505: the local API's keys and the rotation hint, valid and at
     * each bound, and the socket-path clashes (F236). */
    emit_str(emit, ctx, "local-api-full",
             "store_path = /s\nkey_path = /k\nkey_passphrase_file = /p\nserver_id = s\nlisten_port = 1\n"
             "site_socket = /run/s.sock\nadmin_socket = /run/a.sock\nsite_uids = 33,1001\nadmin_uids = 0\n"
             "max_local_slots = 64\nrotation_due_age_s = 315360000\n"
             "pre_hello_timeout_ms = 100\npre_hello_evict_grace_ms = 100\n"
             "replay_ledger_slots = 2048\nmax_logins_per_handle_per_min = 60\n"
             "recovery_fail_floor_ms = 250\n");
    emit_str(emit, ctx, "local-slots-over",
             "store_path = /s\nkey_path = /k\nkey_passphrase_file = /p\nserver_id = s\nlisten_port = 1\n"
             "max_local_slots = 65\n");
    emit_str(emit, ctx, "rotation-age-over",
             "store_path = /s\nkey_path = /k\nkey_passphrase_file = /p\nserver_id = s\nlisten_port = 1\n"
             "rotation_due_age_s = 315360001\n");
    emit_str(emit, ctx, "site-admin-clash",
             "store_path = /s\nkey_path = /k\nkey_passphrase_file = /p\nserver_id = s\nlisten_port = 1\n"
             "site_socket = /run/x.sock\nadmin_socket = /run/x.sock\nsite_uids = 33\n");
    emit_str(emit, ctx, "listen-site-clash",
             "store_path = /s\nkey_path = /k\nkey_passphrase_file = /p\nserver_id = s\n"
             "listen_unix = /run/x.sock\nsite_socket = /run/x.sock\nsite_uids = 33\n");
    emit_str(emit, ctx, "proxy-v2-full",
             "store_path = /s\nkey_path = /k\nkey_passphrase_file = /p\nserver_id = s\n"
             "listen_unix = /run/p.sock\nproxy_protocol = v2\nproxy_uids = 33,1001\n"
             "rate_per_min = 5\nrate_burst = 10\nrate_global_per_sec = 50\n"
             "max_conns_per_addr = 8\n");
    emit_str(emit, ctx, "proxy-without-listener",
             "store_path = /s\nkey_path = /k\nkey_passphrase_file = /p\nserver_id = s\n"
             "listen_port = 1\nproxy_protocol = v2\n");
    emit_str(emit, ctx, "proxy-protocol-bogus",
             "store_path = /s\nkey_path = /k\nkey_passphrase_file = /p\nserver_id = s\n"
             "listen_unix = /run/p.sock\nproxy_protocol = yes\n");
    emit_str(emit, ctx, "site-socket-no-uids",
             "store_path = /s\nkey_path = /k\nkey_passphrase_file = /p\nserver_id = s\n"
             "listen_port = 1\nsite_socket = /run/s.sock\n");
    emit_str(emit, ctx, "proxy-v2-no-uids",
             "store_path = /s\nkey_path = /k\nkey_passphrase_file = /p\nserver_id = s\n"
             "listen_unix = /run/p.sock\nproxy_protocol = v2\n");
    emit_str(emit, ctx, "log-privacy",
             "store_path = /s\nkey_path = /k\nkey_passphrase_file = /p\nserver_id = s\n"
             "listen_port = 1\nlog_identities = hashed\nlog_client_ip = prefix\n");
    emit_str(emit, ctx, "log-privacy-bogus",
             "store_path = /s\nkey_path = /k\nkey_passphrase_file = /p\nserver_id = s\n"
             "listen_port = 1\nlog_identities = yes\nlog_client_ip = /24\n");
    emit_str(emit, ctx, "rate-zero",
             "store_path = /s\nkey_path = /k\nkey_passphrase_file = /p\nserver_id = s\n"
             "listen_port = 1\nrate_per_min = 0\n");
    emit_str(emit, ctx, "proxy-uids-empty",
             "store_path = /s\nkey_path = /k\nkey_passphrase_file = /p\nserver_id = s\n"
             "listen_unix = /run/p.sock\nproxy_uids = \n");
    emit_str(emit, ctx, "missing-required", "listen_port = 1\n");
    emit_str(emit, ctx, "no-listener",
             "store_path = /s\nkey_path = /k\nkey_passphrase_file = /p\nserver_id = s\n");
    emit_str(emit, ctx, "unknown-key",
             "store_path = /s\nkey_path = /k\nkey_passphrase_file = /p\nserver_id = s\nlisten_port = 1\nnope = 1\n");
    emit_str(emit, ctx, "duplicate-key",
             "store_path = /s\nstore_path = /t\nkey_path = /k\nkey_passphrase_file = /p\nserver_id = s\nlisten_port = 1\n");
    emit_str(emit, ctx, "bucket-32",
             "store_path = /s\nkey_path = /k\nkey_passphrase_file = /p\nserver_id = s\nlisten_port = 1\npad_bucket = 32\n");
    emit_str(emit, ctx, "slots-0",
             "store_path = /s\nkey_path = /k\nkey_passphrase_file = /p\nserver_id = s\nlisten_port = 1\nmax_slots = 0\n");
    emit_str(emit, ctx, "slots-4097",
             "store_path = /s\nkey_path = /k\nkey_passphrase_file = /p\nserver_id = s\nlisten_port = 1\nmax_slots = 4097\n");
    emit_str(emit, ctx, "port-65536",
             "store_path = /s\nkey_path = /k\nserver_id = s\nlisten_port = 65536\n");
    emit_str(emit, ctx, "no-equals", "store_path\n");
    emit_str(emit, ctx, "empty-key", " = /s\n");
    emit_str(emit, ctx, "no-trailing-newline",
             "store_path = /s\nkey_path = /k\nserver_id = s\nlisten_port = 1");
    emit_str(emit, ctx, "overflow-number",
             "store_path = /s\nkey_path = /k\nserver_id = s\nlisten_port = 99999999999\n");
}
