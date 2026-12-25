#include "authd_config.h"

#include <fcntl.h>
#include <stdio.h>
#include <errno.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include "handshake.h" /* HANDSHAKE_PENDING_EXT_MAX */
#include "session.h"   /* SESSION_PAD_BUCKET_* for the bucket whitelist */

_Static_assert(AUTHD_REPLAY_LEDGER_MAX == HANDSHAKE_PENDING_EXT_MAX,
               "replay ledger ceiling must match HANDSHAKE_PENDING_EXT_MAX");

/* Keys. Required ones must appear; the rest have documented defaults. */
#define K_STORE      "store_path"
#define K_KEY        "key_path"
#define K_PASS       "key_passphrase_file"
#define K_SERVER_ID  "server_id"
#define K_UNIX       "listen_unix"
#define K_PORT       "listen_port"
#define K_SLOTS      "max_slots"
#define K_HS_MS      "handshake_timeout_ms"
#define K_IDLE_MS    "idle_timeout_ms"
#define K_BUCKET     "pad_bucket"
#define K_SITE_SOCK  "site_socket"
#define K_ADMIN_SOCK "admin_socket"
#define K_SITE_UIDS  "site_uids"
#define K_ADMIN_UIDS "admin_uids"
#define K_LOCAL_SLOTS "max_local_slots"
#define K_ROT_AGE    "rotation_due_age_s"
#define K_PROXY_UIDS "proxy_uids"
#define K_PROXY_PROTO "proxy_protocol"
#define K_RATE_MIN   "rate_per_min"
#define K_RATE_BURST "rate_burst"
#define K_RATE_GLOBAL "rate_global_per_sec"
#define K_MAX_CONNS  "max_conns_per_addr"
#define K_LOG_IDS    "log_identities"
#define K_LOG_IP     "log_client_ip"
#define K_PIN_FLOOR_US "pin_floor_us"
#define K_MAX_ROT_DAY  "max_rotations_per_day"
#define K_PRE_HELLO_MS "pre_hello_timeout_ms"
#define K_PRE_HELLO_EVICT_MS "pre_hello_evict_grace_ms"
#define K_REPLAY_LEDGER "replay_ledger_slots"
#define K_MAX_LOGINS_HANDLE "max_logins_per_handle_per_min"
#define K_REC_FAIL_FLOOR "recovery_fail_floor_ms"

/* bit index per key, for duplicate and missing detection */
enum { B_STORE, B_KEY, B_PASS, B_SERVER_ID, B_UNIX, B_PORT, B_SLOTS, B_HS_MS, B_IDLE_MS, B_BUCKET,
       B_SITE_SOCK, B_ADMIN_SOCK, B_SITE_UIDS, B_ADMIN_UIDS, B_LOCAL_SLOTS, B_ROT_AGE,
       B_PROXY_UIDS, B_PROXY_PROTO, B_RATE_MIN, B_RATE_BURST, B_RATE_GLOBAL, B_MAX_CONNS,
       B_LOG_IDS, B_LOG_IP, B_PIN_FLOOR_US, B_MAX_ROT_DAY,
       B_PRE_HELLO_MS, B_PRE_HELLO_EVICT_MS, B_REPLAY_LEDGER, B_MAX_LOGINS_HANDLE,
       B_REC_FAIL_FLOOR, B_COUNT };

/* `seen` is a uint32_t, so the key count is a compile-time invariant rather
 * than something a future key silently overflows. */
_Static_assert(B_COUNT <= 32, "the duplicate/missing bitmask holds at most 32 keys");

const char *authd_config_status_name(authd_config_status_t st)
{
    switch (st) {
    case AUTHD_CFG_OK:               return "ok";
    case AUTHD_CFG_ERR_IO:           return "io";
    case AUTHD_CFG_ERR_TOO_LARGE:    return "file-too-large";
    case AUTHD_CFG_ERR_LINE_LONG:    return "line-too-long";
    case AUTHD_CFG_ERR_SYNTAX:       return "syntax";
    case AUTHD_CFG_ERR_UNKNOWN_KEY:  return "unknown-key";
    case AUTHD_CFG_ERR_DUPLICATE_KEY:return "duplicate-key";
    case AUTHD_CFG_ERR_RANGE:        return "value-out-of-range";
    case AUTHD_CFG_ERR_VALUE:        return "malformed-value";
    case AUTHD_CFG_ERR_MISSING:      return "missing-required-key";
    case AUTHD_CFG_ERR_PATH_CLASH:   return "socket-paths-collide";
    default:                         return "unknown";
    }
}

void authd_config_defaults(authd_config_t *out)
{
    if (out == NULL) {
        return;
    }
    memset(out, 0, sizeof *out);
    out->max_slots = 256u;
    out->handshake_timeout_ms = 10000u;
    out->pre_hello_timeout_ms = AUTHD_PRE_HELLO_TIMEOUT_MS_DEFAULT;
    out->pre_hello_evict_grace_ms = AUTHD_PRE_HELLO_EVICT_GRACE_MS_DEFAULT;
    out->idle_timeout_ms = 60000u;
    out->replay_ledger_slots = 0u;
    out->max_logins_per_handle_per_min = AUTHD_MAX_LOGINS_PER_HANDLE_DEFAULT;
    out->recovery_fail_floor_ms = AUTHD_RECOVERY_FAIL_FLOOR_MS_DEFAULT;
    out->pad_bucket = SESSION_PAD_BUCKET_DEFAULT;
    out->rotation_due_age_s = AUTHD_ROTATION_AGE_DEFAULT;
    out->pin_floor_us = AUTHD_PIN_FLOOR_US_DEFAULT;
    out->max_rotations_per_day = AUTHD_MAX_ROTATIONS_DAY_DEFAULT;
    out->max_local_slots = 8u;
    out->proxy_protocol_v2 = 0;
    out->n_proxy_uids = 0u;
    out->rate_per_min = RATELIMIT_PER_MIN_DEFAULT;
    out->rate_burst = RATELIMIT_BURST_DEFAULT;
    out->rate_global_per_sec = RATELIMIT_GLOBAL_PER_SEC_DEF;
    out->max_conns_per_addr = RATELIMIT_MAX_CONNS_DEFAULT;
    out->log_identities = AUTHD_LOG_IDS_FULL;
    out->log_client_ip = AUTHD_LOG_IP_FULL;
    /* The admin socket defaults to root only; the site socket has no default
     * allowlist, so a deployment must name the uid that may reach it. */
    out->admin_uids[0] = (uid_t)0;
    out->n_admin_uids = 1u;
    out->n_site_uids = 0u;
    out->listen_port = 0u;           /* raw listener disabled unless configured */
}

static int is_space(uint8_t c) { return c == ' ' || c == '\t' || c == '\r'; }

/* A printable, non-control ASCII byte. Config values are paths, ids and
 * numbers; anything else (a NUL, a newline smuggled via an escape, a UTF-8
 * blob) is refused rather than stored and later handed to open(). */
static int is_printable(uint8_t c) { return c >= 0x20u && c <= 0x7eu; }

/* Parses an unsigned decimal in [lo, hi]. Rejects empty, non-digits, leading
 * '+'/'-', and anything that would overflow -- no strtoul, whose error
 * reporting is easy to get subtly wrong. */
static authd_config_status_t parse_u32(const uint8_t *v, size_t n, uint32_t lo, uint32_t hi, uint32_t *out)
{
    if (n == 0u) {
        return AUTHD_CFG_ERR_VALUE;
    }
    if (n > 10u) {
        return AUTHD_CFG_ERR_RANGE;   /* any 11+ digit decimal exceeds uint32 */
    }
    uint64_t acc = 0;
    for (size_t i = 0; i < n; i++) {
        if (v[i] < '0' || v[i] > '9') {
            return AUTHD_CFG_ERR_VALUE;
        }
        acc = acc * 10u + (uint64_t)(v[i] - '0');
        if (acc > 0xffffffffULL) {
            return AUTHD_CFG_ERR_RANGE;
        }
    }
    if (acc < (uint64_t)lo || acc > (uint64_t)hi) {
        return AUTHD_CFG_ERR_RANGE;
    }
    *out = (uint32_t)acc;
    return AUTHD_CFG_OK;
}

/* A comma-separated uid allowlist: "33,1001". Empty is refused -- a socket
 * with an empty allowlist would serve nobody, which is almost certainly a typo
 * rather than an intention. */
static authd_config_status_t parse_uids(const uint8_t *v, size_t n, uid_t *out, size_t *n_out)
{
    *n_out = 0u;
    if (n == 0u) {
        return AUTHD_CFG_ERR_VALUE;
    }
    size_t i = 0;
    while (i < n) {
        size_t start = i;
        while (i < n && v[i] != ',') {
            i++;
        }
        const size_t len = i - start;
        if (len == 0u || *n_out >= AUTHD_MAX_UIDS) {
            return (len == 0u) ? AUTHD_CFG_ERR_VALUE : AUTHD_CFG_ERR_RANGE;
        }
        uint32_t u = 0;
        const authd_config_status_t r = parse_u32(v + start, len, 0u, 0x7fffffffu, &u);
        if (r != AUTHD_CFG_OK) {
            return r;
        }
        out[*n_out] = (uid_t)u;
        (*n_out)++;
        if (i < n) {
            i++;                    /* step over the comma */
            /* V4-178, F252: a comma is BETWEEN two uids. One that ends the
             * list was accepted, while one that began it was not. */
            if (i == n) {
                return AUTHD_CFG_ERR_VALUE;
            }
        }
    }
    return AUTHD_CFG_OK;
}

static authd_config_status_t copy_str(const uint8_t *v, size_t n, char *dst, size_t cap)
{
    if (n == 0u || n >= cap) {
        return AUTHD_CFG_ERR_VALUE;
    }
    for (size_t i = 0; i < n; i++) {
        if (!is_printable(v[i])) {
            return AUTHD_CFG_ERR_VALUE;
        }
    }
    memcpy(dst, v, n);
    dst[n] = '\0';
    return AUTHD_CFG_OK;
}

static int key_is(const uint8_t *k, size_t kn, const char *name)
{
    size_t n = strlen(name);
    return kn == n && memcmp(k, name, n) == 0;
}

/* F236: what a whole-file refusal is about. A pointer to a literal, set by
 * the parse that fails and cleared by the next one. */
static const char *g_detail = "";

const char *authd_config_error_detail(void)
{
    return g_detail;
}

static authd_config_status_t whole_file(authd_config_status_t st, const char *what)
{
    g_detail = what;
    return st;
}

authd_config_status_t authd_config_parse(const uint8_t *buf, size_t len,
                                         authd_config_t *out, size_t *err_line)
{
    g_detail = "";
    if (err_line != NULL) {
        *err_line = 0;
    }
    if (out == NULL || (buf == NULL && len != 0u)) {
        return AUTHD_CFG_ERR_SYNTAX;
    }
    authd_config_defaults(out);
    if (len > AUTHD_CONFIG_MAX_BYTES) {
        return AUTHD_CFG_ERR_TOO_LARGE;
    }

    /* Parsed into a LOCAL and committed to *out only once every check has
     * passed. An earlier version assigned straight into *out and reset it on
     * each error path -- which is exactly the shape that leaves a partially
     * applied config when a path forgets, and fuzz_authd_config caught three
     * such paths (unknown key, syntax, over-long line) on its first run.
     * Commit-on-success makes that class of bug unrepresentable. */
    authd_config_t cfg;
    authd_config_defaults(&cfg);

    uint32_t seen = 0u;
    size_t line_no = 0;
    size_t i = 0;

    while (i <= len) {
        /* find the end of this line */
        size_t start = i;
        while (i < len && buf[i] != '\n') {
            i++;
        }
        size_t end = i;              /* exclusive */
        int had_newline = (i < len);
        i++;                         /* step over the '\n' (or past len to stop) */

        if (start == len && !had_newline) {
            break;                   /* trailing content consumed exactly */
        }
        line_no++;

        if (end - start > AUTHD_CONFIG_MAX_LINE) {
            if (err_line != NULL) { *err_line = line_no; }
            return AUTHD_CFG_ERR_LINE_LONG;
        }

        /* trim leading/trailing space */
        while (start < end && is_space(buf[start])) { start++; }
        while (end > start && is_space(buf[end - 1u])) { end--; }

        if (start == end) {
            if (!had_newline) { break; }
            continue;                /* blank */
        }
        if (buf[start] == '#') {
            if (!had_newline) { break; }
            continue;                /* comment */
        }

        /* split on the first '=' */
        size_t eq = start;
        while (eq < end && buf[eq] != '=') { eq++; }
        if (eq == end) {
            if (err_line != NULL) { *err_line = line_no; }
            return AUTHD_CFG_ERR_SYNTAX;
        }
        size_t ks = start, ke = eq;
        while (ke > ks && is_space(buf[ke - 1u])) { ke--; }
        size_t vs = eq + 1u, ve = end;
        while (vs < ve && is_space(buf[vs])) { vs++; }

        const uint8_t *k = buf + ks;
        size_t kn = ke - ks;
        const uint8_t *v = buf + vs;
        size_t vn = ve - vs;

        if (kn == 0u) {
            if (err_line != NULL) { *err_line = line_no; }
            return AUTHD_CFG_ERR_SYNTAX;
        }

        /* 1. resolve the key */
        int bit = -1;
        if (key_is(k, kn, K_STORE))          { bit = B_STORE; }
        else if (key_is(k, kn, K_KEY))       { bit = B_KEY; }
        else if (key_is(k, kn, K_PASS))      { bit = B_PASS; }
        else if (key_is(k, kn, K_UNIX))      { bit = B_UNIX; }
        else if (key_is(k, kn, K_SERVER_ID)) { bit = B_SERVER_ID; }
        else if (key_is(k, kn, K_PORT))      { bit = B_PORT; }
        else if (key_is(k, kn, K_SLOTS))     { bit = B_SLOTS; }
        else if (key_is(k, kn, K_HS_MS))     { bit = B_HS_MS; }
        else if (key_is(k, kn, K_IDLE_MS))   { bit = B_IDLE_MS; }
        else if (key_is(k, kn, K_BUCKET))    { bit = B_BUCKET; }
        else if (key_is(k, kn, K_SITE_SOCK)) { bit = B_SITE_SOCK; }
        else if (key_is(k, kn, K_ADMIN_SOCK)){ bit = B_ADMIN_SOCK; }
        else if (key_is(k, kn, K_SITE_UIDS)) { bit = B_SITE_UIDS; }
        else if (key_is(k, kn, K_ADMIN_UIDS)){ bit = B_ADMIN_UIDS; }
        else if (key_is(k, kn, K_LOCAL_SLOTS)) { bit = B_LOCAL_SLOTS; }
        else if (key_is(k, kn, K_ROT_AGE))   { bit = B_ROT_AGE; }
        else if (key_is(k, kn, K_PROXY_UIDS)) { bit = B_PROXY_UIDS; }
        else if (key_is(k, kn, K_PROXY_PROTO)) { bit = B_PROXY_PROTO; }
        else if (key_is(k, kn, K_RATE_MIN))  { bit = B_RATE_MIN; }
        else if (key_is(k, kn, K_RATE_BURST)) { bit = B_RATE_BURST; }
        else if (key_is(k, kn, K_RATE_GLOBAL)) { bit = B_RATE_GLOBAL; }
        else if (key_is(k, kn, K_MAX_CONNS)) { bit = B_MAX_CONNS; }
        else if (key_is(k, kn, K_LOG_IDS))   { bit = B_LOG_IDS; }
        else if (key_is(k, kn, K_LOG_IP))    { bit = B_LOG_IP; }
        else if (key_is(k, kn, K_PIN_FLOOR_US)) { bit = B_PIN_FLOOR_US; }
        else if (key_is(k, kn, K_MAX_ROT_DAY))  { bit = B_MAX_ROT_DAY; }
        else if (key_is(k, kn, K_PRE_HELLO_MS)) { bit = B_PRE_HELLO_MS; }
        else if (key_is(k, kn, K_PRE_HELLO_EVICT_MS)) { bit = B_PRE_HELLO_EVICT_MS; }
        else if (key_is(k, kn, K_REPLAY_LEDGER)) { bit = B_REPLAY_LEDGER; }
        else if (key_is(k, kn, K_MAX_LOGINS_HANDLE)) { bit = B_MAX_LOGINS_HANDLE; }
        else if (key_is(k, kn, K_REC_FAIL_FLOOR)) { bit = B_REC_FAIL_FLOOR; }
        else {
            if (err_line != NULL) { *err_line = line_no; }
            return AUTHD_CFG_ERR_UNKNOWN_KEY;
        }

        /* 2. a repeated key is a structural error regardless of its value */
        if ((seen & (1u << bit)) != 0u) {
            if (err_line != NULL) { *err_line = line_no; }
            return AUTHD_CFG_ERR_DUPLICATE_KEY;
        }

        /* 3. only now is the value parsed */
        authd_config_status_t r = AUTHD_CFG_OK;
        uint32_t u = 0;

        if (bit == B_STORE) {
            r = copy_str(v, vn, cfg.store_path, sizeof cfg.store_path);
        } else if (bit == B_KEY) {
            r = copy_str(v, vn, cfg.key_path, sizeof cfg.key_path);
        } else if (bit == B_PASS) {
            r = copy_str(v, vn, cfg.key_passphrase_file, sizeof cfg.key_passphrase_file);
        } else if (bit == B_SITE_SOCK) {
            r = copy_str(v, vn, cfg.site_socket, sizeof cfg.site_socket);
        } else if (bit == B_ADMIN_SOCK) {
            r = copy_str(v, vn, cfg.admin_socket, sizeof cfg.admin_socket);
        } else if (bit == B_SITE_UIDS) {
            r = parse_uids(v, vn, cfg.site_uids, &cfg.n_site_uids);
        } else if (bit == B_ADMIN_UIDS) {
            r = parse_uids(v, vn, cfg.admin_uids, &cfg.n_admin_uids);
        } else if (bit == B_LOCAL_SLOTS) {
            r = parse_u32(v, vn, AUTHD_LOCAL_SLOTS_MIN, AUTHD_LOCAL_SLOTS_MAX, &cfg.max_local_slots);
        } else if (bit == B_UNIX) {
            r = copy_str(v, vn, cfg.listen_unix, sizeof cfg.listen_unix);
        } else if (bit == B_SERVER_ID) {
            if (vn == 0u || vn > AUTHD_ID_MAX) {
                r = AUTHD_CFG_ERR_VALUE;
            } else {
                for (size_t j = 0; j < vn && r == AUTHD_CFG_OK; j++) {
                    if (!is_printable(v[j])) { r = AUTHD_CFG_ERR_VALUE; }
                }
                if (r == AUTHD_CFG_OK) {
                    memcpy(cfg.server_id, v, vn);
                    cfg.server_id_len = vn;
                }
            }
        } else if (bit == B_PORT) {
            r = parse_u32(v, vn, 0u, 65535u, &u);
            if (r == AUTHD_CFG_OK) { cfg.listen_port = (uint16_t)u; }
        } else if (bit == B_SLOTS) {
            r = parse_u32(v, vn, AUTHD_SLOTS_MIN, AUTHD_SLOTS_MAX, &cfg.max_slots);
        } else if (bit == B_HS_MS) {
            r = parse_u32(v, vn, AUTHD_TIMEOUT_MS_MIN, AUTHD_TIMEOUT_MS_MAX, &cfg.handshake_timeout_ms);
        } else if (bit == B_IDLE_MS) {
            r = parse_u32(v, vn, AUTHD_TIMEOUT_MS_MIN, AUTHD_TIMEOUT_MS_MAX, &cfg.idle_timeout_ms);
        } else if (bit == B_PROXY_UIDS) {
            r = parse_uids(v, vn, cfg.proxy_uids, &cfg.n_proxy_uids);
        } else if (bit == B_PROXY_PROTO) {
            /* An enumerated value, not a boolean: "v2" names the mechanism, so
             * adding a second one later does not have to redefine what `on`
             * meant. Anything else is refused rather than guessed. */
            if (vn == 4u && memcmp(v, "none", 4) == 0) {
                cfg.proxy_protocol_v2 = 0;
            } else if (vn == 2u && memcmp(v, "v2", 2) == 0) {
                cfg.proxy_protocol_v2 = 1;
            } else {
                r = AUTHD_CFG_ERR_VALUE;
            }
        } else if (bit == B_RATE_MIN) {
            r = parse_u32(v, vn, 1u, RATELIMIT_PER_MIN_MAX, &cfg.rate_per_min);
        } else if (bit == B_RATE_BURST) {
            r = parse_u32(v, vn, 1u, RATELIMIT_BURST_MAX, &cfg.rate_burst);
        } else if (bit == B_RATE_GLOBAL) {
            r = parse_u32(v, vn, 1u, RATELIMIT_GLOBAL_MAX, &cfg.rate_global_per_sec);
        } else if (bit == B_MAX_CONNS) {
            r = parse_u32(v, vn, 1u, RATELIMIT_MAX_CONNS_MAX, &cfg.max_conns_per_addr);
        } else if (bit == B_LOG_IDS) {
            /* Words, not a boolean, for the reason proxy_protocol is: the three
             * settings are three different journals, and "yes" names none. */
            if (authd_log_ids_parse(v, vn, &cfg.log_identities) != 0) { r = AUTHD_CFG_ERR_VALUE; }
        } else if (bit == B_LOG_IP) {
            if (authd_log_ip_parse(v, vn, &cfg.log_client_ip) != 0) { r = AUTHD_CFG_ERR_VALUE; }
        } else if (bit == B_ROT_AGE) {
            /* 0 is legal and means "never hint", so the minimum is 0, not 1. */
            r = parse_u32(v, vn, 0u, AUTHD_ROTATION_AGE_MAX, &cfg.rotation_due_age_s);
        } else if (bit == B_PIN_FLOOR_US) {
            r = parse_u32(v, vn, AUTHD_PIN_FLOOR_US_MIN, AUTHD_PIN_FLOOR_US_MAX, &cfg.pin_floor_us);
        } else if (bit == B_MAX_ROT_DAY) {
            r = parse_u32(v, vn, 0u, AUTHD_MAX_ROTATIONS_DAY_MAX, &cfg.max_rotations_per_day);
        } else if (bit == B_PRE_HELLO_MS) {
            r = parse_u32(v, vn, 0u, AUTHD_TIMEOUT_MS_MAX, &u);
            if (r == AUTHD_CFG_OK && u != 0u && u < AUTHD_TIMEOUT_MS_MIN) {
                r = AUTHD_CFG_ERR_RANGE;
            }
            if (r == AUTHD_CFG_OK) { cfg.pre_hello_timeout_ms = u; }
        } else if (bit == B_PRE_HELLO_EVICT_MS) {
            r = parse_u32(v, vn, 0u, AUTHD_TIMEOUT_MS_MAX, &u);
            if (r == AUTHD_CFG_OK && u != 0u && u < AUTHD_TIMEOUT_MS_MIN) {
                r = AUTHD_CFG_ERR_RANGE;
            }
            if (r == AUTHD_CFG_OK) { cfg.pre_hello_evict_grace_ms = u; }
        } else if (bit == B_REPLAY_LEDGER) {
            r = parse_u32(v, vn, 0u, AUTHD_REPLAY_LEDGER_MAX, &cfg.replay_ledger_slots);
        } else if (bit == B_MAX_LOGINS_HANDLE) {
            r = parse_u32(v, vn, 0u, AUTHD_MAX_LOGINS_PER_HANDLE_MAX, &cfg.max_logins_per_handle_per_min);
        } else if (bit == B_REC_FAIL_FLOOR) {
            r = parse_u32(v, vn, 0u, AUTHD_RECOVERY_FAIL_FLOOR_MS_MAX, &u);
            if (r == AUTHD_CFG_OK && u != 0u && u < AUTHD_RECOVERY_FAIL_FLOOR_MS_MIN) {
                r = AUTHD_CFG_ERR_RANGE;
            }
            if (r == AUTHD_CFG_OK) { cfg.recovery_fail_floor_ms = u; }
        } else {
            r = parse_u32(v, vn, 1u, SESSION_PAD_BUCKET_MAX, &u);
            if (r == AUTHD_CFG_OK) {
                /* the same six the record layer accepts -- a range check alone
                 * would admit 32, which session_init would then reject at a
                 * much less helpful moment */
                if (u == 1u || u == 16u || u == 64u || u == 256u || u == 1024u || u == 4096u) {
                    cfg.pad_bucket = u;
                } else {
                    r = AUTHD_CFG_ERR_RANGE;
                }
            }
        }

        if (r != AUTHD_CFG_OK) {
            if (err_line != NULL) { *err_line = line_no; }
            return r;
        }
        seen |= (1u << bit);

        if (!had_newline) {
            break;
        }
    }

    /* required keys */
    const int required[] = { B_STORE, B_KEY, B_PASS, B_SERVER_ID };
    static const char *const required_name[] = { K_STORE, K_KEY, K_PASS, K_SERVER_ID };
    for (size_t j = 0; j < sizeof required / sizeof required[0]; j++) {
        if ((seen & (1u << required[j])) == 0u) {
            return whole_file(AUTHD_CFG_ERR_MISSING, required_name[j]);
        }
    }
    /* at least one listener must be configured, or the daemon can serve nobody */
    if (cfg.listen_port == 0u && cfg.listen_unix[0] == '\0') {
        return whole_file(AUTHD_CFG_ERR_MISSING, "listen_unix or listen_port (no listener is configured)");
    }
    /* Both of these configure the proxy-facing listener, so naming either
     * without it is a mistake the operator wants to hear about now rather than
     * discover as an absent rate limit. */
    if ((cfg.proxy_protocol_v2 || cfg.n_proxy_uids > 0u) && cfg.listen_unix[0] == '\0') {
        return whole_file(AUTHD_CFG_ERR_MISSING,
                          "listen_unix (proxy_protocol and proxy_uids configure that listener)");
    }
    /* Req 11 has no "unless unconfigured" (audit finding F92). An EMPTY
     * allowlist means "check no peer credentials at all" to the listener, and
     * leaving the key out produced exactly that silently: site.sock then relied
     * on its 0660 mode alone, and a PROXY v2 preamble was believed from ANY
     * member of the socket's group -- the self-reported address Req 11 exists
     * to prevent. A site socket must name who may use it, and a proxy-facing
     * listener that believes preambles must name the proxy. (admin_uids
     * defaults to root, and an explicitly empty list is already refused.) A
     * development setup that wants no proxy names its own uid. */
    if (cfg.site_socket[0] != '\0' && cfg.n_site_uids == 0u) {
        return whole_file(AUTHD_CFG_ERR_MISSING, "site_uids (site_socket is set)");
    }
    if (cfg.proxy_protocol_v2 && cfg.n_proxy_uids == 0u) {
        return whole_file(AUTHD_CFG_ERR_MISSING, "proxy_uids (proxy_protocol = v2)");
    }
    /* F236: three sockets, three paths. Two on one path passed this check,
     * the first bound, and the second found "a daemon" already listening --
     * its own -- and failed as in-use with exit 1, at start and not here. */
    if (cfg.listen_unix[0] != '\0' && strcmp(cfg.listen_unix, cfg.site_socket) == 0) {
        return whole_file(AUTHD_CFG_ERR_PATH_CLASH, "listen_unix and site_socket");
    }
    if (cfg.listen_unix[0] != '\0' && strcmp(cfg.listen_unix, cfg.admin_socket) == 0) {
        return whole_file(AUTHD_CFG_ERR_PATH_CLASH, "listen_unix and admin_socket");
    }
    if (cfg.site_socket[0] != '\0' && strcmp(cfg.site_socket, cfg.admin_socket) == 0) {
        return whole_file(AUTHD_CFG_ERR_PATH_CLASH, "site_socket and admin_socket");
    }
    if ((seen & (1u << B_PRE_HELLO_MS)) == 0u) {
        if (cfg.pre_hello_timeout_ms > cfg.handshake_timeout_ms) {
            cfg.pre_hello_timeout_ms = cfg.handshake_timeout_ms;
        }
    } else if (cfg.pre_hello_timeout_ms != 0u && cfg.pre_hello_timeout_ms > cfg.handshake_timeout_ms) {
        return whole_file(AUTHD_CFG_ERR_RANGE, "pre_hello_timeout_ms (exceeds handshake_timeout_ms)");
    }
    if (cfg.replay_ledger_slots != 0u) {
        const uint32_t min_ledger = (cfg.max_slots < AUTHD_REPLAY_LEDGER_MAX)
                                        ? cfg.max_slots
                                        : AUTHD_REPLAY_LEDGER_MAX;
        if (cfg.replay_ledger_slots < min_ledger) {
            return whole_file(AUTHD_CFG_ERR_RANGE, "replay_ledger_slots (below min(max_slots, 2048))");
        }
    }
    (void)B_COUNT;
    *out = cfg;                 /* the single commit point */
    return AUTHD_CFG_OK;
}

size_t authd_config_effective_ledger_cap(const authd_config_t *cfg)
{
    if (cfg == NULL) {
        return (size_t)AUTHD_REPLAY_LEDGER_DEFAULT_MIN;
    }
    size_t min_cap = ((size_t)cfg->max_slots < (size_t)AUTHD_REPLAY_LEDGER_MAX)
                         ? (size_t)cfg->max_slots
                         : (size_t)AUTHD_REPLAY_LEDGER_MAX;
    if (cfg->replay_ledger_slots != 0u) {
        const size_t explicit_cap = (size_t)cfg->replay_ledger_slots;
        return (explicit_cap > (size_t)AUTHD_REPLAY_LEDGER_MAX)
                   ? (size_t)AUTHD_REPLAY_LEDGER_MAX
                   : explicit_cap;
    }
    size_t cap = (min_cap > (size_t)AUTHD_REPLAY_LEDGER_DEFAULT_MIN)
                     ? min_cap
                     : (size_t)AUTHD_REPLAY_LEDGER_DEFAULT_MIN;
    if (cap > (size_t)AUTHD_REPLAY_LEDGER_MAX) {
        cap = (size_t)AUTHD_REPLAY_LEDGER_MAX;
    }
    return cap;
}

authd_config_status_t authd_config_load(const char *path, authd_config_t *out, size_t *err_line)
{
    if (path == NULL || out == NULL) {
        return AUTHD_CFG_ERR_IO;
    }
    authd_config_defaults(out);
    if (err_line != NULL) { *err_line = 0; }

    /* F297: O_NONBLOCK -- a FIFO is refused below, not waited on. */
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
        return AUTHD_CFG_ERR_IO;               /* errno: open's */
    }
    struct stat st;
    if (fstat(fd, &st) != 0) {
        const int e = errno;
        (void)close(fd);
        errno = e;
        return AUTHD_CFG_ERR_IO;
    }
    if (!S_ISREG(st.st_mode)) {
        (void)close(fd);
        errno = 0;                             /* "not a regular file" */
        return AUTHD_CFG_ERR_IO;
    }
    if (st.st_size < 0 || (uintmax_t)st.st_size > (uintmax_t)AUTHD_CONFIG_MAX_BYTES) {
        (void)close(fd);
        return AUTHD_CFG_ERR_TOO_LARGE;
    }
    static uint8_t buf[AUTHD_CONFIG_MAX_BYTES];
    size_t total = 0;
    while (total < (size_t)st.st_size) {
        ssize_t n = read(fd, buf + total, (size_t)st.st_size - total);
        if (n < 0) {
            const int e = errno;
            (void)close(fd);
            errno = e;
            return AUTHD_CFG_ERR_IO;
        }
        if (n == 0) {
            break;
        }
        total += (size_t)n;
    }
    (void)close(fd);
    const authd_config_status_t parsed = authd_config_parse(buf, total, out, err_line);
    if (parsed == AUTHD_CFG_OK) {
        /* F899: after the parse, which commits *out whole. */
        out->file_seen = 1;
        out->file_uid = st.st_uid;
        out->file_mode = (uint32_t)(st.st_mode & 07777);
    }
    return parsed;
}

const char *authd_config_io_cause(int e)
{
    return e == 0 ? "not a regular file" : strerror(e);
}

/* ---- filesystem checks (V4-9b) ------------------------------------------ */

static void detail_set(char *detail, size_t cap, const char *key, const char *val, const char *why)
{
    if (detail != NULL && cap > 0u) {
        (void)snprintf(detail, cap, "%s = %s: %s", key, val, why);
    }
}

/* F444: why stat() said no. Every failure read "does not exist", and for an
 * operator running `authd_admin --check-config` as themselves a key under the
 * daemon's 0700 directory is EACCES, not ENOENT: the file the check called
 * missing was there. */
static const char *why_not(int e, const char *missing)
{
    return (e == EACCES) ? "cannot be reached as this user (permission denied: run it as the service user)"
                         : missing;
}

/* Cuts `path` down to its directory, given its last slash. A file directly
 * under the root has the root as its directory: "/x" becomes "/". (F336:
 * this wrote a '/' over the '/' that was already there, left "/x" whole, and
 * then refused it because "/x" is not a directory -- so a store or a socket
 * placed directly under / was refused as "its directory does not exist".) */
static void dir_of(char *path, char *last_slash)
{
    if (last_slash == path) {
        path[1] = '\0';
    } else {
        *last_slash = '\0';
    }
}

/* A configured Unix socket path must fit sun_path, and its directory must
 * already exist -- the daemon creates sockets, never directories. */
static authd_config_status_t check_sock(const char *key, const char *path, char *detail, size_t cap)
{
    if (path[0] == '\0') {
        return AUTHD_CFG_OK;   /* "" means the listener is disabled */
    }
    struct sockaddr_un probe;
    if (strlen(path) >= sizeof probe.sun_path) {
        detail_set(detail, cap, key, path, "path too long for a Unix socket");
        return AUTHD_CFG_ERR_VALUE;
    }
    char dir[AUTHD_PATH_MAX + 1u];
    (void)snprintf(dir, sizeof dir, "%s", path);
    char *slash = strrchr(dir, '/');
    if (slash != NULL) {
        dir_of(dir, slash);
        struct stat st;
        const int gone = stat(dir, &st) != 0;
        if (gone || !S_ISDIR(st.st_mode)) {
            detail_set(detail, cap, key, path,
                       gone ? why_not(errno, "its directory does not exist") : "its directory does not exist");
            return AUTHD_CFG_ERR_VALUE;
        }
    }
    return AUTHD_CFG_OK;
}

/* F400: nothing that is not a socket may already be at a socket path. The
 * listener replaces a stale SOCKET and refuses anything else, so a path
 * naming a regular file or a directory (the store, mistyped into
 * site_socket) was "is valid" to --check-config and "path" at the start,
 * exit 1, every two seconds. Not followed: a symlink is not a socket either.
 * Asked by --check-config alone, like the store's shape below: the start
 * keeps its own refusal, which names the listener. */
static authd_config_status_t sock_is_free(const char *key, const char *path, char *detail, size_t cap)
{
    struct stat there;
    if (path[0] != '\0' && lstat(path, &there) == 0 && !S_ISSOCK(there.st_mode)) {
        detail_set(detail, cap, key, path, "something that is not a socket is already there");
        return AUTHD_CFG_ERR_VALUE;
    }
    return AUTHD_CFG_OK;
}

static authd_config_status_t check_regular(const char *key, const char *path, char *detail, size_t cap)
{
    struct stat st;
    if (stat(path, &st) != 0) {
        detail_set(detail, cap, key, path, why_not(errno, "does not exist"));
        return AUTHD_CFG_ERR_VALUE;
    }
    if (!S_ISREG(st.st_mode)) {
        detail_set(detail, cap, key, path, "is not a regular file");
        return AUTHD_CFG_ERR_VALUE;
    }
    return AUTHD_CFG_OK;
}

/* F362: a store that is there must be one the start can open. Only its
 * directory was looked at, so `--check-config` said "is valid" of a
 * store_path that named a directory, or the key file, and the start then
 * failed with `io` or `database-error`: ExecStartPre passed and ExecStart did
 * not, every two seconds. A file that cannot be read by whoever runs the
 * check is left to the start (authd_admin shares this function, and an
 * operator need not be able to read the store); an empty file is what SQLite
 * takes for a new database.
 *
 * For --check-config only, in both binaries. The start does not ask: it
 * opens the store and reports what the store says (`io`, `database-error`),
 * exit 1, as spec 13 has it (F126). */
authd_config_status_t authd_config_check_store(const authd_config_t *cfg, char *detail, size_t cap)
{
    if (cfg == NULL) {
        return AUTHD_CFG_ERR_VALUE;
    }
    authd_config_status_t socks;
    if ((socks = sock_is_free(K_UNIX, cfg->listen_unix, detail, cap)) != AUTHD_CFG_OK ||
        (socks = sock_is_free(K_SITE_SOCK, cfg->site_socket, detail, cap)) != AUTHD_CFG_OK ||
        (socks = sock_is_free(K_ADMIN_SOCK, cfg->admin_socket, detail, cap)) != AUTHD_CFG_OK) {
        return socks;
    }
    const char *path = cfg->store_path;
    static const char magic[16] = "SQLite format 3";      /* with its NUL: 16 bytes */
    struct stat st;
    /* F704 (V4-347): what the start refuses since V4-345, said here first.
     * Whether the SERVICE user can write the store is not asked: whoever
     * runs this check is often not that user. */
    if (lstat(path, &st) == 0 && S_ISLNK(st.st_mode)) {
        detail_set(detail, cap, K_STORE, path, "is a symbolic link; name the file itself");
        return AUTHD_CFG_ERR_VALUE;
    }
    if (stat(path, &st) != 0) {
        return AUTHD_CFG_OK;                              /* absent: store_open creates it */
    }
    if (!S_ISREG(st.st_mode)) {
        detail_set(detail, cap, K_STORE, path, "is not a regular file");
        return AUTHD_CFG_ERR_VALUE;
    }
    const int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return AUTHD_CFG_OK;
    }
    char head[sizeof magic];
    const ssize_t n = read(fd, head, sizeof head);
    (void)close(fd);
    if (n != 0 && (n != (ssize_t)sizeof head || memcmp(head, magic, sizeof magic) != 0)) {
        detail_set(detail, cap, K_STORE, path, "is not a store (not an SQLite database)");
        return AUTHD_CFG_ERR_VALUE;
    }
    return AUTHD_CFG_OK;
}

/* F363: two socket paths that are one file under two spellings. The parser
 * compares the strings (F236); `d/p.sock` and `./d/p.sock`, or a path through
 * a symlinked directory, passed it, and the daemon then found "a daemon"
 * listening on its second socket -- itself. Same directory (by device and
 * inode) and same last component is the same file. */
static int same_socket(const char *a, const char *b)
{
    if (a[0] == '\0' || b[0] == '\0') {
        return 0;
    }
    char da[AUTHD_PATH_MAX + 1u], db[AUTHD_PATH_MAX + 1u];
    (void)snprintf(da, sizeof da, "%s", a);
    (void)snprintf(db, sizeof db, "%s", b);
    char *sa = strrchr(da, '/'), *sb = strrchr(db, '/');
    const char *na = (sa != NULL) ? a + (sa - da) + 1 : a;
    const char *nb = (sb != NULL) ? b + (sb - db) + 1 : b;
    if (strcmp(na, nb) != 0) {
        return 0;
    }
    if (sa != NULL) { dir_of(da, sa); } else { (void)snprintf(da, sizeof da, "."); }
    if (sb != NULL) { dir_of(db, sb); } else { (void)snprintf(db, sizeof db, "."); }
    struct stat ta, tb;
    return stat(da, &ta) == 0 && stat(db, &tb) == 0 && ta.st_dev == tb.st_dev && ta.st_ino == tb.st_ino;
}

int authd_config_shared_uid(const authd_config_t *cfg, uid_t *uid_out)
{
    for (size_t i = 0; i < cfg->n_site_uids; i++) {
        for (size_t j = 0; j < cfg->n_proxy_uids; j++) {
            if (cfg->site_uids[i] == cfg->proxy_uids[j]) {
                if (uid_out != NULL) {
                    *uid_out = cfg->site_uids[i];
                }
                return 1;
            }
        }
    }
    return 0;
}

authd_config_status_t authd_config_check_paths(const authd_config_t *cfg, char *detail, size_t detail_cap)
{
    if (cfg == NULL) {
        return AUTHD_CFG_ERR_VALUE;
    }
    if (detail != NULL && detail_cap > 0u) {
        detail[0] = '\0';
    }
    authd_config_status_t st;
    if ((st = check_regular(K_KEY, cfg->key_path, detail, detail_cap)) != AUTHD_CFG_OK ||
        (st = check_regular(K_PASS, cfg->key_passphrase_file, detail, detail_cap)) != AUTHD_CFG_OK) {
        return st;
    }
    /* The store itself may legitimately be absent -- store_open creates it --
     * but its directory may not, because nothing in the daemon does mkdir. */
    {
        char dir[AUTHD_PATH_MAX + 1u];
        (void)snprintf(dir, sizeof dir, "%s", cfg->store_path);
        char *slash = strrchr(dir, '/');
        if (slash != NULL) {
            dir_of(dir, slash);
            struct stat ds;
            const int gone = stat(dir, &ds) != 0;
            if (gone || !S_ISDIR(ds.st_mode)) {
                detail_set(detail, detail_cap, K_STORE, cfg->store_path,
                           gone ? why_not(errno, "its directory does not exist") : "its directory does not exist");
                return AUTHD_CFG_ERR_VALUE;
            }
        }
    }
    if ((st = check_sock(K_UNIX, cfg->listen_unix, detail, detail_cap)) != AUTHD_CFG_OK ||
        (st = check_sock(K_SITE_SOCK, cfg->site_socket, detail, detail_cap)) != AUTHD_CFG_OK ||
        (st = check_sock(K_ADMIN_SOCK, cfg->admin_socket, detail, detail_cap)) != AUTHD_CFG_OK) {
        return st;
    }
    if (same_socket(cfg->listen_unix, cfg->site_socket)) {
        detail_set(detail, detail_cap, K_SITE_SOCK, cfg->site_socket, "is the same socket as listen_unix");
        return AUTHD_CFG_ERR_PATH_CLASH;
    }
    if (same_socket(cfg->listen_unix, cfg->admin_socket)) {
        detail_set(detail, detail_cap, K_ADMIN_SOCK, cfg->admin_socket, "is the same socket as listen_unix");
        return AUTHD_CFG_ERR_PATH_CLASH;
    }
    if (same_socket(cfg->site_socket, cfg->admin_socket)) {
        detail_set(detail, detail_cap, K_ADMIN_SOCK, cfg->admin_socket, "is the same socket as site_socket");
        return AUTHD_CFG_ERR_PATH_CLASH;
    }
    return AUTHD_CFG_OK;
}
