#ifndef MLDSA_AUTHD_CONFIG_H
#define MLDSA_AUTHD_CONFIG_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#include "authd_log.h"   /* the log privacy modes */
#include "ratelimit.h"   /* the limiter's bounds and defaults */

/*
 * The daemon's configuration (V4-8a): a strict `key = value` file, parsed
 * into a fixed struct with no allocation.
 *
 * Strictness is the point. The file is edited by an operator at 0600 on a
 * host where a mistake is a security change, so the parser fails closed on
 * everything ambiguous: an unknown key, a duplicate key, a value out of
 * range, a missing required key, an over-long line, a value with no key. It
 * never guesses and never silently defaults a key that was written wrongly --
 * the whole reason `--check-config` exists is so the operator sees the refusal
 * before systemd starts the service, not after.
 *
 * authd_config_parse() works on a BUFFER, not a path: that keeps it a pure
 * function of its bytes, which is what makes it fuzzable (fuzz_authd_config)
 * with an independent model. authd_config_load() is the thin file wrapper.
 */

#define AUTHD_CONFIG_MAX_BYTES   65536u   /* a config larger than this is refused outright */
#define AUTHD_CONFIG_MAX_LINE    1024u
#define AUTHD_PATH_MAX           255u
#define AUTHD_ID_MAX             64u      /* WIRE_ID_MAX_LEN */
#define AUTHD_PASSPHRASE_MAX     4096u    /* a passphrase file larger than this is refused */
#define AUTHD_MAX_UIDS           8u       /* == LISTENER_MAX_ALLOW */
#define AUTHD_LOCAL_SLOTS_MIN    1u
#define AUTHD_LOCAL_SLOTS_MAX    64u

/* Bounds. Each is enforced by the parser, and each has a mutation. */
#define AUTHD_SLOTS_MIN          1u
#define AUTHD_SLOTS_MAX          4096u
#define AUTHD_TIMEOUT_MS_MIN     100u
#define AUTHD_TIMEOUT_MS_MAX     600000u
#define AUTHD_ROTATION_AGE_MAX   (10u * 365u * 24u * 3600u)   /* ten years */
#define AUTHD_ROTATION_AGE_DEFAULT (180u * 24u * 3600u)       /* 180 days */
#define AUTHD_PIN_FLOOR_US_MIN     10u
#define AUTHD_PIN_FLOOR_US_MAX     1000u
#define AUTHD_PIN_FLOOR_US_DEFAULT 10u
#define AUTHD_MAX_ROTATIONS_DAY_MAX     1000u
#define AUTHD_MAX_ROTATIONS_DAY_DEFAULT 16u
#define AUTHD_PRE_HELLO_TIMEOUT_MS_DEFAULT     3000u
#define AUTHD_PRE_HELLO_EVICT_GRACE_MS_DEFAULT 1500u
#define AUTHD_REPLAY_LEDGER_MAX                2048u  /* == HANDSHAKE_PENDING_EXT_MAX */
#define AUTHD_REPLAY_LEDGER_DEFAULT_MIN        1024u
#define AUTHD_MAX_LOGINS_PER_HANDLE_DEFAULT    60u
#define AUTHD_MAX_LOGINS_PER_HANDLE_MAX        10000u
#define AUTHD_RECOVERY_FAIL_FLOOR_MS_MIN       50u
#define AUTHD_RECOVERY_FAIL_FLOOR_MS_MAX       5000u
#define AUTHD_RECOVERY_FAIL_FLOOR_MS_DEFAULT   250u

typedef enum {
    AUTHD_CFG_OK = 0,
    AUTHD_CFG_ERR_IO,           /* file could not be read (load only) */
    AUTHD_CFG_ERR_TOO_LARGE,    /* over AUTHD_CONFIG_MAX_BYTES */
    AUTHD_CFG_ERR_LINE_LONG,    /* a line over AUTHD_CONFIG_MAX_LINE */
    AUTHD_CFG_ERR_SYNTAX,       /* not `key = value`, or an empty key */
    AUTHD_CFG_ERR_UNKNOWN_KEY,
    AUTHD_CFG_ERR_DUPLICATE_KEY,
    AUTHD_CFG_ERR_RANGE,        /* value outside the documented bounds */
    AUTHD_CFG_ERR_VALUE,        /* value malformed for its type */
    AUTHD_CFG_ERR_MISSING,      /* a required key was absent */
    AUTHD_CFG_ERR_PATH_CLASH    /* two sockets were given one path (F236) */
} authd_config_status_t;

typedef struct {
    char     store_path[AUTHD_PATH_MAX + 1u];
    char     key_path[AUTHD_PATH_MAX + 1u];       /* the MLDSAEK1 server key */
    /* The passphrase that opens key_path, as a FILE -- never an environment
     * variable and never argv, both of which are readable by other processes.
     * A systemd credential is a file under $CREDENTIALS_DIRECTORY, so V4-11
     * points this at the credential and changes nothing else. Must be a
     * regular file, mode 0600, at most AUTHD_PASSPHRASE_MAX bytes. */
    char     key_passphrase_file[AUTHD_PATH_MAX + 1u];
    char     listen_unix[AUTHD_PATH_MAX + 1u];    /* proxy-facing Unix socket; "" = disabled */
    /* Who may connect to listen_unix (Req 11). Empty disables the check, which
     * is what V4-10a shipped and what a development socket reached by
     * authd_client directly still wants; a deployment names the proxy's uid.
     * §7.2 relies on this check for the OTHER half of its trust: the preamble
     * is only unforgeable because the peer that wrote it is the proxy. */
    uid_t    proxy_uids[AUTHD_MAX_UIDS];
    size_t   n_proxy_uids;
    /* Whether peers of listen_unix prepend a PROXY v2 preamble (spec §7.2).
     *
     * The DEFAULT IS OFF, and that is a deliberate, uncomfortable choice. On
     * is the secure setting for a proxied deployment, and Req 12 fails closed
     * without an address -- but there is no default that is right for both
     * "Caddy is in front" and "an operator's authd_client is connected
     * directly", and a daemon whose first start refuses every connection
     * teaches an operator to disable things. So the key exists to be SET: the
     * deployment runbook sets it, the Caddy configuration in docs/ sets it,
     * and `authd_client --proxy-v2` exists so the end-to-end test exercises
     * the same path with the shipped binaries. */
    int      proxy_protocol_v2;
    /* Transport rate limiting (§7.3 assigns the decoy flow's per-probe
     * signature cost to "the rate limiter"; ledger item A4). The spec fixes no
     * numbers -- §17 has no row for them -- so these are operator policy with
     * documented defaults, the rotation_due_age_s precedent, rather than
     * invented protocol constants. They bite only where a client address
     * exists, which today means the PROXY v2 listener. */
    uint32_t rate_per_min;
    uint32_t rate_burst;
    uint32_t rate_global_per_sec;
    uint32_t max_conns_per_addr;
    /* What the journal may say about a peer (spec §15, audit finding F14).
     * Both default to `full`, which is what every deployment before V4-13d
     * logged, so an upgrade changes nothing it was not asked to. A public
     * deployment sets `hashed` and `prefix` (deploy/authd.conf.example). */
    authd_log_ids_t log_identities;
    authd_log_ip_t  log_client_ip;
    /* The local API (spec 8). Two sockets so an administrative command is
     * unreachable from the site's uid by construction, not by a flag. */
    char     site_socket[AUTHD_PATH_MAX + 1u];
    char     admin_socket[AUTHD_PATH_MAX + 1u];
    uid_t    site_uids[AUTHD_MAX_UIDS];
    size_t   n_site_uids;
    uid_t    admin_uids[AUTHD_MAX_UIDS];
    size_t   n_admin_uids;
    uint32_t max_local_slots;
    uint8_t  server_id[AUTHD_ID_MAX];
    size_t   server_id_len;
    uint16_t listen_port;                          /* raw loopback listener; 0 = disabled */
    uint32_t max_slots;
    uint32_t handshake_timeout_ms;
    uint32_t pre_hello_timeout_ms;        /* 0 = disabled, or 100..AUTHD_TIMEOUT_MS_MAX and <= handshake_timeout_ms (F910) */
    uint32_t pre_hello_evict_grace_ms;    /* 0 = disabled, or 100..AUTHD_TIMEOUT_MS_MAX (F910) */
    uint32_t idle_timeout_ms;
    uint32_t replay_ledger_slots;         /* 0 = auto (max(min(max_slots, 2048), 1024)); else min(max_slots, 2048)..2048 (F911) */
    uint32_t max_logins_per_handle_per_min; /* 0 = disabled; 1..10000 (F911) */
    uint32_t recovery_fail_floor_ms;      /* 0 = disabled, or 50..5000 (F156) */
    uint32_t pad_bucket;
    /* How old an active device key may get before LOGIN_CODE sets its
     * rotation_due hint. Spec 6.2 defines the flag; neither 10.2 nor 17
     * defines a cadence, so this is an operator policy with a default rather
     * than an invented protocol constant. 0 disables the hint entirely. */
    uint32_t rotation_due_age_s;
    /* Pin-lookup time floor in microseconds (F288, default 10, range 10..1000).
     * Never lower than spec §7.3's 10 us floor. */
    uint32_t pin_floor_us;
    /* Maximum non-emergency rotations per handle in a rolling 24 h window
     * (F644, default 16, range 0..1000; 0 = unlimited). Emergency
     * --key-leaked rotations carry bounded +4 headroom. */
    uint32_t max_rotations_per_day;
    /* V4-380, F899: whose file this was read from, and its mode, as
     * authd_config_load() found them on the descriptor it read. file_seen is
     * 0 for a configuration parsed from memory. The loader does not judge
     * them; authd_cli_config_warnings() says what they mean. */
    int      file_seen;
    uid_t    file_uid;
    uint32_t file_mode;                            /* the permission bits, st_mode & 07777 */
} authd_config_t;

/* Fills `out` with the documented defaults for the optional keys. */
void authd_config_defaults(authd_config_t *out);

/* Parses `len` bytes. On success returns AUTHD_CFG_OK and `out` is fully
 * populated; on any failure `out` is left in the defaults state and, when
 * `err_line` is non-NULL, it receives the 1-based line number the failure was
 * attributed to (0 when the failure is not line-specific). Never allocates,
 * never reads outside [buf, buf+len), and requires no NUL terminator. */
authd_config_status_t authd_config_parse(const uint8_t *buf, size_t len,
                                         authd_config_t *out, size_t *err_line);

/* WHAT the last parse on this thread refused, for the two failures that are
 * about the file as a whole and so have no line (F236): the setting that is
 * missing, or the two that collide. "" for every other outcome. Eight
 * different omissions used to print the same two words and nothing else. */
const char *authd_config_error_detail(void);

/* Reads a file (refusing one over AUTHD_CONFIG_MAX_BYTES) and parses it.
 * On AUTHD_CFG_ERR_IO, errno holds the cause of the failed open, fstat or
 * read, or 0 when the path opened but is not a regular file (V4-101, F187:
 * "io" alone told an operator nothing, and the commonest cause, a daemon that
 * cannot read its configuration, is a permissions question). */
authd_config_status_t authd_config_load(const char *path, authd_config_t *out, size_t *err_line);

/* The words for an AUTHD_CFG_ERR_IO cause, from the errno authd_config_load
 * left: strerror(e), or "not a regular file" for 0. */
const char *authd_config_io_cause(int e);

const char *authd_config_status_name(authd_config_status_t st);

/* The checks authd_config_parse() cannot make, because it is a pure function
 * of the config's BYTES and these touch the filesystem:
 *
 *   - key_path and key_passphrase_file exist and are regular files;
 *   - the parent directory of store_path exists;
 *   - every configured socket path FITS sun_path.
 *
 * That last one is the reason this exists. AUTHD_PATH_MAX is 255 while
 * sun_path is 104 bytes on macOS and 108 on Linux, so a config with a long
 * socket path passes every byte-level check, --check-config reports "valid",
 * and the daemon then fails to bind at start-up. Catching it in the validator
 * is the difference between a clear refusal and a service that will not start.
 *
 * Called by BOTH binaries, deliberately: a second validator that drifts from
 * the first is worse than no second validator. `detail` (when non-NULL, at
 * least AUTHD_PATH_MAX + 64 bytes) receives a message naming the offending
 * key and value. */
#define AUTHD_CONFIG_DETAIL_MAX (AUTHD_PATH_MAX + 64u)
authd_config_status_t authd_config_check_paths(const authd_config_t *cfg, char *detail, size_t detail_cap);

/* --check-config's look at the store (F362): a store_path that names
 * something there must name a regular file that begins as an SQLite database
 * does, or is empty. Absent is fine (the first start creates it), and so is
 * a file the caller cannot read. Not called by the start. */
authd_config_status_t authd_config_check_store(const authd_config_t *cfg, char *detail, size_t detail_cap);

/* F420: a uid in BOTH site_uids and proxy_uids. A process allowed on the
 * proxy-facing socket states the client's address, so a site that runs as the
 * proxy's user can state any address it likes and empty any address's rate
 * bucket. Not refused: a single-user development setup is exactly this shape,
 * and every test in the tree runs as one user. --check-config warns instead.
 * Returns 1 and stores the first such uid in *uid_out (when non-NULL), or 0. */
int authd_config_shared_uid(const authd_config_t *cfg, uid_t *uid_out);

/* Returns the effective pending-handshake replay ledger capacity for `cfg`
 * (F911): explicit cfg->replay_ledger_slots if nonzero, otherwise
 * max(min(max_slots, AUTHD_REPLAY_LEDGER_MAX), AUTHD_REPLAY_LEDGER_DEFAULT_MIN)
 * capped at AUTHD_REPLAY_LEDGER_MAX. */
size_t authd_config_effective_ledger_cap(const authd_config_t *cfg);

#endif /* MLDSA_AUTHD_CONFIG_H */
