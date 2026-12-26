/*
 * mldsa-authd (V4-8a): the daemon's entry point, its listeners and its loop.
 *
 * V4-8a is the TRANSPORT SKELETON. It validates configuration, opens the
 * listeners, accepts connections into a fixed slot pool, reassembles frames,
 * enforces deadlines and drains cleanly on SIGTERM. It does NOT yet speak the
 * protocol: a complete frame is logged and the connection is closed. V4-8b
 * replaces the frame handler with the connection state machine (handshake,
 * decoy flow, LOGIN_CODE) and that is when the daemon becomes usable.
 *
 * Saying that here, rather than shipping a handler that looks like it works,
 * is the point: a half-implemented protocol that answers is worse than one
 * that refuses.
 */
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>

#include <sodium.h>

#include "authd_clock.h"
#include "authd_config.h"
#include "authd_conn.h"
#include "sdnotify.h"
#include "authd_log.h"
#include "authd_secret.h"
#include "cli_fault.h"
#include "conn_io.h"
#include "evloop.h"
#include "fdlimit.h"
#include "keyfile.h"
#include "listener.h"
#include "localapi.h"
#include "memlock.h"
#include "authd_cli.h"
#include "ratelimit.h"
#include "recovery.h"
#include "tokens.h"
#include "secure_mem.h"
#include "stdfds.h"
#include "store.h"

/* F740 (V4-353): from here to the end of this file the NAME of standard
 * error does not compile. Everything the daemon says there goes through
 * authd_log_say() or an event writer in authd_log.c, which give a stopping
 * daemon's line a time limit (spec 16); a plain fprintf(stderr, ...) is a
 * line a daemon held on its standard error waits in for ever, and five
 * steps were spent finding the ones that were left (F710, F723). A script
 * looked for them from V4-349 to V4-352, three times rewritten, and each
 * review found a spelling it did not know. The compiler knows these five
 * names in every spelling: a use of one, in a macro or out of one, is now
 * an error. It does not know the stream by any other name (F748: the
 * descriptor's number, <err.h>, assert, standard output), and for those
 * tools/audit/check_daemon_stderr.sh reads this file from here down.
 * (#undef first: on some systems it is a macro, and poisoning one warns.) */
#undef stderr
#pragma GCC poison stderr perror psignal syslog vsyslog
/* F754 (V4-357): and the other ways to the same two streams. The check
 * that reads this file (tools/audit/check_daemon_stderr.sh) looked for
 * these as text, and a review wrote each past it: (write)(2, ...), a
 * pointer to write, __builtin_printf, a name pasted together by a macro.
 * Poisoned, none of those compiles. Standard output is here because under
 * systemd it is the same journal; --check-config's one line on it is
 * written by authd_cli_say_valid(). Each name is undefined first: which of
 * them is a macro differs from one C library to the next, and poisoning a
 * macro is a warning. */
#undef stdout
#undef __stderrp
#undef __stdoutp
#undef STDERR_FILENO
#undef STDOUT_FILENO
#undef printf
#undef vprintf
#undef puts
#undef putchar
#undef putchar_unlocked
#undef putc
#undef putc_unlocked
#undef fputc
#undef fputs
#undef fwrite
#undef fprintf
#undef vfprintf
#undef dprintf
#undef vdprintf
#undef write
#undef writev
#undef pwrite
#undef pwritev
#undef fdopen
#undef dup
#undef dup2
#undef dup3
#undef fileno
#undef err
#undef errx
#undef warn
#undef warnx
#undef verr
#undef verrx
#undef vwarn
#undef vwarnx
#undef assert
#undef abort
#undef psiginfo
#undef __builtin_printf
#undef __builtin_puts
#undef __builtin_putchar
#undef __builtin_fprintf
#undef __builtin_fputs
#undef __builtin_fwrite
#undef __builtin_abort
#undef error
#undef error_at_line
#undef errc
#undef warnc
#undef verrc
#undef vwarnc
#pragma GCC poison stdout __stderrp __stdoutp STDERR_FILENO STDOUT_FILENO printf vprintf puts putchar putchar_unlocked putc putc_unlocked fputc fputs fwrite fprintf vfprintf dprintf vdprintf write writev pwrite pwritev fdopen dup dup2 dup3 fileno err errx warn warnx verr verrx vwarn vwarnx assert abort psiginfo __builtin_printf __builtin_puts __builtin_putchar __builtin_fprintf __builtin_fputs __builtin_fwrite __builtin_abort error error_at_line errc warnc verrc vwarnc

/* Set by the signal handler; read by the loop. sig_atomic_t and nothing else
 * happens in the handler -- no logging, no allocation, no close(). */
static volatile sig_atomic_t g_stop = 0;
/* F206: a SIGHUP arrived. The daemon has no reload, and SIGHUP's default
 * action would kill it with no drain -- a death systemd counts as a clean
 * exit, so Restart=on-failure would leave the service down. */
static volatile sig_atomic_t g_hup = 0;

static void on_signal(int sig)
{
    if (sig == SIGHUP) {
        g_hup = 1;
    } else {
        g_stop = 1;
        authd_log_on_stop_signal();     /* F710: a line already waiting gets its time limit */
    }
}

/* The site socket's listen queue (V4-205, F282). A site request that arrives
 * while every local slot is taken waits here, so this is how large a burst
 * the daemon rides out while it is busy for a moment (one recovery KDF is
 * about 0.1 s). It was 16: measured on Linux, the 18th connection of a burst
 * failed at connect() with EAGAIN. The kernel caps it at net.core.somaxconn. */
#define AUTHD_SITE_BACKLOG 128

static uint64_t now_ms(void)
{
    /* B-09: keep the last good monotonic reading instead of returning 0u on
     * clock_gettime failure (which freezes deadlines/ledger/retry backoff and
     * underflows watchdog deltas). */
    static uint64_t g_mono_last_ms = 0u;
    struct timespec ts;
#if defined(CLOCK_MONOTONIC)
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
        const uint64_t ms = (uint64_t)ts.tv_sec * 1000u + (uint64_t)(ts.tv_nsec / 1000000);
        if (ms > g_mono_last_ms) {
            g_mono_last_ms = ms;
        }
        return g_mono_last_ms;
    }
    return g_mono_last_ms;
#else
#error "CLOCK_MONOTONIC is required"
#endif
}

/* The loop's clock (F224). The main loop reads the time before each
 * iteration, and the iteration then sleeps in poll() for up to a second; the
 * loop asks this when poll() returns. It refreshes the app's two clocks as
 * well as answering, so the loop and the connection layer still see ONE
 * instant: a login code issued in this iteration expires from now, not from
 * before the sleep. */
/* F515: the last good wall time and the monotonic time it was read at. */
static int64_t  g_wall_last_unix = 0;
static uint64_t g_wall_last_ms = 0;
static int64_t wall_now(uint64_t mono_ms)
{
    return authd_wall_next((int64_t)time(NULL), &g_wall_last_unix, &g_wall_last_ms, mono_ms);
}

static uint64_t loop_clock(void *ctx)
{
    authd_app_t *app = ctx;
    app->now_ms = now_ms();
    app->now_unix = wall_now(app->now_ms);
    return app->now_ms;
}

/* F612: the same reading, for the request that outlasts a pass (BACKUP). */
static void app_clock_refresh(void *ctx)
{
    (void)loop_clock(ctx);
}

_Static_assert(AUTHD_LOG_PSEUDONYM_BYTES == STORE_PSEUDONYM_BYTES,
               "the log prints exactly the pseudonym the store computes");

/* log_identities = hashed: the store computes the pseudonym and keeps the key. */
static int log_pseudonym(void *ctx, const uint8_t *id, size_t id_len,
                         uint8_t out[AUTHD_LOG_PSEUDONYM_BYTES])
{
    return (store_log_pseudonym((const store_t *)ctx, id, id_len, out) == STORE_OK) ? 0 : -1;
}

/* F549: abort any in-flight incremental backup owned by a closing LOCAL slot. */
static void app_on_close(void *user, authd_slot_t *slot)
{
    if (slot != NULL && slot->kind == SLOT_KIND_LOCAL) {
        localapi_on_close(user, slot);
    }
    authd_conn_on_close(user, slot);
}

static void usage(const char *prog)
{
    authd_log_say(
            "usage: %s --config PATH [--check-config]\n"
            "  --config PATH    the daemon configuration file\n"
            "  --check-config   validate the configuration and exit (0 = valid)\n",
            prog);
}

/* Removes a store this process created and never served, with the two files
 * SQLite may have left beside it. Said on stderr: a file that was there a
 * moment ago and is gone should not be a puzzle. */
static void remove_created_store(const char *path)
{
    static const char *const suffix[] = { "", "-wal", "-shm" };
    char name[AUTHD_PATH_MAX + 8u];
    for (size_t i = 0; i < sizeof suffix / sizeof suffix[0]; i++) {
        const int n = snprintf(name, sizeof name, "%s%s", path, suffix[i]);
        if (n > 0 && (size_t)n < sizeof name) {
            (void)unlink(name);
        }
    }
    authd_log_say("mldsa-authd: %s: this start created the store and did not get as far as serving it, "
                    "so it is removed again; the next start will create it and say so\n", path);
}

int main(int argc, char **argv)
{
    /* V4-201, F280: before anything is opened. Started with standard error
     * closed, the daemon's log lines would go to whichever file took
     * descriptor 2 -- and the first file it opens for writing is the store.
     * A closed one of the three becomes /dev/null instead. */
    if (stdfds_ensure_open() < 0) {
        return 1;
    }
    const char *cfg_path = NULL;
    int check_only = 0;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--config") == 0 && i + 1 < argc) {
            cfg_path = argv[++i];
        } else if (strcmp(argv[i], "--check-config") == 0) {
            check_only = 1;
        } else {
            usage(argv[0]);
            return 2;
        }
    }
    if (cfg_path == NULL) {
        usage(argv[0]);
        return 2;
    }

    if (sodium_init() < 0) {
        authd_log_say("mldsa-authd: libsodium failed to initialise\n");
        return 1;
    }
    authd_log_init(NULL, AUTHD_LOG_INFO);     /* NULL: standard error, which this file cannot name (F740) */

    authd_config_t cfg;
    size_t err_line = 0;
    const authd_config_status_t cs = authd_config_load(cfg_path, &cfg, &err_line);
    const int cfg_errno = errno;
    if (cs != AUTHD_CFG_OK) {
        /* The operator sees the refusal before systemd starts the service --
         * which is the whole reason --check-config exists. */
        authd_log_say("mldsa-authd: %s: %s", cfg_path, authd_config_status_name(cs));
        if (cs == AUTHD_CFG_ERR_IO) {
            authd_log_say(" (%s)", authd_config_io_cause(cfg_errno));
        }
        if (authd_config_error_detail()[0] != '\0') {
            authd_log_say(": %s", authd_config_error_detail());   /* F236 */
        }
        if (err_line > 0u) {
            authd_log_say(" at line %zu", err_line);
        }
        authd_log_say("\n");
        /* Spec 13: 3 = configuration error, distinct from 1 = operation
         * failed. An operator's start-up script can tell "your config is
         * wrong" from "the key would not open" without parsing prose. */
        return 3;
    }
    /* The filesystem half of validation, shared with authd_admin --check-config
     * so there is ONE validator with two entry points. It catches the case
     * AUTHD_PATH_MAX (255) makes possible and sun_path (104/108) makes fatal:
     * a socket path every byte-level check accepts and no kernel can bind. */
    {
        char detail[AUTHD_CONFIG_DETAIL_MAX];
        const authd_config_status_t ps = authd_config_check_paths(&cfg, detail, sizeof detail);
        if (ps != AUTHD_CFG_OK) {
            authd_log_say("mldsa-authd: %s: %s\n", cfg_path, detail);
            return 3;
        }
    }
    if (check_only) {
        /* The two secret files, as the start will find them (F337): the same
         * checks, the same words and the same exit status as the start's
         * below, without reading either. --check-config printed "is valid" of
         * a key file that was a symlink, group-readable or another user's,
         * and of a passphrase file that was any of those or empty; the unit's
         * ExecStartPre passed, ExecStart exited 3, and systemd tried again
         * every two seconds. Here and not at the start, which has the
         * readers themselves; and not in authd_config_check_paths, which
         * authd_admin shares: an operator runs that as whoever they are, and
         * these checks are about who the daemon is. */
        /* F362: and the store, if one is there. Here and not above, because
         * the start itself reports a store it cannot open with exit 1. */
        {
            char detail[AUTHD_CONFIG_DETAIL_MAX];
            if (authd_config_check_store(&cfg, detail, sizeof detail) != AUTHD_CFG_OK) {
                authd_log_say("mldsa-authd: %s: %s\n", cfg_path, detail);
                return 3;
            }
        }
        errno = 0;
        const authd_secret_status_t probe_pass = authd_secret_probe(cfg.key_passphrase_file);
        const int probe_pass_err = errno;
        if (probe_pass != AUTHD_SECRET_OK) {
            const char *fault = cli_fault_for_secret(probe_pass, probe_pass_err);
            if (fault != NULL) {
                authd_log_say("mldsa-authd: passphrase file %s: %s [fault=%s]\n",
                        cfg.key_passphrase_file, authd_secret_status_name(probe_pass), fault);
            } else {
                authd_log_say("mldsa-authd: passphrase file %s: %s\n", cfg.key_passphrase_file,
                        authd_secret_status_name(probe_pass));
            }
            return 3;
        }
        errno = 0;
        const keyfile_status_t probe_key = keyfile_probe(cfg.key_path);
        const int probe_key_err = errno;
        if (probe_key != KEYFILE_OK) {
            const char *fault = cli_fault_for_keyfile(probe_key, probe_key_err);
            if (fault != NULL) {
                authd_log_say("mldsa-authd: %s: %s [fault=%s]\n",
                        cfg.key_path, keyfile_status_name(probe_key), fault);
            } else {
                authd_log_say("mldsa-authd: %s: %s\n", cfg.key_path, keyfile_status_name(probe_key));
            }
            return 3;
        }
        /* F420, F338: valid, but worth saying. One function for both forms
         * of --check-config (F545). */
        authd_cli_config_warnings(&cfg, "mldsa-authd");
        /* On standard output, and so not written here (F754): see the poison. */
        authd_cli_say_valid(&cfg, cfg_path);
        return 0;
    }

    /* The replay ledger is sized via authd_config_effective_ledger_cap()
     * (F911): explicit replay_ledger_slots if set (bounded to
     * min(max_slots, HANDSHAKE_PENDING_EXT_MAX)..HANDSHAKE_PENDING_EXT_MAX),
     * otherwise max(min(max_slots, HANDSHAKE_PENDING_EXT_MAX), 1024) capped at
     * HANDSHAKE_PENDING_EXT_MAX (2048, the measured constant-time scan
     * ceiling).
     *
     * A successful handshake leaves a CONSUMED tombstone reclaimed only at
     * expiry (F1), so sustained throughput is capacity / handshake_timeout_ms
     * (102.4/s at the 1024 default floor, 205/s at 2048 with the default 10 s
     * timeout). The TTL is the handshake timeout, so the library's "timeout
     * must not exceed TTL" invariant holds by construction. */
    const size_t ledger_cap = authd_config_effective_ledger_cap(&cfg);

    /* Slots and connections: two allocations, at startup, sized by the
     * operator's budget. After this neither the loop nor the connection layer
     * allocates anything per connection. */
    /* F657 (V4-342): the handlers are in place BEFORE the key is read and
     * the store opened. They were installed after the last socket was bound,
     * so a SIGTERM during start-up -- most of a second of it is the key's
     * Argon2 -- took its default action: no epilogue, and a store this start
     * had created stayed, for the next start to come up on without a word
     * (what F361 was fixed to prevent). A SIGHUP there, which the spec says
     * is ignored, ended the daemon. Now a stop that arrives before `started`
     * is seen at the next of two places below and leaves by the epilogue.
     * SA_RESTART: nothing in start-up is written to expect an interrupted
     * call, and poll(), which the loop relies on a signal to end (erratum
     * 119), is never restarted. */
    authd_log_stop_flag(&g_stop);      /* F692, F710: from the first handler on, the log knows which flag says "stop" */
    {
        struct sigaction sa;
        memset(&sa, 0, sizeof sa);
        sa.sa_handler = on_signal;
        sa.sa_flags = SA_RESTART;
        (void)sigaction(SIGTERM, &sa, NULL);
        (void)sigaction(SIGINT, &sa, NULL);
        (void)sigaction(SIGHUP, &sa, NULL);
        signal(SIGPIPE, SIG_IGN);   /* a peer that vanishes mid-write is routine */
        /* F719 (V4-349): and none of the three is blocked. The mask is
         * inherited: started from a shell that had SIGTERM blocked, the
         * daemon was not stopped by SIGTERM at all. (systemd resets it.) */
        sigset_t ours;
        (void)sigemptyset(&ours);
        (void)sigaddset(&ours, SIGTERM);
        (void)sigaddset(&ours, SIGINT);
        (void)sigaddset(&ours, SIGHUP);
        (void)sigprocmask(SIG_UNBLOCK, &ours, NULL);
    }

    authd_slot_t *slots = calloc((size_t)cfg.max_slots, sizeof *slots);
    authd_conn_t *conns = calloc((size_t)cfg.max_slots, sizeof *conns);
    if (slots == NULL || conns == NULL) {
        authd_log_say("mldsa-authd: cannot allocate %u slots\n", cfg.max_slots);
        free(slots); free(conns);
        return 1;
    }

    /* The server identity: opened from its MLDSAEK1 envelope with the
     * passphrase file, returning the store root key so the store can derive its
     * audit key (spec 9.2.4). The passphrase and the root key are wiped as soon as they
     * have done their jobs; the secret key stays in secure memory. */
    static authd_app_t app;
    memset(&app, 0, sizeof app);

    mldsa_keypair_t server_kp;
    memset(&server_kp, 0, sizeof server_kp);
    uint8_t *kek = secure_mem_alloc(STORE_KEK_BYTES);
    if (kek == NULL) {
        authd_log_say("mldsa-authd: cannot allocate secure memory for the store key\n");
        free(slots); free(conns);
        return 1;
    }
    {
        size_t pass_len = 0;
        uint8_t *pass = NULL;
        errno = 0;
        const authd_secret_status_t ps = authd_secret_read(cfg.key_passphrase_file, &pass, &pass_len);
        const int ps_err = errno;
        if (ps != AUTHD_SECRET_OK) {
            authd_log_say("mldsa-authd: passphrase file %s: %s\n",
                    cfg.key_passphrase_file, authd_secret_status_name(ps));
            const char *fault = cli_fault_for_secret(ps, ps_err);
            if (fault != NULL) {
                authd_log_say("mldsa-authd: [fault=%s]\n", fault);
            }
            secure_mem_free(kek, STORE_KEK_BYTES);
            free(slots); free(conns);
            /* F126 (V4-61): a file the configuration names that cannot be
             * used as configured is a configuration error, spec §13's 3; only
             * an internal failure is "operation failed", 1. The same rule as
             * the server key's, below. */
            return (ps == AUTHD_SECRET_ERR_CRYPTO) ? 1 : 3;
        }
        errno = 0;
        const keyfile_status_t ks = keyfile_open(cfg.key_path, cfg.server_id, cfg.server_id_len,
                                                 (const char *)pass, pass_len, &server_kp, kek);
        authd_secret_free(pass, pass_len);
        const int ks_err = errno;
        if (ks != KEYFILE_OK) {
            authd_log_say("mldsa-authd: %s: %s\n", cfg.key_path, keyfile_status_name(ks));
            const char *fault = cli_fault_for_keyfile(ks, ks_err);
            if (fault != NULL) {
                authd_log_say("mldsa-authd: [fault=%s]\n", fault);
            }
            secure_mem_free(kek, STORE_KEK_BYTES);
            free(slots); free(conns);
            /* F126: missing, unsafe, malformed, or not opened by the configured
             * passphrase -- the operator fixes a file or the configuration, as
             * for the passphrase file above, so 3. Before V4-61 this was 1. */
            return (ks == KEYFILE_ERR_CRYPTO) ? 1 : 3;
        }
    }

    /* Everything the epilogue (listener_failed) reads is declared HERE,
     * before the first jump to it: a goto over an initialiser leaves the
     * variable indeterminate, and the epilogue would close and free
     * whatever was there. F657 made every early return after the store's
     * opening leave by that epilogue; five of them used to close the store
     * and return, leaving one this start had created. */
    int tcp_fd = -1, unix_fd = -1, site_fd = -1, admin_fd = -1;
    const char *unix_path = (cfg.listen_unix[0] != '\0') ? cfg.listen_unix : NULL;
    const char *site_path = (cfg.site_socket[0] != '\0') ? cfg.site_socket : NULL;
    const char *admin_path = (cfg.admin_socket[0] != '\0') ? cfg.admin_socket : NULL;
    authd_slot_t *local_slots = NULL;
    int store_created = 0;
    int early_rc = 1;
    /* F773: a Unix socket of this configuration is being listened on by
     * something else -- another daemon. See the epilogue. */
    int socket_in_use = 0;
    static handshake_pending_store_t pending;   /* zeroed: wiping it unused is nothing */

    /* F657: a stop that came while the key was being opened. Nothing has
     * been created yet, so nothing is. */
    if (g_stop) {
        authd_log_say("mldsa-authd: stopped by a signal before it had started\n");
        secure_mem_free(kek, STORE_KEK_BYTES);
        mldsa_keypair_free(&server_kp);
        free(slots); free(conns);
        return 0;
    }

    store_t *store = NULL;
    {
        const store_status_t ss = store_open(cfg.store_path, kek, &store);
        secure_mem_free(kek, STORE_KEK_BYTES);   /* the store holds its own derived key now */
        kek = NULL;
        if (ss != STORE_OK) {
            authd_log_say("mldsa-authd: %s: %s\n", cfg.store_path, store_status_name(ss));
            /* F694 (V4-345): the two refusals of `io` that have a reason
             * worth a line. */
            {
                struct stat lk;
                if (ss == STORE_ERR_IO && lstat(cfg.store_path, &lk) == 0 && S_ISLNK(lk.st_mode)) {
                    authd_log_say("mldsa-authd: store_path is a symbolic link; name the file itself\n");
                } else if (ss == STORE_ERR_IO && lstat(cfg.store_path, &lk) == 0) {
                    /* F703 (V4-347): WHY it cannot be written, asked of the
                     * kernel. One line used to cover three causes, and the
                     * runbook's remedy, chown and chmod, mends one. */
                    const int fd = open(cfg.store_path, O_RDWR | O_NOFOLLOW | O_CLOEXEC);
                    const int why = errno;
                    if (fd >= 0) {
                        (void)close(fd);
                    } else if (why == EROFS) {
                        authd_log_say("mldsa-authd: the store is on a read-only file system: under the shipped "
                                        "unit only the state directory can be written (StateDirectory=, "
                                        "ReadWritePaths=)\n");
                    } else if (why == EACCES) {
                        authd_log_say("mldsa-authd: the store cannot be written by this user (its mode or "
                                        "its owner)\n");
                    } else if (why == EPERM) {
                        authd_log_say("mldsa-authd: the store cannot be written: the file is marked immutable "
                                        "or append-only\n");
                    }
                } else if (ss == STORE_ERR_IO && (errno == ENOENT || errno == EACCES)) {
                    const int errno_of_lstat = errno;
                    /* F713 (V4-348): no store there, and none could be
                     * made. That is the first start with store_path outside
                     * the state directory, the mistake the lines above were
                     * written for, and it got none of them: they began with
                     * an lstat() of the store that has to succeed. */
                    char dir[AUTHD_PATH_MAX + 2u];
                    (void)snprintf(dir, sizeof dir, "%s", cfg.store_path);
                    char *slash = strrchr(dir, '/');
                    if (slash == NULL) {
                        (void)snprintf(dir, sizeof dir, ".");
                    } else if (slash == dir) {
                        dir[1] = '\0';
                    } else {
                        *slash = '\0';
                    }
                    if (errno_of_lstat == EACCES) {
                        /* F718: a store may well be there. Its directory
                         * cannot be searched, so nobody here can say. Asked
                         * FIRST (F732): on a read-only file system access()
                         * answers EROFS whatever the directory's mode is. */
                        authd_log_say("mldsa-authd: the store's directory cannot be searched by this user, so "
                                      "whether a store is there cannot be seen\n");
                    } else if (access(dir, W_OK) != 0) {
                        const int why = errno;
                        if (why == EROFS) {
                            authd_log_say("mldsa-authd: there is no store, and its directory is on a read-only "
                                          "file system: under the shipped unit only the state directory can be "
                                          "written (StateDirectory=, ReadWritePaths=)\n");
                        } else if (why == EACCES) {
                            authd_log_say("mldsa-authd: there is no store, and this user cannot create one in "
                                          "its directory\n");
                        } else if (why == ENOENT) {
                            authd_log_say("mldsa-authd: there is no store, and the directory it is to be in "
                                          "does not exist\n");
                        }
                    }
                }
            }
            /* F660: which object it stopped at. */
            if (ss == STORE_ERR_DAMAGED && store_shape_note()[0] != '\0') {
                authd_log_say("mldsa-authd: the file is not shaped as this build makes a store; the first "
                                "difference: %s. No table, index or row of it was changed\n", store_shape_note());
            }
            mldsa_keypair_free(&server_kp);
            free(slots); free(conns);
            return 1;
        }
    }
    /* Asked at once (F657): from here on a failure removes a store this
     * start created, whichever failure it is. */
    store_created = store_was_created(store);

    /* F229: the audit chain is keyed from the store root key in the server
     * key file. A store another key wrote -- a backup restored beside a new
     * key, a key_path that names the wrong file -- opened without complaint:
     * the daemon refused every client (they pin the other key) and appended
     * to a chain it could not verify, which no key verifies afterwards. So
     * the last entry is checked before anything can be appended, and a store
     * that fails is not served. */
    {
        const store_status_t ts = store_audit_tail_check(store);
        if (ts != STORE_OK) {
            authd_log_say("mldsa-authd: %s: %s%s\n", cfg.store_path, store_status_name(ts),
                    (ts == STORE_ERR_CORRUPT)
                        ? ": the last audit entry was not written under this server key -- "
                          "key_path names another server's key, or the store was altered; "
                          "not started, so nothing is appended to it"
                        : "");
            /* Never removed, whatever the flag says (F668): a store whose
             * last entry is wrong HAS a last entry, and so was not made by
             * this start. Review 87 took one row out of a populated store
             * and the open called it created; the open no longer does, and
             * this is the second lock on the same door. */
            store_created = 0;
            goto listener_failed;
        }
    }

    /* F199: store_open creates what it does not find, which is right once --
     * at the first start after keygen-server -- and wrong ever after, when it
     * means store_path names the wrong file and every user is unknown. The
     * daemon cannot tell the two apart, so it says which happened, here and
     * as a WARN event beside `started`. */
    if (store_created) {
        authd_log_say("mldsa-authd: %s: created a new, empty store (no store was there)\n", cfg.store_path);
    }

    app.conns = conns;
    app.n_conns = (size_t)cfg.max_slots;
    app.store = store;
    app.server_kp = &server_kp;
    app.server_id = cfg.server_id;
    app.server_id_len = cfg.server_id_len;
    app.pad_bucket = cfg.pad_bucket;
    app.rotation_due_age_s = cfg.rotation_due_age_s;
    app.max_rotations_per_day = cfg.max_rotations_per_day;
    app.max_logins_per_handle_per_min = cfg.max_logins_per_handle_per_min;
    authd_conn_init_login_limiter(&app);
    app.pin_floor_ns = (uint64_t)cfg.pin_floor_us * 1000u;
    app.code_ttl_s = AUTHD_LOGIN_CODE_TTL_S;
    /* Spec §10.3, by name rather than as literals: these six lines are what
     * tools/audit/check_spec_constants.sh pins, because no test can observe
     * what the daemon assigns here (see authd_conn.h). */
    app.recovery_ops = RECOVERY_OPS_SPEC;
    app.recovery_mem = RECOVERY_MEM_SPEC;
    app.recovery_lock_threshold = RECOVERY_LOCK_THRESHOLD;
    app.recovery_lock_seconds = RECOVERY_LOCK_SECONDS;
    app.ticket_ttl_s = RECOVERY_TICKET_TTL_S;
    app.recovery_use_per_sec = RECOVERY_USE_PER_SEC;
    app.recovery_use_burst = RECOVERY_USE_BURST;
    app.recovery_fail_floor_ms = cfg.recovery_fail_floor_ms;
    app.backup_incremental = 1;
    app.now_ms = now_ms();
    app.now_unix = wall_now(app.now_ms);
    app.started_ms = app.now_ms;
    app.clock_refresh = app_clock_refresh;
    app.rotate_window_ms = cfg.idle_timeout_ms;
    if (app.now_unix < 0) {
        /* F515: every lifetime is on this clock; with none, nothing can be
         * judged expired, so the daemon does not start. */
        authd_log_event(AUTHD_LOG_ERROR, "clock-unreadable");
        authd_log_say("mldsa-authd: the wall clock cannot be read; refusing to start\n");
        goto listener_failed;
    }

    /* The limiter exists only where a client address does. Attaching it to a
     * daemon with no PROXY v2 listener would be theatre: every connection
     * would key on "no address", which is not rate limiting, it is one bucket
     * with everyone in it. Req 12 refuses those connections instead. */
    static ratelimit_t limiter;
    /* F338: its table, sized from the configuration and static for the reason
     * the ledger's array below is -- demand-zero, and nothing to free at the
     * early exits. Only the entries the configuration asks for are touched. */
    static ratelimit_entry_t limiter_table[RATELIMIT_ENTRIES_MAX];
    if (cfg.proxy_protocol_v2 || cfg.listen_port != 0u) {
        const size_t table_n = cfg.proxy_protocol_v2
                                   ? ratelimit_entries_for(cfg.rate_per_min, cfg.rate_burst,
                                                           cfg.rate_global_per_sec, cfg.max_slots)
                                   : (size_t)RATELIMIT_ENTRIES;
        ratelimit_init(&limiter, limiter_table, table_n,
                       cfg.rate_per_min, cfg.rate_burst,
                       cfg.rate_global_per_sec, cfg.max_conns_per_addr, app.now_ms);
        app.rl = &limiter;
        /* In the journal of every start: how many addresses the limiter can
         * track, which is what refuses when it is too few. */
        authd_log_num(AUTHD_LOG_INFO, "limiter-table", "count", (uint64_t)limiter.n_entries);
    }

    /* The ledger's backing array, static beside the store it backs. calloc was
     * the obvious alternative and was rejected on a count: `slots` and `conns`
     * are already freed at eleven early-exit sites below, and a fourth pointer
     * is eleven more chances to leak one. BSS is demand-zero, so a daemon at a
     * small ledger_cap never faults in more than the first pages: the 144 KiB
     * is virtual, not resident -- and there is no free() to sequence the
     * existing wipe calls against. */
    static handshake_pending_entry_t ledger_slots[HANDSHAKE_PENDING_EXT_MAX];
    if (handshake_pending_store_init_ext(&pending, ledger_slots, ledger_cap,
                                         (uint64_t)cfg.handshake_timeout_ms,
                                         authd_app_clock, &app) != PENDING_OK) {
        authd_log_say("mldsa-authd: pending ledger init failed\n");
        goto listener_failed;
    }
    app.pending = &pending;

    /* The local API gets its own pool, so a burst of handshakes can never lock
     * the site out of EXCHANGE (spec 8 / V4-9a decision 1). */
    local_slots = calloc((size_t)cfg.max_local_slots, sizeof *local_slots);
    if (local_slots == NULL) {
        authd_log_say("mldsa-authd: cannot allocate %u local slots\n", cfg.max_local_slots);
        goto listener_failed;
    }

    evloop_t ev;
    if (evloop_init(&ev, slots, (size_t)cfg.max_slots,
                    cfg.handshake_timeout_ms, cfg.idle_timeout_ms,
                    authd_conn_on_frame, app_on_close, &app) != 0) {
        authd_log_say("mldsa-authd: event loop init failed\n");
        goto listener_failed;
    }
    evloop_set_pre_hello_timeout(&ev, cfg.pre_hello_timeout_ms);
    evloop_set_pre_hello_evict(&ev, cfg.pre_hello_evict_grace_ms);
    evloop_set_idle_step(&ev, localapi_has_idle_work, localapi_idle_step);
    app.ev = &ev;
    if (evloop_set_on_addr(&ev, authd_conn_on_addr) != 0) {
        authd_log_say("mldsa-authd: address callback init failed\n");
        goto listener_failed;
    }
    if (evloop_set_clock(&ev, loop_clock, &app) != 0) {
        authd_log_say("mldsa-authd: clock init failed\n");
        goto listener_failed;
    }
    if (evloop_set_local(&ev, local_slots, (size_t)cfg.max_local_slots, localapi_on_line) != 0) {
        authd_log_say("mldsa-authd: local pool init failed\n");
        goto listener_failed;
    }

    if (cfg.listen_port != 0u) {
        uint16_t bound = 0;
        const listener_status_t ls = listener_open_loopback(cfg.listen_port, 64, &tcp_fd, &bound);
        if (ls != LISTENER_OK) {
            authd_log_say("mldsa-authd: loopback listener: %s\n", listener_status_name(ls));
            socket_in_use = (ls == LISTENER_ERR_IN_USE);   /* F777: the port is a socket of this configuration too */
            goto listener_failed;
        }
        /* Checked, like the two local listeners below. AUTHD_MAX_LISTENERS is
         * finite and a silent -1 here would leave a bound socket that nothing
         * ever polls: the daemon would log "listening" and serve nobody. That
         * exact defect cost V4-9a a debugging session when the limit was 2. */
        if (evloop_add_listener(&ev, tcp_fd, (uid_t)-1) != 0) {
            authd_log_say("mldsa-authd: cannot register the loopback listener\n");
            goto listener_failed;
        }
        authd_log_num(AUTHD_LOG_INFO, "listening-loopback", "port", (uint64_t)bound);
    }
    if (unix_path != NULL) {
        const listener_status_t ls = listener_open_unix(unix_path, 64, LISTENER_MODE_GROUP, &unix_fd);
        if (ls != LISTENER_OK) {
            authd_log_say("mldsa-authd: unix listener %s: %s\n", unix_path, listener_status_name(ls));
            socket_in_use = (ls == LISTENER_ERR_IN_USE);
            goto listener_failed;
        }
        /* The proxy-facing listener speaks WebSocket (spec §7.1): a browser
         * reaches it through the site's TLS proxy, and the WS payload carries
         * the same frame stream the tunnel listener carries raw.
         *
         * Two things make what it says about the client trustworthy (§7.2):
         * the uid allowlist, which says the peer IS the proxy (Req 11), and
         * the PROXY v2 preamble, which is the only address the proxy can state
         * before the client is allowed to write. Neither is useful alone --
         * an allowlist with no preamble knows who the proxy is and nothing
         * about the client; a preamble from an unauthenticated peer is a
         * self-reported address. */
        if (evloop_add_ws_listener(&ev, unix_fd,
                                   cfg.n_proxy_uids ? cfg.proxy_uids : NULL,
                                   cfg.n_proxy_uids, cfg.proxy_protocol_v2) != 0) {
            authd_log_say("mldsa-authd: cannot register the unix listener\n");
            goto listener_failed;
        }
        authd_log_event(AUTHD_LOG_INFO, "listening-unix");
    }

    /* The two local sockets. site.sock is 0660 (the site's group), admin.sock
     * is 0600 (spec 8), and each has its own uid allowlist; the admin table is
     * simply not reachable from the site socket. */
    if (site_path != NULL) {
        const listener_status_t ls = listener_open_unix(site_path, AUTHD_SITE_BACKLOG, LISTENER_MODE_GROUP, &site_fd);
        if (ls != LISTENER_OK) {
            authd_log_say("mldsa-authd: site socket %s: %s\n", site_path, listener_status_name(ls));
            socket_in_use = (ls == LISTENER_ERR_IN_USE);
            goto listener_failed;
        }
        if (evloop_add_local_listener(&ev, site_fd, cfg.site_uids, cfg.n_site_uids, 0) != 0) {
            authd_log_say("mldsa-authd: cannot register the site listener\n");
            goto listener_failed;
        }
        authd_log_event(AUTHD_LOG_INFO, "listening-site");
    }
    if (admin_path != NULL) {
        const listener_status_t ls = listener_open_unix(admin_path, 16, LISTENER_MODE_PRIVATE, &admin_fd);
        if (ls != LISTENER_OK) {
            authd_log_say("mldsa-authd: admin socket %s: %s\n", admin_path, listener_status_name(ls));
            socket_in_use = (ls == LISTENER_ERR_IN_USE);
            goto listener_failed;
        }
        if (evloop_add_local_listener(&ev, admin_fd, cfg.admin_uids, cfg.n_admin_uids, 1) != 0) {
            authd_log_say("mldsa-authd: cannot register the admin listener\n");
            goto listener_failed;
        }
        authd_log_event(AUTHD_LOG_INFO, "listening-admin");
    }

    /* How much of this daemon's memory can actually be locked (spec 16,
     * V4-2 S1). Logged unconditionally so the number is in the journal of
     * every deployment, and raised to WARN when it is short -- the failure
     * mode this guards has no symptom of its own: libsodium hands back
     * unlocked memory and says nothing, so without this line an operator who
     * never installed the unit would have swappable secrets and no way to
     * know. */
    {
        uint64_t lim = 0, need = 0;
        const memlock_status_t ms = memlock_check(cfg.max_slots, &lim, &need);
        authd_log_num(memlock_log_level(ms), "memlock-limit", "need", need);
        if (ms == MEMLOCK_LOW) {
            authd_log_say(
                    "mldsa-authd: RLIMIT_MEMLOCK is %llu bytes but %u slots need %llu "
                    "(%llu-byte page x %u blocks x max_slots): secrets may be swapped "
                    "to disk. Set LimitMEMLOCK in the service unit (spec 16).\n",
                    (unsigned long long)lim, cfg.max_slots, (unsigned long long)need,
                    (unsigned long long)memlock_page_bytes(),
                    (unsigned)MEMLOCK_BLOCKS_PER_SLOT);
        }
    }

    /* F205: a descriptor for every slot, or say so. The soft limit is raised
     * here when the hard limit allows; when it does not, the daemon holds
     * only the connections it has descriptors for (F207), so that the slot
     * table refuses before accept() fails and the admin socket still has one,
     * and the line below is the operator's warning. */
    {
        uint64_t lim = 0;
        const uint64_t need = fdlimit_required(cfg.max_slots, cfg.max_local_slots);
        const fdlimit_status_t fs = fdlimit_ensure(need, &lim);
        authd_log_num(fdlimit_log_level(fs), "fd-limit", "need", need);
        if (fs == FDLIMIT_LOW) {
            const uint32_t cap = fdlimit_slot_cap(lim, cfg.max_slots, cfg.max_local_slots);
            if (evloop_set_slot_cap(&ev, (size_t)cap) != 0) {
                authd_log_say("mldsa-authd: cannot hold the slot table to %u connections\n", cap);
                goto listener_failed;
            }
            authd_log_say(
                    "mldsa-authd: RLIMIT_NOFILE is %llu but max_slots = %u and max_local_slots = %u "
                    "need %llu open files: the daemon will hold at most %u connections and refuse "
                    "the rest. Set LimitNOFILE in the service unit (spec 16).\n",
                    (unsigned long long)lim, cfg.max_slots, cfg.max_local_slots,
                    (unsigned long long)need, cap);
        }
    }

    /* The privacy modes take effect here, before the first connection can be
     * accepted and after everything that could fail has: until this point no
     * line carries an identifier or an address. The store is the callback's
     * context, so the key stays inside the store. */
    if (authd_log_set_privacy(cfg.log_identities, cfg.log_client_ip, log_pseudonym, store) != 0) {
        authd_log_say("mldsa-authd: cannot apply log_identities/log_client_ip\n");
        goto listener_failed;
    }

    /* F679 (V4-344): start-up is over, and the handlers stop restarting
     * interrupted calls. SA_RESTART was right for the calls of start-up
     * and wrong for the running daemon: a daemon blocked writing a log line
     * to a standard error nobody reads (a stalled journal) restarted that
     * write on every SIGTERM and could only be killed. Without it the write
     * fails, the line is lost, and the loop sees the stop. Before the look
     * below, so that no signal falls between the two regimes. */
    {
        struct sigaction sa;
        memset(&sa, 0, sizeof sa);
        sa.sa_handler = on_signal;
        (void)sigaction(SIGTERM, &sa, NULL);
        (void)sigaction(SIGINT, &sa, NULL);
        (void)sigaction(SIGHUP, &sa, NULL);
    }
    /* F657: the last look before the daemon says it has started. A stop
     * seen here ends the start; one that arrives after this line is the
     * loop's, and drains (the spec says "seen", erratum 162). V4-342 also
     * looked right after the store was made; nothing a test can observe
     * told that look from this one, so it went (F683). */
    if (g_stop) {
        goto stopped_early;
    }
    if (store_created) {
        authd_log_event(AUTHD_LOG_WARN, "store-created");
    }
    authd_log_event(AUTHD_LOG_INFO, "started");
    /* V4-104: tell systemd (Type=notify) that the listeners are up, so
     * `systemctl start`/`restart` return only now. Not under systemd, this is
     * nothing; a failure is said on stderr, and systemd then times the start
     * out rather than calling a deaf daemon started. */
    /* F693 (V4-345): and tried again on every turn of the loop until it
     * goes. It was sent once. Since V4-344 the send does not wait (F685),
     * so a notify queue that was full at that one instant left systemd
     * never told: it would time the start out and kill a daemon that was
     * serving, and do it again at every restart. */
    int ready_pending = 0;
    /* (Not by a daemon that has been told to stop since the last look:
     * F717.) */
    if (!g_stop && authd_sd_notify("READY=1") < 0) {
        /* F702 (V4-347): tried again only where trying can help. */
        if (authd_sd_notify_usable()) {
            authd_log_say("mldsa-authd: could not send READY=1 to $NOTIFY_SOCKET; it is tried again\n");
            ready_pending = 1;
        } else {
            authd_log_say("mldsa-authd: $NOTIFY_SOCKET is not a path this daemon can use (absolute, or "
                            "abstract with a leading @, and short enough for a socket address): "
                            "READY=1 is not sent\n");
        }
    }

    /* F209 (V4-126): the unit sets WatchdogSec=, and systemd kills a daemon
     * whose WATCHDOG=1 stops coming -- the only thing that restarts one that
     * hangs. The ping is sent from the loop itself, so it says what it should:
     * the loop came round. READY=1 started systemd's timer, so the first ping
     * is due one period from now. Not under a watchdog, wd_ms is 0 and
     * nothing below does anything. */
    const unsigned wd_ms = authd_sd_watchdog_period_ms();
    uint64_t wd_last_ms = now_ms();
    /* F541: and from inside a BACKUP, which copies the whole store in one
     * turn. The store calls this while it copies; a copy longer than
     * WatchdogSec used to get the daemon killed. */
    static authd_wd_tick_t backup_wd;
    backup_wd.period_ms = wd_ms;
    backup_wd.last_ms = wd_last_ms;
    backup_wd.clock_ms = now_ms;
    store_set_backup_tick(store, authd_sd_watchdog_tick, &backup_wd);

    int draining = 0;
    /* F208: a loop that failed is a failure of the daemon. Exiting 0 after
     * it told systemd the stop was clean, and Restart=on-failure left the
     * service down. */
    int loop_failed = 0;
    for (;;) {
        if (ready_pending && !g_stop && authd_sd_notify("READY=1") > 0) {
            ready_pending = 0;
        }
        if (g_hup) {
            /* Cleared before it is logged: one that lands in between is
             * logged on the next turn, never lost. */
            g_hup = 0;
            authd_log_event(AUTHD_LOG_WARN, "sighup-ignored");
        }
        if (g_stop && !draining) {
            authd_log_num(AUTHD_LOG_INFO, "draining", "pending",
                          (uint64_t)evloop_pending_replies(&ev));
            evloop_stop(&ev);
            draining = 1;
        }
        if (draining && evloop_drained(&ev)) {
            break;
        }
        /* One clock, pushed to both: the loop and the connection layer see
         * the same instant, so ledger expiry, session limits and login-code
         * expiry cannot disagree. */
        app.now_ms = now_ms();
        app.now_unix = wall_now(app.now_ms);
        uint64_t wd_elapsed = (app.now_ms >= wd_last_ms) ? app.now_ms - wd_last_ms : 0u;
        if (wd_ms != 0u && wd_elapsed >= (uint64_t)wd_ms) {
            /* A ping that cannot be sent is not retried harder: if it goes
             * on failing, systemd restarts the daemon, which is the point. */
            (void)authd_sd_notify("WATCHDOG=1");
            wd_last_ms = app.now_ms;
            wd_elapsed = 0u;
        }
        authd_app_maybe_sweep(&app);
        /* F340: never past the moment the next ping is due. */
        /* F728 (V4-351): and never past the nearest deadline of a
         * connection. */
        const int idle_wait_ms = evloop_wait_ms(&ev, app.now_ms,
                                                authd_sd_watchdog_wait_ms(wd_ms, wd_elapsed, 1000));
        if (evloop_run_once(&ev, draining ? 50 : idle_wait_ms, app.now_ms) < 0) {
            if (errno == EINTR) {
                continue;
            }
            authd_log_event(AUTHD_LOG_ERROR, "loop-failed");
            loop_failed = 1;
            break;
        }
    }

    authd_log_num(AUTHD_LOG_INFO, "stopped", "accepted", ev.accepted);
    authd_log_num(AUTHD_LOG_INFO, "stopped", "logins", app.logins_issued);
    /* F750: every peer a listener's uid list turned away, said or not
     * (listener-peer-rejected is written at most once a second for a uid). */
    authd_log_num(AUTHD_LOG_INFO, "stopped", "refused", ev.closed_peer);
    evloop_close_all(&ev);
    authd_sd_notify_close();   /* the kept notification socket (F437) */
    listener_close(&tcp_fd, NULL);
    listener_close(&unix_fd, unix_path);
    listener_close(&site_fd, site_path);
    listener_close(&admin_fd, admin_path);
    handshake_pending_store_wipe(&pending);
    (void)authd_log_set_privacy(AUTHD_LOG_IDS_FULL, AUTHD_LOG_IP_FULL, NULL, NULL);
    store_close(store);
    mldsa_keypair_free(&server_kp);
    sodium_memzero(conns, (size_t)cfg.max_slots * sizeof *conns);
    free(conns);
    free(slots);
    free(local_slots);
    return loop_failed ? 1 : 0;

stopped_early:
    /* F657: asked to stop before it had started. Not a failure (erratum 89:
     * a daemon stopped by a signal exits 0), and nothing was served, so what
     * this start made is unmade as for a start that failed. */
    authd_log_say("mldsa-authd: stopped by a signal before it had started\n");
    early_rc = 0;
listener_failed:
    listener_close(&site_fd, site_path);
    listener_close(&admin_fd, admin_path);
    listener_close(&tcp_fd, NULL);
    listener_close(&unix_fd, unix_path);
    handshake_pending_store_wipe(&pending);
    /* The log's pseudonym callback holds the store (a stop seen after the
     * privacy modes were applied comes this way since F657). */
    (void)authd_log_set_privacy(AUTHD_LOG_IDS_FULL, AUTHD_LOG_IP_FULL, NULL, NULL);
    /* F681 (V4-344): asked while the store is still open. "Created by this
     * start" is about the past. A start that made the store and was then
     * held up -- on a standard error nobody read, in review 88's run --
     * while a second daemon opened the same file, bound the sockets and
     * enrolled a device, failed `in-use` when it came round and unlinked a
     * populated store. If the file holds anything now but what a creation
     * leaves, it is not removed. */
    if (store_created && !store_is_as_created(store)) {
        authd_log_say("mldsa-authd: %s: this start created the store, but it could not be seen to hold only "
                        "what a new store does: something else has written to it, or it could not be read; it is "
                        "left in place\n", cfg.store_path);
        store_created = 0;
    }
    /* F773 (V4-361): nor if this start failed because another daemon is
     * listening on one of its sockets. That daemon has this configuration,
     * and so this store: it opened the file this start had just created,
     * and until it writes something the file still looks as a creation
     * leaves it, which is all the question above can see. Removing it left
     * that daemon serving a file with no name: every enrollment it took was
     * gone at its next restart, and it logged nothing. (A lock held for the
     * life of the daemon would close this for every case and not only the
     * one that announces itself; that is F678, and the owner's.) */
    if (store_created && socket_in_use) {
        authd_log_say("mldsa-authd: %s: this start created the store, and another daemon is listening on one of "
                        "this configuration's sockets and may be using it; it is left in place\n", cfg.store_path);
        store_created = 0;
    }
    store_close(store);
    /* F361: a store THIS start created goes with the start that failed. Left
     * behind, it was found by the next start, which then had nothing to say:
     * the one warning that store_path may name the wrong file (F199) had
     * been spent on a start that never served, and a unit that restarts on
     * failure came up two seconds later on an empty store with a clean
     * journal. Nothing can be in it: it held no row in any table when this
     * process opened it (F668; a file that was there and empty counts, and
     * goes too), and this process never served it. */
    if (store_created) {
        remove_created_store(cfg.store_path);
    }
    mldsa_keypair_free(&server_kp);
    free(conns); free(slots); free(local_slots);
    return early_rc;
}
